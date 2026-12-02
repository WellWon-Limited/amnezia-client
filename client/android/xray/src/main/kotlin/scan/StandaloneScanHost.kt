package org.amnezia.vpn.protocol.xray.scan

import android.app.ActivityManager
import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import go.Seq
import java.io.File
import java.security.SecureRandom
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import org.amnezia.vpn.protocol.xray.XrayGeoInstall
import org.amnezia.vpn.protocol.xray.libXray.LibXray
import org.amnezia.vpn.protocol.xray.libXray.TribeScanProtector
import org.amnezia.vpn.util.Log

private const val TAG = "StandaloneScanHost"

// AVPN (Scanner on Android, probe-only process :tribeScan; plan ~/avpn-build/plans/provider-pool/
// android-scan-process-plan.md v3 §3.2, §3.3, §3.5; wire android-scan-process-wire.md §1): the Android glue of
// StandaloneScanHostCore inside TribeScanService. Owns:
//  - the engine's Go runtime - the only one in this process (libgojni; no tunnel library is ever loaded here). Before
//    it starts, the geo pair is installed (XrayGeoInstall, own directory) and xray.location.asset points at it;
//  - ONE worker thread for the app's messages, in arrival order (at most QUEUE_MAX wait), as XrayScanHost;
//  - the monitors, on one network thread, only while the service lives: the physical networks (INTERNET +
//    NOT_VPN: the generation element, source "scan_service", and the pick on API 28-30), the best-matching physical
//    network (API 31+), the default network of this UID (a VPN appearing, whose it is, blocked status);
//  - the pin: per scan_start one physical network, bindProcessToNetwork, and the probe protector (ScanSocketBinder:
//    dup + Network.bindSocket + close; refuses once the pin is lost or a violation stopped the scan);
//  - the live check: another VPN that applies to this app, a block, or (API 28-29) any change of the default
//    network during a scan stops the engine at once and reports open:false with the reason.
// Never VpnService.prepare(), no wakelock, no foreground service, no alarm. Logs: codes and sizes only.
class StandaloneScanHost(context: Context) {
    companion object {
        const val QUEUE_MAX = 16
        const val GEO_DIR = "xray-geo-scan"
        const val ASSET_ENV = "xray.location.asset"

        @Volatile
        private var runtimeReady = false

        // Before the first touch of LibXray: the engine's Go runtime copies the environment once when libgojni
        // loads, so xray.location.asset must be set first. Own geo directory: the Xray service process installs
        // its pair into xray-geo at the same time, and the two must not race on temporary files.
        @Synchronized
        fun prepareRuntime(context: Context) {
            if (runtimeReady) return
            val app = context.applicationContext
            val dir = File(app.filesDir, GEO_DIR)
            val result = XrayGeoInstall.install(dir) { name ->
                runCatching { app.assets.open("${XrayGeoInstall.ASSET_DIR}/$name") }.getOrNull()
            }
            if (!result.ok) Log.w(TAG, "Tribe scan: geo data ${result.error}")
            runCatching { Os.setenv(ASSET_ENV, dir.absolutePath, true) }
                .onFailure { Log.w(TAG, "Tribe scan: geo location not set (${it.javaClass.simpleName})") }
            Seq.setContext(app) // loads libgojni: the engine's runtime starts here
            runtimeReady = true
        }
    }

    private class PhysNet(val kind: ScanNetKind, val validated: Boolean, val link: String, val blocked: Boolean)

    private val app = context.applicationContext
    private val cm = app.getSystemService(ConnectivityManager::class.java)
    private val api = Build.VERSION.SDK_INT
    private val myUid = Process.myUid()
    private val generation = ScanPathGeneration(SecureRandom().nextLong(), ScanNetElement.SCAN_SERVICE_SOURCE)

    private val worker = ThreadPoolExecutor(1, 1, 0L, TimeUnit.MILLISECONDS, LinkedBlockingQueue(QUEUE_MAX)) { r ->
        Thread(r, "tribe-scan-host").apply { isDaemon = true }
    }
    private val guard = Executors.newSingleThreadExecutor { r -> Thread(r, "tribe-scan-guard").apply { isDaemon = true } }
    private val resolver = Executors.newCachedThreadPool { r -> Thread(r, "tribe-scan-dns").apply { isDaemon = true } }
    private var netThread: HandlerThread? = null

    private val netLock = Any()
    private val physical = HashMap<Network, PhysNet>()
    private var best: Network? = null
    private var bestFacts: ScanNetFacts? = null
    private var defaultNet: Network? = null
    private var defaultCaps: NetworkCapabilities? = null
    private var defaultBlocked = false
    private var epermSeen = false
    private var pinNetwork: Network? = null
    private var pinLost = false
    private var violation: String? = null
    private var violationCount = 0L          // every violation the live check saw (R2: invalidates a start in flight)
    private var lastViolationReason = ""
    private var lastPick: String? = null     // ScanNetworkPick.pickPart of the generation signature (R3)
    private var callbacks: List<ConnectivityManager.NetworkCallback> = emptyList()
    private var lastState: String? = null
    private var closed = false

    // SCAN_HOST_STATE payload on every change (set by the service; any thread).
    @Volatile
    var onStateChanged: ((String) -> Unit)? = null

    private val platform = object : StandaloneScanPlatform {
        override fun pick(): ScanPin? = pickNetwork()?.let { (_, f) -> ScanPin(f.id, f.kind) }

        override fun hasPhysicalNetwork(): Boolean = synchronized(netLock) { physical.isNotEmpty() }

        override fun bindProcess(pin: ScanPin): Boolean {
            val network = networkFor(pin.id) ?: return false
            val ok = runCatching { cm.bindProcessToNetwork(network) }.getOrDefault(false)
            if (ok) synchronized(netLock) {
                pinNetwork = network
                pinLost = false
            }
            return ok
        }

        override fun processPin(): Long? = runCatching { cm.boundNetworkForProcess?.networkHandle }.getOrNull()

        override fun resolve(pin: ScanPin, host: String, timeoutMs: Long): List<String> {
            val network = networkFor(pin.id) ?: return emptyList()
            val lookup = runCatching {
                resolver.submit<List<String>> { network.getAllByName(host).mapNotNull { it.hostAddress } }
            }.getOrNull() ?: return emptyList()
            return try {
                lookup.get(timeoutMs, TimeUnit.MILLISECONDS)
            } catch (_: Exception) {
                lookup.cancel(true)
                emptyList()
            }
        }

        override fun policy(ownTunnel: OwnTunnel?): String = currentPolicy(ownTunnel)

        override fun violations(): Long = synchronized(netLock) { violationCount }

        override fun lastViolation(): String = synchronized(netLock) { lastViolationReason }

        override fun armProtector(pin: ScanPin) {
            synchronized(netLock) { violation = null }
            val binder = ScanSocketBinder(pin, ::pinNow, socketPort, onEperm = ::onEperm, policyNow = { currentPolicy(core.ownTunnel()) })
            LibXray.tribeScanSetProtector(object : TribeScanProtector {
                override fun protectFd(fd: Long): Boolean = runCatching { binder.protect(fd.toInt()) }.getOrDefault(false)
            })
        }
    }

    private val core: StandaloneScanHostCore = StandaloneScanHostCore(
        LibXrayScanEngine, platform, { generation.element() }, ::deviceSpareMb, { Log.i(TAG, it) },
    )

    // The service is bound: start the monitors (seeded, so the first state is complete), admit scans.
    fun open() {
        synchronized(netLock) { closed = false }
        startMonitors()
        core.open()
        notifyIfChanged()
    }

    // One message of the app; `reply` runs once, on the worker thread (or at once when refused).
    fun submit(request: String, ownTunnel: String?, reply: (String) -> Unit) {
        val receivedEpoch = core.receive()
        try {
            worker.execute {
                val answer = runCatching { core.handle(request, ownTunnel, receivedEpoch) }.getOrElse {
                    Log.e(TAG, "Tribe scan: handler failed (${it.javaClass.simpleName})")
                    StandaloneScanHostCore.refused(StandaloneScanHostCore.REASON_SCAN_PROCESS)
                }
                reply(answer)
                notifyIfChanged()
            }
        } catch (_: RejectedExecutionException) {
            reply(ScanHostCore.QUEUE_FULL)
        }
    }

    fun stateJson(): String = core.stateJson(synchronized(netLock) { violation })

    // The service is unbound: every scan ends (bounded), the protector goes, the monitors stop, the process pin is
    // released. The process exits right after (TribeScanService).
    fun shutdown(reason: String) {
        synchronized(netLock) { closed = true }
        runCatching { core.stopAllAndClose(reason) }
        runCatching { LibXray.tribeScanSetProtector(null) }
        stopMonitors()
        runCatching { cm.bindProcessToNetwork(null) }
    }

    // ---- live check ---------------------------------------------------------------------------------------------

    // After a network event: a violation during a scan stops the engine at once (the protector refuses from this
    // moment), then the state is announced.
    private fun evaluate(defaultChanged: Boolean = false) {
        observeGeneration()
        val active = core.scanMayBeActive()
        val reason = core.reason()
        // R2: counted whether or not a scan is active - a start in flight sees the count move and is refused.
        val counted = when {
            reason == ForeignVpnPolicy.VPN_BLOCKED || reason == ForeignVpnPolicy.TUNNEL_CHANGED -> reason
            defaultChanged && ForeignVpnPolicy.defaultChangeStopsScan(api) -> ForeignVpnPolicy.TUNNEL_CHANGED
            else -> null
        }
        if (counted != null) synchronized(netLock) {
            violationCount++
            lastViolationReason = counted
        }
        val lost = synchronized(netLock) { pinLost }
        val stop = when {
            !active -> null
            reason == ForeignVpnPolicy.VPN_BLOCKED || reason == ForeignVpnPolicy.TUNNEL_CHANGED -> reason
            defaultChanged && ForeignVpnPolicy.defaultChangeStopsScan(api) -> ForeignVpnPolicy.TUNNEL_CHANGED
            lost -> "pin_lost"
            else -> null
        }
        if (stop != null) stopForViolation(stop)
        notifyIfChanged()
    }

    private fun stopForViolation(reason: String) {
        val announce = reason == ForeignVpnPolicy.VPN_BLOCKED || reason == ForeignVpnPolicy.TUNNEL_CHANGED
        synchronized(netLock) {
            // Already stopping (one guard task at a time), or the service is going away.
            if (closed || violation != null) return
            // The protector refuses from now on; the state announces the reason ("" = a lost pin: the generation
            // counter already tells the app the network changed).
            violation = if (announce) reason else ""
        }
        Log.w(TAG, "Tribe scan: stopped by the live check ($reason)")
        runCatching {
            guard.execute {
                runCatching { core.stopAll(reason) }
                synchronized(netLock) { violation = null }
                notifyIfChanged()
            }
        }
    }

    private fun notifyIfChanged() {
        val state = runCatching { stateJson() }.getOrNull() ?: return
        val changed = synchronized(netLock) {
            if (closed || state == lastState) false else {
                lastState = state
                true
            }
        }
        if (changed) onStateChanged?.invoke(state)
    }

    // ---- the platform facts -------------------------------------------------------------------------------------

    private fun currentPolicy(ownTunnel: OwnTunnel?): String {
        val (net, caps, cbBlocked, eperm) = synchronized(netLock) {
            val pinBlocked = pinNetwork?.let { physical[it]?.blocked } ?: false
            Quad(defaultNet, defaultCaps, defaultBlocked || pinBlocked, epermSeen)
        }
        val default: ScanDefaultNet = if (net == null) ScanDefaultNet.None else {
            val c = caps ?: runCatching { cm.getNetworkCapabilities(net) }.getOrNull()
            if (c == null) ScanDefaultNet.Unreadable
            else ScanDefaultNet.Known(c.hasTransport(NetworkCapabilities.TRANSPORT_VPN), ownerUidOf(c))
        }
        val detailedBlocked = if (api < ScanBlocked.API_BLOCKED_CALLBACK) legacyBlocked() else false
        val blocked = ScanBlocked.isBlocked(api, cbBlocked, detailedBlocked, eperm)
        return ForeignVpnPolicy.verdict(api, default, myUid, ownTunnel, blocked)
    }

    private data class Quad(val net: Network?, val caps: NetworkCapabilities?, val blocked: Boolean, val eperm: Boolean)

    private fun ownerUidOf(caps: NetworkCapabilities): Int? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) caps.ownerUid else null

    // API 28 only (deprecated in 29, still present): the BLOCKED detailed state of the active network.
    @Suppress("DEPRECATION")
    private fun legacyBlocked(): Boolean =
        runCatching { cm.activeNetworkInfo?.detailedState == android.net.NetworkInfo.DetailedState.BLOCKED }.getOrDefault(false)

    private fun pickNetwork(): Pair<Network, ScanNetFacts>? {
        val active = if (api < ScanNetworkPick.API_BEST_MATCHING) activeFacts() else null
        synchronized(netLock) {
            val facts = physical.map { (n, p) -> n to ScanNetFacts(n.networkHandle, p.kind, p.validated) }
            val bestPair = best?.let { b -> bestFacts?.let { b to it } }
            val chosen = ScanNetworkPick.pick(api, facts.map { it.second }, bestPair?.second, active?.second)
                ?: return null
            val network = facts.firstOrNull { it.second.id == chosen.id }?.first
                ?: bestPair?.first?.takeIf { it.networkHandle == chosen.id }
                ?: active?.first?.takeIf { it.networkHandle == chosen.id }
                ?: return null
            return network to chosen
        }
    }

    private fun activeFacts(): Pair<Network, ScanNetFacts>? = runCatching {
        val n = cm.activeNetwork ?: return null
        val c = cm.getNetworkCapabilities(n) ?: return null
        n to factsOf(n, c)
    }.getOrNull()

    private fun factsOf(n: Network, c: NetworkCapabilities) = ScanNetFacts(
        id = n.networkHandle,
        kind = kindOf(c),
        validated = c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
        internet = c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
        vpn = c.hasTransport(NetworkCapabilities.TRANSPORT_VPN),
    )

    private fun kindOf(c: NetworkCapabilities) = ScanNetKind.of(
        c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET),
        c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
        c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR),
    )

    private fun networkFor(id: Long): Network? = synchronized(netLock) {
        physical.keys.firstOrNull { it.networkHandle == id }
            ?: best?.takeIf { it.networkHandle == id }
            ?: pinNetwork?.takeIf { it.networkHandle == id }
    } ?: runCatching { cm.activeNetwork?.takeIf { it.networkHandle == id } }.getOrNull()

    // The pin that holds now: the running scan's, while its network is up and no violation stopped the scan.
    private fun pinNow(): ScanPin? {
        synchronized(netLock) { if (violation != null || pinLost || closed) return null }
        return core.currentPin()
    }

    private fun onEperm() {
        synchronized(netLock) { epermSeen = true }
        runCatching { netThread?.let { Handler(it.looper).post { evaluate() } } }
    }

    private val socketPort = object : ScanSocketBinder.Port<ParcelFileDescriptor> {
        override fun duplicate(fd: Int): ParcelFileDescriptor? = ParcelFileDescriptor.fromFd(fd)

        override fun bind(pin: ScanPin, dup: ParcelFileDescriptor): ScanSocketBinder.Outcome {
            val network = networkFor(pin.id) ?: return ScanSocketBinder.Outcome.FAILED
            return try {
                network.bindSocket(dup.fileDescriptor)
                ScanSocketBinder.Outcome.OK
            } catch (e: Exception) {
                if (isEperm(e)) ScanSocketBinder.Outcome.EPERM else ScanSocketBinder.Outcome.FAILED
            }
        }

        override fun close(dup: ParcelFileDescriptor) = dup.close()
    }

    private fun isEperm(e: Throwable): Boolean {
        var t: Throwable? = e
        var depth = 0
        while (t != null && depth++ < 5) {
            if (t is ErrnoException && t.errno == OsConstants.EPERM) return true
            t = t.cause
        }
        return false
    }

    private fun deviceSpareMb(): Double? = runCatching {
        val am = app.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
        val info = ActivityManager.MemoryInfo()
        am.getMemoryInfo(info)
        if (info.lowMemory) 0.0 else (info.availMem - info.threshold).coerceAtLeast(0L) / (1024.0 * 1024.0)
    }.getOrNull()

    // ---- monitors -----------------------------------------------------------------------------------------------

    private fun physicalRequest(): NetworkRequest = NetworkRequest.Builder()
        .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        .build()

    private fun startMonitors() {
        synchronized(netLock) { if (callbacks.isNotEmpty()) return }
        val thread = netThread ?: HandlerThread("tribe-scan-net").also { it.start(); netThread = it }
        val handler = Handler(thread.looper)
        seed()
        val registered = ArrayList<ConnectivityManager.NetworkCallback>()
        val physicalCb = object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = updatePhysical(network) { old ->
                PhysNet(kindOf(caps), caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED), old?.link ?: "|", old?.blocked ?: false)
            }

            override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) = updatePhysical(network) { old ->
                PhysNet(old?.kind ?: ScanNetKind.UNKNOWN, old?.validated ?: false, linkOf(lp), old?.blocked ?: false)
            }

            override fun onBlockedStatusChanged(network: Network, blocked: Boolean) = updatePhysical(network) { old ->
                PhysNet(old?.kind ?: ScanNetKind.UNKNOWN, old?.validated ?: false, old?.link ?: "|", blocked)
            }

            override fun onLost(network: Network) {
                synchronized(netLock) {
                    if (physical.remove(network) == null) return
                    if (pinNetwork == network) pinLost = true
                    epermSeen = false
                }
                evaluate()
            }
        }
        if (register { cm.registerNetworkCallback(physicalRequest(), physicalCb, handler) }) registered += physicalCb

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val bestCb = object : ConnectivityManager.NetworkCallback() {
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                    synchronized(netLock) {
                        best = network
                        bestFacts = factsOf(network, caps)
                    }
                    evaluate()
                }

                override fun onLost(network: Network) {
                    synchronized(netLock) {
                        if (best != network) return
                        best = null
                        bestFacts = null
                    }
                    evaluate()
                }
            }
            if (register { cm.registerBestMatchingNetworkCallback(physicalRequest(), bestCb, handler) }) registered += bestCb
        }

        val defaultCb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = setDefault(network, null)

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = setDefault(network, caps)

            override fun onBlockedStatusChanged(network: Network, blocked: Boolean) {
                synchronized(netLock) {
                    if (defaultNet != network) return
                    defaultBlocked = blocked
                    epermSeen = false
                }
                evaluate()
            }

            override fun onLost(network: Network) {
                val changed = synchronized(netLock) {
                    if (defaultNet != network) return
                    defaultNet = null
                    defaultCaps = null
                    defaultBlocked = false
                    epermSeen = false
                    true
                }
                evaluate(defaultChanged = changed)
            }
        }
        if (register { cm.registerDefaultNetworkCallback(defaultCb, handler) }) registered += defaultCb
        synchronized(netLock) { callbacks = registered }
    }

    private fun register(block: () -> Unit): Boolean = runCatching(block)
        .onFailure { Log.w(TAG, "Tribe scan: network monitor not started (${it.javaClass.simpleName})") }
        .isSuccess

    private fun stopMonitors() {
        val list = synchronized(netLock) {
            val l = callbacks
            callbacks = emptyList()
            physical.clear()
            best = null
            bestFacts = null
            defaultNet = null
            defaultCaps = null
            l
        }
        list.forEach { cb -> runCatching { cm.unregisterNetworkCallback(cb) } }
        netThread?.quitSafely()
        netThread = null
    }

    // The first state is complete: the physical networks and the default network as they are now.
    @Suppress("DEPRECATION")
    private fun seed() {
        val nets = runCatching { cm.allNetworks.toList() }.getOrDefault(emptyList())
        val seeded = HashMap<Network, PhysNet>()
        for (n in nets) {
            val c = runCatching { cm.getNetworkCapabilities(n) }.getOrNull() ?: continue
            if (!c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
                !c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) continue
            val lp = runCatching { cm.getLinkProperties(n) }.getOrNull()
            seeded[n] = PhysNet(kindOf(c), c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                lp?.let(::linkOf) ?: "|", false)
        }
        val active = runCatching { cm.activeNetwork }.getOrNull()
        val activeCaps = active?.let { runCatching { cm.getNetworkCapabilities(it) }.getOrNull() }
        synchronized(netLock) {
            physical.clear()
            physical.putAll(seeded)
            defaultNet = active
            defaultCaps = activeCaps
        }
        observeGeneration() // the baseline
    }

    private fun setDefault(network: Network, caps: NetworkCapabilities?) {
        val changed = synchronized(netLock) {
            val oldNet = defaultNet
            val wasVpn = defaultCaps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            defaultNet = network
            if (caps != null || oldNet != network) defaultCaps = caps
            val isVpn = defaultCaps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            // A new default network, or the same one turning into / out of a VPN; capability updates (bandwidth,
            // signal, the VPN's underlying networks) are not a change.
            val change = oldNet != network || (wasVpn != null && isVpn != null && wasVpn != isVpn)
            if (change) epermSeen = false
            change
        }
        evaluate(defaultChanged = changed)
    }

    private fun updatePhysical(network: Network, change: (PhysNet?) -> PhysNet) {
        synchronized(netLock) {
            physical[network] = change(physical[network])
        }
        evaluate()
    }

    private fun linkOf(lp: LinkProperties): String =
        (lp.interfaceName ?: "") + "|" + lp.linkAddresses.map { it.toString() }.sorted().joinToString(",")

    // One entry per physical network: "kind|interface|addresses" (in memory only, never sent or logged).
    private fun physicalSignaturesLocked(): List<String> = physical.values.map { it.kind.wire + "|" + it.link }

    // The element's generation after any change (R3): the physical networks and the network a scan would pin now -
    // picked outside the lock (API 28-30 asks the system), observed under it.
    private fun observeGeneration() {
        val best = runCatching { platform.pick() }.getOrNull()
        synchronized(netLock) {
            val previous = lastPick
            lastPick = ScanNetworkPick.pickPart(previous, best)
            val signature = ScanNetworkPick.generationSignature(physicalSignaturesLocked(), lastPick)
            // the first known pick is the baseline, not a move
            if (previous == null && lastPick != null) generation.rebase(signature) else generation.observe(signature)
        }
    }
}
