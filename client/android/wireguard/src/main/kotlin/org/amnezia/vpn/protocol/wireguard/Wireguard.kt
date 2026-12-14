package org.amnezia.vpn.protocol.wireguard

import android.net.VpnService.Builder
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.amnezia.awg.GoBackend
import org.amnezia.vpn.protocol.Protocol
import org.amnezia.vpn.protocol.ProtocolState.CONNECTED
import org.amnezia.vpn.protocol.ProtocolState.DISCONNECTED
import org.amnezia.vpn.protocol.Statistics
import org.amnezia.vpn.protocol.VpnException
import org.amnezia.vpn.protocol.VpnStartException
import org.amnezia.vpn.util.LibraryLoader.loadSharedLibrary
import org.amnezia.vpn.util.Log
import org.amnezia.vpn.util.TribeDataStall
import org.amnezia.vpn.util.TribeServiceTraffic
import org.amnezia.vpn.util.asSequence
import org.amnezia.vpn.util.net.InetEndpoint
import org.amnezia.vpn.util.net.InetNetwork
import org.amnezia.vpn.util.net.parseInetAddress
import org.amnezia.vpn.util.optStringOrNull
import org.json.JSONObject

private const val TAG = "Wireguard"
private const val START_POLL_MS = 125L // a start in flight (iOS: kStartStatusPollMs)
private const val START_POLL_WINDOW_MS = 10_000L
private const val STEADY_POLL_MS = 1000L // upstream cadence
// AVPN (§28-A, PR #28 F4): how long the split's uplink watch runs after CONNECTED (the service's listener binds then)
private const val UPLINK_WATCH_AFTER_CONNECTED_MS = 15_000L

// The wait between two handshake reads, by the time since the tunnel was built.
internal fun handshakePollDelayMs(sinceBuiltMs: Long): Long =
    if (sinceBuiltMs < START_POLL_WINDOW_MS) START_POLL_MS else STEADY_POLL_MS

open class Wireguard : Protocol() {

    private var tunnelHandle: Int = -1
    private var config: WireguardConfig? = null // save config for reconnect
    protected open val ifName: String = "amn0"
    private lateinit var scope: CoroutineScope
    private var statusJob: Job? = null
    // AVPN (AND-76): the stall verdict of this tunnel handle (TribeDataStall.kt) - a new handle, a new one. Fed by every
    // statistics read; the service reads statistics as its one sampler (AmneziaVpnService.launchSendingStatistics).
    @Volatile
    private var dataStall: TribeDataStall? = null
    private var dataStallLogged = false // AVPN (AND-76): one log line per stall episode, at its start and its end
    // AVPN (Android userspace RU split, §28-A): this session's start carries "directSplit" (AwgDirectSplit.kt)
    private var directSplitWanted = false
    // AVPN (§28-A, reviews of PR #28 F4 and final Neon F1): the uplink watch of a new session's split, from its start
    // until the service's own listener has taken over; one per process, a delayed stop stops only its own session's
    private val uplinkSlot = AwgDirectSplit.WatchSlot<AwgUplinkWatch> { it.stop() }

    override val statistics: Statistics
        get() {
            if (tunnelHandle == -1) return Statistics.EMPTY_STATISTICS
            val config = GoBackend.awgGetConfig(tunnelHandle) ?: return Statistics.EMPTY_STATISTICS
            val readAtMs = System.currentTimeMillis() // AVPN (AND-76): the wall clock of this counter read
            return Statistics.build {
                var optsCount = 0
                config.splitToSequence("\n").forEach { line ->
                    with(line) {
                        when {
                            startsWith("rx_bytes=") -> setRxBytes(substring(9).toLong()).also { ++optsCount }
                            startsWith("tx_bytes=") -> setTxBytes(substring(9).toLong()).also { ++optsCount }
                            // AVPN: возраст хендшейка для DEAD-детекта serviceEngine (раньше шёл только в state-логику)
                            startsWith("last_handshake_time_sec=") ->
                                setLastHandshakeSec(substring(24).toLong()).also { ++optsCount }
                            else -> {}
                        }
                    }
                    if (optsCount == 3) return@forEach
                }
                // AVPN (AND-76): the counters of this read feed the session's stall verdict, sent with them
                dataStall?.let { stall ->
                    stall.observe(readAtMs, rxBytes, txBytes, lastHandshakeSec)
                    val verdict = stall.verdictSec(readAtMs)
                    setDataStallSec(verdict)
                    setMeasuredAtMs(readAtMs)
                    if (stall.isStalledNow != dataStallLogged) {
                        dataStallLogged = stall.isStalledNow
                        Log.i(TAG, "Tribe data stall: " + (if (dataStallLogged) "stalled, no data for ${verdict}s" else "data again"))
                    }
                }
            }
        }

    // AVPN (AND-76): the session's own traffic (handshakes with their junk, keepalives) is never demand.
    private fun newDataStall(config: WireguardConfig): TribeDataStall =
        TribeDataStall(
            TribeServiceTraffic.fromConfig(
                jc = config.jc, jmax = config.jmax, s1 = config.s1, s4 = config.s4,
                specialJunk = listOf(config.i1, config.i2, config.i3, config.i4, config.i5),
                contentPaddingAddition = config.contentPaddingAddition, randomTrailers = config.randomTrailers,
                mtu = config.mtu, persistentKeepalive = config.persistentKeepalive
            )
        )

    override fun internalInit() {
        if (!isInitialized) loadSharedLibrary(context, "wg-go")
        if (this::scope.isInitialized) {
            scope.cancel()
        }
        scope = CoroutineScope(Dispatchers.IO)
    }

    override suspend fun startVpn(config: JSONObject, vpnBuilder: Builder, protect: (Int) -> Boolean) {
        // AVPN (§28-A): a start over a running tunnel (start() answers "already up") never touches the running session's
        // split or its ask (final review of PR #28, Neon F2)
        val asked = AwgDirectSplit.wanted(config)
        val newSession = tunnelHandle == -1
        if (newSession) {
            directSplitWanted = asked
            // AVPN (§28-A), a new session - a replay of a saved envelope included (Always-on, boot):
            // - the previous applied result goes first: a replay does not pass the app's removal; when it cannot be
            //   removed or emptied the split is not enabled (PR #28 F2, final review Astra F2);
            // - the list is read ONCE: libwg-go gets that text and the RU resolver pair is settled by what libwg-go
            //   accepted, before the VPN interface takes dns1/dns2 (PR #27 R2, PR #28 R1);
            // - the physical uplink is watched from now on, until the service's listener has its baseline (PR #28 F4).
            val maskedDns = config.optString("dns1")
            val ranges = AwgDirectSplit.startSession(config, context.filesDir, AwgDirectSplit.session, protect)
            if (ranges != AwgDirectSplit.NOT_WANTED) Log.i(TAG, "direct_split ranges=$ranges")
            if (config.optString("dns1") != maskedDns) Log.i(TAG, "direct_split dns plain: the list does not send the RU resolvers direct")
            if (AwgDirectSplit.session.active) startUplinkWatch()
        }
        val wireguardConfig = try {
            parseConfig(config)
        } catch (e: Exception) {
            if (newSession) endDirectSplit(failedStart = true) // AVPN (§28-A)
            throw e
        }
        start(wireguardConfig, vpnBuilder, protect, asked = asked)
        this.config = wireguardConfig
    }

    protected open fun parseConfig(config: JSONObject): WireguardConfig {
        val configData = config.getJSONObject("wireguard_config_data")
        return WireguardConfig.build {
            configWireguard(config, configData)
            configSplitTunneling(config)
            configAppSplitTunneling(config)
        }
    }

    protected fun WireguardConfig.Builder.configWireguard(config: JSONObject, configData: JSONObject) {
        configData.getString("client_ip").split(",").map { address ->
            InetNetwork.parse(address.trim())
        }.forEach(::addAddress)

        config.optStringOrNull("dns1")?.let { dns ->
            addDnsServer(parseInetAddress(dns.trim()))
        }

        config.optStringOrNull("dns2")?.let { dns ->
            addDnsServer(parseInetAddress(dns.trim()))
        }

        val defRoutes = hashSetOf(
            InetNetwork("0.0.0.0", 0),
            InetNetwork("::", 0)
        )
        val routes = hashSetOf<InetNetwork>()
        configData.getJSONArray("allowed_ips").asSequence<String>().map { route ->
            InetNetwork.parse(route.trim())
        }.forEach(routes::add)
        // if the allowed IPs list contains at least one non-default route, disable global split tunneling
        if (routes.any { it !in defRoutes }) disableSplitTunneling()
        addRoutes(routes)

        configData.optStringOrNull("mtu")?.let { setMtu(it.toInt()) }

        val host = configData.getString("hostName").let { parseInetAddress(it.trim()) }
        val port = configData.getInt("port")
        setEndpoint(InetEndpoint(host, port))

        if (configData.optBoolean("isObfuscationEnabled")) {
            setUseProtocolExtension(true)
            configExtensionParameters(configData)
        }

        configData.optStringOrNull("persistent_keep_alive")?.let { setPersistentKeepalive(it) }
        configData.getString("client_priv_key").let { setPrivateKeyHex(it.base64ToHex()) }
        configData.getString("server_pub_key").let { setPublicKeyHex(it.base64ToHex()) }
        configData.optStringOrNull("psk_key")?.let { setPreSharedKeyHex(it.base64ToHex()) }
    }

    protected fun WireguardConfig.Builder.configExtensionParameters(configData: JSONObject) {
        configData.optStringOrNull("Jc")?.let { setJc(it.toInt()) }
        configData.optStringOrNull("Jmin")?.let { setJmin(it.toInt()) }
        configData.optStringOrNull("Jmax")?.let { setJmax(it.toInt()) }
        configData.optStringOrNull("S1")?.let { setS1(it.toInt()) }
        configData.optStringOrNull("S2")?.let { setS2(it.toInt()) }
        configData.optStringOrNull("S3")?.let { setS3(it.toInt()) }
        configData.optStringOrNull("S4")?.let { setS4(it.toInt()) }
        configData.optStringOrNull("H1")?.trim()?.let { if (it.isNotEmpty()) setH1(it) }
        configData.optStringOrNull("H2")?.trim()?.let { if (it.isNotEmpty()) setH2(it) }
        configData.optStringOrNull("H3")?.trim()?.let { if (it.isNotEmpty()) setH3(it) }
        configData.optStringOrNull("H4")?.trim()?.let { if (it.isNotEmpty()) setH4(it) }
        configData.optStringOrNull("I1")?.let { setI1(it) }
        configData.optStringOrNull("I2")?.let { setI2(it) }
        configData.optStringOrNull("I3")?.let { setI3(it) }
        configData.optStringOrNull("I4")?.let { setI4(it) }
        configData.optStringOrNull("I5")?.let { setI5(it) }
        configData.optStringOrNull("HeaderProtectionKey")?.trim()?.takeIf { it.isNotEmpty() }
            ?.let { setHeaderProtectionKey(it.base64ToHex()) }
        configData.optStringOrNull("ContentPaddingAddition")?.trim()?.takeIf { it.isNotEmpty() }
            ?.let { setContentPaddingAddition(it) }
        configData.optStringOrNull("RekeyAfterTime")?.trim()?.takeIf { it.isNotEmpty() }
            ?.let { setRekeyAfterTime(it) }
        configData.optStringOrNull("RekeyTimeout")?.trim()?.takeIf { it.isNotEmpty() }
            ?.let { setRekeyTimeout(it) }
        configData.optStringOrNull("RejectAfterTime")?.trim()?.takeIf { it.isNotEmpty() }
            ?.let { setRejectAfterTime(it) }
        configData.optStringOrNull("KeepaliveTimeout")?.trim()?.takeIf { it.isNotEmpty() }
            ?.let { setKeepaliveTimeout(it) }
        configData.optStringOrNull("MaxHandshakeAttempts")?.trim()?.takeIf { it.isNotEmpty() }
            ?.let { setMaxHandshakeAttempts(it) }
        configData.optStringOrNull("RandomTrailers")?.trim()?.takeIf { it.isNotEmpty() }
            ?.let { setRandomTrailers(it) }
        configData.optStringOrNull("DisableCookies")?.trim()?.takeIf { it.isNotEmpty() }
            ?.let { setDisableCookies(it) }
    }

    private fun start(
        config: WireguardConfig,
        vpnBuilder: Builder,
        protect: (Int) -> Boolean,
        stopExistingVpn: Boolean = false,
        asked: Boolean = directSplitWanted, // AVPN (§28-A): this start's own ask
        // AVPN (F4, §20a): a rebuild for an uplink change (the service's NetworkState) resets the direct split's flows; the
        // service watch's re-up of the same node (reupSameNode) is not an uplink change and leaves them alone
        uplinkChanged: Boolean = true
    ) {
        if (!stopExistingVpn && tunnelHandle != -1) {
            Log.w(TAG, "Tunnel already up")
            // AVPN (§28-A, contract Addendum 3): a start that asked still answers with what is in force now
            AwgDirectSplit.recordStart(context.filesDir, asked, AwgDirectSplit.session)
            return
        }

        // AVPN (Android userspace RU split, §28-A; AwgDirectSplit.kt): every start that does not succeed ends the split it
        // began - a throw from buildVpnInterface/establish included (review of PR #28: Astra F7, Neon F7).
        var started = false
        // AVPN (§28-A): the TUN is swapped - a change the uplink watch sees meanwhile is left to this reconnect (one reset
        // per change: final review of PR #28, Astra R2)
        val swapWatch = if (stopExistingVpn) uplinkSlot.get()?.also { it.beginSwap() } else null
        try {
            buildVpnInterface(config, vpnBuilder)

            vpnBuilder.establish().use { tunFd ->
                if (stopExistingVpn && tunnelHandle != -1) {
                    turnOffVpn()
                }
                if (tunFd == null) {
                    throw VpnStartException("Create VPN interface: permission not granted or revoked")
                }
                // AVPN (§28-A): a new session handed the list to libwg-go in startVpn (AwgDirectSplit.prepare: no key = no
                // native call); a reconnect keeps the split in force
                Log.i(TAG, "awg-go backend ${GoBackend.awgVersion()}")
                tunnelHandle = GoBackend.awgTurnOn(ifName, tunFd.detachFd(), config.toWgUserspaceString())
                dataStall = if (tunnelHandle >= 0) newDataStall(config) else null // AVPN (AND-76)
            }

            if (tunnelHandle < 0) {
                tunnelHandle = -1
                throw VpnStartException("Wireguard tunnel creation error")
            }

            if (!protect(GoBackend.awgGetSocketV4(tunnelHandle)) || !protect(GoBackend.awgGetSocketV6(tunnelHandle))) {
                GoBackend.awgTurnOff(tunnelHandle)
                tunnelHandle = -1
                throw VpnStartException("Protect VPN interface: permission not granted or revoked")
            }
            started = true
        } finally {
            // AVPN (§28-A); after awgTurnOff where there was a tunnel. Where a tunnel still runs (a failed reconnect, a
            // throw after awgTurnOn) libwg-go's split goes off under it and the device sends everything into the tunnel
            // (patch 0002 shutdown; final review of PR #28, Neon F2)
            if (!started) endDirectSplit(failedStart = true)
        }

        // AVPN (§28-A): the new TUN is attached now. A reconnect (the uplink changed) resets the direct flows, so the
        // resets reach the apps through it (review of PR #28, Neon F1); a new session records what libwg-go really
        // applied for the app's «sites go direct» fact - before the first handshake, so before "connected" (Astra F2).
        if (stopExistingVpn) {
            // with the uplink watch running: only for a change it has not reset for already (one reset per change)
            if (swapWatch?.endSwap() ?: uplinkChanged) {
                // AVPN (F10 diagnosis): the counters as they stood on the old network, then the reset
                AwgDirectSplit.session.statsLine()?.let { Log.i(TAG, "direct_split stats $it (before path change)") }
                AwgDirectSplit.session.pathChanged()?.let { Log.i(TAG, "direct_split path_changed reset=$it") }
            }
        } else {
            // contract Addendum 3: every start that asked, Always-on and boot replays included; never one that did not
            AwgDirectSplit.recordStart(context.filesDir, directSplitWanted, AwgDirectSplit.session) // AVPN AND-SW9
        }
        launchStatusJob()
    }

    // AVPN (item 2, as iOS IosNativePolicy.h kStartStatusPollMs): this job runs only while the tunnel is starting
    // (it ends with the first handshake or an error), so it is the start's observer. A handshake 4.1 s after the
    // tunnel was built must be seen before the attempt's 4.5 s leg limit, not up to 1 s later: poll every 125 ms
    // for the first 10 s (awgGetConfig is a cheap local read), then at the upstream 1 s for a tunnel that stays
    // without a handshake. Connected = the job is gone: the slow cadence is the statistics job's, not this one's.
    private fun launchStatusJob() {
        Log.d(TAG, "Launch status job")
        statusJob = scope.launch {
            val startedAt = System.nanoTime()
            while (true) {
                val lastHandshake = getLastHandshake()
                Log.v(TAG, "lastHandshake=$lastHandshake")
                if (lastHandshake == 0L) {
                    delay(handshakePollDelayMs((System.nanoTime() - startedAt) / 1_000_000))
                    continue
                }
                if (lastHandshake == -2L || lastHandshake > 0L) {
                    state.value = CONNECTED
                    // AVPN (§28-A, PR #28 F4): the service binds its network listener now; the watch hands over after
                    // a grace period that covers the listener taking its baseline
                    // a grace period that covers the listener taking its baseline; the stop is tied to THIS session's watch
                    // (its generation), never a later one (final review of PR #28, Neon F1)
                    uplinkSlot.installed()?.let { gen ->
                        scope.launch {
                            delay(UPLINK_WATCH_AFTER_CONNECTED_MS)
                            uplinkSlot.stopIf(gen)
                        }
                    }
                } else if (lastHandshake == -1L) state.value = DISCONNECTED
                statusJob = null
                break
            }
        }
    }

    private fun getLastHandshake(): Long {
        if (tunnelHandle == -1) {
            Log.e(TAG, "Trying to get config of a non-existent tunnel")
            return -1
        }
        val config = GoBackend.awgGetConfig(tunnelHandle)
        if (config == null) {
            Log.e(TAG, "Failed to get tunnel config")
            return -2
        }
        val lastHandshake = config.lines().find { it.startsWith("last_handshake_time_sec=") }?.substring(24)?.toLong()
        if (lastHandshake == null) {
            Log.e(TAG, "Failed to get last_handshake_time_sec")
            return -2
        }
        return lastHandshake
    }

    private fun turnOffVpn() {
        statusJob?.cancel()
        statusJob = null
        val handleToClose = tunnelHandle
        tunnelHandle = -1
        dataStall = null // AVPN (AND-76)
        GoBackend.awgTurnOff(handleToClose)
    }

    private fun startUplinkWatch() {
        val watch = AwgUplinkWatch(context) {
            AwgDirectSplit.session.statsLine()?.let { Log.i(TAG, "direct_split stats $it (before uplink change)") }
            AwgDirectSplit.session.pathChanged()?.let { Log.i(TAG, "direct_split uplink_changed reset=$it") }
        }
        // AVPN: leave the slot empty on registration failure so reconnect uses uplinkChanged.
        uplinkSlot.install(watch) { it.start() }
    }

    private fun stopUplinkWatch() = uplinkSlot.stopNow()

    // AVPN (§28-A): the session's split ends with it (nothing in force = no native call). A start that asked for it and
    // failed records "nothing applied", so no older result answers for it.
    private fun endDirectSplit(failedStart: Boolean = false) {
        stopUplinkWatch()
        AwgDirectSplit.session.end()?.let { Log.i(TAG, "direct_split stats $it") }
        if (failedStart) AwgDirectSplit.recordStart(context.filesDir, directSplitWanted, AwgDirectSplit.NO_RANGES)
    }

    override fun stopVpn() {
        if (tunnelHandle == -1) {
            endDirectSplit() // AVPN (§28-A)
            // AVPN AND-SW7. A stop between rebuilds has no handle left to close.
            state.compareAndSet(org.amnezia.vpn.protocol.ProtocolState.DISCONNECTING, DISCONNECTED)
            Log.w(TAG, "Tunnel already down")
            return
        }
        // AVPN (§28-A): the TUN reader stops before the split engine goes (review of PR #28, Neon F3)
        try {
            turnOffVpn()
        } finally {
            endDirectSplit()
        }
        state.value = DISCONNECTED
    }

    override fun reconnectVpn(vpnBuilder: Builder, protect: (Int) -> Boolean) {
        val config = this.config ?: throw VpnException("Reconnect config is empty")
        start(config, vpnBuilder, protect, true)
    }

    /**
     * AVPN (reliability audit 12.12.2026 F4, CONNECT-INVARIANTS §20a): the service watch's re-up of the SAME node - the
     * rebuild path of [reconnectVpn] (a new TUN established before the old handle goes, a new AmneziaWG handle: a new
     * socket on a new local port and a fresh handshake, the iOS NE's "fresh port"), but not an uplink change: the direct
     * split's flows stay (they never went through the tunnel). Works while the first handshake is still awaited too.
     */
    fun reupSameNode(vpnBuilder: Builder, protect: (Int) -> Boolean) {
        val config = this.config ?: throw VpnException("Re-up config is empty")
        start(config, vpnBuilder, protect, stopExistingVpn = true, uplinkChanged = false)
    }
}
