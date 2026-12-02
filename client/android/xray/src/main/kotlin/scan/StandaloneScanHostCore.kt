package org.amnezia.vpn.protocol.xray.scan

import java.net.URI

// AVPN (Scanner on Android, probe-only process :tribeScan; plan ~/avpn-build/plans/provider-pool/
// android-scan-process-plan.md v3 §3.2, §3.3, §3.9; wire android-scan-process-wire.md §1): the pure part of the
// scan process's host, JVM-tested (StandaloneScanHostCoreTest, ScanSocketBinderTest). ScanHostCore in STANDALONE
// mode relays the app's tribe-scan-v1 messages (generation source "scan_service", caps needs_vpn:false); this
// class adds what the scan process alone decides, through the platform seam (StandaloneScanHost on the device):
//  - before every scan_start and scan_add: the other-VPN / blocked verdict (ForeignVpnPolicy) - a refusal never
//    reaches the engine;
//  - per scan_start: one physical network is picked and pinned, the WHOLE process is bound to it
//    (bindProcessToNetwork) and checked to be bound BEFORE the engine is called, the probe protector is armed for
//    that pin; a failure refuses the start with `network_bind` (never an unbound fallback);
//  - `probe_base_ips` in the host options when the request has no probe.base_ips: the probe host resolved through
//    the pin (bounded); nothing resolved = no addresses (the engine's own lookup then also runs on the pinned
//    process: "dns, not attempted", never a verdict);
//  - the state SCAN_HOST_STATE {"open","gen","kind","reason"} and the live check during a scan: a violation stops
//    the engine at once.
// Logs carry actions, codes and sizes only - never a host, an address or a config.

// The network a scan pinned: its id (Network.getNetworkHandle()) and kind.
data class ScanPin(val id: Long, val kind: ScanNetKind)

// What the scan process asks the device (StandaloneScanHost); a fake in the tests.
interface StandaloneScanPlatform {
    // The physical network a scan would pin now (ScanNetworkPick); null = none.
    fun pick(): ScanPin?

    // Physical networks are up at all (with none picked: "connecting" instead of "no_network").
    fun hasPhysicalNetwork(): Boolean

    // ConnectivityManager.bindProcessToNetwork(pin); true = done.
    fun bindProcess(pin: ScanPin): Boolean

    // The network the process is bound to now (getBoundNetworkForProcess), null = none.
    fun processPin(): Long?

    // pin.getAllByName(host) within `timeoutMs`: IP literals; empty = nothing (a timeout or failure included).
    fun resolve(pin: ScanPin, host: String, timeoutMs: Long): List<String>

    // ForeignVpnPolicy.verdict with the device's facts now and `ownTunnel`; "" = allowed.
    fun policy(ownTunnel: OwnTunnel?): String

    // Installs the probe protector (ScanSocketBinder) armed for `pin`.
    fun armProtector(pin: ScanPin)

    // How many times the live check saw another VPN / a block / a VPN change (it counts also while no scan is active):
    // a start that saw this move while it was in flight is invalidated (review R2).
    fun violations(): Long = 0L

    // The reason of the last violation counted (vpn_blocked / tunnel_changed); "" = none yet.
    fun lastViolation(): String = ""
}

class StandaloneScanHostCore(
    engine: ScanEngine,
    private val platform: StandaloneScanPlatform,
    private val element: () -> ScanNetElement,
    deviceSpareMb: () -> Double?,
    private val log: (String) -> Unit = {},
    gateWaitMs: Long = ScanHostCore.GATE_WAIT_MS,
) {
    companion object {
        const val RESOLVE_TIMEOUT_MS = 2000L
        const val MAX_BASE_IPS = 8 // the engine refuses more (HostOptions)

        // State reasons (wire §1).
        const val REASON_CONNECTING = "connecting"
        const val REASON_NO_NETWORK = "no_network"
        const val REASON_SCAN_PROCESS = "scan_process"
        const val NETWORK_BIND = "network_bind"

        fun refused(detail: String) = "{\"error\":\"internal\",\"detail\":\"$detail\"}"

        // An IP literal as Network.getAllByName answers it (no zone: the engine dials it as it is).
        fun isIpLiteral(s: String): Boolean {
            if (s.isEmpty() || s.length > 45 || '%' in s) return false
            if (':' in s) return s.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }
            val parts = s.split('.')
            return parts.size == 4 && parts.all { p -> p.isNotEmpty() && p.length <= 3 && p.all { it.isDigit() } && p.toInt() <= 255 }
        }

        // The probe host of a scan_start that needs addresses: probe.base_ips absent or empty, and probe.base's host
        // a name (not a literal). null = no injection.
        fun probeHostNeedingAddresses(request: String): String? {
            val probe = runCatching { org.json.JSONObject(request).optJSONObject("probe") }.getOrNull() ?: return null
            val ips = probe.optJSONArray("base_ips")
            if (ips != null && ips.length() > 0) return null
            val host = runCatching { URI(probe.optString("base")).host }.getOrNull()?.trim('[', ']') ?: return null
            return if (host.isEmpty() || isIpLiteral(host)) null else host
        }
    }

    private val lock = Any()
    private var pin: ScanPin? = null
    private var active = false              // a scan may be running in the engine
    private var lastOwnTunnel: OwnTunnel? = null
    private var messageOwnTunnel: OwnTunnel? = null // the value the message being handled carries (worker thread)
    private var startViolations = 0L               // platform.violations() when the scan_start being handled began

    private val core = ScanHostCore(
        engine, element, deviceSpareMb, log, gateWaitMs, ScanHostCore.Mode.STANDALONE, ::preStart,
    )

    fun open() = core.open(0L)

    fun isOpen(): Boolean = core.isOpen()

    fun receive(): Long = core.receive()

    // The pin of the running scan (null = none): the protector refuses every socket once it is not this one.
    fun currentPin(): ScanPin? = synchronized(lock) { pin }

    fun scanMayBeActive(): Boolean = synchronized(lock) { active }

    // The own-tunnel state the app sent last (null = none yet).
    fun ownTunnel(): OwnTunnel? = synchronized(lock) { lastOwnTunnel }

    // One message, on the host's single worker thread; `ownTunnel` = MSG_SCAN_OWN_TUNNEL of that message.
    fun handle(request: String, ownTunnel: String?, receivedEpoch: Long): String {
        val own = OwnTunnel.parse(ownTunnel)
        synchronized(lock) {
            messageOwnTunnel = own
            if (own != null) lastOwnTunnel = own
        }
        val reply = core.handle(request, receivedEpoch)
        track(request, reply)
        return afterStart(request, reply, own)
    }

    // Review R2: another VPN (or a block) that appears between the last pre-start check and the moment the scan is
    // marked active - the window where the live check does not stop anything yet - invalidates the start: the policy
    // is checked again right after the engine took it, and a violation counted in between also counts; the engine is
    // stopped at once and the start answered as refused (the protector refuses every socket meanwhile).
    private fun afterStart(request: String, reply: String, own: OwnTunnel?): String {
        if (!synchronized(lock) { active } || actionOf(request) != "scan_start") return reply
        val verdict = platform.policy(own)
        val moved = platform.violations() != synchronized(lock) { startViolations }
        if (verdict.isEmpty() && !moved) return reply
        val why = verdict.ifEmpty { movedReason() }
        log("Tribe scan: start invalidated after the engine took it ($why)")
        stopAll(why)
        return refused(why)
    }

    // A violation came (and may have gone) while a start was in flight: refused with its reason.
    private fun movedReason(): String = platform.lastViolation().ifEmpty { ForeignVpnPolicy.VPN_BLOCKED }

    private fun actionOf(request: String): String? =
        ScanJson.topLevel(request)?.value("action")?.let { ScanJson.string(request, it) }

    // Ends every scan (bounded); the host stays open for the next start, whose epoch is new.
    fun stopAll(reason: String): Boolean {
        val stopped = core.stopAll(reason)
        synchronized(lock) { active = false }
        return stopped
    }

    // The service ends: every scan ends, the host closes.
    fun stopAllAndClose(reason: String): Boolean {
        val stopped = core.stopAllAndClose(reason)
        synchronized(lock) {
            active = false
            pin = null
        }
        return stopped
    }

    // ---- state ------------------------------------------------------------------------------------------------

    // The reason the host is not available now; "" = available. Before the app sent its own-tunnel state (API
    // 28-29 needs it), the state reads it as "up": the state only announces availability, every start and add is
    // checked with the value the message itself carries.
    fun reason(): String {
        if (!core.isOpen()) return REASON_SCAN_PROCESS
        val verdict = platform.policy(ownTunnel() ?: OwnTunnel.UP)
        if (verdict.isNotEmpty()) return verdict
        if (currentPinIfActive() == null && platform.pick() == null) {
            return if (platform.hasPhysicalNetwork()) REASON_CONNECTING else REASON_NO_NETWORK
        }
        return ""
    }

    // SCAN_HOST_STATE {"open":bool,"gen":{source scan_service},"kind":"wifi|cellular|ethernet|unknown","reason":"..."}:
    // `kind` = the running scan's pin, else the network a scan would pin now. `liveStop`: the reason the live check
    // is stopping the scan with (announced until the engine confirmed the stop); null or "" = none.
    fun stateJson(liveStop: String? = null): String {
        val reason = liveStop?.takeIf { it.isNotEmpty() } ?: reason()
        val kind = (currentPinIfActive() ?: platform.pick())?.kind ?: ScanNetKind.UNKNOWN
        return "{\"open\":${reason.isEmpty()},\"gen\":${element().json},\"kind\":\"${kind.wire}\",\"reason\":\"$reason\"}"
    }

    private fun currentPinIfActive(): ScanPin? = synchronized(lock) { if (active) pin else null }

    // ---- the checks before the engine -----------------------------------------------------------------------

    private fun preStart(action: String, request: String): ScanPreStart {
        val own = synchronized(lock) { messageOwnTunnel }
        val seen = platform.violations()
        if (action == "scan_start") synchronized(lock) { startViolations = seen }
        val verdict = platform.policy(own)
        if (verdict.isNotEmpty()) return ScanPreStart.refuse(refused(verdict))
        if (action == "scan_add") {
            val p = synchronized(lock) { pin } ?: return ScanPreStart.refuse(refused(NETWORK_BIND))
            if (platform.processPin() != p.id) return ScanPreStart.refuse(refused(NETWORK_BIND))
            return ScanPreStart.PROCEED
        }
        val p = platform.pick() ?: return ScanPreStart.refuse(refused(NETWORK_BIND))
        if (!platform.bindProcess(p) || platform.processPin() != p.id) {
            log("Tribe scan: process pin failed (${p.kind.wire})")
            return ScanPreStart.refuse(refused(NETWORK_BIND))
        }
        synchronized(lock) { pin = p }
        platform.armProtector(p)
        val ips = probeHostNeedingAddresses(request)?.let { host ->
            runCatching { platform.resolve(p, host, RESOLVE_TIMEOUT_MS) }.getOrDefault(emptyList())
                .filter(::isIpLiteral).distinct().take(MAX_BASE_IPS)
        }.orEmpty()
        // The pin must still hold right before the engine call (the lookup may have taken its 2 s), and the policy too
        // (review R2): another VPN or a block that appeared meanwhile - or came and went - refuses the start.
        if (platform.processPin() != p.id) return ScanPreStart.refuse(refused(NETWORK_BIND))
        val again = platform.policy(own)
        if (again.isNotEmpty()) return ScanPreStart.refuse(refused(again))
        if (platform.violations() != seen) return ScanPreStart.refuse(refused(movedReason()))
        log("Tribe scan: pinned ${p.kind.wire}, probe_base_ips=${ips.size}")
        if (ips.isEmpty()) return ScanPreStart.PROCEED
        return ScanPreStart.proceed(",\"probe_base_ips\":" + ips.joinToString(",", "[", "]") { "\"$it\"" })
    }

    // Whether a scan may be running in the engine: an accepted scan_start sets it; a final poll (done:true), a
    // cancel or a stop-all clears it.
    private fun track(request: String, reply: String) {
        val r = ScanJson.topLevel(request) ?: return
        val action = r.value("action")?.let { ScanJson.string(request, it) } ?: return
        val o = ScanJson.topLevel(reply)
        val error = o == null || o.value("error") != null
        synchronized(lock) {
            when (action) {
                "scan_start" -> if (!error) active = true
                "scan_poll" -> if (o?.value("done")?.let { ScanJson.isLiteral(reply, it, "true") } == true) active = false
                "scan_cancel", ScanHostCore.STOP_ALL_ACTION -> active = false
            }
        }
    }
}

// The probe protector of the scan process (§3.3): duplicate the socket's fd, bind the duplicate to the pinned
// network (the binding is the socket's, shared by both fds), close the duplicate. Any failure, a lost pin or a pin
// other than the one this protector was armed for returns false - the probe fails (bind_failed); a socket is never
// left unbound. EPERM on the bind means this app is blocked (another app's lockdown): reported once per call.
class ScanSocketBinder<D>(
    private val pin: ScanPin,
    // The pin that holds now (the running scan's, while its network is up and no violation stopped the scan).
    private val pinNow: () -> ScanPin?,
    private val port: Port<D>,
    // The other-VPN / blocked verdict now (ForeignVpnPolicy, "" = allowed): any verdict refuses the socket, also in
    // the moments before the live check stopped the scan (review R2).
    private val policyNow: () -> String = { "" },
    private val onEperm: () -> Unit = {},
) {
    enum class Outcome { OK, EPERM, FAILED }

    interface Port<D> {
        fun duplicate(fd: Int): D?             // ParcelFileDescriptor.fromFd
        fun bind(pin: ScanPin, dup: D): Outcome // Network.bindSocket(FileDescriptor)
        fun close(dup: D)
    }

    fun protect(fd: Int): Boolean {
        if (fd < 0 || pinNow() != pin || policyNow().isNotEmpty()) return false
        val dup = runCatching { port.duplicate(fd) }.getOrNull() ?: return false
        try {
            return when (runCatching { port.bind(pin, dup) }.getOrDefault(Outcome.FAILED)) {
                Outcome.OK -> pinNow() == pin && policyNow().isEmpty()
                Outcome.EPERM -> {
                    onEperm()
                    false
                }
                Outcome.FAILED -> false
            }
        } finally {
            runCatching { port.close(dup) }
        }
    }
}
