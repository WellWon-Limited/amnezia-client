package org.amnezia.vpn.protocol.xray.scan

// AVPN (Scanner on Android; plan ~/avpn-build/plans/provider-pool/android-scan-process-plan.md v3 §3.5, §3.6 and
// the lead's amendment A-1; wire android-scan-process-wire.md §2): the app process's decisions about the two scan
// hosts, pure and JVM-tested (ScanServiceBindingTest). The Android glue is TribeScanServiceClient (app module); it
// gives these classes its bind / unbind / send / timer calls. Nothing here loads the probe engine: the app process
// keeps its single Go runtime (BUG-21).

// A delayed task that can be cancelled (Handler.postDelayed in production, a fake clock in the tests).
fun interface ScanCancellable {
    fun cancel()
}

typealias ScanScheduler = (delayMs: Long, task: () -> Unit) -> ScanCancellable

// When :tribeScan is bound. Bound only while needed (§3.5):
//  - `wanted` (C++ setWanted) and not expired in the background: setForeground(false) arms a 5 s backstop, after
//    which the client unbinds whatever C++ wants; setForeground(true) cancels it and binds again if still wanted.
//    The backstop IS the mechanism in the background: Qt stops the app's event loop on Suspended, so C++'s own
//    setWanted(false) comes only on return (TribeScanner.h suspendForBackground) - the process is gone within about
//    6 s of going to the background (the backstop, the bounded stop-all, the exit);
//  - no automatic rebind after the process died, the binding died or the system refused the bind: the client unbinds
//    (so the system does not restart the service by itself) and binds again only after C++ withdrew the wish and
//    wanted it again (a repeated setWanted(true) - C++ calls it after every step - does nothing).
// `onLost` = :tribeScan went away without C++ asking (died, refused, backstop): the client reports the host closed.
class ScanServiceBinding(
    private val bind: () -> Boolean,
    private val unbind: () -> Unit,
    private val schedule: ScanScheduler,
    private val onLost: () -> Unit,
) {
    companion object {
        const val BACKSTOP_MS = 5000L
    }

    private var wanted = false
    private var expired = false     // the backstop fired while in the background
    private var dead = false        // lost without being asked; no rebind until the wish is renewed
    private var bound = false       // bindService succeeded and unbind was not called since
    private var connected = false
    private var backstop: ScanCancellable? = null

    val isBound: Boolean
        @Synchronized get() = bound

    val isConnected: Boolean
        @Synchronized get() = connected

    @Synchronized
    fun setWanted(want: Boolean) {
        if (want == wanted) return
        wanted = want
        if (!want) dead = false
        reconcile()
    }

    @Synchronized
    fun setForeground(foreground: Boolean) {
        if (foreground) {
            backstop?.cancel()
            backstop = null
            expired = false
            reconcile()
        } else if (backstop == null && !expired) {
            backstop = schedule(BACKSTOP_MS) { onBackstop() }
        }
    }

    @Synchronized
    fun onConnected() {
        if (bound) connected = true
    }

    // onServiceDisconnected / onBindingDied / onNullBinding: the process is gone; never rebind on our own.
    @Synchronized
    fun onDied() {
        if (!bound) return
        bound = false
        connected = false
        dead = true
        unbind()
        onLost()
    }

    @Synchronized
    private fun onBackstop() {
        if (backstop == null) return
        backstop = null
        expired = true
        val wasBound = bound
        reconcile()
        if (wasBound) onLost()
    }

    private fun reconcile() {
        val should = wanted && !expired && !dead
        if (should && !bound) {
            bound = bind()
            if (!bound) {
                dead = true
                onLost()
            }
        } else if (!should && bound) {
            bound = false
            connected = false
            unbind()
        }
    }
}

// Action.SCAN_IN_TUNNEL_HOST to every RUNNING tunnel service (amendment A-1): through the activity's binding when the
// activity is connected to that service, otherwise through a short-lived binding without BIND_AUTO_CREATE
// (TransientInTunnelDelivery), which never creates a service that is not running. Returns false only when no
// tunnel service is running and the activity is not connected to one: then the flag rides on the next bind / CONNECT.
// Every delivery's acknowledgement (SCAN_HOST_STATE with in_tunnel) comes back to its own `ack` and is collected by
// one InTunnelAckRound: C++ gets exactly ONE acknowledgement per deliver(), after every service the wish went to
// answered or its bound passed (integration seam: with the AmneziaWG and the Xray service both running, C++'s mode
// step completed on the FIRST in_tunnel:false - possibly the AmneziaWG service's while the Xray service's in-tunnel
// host was still open). A new deliver() supersedes the round before it (its late answers are dropped).
class InTunnelDelivery(
    // The tunnel service (a key, e.g. its class name) the activity is bound AND connected to; null = none.
    private val activityService: () -> String?,
    // Hands the message to the activity's bound messenger, the answer going to `ack`; false = not handed.
    private val sendViaActivity: (on: Boolean, ack: (state: String) -> Unit) -> Boolean,
    // The tunnel services whose process runs a started service now.
    private val runningServices: () -> List<String>,
    // Starts one short-lived delivery to `service`: its answer goes to `ack`; `gone` = it ended without one.
    private val transient: (service: String, on: Boolean, ack: (state: String) -> Unit, gone: () -> Unit) -> Unit,
    private val schedule: ScanScheduler,
    // The one aggregated acknowledgement (InTunnelAck.aggregate) to C++.
    private val forward: (state: String) -> Unit,
) {
    private var round: InTunnelAckRound? = null

    // A round collects the acknowledgements now: tunnel-service states that pass meanwhile must not look like one.
    val roundOpen: Boolean
        @Synchronized get() = round?.isDone == false

    @Synchronized
    fun deliver(on: Boolean): Boolean {
        round?.cancel()
        round = null
        val viaActivity = activityService()
        val running = runningServices().distinct()
        val targets = (listOfNotNull(viaActivity) + running).distinct()
        if (targets.isEmpty()) return false
        // Registered before anything is sent: an answer may arrive on another thread before deliver() returns.
        val r = InTunnelAckRound(on, targets, schedule, forward)
        round = r
        r.start()
        val handed = viaActivity != null && sendViaActivity(on) { state -> r.onAck(viaActivity, state) }
        var delivered = handed
        for (service in running) {
            if (handed && service == viaActivity) continue
            transient(service, on, { state -> r.onAck(service, state) }, { r.onGone(service) })
            delivered = true
        }
        if (viaActivity != null && !handed && viaActivity !in running) r.onGone(viaActivity)
        if (!delivered) {
            r.cancel()
            round = null
        }
        return delivered
    }
}

// The one acknowledgement of a SCAN_IN_TUNNEL_HOST round for C++ (AndroidScanModeSwitch: its step completes on
// in_tunnel:false for "off", on any acknowledgement for "on"; an in_tunnel:true acknowledgement also clears C++'s
// owed "on"). Fail closed:
//  - "off": in_tunnel is true while ANY service still reports the host open, did not answer, or answered without
//    the key - so C++ never binds :tribeScan beside an in-tunnel host that may still run (its 6 s bound then fails
//    the step closed);
//  - "on": in_tunnel is true only when a service reports the host open (an unanswered one is not proof, so C++ keeps
//    the "on" owed and sends it again at the next bind).
// The acknowledgement carried is the one reporting the host open if any (its open / gen are the in-tunnel host's),
// else the first one, with in_tunnel replaced. null = nobody answered: nothing is forwarded (C++'s bound fails it).
object InTunnelAck {
    const val KEY = "in_tunnel"

    fun aggregate(on: Boolean, acked: List<String>, unanswered: Int): String? {
        val parsed = acked.mapNotNull { s -> runCatching { org.json.JSONObject(s) }.getOrNull() }
        if (parsed.isEmpty()) return null
        val reported = parsed.map { o -> if (o.has(KEY)) o.optBoolean(KEY, true) else null }
        val anyOpen = reported.any { it == true }
        val inTunnel = if (on) anyOpen else anyOpen || unanswered > 0 || reported.any { it == null } || parsed.size < acked.size
        val carrier = parsed[reported.indexOfFirst { it == true }.takeIf { it >= 0 } ?: 0]
        carrier.put(KEY, inTunnel)
        return carrier.toString()
    }

    // A tunnel service's own SCAN_HOST_STATE on its way to C++ through the activity (a change of its in-tunnel host,
    // the answer to the activity's re-send at bind): while a round is open it goes without in_tunnel, so the round's
    // one acknowledgement is the only one C++ sees; its open / gen still pass. Otherwise unchanged.
    fun passing(state: String, roundOpen: Boolean): String {
        if (!roundOpen) return state
        val o = runCatching { org.json.JSONObject(state) }.getOrNull() ?: return state
        if (!o.has(KEY)) return state
        o.remove(KEY)
        return o.toString()
    }
}

// One round of acknowledgements: every target answers once (onAck), is gone (onGone: its short-lived delivery ended
// without an answer), or is counted unanswered when ROUND_TIMEOUT_MS passes - inside C++'s 6 s bound of the step
// (AndroidScanModeSwitch kAndroidScanModeAckMs = 6000) together with the JNI hop. Then ONE aggregated
// acknowledgement goes to `forward` (none when nobody answered). cancel() = superseded: nothing is forwarded.
class InTunnelAckRound(
    private val on: Boolean,
    targets: Collection<String>,
    private val schedule: ScanScheduler,
    private val forward: (state: String) -> Unit,
) {
    companion object {
        const val ROUND_TIMEOUT_MS = 5000L
    }

    private val waiting = LinkedHashSet(targets)
    private val acked = ArrayList<String>()
    private var unanswered = 0
    private var done = false
    private var timer: ScanCancellable? = null

    val isDone: Boolean
        @Synchronized get() = done

    @Synchronized
    fun start() {
        if (done) return
        if (waiting.isEmpty()) finishLocked() else timer = schedule(ROUND_TIMEOUT_MS) { expire() }
    }

    // `state` = the SCAN_HOST_STATE answer of `target`; a second answer, or one of a target not in the round, is dropped.
    @Synchronized
    fun onAck(target: String, state: String) {
        if (done || !waiting.remove(target)) return
        acked += state
        if (waiting.isEmpty()) finishLocked()
    }

    @Synchronized
    fun onGone(target: String) {
        if (done || !waiting.remove(target)) return
        unanswered++
        if (waiting.isEmpty()) finishLocked()
    }

    @Synchronized
    fun cancel() {
        done = true
        timer?.cancel()
        timer = null
    }

    @Synchronized
    private fun expire() {
        if (done) return
        unanswered += waiting.size
        waiting.clear()
        finishLocked()
    }

    private fun finishLocked() {
        done = true
        timer?.cancel()
        timer = null
        InTunnelAck.aggregate(on, acked, unanswered)?.let(forward)
    }
}

// One short-lived delivery: bind without auto-create, send on connect, unbind on the acknowledgement, on a lost
// binding or when a bound expires (the service was not running after all, or it never answered). Unbinds once.
// `done(acknowledged)` runs once when it ends.
class TransientInTunnelDelivery(
    private val bindNoCreate: () -> Boolean,
    private val send: () -> Boolean,
    private val unbind: () -> Unit,
    private val schedule: ScanScheduler,
    private val done: (acknowledged: Boolean) -> Unit = {},
) {
    companion object {
        const val CONNECT_TIMEOUT_MS = 2000L
        const val ACK_TIMEOUT_MS = 3000L
    }

    private var bound = false
    private var finished = false
    private var timer: ScanCancellable? = null

    val isFinished: Boolean
        @Synchronized get() = finished

    @Synchronized
    fun start() {
        if (finished || bound) return
        bound = bindNoCreate()
        if (!bound) {
            finished = true
            done(false)
            return
        }
        timer = schedule(CONNECT_TIMEOUT_MS) { finish() }
    }

    @Synchronized
    fun onConnected() {
        if (finished) return
        timer?.cancel()
        if (!send()) {
            finishLocked(false)
            return
        }
        timer = schedule(ACK_TIMEOUT_MS) { finish() }
    }

    @Synchronized
    fun onAck() = finishLocked(true)

    @Synchronized
    fun onLost() = finishLocked(false)

    @Synchronized
    private fun finish() = finishLocked(false)

    private fun finishLocked(acknowledged: Boolean) {
        if (finished) return
        finished = true
        timer?.cancel()
        timer = null
        if (bound) {
            bound = false
            unbind()
        }
        done(acknowledged)
    }
}
