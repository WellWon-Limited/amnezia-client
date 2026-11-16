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
//    which the client unbinds whatever C++ wants; setForeground(true) cancels it and binds again if still wanted;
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
// The acknowledgement (SCAN_HOST_STATE with in_tunnel) reaches C++ through onScanHostState either way.
class InTunnelDelivery(
    // The tunnel service (a key, e.g. its class name) the activity is bound AND connected to; null = none.
    private val activityService: () -> String?,
    // Hands the message to the activity's bound messenger; false = not handed.
    private val sendViaActivity: (on: Boolean) -> Boolean,
    // The tunnel services whose process runs a started service now.
    private val runningServices: () -> List<String>,
    // Starts one short-lived delivery to `service`.
    private val transient: (service: String, on: Boolean) -> Unit,
) {
    fun deliver(on: Boolean): Boolean {
        val viaActivity = activityService()
        val handed = viaActivity != null && sendViaActivity(on)
        var delivered = handed
        for (service in runningServices().distinct()) {
            if (handed && service == viaActivity) continue
            transient(service, on)
            delivered = true
        }
        return delivered
    }
}

// One short-lived delivery: bind without auto-create, send on connect, unbind on the acknowledgement, on a lost
// binding or when a bound expires (the service was not running after all, or it never answered). Unbinds once.
class TransientInTunnelDelivery(
    private val bindNoCreate: () -> Boolean,
    private val send: () -> Boolean,
    private val unbind: () -> Unit,
    private val schedule: ScanScheduler,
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
            return
        }
        timer = schedule(CONNECT_TIMEOUT_MS) { finish() }
    }

    @Synchronized
    fun onConnected() {
        if (finished) return
        timer?.cancel()
        if (!send()) {
            finishLocked()
            return
        }
        timer = schedule(ACK_TIMEOUT_MS) { finish() }
    }

    @Synchronized
    fun onAck() = finishLocked()

    @Synchronized
    fun onLost() = finishLocked()

    @Synchronized
    private fun finish() = finishLocked()

    private fun finishLocked() {
        if (finished) return
        finished = true
        timer?.cancel()
        timer = null
        if (bound) {
            bound = false
            unbind()
        }
    }
}
