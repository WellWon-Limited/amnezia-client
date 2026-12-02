package org.amnezia.vpn

import android.app.Service
import android.content.Intent
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.Process
import java.util.concurrent.ConcurrentHashMap
import kotlin.LazyThreadSafetyMode.NONE
import org.amnezia.vpn.protocol.xray.scan.StandaloneScanHost
import org.amnezia.vpn.util.Log

private const val TAG = "TribeScanService"

// AVPN (Scanner on Android; plan ~/avpn-build/plans/provider-pool/android-scan-process-plan.md v3 §3.2, §3.5; wire
// android-scan-process-wire.md §1): the probe-only process ":tribeScan". A bound service - not exported, no
// foreground type, no VPN permission, never VpnService.prepare() - that hosts StandaloneScanHost: the probe engine
// (libgojni, the only Go runtime of this process) with every probe socket pinned to one physical network.
// Handles REGISTER_CLIENT, UNREGISTER_CLIENT, REQUEST_STATUS and SCAN_MESSAGE only; answers SCAN_HOST_STATE and
// SCAN_REPLY. Lives only while TribeScanServiceClient (app process) binds it: on unbind every scan ends (bounded
// 2 s), the protector and monitors go, the service stops and the process exits. No wakelock, no alarm.
class TribeScanService : Service() {
    companion object {
        const val STOP_ALL_WAIT_MS = 2000L
        private const val EXIT_DELAY_MS = 300L
        private const val UNBIND_REASON = "unbind"

        private val main = Handler(Looper.getMainLooper())

        // The process exit scheduled by the last instance; a new instance in the same process cancels it.
        private var pendingExit: Runnable? = null
    }

    private lateinit var host: StandaloneScanHost
    private val clients = ConcurrentHashMap<Messenger, IpcMessenger>()
    private var stopping = false
    private var hostOpen = false
    private var stopper: Thread? = null

    private val handler: Handler by lazy(NONE) {
        object : Handler(Looper.getMainLooper()) {
            override fun handleMessage(msg: Message) {
                val action = runCatching { msg.extractIpcMessage<Action>() }.getOrNull() ?: return
                when (action) {
                    Action.REGISTER_CLIENT -> {
                        val replyTo = msg.replyTo ?: return
                        val client = IpcMessenger(replyTo, msg.data?.getString(MSG_CLIENT_NAME))
                        clients[replyTo] = client
                        sendState(host.stateJson(), client)
                    }

                    Action.UNREGISTER_CLIENT -> {
                        msg.replyTo?.let { clients.remove(it) }
                    }

                    Action.REQUEST_STATUS -> {
                        val replyTo = msg.replyTo ?: return
                        sendState(host.stateJson(), clients[replyTo] ?: IpcMessenger(replyTo, "ScanStatus"))
                    }

                    Action.SCAN_MESSAGE -> {
                        // The request carries the scan token and candidate configs: never logged.
                        val id = msg.data?.getLong(MSG_SCAN_ID) ?: 0L
                        val request = msg.data?.getString(MSG_SCAN_REQUEST) ?: ""
                        val ownTunnel = msg.data?.getString(MSG_SCAN_OWN_TUNNEL)
                        val replyTo = msg.replyTo?.let { clients[it] ?: IpcMessenger(it, "ScanReply") }
                        host.submit(request, ownTunnel) { answer -> main.post { sendReply(id, answer, replyTo) } }
                    }

                    else -> Log.w(TAG, "Action not handled by the scan process: $action")
                }
            }
        }
    }

    private val messenger: Messenger by lazy(NONE) { Messenger(handler) }

    override fun onCreate() {
        super.onCreate()
        pendingExit?.let { main.removeCallbacks(it) }
        pendingExit = null
        Log.d(TAG, "Create the scan process service")
        StandaloneScanHost.prepareRuntime(this)
        host = StandaloneScanHost(this)
        host.onStateChanged = { state -> main.post { broadcastState(state) } }
    }

    override fun onBind(intent: Intent?): IBinder {
        // A bind right after an unbind (the service not destroyed yet): the shutdown finishes first (bounded), then
        // the host opens again.
        stopping = false
        stopper?.let { runCatching { it.join(STOP_ALL_WAIT_MS) } }
        stopper = null
        openHost()
        return messenger.binder
    }

    override fun onUnbind(intent: Intent?): Boolean {
        Log.d(TAG, "Scan process unbound: stop-all, then exit")
        stopping = true
        clients.clear()
        hostOpen = false
        val shutdown = Thread({ runCatching { host.shutdown(UNBIND_REASON) } }, "tribe-scan-stop").apply { isDaemon = true }
        stopper = shutdown
        shutdown.start()
        // Bounded: the stop-all waits at most STOP_ALL_WAIT_MS; the service stops (and the process exits) whatever
        // the engine answered.
        Thread({
            runCatching { shutdown.join(STOP_ALL_WAIT_MS) }
            main.post { if (stopping) stopSelf() }
        }, "tribe-scan-stop-wait").apply { isDaemon = true }.start()
        return false
    }

    override fun onDestroy() {
        Log.d(TAG, "Destroy the scan process service")
        if (hostOpen) runCatching { host.shutdown(UNBIND_REASON) }
        hostOpen = false
        val exit = Runnable { Process.killProcess(Process.myPid()) }
        pendingExit = exit
        main.postDelayed(exit, EXIT_DELAY_MS)
        super.onDestroy()
    }

    private fun openHost() {
        if (hostOpen) return
        host.open()
        hostOpen = true
    }

    private fun sendState(state: String, to: IpcMessenger) {
        to.send {
            ServiceEvent.SCAN_HOST_STATE.packToMessage { putString(MSG_SCAN_STATE, state) }
        }
    }

    private fun broadcastState(state: String) {
        if (stopping) return
        clients.values.forEach { sendState(state, it) }
    }

    private fun sendReply(id: Long, reply: String, to: IpcMessenger?) {
        val message = {
            ServiceEvent.SCAN_REPLY.packToMessage {
                putLong(MSG_SCAN_ID, id)
                putString(MSG_SCAN_REPLY, reply)
            }
        }
        if (to != null) to.send(message) else clients.send(message)
    }
}
