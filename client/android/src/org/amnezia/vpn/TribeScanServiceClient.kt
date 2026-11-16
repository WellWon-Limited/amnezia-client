package org.amnezia.vpn

import android.app.ActivityManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import org.amnezia.vpn.protocol.xray.scan.InTunnelAck
import org.amnezia.vpn.protocol.xray.scan.InTunnelDelivery
import org.amnezia.vpn.protocol.xray.scan.OwnTunnel
import org.amnezia.vpn.protocol.xray.scan.ScanCancellable
import org.amnezia.vpn.protocol.xray.scan.ScanNetElement
import org.amnezia.vpn.protocol.xray.scan.ScanScheduler
import org.amnezia.vpn.protocol.xray.scan.ScanServiceBinding
import org.amnezia.vpn.protocol.xray.scan.TransientInTunnelDelivery
import org.amnezia.vpn.qt.QtAndroidController
import org.amnezia.vpn.util.Log
import org.json.JSONObject

private const val TAG = "TribeScanServiceClient"

// AVPN (Scanner on Android; plan ~/avpn-build/plans/provider-pool/android-scan-process-plan.md v3 §3.5, §3.6 and
// amendment A-1; wire android-scan-process-wire.md §2): the app process's side of the probe-only process
// :tribeScan, called statically from C++ (AndroidScanHost) over JNI. The JNI methods are exactly the wire's:
//   message(int id, String requestJson, String ownTunnel): boolean   "(ILjava/lang/String;Ljava/lang/String;)Z"
//   setWanted(boolean): void                                          "(Z)V"
//   setForeground(boolean): void                                      "(Z)V"
//   scanInTunnelHost(boolean on): boolean                             "(Z)Z"
// Replies and states go back through the existing natives QtAndroidController.onScanReply / onScanHostState (C++
// tells the two hosts apart by gen.source). Binds through the application context only while wanted
// (ScanServiceBinding: 5 s backstop after the activity stops, no automatic rebind after the process died).
// scanInTunnelHost reaches every RUNNING tunnel service: through the activity's binding when it is connected,
// otherwise through a short-lived binding without BIND_AUTO_CREATE (InTunnelDelivery, TransientInTunnelDelivery).
// This object never touches the probe engine: the app process loads no Go runtime of the Scanner. Requests carry the
// scan token and candidate configs: never logged.
object TribeScanServiceClient {
    private const val CLIENT_NAME = "ScanClient"
    // A short-lived binding to a tunnel service: no BIND_AUTO_CREATE, so a service that is not running is never
    // created (amendment A-1).
    private const val TRANSIENT_BIND_FLAGS = 0

    // The activity's binding to its tunnel service (AmneziaActivity).
    interface TunnelChannel {
        // The tunnel service class the activity is bound AND connected to; null = none.
        fun connectedService(): Class<*>?

        // Hands Action.SCAN_IN_TUNNEL_HOST to that service, its answer going to `replyTo`; false = not handed.
        fun sendInTunnelHost(on: Boolean, replyTo: Messenger): Boolean
    }

    private val main = Handler(Looper.getMainLooper())

    @Volatile
    private var app: Context? = null

    @Volatile
    private var channel: TunnelChannel? = null

    @Volatile
    private var serviceMessenger: Messenger? = null

    // The last generation element :tribeScan announced (for the "host lost" state).
    @Volatile
    private var lastGen: String? = null

    // The in-tunnel host wish of this app process (null = never set: nothing is sent, release 140). The activity
    // sends it at every onServiceConnected and puts it on CONNECT and the start intent.
    @Volatile
    var inTunnelWish: Boolean? = null
        private set

    private val scheduler: ScanScheduler = { delayMs, task ->
        val r = Runnable { task() }
        main.postDelayed(r, delayMs)
        ScanCancellable { main.removeCallbacks(r) }
    }

    private val replyMessenger: Messenger by lazy {
        Messenger(object : Handler(Looper.getMainLooper()) {
            override fun handleMessage(msg: Message) = forwardEvent(msg)
        })
    }

    private val connection: ServiceConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            val m = service?.let { Messenger(it) }
            if (m == null) {
                binding.onDied()
                return
            }
            serviceMessenger = m
            binding.onConnected()
            runCatching {
                m.send(Action.REGISTER_CLIENT.packToMessage { putString(MSG_CLIENT_NAME, CLIENT_NAME) }.apply { replyTo = replyMessenger })
            }.onFailure { Log.w(TAG, "Scan process register failed: ${it.javaClass.simpleName}") }
        }

        override fun onServiceDisconnected(name: ComponentName?) = lost("disconnected")

        override fun onBindingDied(name: ComponentName?) = lost("binding died")

        override fun onNullBinding(name: ComponentName?) = lost("null binding")

        private fun lost(why: String) {
            Log.w(TAG, "Scan process lost ($why): no automatic rebind")
            serviceMessenger = null
            binding.onDied()
        }
    }

    private val binding: ScanServiceBinding = ScanServiceBinding(
        bind = bind@{
            val c = app ?: return@bind false
            runCatching { c.bindService(Intent(c, TribeScanService::class.java), connection, Context.BIND_AUTO_CREATE) }
                .onFailure { Log.w(TAG, "Scan process bind failed: ${it.javaClass.simpleName}") }
                .getOrDefault(false)
        },
        unbind = {
            serviceMessenger?.let { m ->
                runCatching { m.send(Action.UNREGISTER_CLIENT.packToMessage().apply { replyTo = replyMessenger }) }
            }
            serviceMessenger = null
            app?.let { c -> runCatching { c.unbindService(connection) } }
        },
        schedule = scheduler,
        onLost = { forwardState(lostState()) },
    )

    // One aggregated acknowledgement per scanInTunnelHost call (InTunnelAckRound): each service's answer comes to its
    // own messenger, never straight to C++.
    private val delivery: InTunnelDelivery = InTunnelDelivery(
        activityService = { channel?.connectedService()?.name },
        sendViaActivity = { on, ack -> channel?.sendInTunnelHost(on, ackMessenger(ack)) == true },
        runningServices = ::runningTunnelServices,
        transient = { service, on, ack, gone -> main.post { startTransient(service, on, ack, gone) } },
        schedule = scheduler,
        forward = ::forwardState,
    )

    // AmneziaActivity.onCreate / onDestroy (Kotlin only, not JNI).
    fun attach(context: Context, tunnelChannel: TunnelChannel) {
        app = context.applicationContext
        channel = tunnelChannel
    }

    fun detach(tunnelChannel: TunnelChannel) {
        if (channel === tunnelChannel) channel = null
    }

    // ---- JNI (wire §2) ------------------------------------------------------------------------------------------

    // Relays one host message to the scan process with the app's own-tunnel state ("up" | "changing" | "down");
    // false = not bound / not connected (C++ answers no_host itself).
    @JvmStatic
    fun message(id: Int, requestJson: String, ownTunnel: String): Boolean {
        if (!binding.isConnected) return false
        val m = serviceMessenger ?: return false
        val msg = Action.SCAN_MESSAGE.packToMessage {
            putLong(MSG_SCAN_ID, id.toLong())
            putString(MSG_SCAN_REQUEST, requestJson)
            putString(MSG_SCAN_OWN_TUNNEL, OwnTunnel.relayed(ownTunnel, ::tunnelProcessExists))
        }.apply { replyTo = replyMessenger }
        return runCatching { m.send(msg) }.isSuccess
    }

    // Binds (true) or unbinds (false) the scan process; a repeated value does nothing.
    @JvmStatic
    fun setWanted(wanted: Boolean) = binding.setWanted(wanted)

    // The activity's onStart (true) / onStop (false): 5 s after false the scan process is unbound whatever C++ wants.
    @JvmStatic
    fun setForeground(foreground: Boolean) = binding.setForeground(foreground)

    // Action.SCAN_IN_TUNNEL_HOST to every running tunnel service; ONE acknowledgement (SCAN_HOST_STATE with in_tunnel,
    // aggregated over the services, InTunnelAck) comes through onScanHostState after all answered or within 5 s. false
    // = no tunnel service is running: the wish rides on the next bind / CONNECT.
    @JvmStatic
    fun scanInTunnelHost(on: Boolean): Boolean {
        inTunnelWish = on
        return runCatching { delivery.deliver(on) }
            .onFailure { Log.w(TAG, "In-tunnel host delivery failed: ${it.javaClass.simpleName}") }
            .getOrDefault(false)
    }

    // AmneziaActivity: a tunnel service's SCAN_HOST_STATE on its way to C++ (Kotlin only, not JNI). While an in-tunnel
    // round collects acknowledgements it passes without in_tunnel (InTunnelAck.passing).
    fun tunnelServiceState(state: String): String = InTunnelAck.passing(state, delivery.roundOpen)

    // ---- internals ----------------------------------------------------------------------------------------------

    // The reply-to of one SCAN_IN_TUNNEL_HOST: its SCAN_HOST_STATE answer goes to `ack` (the round), not to C++.
    private fun ackMessenger(ack: (String) -> Unit): Messenger = Messenger(object : Handler(Looper.getMainLooper()) {
        override fun handleMessage(msg: Message) {
            val event = runCatching { msg.extractIpcMessage<ServiceEvent>() }.getOrNull() ?: return
            if (event != ServiceEvent.SCAN_HOST_STATE) return
            msg.data?.getString(MSG_SCAN_STATE)?.let(ack)
        }
    })

    private fun forwardEvent(msg: Message) {
        val event = runCatching { msg.extractIpcMessage<ServiceEvent>() }.getOrNull() ?: return
        when (event) {
            ServiceEvent.SCAN_REPLY -> msg.data?.let { d ->
                val reply = d.getString(MSG_SCAN_REPLY) ?: return
                val id = d.getLong(MSG_SCAN_ID)
                runCatching { QtAndroidController.onScanReply(id, reply) }
            }

            ServiceEvent.SCAN_HOST_STATE -> msg.data?.getString(MSG_SCAN_STATE)?.let { state ->
                rememberGen(state)
                forwardState(state)
            }

            else -> Unit
        }
    }

    // On the main thread; the natives are optional (an older C++ simply gets nothing).
    private fun forwardState(state: String) {
        main.post { runCatching { QtAndroidController.onScanHostState(state) } }
    }

    private fun rememberGen(state: String) {
        val gen = runCatching { JSONObject(state).optJSONObject("gen") }.getOrNull() ?: return
        if (gen.optString("source") == ScanNetElement.SCAN_SERVICE_SOURCE) lastGen = gen.toString()
    }

    // :tribeScan went away without C++ asking (died, refused, backstop): the host is closed.
    private fun lostState(): String {
        val gen = lastGen
            ?: "{\"source\":\"${ScanNetElement.SCAN_SERVICE_SOURCE}\",\"epoch\":\"0000000000000000\",\"counter\":0}"
        return "{\"open\":false,\"gen\":$gen,\"kind\":\"unknown\",\"reason\":\"scan_process\"}"
    }

    // Whether any tunnel service process exists (any state): none = Tribe has no VPN (OwnTunnel.relayed); null =
    // unreadable.
    private fun tunnelProcessExists(): Boolean? {
        val c = app ?: return null
        val names = VpnProto.entries.map { "${c.packageName}:${it.processName.substringAfter(':')}" }.toSet()
        return runCatching {
            c.getSystemService(ActivityManager::class.java)?.runningAppProcesses.orEmpty().any { it.processName in names }
        }.getOrNull()
    }

    // The tunnel services whose process runs a started service now (AmneziaVpnService.isRunning: foreground service).
    private fun runningTunnelServices(): List<String> {
        val c = app ?: return emptyList()
        return VpnProto.entries.distinctBy { it.serviceClass }
            .filter { runCatching { AmneziaVpnService.isRunning(c, it.processName) }.getOrDefault(false) }
            .map { it.serviceClass.name }
    }

    // One short-lived delivery on the main thread: bind without auto-create, send, unbind on the acknowledgement or
    // when a bound expires. The acknowledgement goes to the round (`onAck`); an end without one to `gone`.
    private fun startTransient(serviceClassName: String, on: Boolean, onAck: (String) -> Unit, gone: () -> Unit) {
        val c = app ?: return gone()
        val cls = VpnProto.entries.firstOrNull { it.serviceClass.name == serviceClassName }?.serviceClass ?: return gone()
        var remote: Messenger? = null
        lateinit var session: TransientInTunnelDelivery
        val ack = ackMessenger { state ->
            onAck(state)
            session.onAck()
        }
        val conn = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                remote = service?.let { Messenger(it) }
                session.onConnected()
            }

            override fun onServiceDisconnected(name: ComponentName?) = session.onLost()

            override fun onBindingDied(name: ComponentName?) = session.onLost()

            override fun onNullBinding(name: ComponentName?) = session.onLost()
        }
        session = TransientInTunnelDelivery(
            bindNoCreate = {
                runCatching { c.bindService(Intent(c, cls), conn, TRANSIENT_BIND_FLAGS) }.getOrDefault(false)
            },
            send = send@{
                val r = remote ?: return@send false
                runCatching {
                    r.send(Action.SCAN_IN_TUNNEL_HOST.packToMessage { putBoolean(MSG_SCAN_IN_TUNNEL_HOST, on) }.apply { replyTo = ack })
                }.isSuccess
            },
            unbind = { runCatching { c.unbindService(conn) } },
            schedule = scheduler,
            done = { acknowledged -> if (!acknowledged) gone() },
        )
        session.start()
    }
}
