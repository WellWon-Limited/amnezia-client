package org.amnezia.vpn.protocol.wireguard

import android.content.Context
import android.net.ConnectivityManager
import android.net.ConnectivityManager.NetworkCallback
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET
import android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN
import android.net.NetworkCapabilities.TRANSPORT_VPN
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import org.amnezia.vpn.util.Log

private const val TAG = "AwgUplinkWatch"

// AVPN (Android userspace RU split for AmneziaWG, CONNECT-INVARIANTS §28-A; reviews of PR #28 F4, final Astra F4/R2,
// Neon F5): the physical default network of a session's split from its start until the service's own listener has taken
// over. The service binds NetworkState only at CONNECTED and takes the network of that moment as its baseline, so a
// Wi-Fi -> cellular handoff while AmneziaWG is still connecting was never told. Seeded with the physical default network
// before the VPN interface exists; INTERNET and not a VPN, like NetworkState's request. Every change (validated or not)
// and the loss of the current network count; the decision - and the one-reset-per-change rule shared with the service's
// reconnect - is AwgDirectSplit.UplinkGate (unit tested). Callbacks run on the watch's own thread, never the main looper,
// and a callback queued after stop() does nothing.
internal class AwgUplinkWatch(context: Context, private val onChange: () -> Unit) {
    private val cm: ConnectivityManager? = context.applicationContext.getSystemService(ConnectivityManager::class.java)
    private val gate = AwgDirectSplit.UplinkGate()
    private var thread: HandlerThread? = null
    private var callback: NetworkCallback? = null
    private var stopped = false

    @Synchronized
    fun start() {
        if (stopped) return // stopped before it started: never register
        val cm = cm ?: return
        runCatching {
            cm.activeNetwork?.let { n ->
                val caps = cm.getNetworkCapabilities(n)
                if (caps != null && !caps.hasTransport(TRANSPORT_VPN)) gate.seed(n.networkHandle)
            }
        }
        val cb = object : NetworkCallback() {
            override fun onAvailable(network: Network) {
                if (gate.onNetwork(network.networkHandle)) onChange()
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (caps.hasTransport(TRANSPORT_VPN)) return
                if (gate.onNetwork(network.networkHandle)) onChange()
            }

            override fun onLost(network: Network) {
                if (gate.onLost(network.networkHandle)) onChange()
            }
        }
        val request = NetworkRequest.Builder()
            .addCapability(NET_CAPABILITY_INTERNET)
            .addCapability(NET_CAPABILITY_NOT_VPN)
            .build()
        val t = HandlerThread("awg-uplink-watch").also { it.start() }
        val handler = Handler(t.looper)
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                cm.registerBestMatchingNetworkCallback(request, cb, handler)
            } else {
                cm.requestNetwork(request, cb, handler)
            }
            callback = cb
            thread = t
        }.onFailure {
            t.quitSafely()
            Log.w(TAG, "uplink watch not started: ${it.javaClass.simpleName}")
        }
    }

    /** The service's reconnect starts swapping the TUN: a change seen meanwhile is left to it. */
    fun beginSwap() = gate.beginSwap()

    /** The new TUN is attached: true = the reconnect resets (once) for a change nobody has reset for yet. */
    fun endSwap(): Boolean = gate.endSwap()

    @Synchronized
    fun stop() {
        stopped = true
        gate.close()
        callback?.let { cb -> runCatching { cm?.unregisterNetworkCallback(cb) } }
        callback = null
        thread?.quitSafely()
        thread = null
    }
}
