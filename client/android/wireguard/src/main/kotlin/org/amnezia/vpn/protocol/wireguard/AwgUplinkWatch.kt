package org.amnezia.vpn.protocol.wireguard

import android.content.Context
import android.net.ConnectivityManager
import android.net.ConnectivityManager.NetworkCallback
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET
import android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN
import android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED
import android.net.NetworkCapabilities.TRANSPORT_VPN
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.Looper
import org.amnezia.vpn.util.Log

private const val TAG = "AwgUplinkWatch"

// AVPN (Android userspace RU split for AmneziaWG, CONNECT-INVARIANTS §28-A; follow-up review of PR #28, F4): the physical
// uplink of a session's split from its start until the service's own listener has taken over. The service binds
// NetworkState only at CONNECTED and takes the network of that moment as its baseline, so a Wi-Fi -> cellular handoff
// while AmneziaWG is still connecting was never told - direct flows opened meanwhile stayed on the old network. Seeded
// with the physical default network before the VPN interface exists; the same request as NetworkState (INTERNET, not a
// VPN). The decision is AwgDirectSplit.UplinkTracker (unit tested); this class only registers and unregisters.
internal class AwgUplinkWatch(context: Context, private val onChange: () -> Unit) {
    private val cm: ConnectivityManager? = context.applicationContext.getSystemService(ConnectivityManager::class.java)
    private val tracker = AwgDirectSplit.UplinkTracker()
    private var callback: NetworkCallback? = null

    fun start() {
        val cm = cm ?: return
        runCatching {
            cm.activeNetwork?.let { n ->
                val caps = cm.getNetworkCapabilities(n)
                if (caps != null && !caps.hasTransport(TRANSPORT_VPN)) tracker.seed(n.networkHandle)
            }
        }
        val cb = object : NetworkCallback() {
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (caps.hasTransport(TRANSPORT_VPN)) return
                if (tracker.observe(network.networkHandle, caps.hasCapability(NET_CAPABILITY_VALIDATED))) onChange()
            }
        }
        val request = NetworkRequest.Builder()
            .addCapability(NET_CAPABILITY_INTERNET)
            .addCapability(NET_CAPABILITY_NOT_VPN)
            .build()
        val handler = Handler(Looper.getMainLooper())
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                cm.registerBestMatchingNetworkCallback(request, cb, handler)
            } else {
                cm.requestNetwork(request, cb, handler)
            }
            callback = cb
        }.onFailure { Log.w(TAG, "uplink watch not started: ${it.javaClass.simpleName}") }
    }

    fun stop() {
        val cb = callback ?: return
        callback = null
        runCatching { cm?.unregisterNetworkCallback(cb) }
    }
}
