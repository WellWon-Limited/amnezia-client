package org.amnezia.vpn.util.net

import android.content.Context
import android.net.ConnectivityManager
import android.net.ConnectivityManager.NetworkCallback
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET
import android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.Looper
import androidx.core.content.getSystemService
import kotlin.LazyThreadSafetyMode.NONE
import kotlinx.coroutines.delay
import org.amnezia.vpn.util.Log

private const val TAG = "NetworkState"

class NetworkState(
    private val context: Context,
    private val onNetworkChange: () -> Unit
) {
    private var currentNetwork: Network? = null
    private var validated: Boolean = false
    private var isListenerBound = false

    private val handler: Handler by lazy(NONE) {
        Handler(context.mainLooper)
    }

    private val connectivityManager: ConnectivityManager by lazy(NONE) {
        context.getSystemService<ConnectivityManager>()!!
    }

    private val networkRequest: NetworkRequest by lazy(NONE) {
        NetworkRequest.Builder()
            .addCapability(NET_CAPABILITY_INTERNET)
            .build()
    }

    private val networkCallback: NetworkCallback by lazy(NONE) {
        object : NetworkCallback() {
            override fun onAvailable(network: Network) {
                Log.v(TAG, "onAvailable: $network")
            }

            override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
                Log.v(TAG, "onCapabilitiesChanged: $network, $networkCapabilities")
                checkNetworkState(network, networkCapabilities)
            }

            private fun checkNetworkState(network: Network, networkCapabilities: NetworkCapabilities) {
                if (currentNetwork == null) {
                    currentNetwork = network
                    validated = networkCapabilities.hasCapability(NET_CAPABILITY_VALIDATED)
                } else {
                    if (currentNetwork != network) {
                        currentNetwork = network
                        validated = false
                    }
                    if (!validated) {
                        validated = networkCapabilities.hasCapability(NET_CAPABILITY_VALIDATED)
                        if (validated) onNetworkChange()
                    }
                }
            }

            override fun onBlockedStatusChanged(network: Network, blocked: Boolean) {
                Log.v(TAG, "onBlockedStatusChanged: $network, $blocked")
            }

            override fun onLost(network: Network) {
                Log.v(TAG, "onLost: $network")
            }
        }
    }

    suspend fun bindNetworkListener() {
        if (isListenerBound) return
        Log.d(TAG, "Bind network listener")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            connectivityManager.registerBestMatchingNetworkCallback(networkRequest, networkCallback, handler)
        } else {
            val numberAttempts = 300
            var attemptCount = 0
            while(true) {
                try {
                    connectivityManager.requestNetwork(networkRequest, networkCallback, handler)
                    break
                } catch (e: SecurityException) {
                    Log.e(TAG, "Failed to bind network listener: $e")
                    // Android 11 bug: https://issuetracker.google.com/issues/175055271
                    if (e.message?.startsWith("Package android does not belong to") == true) {
                        if (++attemptCount > numberAttempts) {
                            throw e
                        }
                        delay(1000)
                        continue
                    } else {
                        throw e
                    }
                }
            }
        }
        isListenerBound = true
    }

    fun unbindNetworkListener() {
        if (!isListenerBound) return
        Log.d(TAG, "Unbind network listener")
        connectivityManager.unregisterNetworkCallback(networkCallback)
        isListenerBound = false
        currentNetwork = null
        validated = false
    }
}


// AVPN (Scanner, lane A3; plan scanner-client-plan.md v2.2 §2.11a): the app process's element of the strict
// network generation tuple (source "app": a random 64-bit epoch per monitor start, a counter bumped when the set of
// UNDERLYING networks changes - the VPN network itself is excluded, NET_CAPABILITY_NOT_VPN) and the physical kind of
// that network (ethernet > wifi > cellular when several are up). Read by C++ through JNI
// (AndroidScanHost::appGeneration -> ScanEngineAdapter::network()). The signature stays in memory, never sent or
// logged. Pure state: ScanAppNetworkState.
//  - Legacy (release 140, the Scanner's process mode off): element(context) starts the monitor on the first read
//    and it lives as long as the process - unchanged.
// AVPN (Scanner on Android; plan android-scan-process-plan.md v3 §3.5, wire android-scan-process-wire.md §1),
// process mode: C++ starts the monitor when the Scanner needs it and stops it when not, and reads it without starting
// it:
//  - start(context): seeded synchronously from getAllNetworks(), so the first element is complete; a new epoch;
//    also follows the default physical network (API 31+ registerBestMatchingNetworkCallback, API 28-30
//    registerDefaultNetworkCallback) for the additive `default_kind`;
//  - stop(): every callback unregistered, the state cleared; after it element(context) auto-starts again (140);
//  - elementIfRunning(): element + `default_kind`, "" when not running (never starts anything).
// JNI: start "(Landroid/content/Context;)V", stop "()V" (or "(Landroid/content/Context;)V"), elementIfRunning
// "()Ljava/lang/String;" (or "(Landroid/content/Context;)Ljava/lang/String;"), element as in 140.
object ScanAppNetwork {
    private val lock = Any()
    private val state = ScanAppNetworkState { java.security.SecureRandom().nextLong() }
    private var cm: ConnectivityManager? = null
    private var callbacks: List<NetworkCallback> = emptyList()
    private var token = 0L // callbacks of an earlier start are ignored

    @JvmStatic
    fun element(context: Context): String {
        startLegacy(context)
        return state.element()
    }

    @JvmStatic
    fun start(context: Context) {
        synchronized(lock) {
            if (state.running && state.explicit) return
            stopLocked()
            val manager = context.applicationContext.getSystemService<ConnectivityManager>() ?: return
            cm = manager
            val my = ++token
            state.begin(explicit = true, seed = seed(manager))
            val registered = ArrayList<NetworkCallback>()
            physicalCallback(my).let { cb ->
                if (register { manager.registerNetworkCallback(physicalRequest(), cb) }) registered += cb
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val cb = object : NetworkCallback() {
                    override fun onAvailable(network: Network) = current(my) { state.setBest(network) }
                    override fun onLost(network: Network) = current(my) { state.setBest(null) }
                }
                if (register { manager.registerBestMatchingNetworkCallback(physicalRequest(), cb, Handler(Looper.getMainLooper())) }) {
                    registered += cb
                }
            } else {
                seedActive(manager)
                val cb = object : NetworkCallback() {
                    override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = current(my) {
                        state.setActive(network, caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN), transportOf(caps))
                    }
                    override fun onLost(network: Network) = current(my) { state.setActive(null, true, null) }
                }
                if (register { manager.registerDefaultNetworkCallback(cb) }) registered += cb
            }
            callbacks = registered
        }
    }

    @JvmStatic
    fun stop() {
        synchronized(lock) { stopLocked() }
    }

    @JvmStatic
    fun stop(@Suppress("UNUSED_PARAMETER") context: Context) = stop()

    @JvmStatic
    fun elementIfRunning(): String = state.elementWithDefault(Build.VERSION.SDK_INT)

    @JvmStatic
    fun elementIfRunning(@Suppress("UNUSED_PARAMETER") context: Context): String = elementIfRunning()

    // Release 140: the first read starts the monitor (no seed), and it lives as long as the process (or until an
    // explicit stop()).
    private fun startLegacy(context: Context) {
        synchronized(lock) {
            if (state.running) return
            val manager = context.applicationContext.getSystemService<ConnectivityManager>() ?: return
            cm = manager
            val my = ++token
            state.begin(explicit = false, seed = null)
            val cb = physicalCallback(my)
            callbacks = if (register { manager.registerNetworkCallback(physicalRequest(), cb) }) listOf(cb) else emptyList()
        }
    }

    private fun stopLocked() {
        token++
        val manager = cm
        callbacks.forEach { cb -> runCatching { manager?.unregisterNetworkCallback(cb) } }
        callbacks = emptyList()
        state.end()
    }

    private fun current(my: Long, block: () -> Unit) {
        synchronized(lock) { if (my == token) block() }
    }

    private fun register(block: () -> Unit): Boolean = runCatching(block)
        .onFailure { Log.w(TAG, "Scan app network monitor not started: ${it.javaClass.simpleName}") }
        .isSuccess

    private fun physicalRequest(): NetworkRequest = NetworkRequest.Builder()
        .addCapability(NET_CAPABILITY_INTERNET)
        .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        .build()

    private fun transportOf(caps: NetworkCapabilities): String = when {
        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
        else -> "other"
    }

    private fun linkOf(lp: android.net.LinkProperties): String =
        (lp.interfaceName ?: "") + "|" + lp.linkAddresses.map { it.toString() }.sorted().joinToString(",")

    private fun physicalCallback(my: Long) = object : NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = current(my) {
            state.update(network) { old ->
                ScanAppNetworkState.Net(transportOf(caps), old?.link ?: "", caps.hasCapability(NET_CAPABILITY_VALIDATED))
            }
        }

        override fun onLinkPropertiesChanged(network: Network, lp: android.net.LinkProperties) = current(my) {
            state.update(network) { old -> ScanAppNetworkState.Net(old?.transport ?: "other", linkOf(lp), old?.validated ?: false) }
        }

        override fun onLost(network: Network) = current(my) { state.remove(network) }
    }

    // The physical networks as they are now (INTERNET + NOT_VPN).
    @Suppress("DEPRECATION")
    private fun seed(manager: ConnectivityManager): Map<Network, ScanAppNetworkState.Net> {
        val out = HashMap<Network, ScanAppNetworkState.Net>()
        for (n in runCatching { manager.allNetworks.toList() }.getOrDefault(emptyList())) {
            val caps = runCatching { manager.getNetworkCapabilities(n) }.getOrNull() ?: continue
            if (!caps.hasCapability(NET_CAPABILITY_INTERNET) ||
                !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) continue
            val lp = runCatching { manager.getLinkProperties(n) }.getOrNull()
            out[n] = ScanAppNetworkState.Net(transportOf(caps), lp?.let(::linkOf) ?: "", caps.hasCapability(NET_CAPABILITY_VALIDATED))
        }
        return out
    }

    private fun seedActive(manager: ConnectivityManager) {
        val n = runCatching { manager.activeNetwork }.getOrNull() ?: return
        val caps = runCatching { manager.getNetworkCapabilities(n) }.getOrNull() ?: return
        state.setActive(n, caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN), transportOf(caps))
    }
}
