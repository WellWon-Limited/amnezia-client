package org.amnezia.vpn.util.net

// AVPN (Scanner on Android; plan ~/avpn-build/plans/provider-pool/android-scan-process-plan.md v3 §3.2, §3.5; wire
// android-scan-process-wire.md §1): the pure state of ScanAppNetwork (NetworkState.kt), JVM-tested
// (ScanAppNetworkStateTest). Keys are the platform's Network objects (any key in the tests).
//  - element(): the app process's generation element, exactly as release 140 wrote it (source "app", a random
//    64-bit epoch per monitor start, a counter bumped when the set of physical networks changes, `kind` = the best
//    of that set, "" before the first network);
//  - elementWithDefault(): the same plus `default_kind`, the kind of the system default PHYSICAL network (the rule of
//    the scan process's ScanNetworkPick: API 31+ the best-matching physical network, API 28-30 the active network if
//    it is not a VPN, else the validated physical networks, ethernet before Wi-Fi before cellular; "unknown" when
//    none);
//  - begin(seed): a monitor start. An explicit start is seeded with the networks as they are now, so the first
//    element is complete; the legacy start of release 140 is not.
class ScanAppNetworkState(private val newEpoch: () -> Long) {
    // transport: "ethernet" | "wifi" | "cellular" | "other"; link: "iface|addresses".
    data class Net(val transport: String, val link: String, val validated: Boolean = false)

    companion object {
        const val API_BEST_MATCHING = 31

        private fun rank(transport: String): Int = when (transport) {
            "ethernet" -> 0
            "wifi" -> 1
            "cellular" -> 2
            else -> 3
        }

        private fun wireKind(transport: String?): String =
            if (transport == "ethernet" || transport == "wifi" || transport == "cellular") transport else "unknown"
    }

    private val networks = HashMap<Any, Net>()
    private var epoch = 0L
    private var counter = 0L
    private var last: String? = null
    private var best: Any? = null
    private var active: Any? = null
    private var activeVpn = true
    private var activeTransport: String? = null

    var running = false
        private set

    // True while the monitor was started by start() (process mode); false for the legacy auto-start.
    var explicit = false
        private set

    @Synchronized
    fun begin(explicit: Boolean, seed: Map<out Any, Net>?) {
        running = true
        this.explicit = explicit
        epoch = newEpoch()
        counter = 0
        networks.clear()
        last = null
        best = null
        active = null
        activeVpn = true
        activeTransport = null
        if (seed != null) {
            networks.putAll(seed)
            last = signatureLocked()
        }
    }

    @Synchronized
    fun end() {
        running = false
        explicit = false
        networks.clear()
        last = null
        best = null
        active = null
        activeTransport = null
    }

    @Synchronized
    fun update(key: Any, change: (Net?) -> Net) {
        if (!running) return
        networks[key] = change(networks[key])
        observeLocked()
    }

    @Synchronized
    fun remove(key: Any) {
        if (!running) return
        if (networks.remove(key) != null) observeLocked()
        if (best == key) best = null
    }

    // API 31+: the network registerBestMatchingNetworkCallback(INTERNET + NOT_VPN) reported (null = lost).
    @Synchronized
    fun setBest(key: Any?) {
        if (running) best = key
    }

    // API 28-30: the default network of this UID (null = none), whether it is a VPN, its transport.
    @Synchronized
    fun setActive(key: Any?, vpn: Boolean, transport: String?) {
        if (!running) return
        active = key
        activeVpn = vpn
        activeTransport = transport
    }

    // {"source":"app","epoch":"<16 hex>","counter":n,"kind":"wifi|cellular|ethernet|"}; "" before the first network.
    @Synchronized
    fun element(): String {
        if (last == null) return ""
        val hex = java.lang.Long.toHexString(epoch).padStart(16, '0')
        return "{\"source\":\"app\",\"epoch\":\"$hex\",\"counter\":$counter,\"kind\":\"${kindLocked()}\"}"
    }

    // element() + "default_kind"; "" when not running or before the first network.
    @Synchronized
    fun elementWithDefault(api: Int): String {
        if (!running) return ""
        val base = element()
        if (base.isEmpty()) return ""
        return base.dropLast(1) + ",\"default_kind\":\"${defaultKindLocked(api)}\"}"
    }

    @Synchronized
    fun defaultKind(api: Int): String = defaultKindLocked(api)

    private fun defaultKindLocked(api: Int): String {
        if (api >= API_BEST_MATCHING) return wireKind(best?.let { networks[it]?.transport })
        val a = active
        if (a != null && !activeVpn) return wireKind(networks[a]?.transport ?: activeTransport)
        val pick = networks.values.filter { it.validated }.minByOrNull { rank(it.transport) }
        return wireKind(pick?.transport)
    }

    private fun observeLocked() {
        val signature = signatureLocked()
        val previous = last
        last = signature
        if (previous != null && previous != signature) counter++
    }

    private fun signatureLocked(): String = networks.values.map { it.transport + "|" + it.link }.sorted().joinToString(";")

    private fun kindLocked(): String {
        val kinds = networks.values.map { it.transport }.toSet()
        return when {
            "ethernet" in kinds -> "ethernet"
            "wifi" in kinds -> "wifi"
            "cellular" in kinds -> "cellular"
            else -> ""
        }
    }
}
