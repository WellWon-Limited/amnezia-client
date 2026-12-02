package org.amnezia.vpn.protocol.xray.scan

// AVPN (Scanner on Android, probe-only process :tribeScan; plan ~/avpn-build/plans/provider-pool/
// android-scan-process-plan.md v3 §3.2, §3.3): the pure decisions of the scan process, JVM-tested
// (ScanNetworkPickTest, ForeignVpnPolicyTest):
//  - which physical network a scan pins (ScanNetworkPick);
//  - whether a VPN that is not Tribe's own applies to this app, or the app is blocked (ForeignVpnPolicy,
//    ScanBlocked) - the scan is refused then, even when a bind would succeed (lead's decision F4).
// API levels (minSdk 28), as the plan's table: registerBestMatchingNetworkCallback 31, NetworkCapabilities
// .getOwnerUid 30, NetworkCallback.onBlockedStatusChanged 29; below them the fallbacks named here. The Android glue
// (StandaloneScanHost) reads only what the device's level offers and hands the facts in; nothing here touches
// Android classes.

// Kind of a physical network (wire `kind` / `default_kind`).
enum class ScanNetKind(val wire: String) {
    ETHERNET("ethernet"), WIFI("wifi"), CELLULAR("cellular"), UNKNOWN("unknown");

    companion object {
        // The pick order among validated networks when the active network is a VPN (API 28-30):
        // ethernet before Wi-Fi before cellular; anything else last.
        fun rank(kind: ScanNetKind): Int = when (kind) {
            ETHERNET -> 0
            WIFI -> 1
            CELLULAR -> 2
            UNKNOWN -> 3
        }

        // From NetworkCapabilities.hasTransport (ethernet wins over Wi-Fi over cellular, as XrayScanHost).
        fun of(ethernet: Boolean, wifi: Boolean, cellular: Boolean): ScanNetKind = when {
            ethernet -> ETHERNET
            wifi -> WIFI
            cellular -> CELLULAR
            else -> UNKNOWN
        }
    }
}

// One network as the process sees it: an opaque id (Network.getNetworkHandle()), its kind, INTERNET, VALIDATED,
// TRANSPORT_VPN.
data class ScanNetFacts(
    val id: Long,
    val kind: ScanNetKind,
    val validated: Boolean,
    val internet: Boolean = true,
    val vpn: Boolean = false,
)

object ScanNetworkPick {
    const val API_BEST_MATCHING = 31

    // The generation signature of the scan process's element (review R3): every physical network ("kind|interface|
    // addresses", any order) AND the network a scan would pin now (its id and kind) - so the best physical network
    // moving (Wi-Fi to cellular while both stay up) is a new generation, i.e. a network change for the app, not only
    // a new `kind` in the state.
    // `pick` = pickPart(): the best network once one is known; an unknown pick (no callback yet, none right now) keeps
    // the last known one, so only a move between two known networks counts.
    fun generationSignature(physical: Collection<String>, pick: String?): String =
        physical.sorted().joinToString(";") + "|pick=" + (pick ?: "-")

    fun pickPart(previous: String?, best: ScanPin?): String? = best?.let { "${it.kind.wire}:${it.id}" } ?: previous

    // The physical network a scan pins now; null = none (the host is not available: "connecting" while API 31+
    // waits for the best-matching callback with physical networks up, else "no_network").
    //  - API 31+: the network registerBestMatchingNetworkCallback(INTERNET + NOT_VPN) reported last
    //    (`bestMatching`, its facts from the same callback); nothing else.
    //  - API 28-30: getActiveNetwork() (`active`) if it is not a VPN; otherwise the validated physical networks,
    //    ethernet before Wi-Fi before cellular (ties: the lower id, so the choice is stable).
    // `physical`: the networks of registerNetworkCallback(INTERNET + NOT_VPN).
    fun pick(api: Int, physical: Collection<ScanNetFacts>, bestMatching: ScanNetFacts?, active: ScanNetFacts?): ScanNetFacts? {
        if (api >= API_BEST_MATCHING) {
            return bestMatching?.takeIf { it.internet && !it.vpn }
        }
        val usable = physical.filter { it.internet && !it.vpn }
        if (active != null && active.internet && !active.vpn) {
            return usable.firstOrNull { it.id == active.id } ?: active
        }
        return usable.filter { it.validated }
            .minWithOrNull(compareBy<ScanNetFacts>({ ScanNetKind.rank(it.kind) }, { it.id }))
    }

    // The kind of the system default PHYSICAL network (ScanAppNetwork `default_kind`): the same rule as pick().
    fun defaultKind(api: Int, physical: Collection<ScanNetFacts>, bestMatching: ScanNetFacts?, active: ScanNetFacts?): ScanNetKind =
        pick(api, physical, bestMatching, active)?.kind ?: ScanNetKind.UNKNOWN
}

// The app's own tunnel as the app process sees it (Bundle extra MSG_SCAN_OWN_TUNNEL on every SCAN_MESSAGE).
enum class OwnTunnel(val wire: String) {
    UP("up"), CHANGING("changing"), DOWN("down");

    companion object {
        fun parse(value: String?): OwnTunnel? = entries.firstOrNull { it.wire == value }

        // The value the app process relays to :tribeScan (TribeScanServiceClient.message). C++ sends "changing" also
        // while it does not know the state yet (no connection-state fact since the app started - on a cold start with
        // no tunnel none ever comes). With no tunnel service process at all Tribe has no VPN (its VpnService lives in
        // that process), so the app does know: "down". `tunnelProcess` is asked only for "changing"; null = could not
        // be read: unchanged (fail closed: tunnel_changed, never a guess of "up").
        fun relayed(fromHost: String, tunnelProcess: () -> Boolean?): String =
            if (fromHost == CHANGING.wire && tunnelProcess() == false) DOWN.wire else fromHost
    }
}

// The default network for this app's UID (registerDefaultNetworkCallback / getActiveNetwork).
sealed interface ScanDefaultNet {
    // No default network at all: no VPN can apply.
    object None : ScanDefaultNet

    // A default network whose capabilities could not be read (a race): fail closed, retry.
    object Unreadable : ScanDefaultNet

    // `ownerUid`: NetworkCapabilities.getOwnerUid(), read only on API 30+ (null below; Android reveals the owner
    // only to the owner, so anything else reads as foreign).
    data class Known(val vpn: Boolean, val ownerUid: Int?) : ScanDefaultNet
}

object ForeignVpnPolicy {
    const val VPN_BLOCKED = "vpn_blocked"
    const val TUNNEL_CHANGED = "tunnel_changed"
    const val API_OWNER_UID = 30

    // "" = the scan may run; else the reason (state `reason`, refused start `detail`):
    //  - blocked (another app's lockdown, or EPERM on a bind)             -> vpn_blocked;
    //  - no default network                                                 -> allowed (the pin decides);
    //  - capabilities unreadable                                            -> tunnel_changed (retry);
    //  - the default network is not a VPN (no VPN, or a per-app VPN that excludes Tribe) -> allowed;
    //  - it is a VPN, API 30+: owner UID == this app's UID -> Tribe's own tunnel, allowed; anything else ->
    //    vpn_blocked (a bypassable VPN or a per-app VPN that includes Tribe is refused even when a bind would work);
    //  - it is a VPN, API 28-29 (no owner UID): the app's own-tunnel state: up -> allowed, changing ->
    //    tunnel_changed, down -> vpn_blocked; not known -> tunnel_changed.
    fun verdict(api: Int, default: ScanDefaultNet, myUid: Int, ownTunnel: OwnTunnel?, blocked: Boolean): String {
        if (blocked) return VPN_BLOCKED
        return when (default) {
            ScanDefaultNet.None -> ""
            ScanDefaultNet.Unreadable -> TUNNEL_CHANGED
            is ScanDefaultNet.Known -> when {
                !default.vpn -> ""
                api >= API_OWNER_UID -> if (default.ownerUid != null && default.ownerUid == myUid) "" else VPN_BLOCKED
                else -> when (ownTunnel) {
                    OwnTunnel.UP -> ""
                    OwnTunnel.CHANGING -> TUNNEL_CHANGED
                    OwnTunnel.DOWN -> VPN_BLOCKED
                    null -> TUNNEL_CHANGED
                }
            }
        }
    }

    // API 28-29 cannot see the owner: a short window where the app still says "up" after another VPN replaced
    // Tribe's. Any change of the default network during a scan therefore stops it there; the next start
    // re-evaluates with fresh state. API 30+ stops only on a verdict other than "".
    fun defaultChangeStopsScan(api: Int): Boolean = api < API_OWNER_UID
}

object ScanBlocked {
    const val API_BLOCKED_CALLBACK = 29

    // Whether the app counts as blocked (another app's lockdown while its VPN is down):
    //  - API 29+: onBlockedStatusChanged(network, true) for the default or the pinned network (`callbackBlocked`);
    //  - API 28: getActiveNetworkInfo().getDetailedState() == BLOCKED (`detailedStateBlocked`);
    //  - any level: a probe socket's bindSocket failed with EPERM since the last network event (`bindEperm`).
    fun isBlocked(api: Int, callbackBlocked: Boolean, detailedStateBlocked: Boolean, bindEperm: Boolean): Boolean =
        bindEperm || if (api >= API_BLOCKED_CALLBACK) callbackBlocked else detailedStateBlocked
}
