#pragma once
// AVPN (F8, reliability audit 12.12.2026): which Windows events are a network change or a wake for the app's wake probe
// (AvpnEngineQml::daemonWakeEvent: probe the tunnel, restart it only if it is dead).
//
// Before: the service's WindowsNetworkWatcher reported a network change only when Wi-Fi associated with a new BSSID,
// and a wake only on PBT_APMRESUMESUSPEND (a resume with user input). Plugging or unplugging a cable, a USB/LTE modem,
// a switch between Ethernet and Wi-Fi, an automatic resume (PBT_APMRESUMEAUTOMATIC with no input yet) were invisible:
// the tunnel stayed on a dead path until something else happened.
// With the server switch network_watch_windows on (passed to the service with the session: "tribeNetworkWatch"):
//  - route rule: the PHYSICAL default route is the IPv4 0.0.0.0/0 route with the lowest metric whose interface is not
//    our tunnel and not virtual (Wintun, other tunnels, loopback) - our own adapter coming up or going down never moves
//    it. A new interface or next hop of that route is a network change; so is its return after a time with none
//    (the tunnel may have died meanwhile; the probe decides). The first reading only sets the baseline.
//  - power rule: as upstream Amnezia (origin/fix/windows-connection-stability f581ab8e6): a resume counts after a
//    suspend that was seen, whichever resume message comes first; the second message of the same resume is a duplicate.
//    A PBT_APMRESUMESUSPEND without a seen suspend still wakes (the behaviour before).
// Switch off: the BSSID rule and PBT_APMRESUMESUSPEND only, as before.
// [header-only, QtCore; tests: client/core/serviceEngine/tests/windows_recovery_check.cpp]
#include <QList>
#include <QString>
#include <QtGlobal>

namespace avpn {

// ifdef.h IFTYPE values that are never a physical uplink.
inline constexpr quint32 kIfTypeSoftwareLoopback = 24;
inline constexpr quint32 kIfTypeTunnel = 131;
inline constexpr quint32 kIfTypePropVirtual = 53; // Wintun (our TribeVPN adapter, the tun2socks "tun2" adapter)

struct DefaultRouteRow {
    quint64 luid = 0;
    quint32 ifType = 0;
    quint32 metric = 0;     // route metric + interface metric
    QString nextHop;        // "" = on-link
    bool interfaceUp = true;
};

inline bool routeIfaceVirtual(quint32 ifType)
{
    return ifType == kIfTypeSoftwareLoopback || ifType == kIfTypeTunnel || ifType == kIfTypePropVirtual;
}

// "" = no physical default route (offline or only tunnels).
inline QString physicalDefaultRouteKey(const QList<DefaultRouteRow> &rows, quint64 ownTunnelLuid)
{
    const DefaultRouteRow *best = nullptr;
    for (const DefaultRouteRow &r : rows) {
        if (!r.interfaceUp || routeIfaceVirtual(r.ifType) || (ownTunnelLuid != 0 && r.luid == ownTunnelLuid))
            continue;
        if (!best || r.metric < best->metric || (r.metric == best->metric && r.luid < best->luid))
            best = &r;
    }
    if (!best)
        return QString();
    return QString::number(best->luid, 16) + QLatin1Char('|') + best->nextHop;
}

struct RouteWatchState {
    bool started = false;
    QString lastKey;        // the last non-empty physical route key
    bool lostSince = false; // an empty reading came after lastKey
};

// true = report a network change.
inline bool routeWatchObserve(RouteWatchState &st, const QString &key)
{
    if (!st.started) {
        st.started = true;
        st.lastKey = key;
        st.lostSince = false;
        return false;
    }
    if (key.isEmpty()) {
        if (!st.lastKey.isEmpty())
            st.lostSince = true;
        return false;
    }
    const bool changed = key != st.lastKey || st.lostSince;
    st.lastKey = key;
    st.lostSince = false;
    return changed;
}

// pbt.h
inline constexpr quint32 kPbtApmSuspend = 4;
inline constexpr quint32 kPbtApmResumeSuspend = 7;
inline constexpr quint32 kPbtApmResumeAutomatic = 18;

struct PowerPairState {
    bool suspended = false;
    bool fired = false; // this suspend's resume was already reported
};

// true = report a wake.
inline bool powerEventWakes(PowerPairState &st, quint32 event, bool pairedRule)
{
    if (!pairedRule)
        return event == kPbtApmResumeSuspend;
    switch (event) {
    case kPbtApmSuspend:
        st.suspended = true;
        st.fired = false;
        return false;
    case kPbtApmResumeAutomatic:
        if (st.suspended && !st.fired) {
            st.fired = true;
            return true;
        }
        return false;
    case kPbtApmResumeSuspend: {
        const bool duplicate = st.suspended && st.fired;
        st.suspended = false;
        st.fired = false;
        return !duplicate;
    }
    default:
        return false;
    }
}

#if defined(_WIN32)
// The live reading (IP Helper), implemented in windowsnetworkwatcher.cpp - service only. Used by the network watcher
// (F8) and by WireguardUtilsWindows::physicalUplinkState for the orphan watch (F9).
QString windowsPhysicalDefaultRouteKey();
#endif

} // namespace avpn
