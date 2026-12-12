#pragma once
// AVPN (F9, reliability audit 12.12.2026): the desktop service watches the AmneziaWG session it keeps while NO app is
// attached to it - after Cmd+Q on the Mac (the session is released to the daemon, CONNECT-INVARIANTS s19,
// QuitSessionPolicy.h), after a crash of the app, after a log-off on Windows.
//
// Before: nobody watched it. The daemon polled only for the first handshake; a node that died or a path that was cut
// left all of the computer's traffic routed into a dead tunnel until the app was opened again (macOS crash reports
// 42 in 30 d, 18 of them in phase connected).
// Upstream Amnezia keeps the daemon's session after the app is gone in the same way and watches nothing - it has no
// health loop at all; there is no upstream behaviour to return to.
//
// What the service can do by itself is limited by design: it has no server list, no subscription, no attempt owner
// (picking another server is the app's engine, s20/s32). So, by meaning:
//  - the session is alive (fresh handshake, or data arriving): nothing;
//  - it is dead by the health loop's own byte rule (the computer sends - tx grows - and the handshake is older than
//    180 s, health_dead_max_age_s; 2 ticks in a row): first the one heal the service owns - a socket rebind (a new
//    local port, the s20 step 1 the app itself asks the daemon for); 60 s later, still dead: a CLEAN stop
//    (deactivate: routes, DNS, PF / firewall restored), so the computer is online without the VPN instead of offline
//    behind a dead one - the honest OFF the wake ladder already ends with (wake_restart_max_tries);
//  - kill switch on: the person asked that nothing leaves outside the VPN - the session is held (logged once);
//  - no physical network: nothing is judged (the tunnel is not the problem); an unknown uplink never stops a session.
// The watch runs only while no app is attached: no app process connected to the service (the app's IpcClient keeps
// that connection for its whole run, also when it adopted a daemon session without a daemon socket of its own) and no
// daemon socket open (service/server/localserver.cpp, DaemonLocalServerConnection -> Daemon::appAttached). An app that
// attaches takes over (its health loop, s20) and the watch starts again from scratch when it leaves. Server switch per platform (orphan_watch_macos / orphan_watch_windows),
// passed with the session (tribesessionflags.h); off = nothing changes.
// [header-only, QtCore; tests: client/core/serviceEngine/tests/orphan_watch_check.cpp]
#include <QtGlobal>

namespace avpn {

inline constexpr int kOrphanWatchTickMs = 10 * 1000;
inline constexpr qint64 kOrphanDeadHandshakeAgeMs = 180 * 1000; // = health_dead_max_age_s default
inline constexpr int kOrphanBadTicks = 2;                         // = health_dead_cycles default
inline constexpr qint64 kOrphanRebindWaitMs = 60 * 1000;

enum class OrphanUplink { Unknown = -1, Down = 0, Up = 1 };

struct OrphanWatchInput {
    qint64 nowMs = 0;
    bool appAttached = false;
    bool sessionUp = false;     // an AmneziaWG session with its first handshake done, switch on
    qint64 handshakeMs = 0;     // the peer's latest handshake, ms since epoch (0 = none)
    quint64 txBytes = 0;
    quint64 rxBytes = 0;
    bool killSwitch = false;
    OrphanUplink uplink = OrphanUplink::Unknown;
    // The peer's counters were read this tick (getPeerStatus listed the session's peer). false = no reading: nothing
    // is judged and the counters' baseline is kept (a transient UAPI miss must not read as a reset to 0).
    bool peerRead = true;
    // Bumped by the daemon on every app attachment: an app that attached and left between two ticks still ends the
    // previous orphan episode (its ladder must not carry over).
    quint64 attachEpoch = 0;
};

struct OrphanWatchState {
    bool watching = false;
    quint64 prevTx = 0;
    quint64 prevRx = 0;
    int badTicks = 0;
    bool rebound = false;
    qint64 reboundAtMs = 0;
    bool holdLogged = false;
    quint64 attachEpoch = 0;
};

enum class OrphanAction { None, StartWatch, Rebind, Stop, HoldKillSwitch };

inline const char *orphanActionName(OrphanAction a)
{
    switch (a) {
    case OrphanAction::None: return "none";
    case OrphanAction::StartWatch: return "start_watch";
    case OrphanAction::Rebind: return "rebind";
    case OrphanAction::Stop: return "stop";
    case OrphanAction::HoldKillSwitch: return "hold_kill_switch";
    }
    return "?";
}

inline OrphanAction decideOrphanWatch(const OrphanWatchInput &in, OrphanWatchState &st)
{
    if (in.appAttached || !in.sessionUp || (st.watching && in.attachEpoch != st.attachEpoch)) {
        st = OrphanWatchState{}; // an app watches (or nothing to watch): the next orphan episode starts from scratch
        st.attachEpoch = in.attachEpoch;
        return OrphanAction::None;
    }
    if (!in.peerRead)
        return OrphanAction::None; // no reading this tick: nothing judged, the baseline stays
    if (!st.watching) {
        st = OrphanWatchState{};
        st.watching = true;
        st.attachEpoch = in.attachEpoch;
        st.prevTx = in.txBytes;
        st.prevRx = in.rxBytes;
        return OrphanAction::StartWatch; // baseline of the counters
    }
    const bool txGrew = in.txBytes > st.prevTx;
    const bool rxGrew = in.rxBytes > st.prevRx;
    st.prevTx = in.txBytes;
    st.prevRx = in.rxBytes;
    const bool handshakeStale = in.handshakeMs <= 0 || in.nowMs - in.handshakeMs > kOrphanDeadHandshakeAgeMs;
    if (!handshakeStale || rxGrew) {
        st.badTicks = 0;
        st.rebound = false;
        st.holdLogged = false;
        return OrphanAction::None; // alive
    }
    if (in.uplink == OrphanUplink::Down) {
        // no network under the tunnel: nothing to judge; the network that comes back gets the whole ladder again
        // (a rebind on it first, then the full wait) - a rebind done on the old network says nothing about it
        st.badTicks = 0;
        st.rebound = false;
        st.reboundAtMs = 0;
        st.holdLogged = false;
        return OrphanAction::None;
    }
    if (!txGrew) {
        st.badTicks = 0; // tx flat with an old handshake = nobody sends: no evidence. The rule is 2 bad ticks IN A ROW
        return OrphanAction::None; // (as the health loop's health_dead_cycles); no verdict on old or scattered evidence
    }
    ++st.badTicks;
    if (st.badTicks < kOrphanBadTicks)
        return OrphanAction::None;
    if (!st.rebound) {
        st.rebound = true;
        st.reboundAtMs = in.nowMs;
        st.badTicks = 0;
        return OrphanAction::Rebind;
    }
    if (in.nowMs - st.reboundAtMs < kOrphanRebindWaitMs)
        return OrphanAction::None;
    if (in.killSwitch) {
        if (st.holdLogged)
            return OrphanAction::None;
        st.holdLogged = true;
        return OrphanAction::HoldKillSwitch;
    }
    if (in.uplink != OrphanUplink::Up)
        return OrphanAction::None; // never stop on a guess
    return OrphanAction::Stop;
}

} // namespace avpn
