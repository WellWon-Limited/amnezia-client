// AVPN serviceEngine - live AmneziaWG statistics of the desktop daemon builds (Windows, Windows 7 line, macOS daemon,
// Linux) for the health loop. [pure logic - tested: tests/desktop_awg_stats_check.cpp, tests/build_desktop_awg_stats.sh]
//
// Why (audit 12.12.2026): on the daemon builds nothing fed the AmneziaWG tunnel's counters or handshake time to the
// engine. WireguardProtocol dropped the daemon's tx/rx (as upstream does) and no one polled the daemon's status after the
// handshake, so TunnelStats.valid stayed false, HealthLoop::feed returned early, HealthLoop::latestHandshakeEpoch() was
// 0 and HealthLoop::probeDeadCorroborated never agreed: a live tunnel that died was never judged DEAD and the heal
// ladder (CONNECT-INVARIANTS §20) never ran - "Connected" without internet until a sleep/wake or a Wi-Fi change.
//
// The adapter (VpnConnectionTunnelControl) polls the daemon's "status" every 2 s while an AmneziaWG session is up (the
// same shape as the Xray runtime poll) and every reply goes through decideDesktopAwgFeed. Nothing here stops or starts
// a tunnel (§0): it only gives the existing health loop the data it was built for (§17.1: cumulatives, 0 = unknown).
//
// A reply is fed only when ALL hold:
//  (a) the server flag features.desktop_awg_live_stats is on (default OFF: shipping the build changes nothing);
//  (b) the reply carries the daemon's handshake time ("lastHandshakeMs") - an old daemon / service without it is never
//      fed: counters alone with the Connected seed (epoch = now) would make an idle tunnel (keepalive tx, flat rx)
//      look DEAD 180 s after connecting;
//  (c) the reply belongs to the current tunnel session (a reply asked before down() / the next connect is dropped).
// A counter lower than the previous reply of the session = a new daemon session: the series is re-based so the fed
// cumulatives stay continuous (that sample is neutral: no "rx stuck" made up from a reset).
// handshakeMs 0 = no handshake yet = unknown: it never overwrites a known value (updateHandshakeEpoch).
#pragma once

#include "ITunnelControl.h"
#include "TuningStore.h"

#include <QString>
#include <QtGlobal>

// The builds where the adapter polls the daemon (AmneziaWG through LocalSocketController). Not iOS / Android / macOS NE:
// there the platform controller already feeds the statistics.
#if defined(AMNEZIA_DESKTOP) && !defined(MACOS_NE) && !defined(Q_OS_IOS) && !defined(Q_OS_ANDROID)
    #define AVPN_DESKTOP_AWG_STATS 1
#else
    #define AVPN_DESKTOP_AWG_STATS 0
#endif

namespace avpn {

// Server kill switch, opt-in (default false), read on every poll and every reply.
inline constexpr const char *kDesktopAwgLiveStatsFlag = "desktop_awg_live_stats";
inline bool desktopAwgLiveStatsEnabled()
{
    return TuningStore::flag(QString::fromLatin1(kDesktopAwgLiveStatsFlag), false);
}

// The poll period: below the engine's health tick (4 s) so every tick sees a fresh sample (as the Xray poll).
inline constexpr int kDesktopAwgStatsPollMs = 2000;

// One daemon "status" reply: cumulative counters since the daemon's interface came up.
struct DesktopAwgSample {
    quint64 rxBytes = 0;
    quint64 txBytes = 0;
    bool hasHandshakeField = false; // the reply carried "lastHandshakeMs" (a daemon that knows the field)
    qint64 handshakeMs = 0;         // ms since epoch; 0 = no handshake yet
};

// Per-adapter state of the fed series (one tunnel session at a time).
struct DesktopAwgFeedState {
    quint64 session = 0;   // the tunnel session the series belongs to
    bool hasPrev = false;
    quint64 prevRawRx = 0; // the daemon's counters of the previous fed reply
    quint64 prevRawTx = 0;
    qint64 baseRx = 0;     // fed = base + raw; moved on a re-base so the fed series stays continuous
    qint64 baseTx = 0;
    qint64 lastRx = 0;     // the last fed cumulatives
    qint64 lastTx = 0;
};

enum class DesktopAwgVerdict {
    FlagOff,          // (a) server flag off: nothing fed
    StaleSession,     // (c) asked on an earlier tunnel session: dropped
    NoHandshakeField, // (b) old daemon / service: nothing fed
    Absurd,           // a counter beyond any real value (corrupt reply): dropped, the series kept
    Rebased,          // counters went down (new daemon session): neutral sample, the series continues from here
    Fed,
};

struct DesktopAwgFeed {
    DesktopAwgVerdict verdict = DesktopAwgVerdict::FlagOff;
    qint64 rxBytes = 0;
    qint64 txBytes = 0;
    qint64 handshakeEpochSec = 0; // 0 = unknown
    bool feeds() const { return verdict == DesktopAwgVerdict::Fed || verdict == DesktopAwgVerdict::Rebased; }
};

inline const char *desktopAwgVerdictName(DesktopAwgVerdict v)
{
    switch (v) {
    case DesktopAwgVerdict::FlagOff: return "flag_off";
    case DesktopAwgVerdict::StaleSession: return "stale_session";
    case DesktopAwgVerdict::NoHandshakeField: return "no_handshake_field";
    case DesktopAwgVerdict::Absurd: return "absurd";
    case DesktopAwgVerdict::Rebased: return "rebased";
    case DesktopAwgVerdict::Fed: return "fed";
    }
    return "?";
}

inline DesktopAwgFeed decideDesktopAwgFeed(bool flagOn, quint64 replySession, quint64 currentSession,
                                           const DesktopAwgSample &s, DesktopAwgFeedState &st)
{
    DesktopAwgFeed f;
    if (!flagOn) {
        f.verdict = DesktopAwgVerdict::FlagOff;
        return f;
    }
    if (replySession != currentSession) {
        f.verdict = DesktopAwgVerdict::StaleSession;
        return f;
    }
    if (!s.hasHandshakeField) {
        f.verdict = DesktopAwgVerdict::NoHandshakeField;
        return f;
    }
    constexpr quint64 kAbsurdCounter = Q_UINT64_C(1) << 60; // ~1 EiB: no real tunnel gets there
    if (s.rxBytes >= kAbsurdCounter || s.txBytes >= kAbsurdCounter) {
        f.verdict = DesktopAwgVerdict::Absurd;
        return f;
    }
    if (!st.hasPrev || st.session != replySession) {
        st = DesktopAwgFeedState{};
        st.session = replySession;
    }
    const qint64 rawRx = qint64(s.rxBytes);
    const qint64 rawTx = qint64(s.txBytes);
    if (st.hasPrev && (s.rxBytes < st.prevRawRx || s.txBytes < st.prevRawTx)) {
        // A new daemon session under the same tunnel session: this sample repeats the last fed values (neutral for
        // HealthLoop::badCycle: tx did not grow), the next ones add the new counters on top.
        st.baseRx = st.lastRx - rawRx;
        st.baseTx = st.lastTx - rawTx;
        f.verdict = DesktopAwgVerdict::Rebased;
    } else {
        f.verdict = DesktopAwgVerdict::Fed;
    }
    st.prevRawRx = s.rxBytes;
    st.prevRawTx = s.txBytes;
    st.lastRx = st.baseRx + rawRx;
    st.lastTx = st.baseTx + rawTx;
    st.hasPrev = true;
    f.rxBytes = st.lastRx;
    f.txBytes = st.lastTx;
    f.handshakeEpochSec = s.handshakeMs > 0 ? s.handshakeMs / 1000 : 0;
    return f;
}

// Writes a feeding verdict into the adapter's stats: cumulatives directly (as the Xray runtime poll), valid, and the
// handshake through updateHandshakeEpoch (0 never overwrites a known value).
inline void applyDesktopAwgFeed(TunnelStats &stats, const DesktopAwgFeed &f)
{
    if (!f.feeds())
        return;
    stats.rxBytes = f.rxBytes;
    stats.txBytes = f.txBytes;
    stats.valid = true;
    updateHandshakeEpoch(stats, f.handshakeEpochSec);
}

} // namespace avpn
