// client/core/serviceEngine/FailoverRetry.h
// AVPN - what happens after the failover of a live session found no working server (owner decision D1 of
// 12.12.2026; reliability audit F5). [header-only, QtCore; pure: no timers, no I/O, an injected clock]
//
// Before: the failover attempt walked the candidates once; with the network up and nothing proven the person's intent
// was dropped ("VPN off") and one new attempt was armed for the next network (DebugSnapshot.h failedAttemptIntent,
// DropAndResume - design 2026-11-17 "no blind retry"). A node that came back a minute later, or a block that lifted,
// left the VPN off until the person noticed. Upstream Amnezia never drops "I want the VPN" by itself.
// Now (server switch features.failover_retry_<platform>, compiled default off): the intent is KEPT and a new attempt
// is made after 30 s, 60 s, 120 s and then every 120 s, and at once (after a short settle) when the network changes.
// A retry is never blind: it is an ordinary attempt of the one owner (path/AttemptOwner.h), and with
// features.failover_race_<platform> it begins with the probe race (path/PathRace.h), so a server that answers now is
// found whatever the ledger remembers. The person can stop at any moment (any action on the intent ends the
// episode). After maxRounds retries in a row without a network change the episode ends with the honest failure the
// person sees today (the error text, the intent off, one attempt armed for the next network): giving up is always
// visible, never silent.
//
// One episode = from the first failed failover to Connected, the person's action or the give-up. The state is the
// engine's (ServiceEngine); the facade asks the three questions below and starts the retry through its ordinary
// start (reconcile) - no second owner of the tunnel, no timer of its own (the facade's existing tick reads "due").
#pragma once

#include <QtGlobal>

#include <algorithm>

namespace avpn {

struct FailoverRetryPolicy {
    bool on = false;       // features.failover_retry_<platform>
    int baseS = 30;        // the first wait; doubles every round ...
    int maxS = 120;        // ... up to this
    int maxRounds = 30;    // retries of one episode on one network before the give-up; 0 = no limit
    int netSettleMs = 1500; // a new network settles this long before the retry goes (the uplink's own settle time)
};

// The wait before retry number roundsDone + 1: base, 2 x base, 4 x base ... capped at maxS (30 / 60 / 120 / 120 ...).
inline int failoverRetryDelayMs(const FailoverRetryPolicy &p, int roundsDone)
{
    const qint64 base = std::max(1, p.baseS);
    const qint64 cap = std::max<qint64>(base, p.maxS);
    qint64 s = base;
    for (int i = 0; i < roundsDone && s < cap; ++i)
        s *= 2;
    return int(std::min(s, cap) * 1000);
}

// Another retry may be armed (the switch is on and the episode has rounds left).
inline bool failoverRetryLeft(const FailoverRetryPolicy &p, int roundsDone)
{
    return p.on && (p.maxRounds <= 0 || roundsDone < p.maxRounds);
}

struct FailoverRetryState {
    bool episode = false;   // a failed failover is being retried (the next start is a retry, not a tap)
    int rounds = 0;         // retries armed on the current network in this episode
    qint64 dueAtMs = 0;     // wall ms of the next retry; 0 = none is waiting
    quint64 networkGen = 0; // the network generation the wait was armed on

    bool waiting() const { return episode && dueAtMs > 0; }
};

// A failed failover: the next retry is armed. Returns its delay in ms.
inline int failoverRetryArm(FailoverRetryState &s, const FailoverRetryPolicy &p, qint64 nowMs, quint64 networkGen)
{
    const int delay = failoverRetryDelayMs(p, s.rounds);
    s.episode = true;
    ++s.rounds;
    s.dueAtMs = nowMs + delay;
    s.networkGen = networkGen;
    return delay;
}

// The network changed during the episode: what failed on the old network says nothing about this one - the ladder
// starts again (rounds on this network: none yet), and a retry that waits goes after the settle time (never later than
// it was due). Also while no retry waits (review of PR #40: a retry attempt in flight, or the start that waits for the
// uplink after a no-network failure): when that attempt finds nothing, the next wait is the first of the new network,
// not the old network's 120 s or its give-up. An unusable network (none) changes nothing: the wait stands, and a start
// without a network waits for the uplink as any start does. true = the episode moved to the new network.
inline bool failoverRetryNetworkChanged(FailoverRetryState &s, const FailoverRetryPolicy &p, qint64 nowMs,
                                        quint64 networkGen, bool usable)
{
    if (!s.episode || !usable || networkGen == s.networkGen)
        return false;
    s.networkGen = networkGen;
    s.rounds = 0;
    if (s.dueAtMs > 0)
        s.dueAtMs = std::min(s.dueAtMs, nowMs + std::max(0, p.netSettleMs));
    return true;
}

// The facade's tick: true once when the wait is over (the facade then starts through its ordinary start).
inline bool failoverRetryTakeDue(FailoverRetryState &s, qint64 nowMs)
{
    if (!s.waiting() || nowMs < s.dueAtMs)
        return false;
    s.dueAtMs = 0;
    return true;
}

// Connected, the person's action or the give-up: the episode is over.
inline void failoverRetryEnd(FailoverRetryState &s) { s = FailoverRetryState{}; }

} // namespace avpn
