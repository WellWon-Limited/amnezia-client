// client/core/serviceEngine/UpstreamTier.h
// AVPN serviceEngine - the policy tier of the automatic pick over subscription nodes (plan provider-pool
// v2 D9, integration point 4, risk R1): own nodes tier 0, upstream stubs their server tier; the commit
// tier from UpstreamTierRule.h::decideOpenTiers. [header-only, QtCore; pure]
// Kept apart from UpstreamEngine.h so the picker (TransportPick.h) does not pull the lease/standby code.
// Upstream Amnezia has no counterpart. Tests: tests/upstream_engine_check.cpp.
#pragma once

#include "UpstreamTierRule.h"
#include "dto/Subscription.h"

#include <QList>
#include <QSet>
#include <QString>

namespace avpn {

// --- policy tier in the automatic pick (point 4, R1) ---------------------------------------------------

// Own nodes are tier 0; an upstream stub its server tier (>= 1).
inline int upstreamTierOf(const SubscriptionNode &n)
{
    return n.upstream.has_value() ? n.upstream->tier : 0;
}

// Order of a candidate inside its tier for the rule: stubs by the server's priority, own nodes 0
// (their own order - RTT, weight, history - is applied by the picker afterwards).
inline int upstreamTierRankOf(const SubscriptionNode &n)
{
    return n.upstream.has_value() ? n.upstream->priority : 0;
}

struct UpstreamTierGate {
    bool enabled = false;       // only while features.upstream_nodes is on (off = byte-identical pick)
    int k = kUpstreamTierKDefault;
    int dataPlaneFailCap = 4;   // ConnectTunables.h::dataPlaneFailMaxTriesTuned
    QSet<QString> failed;       // failed in this attempt: data-plane failures + start failures (always,
                                // also when the picker retries without its session exclusions)
};

// The tier the automatic pick commits to now; -1 = no gate (disabled, or no upstream candidate in the
// pool: nothing to separate - the pick is exactly the pick without tiers).
//
// decideOpenTiers says which tiers are open: tier N+1 opens only when tier N is exhausted (no eligible
// candidate left that has not failed, or min(K, size) of it failed). Auto tries ONE candidate at a time,
// so "a tier is exhausted" must mean "go to the next tier": the commit tier is the HIGHEST open tier that
// still has a candidate that has not failed. (Reading decideOpenTiers' `order` front to back instead
// would retry the leftovers of an exhausted tier first, and with the default cap 4 and K 3 Auto would
// give up on a 5-node own tier before the first upstream try - exactly R1. K is bound below the cap in
// code, so at least one try is left for the next tier.) When every open tier is used up the gate falls
// back to the lowest open tier (the picker's retry without exclusions then starts again from own nodes).
inline int upstreamCommitTier(const QList<const SubscriptionNode *> &pool, const UpstreamTierGate &gate)
{
    if (!gate.enabled)
        return -1;
    bool anyUpstream = false;
    QList<TierCandidate> cands;
    for (const SubscriptionNode *n : pool) {
        if (!n)
            continue;
        anyUpstream = anyUpstream || n->upstream.has_value();
        TierCandidate c;
        c.id = n->nodeId;
        c.tier = upstreamTierOf(*n);
        c.rank = upstreamTierRankOf(*n);
        cands << c;
    }
    if (!anyUpstream)
        return -1;
    TierAttempt at;
    at.failed = gate.failed;
    const TierDecision d = decideOpenTiers(cands, at, gate.k, gate.dataPlaneFailCap);
    if (d.maxOpenTier < 0)
        return -1;
    int best = -1;
    for (const TierCandidate &c : cands)
        if (d.openTiers.contains(c.tier) && !gate.failed.contains(c.id))
            best = qMax(best, c.tier);
    return best >= 0 ? best : d.openTiers.constFirst();
}

// The pool restricted to the commit tier (unchanged when there is no gate). Inside an upstream tier the
// server's priority orders the candidates (lower first): only the best priority left is kept, so the
// picker's own order (RTT - none for a stub -, weight) never jumps over it; a failure moves to the next.
inline QList<const SubscriptionNode *> upstreamTierFilter(const QList<const SubscriptionNode *> &eligible,
                                                          int commitTier)
{
    if (commitTier < 0)
        return eligible;
    QList<const SubscriptionNode *> out;
    int bestPriority = -1;
    for (const SubscriptionNode *n : eligible) {
        if (!n || upstreamTierOf(*n) != commitTier)
            continue;
        if (commitTier > 0) {
            const int p = upstreamTierRankOf(*n);
            if (bestPriority >= 0 && p > bestPriority)
                continue;
            if (bestPriority < 0 || p < bestPriority) {
                bestPriority = p;
                out.clear();
            }
        }
        out << n;
    }
    return out;
}

} // namespace avpn
