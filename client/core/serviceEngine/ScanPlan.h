// client/core/serviceEngine/ScanPlan.h
// AVPN serviceEngine - the Scanner's candidates and probe schedule. [header-only, QtCore; pure]
//
// Plan scanner-client-plan.md §2.1 (ScanPlan.h), §2.5 (probe kind per candidate), §2.8 (seats), R8; design
// D8 (legs, full-profile probes), D9 (tiers). Input: the manifest view (own nodes with tier/rank, provider
// entries with probe class and projection), the own pool of the subscription, the live session, the host
// capabilities, the network kind, the numbers, network memory. Output: the candidates to probe in schedule
// order, the order-only candidates («Не проверено»), the concurrency of each probe pool, the projection of
// bytes. Rules (each one a test in tests/scan_core_check.cpp):
//  - Never the current node (it is judged by the live tunnel). Never a node the manifest does not list for
//    this network, an RU node, a node without an exact tunnel config, a node outside a restricting country.
//    manual_only nodes ARE probed (18.11): the connect engine decides on its own when it may use one.
//  - Probe kind per candidate, by host capability (ScanTypes.h ScanHostCaps):
//      own Xray path        -> xray_leg when the host has legs (one outbound by construction: the leg IS the
//                              path), else xray_full (XrayConfigBuilder::coreConfig), else order only;
//      own AmneziaWG        -> awg_mini (awg-probe-plan.md: the device's OWN key, a sized download through
//                              the node's NAT) only when ALL hold: the host has the kind, the client switch
//                              features.scanner_awg_mini is on (compiled default off), scan_awg_concurrency > 0
//                              (server default 0), the manifest says awg_probe: true for the node (the
//                              device's peer is there; else "awg_no_peer": absent, never a failure), the app
//                              knows the API's IP (no DNS inside the session), and the node is neither the
//                              live tunnel's node nor the target of a connect attempt in progress
//                              ("awg_live": a second session of the same key there would move the live
//                              endpoint). Otherwise the node is absent (A3) - unless its real tunnel carried data
//                              on this network (ScanPlanInput::workedHereAt, the path ledger; owner 12.12): then it
//                              is order only, «Не проверено» awg_worked_here («работал N мин назад»); awg_live (a
//                              connect attempt to it runs) leaves it out always. With all of that but the
//                              device's own tunnel address unknown (the session's source; the runner needs
//                              it) the node is order only, «Не проверено» awg_no_address;
//      provider single      -> xray_leg when the host has legs and the projection is present, untrimmed and
//                              has its one leg (a profile verdict needs the DNS plan through the leg AND a
//                              host that exercises it - dnsThroughLeg; otherwise the machine confirms a
//                              working leg with a full follow-up), else xray_full, else order only;
//      provider composite   -> xray_full when the host may verify composites, else order only
//                              (composite_unverifiable).
//    Provider probes need a probe lease (seat, D6) first (needsLease).
//  - Concurrency per pool = min(host max for the kind, scan_stage2_concurrency_{cellular,wifi}) for Xray full
//    and leg probes; awg_mini has its own number: min(host max, scan_awg_concurrency). One awg_mini session
//    per node per scan (one candidate per node id).
//  - Order (D9): tier ascending, then the last-known-good candidate of this network first INSIDE its tier,
//    then a fresh failure on this network last in its tier, then the server's rank, then the id - a total
//    order: the schedule is deterministic and network memory never lifts a candidate across a tier.
//  - Reach (R8): when the host has a reach stage, candidates with an IP entry (own Xray entry, a provider
//    leg's server) get reachAtMs = their slot x scan_stage1_stagger_ms, pushed so that two opens to one
//    entry IP are at least scan_entry_ip_spacing_ms apart. The host enforces the same spacing for every
//    data connection and the per-entry-IP limit (scan_stage1_per_entry_ip) at run time.
//  - Xray burst: an own Xray probe goes out as its data part plus burst parts (scanXrayBurstOf below), as many parts
//    as its pool runs at once, at most kScanXrayBurstParts (burstParts; 1 on a pool of 1). Everything else: 1.
//  - Projection = sum of scanProbeTotalCostBytes of the probed candidates - an own Xray probe with its burst parts
//    (an upper bound: the scan stops at scan_stop_works). costBytes stays the data part's own cost.
//
// Upstream Amnezia has no counterpart.
#pragma once

#include "ScanBudget.h"
#include "ScanHostContract.h" // ScanHostCandidate (the Xray burst)
#include "ScanTunables.h"
#include "ScanTypes.h"
#include "TuningStore.h"
#include "UpstreamNode.h" // upstreamNodeIdFor

#include <QHash>
#include <QList>
#include <QMap>
#include <QSet>
#include <QString>

#include <algorithm>

namespace avpn {

struct ScanPlanInput {
    ScanManifestView manifest;
    QList<ScanOwnNode> ownNodes;
    ScanCurrent current;
    ScanHostCaps caps;
    ScanNetKind net = ScanNetKind::Unknown;
    ScanTunables tunables;
    QSet<QString> freshFailures;            // engine node ids
    QString lastKnownGood;                  // engine node id proven on this network (the path engine's ledger)
    QHash<QString, qint64> workedHereAt;    // own node id -> its tunnel's last data ok on this network (wall ms; ledger)
    QString restrictCountry;                // empty = every country
    QSet<QString> skip;                     // «Найти ещё»: ids already judged on this network (excluded "shown")
    int maxProbe = 0;                       // «Найти ещё»: at most this many probed candidates (0 = all); the rest
                                            // is counted in ScanPlan::remaining
    bool interleave = false;                // own and provider candidates alternate (also for hosts other than the app)
    bool onlyWhitelist = false;             // the white-list scope: only provider rows of kind whitelist
    bool scoreOrder = false;                // a /v1/scan/candidates batch: the server's order - crowd score first across
                                            // tiers (own and provider mixed), then tier and rank (contract 1.14.0)
    QMap<QString, QString> upstreamNames;   // profile_id -> display name (UpstreamNode.h::upstreamDisplayName)
    QSet<QString> unconnectableProviders;   // profile ids this device's engine would not pin (IScanEngine::
                                            // providerRowConnectable): excluded "not_connectable", like an own node
                                            // outside the pool ("not_in_pool") - the Scanner never shows a row a tap
                                            // cannot connect (owner 02.12: every platform like iOS)
    bool awgMiniEnabled = false;            // features.scanner_awg_mini (scanAwgMiniFlag), compiled default off
    bool awgProbeIpKnown = false;           // the app resolved the API's IP (the RU-split carve-out set)
    bool awgAddressKnown = true;            // the device's own tunnel address is known (awg_mini needs it as
                                            // its source; unknown -> «Не проверено» awg_no_address)
};

inline constexpr char kScannerAwgMiniFlag[] = "scanner_awg_mini";

// The client switch of awg_mini probes, compiled default OFF (absent = off). The config service does NOT
// force it off for a config loaded from the cache (ConfigService.cpp forces only node_scan off there), so with
// a cached config the switch may be on. Safety does not rest on the switch: a session also needs the node's
// awg_probe flag and scan_awg_concurrency > 0, both from the signature-checked scan manifest this scan fetched
// or revalidated (the server sets awg_probe only where the device's peer is on the node), plus the device's
// own tunnel address.
inline bool scanAwgMiniFlag() { return TuningStore::flag(QLatin1String(kScannerAwgMiniFlag), false); }

struct ScanPlanExclusion {
    QString id;
    QString reason;
};

struct ScanPlan {
    QList<ScanCandidate> probe;      // to probe, in schedule order
    QList<ScanCandidate> orderOnly;  // «Не проверено» (never probed by this host)
    QList<ScanPlanExclusion> excluded;
    int fullConcurrency = 0;
    int legConcurrency = 0;
    int awgConcurrency = 0;
    qint64 projectedBytes = 0;
    int remaining = 0;               // probed candidates cut by maxProbe (the next batch's)

    int concurrencyFor(ScanProbeKind k) const
    {
        switch (k) {
        case ScanProbeKind::XrayLeg: return legConcurrency;
        case ScanProbeKind::AwgMini: return awgConcurrency;
        case ScanProbeKind::XrayFull: return fullConcurrency;
        case ScanProbeKind::None: break;
        }
        return 0;
    }

    const ScanCandidate *find(const QString &id) const
    {
        for (const ScanCandidate &c : probe)
            if (c.id == id)
                return &c;
        for (const ScanCandidate &c : orderOnly)
            if (c.id == id)
                return &c;
        return nullptr;
    }
};

inline int scanPoolConcurrency(int hostMax, ScanNetKind net, const ScanTunables &t)
{
    const int netMax = net == ScanNetKind::Cellular ? t.stage2ConcurrencyCellular : t.stage2ConcurrencyWifi;
    return qMax(0, qMin(hostMax, netMax));
}

inline bool scanCandidateLess(const ScanCandidate &a, const ScanCandidate &b)
{
    if (a.tier != b.tier)
        return a.tier < b.tier;
    if (a.lastKnownGood != b.lastKnownGood)
        return a.lastKnownGood;
    if (a.freshFailure != b.freshFailure)
        return !a.freshFailure;
    if (a.rank != b.rank)
        return a.rank < b.rank;
    return a.id < b.id;
}

// The order of a /v1/scan/candidates batch (contract 1.14.0): rows with a crowd score first, higher first, across
// tiers; then the D9 order (tier, last-known-good, fresh failure, rank, id).
inline bool scanCandidateScoreLess(const ScanCandidate &a, const ScanCandidate &b)
{
    const bool as = a.score >= 0, bs = b.score >= 0;
    if (as != bs)
        return as;
    if (as && a.score != b.score)
        return a.score > b.score;
    return scanCandidateLess(a, b);
}

// The candidate a full-profile follow-up probes (D8): same identity, kind xray_full, no reach stage, its
// own probe id so its host item never mixes with the leg's.
inline ScanCandidate scanFollowUpOf(const ScanCandidate &leg, const ScanTunables &t)
{
    ScanCandidate f = leg;
    f.kind = ScanProbeKind::XrayFull;
    f.followUp = true;
    f.burstParts = 1;
    f.reachAtMs = -1;
    f.costBytes = scanProbeCostBytes(ScanProbeKind::XrayFull, false, t);
    return f;
}

inline QString scanProbeIdOf(const ScanCandidate &c)
{
    return c.followUp ? c.id + QStringLiteral("#full") : c.id;
}

// --- the Xray burst (device 18.11, the Estonia capture) ---------------------------------------------------------
// A tunnel opens several connections to its server within a second, and some networks drop the second TCP segment
// of a ClientHello when several open at once, while a single probe connection passes. So an own Xray path is probed
// the way a tunnel opens it: its data part plus kScanXrayBurstParts-1 burst parts - small parallel connections
// (kScanXrayBurstBytes bodies) through the same config, ids "<data id>.<n>", no reach stage and no entry IP (the
// host's entry-IP spacing would serialise them). Proven only when every part carried its body. One shape for the
// connect race (ScanPathProber) and the Scanner (TribeScanner expands, ScanMachine joins the parts to their row).
// Provider and AmneziaWG probes stay single. The parts must run at once to be a burst: the planner gives an own Xray
// probe as many as its pool runs together, at most kScanXrayBurstParts (a pool of 1 = the single connection).
inline constexpr int kScanXrayBurstParts = 4;
inline constexpr int kScanXrayBurstBytes = 4096;

// Host parts of this candidate's probe (the planner sets burstParts; at least 1).
inline int scanXrayBurstPartsOf(const ScanCandidate &c) { return qMax(1, c.burstParts); }

inline qint64 scanXrayBurstPartCostBytes(const ScanTunables &t)
{
    return qint64(t.warmBytes) + kScanXrayBurstBytes + 2 * kScanTlsOverheadBytes;
}

// What a candidate's whole probe may cost: its data part (costBytes) plus its burst parts.
inline qint64 scanProbeTotalCostBytes(const ScanCandidate &c, const ScanTunables &t)
{
    return c.costBytes + qint64(scanXrayBurstPartsOf(c) - 1) * scanXrayBurstPartCostBytes(t);
}

// The host jobs of one probe: `data` as given, then parts-1 burst parts (parts <= 1: `data` alone).
inline QList<ScanHostCandidate> scanXrayBurstOf(const ScanHostCandidate &data, int parts, const ScanTunables &t)
{
    QList<ScanHostCandidate> out{data};
    for (int i = 1; i < parts; ++i) {
        ScanHostCandidate b = data;
        b.id = data.id + QStringLiteral(".%1").arg(i);
        b.bytes = kScanXrayBurstBytes;
        b.reachAtMs = -1;
        b.entryIp.clear();
        b.entryPort = 0;
        b.costBytes = scanXrayBurstPartCostBytes(t);
        out << b;
    }
    return out;
}

// The data probe id of a burst part: "<id>.<n>" -> "<id>" with *part = n (n >= 1); any other id as it is, part 0.
inline QString scanXrayBurstBaseOf(const QString &probeId, int *part = nullptr)
{
    const int dot = probeId.lastIndexOf(QLatin1Char('.'));
    bool ok = false;
    const int n = dot > 0 ? probeId.mid(dot + 1).toInt(&ok) : 0;
    const bool isPart = ok && n >= 1 && probeId.mid(dot + 1) == QString::number(n);
    if (part)
        *part = isPart ? n : 0;
    return isPart ? probeId.left(dot) : probeId;
}

// The app host's order (owner's review 18.11: «большая часть нод наша, а не all vpn»): own and provider candidates
// alternate, each side in its own D9 order, the last-known-good candidate first whatever its side - so a short scan
// and the 8 s stop see both kinds. Only for the in-app iOS host (several full-profile probes at once); every other
// host keeps the tier order.
inline bool scanPlanInterleaves(const ScanHostCaps &caps) { return caps.platform == QLatin1String("ios-app"); }

inline QList<ScanCandidate> scanInterleaveOrigins(const QList<ScanCandidate> &sorted)
{
    QList<ScanCandidate> own, up, out;
    for (const ScanCandidate &c : sorted) {
        if (c.lastKnownGood)
            out << c;
        else if (c.origin == ScanOrigin::Upstream)
            up << c;
        else
            own << c;
    }
    for (int i = 0; i < qMax(own.size(), up.size()); ++i) {
        if (i < own.size())
            out << own.at(i);
        if (i < up.size())
            out << up.at(i);
    }
    return out;
}

inline ScanPlan buildScanPlan(const ScanPlanInput &in)
{
    ScanPlan p;
    const ScanTunables &t = in.tunables;
    const ScanHostCaps &caps = in.caps;
    p.fullConcurrency = scanPoolConcurrency(caps.maxFullConcurrent, in.net, t);
    p.legConcurrency = scanPoolConcurrency(caps.maxLegConcurrent, in.net, t);
    p.awgConcurrency = qMax(0, qMin(caps.maxAwgConcurrent, t.awgConcurrency));
    const QString currentId = in.current.nodeId;
    const auto exclude = [&p](const QString &id, const char *why) { p.excluded << ScanPlanExclusion{id, QLatin1String(why)}; };
    const auto countryOk = [&in](const QString &cc) {
        return in.restrictCountry.isEmpty() || cc.compare(in.restrictCountry, Qt::CaseInsensitive) == 0;
    };
    const auto orderOnly = [&p](ScanCandidate c, const char *why) {
        c.kind = ScanProbeKind::None;
        c.notVerifiedReason = QLatin1String(why);
        p.orderOnly << c;
    };

    QHash<QString, ScanOwnNode> pool;
    for (const ScanOwnNode &n : in.ownNodes)
        if (!n.nodeId.isEmpty())
            pool.insert(n.nodeId, n);

    QSet<QString> seen;
    for (const ScanManifestNode &mn : in.manifest.nodes) {
        if (seen.contains(mn.nodeId))
            continue;
        seen.insert(mn.nodeId);
        if (!currentId.isEmpty() && mn.nodeId == currentId) {
            exclude(mn.nodeId, "current");
            continue;
        }
        if (in.skip.contains(mn.nodeId)) {
            exclude(mn.nodeId, "shown");
            continue;
        }
        if (in.onlyWhitelist) {
            exclude(mn.nodeId, "scope");
            continue;
        }
        const auto it = pool.constFind(mn.nodeId);
        if (it == pool.constEnd()) {
            exclude(mn.nodeId, "not_in_pool");
            continue;
        }
        const ScanOwnNode &n = it.value();
        // A manual_only node IS probed (owner, 18.11: the server marks it for the AWG mini-probe and probing is cheap);
        // whether the connect may use it is the connect engine's own rule. RU nodes are never a VPN exit.
        if (n.ru) {
            exclude(n.nodeId, "ru");
            continue;
        }
        if (!n.configAvailable) {
            exclude(n.nodeId, "no_config");
            continue;
        }
        if (!countryOk(n.countryCode)) {
            exclude(n.nodeId, "country");
            continue;
        }
        ScanCandidate c;
        c.id = n.nodeId;
        c.origin = ScanOrigin::Own;
        c.label = n.label;
        c.countryCode = n.countryCode;
        c.transport = n.transport;
        c.transportVersion = n.transportVersion;
        c.tier = 0;
        c.rank = mn.rank;
        c.crowdWorks = mn.crowdWorks;
        c.score = mn.score;
        c.entryIp = n.entryIp;
        c.entryPort = n.entryPort;
        c.freshFailure = in.freshFailures.contains(c.id);
        c.lastKnownGood = !in.lastKnownGood.isEmpty() && c.id == in.lastKnownGood;
        if (n.transport == ScanTransport::Awg) {
            const char *why = !caps.awgMini()                                         ? "awg_no_host"
                              : !in.awgMiniEnabled || p.awgConcurrency <= 0           ? "awg_off"
                              : !mn.awgProbe                                          ? "awg_no_peer"
                              : n.nodeId == in.current.attemptNodeId                  ? "awg_live"
                              : !in.awgProbeIpKnown                                   ? "awg_no_api_ip"
                                                                                      : nullptr;
            // Owner 12.12 (device round: Finland 1 AWG vanished from the second scan once the tunnel moved to Xray): an
            // AmneziaWG node this host cannot probe whose real tunnel carried data on this network is «Не проверено» with
            // when (awg_worked_here, «работал N мин назад», the path ledger). One with no evidence here stays out (A3: an
            // unverified AWG row for every node would turn the empty result and «nothing to check» into lists of
            // unchecked rows - the owner's call). A connect attempt to it in progress keeps it out (awg_live).
            if (why && qstrcmp(why, "awg_live") == 0) {
                exclude(n.nodeId, why);
                continue;
            }
            if (why) {
                const auto w = in.workedHereAt.constFind(n.nodeId);
                if (w != in.workedHereAt.constEnd() && w.value() > 0) {
                    c.workedHereAtMs = w.value();
                    orderOnly(c, "awg_worked_here");
                } else {
                    exclude(n.nodeId, why); // no evidence of it here at all: left out as before (A3)
                }
                continue;
            }
            if (!in.awgAddressKnown) {
                orderOnly(c, "awg_no_address"); // no source address for the session: «Не проверено»
                continue;
            }
            c.kind = ScanProbeKind::AwgMini;
            c.awgEchoTarget = mn.awgEchoTarget.isEmpty() ? in.manifest.awgEchoTarget : mn.awgEchoTarget;
            p.probe << c;
        } else if (caps.legProbe() && p.legConcurrency > 0) {
            c.kind = ScanProbeKind::XrayLeg;
            p.probe << c;
        } else if (caps.fullProbe() && p.fullConcurrency > 0) {
            c.kind = ScanProbeKind::XrayFull;
            p.probe << c;
        } else {
            orderOnly(c, "no_probe");
        }
    }

    if (in.manifest.upstreamEligible) {
        QSet<QString> seenUp;
        for (const ScanManifestUpstream &u : in.manifest.upstream) {
            if (seenUp.contains(u.profileId))
                continue;
            seenUp.insert(u.profileId);
            const QString id = upstreamNodeIdFor(u.profileId);
            if (!currentId.isEmpty() && id == currentId) {
                exclude(id, "current");
                continue;
            }
            if (in.skip.contains(id)) {
                exclude(id, "shown");
                continue;
            }
            if (in.unconnectableProviders.contains(u.profileId)) {
                exclude(id, "not_connectable"); // joins the judged set: «Найти ещё» never asks for it again
                continue;
            }
            // The provider's own balancer is an Auto candidate only, never a Scanner row (contract 1.10.0; the
            // server omits it from the manifest - a safeguard, also for an older server's countryless entry).
            if (!upstreamKindListed(upstreamRowKind(u.kind, u.countryCode))) {
                exclude(id, "auto_kind");
                continue;
            }
            if (!countryOk(u.countryCode)) {
                exclude(id, "country");
                continue;
            }
            if (in.onlyWhitelist && u.kind != UpstreamKind::Whitelist) {
                exclude(id, "scope");
                continue;
            }
            ScanCandidate c;
            c.id = id;
            c.origin = ScanOrigin::Upstream;
            c.profileId = u.profileId;
            c.label = in.upstreamNames.value(u.profileId, u.label);
            c.countryCode = u.countryCode;
            c.transport = ScanTransport::Xray;
            c.tier = u.tier;
            c.rank = u.rank;
            c.priority = u.priority;
            c.composite = u.composite;
            c.trimmed = u.trimmed;
            c.crowdWorks = u.crowdWorks;
            c.score = u.score;
            c.freshFailure = in.freshFailures.contains(c.id);
            c.lastKnownGood = !in.lastKnownGood.isEmpty() && c.id == in.lastKnownGood;
            c.needsLease = true;
            const bool legOk = caps.legProbe() && p.legConcurrency > 0 && !u.composite && !u.trimmed
                               && u.hasProjection && !u.legTag.isEmpty();
            if (legOk) {
                c.kind = ScanProbeKind::XrayLeg;
                c.dnsThroughLeg = u.dnsThroughLeg && caps.dnsPlan;
                c.dnsResolvers = u.dnsResolvers;
                c.entryIp = u.legEntryIp;
                c.entryPort = u.legEntryPort;
                p.probe << c;
            } else if (caps.fullProbe() && p.fullConcurrency > 0 && (!u.composite || caps.canVerifyComposite)) {
                c.kind = ScanProbeKind::XrayFull;
                p.probe << c;
            } else {
                c.needsLease = false;
                orderOnly(c, u.composite && caps.fullProbe() ? "composite_unverifiable" : "no_probe");
            }
        }
    }

    std::stable_sort(p.probe.begin(), p.probe.end(), in.scoreOrder ? scanCandidateScoreLess : scanCandidateLess);
    std::stable_sort(p.orderOnly.begin(), p.orderOnly.end(), in.scoreOrder ? scanCandidateScoreLess : scanCandidateLess);
    if (!in.scoreOrder && (in.interleave || scanPlanInterleaves(caps)))
        p.probe = scanInterleaveOrigins(p.probe);
    if (in.maxProbe > 0 && p.probe.size() > in.maxProbe) {
        p.remaining = int(p.probe.size()) - in.maxProbe;
        p.probe = p.probe.mid(0, in.maxProbe);
    }

    // Reach offsets with the per-entry-IP spacing (R8). Provider full probes and AWG sessions have none
    // (a whole profile is dialled by its own routing; AmneziaWG is UDP: its handshake is its reach).
    QHash<QString, qint64> lastOpen;
    int slot = 0;
    for (ScanCandidate &c : p.probe) {
        const bool reach = caps.reachStage && c.kind != ScanProbeKind::AwgMini
                           && !(c.origin == ScanOrigin::Upstream && c.kind == ScanProbeKind::XrayFull)
                           && !c.entryIp.isEmpty() && c.entryPort > 0;
        if (!reach) {
            c.reachAtMs = -1;
        } else {
            qint64 at = qint64(slot++) * t.stage1StaggerMs;
            const auto it = lastOpen.constFind(c.entryIp);
            if (it != lastOpen.constEnd())
                at = qMax(at, it.value() + t.entryIpSpacingMs);
            lastOpen.insert(c.entryIp, at);
            c.reachAtMs = at;
        }
        c.costBytes = scanProbeCostBytes(c.kind, c.hasReach(), t);
        const bool ownXray = c.origin == ScanOrigin::Own && (c.kind == ScanProbeKind::XrayLeg || c.kind == ScanProbeKind::XrayFull);
        c.burstParts = ownXray ? qBound(1, p.concurrencyFor(c.kind), kScanXrayBurstParts) : 1;
        p.projectedBytes += scanProbeTotalCostBytes(c, t);
    }
    return p;
}

} // namespace avpn
