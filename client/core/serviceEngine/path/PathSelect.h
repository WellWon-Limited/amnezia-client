// client/core/serviceEngine/path/PathSelect.h
// AVPN path engine (design 2026-11-17, §3 "Choice of candidates") - ONE pure function that orders the paths
// for the next bring-up. [header-only, QtCore; pure: no clock, no I/O, no globals]
//
// Inputs: the pool (server attributes), the ledger view for the current network, the user's choice, the
// transport mode, an optional crowd prior ("works for others on this operator", stage 4; may be empty) and the
// paths already tried in this attempt on this network.
//
// Rules, in order of strength:
//  1. The transport mode is stronger than any choice: "Amnezia" offers only our AmneziaWG paths, "Xray" only
//     our Xray listeners and provider profiles. A choice the mode cannot serve yields nothing (honest failure).
//  2. A path already tried in this attempt is never offered again.
//  3. Exact node (a Scanner row, an explicit server): only its paths (one row = one path; a server of the list =
//     the transports of that host, ordered by the rules below), whatever the ledger says - the person asked for
//     it. It never falls back to another server.
//  4. Preferred country or server of the list (UserChoice::preferServer: the transports of that host): inside
//     each group of the Auto order below its paths the mode allows come first, manual_only ones included and
//     ahead of the regular unknown paths elsewhere - a preference is a person's choice, as a pin of a location
//     is today. Evidence is stronger than the preference (review E9 of 18.11): a preferred path that failed on
//     this network goes behind every working or untried path of any country. The attempt reports the fallback
//     (AttemptResult::fallbackNotice). A chosen SERVER implies its country (device round 19.11: the person chose a
//     server of Czechia, it failed, the fallback went to Poland): in each evidence group the other paths of that
//     country go right after the server's own and before the other countries'.
//  5. Auto order:
//       a. working on this network: by proof tier (PathLedger.h "Proof tier"): fresh data, then a probe proof in
//          force, then stale data. With the server switch of the tier off (LedgerTunables::rankByFreshness, the
//          compiled default) every data proof is "fresh" and this is the earlier "data proof before probe proof";
//          with it on, a data proof older than dataFreshMs no longer outranks a probe the Scanner or the race passed
//          minutes ago (owner 12.12.2026, reliability audit F6). Probe-tier paths in the Scanner's list order (owner
//          question 12.12, review of PR #34: detail::scannerClass - working rows with a figure by that figure, lower
//          first; then proofs without the Scanner's figure; slow rows last); then the stronger proof (a stale data proof
//          beside the probe before a probe alone); then faster (the
//          measured time to proof of that strength, PathLedger.h "Speed", in steps of kSpeedStepMs: closer than a step is the same speed), then the
//          newest proof first, then by prior. Device round 19.11 (LTE): with "newest first" the path that connected last
//          led for ever (Estonia 3 AmneziaWG, median 5.0 s) although Finland 1 Xray carried data there in 3.7 s;
//          before all of that a kind takes turns inside one attempt, as in (b): a working path whose kind was
//          already tried in this attempt waits for the working paths of the other kinds, and once kLaneFailingNow
//          paths of a kind were tried in this attempt its remaining working paths go behind the untried unknown
//          ones (device round 19.11, LTE: the operator began to drop AmneziaWG and the walk spent 4.5 s on each of
//          four "working" AmneziaWG servers in a row before a provider path);
//       b. unknown, regular: by crowd prior, then server prior (tier: ours -> main provider -> reserve provider,
//          provider priority, transport rank, weight), INTERLEAVED by kind (AmneziaWG / our Xray / provider
//          country / provider whitelist / provider balancer) so that one blocked protocol cannot fill the
//          first places (the rounds hold across the legs of one attempt: a kind that had its turn waits for
//          the others). Inside each round of the interleave a kind that already carried data on this network
//          goes first and a kind that only failed here goes last (a blocked protocol yields its place to the
//          kinds not yet seen failing - the ledger of this network is the only input, refusals do not count);
//       c. last wave: manual_only paths with no proof on this network, interleaved the same way. Owner decision
//          (17.11): manual_only keeps today's meaning - Auto reaches it only when every regular path is
//          exhausted. "Exhausted" now means: tried in this attempt OR already failed on this network (suspect,
//          dead) - the ledger makes the failures of an earlier tap count, today's attempt exclusions did not;
//          a manual_only path PROVEN on this network is in group (a): this device's evidence on this network
//          outranks the server's prior;
//       d. suspect (one failure): regular before manual_only, the oldest failure first;
//       e. dead with the quarantine over: regular before manual_only, the earliest end first.
//  6. Dead and still in quarantine (or in a refusal cooldown): only after everything above - "a path dead on
//     this network is never offered while an untried non-dead candidate exists". The budget of the attempt
//     usually ends before them.
//
// Stage 2 (probe race) plugs in without touching this function: race results are ledger outcomes (probe ok,
// no handshake), and they move paths between the groups above.
#pragma once

#include "../NodeRotation.h" // TransportMode (the one enum of the mode in force)
#include "PathId.h"
#include "PathLedger.h"

#include <QHash>
#include <QList>
#include <QSet>
#include <QString>
#include <QStringList>

#include <algorithm>
#include <limits>
#include <tuple>
#include <tuple>
#include <utility>

namespace avpn::path {

struct UserChoice {
    enum class Kind { Auto, PreferCountry, ExactPath };
    Kind kind = Kind::Auto;
    QString country;     // PreferCountry: ISO alpha-2 (the whole country when pathIds is empty)
    QStringList pathIds; // PreferCountry: the preferred server of the list (the transports of its host);
                         // ExactPath: the paths of the exact choice (a Scanner row: one) - never anything else

    static UserChoice automatic() { return {}; }
    static UserChoice preferCountry(const QString &cc) { return { Kind::PreferCountry, cc.trimmed().toUpper(), {} }; }
    // A server of the list (owner decision of 17.11 / coordinator 18.11): its paths first, then the best available
    // path with a notice; the preference is kept.
    static UserChoice preferServer(const QString &cc, const QStringList &ids)
    {
        return { Kind::PreferCountry, cc.trimmed().toUpper(), ids };
    }
    static UserChoice exactPath(const QString &id) { return { Kind::ExactPath, {}, { id } }; }
    static UserChoice exactPaths(const QStringList &ids) { return { Kind::ExactPath, {}, ids }; }
    bool operator==(const UserChoice &o) const { return kind == o.kind && country == o.country && pathIds == o.pathIds; }
};

enum class SelectGroup { Exact, Working, Unknown, LastWave, Suspect, QuarantineOver, Quarantined };

inline const char *selectGroupName(SelectGroup g)
{
    switch (g) {
    case SelectGroup::Exact: return "exact";
    case SelectGroup::Working: return "working";
    case SelectGroup::Unknown: return "unknown";
    case SelectGroup::LastWave: return "last_wave";
    case SelectGroup::Suspect: return "suspect";
    case SelectGroup::QuarantineOver: return "quarantine_over";
    case SelectGroup::Quarantined: return "quarantined";
    }
    return "";
}

struct RankedPath {
    PathCandidate path;
    PathView view;
    SelectGroup group = SelectGroup::Unknown;
    bool preferred = false; // inside the preferred country
    bool sameCountry = false; // not the chosen server itself, but a path of its country
};

struct SelectInput {
    QList<PathCandidate> pool;
    QHash<QString, PathView> evidence; // PathLedger::viewOf(current network); missing = unknown
    UserChoice choice;
    TransportMode mode = TransportMode::Auto;
    QHash<QString, double> crowd;      // path id -> share of reporters it worked for, [0..1]; missing = neutral
    QSet<QString> tried;               // tried in this attempt on this network
    // Lane C (C1): the direct control plane of this network (ConfigService::directApiReach). Unreachable: a provider
    // path without a standby-pack entry cannot start and is not offered (an exact choice is the person's: untouched).
    ApiReach controlPlane = ApiReach::Unknown;
    // R2 (device round 4): a preferred path that failed here, but longer ago than this (the first quarantine step),
    // gets one real try in each attempt among the untried paths - the person asked for it, and an old failure may
    // be gone. 0 = off. nowMs = the ledger's wall clock.
    qint64 nowMs = 0;
    qint64 preferredRetryAfterMs = 0;
};

// Inside the preference of a "prefer" choice: one of the preferred server's paths, or - for a country preference -
// a path of that country. Also the rule of the fallback notice (AttemptResult::fallbackNotice).
inline bool isPreferred(const UserChoice &choice, const PathCandidate &c)
{
    if (choice.kind != UserChoice::Kind::PreferCountry)
        return false;
    if (!choice.pathIds.isEmpty())
        return choice.pathIds.contains(c.id.id);
    return !c.country.isEmpty() && c.country == choice.country;
}

// A chosen server's country: another path of it (the fallback stays in the country the person asked for).
inline bool isSameCountryAsChoice(const UserChoice &choice, const PathCandidate &c)
{
    return choice.kind == UserChoice::Kind::PreferCountry && !choice.pathIds.isEmpty() && !choice.country.isEmpty()
        && c.country == choice.country && !choice.pathIds.contains(c.id.id);
}

// Lane C (C1): a provider path that needs the direct API to start (no standby-pack entry).
inline bool needsControlPlane(const PathCandidate &c) { return c.kind == PathKind::Provider && !c.standbyEntry; }

// Lane C (C3): the crowd value that puts a path in front of the interleave of the untried paths (above the real
// crowd domain [0..1]; the existing carrier of a prior, not a new sort).
constexpr double kPriorFirstCrowd = 2.0;

// The prior for a network WITHOUT evidence whose direct control plane is unreachable, on a cellular network: the
// servers built for restricted networks (provider kind whitelist) that can start without the API lead, in their
// existing order among themselves. Any proof in the ledger for this network (a Working path) cancels it: evidence
// outranks the prior. Not Wi-Fi or Ethernet: an outage of our own API on an ordinary network must not move everyone
// onto the white-list seats. Returns the crowd entries to add (never overrides a lower, explicit value).
inline QHash<QString, double> restrictedNetworkPrior(const QList<PathCandidate> &pool,
                                                     const QHash<QString, PathView> &evidence, ApiReach controlPlane,
                                                     bool cellular)
{
    QHash<QString, double> out;
    if (!cellular || controlPlane != ApiReach::Unreachable)
        return out;
    for (const PathCandidate &c : pool)
        if (evidence.value(c.id.id).state == PathState::Working)
            return out;
    for (const PathCandidate &c : pool)
        if (c.kind == PathKind::Provider && c.providerKind == UpstreamKind::Whitelist && c.standbyEntry)
            out.insert(c.id.id, kPriorFirstCrowd);
    return out;
}

inline bool modeAllows(PathKind k, TransportMode mode);

// Lane C (C1) is an optimisation (skip what certainly fails), never a reason to have nothing to try: with the control
// plane unreachable the providers that need it are left out only when something else remains for this choice and
// mode (round 9, R5b). Exact choices are never filtered.
inline bool controlPlaneFilterActive(const QList<PathCandidate> &pool, TransportMode mode, const QSet<QString> &tried,
                                     ApiReach controlPlane, bool exactChoice)
{
    if (controlPlane != ApiReach::Unreachable || exactChoice)
        return false;
    for (const PathCandidate &c : pool)
        if (modeAllows(c.kind, mode) && !tried.contains(c.id.id) && !needsControlPlane(c))
            return true;
    return false;
}

inline bool modeAllows(PathKind k, TransportMode mode)
{
    switch (mode) {
    case TransportMode::Auto: return true;
    case TransportMode::Awg: return k == PathKind::OwnAwg;
    case TransportMode::Xray: return k != PathKind::OwnAwg;
    }
    return true;
}

// Two working paths whose measured times differ by less than about this are equally fast (the newest proof leads).
constexpr int kSpeedStepMs = 500;
// This many paths of one kind tried in one attempt: the kind is failing on this network NOW, whatever older proof
// says - its remaining working paths wait behind the untried paths of the other kinds.
constexpr int kLaneFailingNow = 2;

namespace detail {

constexpr double kNeutralCrowd = 0.5;

// The speed step of a working path's measured time; unknown after every measured one.
inline int speedStep(const PathView &v)
{
    return v.speedMs < 0 ? std::numeric_limits<int>::max() : v.speedMs / kSpeedStepMs;
}

// The Scanner's class of a probe-proven path, the classes of its list (ScanMachine::displayLess; review of PR #34):
// 0 = a working row with a figure, 1 = no Scanner figure (a race's probe proof, a QUIC row without ms; a data proof never
// reaches this rank), 2 = a slow row - slow ones after all the others, as on the list.
inline int scannerClass(const PathView &v)
{
    if (v.strength != EvidenceStrength::Probe || !v.scanned)
        return 1;
    if (v.pingSlow)
        return 2;
    return v.pingMs >= 0 ? 0 : 1;
}


// Server prior (and crowd prior) of an unproven path: true = a before b.
inline bool priorLess(const RankedPath &a, const RankedPath &b, const QHash<QString, double> &crowd)
{
    const double ca = crowd.value(a.path.id.id, kNeutralCrowd), cb = crowd.value(b.path.id.id, kNeutralCrowd);
    if (ca != cb)
        return ca > cb;
    const auto ka = std::make_tuple(a.path.tier, a.path.priority, a.path.rank);
    const auto kb = std::make_tuple(b.path.tier, b.path.priority, b.path.rank);
    if (ka != kb)
        return ka < kb;
    if (a.path.weight != b.path.weight)
        return a.path.weight > b.path.weight;
    return a.path.id.id < b.path.id.id;
}

// The Scanner's class of a path whose order comes from its probe proof (PathLedger.h "Proof tier": kTierProbe): as
// scannerClass, but a stale data proof beside the probe does not hide the Scanner's look at that probe (PR #40 review:
// the probe in force is what ranks such a path).
inline int probeTierClass(const PathView &v)
{
    if (!v.scanned)
        return 1;
    if (v.pingSlow)
        return 2;
    return v.pingMs >= 0 ? 0 : 1;
}

// Two working paths of one lane group: true = a before b. A strict weak ordering - one lexicographic key per path (review
// of PR #34: comparing the figures only when both paths had one could form a cycle with a path without it; review of
// PR #40: the same with the proof tier): the kind's turns in this attempt, the proof tier (PathLedger.h), then in the
// probe tier the Scanner's class, its figure (lower first, none last) and speed class before the stronger proof, in the
// other tiers the stronger proof first and then the Scanner's class, figure and speed class (ScanMachine::displayLess:
// equal ms - fast before medium), the speed step, the newest proof, then the prior (a total order of its own). With the
// tier switch off the tier only repeats the proof strength, so the order is the one before PR #40.
inline bool workingLess(const RankedPath &a, const RankedPath &b, int aTried, int bTried, const QHash<QString, double> &crowd)
{
    const auto key = [](const PathView &v, int tried) {
        const bool probeTier = v.tier == kTierProbe;
        const int cls = probeTier ? probeTierClass(v) : scannerClass(v);
        const int ping = cls == 1 ? 0 : v.pingMs < 0 ? std::numeric_limits<int>::max() : v.pingMs;
        const int speed = cls == 1 ? 0 : v.pingSpeed; // equal figures: fast before medium, as the list (follow-up review)
        const int strength = -int(v.strength);
        return probeTier ? std::make_tuple(tried, -v.tier, cls, ping, speed, strength, speedStep(v), -v.lastSuccessMs)
                         : std::make_tuple(tried, -v.tier, strength, cls, ping, speed, speedStep(v), -v.lastSuccessMs);
    };
    const auto ka = key(a.view, aTried), kb = key(b.view, bTried);
    if (ka != kb)
        return ka < kb;
    return priorLess(a, b, crowd);
}

inline QString laneOf(const PathCandidate &c)
{
    if (c.kind == PathKind::Provider)
        return QStringLiteral("provider:") + QLatin1String(upstreamKindName(c.providerKind));
    return QLatin1String(pathKindName(c.kind));
}

// How a kind did on this network: 0 = carried data here, 1 = nothing known, 2 = only failed here.
inline QHash<QString, int> laneEvidence(const QList<PathCandidate> &pool, const QHash<QString, PathView> &evidence)
{
    QHash<QString, int> score;
    for (const PathCandidate &c : pool) {
        const PathView v = evidence.value(c.id.id);
        const QString lane = laneOf(c);
        if (v.state == PathState::Working)
            score[lane] = 0;
        else if (v.failStreak > 0 && score.value(lane, 1) != 0)
            score[lane] = 2;
    }
    return score;
}

// Round robin over kinds, stable across the legs of one attempt: a path's round is its place in its kind plus
// the paths of that kind already tried in this attempt, so after a kind had its turn the other kinds go first
// even though the order is computed afresh for every leg. Inside a round the kinds go by their evidence on
// this network, then by prior.
inline QList<RankedPath> interleaved(QList<RankedPath> in, const QHash<QString, double> &crowd,
                                     const QHash<QString, int> &laneScore, const QHash<QString, int> &laneTried)
{
    const auto less = [&crowd](const RankedPath &a, const RankedPath &b) { return priorLess(a, b, crowd); };
    std::sort(in.begin(), in.end(), less);
    QHash<QString, int> seen;
    QList<std::pair<int, RankedPath>> keyed;
    for (const RankedPath &r : in) {
        const QString lane = laneOf(r.path);
        keyed.append({ laneTried.value(lane) + seen[lane]++, r });
    }
    std::stable_sort(keyed.begin(), keyed.end(), [&](const auto &a, const auto &b) {
        if (a.first != b.first)
            return a.first < b.first;
        const int sa = laneScore.value(laneOf(a.second.path), 1), sb = laneScore.value(laneOf(b.second.path), 1);
        return sa != sb ? sa < sb : less(a.second, b.second);
    });
    QList<RankedPath> out;
    for (const auto &k : keyed)
        out << k.second;
    return out;
}

} // namespace detail

inline QList<RankedPath> selectPaths(const SelectInput &in)
{
    QList<RankedPath> exact, quarantined;
    // [preference level][group] for the sections before the quarantined tail; level 0 = the choice itself,
    // 1 = the chosen server's country, 2 = the rest
    QList<RankedPath> sec[3][5]; // 0 Working, 1 Unknown, 2 LastWave, 3 Suspect, 4 QuarantineOver
    const bool skipNeedingControlPlane = controlPlaneFilterActive(in.pool, in.mode, in.tried, in.controlPlane,
                                                                 in.choice.kind == UserChoice::Kind::ExactPath);
    for (const PathCandidate &c : in.pool) {
        if (!modeAllows(c.kind, in.mode) || in.tried.contains(c.id.id))
            continue;
        RankedPath r;
        r.path = c;
        r.view = in.evidence.value(c.id.id);
        if (in.choice.kind == UserChoice::Kind::ExactPath) {
            if (in.choice.pathIds.contains(c.id.id)) {
                r.group = SelectGroup::Exact;
                exact << r;
            }
            continue;
        }
        if (skipNeedingControlPlane && needsControlPlane(c))
            continue; // C1: cannot start on this network (no journal here: the engine counts and names the skip)
        r.preferred = isPreferred(in.choice, c);
        r.sameCountry = isSameCountryAsChoice(in.choice, c);
        const int p = r.preferred ? 0 : r.sameCountry ? 1 : 2;
        if (r.preferred && in.preferredRetryAfterMs > 0 && !r.view.inQuarantine && !r.view.refused
            && (r.view.state == PathState::Suspect || r.view.state == PathState::Dead)
            && in.nowMs - r.view.lastFailureMs >= in.preferredRetryAfterMs) {
            r.group = SelectGroup::Unknown; // R2: one real try in this attempt
            sec[0][1] << r;
            continue;
        }
        switch (r.view.state) {
        case PathState::Working: r.group = SelectGroup::Working; sec[p][0] << r; break;
        case PathState::Unknown:
            if (c.manualOnly && !r.preferred) {
                r.group = SelectGroup::LastWave;
                sec[p][2] << r;
            } else {
                r.group = SelectGroup::Unknown;
                sec[p][1] << r;
            }
            break;
        case PathState::Suspect: r.group = SelectGroup::Suspect; sec[p][3] << r; break;
        case PathState::Dead:
            if (r.view.inQuarantine) {
                r.group = SelectGroup::Quarantined;
                quarantined << r;
            } else {
                r.group = SelectGroup::QuarantineOver;
                sec[p][4] << r;
            }
            break;
        }
    }
    if (in.choice.kind == UserChoice::Kind::ExactPath) {
        // the transports of the chosen server: proven first, then by kind and server prior; dead last
        std::stable_sort(exact.begin(), exact.end(), [&in](const RankedPath &a, const RankedPath &b) {
            const auto rank = [](const PathView &v) {
                return v.state == PathState::Working ? 0 : v.state == PathState::Unknown ? 1 : v.state == PathState::Suspect ? 2 : 3;
            };
            if (rank(a.view) != rank(b.view))
                return rank(a.view) < rank(b.view);
            return detail::priorLess(a, b, in.crowd);
        });
        return exact;
    }

    const auto &crowd = in.crowd;
    const QHash<QString, int> lanes = detail::laneEvidence(in.pool, in.evidence);
    QHash<QString, int> lanesTried;
    for (const PathCandidate &c : in.pool)
        if (in.tried.contains(c.id.id))
            ++lanesTried[detail::laneOf(c)];
    const auto prior = [&crowd](const RankedPath &a, const RankedPath &b) { return detail::priorLess(a, b, crowd); };
    const auto triedOfLane = [&lanesTried](const RankedPath &r) { return lanesTried.value(detail::laneOf(r.path)); };
    // a kind that had its turn in this attempt waits for the others; data proofs keep their own measured time (a real
    // tunnel start outranks a probe's figure); probe proofs go in the Scanner's order (owner question 12.12, detail::workingLess)
    const auto working = [&](const RankedPath &a, const RankedPath &b) {
        return detail::workingLess(a, b, triedOfLane(a), triedOfLane(b), crowd);
    };
    const auto byTime = [&](qint64 PathView::*field) {
        return [&, field](const RankedPath &a, const RankedPath &b) {
            if (a.path.manualOnly != b.path.manualOnly)
                return !a.path.manualOnly;
            if (a.view.*field != b.view.*field)
                return a.view.*field < b.view.*field;
            return prior(a, b);
        };
    };

    // The preference applies INSIDE each evidence group (review E9 of 18.11): every path that carried data or is
    // untried here - preferred first - goes before any path that failed on this network, whatever its country,
    // so a preferred country's failed paths never burn the budget before the fallback.
    // working paths of a kind that is failing now (kLaneFailingNow tried in this attempt): behind the unknown ones
    QList<RankedPath> failingNow[3];
    for (int p = 0; p < 3; ++p) {
        auto &s = sec[p];
        QList<RankedPath> keep;
        for (const RankedPath &r : s[0])
            (!r.preferred && triedOfLane(r) >= kLaneFailingNow ? failingNow[p] : keep) << r;
        s[0] = keep;
        std::sort(s[0].begin(), s[0].end(), working);
        std::sort(failingNow[p].begin(), failingNow[p].end(), working);
        std::sort(s[3].begin(), s[3].end(), byTime(&PathView::lastFailureMs));
        std::sort(s[4].begin(), s[4].end(), byTime(&PathView::quarantineUntilMs));
    }
    const auto unknown = [&](int p, int g) {
        // C3: paths carrying the restricted-network prior lead, in their prior order; the rest is interleaved as usual
        QList<RankedPath> front, rest;
        for (const RankedPath &r : sec[p][g])
            (crowd.value(r.path.id.id) >= kPriorFirstCrowd ? front : rest) << r;
        std::sort(front.begin(), front.end(),
                  [&crowd](const RankedPath &a, const RankedPath &b) { return detail::priorLess(a, b, crowd); });
        return front + detail::interleaved(rest, crowd, lanes, lanesTried);
    };
    QList<RankedPath> out;
    // the choice itself; then what carried data here - the chosen country's first; then the untried paths the
    // same way; then the working paths of the kinds failing now; the last wave; what failed here
    out << sec[0][0] << unknown(0, 1) << sec[1][0] << sec[2][0] << unknown(1, 1) << unknown(2, 1)
        << failingNow[0] << failingNow[1] << failingNow[2]
        << unknown(0, 2) << unknown(1, 2) << unknown(2, 2)
        << sec[0][3] << sec[1][3] << sec[2][3] << sec[0][4] << sec[1][4] << sec[2][4];
    const auto byQuarantine = byTime(&PathView::quarantineUntilMs);
    std::sort(quarantined.begin(), quarantined.end(), [&](const RankedPath &a, const RankedPath &b) {
        if (a.preferred != b.preferred)
            return a.preferred;
        if (a.sameCountry != b.sameCountry)
            return a.sameCountry;
        return byQuarantine(a, b);
    });
    out << quarantined;
    return out;
}

// ---- Failover of a live session (owner decisions D1 and D4 of 12.12.2026; reliability audit F5, F6) ----------------
// How the attempt that follows a lost live session begins. Before this rule it always walked the ledger's order one
// path at a time, whatever the age of the proofs (Android 148 smoke 12.12: three provider legs of ~7 s with no data,
// then an AmneziaWG server with no data - 29 s). The race existed only in front of a tap.
//   Walk         - as before: the owner chooses from the order at once (the switch is off, no probe host, an exact
//                  server - the person's, nothing to race - or the same node is being raised again: a heal step of
//                  §20, not a switch; nothing to choose from).
//   KnownAtOnce  - the head of the order holds a FRESH proof on this network (PathView::freshProof: data within
//                  dataFreshMs, or a probe - the Scanner's, an earlier race's - within probeOkTtlMs): it starts at
//                  once, nothing is probed. Fresh evidence is used as it is.
//   RaceFirst    - nothing fresh is known: the candidates are probed NEXT to the tunnel that is still up (probes go
//                  beside it, CONNECT-INVARIANTS §32) and the owner's first leg goes to the first proven path; with
//                  no proof within the race's wait (PathRace.h hedgeAfterMs) the owner walks as before.
// The lost path itself is never a race candidate (§32 p. 3: the live node is not probed with the device's key from
// another socket) - the engine leaves it out of the order it passes here.
enum class FailoverStart { Walk, KnownAtOnce, RaceFirst };

inline const char *failoverStartName(FailoverStart s)
{
    switch (s) {
    case FailoverStart::Walk: return "walk";
    case FailoverStart::KnownAtOnce: return "known";
    case FailoverStart::RaceFirst: return "race";
    }
    return "";
}

struct FailoverStartInput {
    bool raceOn = false;        // server switch features.failover_race_<platform>
    bool proberAvailable = false; // a probe host exists on this platform / build (IPathProber::caps().available)
    bool exactChoice = false;   // the person's exact server: never anything else
    bool sameNodeReup = false;  // §20 step 2: the lost node is raised again first, nothing recorded against it
    bool networkUsable = false;
    bool headKnown = false;     // there is an order and its head is "working" here
    bool headFresh = false;     // ... with a fresh proof (PathView::freshProof)
    bool haveCandidates = false; // the order is not empty
};

inline FailoverStart decideFailoverStart(const FailoverStartInput &in)
{
    if (!in.raceOn || !in.proberAvailable || in.exactChoice || in.sameNodeReup || !in.networkUsable
        || !in.haveCandidates)
        return FailoverStart::Walk;
    if (in.headKnown && in.headFresh)
        return FailoverStart::KnownAtOnce;
    return FailoverStart::RaceFirst;
}

// The order a probe race takes its candidates in: one of each kind before the second of any (stable inside a kind).
// A race with a byte cap (cellular) then spends it on DIFFERENT kinds instead of on several servers that share one
// fate - device round 19.11, LTE in Xray mode: two probes of our Xray listeners (one entry, closed by the operator
// at that hour) took the whole cap and no provider path was probed at all.
inline QList<PathCandidate> raceSpread(const QList<PathCandidate> &order)
{
    QHash<QString, int> seen;
    QList<std::pair<int, PathCandidate>> keyed;
    for (const PathCandidate &c : order)
        keyed.append({ seen[detail::laneOf(c)]++, c });
    std::stable_sort(keyed.begin(), keyed.end(), [](const auto &a, const auto &b) { return a.first < b.first; });
    QList<PathCandidate> out;
    for (const auto &k : keyed)
        out << k.second;
    return out;
}

} // namespace avpn::path
