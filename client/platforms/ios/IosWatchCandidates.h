// client/platforms/ios/IosWatchCandidates.h
//
// AVPN (reliability audit 12.12.2026, F3; owner decision D2): which servers the app hands to the iPhone tunnel
// extension for its own in-place switch (stage 2 of the data watch, TribeWatchPlan.json `candidates`).
//
// Why: with the app suspended, a dead node was healed only on the same node, forever (the extension's switch existed
// but the app wrote no candidates, AvpnEngineQml::writeTunnelWatchPlan). The owner asked that a lost connection be
// moved to a working server in the background. The attempt owner (path engine) stays the one that chooses: the
// candidates are ITS order (path::selectPaths with the person's choice and the mode in force), cut to what this
// device has PROVEN on the current network (ledger group "working": a data proof through the tunnel, or a Scanner /
// race probe proof, still valid), younger than ios_tw_candidate_proof_max_age_h, and switchable in place (own
// AmneziaWG node, the same DNS / MTU / routed ranges as the running session). The extension then judges each switch
// with its own probe and keeps its own budgets (ios_tw_max_switches, ios_tw_switch_max_per_hour, the switch lease).
// When the app returns it adopts the node the tunnel stands on as a leg of a new attempt with one data check.
//
// Pure: QtCore only, no clocks, no I/O. Tests: tests/IosWatchCandidatesTests.cpp (run_ios_watch_candidates_checks.sh).
#pragma once

#include "../../core/serviceEngine/TunnelWatchPlan.h"
#include "../../core/serviceEngine/path/PathSelect.h"

#include <QHash>
#include <QJsonObject>
#include <QList>
#include <QSet>
#include <QString>
#include <QStringList>

#include <algorithm>

namespace avpn_ios {

// numbers.ios_tw_candidate_proof_max_age_h: how old the newest proof of a path on this network may be for the path
// to be offered to the extension. Default 24 h, clamped to [1, 168]; a non-number gives the default. The app may stay
// suspended for the whole switch lease and the extension reads no deadline of a proof, so the lease written with the
// spares never outlives their proofs (pickWatchCandidates: leaseUntilMs).
inline constexpr double kWatchCandidateProofMaxAgeDefaultH = 24.0;
inline qint64 watchCandidateProofMaxAgeMs(double hours)
{
    if (!(hours == hours)) // NaN
        hours = kWatchCandidateProofMaxAgeDefaultH;
    const double h = std::clamp(hours, 1.0, 168.0);
    return qint64(h * 3600.0 * 1000.0);
}

// The keys of a node's own half of the configuration (AwgConfigBuilder::buildInner): its endpoint, keys and AmneziaWG
// parameters. Nothing of the device (private key, tunnel address) and nothing the session keeps (DNS, MTU, routes).
// The extension accepts exactly these (TribeWatchCandidate.interfaceKeys + peerKeys).
inline const QStringList &watchCandidatePeerKeys()
{
    static const QStringList keys{
        QStringLiteral("hostName"), QStringLiteral("port"), QStringLiteral("server_pub_key"), QStringLiteral("psk_key"),
        QStringLiteral("persistent_keep_alive"),
        QStringLiteral("Jc"), QStringLiteral("Jmin"), QStringLiteral("Jmax"), QStringLiteral("S1"), QStringLiteral("S2"),
        QStringLiteral("S3"), QStringLiteral("S4"), QStringLiteral("H1"), QStringLiteral("H2"), QStringLiteral("H3"),
        QStringLiteral("H4"), QStringLiteral("I1"), QStringLiteral("I2"), QStringLiteral("I3"), QStringLiteral("I4"),
        QStringLiteral("I5"), QStringLiteral("HeaderProtectionKey"), QStringLiteral("ContentPaddingAddition"),
        QStringLiteral("RekeyAfterTime"), QStringLiteral("RekeyTimeout"), QStringLiteral("RejectAfterTime"),
        QStringLiteral("KeepaliveTimeout"), QStringLiteral("MaxHandshakeAttempts"), QStringLiteral("RandomTrailers"),
        QStringLiteral("DisableCookies"),
    };
    return keys;
}

// Numbers become strings (the extension reads strings); empty values and every other key are left out.
inline QJsonObject watchCandidatePeer(const QJsonObject &inner)
{
    QJsonObject peer;
    for (const QString &key : watchCandidatePeerKeys()) {
        const QJsonValue v = inner.value(key);
        const QString text = v.isString() ? v.toString().trimmed()
                           : v.isDouble() ? QString::number(qint64(v.toDouble())) : QString();
        if (!text.isEmpty())
            peer.insert(key, text);
    }
    return peer;
}

// A switch in place keeps the session's interface: only a node whose configuration has the same DNS, MTU, address
// and routed ranges qualifies (what the builder really emits for both nodes, its defaults included).
inline QStringList watchCandidateSessionLines(const QJsonObject &inner)
{
    QStringList out;
    const QStringList lines = inner.value(QStringLiteral("config")).toString().split(QLatin1Char('\n'));
    for (const QString &line : lines) {
        const QString t = line.trimmed();
        for (const char *key : {"DNS = ", "MTU = ", "Address = ", "AllowedIPs = "})
            if (t.startsWith(QLatin1String(key)))
                out.append(t);
    }
    return out;
}

inline bool watchCandidateInPlace(const QJsonObject &sessionInner, const QJsonObject &candidateInner)
{
    const QStringList session = watchCandidateSessionLines(sessionInner);
    if (session.isEmpty() || session != watchCandidateSessionLines(candidateInner))
        return false;
    for (const char *key : {"mtu", "allowed_ips", "client_ip"})
        if (sessionInner.value(QLatin1String(key)) != candidateInner.value(QLatin1String(key)))
            return false;
    return true;
}

struct WatchCandidateInputs {
    bool watch = false;          // features.ios_tunnel_watch
    bool watchSwitch = false;    // features.ios_tunnel_watch_switch (frozen to false on a cached config)
    avpn::path::LedgerTunables ttl;
    qint64 nowMs = 0;            // the ledger's wall clock
    qint64 proofMaxAgeMs = 0;    // watchCandidateProofMaxAgeMs(numbers.ios_tw_candidate_proof_max_age_h)
    qint64 leaseMs = 0;          // how long the plan lets the extension switch (numbers.ios_tw_switch_lease_min)
    // The running session: its path id (engine node id) and kind, and its configuration (buildInner).
    QString sessionPathId;
    avpn::path::PathKind sessionKind = avpn::path::PathKind::OwnAwg;
    QJsonObject sessionInner;
    // What the attempt owner would rank (ServiceEngine::pathPool's admission rule, the ledger view of the current
    // network, the person's choice, the mode in force).
    QList<avpn::path::PathCandidate> pool;
    QHash<QString, avpn::path::PathView> evidence;
    QHash<QString, qint64> probeOkMs; // lastSuccessMs can hide a still-valid older probe
    avpn::path::UserChoice choice;
    avpn::TransportMode mode = avpn::TransportMode::Auto;
    // buildInner of each own AmneziaWG path of the pool, by path id (missing = not offered) and its country.
    QHash<QString, QJsonObject> inners;
    // Paths never offered in this plan: the node the extension has just left for want of data (an adopted switch) -
    // the app's ledger still holds that node's earlier proof, the extension's verdict never reached it.
    QSet<QString> excluded;
};

struct WatchCandidatePick {
    QList<avpn::WatchPlanCandidate> candidates;
    QString why;        // ok / flag_off / session_unknown / session_not_awg / exact_choice / mode / none_proven
    int working = 0;    // own AmneziaWG paths the owner ranks "working" here (before the age and in-place cuts)
    int tooOld = 0;
    int notInPlace = 0;
    // > 0: the plan's switch lease must end here (the freshest offered proof leaves the window before the lease the
    // server set would); 0 = the server's lease stands. Carried to WatchPlanInputs::switchLeaseCapMs.
    qint64 leaseUntilMs = 0;
};

// The one decision. Empty with a reason when nothing may be offered:
//  - flag_off: either switch is off (the plan then carries no node of any kind, its keys never lie in the file);
//  - session_unknown: the node the tunnel stands on is not in the pool the app holds (dropped from the subscription):
//    its interface cannot be compared, so no switch can be proven to be in place;
//  - session_not_awg: the extension can switch only an AmneziaWG session in place (own Xray and provider sessions
//    have no in-place switch; their extension never moves the tunnel);
//  - exact_choice: the person chose an exact path (a Scanner row, a server tapped in this run) - the owner never falls
//    back to another server for it, so neither may the extension;
//  - mode: the transport mode in force does not allow our AmneziaWG paths;
//  - none_proven: nothing proven here passes the cuts.
inline WatchCandidatePick pickWatchCandidates(const WatchCandidateInputs &in)
{
    using namespace avpn::path;
    WatchCandidatePick out;
    if (!in.watch || !in.watchSwitch) {
        out.why = QStringLiteral("flag_off");
        return out;
    }
    if (in.sessionKind == PathKind::OwnAwg && !in.sessionPathId.isEmpty() && in.sessionInner.isEmpty()) {
        out.why = QStringLiteral("session_unknown");
        return out;
    }
    if (in.sessionKind != PathKind::OwnAwg || in.sessionPathId.isEmpty() || in.sessionInner.isEmpty()) {
        out.why = QStringLiteral("session_not_awg");
        return out;
    }
    if (in.choice.kind == UserChoice::Kind::ExactPath) {
        out.why = QStringLiteral("exact_choice");
        return out;
    }
    if (!modeAllows(PathKind::OwnAwg, in.mode)) {
        out.why = QStringLiteral("mode");
        return out;
    }
    SelectInput s;
    s.pool = in.pool;
    s.evidence = in.evidence;
    s.choice = in.choice;
    s.mode = in.mode;
    s.tried.insert(in.sessionPathId); // the node the tunnel stands on is not a spare
    for (const QString &id : in.excluded)
        s.tried.insert(id);
    s.nowMs = in.nowMs;
    const int sessionNode = avpn::watchPlanNodeId(in.sessionPathId);
    // Every spare that qualifies now, in the owner's order, with the moment its proof leaves the window.
    struct Eligible {
        avpn::WatchPlanCandidate candidate;
        qint64 proofUntilMs;
    };
    QList<Eligible> eligible;
    for (const RankedPath &r : selectPaths(s)) {
        if (r.group != SelectGroup::Working || r.path.kind != PathKind::OwnAwg)
            continue;
        const int node = avpn::watchPlanNodeId(r.path.id.id);
        if (node <= 0 || node == sessionNode || r.path.id.id.contains(QLatin1Char(':')) || in.excluded.contains(r.path.id.id))
            continue;
        if (r.view.refused || r.view.inQuarantine || r.view.strength == EvidenceStrength::None)
            continue; // never with a failure or a refusal running (the "working" group has none; kept explicit)
        ++out.working;
        // Each success has its own lifetime. A newer scanner pass cannot renew an older data proof.
        const auto expiry = [&](qint64 at, qint64 ttl) -> qint64 {
            if (at <= 0 || at > in.nowMs)
                return 0;
            return at + std::min<qint64>({ttl, in.proofMaxAgeMs, in.ttl.evidenceTtlMs});
        };
        qint64 proofUntil = expiry(r.view.dataOkMs, in.ttl.dataOkTtlMs);
        if (r.view.probeValid)
            proofUntil = std::max(proofUntil, expiry(in.probeOkMs.value(r.path.id.id), in.ttl.probeOkTtlMs));
        if (proofUntil <= in.nowMs) {
            ++out.tooOld;
            continue;
        }
        const auto inner = in.inners.constFind(r.path.id.id);
        if (inner == in.inners.constEnd() || !watchCandidateInPlace(in.sessionInner, *inner)) {
            ++out.notInPlace;
            continue;
        }
        const QJsonObject peer = watchCandidatePeer(*inner);
        if (peer.isEmpty())
            continue;
        bool dup = false;
        for (const Eligible &e : eligible)
            dup = dup || avpn::watchPlanNodeId(e.candidate.nodeId) == node;
        if (dup)
            continue;
        eligible.append({{r.path.id.id, r.path.country, peer}, proofUntil});
    }
    // The extension reads no deadline of a proof - the plan's switch lease is the only one it obeys, shared by all the
    // spares. So the lease never outlives the proof of a spare it carries: it ends at the lease the server set when a
    // spare's proof lasts that long (the spares that do not are left out), otherwise at the end of the freshest proof
    // (only the freshest spares go, under a lease cut to that moment).
    qint64 until = 0;
    if (in.leaseMs > 0 && !eligible.isEmpty()) {
        const qint64 leaseEnd = in.nowMs + in.leaseMs;
        for (const Eligible &e : eligible)
            until = std::max(until, std::min(e.proofUntilMs, leaseEnd));
        out.leaseUntilMs = until < leaseEnd ? until : 0;
    }
    for (const Eligible &e : eligible) {
        if (until > 0 && e.proofUntilMs < until) {
            ++out.tooOld;
            continue;
        }
        if (out.candidates.size() < avpn::kWatchPlanMaxCandidates)
            out.candidates.append(e.candidate);
    }
    out.why = out.candidates.isEmpty() ? QStringLiteral("none_proven") : QStringLiteral("ok");
    return out;
}

// One journal line per plan write that looked for candidates (labels and node ids only: no endpoint, no key).
inline QString watchCandidateJournalLine(const WatchCandidatePick &p, const QString &why)
{
    QStringList ids;
    for (const avpn::WatchPlanCandidate &c : p.candidates)
        ids.append(c.nodeId);
    return QStringLiteral("watch_candidates n=%1 result=%2 working=%3 too_old=%4 not_in_place=%5 ids=%6 at=%7")
        .arg(p.candidates.size())
        .arg(p.why)
        .arg(p.working)
        .arg(p.tooOld)
        .arg(p.notInPlace)
        .arg(ids.isEmpty() ? QStringLiteral("-") : ids.join(QLatin1Char(',')), why);
}

} // namespace avpn_ios
