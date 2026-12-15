// AVPN (reliability audit 12.12.2026, F3 / D2): checks of IosWatchCandidates.h - which servers the app hands to the
// iPhone tunnel extension for its own in-place switch. Built with the real AwgConfigBuilder (the in-place rule compares
// what the builder really emits). Build/run: tests/run_ios_watch_candidates_checks.sh. QtCore only.
//
// What a mistake here costs: an unproven or dead server in the plan moves a suspended phone to a node that does not
// work here; a server with other DNS / MTU / routes breaks the session's network settings; a candidate written with a
// switch off leaves a node's keys in the shared file; a candidate against the person's exact choice moves them off the
// server they asked for.
#include "../IosWatchCandidates.h"
#include "../../../core/serviceEngine/AwgConfigBuilder.h"

#include <cstdio>

static int failures = 0;
static int total = 0;

#define CHECK(cond, msg)                                                                           \
    do {                                                                                           \
        ++total;                                                                                   \
        if (!(cond)) {                                                                             \
            std::printf("FAIL - %s (line %d)\n", msg, __LINE__);                                   \
            ++failures;                                                                            \
        }                                                                                          \
    } while (0)

using namespace avpn;
using namespace avpn::path;
using namespace avpn_ios;

static const qint64 kNow = 1765560000000LL; // 12.12.2026
static const qint64 kHour = 3600LL * 1000LL;
// 32 bytes, base64
static const char *kKey = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

static SubscriptionNode awgNode(const QString &id, const QString &cc, const QString &host)
{
    SubscriptionNode n;
    n.nodeId = id;
    n.countryCode = cc;
    n.endpoint = host + QStringLiteral(":585");
    n.serverPubkey = QString::fromLatin1(kKey);
    n.presharedKey = QString::fromLatin1(kKey);
    n.awg.Jc = 4; n.awg.Jmin = 40; n.awg.Jmax = 70; n.awg.S1 = 10; n.awg.S2 = 20;
    n.awg.H1 = 1; n.awg.H2 = 2; n.awg.H3 = 3; n.awg.H4 = 4;
    n.dns = {QStringLiteral("1.1.1.1"), QStringLiteral("1.0.0.1")};
    n.allowedIps = {QStringLiteral("0.0.0.0/0"), QStringLiteral("::/0")};
    n.mtu = 1280;
    return n;
}

static SubscriptionNode xrayNode(const QString &id, const QString &cc)
{
    SubscriptionNode n = awgNode(id, cc, QStringLiteral("x.example.net"));
    n.proto = QStringLiteral("xray");
    n.xray = XrayParams{};
    return n;
}

static PathView working(qint64 provenAgoMs, EvidenceStrength strength = EvidenceStrength::Data, int speedMs = 900)
{
    PathView v;
    v.state = PathState::Working;
    v.strength = strength;
    v.lastSuccessMs = kNow - provenAgoMs;
    v.dataOkMs = strength == EvidenceStrength::Data ? v.lastSuccessMs : 0;
    v.probeValid = strength == EvidenceStrength::Probe;
    v.speedMs = speedMs;
    return v;
}

static PathView suspect()
{
    PathView v;
    v.state = PathState::Suspect;
    v.failStreak = 1;
    v.lastFailureMs = kNow - 60000;
    return v;
}

static PathView dead()
{
    PathView v;
    v.state = PathState::Dead;
    v.failStreak = 2;
    v.inQuarantine = true;
    v.quarantineUntilMs = kNow + kHour;
    return v;
}

struct Fixture {
    WatchCandidateInputs in;
    void add(const SubscriptionNode &n, const PathView &v)
    {
        const PathCandidate c = pathCandidateFromNode(n);
        in.pool << c;
        in.evidence.insert(c.id.id, v);
        if (v.probeValid)
            in.probeOkMs.insert(c.id.id, v.lastSuccessMs);
        if (c.kind == PathKind::OwnAwg)
            in.inners.insert(c.id.id, AwgConfigBuilder::buildInner({}, n, {}));
    }
};

static Fixture baseFixture()
{
    Fixture f;
    f.in.watch = true;
    f.in.watchSwitch = true;
    f.in.nowMs = kNow;
    f.in.proofMaxAgeMs = watchCandidateProofMaxAgeMs(24);
    const SubscriptionNode session = awgNode(QStringLiteral("17"), QStringLiteral("EE"), QStringLiteral("ee3.example.net"));
    f.in.sessionPathId = session.nodeId;
    f.in.sessionKind = PathKind::OwnAwg;
    f.in.sessionInner = AwgConfigBuilder::buildInner({}, session, {});
    f.add(session, working(2 * kHour));
    return f;
}

static QStringList ids(const WatchCandidatePick &p)
{
    QStringList out;
    for (const WatchPlanCandidate &c : p.candidates)
        out << c.nodeId;
    return out;
}

static void clamps()
{
    CHECK(watchCandidateProofMaxAgeMs(24) == 24 * kHour, "default 24 h");
    CHECK(watchCandidateProofMaxAgeMs(0) == 1 * kHour, "floor 1 h");
    CHECK(watchCandidateProofMaxAgeMs(-5) == 1 * kHour, "negative = floor");
    CHECK(watchCandidateProofMaxAgeMs(10000) == 168 * kHour, "ceiling 168 h");
    CHECK(watchCandidateProofMaxAgeMs(std::numeric_limits<double>::quiet_NaN()) == 24 * kHour, "NaN = default");
}

static void gates()
{
    Fixture f = baseFixture();
    f.add(awgNode(QStringLiteral("18"), QStringLiteral("SE"), QStringLiteral("se1.example.net")), working(kHour));

    WatchCandidateInputs in = f.in;
    in.watchSwitch = false;
    WatchCandidatePick p = pickWatchCandidates(in);
    CHECK(p.candidates.isEmpty() && p.why == QLatin1String("flag_off"), "switch key off: no node at all");
    in = f.in;
    in.watch = false;
    p = pickWatchCandidates(in);
    CHECK(p.candidates.isEmpty() && p.why == QLatin1String("flag_off"), "watch key off: no node at all");

    in = f.in;
    in.sessionKind = PathKind::OwnXray;
    in.sessionPathId = QStringLiteral("17:xray");
    p = pickWatchCandidates(in);
    CHECK(p.candidates.isEmpty() && p.why == QLatin1String("session_not_awg"), "an Xray session has no in-place switch");
    in = f.in;
    in.sessionKind = PathKind::Provider;
    p = pickWatchCandidates(in);
    CHECK(p.why == QLatin1String("session_not_awg"), "a provider session has no in-place switch");
    in = f.in;
    in.sessionInner = {};
    p = pickWatchCandidates(in);
    CHECK(p.candidates.isEmpty() && p.why == QLatin1String("session_unknown"),
          "the session's node is not in the pool (no configuration to compare): nothing");
    in = f.in;
    in.sessionPathId = {};
    in.sessionInner = {};
    p = pickWatchCandidates(in);
    CHECK(p.candidates.isEmpty() && p.why == QLatin1String("session_not_awg"), "no session at all: nothing");

    in = f.in;
    in.choice = UserChoice::exactPath(QStringLiteral("17"));
    p = pickWatchCandidates(in);
    CHECK(p.candidates.isEmpty() && p.why == QLatin1String("exact_choice"), "an exact choice is never left by the extension");

    in = f.in;
    in.mode = TransportMode::Xray;
    p = pickWatchCandidates(in);
    CHECK(p.candidates.isEmpty() && p.why == QLatin1String("mode"), "mode Xray: no AmneziaWG spare");

    in = f.in;
    in.mode = TransportMode::Awg;
    p = pickWatchCandidates(in);
    CHECK(ids(p) == QStringList{QStringLiteral("18")} && p.why == QLatin1String("ok"), "mode Amnezia: AmneziaWG spares");
}

static void provenOnly()
{
    Fixture f = baseFixture();
    f.add(awgNode(QStringLiteral("18"), QStringLiteral("SE"), QStringLiteral("se1.example.net")), working(kHour));
    f.add(awgNode(QStringLiteral("19"), QStringLiteral("US"), QStringLiteral("us2.example.net")), PathView{}); // unknown here
    f.add(awgNode(QStringLiteral("20"), QStringLiteral("FI"), QStringLiteral("fi3.example.net")), suspect());
    f.add(awgNode(QStringLiteral("11"), QStringLiteral("FI"), QStringLiteral("fi1.example.net")), dead());
    f.add(xrayNode(QStringLiteral("18:xray"), QStringLiteral("SE")), working(60000));
    const WatchCandidatePick p = pickWatchCandidates(f.in);
    CHECK(ids(p) == QStringList{QStringLiteral("18")}, "only the proven AmneziaWG spare: unknown, suspect, dead and Xray are not offered");
    CHECK(p.working == 1, "one working AmneziaWG spare counted");
    CHECK(!ids(p).contains(QStringLiteral("17")), "the node the tunnel stands on is not a spare");
    const QString line = watchCandidateJournalLine(p, QStringLiteral("start"));
    CHECK(line == QLatin1String("watch_candidates n=1 result=ok working=1 too_old=0 not_in_place=0 ids=18 at=start"),
          "journal line: ids and counts only");
    CHECK(!line.contains(QLatin1String("example.net")) && !line.contains(QLatin1String(kKey)), "no endpoint or key in the journal");
}

static void ageCut()
{
    Fixture f = baseFixture();
    f.add(awgNode(QStringLiteral("18"), QStringLiteral("SE"), QStringLiteral("se1.example.net")), working(30 * kHour));
    f.add(awgNode(QStringLiteral("19"), QStringLiteral("US"), QStringLiteral("us2.example.net")), working(5 * 60000, EvidenceStrength::Probe));
    WatchCandidatePick p = pickWatchCandidates(f.in);
    CHECK(ids(p) == QStringList{QStringLiteral("19")}, "a 30 h old proof is too old at 24 h; a 5 min Scanner probe proof counts");
    CHECK(p.tooOld == 1, "the old one is counted as too old");
    f.in.leaseMs = 6 * kHour;
    CHECK(pickWatchCandidates(f.in).leaseUntilMs == kNow + 5 * 60000, "a five minute old scanner proof has only five minutes left");
    f.in.ttl.probeOkTtlMs = 5 * 60000;
    CHECK(pickWatchCandidates(f.in).candidates.isEmpty(), "a tuned probe lifetime ends at its deadline");
    f.in.ttl.probeOkTtlMs = 10 * 60000;
    f.in.leaseMs = 0;
    f.in.proofMaxAgeMs = watchCandidateProofMaxAgeMs(48);
    p = pickWatchCandidates(f.in);
    CHECK(ids(p).size() == 2, "the server number widens the window");
    Fixture mixed = baseFixture();
    mixed.in.ttl.dataOkTtlMs = kHour;
    mixed.in.ttl.probeOkTtlMs = 24 * kHour;
    mixed.in.leaseMs = 6 * kHour;
    PathView both = working(59 * 60000);
    both.probeValid = true;
    mixed.add(awgNode(QStringLiteral("18"), QStringLiteral("SE"), QStringLiteral("se1.example.net")), both);
    mixed.in.probeOkMs.insert(QStringLiteral("18"), kNow - 2 * kHour);
    const auto picked = pickWatchCandidates(mixed.in);
    CHECK(ids(picked).size() == 1 && picked.leaseUntilMs == 0, "an older 2h probe still covers the full lease under a 24h probe TTL");
}

// Review 12.12 (Sol F1): the app may stay suspended for the whole switch lease, and the extension reads no deadline of
// a proof - so a proof is offered only if it is still inside the window when the lease that carries it lapses.
static void leaseCut()
{
    // Followup R1: the only spare, proven 20 h ago, is still offered - under a lease cut to the end of its proof
    // (4 h), so a server that dies an hour later is still left for it.
    Fixture one = baseFixture();
    one.add(awgNode(QStringLiteral("19"), QStringLiteral("US"), QStringLiteral("us2.example.net")), working(20 * kHour));
    one.in.leaseMs = 6 * kHour;
    WatchCandidatePick p = pickWatchCandidates(one.in);
    CHECK(ids(p) == QStringList{QStringLiteral("19")}, "the only spare, 20 h old, is offered");
    CHECK(p.leaseUntilMs == kNow + 4 * kHour, "under a lease that ends with its proof");

    Fixture f = baseFixture();
    f.add(awgNode(QStringLiteral("18"), QStringLiteral("SE"), QStringLiteral("se1.example.net")), working(24 * kHour - 60000));
    f.add(awgNode(QStringLiteral("19"), QStringLiteral("US"), QStringLiteral("us2.example.net")), working(17 * kHour));
    p = pickWatchCandidates(f.in);
    CHECK(ids(p).size() == 2 && p.leaseUntilMs == 0, "no lease given: the window is measured at the write (as before)");
    f.in.leaseMs = 6 * kHour;
    p = pickWatchCandidates(f.in);
    CHECK(ids(p) == QStringList{QStringLiteral("19")} && p.leaseUntilMs == 0,
          "the 17 h proof lasts the 6 h lease: it goes under the server's lease; the 23 h 59 min one lapses inside it");
    CHECK(p.tooOld == 1, "the 23 h 59 min proof is counted as too old");
    f.in.leaseMs = 10 * kHour;
    p = pickWatchCandidates(f.in);
    CHECK(ids(p) == QStringList{QStringLiteral("19")} && p.leaseUntilMs == kNow + 7 * kHour,
          "none lasts a 10 h lease: only the freshest goes, under a lease that ends with its proof (7 h)");

    // One spare lasts the whole lease: the server's lease stands, the ones that would lapse inside it are left out.
    f.add(awgNode(QStringLiteral("20"), QStringLiteral("FI"), QStringLiteral("fi3.example.net")), working(kHour));
    f.in.leaseMs = 8 * kHour;
    p = pickWatchCandidates(f.in);
    CHECK(ids(p) == QStringList{QStringLiteral("20")} && p.leaseUntilMs == 0, "a fresh spare keeps the full lease; older ones lapse inside it");
    CHECK(p.tooOld == 2, "both lapsing proofs counted as too old");

    f.in.leaseMs = -5;
    p = pickWatchCandidates(f.in);
    CHECK(ids(p).size() == 3 && p.leaseUntilMs == 0, "a negative lease is no lease");

    // Never a proof that has already left the window.
    Fixture old = baseFixture();
    old.add(awgNode(QStringLiteral("18"), QStringLiteral("SE"), QStringLiteral("se1.example.net")), working(25 * kHour));
    old.in.leaseMs = 6 * kHour;
    p = pickWatchCandidates(old.in);
    CHECK(ids(p).isEmpty() && p.leaseUntilMs == 0 && p.why == QLatin1String("none_proven"), "an expired proof: nothing, no cap");
}

// Review 12.12 (Neon F2): after an adopted switch the plan is rewritten at once; the node the extension has just left
// for want of data still has its earlier proof in the app's ledger and must not come back as a spare.
static void leftNodeExcluded()
{
    Fixture f = baseFixture();
    f.add(awgNode(QStringLiteral("18"), QStringLiteral("SE"), QStringLiteral("se1.example.net")), working(kHour));
    f.add(awgNode(QStringLiteral("19"), QStringLiteral("US"), QStringLiteral("us2.example.net")), working(2 * kHour));
    WatchCandidatePick p = pickWatchCandidates(f.in);
    CHECK(ids(p) == (QStringList{QStringLiteral("18"), QStringLiteral("19")}), "both proven spares without an exclusion");
    f.in.excluded.insert(QStringLiteral("18"));
    p = pickWatchCandidates(f.in);
    CHECK(ids(p) == QStringList{QStringLiteral("19")}, "the left node is never offered back");
    f.in.excluded = {QStringLiteral("18"), QStringLiteral("19")};
    p = pickWatchCandidates(f.in);
    CHECK(ids(p).isEmpty() && p.why == QLatin1String("none_proven"), "only the left node proven: nothing");
}

static void inPlace()
{
    Fixture f = baseFixture();
    SubscriptionNode otherDns = awgNode(QStringLiteral("18"), QStringLiteral("SE"), QStringLiteral("se1.example.net"));
    otherDns.dns = {QStringLiteral("8.8.8.8"), QStringLiteral("8.8.4.4")};
    SubscriptionNode otherMtu = awgNode(QStringLiteral("19"), QStringLiteral("US"), QStringLiteral("us2.example.net"));
    otherMtu.mtu = 1420;
    SubscriptionNode otherRoutes = awgNode(QStringLiteral("20"), QStringLiteral("FI"), QStringLiteral("fi3.example.net"));
    otherRoutes.allowedIps = {QStringLiteral("0.0.0.0/0")};
    SubscriptionNode same = awgNode(QStringLiteral("11"), QStringLiteral("FI"), QStringLiteral("fi1.example.net"));
    same.awg.Jc = 7; // its own AmneziaWG parameters are its own: they travel with the candidate
    f.add(otherDns, working(kHour));
    f.add(otherMtu, working(kHour));
    f.add(otherRoutes, working(kHour));
    f.add(same, working(kHour));
    const WatchCandidatePick p = pickWatchCandidates(f.in);
    CHECK(ids(p) == QStringList{QStringLiteral("11")}, "other DNS, MTU or routes: the switch is the app's own, not the extension's");
    CHECK(p.notInPlace == 3, "three cut as not in place");
    const QJsonObject peer = p.candidates.value(0).peer;
    CHECK(peer.value(QStringLiteral("Jc")).toString() == QLatin1String("7"), "the node's own AmneziaWG parameters, as strings");
    CHECK(peer.value(QStringLiteral("hostName")).toString() == QLatin1String("fi1.example.net")
              && peer.value(QStringLiteral("port")).toString() == QLatin1String("585"), "endpoint as host and port strings");
    CHECK(peer.value(QStringLiteral("server_pub_key")).toString() == QLatin1String(kKey)
              && peer.value(QStringLiteral("psk_key")).toString() == QLatin1String(kKey), "keys present");
    CHECK(!peer.contains(QStringLiteral("client_priv_key")) && !peer.contains(QStringLiteral("client_ip"))
              && !peer.contains(QStringLiteral("config")) && !peer.contains(QStringLiteral("allowed_ips")),
          "nothing of the device or of the session goes into the candidate");
    CHECK(p.candidates.value(0).country == QLatin1String("FI"), "country travels for the extension's journal");
}

static void ownerOrderAndCap()
{
    Fixture f = baseFixture();
    // Owner's Auto order inside "working": data proof before probe proof, then faster.
    f.add(awgNode(QStringLiteral("21"), QStringLiteral("DE"), QStringLiteral("de.example.net")), working(60000, EvidenceStrength::Probe, 300));
    f.add(awgNode(QStringLiteral("22"), QStringLiteral("SE"), QStringLiteral("se.example.net")), working(kHour, EvidenceStrength::Data, 3000));
    f.add(awgNode(QStringLiteral("23"), QStringLiteral("FI"), QStringLiteral("fi.example.net")), working(kHour, EvidenceStrength::Data, 800));
    for (int i = 0; i < 6; ++i)
        f.add(awgNode(QString::number(30 + i), QStringLiteral("NL"), QStringLiteral("nl%1.example.net").arg(i)),
              working(2 * kHour, EvidenceStrength::Data, 5000 + i * 1000));
    WatchCandidatePick p = pickWatchCandidates(f.in);
    CHECK(p.candidates.size() == kWatchPlanMaxCandidates, "at most five spares");
    CHECK(ids(p).value(0) == QLatin1String("23") && ids(p).value(1) == QLatin1String("22"),
          "the owner's order: data proof first, the faster first");
    CHECK(!ids(p).contains(QStringLiteral("21")) || ids(p).indexOf(QStringLiteral("21")) > 1, "a probe proof after the data proofs");

    // A preferred country goes first, as the owner's own walk would.
    f.in.choice = UserChoice::preferCountry(QStringLiteral("NL"));
    p = pickWatchCandidates(f.in);
    CHECK(ids(p).value(0).startsWith(QLatin1String("3")), "the preferred country leads");

    // The same node id twice (pool hiccup) is offered once.
    Fixture g = baseFixture();
    g.add(awgNode(QStringLiteral("18"), QStringLiteral("SE"), QStringLiteral("se1.example.net")), working(kHour));
    g.in.pool << g.in.pool.last();
    p = pickWatchCandidates(g.in);
    CHECK(ids(p) == QStringList{QStringLiteral("18")}, "no duplicate node");
}

static void planCarriesThem()
{
    Fixture f = baseFixture();
    f.add(awgNode(QStringLiteral("18"), QStringLiteral("SE"), QStringLiteral("se1.example.net")), working(kHour));
    const WatchCandidatePick p = pickWatchCandidates(f.in);
    WatchPlanInputs plan;
    plan.nowMs = kNow;
    plan.watch = true;
    plan.watchSwitch = true;
    plan.proofNet = QStringLiteral("wifi");
    plan.candidates = p.candidates;
    const QJsonObject json = buildWatchPlan(plan);
    CHECK(json.value(QStringLiteral("proof_net")).toString() == plan.proofNet, "the plan carries the proof network");
    const QJsonArray arr = json.value(QStringLiteral("candidates")).toArray();
    CHECK(arr.size() == 1 && arr.at(0).toObject().value(QStringLiteral("node_id")).toInt() == 18,
          "the plan writes the picked spare with its integer node id");
    CHECK(json.value(QStringLiteral("switch_lease_until_ms")).toDouble() > double(kNow), "a lease is written with the spares");
    Fixture o = baseFixture();
    o.add(awgNode(QStringLiteral("19"), QStringLiteral("US"), QStringLiteral("us2.example.net")), working(20 * kHour));
    o.in.leaseMs = 6 * kHour;
    const WatchCandidatePick capped = pickWatchCandidates(o.in);
    plan.candidates = capped.candidates;
    plan.switchLeaseCapMs = capped.leaseUntilMs;
    CHECK(qint64(buildWatchPlan(plan).value(QStringLiteral("switch_lease_until_ms")).toDouble()) == kNow + 4 * kHour,
          "the written lease ends with the offered proof");
    plan.watchSwitch = false;
    CHECK(buildWatchPlan(plan).value(QStringLiteral("candidates")).toArray().isEmpty(), "switch off: the plan drops them anyway");
}

int main()
{
    clamps();
    gates();
    provenOnly();
    ageCut();
    leaseCut();
    leftNodeExcluded();
    inPlace();
    ownerOrderAndCap();
    planCarriesThem();
    std::printf("%d/%d ok\n", total - failures, total);
    if (failures) {
        std::printf("IosWatchCandidatesTests: %d FAILED\n", failures);
        return 1;
    }
    std::printf("IosWatchCandidatesTests: OK\n");
    return 0;
}
