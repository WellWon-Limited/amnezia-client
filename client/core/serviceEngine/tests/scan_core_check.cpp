// AVPN Scanner core (lane L1, scanner-client-plan.md): every rule of ScanTunables / ScanTypes / ScanClass /
// ScanPlan / ScanBudget / ScanOutcomes / ScanHostContract / ShadeQueue / ScanMachine / ScanAutoRace, the
// artboard's demo scenarios on a fake clock (tests/scan_scenarios.h) and seeded property tests.
// Build/run: build_scan_core.sh
#include "scan_scenarios.h"

#include "../ScanAutoRace.h"
#include "../ScanMachine.h"
#include "../TuningStore.h"

#include <QCoreApplication>
#include <QRegularExpression>

#include <cmath>
#include <cstdio>
#include <limits>
#include <random>

using namespace avpn;
using namespace scantest;

static int g_fail = 0, g_total = 0;
#define CHECK(cond)                                                                                \
    do {                                                                                           \
        ++g_total;                                                                                 \
        if (!(cond)) {                                                                             \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                           \
            ++g_fail;                                                                              \
        }                                                                                          \
    } while (0)

static void checkMsg(bool ok, const QString &what)
{
    ++g_total;
    if (!ok) {
        ++g_fail;
        std::printf("FAIL %s\n", qPrintable(what));
    }
}

// --- tunables ---------------------------------------------------------------------------------------------

static void tunables()
{
    const ScanTunables d;
    const ScanTunables e = ScanTunables::fromNumbers({});
    for (const ScanTunableSpec &s : scanTunableTable()) {
        CHECK(d.*(s.field) == s.def);
        CHECK(e.*(s.field) == s.def);
        CHECK(s.lo <= s.def && s.def <= s.hi);
    }
    QMap<QString, double> n;
    n.insert(QStringLiteral("scan_stop_works"), 0);              // below the range
    n.insert(QStringLiteral("scan_stop_ms"), 1e9);               // above
    n.insert(QStringLiteral("scan_manual_cooldown_s"), std::numeric_limits<double>::quiet_NaN());
    n.insert(QStringLiteral("scan_class_fast_ms"), 900);
    n.insert(QStringLiteral("scan_class_slow_ms"), 300);         // below fast: raised to fast
    n.insert(QStringLiteral("scan_budget_scan_bytes"), 100000);
    const ScanTunables t = ScanTunables::fromNumbers(n);
    CHECK(t.stopWorks == 1);
    CHECK(t.stopMs == 60000);
    CHECK(t.manualCooldownS == 30);
    CHECK(t.classFastMs == 900 && t.classSlowMs == 900);
    CHECK(t.budgetScanBytes == 100000);
    QJsonObject j{{QStringLiteral("scan_stop_works"), 7}, {QStringLiteral("scan_poll_ms"), QStringLiteral("fast")}};
    const ScanTunables tj = ScanTunables::fromJson(j);
    CHECK(tj.stopWorks == 7 && tj.pollMs == 300);
    // every key of the table is distinct, named like the server's, documented
    QSet<QString> keys;
    const QRegularExpression keyRe(QStringLiteral("^scan_[a-z0-9_]+$"));
    int group3 = 0;
    for (const ScanTunableSpec &s : scanTunableTable()) {
        keys.insert(QLatin1String(s.key));
        CHECK(keyRe.match(QLatin1String(s.key)).hasMatch());
        CHECK(QByteArray(s.unit).size() > 0 && QByteArray(s.meaning).size() > 8 && s.group >= 1 && s.group <= 3);
        group3 += s.group == 3 ? 1 : 0;
    }
    CHECK(keys.size() == scanTunableTable().size());
    CHECK(group3 == 6 && !keys.contains(QStringLiteral("scan_auto_race_total_ms"))); // plan v2 C6 / C7
}

// --- classification ------------------------------------------------------------------------------------------

static ScanProbeFacts goodData(int rtt = 60, int t64 = 160, int ttfb1 = 320)
{
    ScanProbeFacts f;
    f.stage = ScanStage::Data;
    f.httpStatus = 200;
    f.bytesRequested = f.bytesReceived = 65536;
    f.shaOk = true;
    f.ttfb1Ms = ttfb1;
    f.rttMs = rtt;
    f.t64Ms = t64;
    f.durationMs = 900;
    f.egressClass = QStringLiteral("tribe-node");
    return f;
}

static ScanClassifyInput ownIn(const ScanProbeFacts &f, ScanProbeKind kind = ScanProbeKind::XrayFull)
{
    ScanClassifyInput in;
    in.origin = ScanOrigin::Own;
    in.kind = kind;
    in.candidateId = QStringLiteral("4:xray");
    in.hasReach = true;
    in.data = f;
    if (in.data.egressClass == QLatin1String("tribe-node") && in.data.egressNode.isEmpty())
        in.data.egressNode = QStringLiteral("4"); // the host of "4:xray"
    in.access.netToken = QStringLiteral("net-access");
    in.access.asn = 64500;
    return in;
}

static ScanClassifyInput upIn(ScanProbeFacts f, ScanProbeKind kind = ScanProbeKind::XrayFull)
{
    f.egressClass = QStringLiteral("other");
    f.egressAsn = 64600;
    f.egressNetToken = QStringLiteral("net-exit");
    ScanClassifyInput in = ownIn(f, kind);
    in.origin = ScanOrigin::Upstream;
    in.hasReach = false;
    return in;
}

static void classify()
{
    const ScanTunables t;
    ScanVerdict v = scanClassify(ownIn(goodData()), t);
    CHECK(v.cls == ScanClass::Works && v.speed == ScanSpeed::Fast && v.ms == 60 && v.reason == QLatin1String("egress_tribe_node"));
    CHECK(scanClassify(ownIn(goodData(300, 400)), t).speed == ScanSpeed::Medium);   // q = 500
    CHECK(scanClassify(ownIn(goodData(400, 0)), t).speed == ScanSpeed::Fast);       // q = 400: fast boundary inclusive
    CHECK(scanClassify(ownIn(goodData(401, 0)), t).speed == ScanSpeed::Medium);
    CHECK(scanClassify(ownIn(goodData(1200, 0)), t).speed == ScanSpeed::Medium);    // slow boundary inclusive
    CHECK(scanClassify(ownIn(goodData(1201, 0)), t).speed == ScanSpeed::Slow);
    v = scanClassify(ownIn(goodData(60, 160, 1600)), t);
    CHECK(v.cls == ScanClass::Slow && v.speed == ScanSpeed::Slow);
    CHECK(scanClassify(ownIn(goodData(60, 160, 1500)), t).cls == ScanClass::Works); // 1500 not past the limit
    CHECK(scanClassify(ownIn(goodData(60, 3100)), t).cls == ScanClass::Slow);
    ScanProbeFacts nortt = goodData(-1, 100, 300);
    CHECK(scanClassify(ownIn(nortt), t).ms == 300); // rtt missing: ttfb1
    // reach
    ScanClassifyInput r = ownIn(goodData());
    r.reachFailed = true;
    CHECK(scanClassify(r, t).cls == ScanClass::Unreachable && scanClassify(r, t).reason == QLatin1String("reach_timeout"));
    r.reachError = ScanProbeError::ReachRefused;
    CHECK(scanClassify(r, t).reason == QLatin1String("reach_refused"));
    // nothing came back
    ScanProbeFacts none;
    none.bytesRequested = 65536;
    none.error = ScanProbeError::Dial;
    CHECK(scanClassify(upIn(none), t).cls == ScanClass::Unreachable);
    CHECK(scanClassify(ownIn(none), t).cls == ScanClass::NoData); // reach was ok: the path carried nothing
    // data rules
    ScanProbeFacts f = goodData();
    f.httpStatus = 500;
    CHECK(scanClassify(ownIn(f), t).reason == QLatin1String("http"));
    f = goodData();
    f.bytesReceived = 20000;
    CHECK(scanClassify(ownIn(f), t).reason == QLatin1String("short"));
    f.error = ScanProbeError::Stalled;
    CHECK(scanClassify(ownIn(f), t).reason == QLatin1String("stalled"));
    f = goodData();
    f.bytesReceived = 70000;
    CHECK(scanClassify(ownIn(f), t).reason == QLatin1String("oversize"));
    f = goodData();
    f.shaOk = false;
    CHECK(scanClassify(ownIn(f), t).reason == QLatin1String("digest"));
    f = goodData(60, 160, 3500);
    CHECK(scanClassify(ownIn(f), t).reason == QLatin1String("ttfb_timeout"));
    f = goodData();
    f.durationMs = 6000;
    CHECK(scanClassify(ownIn(f), t).reason == QLatin1String("total_timeout"));
    f = goodData();
    f.bytesRequested = 0;
    f.bytesReceived = 0;
    CHECK(scanClassify(ownIn(f), t).cls == ScanClass::NoData);
    for (ScanProbeError e : {ScanProbeError::Memory, ScanProbeError::Budget, ScanProbeError::Cancelled, ScanProbeError::Deadline,
                             ScanProbeError::Config, ScanProbeError::Internal}) {
        f = goodData();
        f.error = e;
        CHECK(scanClassify(ownIn(f), t).cls == ScanClass::NotVerified);
    }
    // own path: the exit not in the whoami map is «not verified» (hidden), never a leak; the egress node, when
    // the server names it, must be the candidate's host
    f = goodData();
    f.egressClass = QStringLiteral("other");
    CHECK(scanClassify(ownIn(f), t).cls == ScanClass::NotVerified && scanClassify(ownIn(f), t).reason == QLatin1String("egress_unmapped"));
    f.egressClass = QStringLiteral("upstream-known");
    CHECK(scanClassify(ownIn(f), t).cls == ScanClass::NotVerified);
    f.egressClass.clear();
    CHECK(scanClassify(ownIn(f), t).cls == ScanClass::NotVerified && scanClassify(ownIn(f), t).reason == QLatin1String("egress_unknown")); // C2
    f = goodData();
    f.egressNetToken = QStringLiteral("net-access");
    CHECK(scanClassify(ownIn(f), t).cls == ScanClass::Leak);
    ScanClassifyInput nodeIn = ownIn(goodData());
    nodeIn.candidateId = QStringLiteral("4:xray");
    nodeIn.data.egressNode = QStringLiteral("4");
    CHECK(scanClassify(nodeIn, t).cls == ScanClass::Works);
    nodeIn.data.egressNode = QStringLiteral("9");
    CHECK(scanClassify(nodeIn, t).cls == ScanClass::NotVerified && scanClassify(nodeIn, t).reason == QLatin1String("egress_other_node"));
    nodeIn.data.egressNode.clear();
    CHECK(scanClassify(nodeIn, t).cls == ScanClass::NotVerified && scanClassify(nodeIn, t).reason == QLatin1String("egress_node_missing")); // C2
    CHECK(scanHostPartOf(QStringLiteral("9:xray")) == QLatin1String("9") && scanHostPartOf(QStringLiteral("9")) == QLatin1String("9"));
    // provider path (D7 rules of UpstreamVerdict.h)
    CHECK(scanClassify(upIn(goodData()), t).cls == ScanClass::Works);
    ScanClassifyInput u = upIn(goodData());
    u.data.egressClass = QStringLiteral("tribe-node");
    CHECK(scanClassify(u, t).cls == ScanClass::Leak);
    u = upIn(goodData());
    u.data.egressNetToken = QStringLiteral("net-access");
    CHECK(scanClassify(u, t).cls == ScanClass::Leak);
    u = upIn(goodData());
    u.data.egressAsn = 64500;
    u.data.egressNetToken.clear();
    CHECK(scanClassify(u, t).cls == ScanClass::Leak);
    u = upIn(goodData());
    u.data.egressClass = QStringLiteral("upstream-known");
    u.data.egressAsn = 64500; // upstream-known outweighs an equal ASN
    u.data.egressNetToken.clear();
    CHECK(scanClassify(u, t).cls == ScanClass::Works);
    u = upIn(goodData());
    u.data.egressAsn = 0;
    u.data.egressNetToken.clear();
    u.access = ScanAccess();
    CHECK(scanClassify(u, t).cls == ScanClass::NotVerified && scanClassify(u, t).reason == QLatin1String("unverifiable")); // C1: never works
    // legs
    ScanClassifyInput leg = upIn(goodData(), ScanProbeKind::XrayLeg);
    leg.dnsThroughLeg = true;
    leg.dnsResolvers = 1;
    leg.data.dnsExercised = true;
    CHECK(scanClassify(leg, t).cls == ScanClass::Works);
    leg.data.dnsExercised = false;
    CHECK(scanClassify(leg, t).reason == QLatin1String("leg_dns"));
    leg.dnsResolvers = 0; // no DNS module: nothing to exercise
    CHECK(scanClassify(leg, t).cls == ScanClass::Works);
    leg.dnsThroughLeg = false;
    CHECK(scanClassify(leg, t).reason == QLatin1String("leg_dns"));
    leg.dnsThroughLeg = true;
    leg.trimmed = true;
    CHECK(scanClassify(leg, t).reason == QLatin1String("leg_trimmed"));
    leg.trimmed = false;
    leg.composite = true;
    CHECK(scanClassify(leg, t).reason == QLatin1String("leg_composite"));
    leg.composite = false;
    leg.dnsThroughLeg = false;
    leg.data.egressClass = QStringLiteral("tribe-node");
    CHECK(scanClassify(leg, t).cls == ScanClass::Leak); // a leak the leg proved needs no DNS proof
    ScanClassifyInput legFail = upIn(goodData(), ScanProbeKind::XrayLeg);
    legFail.data.bytesReceived = 100;
    CHECK(scanClassify(legFail, t).cls == ScanClass::NoData); // a failed leg is a verdict
    CHECK(scanClassify(ownIn(goodData(), ScanProbeKind::XrayLeg), t).cls == ScanClass::Works); // own leg: no DNS rule
    // awg_mini (awg-probe-plan.md §3): handshake, then the sized download through the node's NAT with the
    // egress node equal to the probed node
    ScanClassifyInput a = ownIn(goodData(50, 200), ScanProbeKind::AwgMini);
    a.candidateId = QStringLiteral("3");
    a.hasReach = false;
    a.data.handshakeOk = true;
    a.data.egressNode = QStringLiteral("3");
    CHECK(scanClassify(a, t).cls == ScanClass::Works && scanClassify(a, t).ms == 50 && scanClassify(a, t).speed == ScanSpeed::Fast);
    a.data.echoReplies = 0; // the prime echoes are diagnostic only
    CHECK(scanClassify(a, t).cls == ScanClass::Works);
    a.data.egressNode = QStringLiteral("5");
    CHECK(scanClassify(a, t).cls == ScanClass::NotVerified && scanClassify(a, t).reason == QLatin1String("egress_other_node"));
    a.data.egressNode.clear();
    CHECK(scanClassify(a, t).reason == QLatin1String("egress_node_missing"));
    a.data.egressNode = QStringLiteral("3");
    a.data.egressClass = QStringLiteral("other");
    CHECK(scanClassify(a, t).cls == ScanClass::NotVerified && scanClassify(a, t).reason == QLatin1String("egress_unmapped"));
    a.data.egressClass.clear();
    CHECK(scanClassify(a, t).cls == ScanClass::NotVerified); // an AWG verdict needs the class
    a.data.egressClass = QStringLiteral("tribe-node");
    a.data.shaOk = false;
    CHECK(scanClassify(a, t).cls == ScanClass::NoData);
    a.data.shaOk = true;
    a.data.bytesReceived = 100;
    CHECK(scanClassify(a, t).cls == ScanClass::NoData);
    a.data.bytesReceived = 65536;
    a.data.ttfb1Ms = 1600;
    CHECK(scanClassify(a, t).cls == ScanClass::Slow);
    a.data.ttfb1Ms = 300;
    a.data.egressNetToken = QStringLiteral("net-access");
    CHECK(scanClassify(a, t).cls == ScanClass::Leak);
    a.data.egressNetToken.clear();
    a.data.handshakeOk = false;
    CHECK(scanClassify(a, t).cls == ScanClass::Unreachable && scanClassify(a, t).reason == QLatin1String("handshake"));
    ScanProbeFacts nothing;
    nothing.handshakeOk = true;
    nothing.bytesRequested = 65536;
    ScanClassifyInput an = ownIn(nothing, ScanProbeKind::AwgMini);
    an.hasReach = false;
    CHECK(scanClassify(an, t).cls == ScanClass::NoData); // handshake but no data: the node carries nothing
    // live speed
    CHECK(scanSpeedOfLive(-1, t) == ScanSpeed::Medium);
    CHECK(scanSpeedOfLive(100, t) == ScanSpeed::Fast);
    CHECK(scanSpeedBars(ScanSpeed::Fast) == 5 && scanSpeedBars(ScanSpeed::Medium) == 3 && scanSpeedBars(ScanSpeed::Slow) == 2
          && scanSpeedBars(ScanSpeed::None) == 0);
    // wire names never map an unknown value to a good one
    CHECK(scanClassFrom(QStringLiteral("perfect")) == ScanClass::NotVerified);
    CHECK(scanProbeErrorFrom(QStringLiteral("whatever")) == ScanProbeError::Internal);
    CHECK(scanProbeKindFrom(QStringLiteral("magic")) == ScanProbeKind::None);
}

// --- DNS plan and manifest view ----------------------------------------------------------------------------

static QJsonObject projection(const QString &dnsRoute, const QString &catchRoute = QStringLiteral("leg"), int legs = 1,
                              bool standalone = true, const QString &addr = QStringLiteral("203.0.113.5"))
{
    QJsonArray l;
    for (int i = 0; i < legs; ++i)
        l << QJsonObject{{QStringLiteral("tag"), i == 0 ? QStringLiteral("p") : QStringLiteral("q")},
                         {QStringLiteral("standalone"), standalone},
                         {QStringLiteral("outbound"), QJsonObject{{QStringLiteral("settings"), QJsonObject{{QStringLiteral("servers"),
                             QJsonArray{QJsonObject{{QStringLiteral("address"), addr}, {QStringLiteral("port"), 8443}}}}}}}}};
    const QJsonObject route{{QStringLiteral("route"), catchRoute}, {QStringLiteral("leg"), QStringLiteral("p")}};
    QJsonArray dns;
    if (!dnsRoute.isEmpty())
        dns << QJsonObject{{QStringLiteral("address"), QStringLiteral("8.8.8.8")}, {QStringLiteral("route"), dnsRoute},
                           {QStringLiteral("leg"), QStringLiteral("p")}};
    return QJsonObject{{QStringLiteral("legs"), l}, {QStringLiteral("catch_all"), QJsonObject{{QStringLiteral("tcp"), route}, {QStringLiteral("udp"), route}}},
                       {QStringLiteral("dns"), dns}};
}

static void dnsPlanAndManifest()
{
    ScanDnsPlan p = scanDnsPlanOf(projection(QStringLiteral("leg")));
    CHECK(p.throughLeg && p.resolvers == 1 && p.legTag == QLatin1String("p") && p.entryIp == QLatin1String("203.0.113.5") && p.entryPort == 8443);
    CHECK(scanDnsPlanOf(projection(QString())).throughLeg); // no DNS module
    CHECK(scanDnsPlanOf(projection(QStringLiteral("none"))).throughLeg); // fakedns
    CHECK(!scanDnsPlanOf(projection(QStringLiteral("direct"))).throughLeg);
    CHECK(scanDnsPlanOf(projection(QStringLiteral("direct"))).reason == QLatin1String("dns_direct"));
    CHECK(!scanDnsPlanOf(projection(QStringLiteral("balancer"))).throughLeg);
    CHECK(!scanDnsPlanOf(projection(QStringLiteral("leg"), QStringLiteral("balancer"))).throughLeg);
    CHECK(!scanDnsPlanOf(projection(QStringLiteral("leg"), QStringLiteral("leg"), 2)).throughLeg);
    CHECK(!scanDnsPlanOf(projection(QStringLiteral("leg"), QStringLiteral("leg"), 1, false)).throughLeg);
    CHECK(scanDnsPlanOf(projection(QStringLiteral("leg"), QStringLiteral("leg"), 1, true, QStringLiteral("edge.example"))).entryIp.isEmpty());
    CHECK(scanIsIpLiteral(QStringLiteral("10.1.2.3")) && scanIsIpLiteral(QStringLiteral("2001:db8::1")));
    CHECK(!scanIsIpLiteral(QStringLiteral("10.1.2")) && !scanIsIpLiteral(QStringLiteral("256.1.1.1")) && !scanIsIpLiteral(QStringLiteral("a.b.c.d")));

    World w = baseWorld("m", hostMac(), ScanNetKind::Wifi);
    QJsonObject body = manifestBody(w);
    ScanManifestView v;
    QString err;
    CHECK(scanManifestViewFromJson(body, v, &err) && err.isEmpty());
    CHECK(v.nodes.size() == 11 && v.upstream.size() == 4 && v.upstreamEligible);
    CHECK(v.upstream.at(0).crowdWorks && v.upstream.at(0).dnsThroughLeg && v.upstream.at(0).legEntryIp == QLatin1String("203.0.113.10"));
    CHECK(!v.upstream.at(1).dnsThroughLeg); // composite
    CHECK(!v.upstream.at(2).dnsThroughLeg); // DNS direct
    QJsonObject bad = body;
    bad.insert(QStringLiteral("type"), QStringLiteral("config"));
    CHECK(!scanManifestViewFromJson(bad, v, &err) && err == QLatin1String("type"));
    bad = body;
    bad.remove(QStringLiteral("scan_token"));
    CHECK(!scanManifestViewFromJson(bad, v, &err));
    bad = body;
    QJsonArray ups = bad.value(QStringLiteral("upstream")).toArray();
    QJsonObject u0 = ups.at(0).toObject();
    u0.insert(QStringLiteral("profile_id"), QStringLiteral("NOT-HEX"));
    ups[0] = u0;
    QJsonObject u1 = ups.at(1).toObject();
    u1.remove(QStringLiteral("trimmed"));
    ups[1] = u1;
    bad.insert(QStringLiteral("upstream"), ups);
    CHECK(scanManifestViewFromJson(bad, v, &err) && v.upstream.size() == 3 && v.upstream.at(0).trimmed); // dropped, absent trimmed = trimmed
}

// --- planner ---------------------------------------------------------------------------------------------

static ScanPlanInput planInput(const ScanHostCaps &caps, ScanNetKind net = ScanNetKind::Wifi, const QString &current = QStringLiteral("1"))
{
    World w = baseWorld("p", caps, net);
    ScanPlanInput in;
    scanManifestViewFromJson(manifestBody(w), in.manifest);
    for (const QJsonValue &v : manifestArgs(w).value(QStringLiteral("own_nodes")).toArray())
        in.ownNodes << ownFrom(v.toObject());
    in.current = liveOf(w, current, true);
    in.caps = caps;
    in.net = net;
    return in;
}

static const ScanCandidate *findC(const QList<ScanCandidate> &l, const QString &id)
{
    for (const ScanCandidate &c : l)
        if (c.id == id)
            return &c;
    return nullptr;
}

static bool excluded(const ScanPlan &p, const QString &id, const char *why)
{
    for (const ScanPlanExclusion &e : p.excluded)
        if (e.id == id && e.reason == QLatin1String(why))
            return true;
    return false;
}

static void plan()
{
    // minimal iPhone host (full probes only)
    ScanPlan p = buildScanPlan(planInput(hostIosMinimal()));
    CHECK(p.fullConcurrency == 1 && p.legConcurrency == 0 && p.awgConcurrency == 0);
    CHECK(excluded(p, QStringLiteral("1"), "current"));
    CHECK(excluded(p, QStringLiteral("2"), "awg_no_host") && excluded(p, QStringLiteral("6"), "awg_no_host"));
    CHECK(findC(p.probe, QStringLiteral("4:xray")) && findC(p.probe, QStringLiteral("4:xray"))->kind == ScanProbeKind::XrayFull);
    CHECK(findC(p.probe, up(1)) && findC(p.probe, up(1))->kind == ScanProbeKind::XrayFull && findC(p.probe, up(1))->needsLease);
    CHECK(findC(p.orderOnly, up(2)) && findC(p.orderOnly, up(2))->notVerifiedReason == QLatin1String("composite_unverifiable"));
    CHECK(!findC(p.probe, QStringLiteral("1")));
    // macOS host with legs, DNS plans and awg_mini
    p = buildScanPlan(planInput(hostMac()));
    CHECK(p.fullConcurrency == 2 && p.legConcurrency == 6 && p.awgConcurrency == 0); // scan_awg_concurrency default 0
    CHECK(findC(p.probe, QStringLiteral("4:xray"))->kind == ScanProbeKind::XrayLeg);
    CHECK(!findC(p.probe, QStringLiteral("2")) && excluded(p, QStringLiteral("2"), "awg_off")); // switch off by default
    {
        ScanPlanInput a = planInput(hostMac());
        a.awgMiniEnabled = true;
        a.awgProbeIpKnown = true;
        a.tunables.awgConcurrency = 2;
        a.manifest.nodes[3].awgProbe = false; // "3"
        a.current.attemptNodeId = QStringLiteral("6");
        const ScanPlan q = buildScanPlan(a);
        CHECK(q.awgConcurrency == 2); // its own number, not the net concurrency
        CHECK(findC(q.probe, QStringLiteral("2")) && findC(q.probe, QStringLiteral("2"))->kind == ScanProbeKind::AwgMini
              && findC(q.probe, QStringLiteral("2"))->reachAtMs == -1);
        CHECK(excluded(q, QStringLiteral("3"), "awg_no_peer"));
        CHECK(excluded(q, QStringLiteral("6"), "awg_live"));     // a connect attempt's target
        CHECK(excluded(q, QStringLiteral("1"), "current"));      // the live tunnel's node
        CHECK(findC(q.probe, QStringLiteral("2"))->awgEchoTarget == QLatin1String("10.8.1.1")); // manifest-level fallback
        a.manifest.nodes[1].awgEchoTarget = QStringLiteral("10.8.0.9");                          // "2": its own
        CHECK(findC(buildScanPlan(a).probe, QStringLiteral("2"))->awgEchoTarget == QLatin1String("10.8.0.9"));
        a.tunables.awgConcurrency = 0;
        CHECK(excluded(buildScanPlan(a), QStringLiteral("2"), "awg_off"));
        a.tunables.awgConcurrency = 2;
        a.awgProbeIpKnown = false;
        CHECK(excluded(buildScanPlan(a), QStringLiteral("2"), "awg_no_api_ip"));
        a.awgProbeIpKnown = true;
        a.caps.maxAwgConcurrent = 1;
        CHECK(buildScanPlan(a).awgConcurrency == 1);
        a.caps.maxAwgConcurrent = 0;
        CHECK(excluded(buildScanPlan(a), QStringLiteral("2"), "awg_no_host"));
        a.caps.maxAwgConcurrent = 4;
        a.current = ScanCurrent();
        a.current.nodeId = QStringLiteral("2");
        a.current.connecting = true; // an attempt in progress on "2" (not yet live): never probed either
        CHECK(excluded(buildScanPlan(a), QStringLiteral("2"), "current"));
        TuningStore::reset();
        CHECK(!scanAwgMiniFlag());
        TuningStore::set({}, {{QStringLiteral("scanner_awg_mini"), true}});
        CHECK(scanAwgMiniFlag());
        TuningStore::reset();
    }
    CHECK(findC(p.probe, up(1))->kind == ScanProbeKind::XrayLeg && findC(p.probe, up(1))->dnsThroughLeg);
    CHECK(findC(p.probe, up(3))->kind == ScanProbeKind::XrayLeg && !findC(p.probe, up(3))->dnsThroughLeg);
    CHECK(findC(p.probe, up(2))->kind == ScanProbeKind::XrayFull && findC(p.probe, up(2))->reachAtMs == -1);
    // a host without DNS plans: provider legs are never verdicts by themselves
    ScanHostCaps noDns = hostMac();
    noDns.dnsPlan = false;
    CHECK(!findC(buildScanPlan(planInput(noDns)).probe, up(1))->dnsThroughLeg);
    // cellular concurrency
    p = buildScanPlan(planInput(hostMac(), ScanNetKind::Cellular));
    CHECK(p.legConcurrency == 4 && p.fullConcurrency == 2 && p.awgConcurrency == 0); // AWG off by default
    // nothing probeable
    ScanHostCaps none;
    none.maxFullConcurrent = 0;
    p = buildScanPlan(planInput(none));
    CHECK(p.probe.isEmpty() && findC(p.orderOnly, QStringLiteral("4:xray")) && findC(p.orderOnly, up(1)));
    CHECK(findC(p.orderOnly, up(1))->notVerifiedReason == QLatin1String("no_probe") && !findC(p.orderOnly, up(1))->needsLease);
    // trimmed single or no projection -> full; exclusions
    ScanPlanInput in = planInput(hostMac());
    in.manifest.upstream[0].trimmed = true;
    in.manifest.upstream[2].hasProjection = false;
    in.ownNodes[3].manualOnly = true;   // "3"
    in.ownNodes[4].ru = true;           // "4:xray"
    in.ownNodes[5].configAvailable = false; // "5:xray"
    ScanManifestNode stray;
    stray.nodeId = QStringLiteral("99:xray");
    in.manifest.nodes << stray;
    in.restrictCountry.clear();
    p = buildScanPlan(in);
    CHECK(findC(p.probe, up(1))->kind == ScanProbeKind::XrayFull && findC(p.probe, up(3))->kind == ScanProbeKind::XrayFull);
    CHECK(excluded(p, QStringLiteral("3"), "manual_only") && excluded(p, QStringLiteral("4:xray"), "ru") && excluded(p, QStringLiteral("5:xray"), "no_config")
          && excluded(p, QStringLiteral("99:xray"), "not_in_pool"));
    in = planInput(hostMac());
    in.restrictCountry = QStringLiteral("de");
    p = buildScanPlan(in);
    for (const ScanCandidate &c : p.probe)
        CHECK(c.countryCode == QLatin1String("DE"));
    // order: tier, LKG inside its tier, fresh failure last in its tier, rank, id
    in = planInput(hostMac());
    in.lastKnownGood = up(3);
    in.freshFailures.insert(QStringLiteral("2:xray"));
    p = buildScanPlan(in);
    int lastTier = -1;
    for (const ScanCandidate &c : p.probe) {
        CHECK(c.tier >= lastTier);
        lastTier = c.tier;
    }
    int iUp3 = -1, iUp1 = -1, i2x = -1, i10 = -1;
    for (int i = 0; i < p.probe.size(); ++i) {
        if (p.probe.at(i).id == up(3)) iUp3 = i;
        if (p.probe.at(i).id == up(1)) iUp1 = i;
        if (p.probe.at(i).id == QLatin1String("2:xray")) i2x = i;
        if (p.probe.at(i).id == QLatin1String("10:xray")) i10 = i;
    }
    CHECK(iUp3 < iUp1);   // LKG first inside tier 1
    CHECK(i10 < iUp3);    // but never before tier 0
    CHECK(i2x > i10);     // fresh failure last in tier 0
    // reach offsets: stagger, per-entry-IP spacing; awg / provider full never; reachStage off -> none
    p = buildScanPlan(planInput(hostIosMinimal()));
    QMap<QString, QList<qint64>> perIp;
    for (const ScanCandidate &c : p.probe)
        if (c.reachAtMs >= 0)
            perIp[c.entryIp] << c.reachAtMs;
    for (auto it = perIp.begin(); it != perIp.end(); ++it)
        for (int i = 1; i < it.value().size(); ++i)
            CHECK(it.value().at(i) - it.value().at(i - 1) >= 300);
    CHECK(findC(p.probe, QStringLiteral("2:xray"))->reachAtMs == 0);
    CHECK(findC(p.probe, QStringLiteral("4:xray"))->reachAtMs == 300); // slot 1, but the same IP as 2:xray: spaced
    CHECK(findC(p.probe, QStringLiteral("5:xray"))->reachAtMs == 100); // slot 2, another IP
    CHECK(findC(p.probe, up(1))->reachAtMs == -1);                     // provider full: no reach stage
    ScanHostCaps noReach = hostMac();
    noReach.reachStage = false;
    for (const ScanCandidate &c : buildScanPlan(planInput(noReach)).probe)
        CHECK(c.reachAtMs == -1);
    // projection = sum of costs
    p = buildScanPlan(planInput(hostMac()));
    qint64 sum = 0;
    for (const ScanCandidate &c : p.probe)
        sum += c.costBytes;
    CHECK(p.projectedBytes == sum && sum > 0);
    // upstream not eligible
    in = planInput(hostMac());
    in.manifest.upstreamEligible = false;
    for (const ScanCandidate &c : buildScanPlan(in).probe)
        CHECK(c.origin == ScanOrigin::Own);
    // the follow-up candidate
    const ScanCandidate fu = scanFollowUpOf(*findC(buildScanPlan(planInput(hostMac())).probe, up(3)), ScanTunables());
    CHECK(fu.kind == ScanProbeKind::XrayFull && fu.followUp && fu.reachAtMs == -1 && scanProbeIdOf(fu) == up(3) + QStringLiteral("#full"));
}

// --- budget ----------------------------------------------------------------------------------------------

static void budget()
{
    const ScanTunables t;
    CHECK(scanProbeCostBytes(ScanProbeKind::XrayFull, false, t) == 1024 + 65536 + 2 * 8192);
    CHECK(scanProbeCostBytes(ScanProbeKind::XrayLeg, true, t) == 512 + 1024 + 65536 + 2 * 8192);
    CHECK(scanProbeCostBytes(ScanProbeKind::AwgMini, false, t) == 2048 + 300 + 1024 + 65536 + 2 * 8192); // ~85 KB
    CHECK(scanProbeCostBytes(ScanProbeKind::None, false, t) == 0);
    ScanBudgetLedger l;
    const qint64 n = kT0;
    l.add(n - 50 * 60000, 2000000, true);
    l.add(n - 10 * 60000, 2000000, true);
    l.add(n - 5 * 60000, 3000000, false);
    l.add(n, 0, true);  // ignored
    l.add(n, -5, true); // ignored
    CHECK(l.entries().size() == 3);
    CHECK(l.spentInHour(n, true) == 4000000 && l.spentInHour(n, false) == 7000000);
    CHECK(l.leftInHour(n, 5242880, true) == 1242880);
    CHECK(l.leftInHour(n, 1000, true) == 0); // never negative
    CHECK(l.msUntilLeft(n, 5242880, 1000000, true) == 0);
    CHECK(l.msUntilLeft(n, 5242880, 1500000, true) == 10 * 60000); // the oldest entry ages out in 10 min
    CHECK(l.msUntilLeft(n, 5242880, 6000000, true) == -1);
    l.prune(n + 51 * 60000);
    CHECK(l.entries().size() == 1 && l.entries().at(0).bytes == 3000000);
    // decisions
    ScanBudgetLedger e;
    ScanBudgetDecision d = decideScanBudget(e, n, ScanNetKind::Wifi, 2000000, 0, t);
    CHECK(d.allowed && d.capBytes == -1);
    d = decideScanBudget(e, n, ScanNetKind::Cellular, 2000000, 0, t);
    CHECK(d.allowed && d.capBytes == t.budgetScanBytes);
    ScanBudgetLedger full;
    full.add(n - 20 * 60000, 4500000, true);
    d = decideScanBudget(full, n, ScanNetKind::Cellular, 1000000, 0, t);
    CHECK(!d.allowed && d.hourly && d.retryInMs == 40 * 60000);
    CHECK(scanRetryMinutes(d.retryInMs) == 40);
    d = decideScanBudget(full, n, ScanNetKind::Cellular, 500000, 0, t);
    CHECK(d.allowed && d.capBytes == 5242880 - 4500000);
    d = decideScanBudget(full, n, ScanNetKind::Wifi, 1000000, 0, t);
    CHECK(d.allowed && d.capBytes == -1); // the cellular hour does not limit Wi-Fi
    d = decideScanBudget(full, n, ScanNetKind::Wifi, 1000000, 5000000, t);
    CHECK(!d.allowed); // the server's device budget counts every network
    d = decideScanBudget(e, n, ScanNetKind::Cellular, 100 * 1024 * 1024, 0, t);
    CHECK(d.allowed); // a projection above every cap is judged against the cap itself
    ScanBudgetLedger fut;
    fut.add(n + 30 * 60000, 5000000, true); // clock moved back: still counts
    CHECK(fut.spentInHour(n, true) == 5000000);
    CHECK(scanRetryMinutes(1) == 1 && scanRetryMinutes(60001) == 2 && scanRetryMinutes(0) == 0);
    // persistence
    const ScanBudgetLedger back = ScanBudgetLedger::fromJson(full.toJson());
    CHECK(back.entries().size() == 1 && back.entries().at(0).bytes == 4500000 && back.entries().at(0).cellular);
    QJsonArray junk{QJsonObject{{QStringLiteral("at_ms"), -1}, {QStringLiteral("bytes"), 10}}, QStringLiteral("x"),
                    QJsonObject{{QStringLiteral("at_ms"), 5}, {QStringLiteral("bytes"), -10}}};
    CHECK(ScanBudgetLedger::fromJson(junk).entries().isEmpty());
}

// --- outcomes -------------------------------------------------------------------------------------------

static void outcomes()
{
    ScanOutcomeCollector c;
    c.begin(QStringLiteral("cell:250-02:4g"));
    ScanOutcomeItem it;
    it.kind = QStringLiteral("node");
    it.id = QStringLiteral("9:xray");
    it.outcome = ScanClass::Works;
    it.ttfbMs = 420;
    it.bytes = 65536;
    it.durationMs = 900;
    CHECK(c.add(it));
    it.outcome = ScanClass::NoData;
    CHECK(!c.add(it)); // once per collection
    ScanOutcomeItem nv = it;
    nv.id = QStringLiteral("10:xray");
    nv.outcome = ScanClass::NotVerified;
    CHECK(!c.add(nv));
    ScanOutcomeItem cache = it;
    cache.id = QStringLiteral("11:xray");
    cache.stage = ScanOutcomeStage::Cache;
    CHECK(!c.add(cache));
    ScanOutcomeItem badKind = it;
    badKind.id = QStringLiteral("12");
    badKind.kind = QStringLiteral("other");
    CHECK(!c.add(badKind));
    ScanOutcomeItem longId = it;
    longId.id = QString(65, QLatin1Char('a'));
    CHECK(!c.add(longId));
    ScanOutcomeItem up1 = it;
    up1.kind = QStringLiteral("upstream");
    up1.id = QStringLiteral("00000000000000a1"); // same id string, other kind: separate
    up1.ttfbMs = 900000;
    up1.bytes = -1;
    up1.durationMs = 5000000;
    CHECK(c.add(up1));
    ScanOutcomeItem withProbe = it;
    withProbe.id = QStringLiteral("13:xray");
    withProbe.outcome = ScanClass::Works;
    withProbe.probe = QStringLiteral("leg");
    withProbe.rttMs = 61;
    CHECK(c.add(withProbe));
    ScanOutcomeItem failProbe = it;
    failProbe.id = QStringLiteral("14:xray");
    failProbe.outcome = ScanClass::NoData;
    failProbe.probe = QStringLiteral("teleport"); // unknown kind: not sent
    failProbe.rttMs = 61;                        // no rtt for a failure
    CHECK(c.add(failProbe));
    const QJsonArray pi = c.batches().at(0).value(QStringLiteral("items")).toArray();
    CHECK(pi.at(2).toObject().value(QStringLiteral("probe")).toString() == QLatin1String("leg")
          && pi.at(2).toObject().value(QStringLiteral("rtt_ms")).toInt() == 61);
    CHECK(!pi.at(3).toObject().contains(QStringLiteral("probe")) && !pi.at(3).toObject().contains(QStringLiteral("rtt_ms")));
    const QList<QJsonObject> b = c.batches();
    CHECK(b.size() == 1 && b.at(0).value(QStringLiteral("items")).toArray().size() == 4);
    const QJsonObject j = b.at(0).value(QStringLiteral("items")).toArray().at(1).toObject();
    CHECK(j.value(QStringLiteral("ttfb_ms")).toInt() == 600000 && !j.contains(QStringLiteral("bytes"))
          && j.value(QStringLiteral("duration_ms")).toInt() == 3600000);
    CHECK(j.value(QStringLiteral("network_key")).toString() == QLatin1String("cell:250-02:4g"));
    ScanOutcomeCollector many;
    many.begin(QStringLiteral("wifi"));
    for (int i = 0; i < 70; ++i) {
        ScanOutcomeItem x = it;
        x.id = QString::number(i);
        many.add(x);
    }
    const QList<QJsonObject> mb = many.batches();
    CHECK(mb.size() == 3 && mb.at(0).value(QStringLiteral("items")).toArray().size() == 32
          && mb.at(2).value(QStringLiteral("items")).toArray().size() == 6);
    ScanOutcomeCollector badKey;
    badKey.begin(QStringLiteral("cell:250-02"));
    badKey.add(it);
    CHECK(badKey.batches().isEmpty());
    CHECK(scanNetworkKeyValid(QStringLiteral("cell:asn:12389:4g")) && scanNetworkKeyValid(QStringLiteral("wifi:asn:1"))
          && scanNetworkKeyValid(QStringLiteral("unknown")) && !scanNetworkKeyValid(QStringLiteral("cell:unknown"))
          && !scanNetworkKeyValid(QStringLiteral("wifi:bssid")));
}

// --- host contract -----------------------------------------------------------------------------------------

static ScanStartRequest sampleStart()
{
    ScanStartRequest r;
    r.scanId = QStringLiteral("scan-1-1");
    r.deadlineMs = 9000;
    r.maxBytes = 1572864;
    r.limits = scanHostLimitsFrom(ScanTunables(), 1, 4, 2);
    r.probeBase = QStringLiteral("https://api.example.test");
    r.token = QStringLiteral("tsc1.TEST");
    r.access.asn = 64500;
    r.access.netToken = QStringLiteral("net-access");
    ScanHostCandidate a;
    a.id = QStringLiteral("4:xray");
    a.kind = ScanProbeKind::XrayLeg;
    a.config = QStringLiteral("{\"outbound\":{}}");
    a.entryIp = QStringLiteral("10.0.0.1");
    a.entryPort = 443;
    a.reachAtMs = 0;
    a.costBytes = 83456;
    ScanHostCandidate b;
    b.id = up(3) + QStringLiteral("#full");
    b.kind = ScanProbeKind::XrayFull;
    b.config = QStringLiteral("{}");
    b.profileId = QStringLiteral("00000000000000a3");
    b.earlyRetry = true;
    b.costBytes = 82944;
    ScanHostCandidate c;
    c.id = QStringLiteral("2");
    c.kind = ScanProbeKind::AwgMini;
    c.config = QStringLiteral("{\"interface\":{}}");
    r.candidates << a << b << c;
    return r;
}

static QByteArray withField(QJsonObject o, const QString &path, const QJsonValue &v)
{
    const QStringList p = path.split(QLatin1Char('.'));
    if (p.size() == 1) {
        if (v.isUndefined())
            o.remove(p.at(0));
        else
            o.insert(p.at(0), v);
    } else {
        QJsonObject inner = o.value(p.at(0)).toObject();
        if (v.isUndefined())
            inner.remove(p.at(1));
        else
            inner.insert(p.at(1), v);
        o.insert(p.at(0), inner);
    }
    return scanCompact(o);
}

static void hostContract()
{
    const ScanStartRequest s = sampleStart();
    const QJsonObject j = scanEncodeStart(s);
    ScanHostRequest d;
    QString detail;
    CHECK(scanDecodeRequest(scanCompact(j), d, &detail) == ScanHostError::None);
    CHECK(d.action == ScanHostAction::Start && d.start.scanId == s.scanId && d.start.deadlineMs == 9000 && d.start.maxBytes == 1572864);
    CHECK(d.start.limits == s.limits && d.start.token == s.token && d.start.access.asn == 64500 && d.start.access.netToken == s.access.netToken);
    CHECK(d.start.candidates.size() == 3 && d.start.candidates.at(0).entryIp == QLatin1String("10.0.0.1")
          && d.start.candidates.at(1).profileId == QLatin1String("00000000000000a3") && d.start.candidates.at(1).earlyRetry
          && d.start.candidates.at(2).kind == ScanProbeKind::AwgMini && d.start.candidates.at(2).reachAtMs == -1);
    ScanStartRequest noCap = s;
    noCap.maxBytes = -1;
    CHECK(scanEncodeStart(noCap).value(QStringLiteral("max_bytes")).isNull());
    CHECK(scanDecodeRequest(scanCompact(scanEncodeStart(noCap)), d) == ScanHostError::None && d.start.maxBytes == -1);
    // other requests
    CHECK(scanDecodeRequest(scanCompact(scanEncodeCaps()), d) == ScanHostError::None && d.action == ScanHostAction::Caps);
    CHECK(scanDecodeRequest(scanCompact(scanEncodePoll(QStringLiteral("x"), 7)), d) == ScanHostError::None && d.since == 7);
    CHECK(scanDecodeRequest(scanCompact(scanEncodeCancel(QStringLiteral("x"))), d) == ScanHostError::None && d.action == ScanHostAction::Cancel);
    CHECK(scanDecodeRequest(scanCompact(scanEncodeAdd(QStringLiteral("x"), s.candidates)), d) == ScanHostError::None && d.candidates.size() == 3);
    // refusals
    CHECK(scanDecodeRequest(QByteArrayLiteral("{\"action\":\"scan_teleport\"}"), d) == ScanHostError::UnknownAction);
    CHECK(scanDecodeRequest(QByteArrayLiteral("{\"action\":\"upstream_lease_set\"}"), d) == ScanHostError::UnknownAction);
    CHECK(scanDecodeRequest(withField(j, QStringLiteral("version"), QStringLiteral("tribe-scan-v2")), d) == ScanHostError::Version);
    CHECK(scanDecodeRequest(withField(j, QStringLiteral("probe.token"), QJsonValue::Undefined), d, &detail) == ScanHostError::BadRequest
          && detail == QLatin1String("probe.token"));
    CHECK(scanDecodeRequest(withField(j, QStringLiteral("probe.base"), QStringLiteral("http://plain")), d) == ScanHostError::BadRequest);
    CHECK(scanDecodeRequest(withField(j, QStringLiteral("deadline_ms"), 10), d) == ScanHostError::BadRequest);
    CHECK(scanDecodeRequest(withField(j, QStringLiteral("deadline_ms"), 9000.5), d) == ScanHostError::BadRequest);
    CHECK(scanDecodeRequest(withField(j, QStringLiteral("limits.concurrency"), 99), d) == ScanHostError::BadRequest);
    CHECK(scanDecodeRequest(withField(j, QStringLiteral("limits.leg_concurrency"), QJsonValue::Undefined), d) == ScanHostError::None
          && d.start.limits.legConcurrency == 0); // optional for an app that sends no pool fields
    CHECK(scanDecodeRequest(withField(j, QStringLiteral("scan_id"), QString()), d) == ScanHostError::BadRequest);
    CHECK(scanDecodeRequest(QByteArrayLiteral("[1,2]"), d) == ScanHostError::BadRequest);
    CHECK(scanDecodeRequest(QByteArrayLiteral("{nope"), d) == ScanHostError::BadRequest);
    QJsonObject badCand = j;
    QJsonArray cs = badCand.value(QStringLiteral("candidates")).toArray();
    QJsonObject c0 = cs.at(0).toObject();
    c0.remove(QStringLiteral("config"));
    cs[0] = c0;
    badCand.insert(QStringLiteral("candidates"), cs);
    CHECK(scanDecodeRequest(scanCompact(badCand), d) == ScanHostError::BadRequest);
    c0 = cs.at(1).toObject();
    c0.insert(QStringLiteral("kind"), QStringLiteral("magic"));
    cs[0] = c0;
    badCand.insert(QStringLiteral("candidates"), cs);
    CHECK(scanDecodeRequest(scanCompact(badCand), d) == ScanHostError::BadRequest);
    QJsonObject unknownFields = j;
    unknownFields.insert(QStringLiteral("future_field"), QJsonObject{{QStringLiteral("x"), 1}});
    CHECK(scanDecodeRequest(scanCompact(unknownFields), d) == ScanHostError::None);
    // replies: caps of a minimal host (no new fields) and of a full host
    ScanHostReply r = scanDecodeReply(QByteArrayLiteral(
        "{\"type\":\"scan_caps\",\"version\":\"tribe-scan-v1\",\"max_full_concurrent\":1,\"can_verify_composite\":false,"
        "\"needs_vpn\":true,\"kinds\":[\"xray_full\"],\"mem_mb\":31}"));
    CHECK(r.kind == ScanHostReplyKind::Caps && r.caps.maxFullConcurrent == 1 && r.caps.maxLegConcurrent == 0 && r.caps.maxAwgConcurrent == 0
          && r.caps.reachStage && !r.caps.dnsPlan && r.caps.needsVpn && r.caps.memMb == 31);
    r = scanDecodeReply(scanCompact(scanEncodeCapsReply(hostMac(), {QStringLiteral("xray_full"), QStringLiteral("xray_leg"), QStringLiteral("awg_mini")})));
    CHECK(r.kind == ScanHostReplyKind::Caps && r.caps.maxLegConcurrent == 6 && r.caps.maxAwgConcurrent == 4 && r.caps.dnsPlan
          && r.caps.canVerifyComposite && r.caps.platform == QLatin1String("macos"));
    r = scanDecodeReply(scanCompact(scanEncodeCapsReply(hostMac(), {QStringLiteral("xray_full")})));
    CHECK(r.caps.maxLegConcurrent == 0 && r.caps.maxAwgConcurrent == 0 && !r.caps.dnsPlan); // kinds gate the pools
    r = scanDecodeReply(QByteArrayLiteral("{\"type\":\"scan_caps\",\"version\":\"tribe-scan-v9\"}"));
    CHECK(r.kind == ScanHostReplyKind::Error && r.error == ScanHostError::Version);
    r = scanDecodeReply(QByteArrayLiteral("{\"type\":\"scan_caps\",\"version\":\"tribe-scan-v1\",\"max_full_concurrent\":-1,"
                                          "\"can_verify_composite\":false,\"needs_vpn\":true,\"kinds\":[]}"));
    CHECK(r.kind == ScanHostReplyKind::Error && r.error == ScanHostError::Malformed);
    r = scanDecodeReply(scanCompact(scanEncodeAck(QStringLiteral("scan-1-1"), 3, 40)));
    CHECK(r.kind == ScanHostReplyKind::Ack && r.accepted == 3 && r.memMb == 40);
    // progress
    ScanHostProgress p;
    p.scanId = QStringLiteral("scan-1-1");
    p.seq = 3;
    p.phase = QStringLiteral("data");
    ScanProbeFacts reach;
    reach.id = QStringLiteral("4:xray");
    reach.stage = ScanStage::Reach;
    reach.seq = 1;
    reach.reachOk = true;
    reach.reachMs = 80;
    ScanProbeFacts data = goodData();
    data.id = QStringLiteral("4:xray");
    data.seq = 2;
    data.spentBytes = 83000;
    data.dnsExercised = true;
    ScanProbeFacts awg;
    awg.id = QStringLiteral("2");
    awg.seq = 3;
    awg.handshakeOk = true;
    awg.handshakeMs = 70;
    awg.echoSent = 1;
    awg.echoReplies = 1;
    awg.httpStatus = 200;
    awg.rttMs = 50;
    awg.bytesRequested = awg.bytesReceived = 65536;
    awg.shaOk = true;
    awg.egressClass = QStringLiteral("tribe-node");
    awg.egressNode = QStringLiteral("2");
    p.items << reach << data << awg;
    p.bytesSpent = 200000;
    p.memMb = 33;
    p.accessKnown = true;
    p.access.asn = 64500;
    p.access.netToken = QStringLiteral("net-access");
    r = scanDecodeReply(scanCompact(scanEncodeProgress(p)));
    CHECK(r.kind == ScanHostReplyKind::Progress && r.progress.items.size() == 3 && r.progress.bytesSpent == 200000 && r.progress.accessKnown);
    CHECK(r.progress.items.at(0).stage == ScanStage::Reach && r.progress.items.at(0).reachOk && r.progress.items.at(0).reachMs == 80);
    CHECK(r.progress.items.at(1).shaOk && r.progress.items.at(1).rttMs == 60 && r.progress.items.at(1).egressClass == QLatin1String("tribe-node")
          && r.progress.items.at(1).dnsExercised);
    CHECK(r.progress.items.at(2).handshakeOk && r.progress.items.at(2).echoReplies == 1 && r.progress.items.at(2).handshakeMs == 70
          && r.progress.items.at(2).egressNode == QLatin1String("2") && r.progress.items.at(2).shaOk);
    QJsonObject pj = scanEncodeProgress(p);
    QJsonArray items = pj.value(QStringLiteral("items")).toArray();
    QJsonObject badItem = items.at(2).toObject();
    badItem.insert(QStringLiteral("echo_replies"), 2); // more replies than sent
    items[2] = badItem;
    QJsonObject bad = pj;
    bad.insert(QStringLiteral("items"), items);
    CHECK(scanDecodeReply(scanCompact(bad)).error == ScanHostError::Malformed);
    items = pj.value(QStringLiteral("items")).toArray();
    badItem = items.at(1).toObject();
    badItem.insert(QStringLiteral("sha_ok"), QStringLiteral("yes"));
    items[1] = badItem;
    bad.insert(QStringLiteral("items"), items);
    CHECK(scanDecodeReply(scanCompact(bad)).error == ScanHostError::Malformed);
    items = pj.value(QStringLiteral("items")).toArray();
    badItem = items.at(1).toObject();
    badItem.remove(QStringLiteral("bytes"));
    items[1] = badItem;
    bad.insert(QStringLiteral("items"), items);
    CHECK(scanDecodeReply(scanCompact(bad)).error == ScanHostError::Malformed); // required field
    bad = pj;
    bad.insert(QStringLiteral("phase"), QStringLiteral("dreaming"));
    CHECK(scanDecodeReply(scanCompact(bad)).error == ScanHostError::Malformed);
    bad = pj;
    bad.remove(QStringLiteral("bytes_spent"));
    CHECK(scanDecodeReply(scanCompact(bad)).error == ScanHostError::Malformed);
    QJsonObject extra = pj;
    extra.insert(QStringLiteral("android_only_detail"), 5);
    CHECK(scanDecodeReply(scanCompact(extra)).kind == ScanHostReplyKind::Progress); // unknown fields ignored
    // errors
    r = scanDecodeReply(QByteArrayLiteral("{\"error\":\"unknown_action\"}"));
    CHECK(r.kind == ScanHostReplyKind::Error && r.error == ScanHostError::UnknownAction);
    r = scanDecodeReply(QByteArrayLiteral("{\"error\":\"memory\",\"mem_mb\":42,\"need_mb\":12}"));
    CHECK(r.error == ScanHostError::Memory && r.memMb == 42 && r.needMb == 12);
    CHECK(scanDecodeReply(QByteArrayLiteral("{\"error\":\"no_vpn\"}")).error == ScanHostError::NoVpn);
    CHECK(scanDecodeReply(QByteArrayLiteral("{\"error\":\"eaten_by_grue\"}")).error == ScanHostError::Other);
    CHECK(scanDecodeReply(QByteArrayLiteral("{\"error\":5}")).error == ScanHostError::Malformed);
    CHECK(scanDecodeReply(QByteArrayLiteral("not json")).error == ScanHostError::Malformed);
    CHECK(scanDecodeReply(QByteArrayLiteral("{\"type\":\"scan_mystery\"}")).error == ScanHostError::Malformed);
    CHECK(scanDecodeReply(QByteArray()).error == ScanHostError::Malformed);
    // redaction
    const QJsonObject red = scanRedactForLog(j).toObject();
    const QByteArray redBytes = scanCompact(red);
    CHECK(!redBytes.contains("tsc1.TEST") && !redBytes.contains("outbound") && !redBytes.contains("net-access") && redBytes.contains("<redacted>"));
    CHECK(red.value(QStringLiteral("probe")).toObject().value(QStringLiteral("base")).toString() == s.probeBase);
}

// --- shade queue -------------------------------------------------------------------------------------------

static ShadeRequest sh(ShadeTone t, const char *key, const QStringList &args = {})
{
    ShadeRequest r;
    r.tone = t;
    r.textKey = QLatin1String(key);
    r.args = args;
    return r;
}

static void shades()
{
    ShadeQueue q;
    const qint64 n = 1000;
    ShadeStep s = q.enqueue(sh(ShadeTone::Info, "scan_found", {QStringLiteral("10")}), n);
    CHECK(s.actions.size() == 1 && s.actions.at(0).kind == ShadeActionKind::Show && s.wakeAtMs == n + 1500);
    s = q.enqueue(sh(ShadeTone::Info, "scan_found", {QStringLiteral("10")}), n + 100); // visible duplicate
    CHECK(s.actions.isEmpty() && q.pendingCount() == 0);
    s = q.enqueue(sh(ShadeTone::Info, "report_queued"), n + 200);
    CHECK(s.actions.isEmpty() && q.pendingCount() == 1); // no pre-emption
    s = q.enqueue(sh(ShadeTone::Warning, "connect_failed_next"), n + 300);
    s = q.enqueue(sh(ShadeTone::Info, "report_queued"), n + 400); // queued duplicate
    CHECK(q.pendingCount() == 2);
    s = q.tick(n + 1499);
    CHECK(s.actions.isEmpty());
    s = q.tick(n + 1500);
    CHECK(s.actions.size() == 1 && s.actions.at(0).kind == ShadeActionKind::Hide && s.wakeAtMs == n + 1860);
    s = q.tick(n + 1860);
    CHECK(s.actions.size() == 1 && s.actions.at(0).request.tone == ShadeTone::Warning); // warning first
    // the info waited from n+200: at n+1860+1860 it is stale (> 3 s) and dropped
    s = q.tick(n + 1860 + 1500);
    s = q.tick(n + 1860 + 1860);
    CHECK(s.actions.isEmpty() && !q.visible() && q.pendingCount() == 0);
    // warnings never go stale
    ShadeQueue w;
    w.enqueue(sh(ShadeTone::Info, "a"), 0);
    w.enqueue(sh(ShadeTone::Warning, "b"), 10);
    s = w.tick(10000);
    bool shownB = false;
    for (const ShadeAction &a : s.actions)
        shownB = shownB || (a.kind == ShadeActionKind::Show && a.request.textKey == QLatin1String("b"));
    CHECK(shownB);
    // tap
    ShadeQueue t;
    t.enqueue(sh(ShadeTone::Success, "report_sent"), 0);
    s = t.tapped(200);
    CHECK(s.actions.size() == 1 && s.actions.at(0).kind == ShadeActionKind::Hide && s.wakeAtMs == 560);
    s = t.tapped(300); // already leaving
    CHECK(s.actions.isEmpty());
    // overflow: oldest info/success first, then oldest warning
    ShadeQueue o;
    o.enqueue(sh(ShadeTone::Info, "v"), 0);
    o.enqueue(sh(ShadeTone::Info, "i1"), 1);
    o.enqueue(sh(ShadeTone::Warning, "w1"), 2);
    o.enqueue(sh(ShadeTone::Success, "s1"), 3);
    o.enqueue(sh(ShadeTone::Warning, "w2"), 4);
    QStringList keys;
    for (const ShadeRequest &r : o.pending())
        keys << r.textKey;
    CHECK(keys == QStringList({QStringLiteral("w1"), QStringLiteral("s1"), QStringLiteral("w2")}));
    o.enqueue(sh(ShadeTone::Warning, "w3"), 5);
    o.enqueue(sh(ShadeTone::Warning, "w4"), 6);
    keys.clear();
    for (const ShadeRequest &r : o.pending())
        keys << r.textKey;
    CHECK(keys == QStringList({QStringLiteral("w2"), QStringLiteral("w3"), QStringLiteral("w4")}));
    // an explicit key coalesces different texts
    ShadeQueue k;
    ShadeRequest a1 = sh(ShadeTone::Warning, "x");
    a1.key = QStringLiteral("seat");
    ShadeRequest a2 = sh(ShadeTone::Warning, "y");
    a2.key = QStringLiteral("seat");
    k.enqueue(a1, 0);
    k.enqueue(a2, 1);
    CHECK(k.pendingCount() == 0);
    // clock backwards is read as the last time
    ShadeQueue c;
    c.enqueue(sh(ShadeTone::Info, "z"), 5000);
    s = c.tick(100);
    CHECK(s.actions.isEmpty() && c.visible());
}

// --- auto racing ---------------------------------------------------------------------------------------------

static QList<ScanRaceCandidate> raceCands()
{
    return {ScanRaceCandidate{QStringLiteral("a"), 0, 2, false, true}, ScanRaceCandidate{QStringLiteral("b"), 0, 1, false, true},
            ScanRaceCandidate{QStringLiteral("lkg"), 0, 9, true, true}, ScanRaceCandidate{QStringLiteral("c"), 0, 3, false, true},
            ScanRaceCandidate{QStringLiteral("d"), 0, 4, false, true}, ScanRaceCandidate{QStringLiteral("u1"), 1, 0, true, true},
            ScanRaceCandidate{QStringLiteral("u2"), 1, 1, false, true}, ScanRaceCandidate{QStringLiteral("off"), 0, 0, false, false}};
}

static QStringList started(const ScanRaceStep &s)
{
    QStringList ids;
    for (const ScanRaceAction &a : s.actions)
        if (a.kind == ScanRaceActionKind::StartProbe)
            ids << a.id;
    return ids;
}

static void autoRace()
{
    TuningStore::reset();
    CHECK(!scanAutoRaceEnabled());
    TuningStore::set({}, {{QStringLiteral("scan_auto_race"), true}});
    CHECK(!scanAutoRaceEnabled() && !kScanAutoRaceBuild); // compiled off in this release, whatever the server says
    TuningStore::reset();
    const ScanRaceConfig cfg = scanRaceConfigFrom(ScanTunables(), true); // the module itself, enabled explicitly
    CHECK(cfg.alternates == 3 && cfg.staggerMs == 250 && cfg.commitBytes == 24576 && cfg.probeTotalMs == 5000);
    ScanAutoRace r;
    ScanRaceStep s = r.start(raceCands(), false, scanRaceConfigFrom(ScanTunables(), false), 0);
    CHECK(s.actions.isEmpty() && r.state() == ScanRaceState::Disabled);
    s = r.start(raceCands(), true, cfg, 0);
    CHECK(s.actions.isEmpty() && r.state() == ScanRaceState::Refused); // a live session is never moved
    s = r.start(raceCands(), false, cfg, 0);
    CHECK(started(s) == QStringList{QStringLiteral("lkg")} && s.wakeAtMs == 250); // LKG at once
    s = r.tick(249);
    CHECK(started(s).isEmpty());
    s = r.tick(250);
    CHECK(started(s) == QStringList{QStringLiteral("b")});
    s = r.tick(500);
    CHECK(started(s) == QStringList{QStringLiteral("a")});
    s = r.tick(750);
    CHECK(started(s) == QStringList{QStringLiteral("c")});
    s = r.tick(1000);
    CHECK(started(s).isEmpty() && r.inFlight().size() == 4); // 1 + 3 alternates at most
    s = r.probeFailed(QStringLiteral("b"), QStringLiteral("no_data"), 1100);
    CHECK(started(s) == QStringList{QStringLiteral("d")}); // a freed slot: the next of the tier
    s = r.probeProgress(QStringLiteral("a"), 10000, 1200);
    CHECK(s.actions.isEmpty());
    s = r.probeProgress(QStringLiteral("a"), 24576, 1300);
    int cancels = 0;
    bool commit = false;
    for (const ScanRaceAction &a : s.actions) {
        cancels += a.kind == ScanRaceActionKind::CancelProbe ? 1 : 0;
        commit = commit || (a.kind == ScanRaceActionKind::Commit && a.id == QLatin1String("a"));
    }
    CHECK(commit && cancels == 3 && r.state() == ScanRaceState::Committed && r.inFlight().isEmpty());
    s = r.probeProgress(QStringLiteral("c"), 99999, 1400); // after the commit: ignored
    CHECK(s.actions.isEmpty());
    // the data gate refuses the committed node: the race goes on (cancelled ones may start again)
    s = r.commitFailed(QStringLiteral("a"), 2000);
    CHECK(r.state() == ScanRaceState::Racing && !started(s).isEmpty() && !started(s).contains(QStringLiteral("a")));
    // tier boundary: tier 1 opens only when tier 0 is used up and nothing of it is in flight
    ScanAutoRace t;
    QList<ScanRaceCandidate> two{ScanRaceCandidate{QStringLiteral("x"), 0, 0, false, true}, ScanRaceCandidate{QStringLiteral("y"), 1, 0, false, true}};
    s = t.start(two, false, cfg, 0);
    CHECK(started(s) == QStringList{QStringLiteral("x")});
    s = t.tick(3000);
    CHECK(started(s).isEmpty()); // x still inside its limits blocks tier 1
    s = t.tick(5000);            // x timed out
    bool exhausted = false;
    for (const ScanRaceAction &a : s.actions)
        exhausted = exhausted || (a.kind == ScanRaceActionKind::TierExhausted && a.tier == 0);
    CHECK(exhausted && started(s) == QStringList{QStringLiteral("y")} && t.tier() == 1);
    s = t.probeFailed(QStringLiteral("y"), QStringLiteral("x"), 6000);
    CHECK(s.has(ScanRaceActionKind::GiveUp) && t.state() == ScanRaceState::GaveUp);
    // no candidate at all
    ScanAutoRace e;
    CHECK(e.start({}, false, cfg, 0).has(ScanRaceActionKind::GiveUp));
    // unknown probe events are ignored; the clock never goes back
    ScanAutoRace u;
    u.start(two, false, cfg, 1000);
    CHECK(u.probeFailed(QStringLiteral("nope"), QString(), 900).actions.isEmpty() && u.inFlight() == QStringList{QStringLiteral("x")});
    // cancel
    s = u.cancel(1100);
    CHECK(s.actions.size() == 1 && s.actions.at(0).kind == ScanRaceActionKind::CancelProbe && u.state() == ScanRaceState::Idle);
    // property: random event streams
    std::mt19937 rng(7);
    for (int iter = 0; iter < 400; ++iter) {
        QList<ScanRaceCandidate> cs;
        const int nc = 1 + int(rng() % 9);
        for (int i = 0; i < nc; ++i)
            cs << ScanRaceCandidate{QStringLiteral("n%1").arg(i), int(rng() % 3), int(rng() % 5), rng() % 4 == 0, rng() % 6 != 0};
        ScanRaceConfig c = cfg;
        c.alternates = int(rng() % 4);
        ScanAutoRace x;
        qint64 now = 0;
        ScanRaceStep st = x.start(cs, false, c, now);
        int commits = 0;
        for (int k = 0; k < 60 && x.state() == ScanRaceState::Racing; ++k) {
            now += 50 + qint64(rng() % 600);
            const QStringList fl = x.inFlight();
            const int pick = int(rng() % 4);
            if (pick == 0 && !fl.isEmpty())
                st = x.probeFailed(fl.at(int(rng() % fl.size())), QString(), now);
            else if (pick == 1 && !fl.isEmpty())
                st = x.probeProgress(fl.at(int(rng() % fl.size())), qint64(rng() % 40000), now);
            else
                st = x.tick(now);
            for (const ScanRaceAction &a : st.actions)
                commits += a.kind == ScanRaceActionKind::Commit ? 1 : 0;
            checkMsg(x.inFlight().size() <= 1 + c.alternates, QStringLiteral("race width"));
            int minTier = 99;
            for (const QString &id : x.inFlight())
                for (const ScanRaceCandidate &cc : cs)
                    if (cc.id == id)
                        minTier = qMin(minTier, cc.tier);
            for (const QString &id : x.inFlight())
                for (const ScanRaceCandidate &cc : cs)
                    if (cc.id == id)
                        checkMsg(cc.tier == minTier && cc.tier == x.tier(), QStringLiteral("one tier in flight"));
            for (const QString &id : x.started())
                for (const ScanRaceCandidate &cc : cs)
                    if (cc.id == id)
                        checkMsg(cc.eligible, QStringLiteral("only eligible candidates race"));
        }
        checkMsg(commits <= 1, QStringLiteral("at most one commit"));
    }
}

// --- scenarios -----------------------------------------------------------------------------------------------

static void scenariosAll()
{
    for (const Scenario &s : scenarios()) {
        Driver d(s.world());
        d.run();
        Fail f;
        checkAllSteps(d, f, s.name);
        s.expect(d, f);
        ++g_total;
        if (!f.list.isEmpty()) {
            ++g_fail;
            std::printf("FAIL scenario %s\n", qPrintable(s.name));
            for (const QString &x : f.list)
                std::printf("     %s\n", qPrintable(x));
        }
    }
}

// --- machine rules outside the scenarios -------------------------------------------------------------------

static ScanOpen openOf(const World &w, const QString &current, bool working)
{
    ScanOpen o;
    o.network = w.net;
    o.current = liveOf(w, current, working);
    return o;
}

static void machineRules()
{
    World w = baseWorld("rules", hostMac(), ScanNetKind::Wifi);
    // manifest unavailable: NoScan with the card
    {
        ScanMachine m(w.caps);
        m.opened(openOf(w, QStringLiteral("1"), true), kT0);
        ScanStep s = m.manifestUnavailable(QStringLiteral("service_off"), kT0 + 100);
        CHECK(m.phase() == ScanPhase::NoScan && s.has(ScanActionKind::StartLightChecks));
        const ScanView v = m.view(kT0 + 100);
        CHECK(v.card.mode == ScanCardMode::Filling && v.empty.variant == ScanEmptyVariant::None); // the live row is shown
        ScanMachine off(w.caps);
        off.opened(openOf(w, QString(), false), kT0);
        off.manifestUnavailable(QString(), kT0 + 100);
        const ScanView v2 = off.view(kT0 + 100);
        CHECK(v2.empty.variant == ScanEmptyVariant::NoScan && v2.empty.reason == QLatin1String("service_off") && v2.card.mode == ScanCardMode::Off);
    }
    // the host refuses the start before any result: NoScan host_memory; a late progress of another scan is ignored
    {
        ScanMachine m(w.caps);
        m.opened(openOf(w, QString(), false), kT0);
        m.manifestReady(manifestInputFrom(manifestArgs(w)), kT0 + 50);
        const QString id = m.scanId();
        ScanStep s = m.hostFailed(QStringLiteral("other"), ScanHostError::Memory, kT0 + 60);
        CHECK(m.phase() == ScanPhase::Reach);
        s = m.hostFailed(id, ScanHostError::Memory, kT0 + 70);
        CHECK(m.phase() == ScanPhase::NoScan && m.view(kT0 + 70).empty.reason == QLatin1String("host_memory"));
        ScanHostProgress p;
        p.scanId = id;
        p.phase = QStringLiteral("data");
        ScanProbeFacts f = goodData();
        f.id = QStringLiteral("4:xray");
        f.seq = 1;
        p.items << f;
        CHECK(m.hostProgress(p, kT0 + 80).actions.isEmpty());
    }
    // a grant that arrives after the stop is released at once
    {
        ScanMachine m(w.caps);
        m.opened(openOf(w, QStringLiteral("1"), true), kT0);
        ScanStep s = m.manifestReady(manifestInputFrom(manifestArgs(w)), kT0 + 50);
        const ScanAction *batch = s.find(ScanActionKind::RequestProbeBatch);
        CHECK(batch && !batch->ids.isEmpty() && s.count(ScanActionKind::RequestProbeBatch) == 1);
        const QString leased = batch ? batch->ids.value(0) : QString();
        m.closed(kT0 + 60);
        s = m.probeLeaseGranted(leased, ScanAccess(), kT0 + 70);
        CHECK(s.has(ScanActionKind::ReleaseProbeLeases) && !s.has(ScanActionKind::AddHostCandidates));
        CHECK(m.probeLeaseGranted(QStringLiteral("up:ffffffffffffffff"), ScanAccess(), kT0 + 80).has(ScanActionKind::ReleaseProbeLeases));
    }
    // iPhone: the tunnel goes away during the scan -> the scan ends (the host lived in it), no reconnect
    {
        World wi = baseWorld("rules", hostIosFull(), ScanNetKind::Wifi);
        ScanMachine m(wi.caps);
        m.opened(openOf(wi, QStringLiteral("1"), true), kT0);
        m.manifestReady(manifestInputFrom(manifestArgs(wi)), kT0 + 50);
        CHECK(m.phase() == ScanPhase::Reach);
        const ScanStep s = m.vpnState(ScanCurrent(), kT0 + 500);
        CHECK(m.phase() == ScanPhase::Done || m.phase() == ScanPhase::Empty);
        for (const ScanAction &a : s.actions)
            CHECK(!scanActionTouchesTunnel(a.kind));
    }
    // taps: ignored for the current row, a failed row, while connecting, an unknown id; a tap during the scan
    {
        ScanMachine m(w.caps);
        m.opened(openOf(w, QStringLiteral("1"), true), kT0);
        m.manifestReady(manifestInputFrom(manifestArgs(w)), kT0 + 50);
        ScanHostProgress p;
        p.scanId = m.scanId();
        p.phase = QStringLiteral("data");
        ScanProbeFacts f = goodData();
        f.id = QStringLiteral("2:xray");
        f.egressNode = QStringLiteral("2");
        f.seq = 1;
        p.items << f;
        m.hostProgress(p, kT0 + 600);
        CHECK(m.rowTapped(QStringLiteral("1"), kT0 + 700).actions.isEmpty());       // the live connection
        CHECK(m.rowTapped(QStringLiteral("nope"), kT0 + 700).actions.isEmpty());
        ScanStep s = m.rowTapped(QStringLiteral("2:xray"), kT0 + 700);              // during the scan
        CHECK(s.has(ScanActionKind::StopHostScan) && s.has(ScanActionKind::ConnectRow) && m.phase() == ScanPhase::Done);
        CHECK(m.rowTapped(QStringLiteral("2:xray"), kT0 + 800).actions.isEmpty());   // already connecting
        s = m.connectFailed(QStringLiteral("2:xray"), kT0 + 2000);
        CHECK(s.has(ScanActionKind::ShowShade));
        bool later = false;
        for (const ScanAction &a : s.actions)
            later = later || a.shade.textKey == QLatin1String("connect_failed_later");
        CHECK(later); // nothing left in the order
        CHECK(m.rowTapped(QStringLiteral("2:xray"), kT0 + 2100).actions.isEmpty()); // failed row
        CHECK(m.attemptEnded(kT0 + 2200).actions.isEmpty());                      // chain already over
    }
    // the light checks are bounded: S4 ends at scan_light_timeout_ms
    {
        ScanMachine m(w.caps);
        m.opened(openOf(w, QStringLiteral("1"), true), kT0);
        m.manifestReady(manifestInputFrom(manifestArgs(w)), kT0 + 50);
        // the light checks start with the scan: their bound (7 s) passes before the stop (8 s)
        CHECK(m.tick(kT0 + 50 + 6999).actions.isEmpty() && m.view(kT0 + 50 + 6999).phase == ScanPhase::Reach);
        m.tick(kT0 + 50 + 7000);
        CHECK(m.phase() == ScanPhase::Reach);
        const ScanStep s = m.tick(kT0 + 50 + 8000);
        CHECK(s.has(ScanActionKind::StopHostScan) && m.phase() == ScanPhase::Done); // facts final: no S4 wait
        const ScanView v = m.view(kT0 + 50 + 8000);
        CHECK(v.card.services.state == ScanFactState::Unknown && v.card.sites.state == ScanFactState::Unknown && v.card.mode == ScanCardMode::Filled);
        // a connection that came up late: S4 waits for its facts, bounded
        ScanMachine late(w.caps);
        late.opened(openOf(w, QString(), false), kT0);
        late.manifestReady(manifestInputFrom(manifestArgs(w)), kT0 + 50);
        late.vpnState(liveOf(w, QStringLiteral("2:xray"), true), kT0 + 6000);
        late.tick(kT0 + 50 + 8000);
        CHECK(late.phase() == ScanPhase::Self && late.view(kT0 + 8050).stage == ScanStageKey::Self);
        CHECK(late.tick(kT0 + 6000 + 6999).actions.isEmpty() && late.phase() == ScanPhase::Self);
        late.tick(kT0 + 6000 + 7000);
        CHECK(late.phase() == ScanPhase::Done);
    }
    // stop when nothing runs does nothing; the report link only in the empty / no-scan states
    {
        ScanMachine m(w.caps);
        CHECK(m.stopTapped(kT0).actions.isEmpty());
        CHECK(m.reportLinkTapped(kT0).actions.isEmpty());
        CHECK(m.checkTapped(kT0).actions.isEmpty());
        CHECK(m.retryTapped(kT0).has(ScanActionKind::RequestManifest)); // never scanned: retry scans
    }
    // the hint of a tap carries its TTL from the numbers
    {
        World wt = w;
        wt.numbers.insert(QStringLiteral("scan_attempt_hint_ttl_s"), 45);
        Driver d(wt);
        d.w.script << qMakePair(qint64(0), at("opened", openArgs(wt, QStringLiteral("1"), true)));
        d.w.script << qMakePair(qint64(9000), at("row_tapped", {{QStringLiteral("node_id"), QStringLiteral("2:xray")}}));
        d.w.runMs = 11000;
        d.run();
        const QList<ScanAction> taps = actionsOf(d, ScanActionKind::ConnectRow);
        CHECK(taps.size() == 1 && taps.at(0).hintTtlMs == 45000);
    }
    // a tunnel the user is bringing up: no second connect, and Stop never turns it off (mutations 26, 42)
    {
        World wi = baseWorld("rules", hostIosMinimal(), ScanNetKind::Wifi);
        ScanMachine m(wi.caps);
        ScanOpen o = openOf(wi, QStringLiteral("2:xray"), false); // live, connecting, no data yet
        ScanStep s = m.opened(o, kT0);
        CHECK(m.phase() == ScanPhase::Connecting && !s.has(ScanActionKind::UserConnectForScan) && !m.startedVpn());
        s = m.stopTapped(kT0 + 300);
        CHECK(!s.has(ScanActionKind::CancelPendingConnect) && s.has(ScanActionKind::CloseScreen));
        ScanMachine m2(wi.caps);
        ScanOpen off = openOf(wi, QString(), false);
        off.current.connecting = true; // an attempt without a live tunnel yet
        CHECK(!m2.opened(off, kT0).has(ScanActionKind::UserConnectForScan));
        CHECK(!m2.closed(kT0 + 100).has(ScanActionKind::CancelPendingConnect));
    }
    // a failed row stays out of every later attempt order (mutation 34)
    {
        Driver d(w);
        d.w.current = QStringLiteral("1");
        d.w.connectFails.insert(QStringLiteral("4:xray"));
        d.w.script << qMakePair(qint64(0), at("opened", openArgs(w, QStringLiteral("1"), true)));
        d.w.script << qMakePair(qint64(9000), at("row_tapped", {{QStringLiteral("node_id"), QStringLiteral("4:xray")}}));
        d.w.script << qMakePair(qint64(16000), at("row_tapped", {{QStringLiteral("node_id"), QStringLiteral("8:xray")}}));
        d.w.runMs = 20000;
        d.run();
        const QList<ScanAction> taps = actionsOf(d, ScanActionKind::ConnectRow);
        CHECK(taps.size() == 2 && !taps.value(1).ids.contains(QStringLiteral("4:xray")) && !taps.value(1).ids.isEmpty());
    }
    // the Wi-Fi intent lives scan_wifi_rescan_window_s, then it is gone (mutation 41)
    {
        World wc = baseWorld("rules", hostMacMinimal(), ScanNetKind::Cellular);
        for (auto it = wc.out.begin(); it != wc.out.end(); ++it)
            it.value().reachOk = false, it.value().works = false;
        Driver d(wc);
        d.w.script << qMakePair(qint64(0), at("opened", openArgs(wc, QString(), false)));
        d.w.script << qMakePair(qint64(11000), at("got_it"));
        d.w.script << qMakePair(qint64(11000 + 1800000), at("network_changed", {{QStringLiteral("network"),
                                                                                netJson(ScanNetwork{ScanNetKind::Wifi, QStringLiteral("wifi")})},
                                                                               {QStringLiteral("app_in_front"), true}}));
        d.w.runMs = 11000 + 1800000 + 2000;
        d.run();
        CHECK(hasShade(d, "wifi_intent") && d.opens.isEmpty() && countActions(d, ScanActionKind::RequestManifest) == 1);
        // inside the window but on cellular, then Wi-Fi while in the background, then the foreground
        Driver e(wc);
        e.w.script << qMakePair(qint64(0), at("opened", openArgs(wc, QString(), false)));
        e.w.script << qMakePair(qint64(11000), at("got_it"));
        e.w.script << qMakePair(qint64(20000), at("network_changed", {{QStringLiteral("network"), netJson(ScanNetwork{ScanNetKind::Wifi, QStringLiteral("wifi")})},
                                                                     {QStringLiteral("app_in_front"), false}}));
        e.w.script << qMakePair(qint64(25000), at("app_foreground"));
        e.w.runMs = 27000;
        e.run();
        CHECK(e.opens.size() == 1 && e.opens.value(0) == QLatin1String("25000"));
    }
    // the byte cap bounds the seats asked at once (mutation 32)
    {
        World wb = baseWorld("budget", hostMac(), ScanNetKind::Cellular);
        QList<NodeSpec> only;
        for (const NodeSpec &n : wb.nodes)
            if (n.provider && !n.composite)
                only << n;
        for (int k = 5; k <= 9; ++k) {
            NodeSpec n = only.value(0);
            n.id = up(k);
            n.rank = k;
            only << n;
        }
        wb.nodes = only;
        wb.out = allWork(wb.nodes);
        wb.numbers.insert(QStringLiteral("scan_budget_scan_bytes"), 180000);
        ScanMachine m(wb.caps);
        m.opened(openOf(wb, QString(), false), kT0);
        const ScanStep s = m.manifestReady(manifestInputFrom(manifestArgs(wb)), kT0 + 50);
        const ScanAction *b = s.find(ScanActionKind::RequestProbeBatch);
        CHECK(b && b->ids.size() == 2); // 2 leg probes (83968 B each) fit into 180000, a third does not
        CHECK(m.capBytes() == 180000 && m.view(kT0 + 50).unverifiedCount == 2); // the rest «Не проверено» (budget)
        int adds = 0;
        for (const QString &id : b->ids)
            adds += m.probeLeaseGranted(id, ScanAccess(), kT0 + 100).count(ScanActionKind::AddHostCandidates);
        CHECK(adds == 2 && m.spentBytes() + m.leaseReservedBytes() <= m.capBytes());
    }
    // a clock that goes back is read as the last one
    {
        ScanMachine m(w.caps);
        m.opened(openOf(w, QStringLiteral("1"), true), kT0 + 10000);
        m.manifestReady(manifestInputFrom(manifestArgs(w)), kT0);
        CHECK(m.deadline() == kT0 + 10000 + 8000);
    }
}

// --- summary, shade timing, lease batches -------------------------------------------------------------------

static void extras()
{
    // DoctorScanSummary of the last finished scan (openapi 1.5.0)
    World w = baseWorld("summary", hostMac(), ScanNetKind::Cellular);
    w.current = QStringLiteral("1");
    w.out[QStringLiteral("7:xray")].reachOk = false;
    w.leaseRefuse.insert(up(4), QStringLiteral("no_seat"));
    w.script << qMakePair(qint64(0), at("opened", openArgs(w, w.current, true)));
    w.runMs = 12000;
    Driver d(w);
    d.run();
    const QJsonObject sum = d.m.lastSummary();
    CHECK(sum.value(QStringLiteral("schema")).toInt() == 1);
    CHECK(sum.value(QStringLiteral("network_key")).toString() == QLatin1String("cell:250-02:4g")); // the full key
    CHECK(sum.value(QStringLiteral("manifest_revision")).toInt() == 7 && sum.value(QStringLiteral("candidates")).toInt() > 0);
    const QJsonObject counts = sum.value(QStringLiteral("counts")).toObject();
    CHECK(counts.value(QStringLiteral("works")).toInt() >= 1 && counts.value(QStringLiteral("unreachable")).toInt() == 1);
    QSet<QString> allowed{QStringLiteral("schema"), QStringLiteral("network_key"), QStringLiteral("manifest_revision"), QStringLiteral("candidates"),
                          QStringLiteral("counts"), QStringLiteral("top"), QStringLiteral("not_verified_reasons"), QStringLiteral("stop_reason"),
                          QStringLiteral("duration_ms"), QStringLiteral("bytes_spent"), QStringLiteral("caps")};
    for (const QString &k : sum.keys())
        CHECK(allowed.contains(k)); // additionalProperties: false
    const QRegularExpression nodeId(QStringLiteral("^[0-9]{1,10}(:[a-z0-9_]{1,16}){0,2}$")), pid(QStringLiteral("^[0-9a-f]{16}$")),
        key(QStringLiteral("^[a-z][a-z0-9_]{0,31}$"));
    const QJsonArray top = sum.value(QStringLiteral("top")).toArray();
    CHECK(!top.isEmpty() && top.size() <= 20);
    for (const QJsonValue &v : top) {
        const QJsonObject r = v.toObject();
        const bool up = r.value(QStringLiteral("kind")).toString() == QLatin1String("upstream");
        CHECK((up ? pid : nodeId).match(r.value(QStringLiteral("id")).toString()).hasMatch());
    }
    for (const QString &k : sum.value(QStringLiteral("not_verified_reasons")).toObject().keys())
        CHECK(key.match(k).hasMatch());
    CHECK(key.match(sum.value(QStringLiteral("stop_reason")).toString()).hasMatch());
    CHECK(sum.value(QStringLiteral("not_verified_reasons")).toObject().value(QStringLiteral("no_seat")).toInt() == 1);
    CHECK(sum.value(QStringLiteral("caps")).toObject().value(QStringLiteral("leg_probe")).toBool());
    CHECK(scanReasonKey(QStringLiteral("Leg-DNS 1")) == QLatin1String("leg_dns_1") && scanReasonKey(QStringLiteral("1x")) == QLatin1String("x")
          && scanReasonKey(QString()) == QLatin1String("other"));
    // shade hold from the manifest, with the compiled fallback
    CHECK(shadeTimingFrom({}).holdMs == 1500);
    CHECK(shadeTimingFrom({{QStringLiteral("scan_shade_ms"), 2500}}).holdMs == 2500);
    CHECK(shadeTimingFrom({{QStringLiteral("scan_shade_ms"), 50}}).holdMs == 500);
    CHECK(shadeTimingFrom({{QStringLiteral("scan_shade_ms"), 1e9}}).holdMs == 10000);
    CHECK(shadeTimingFrom({{QStringLiteral("scan_shade_ms"), std::numeric_limits<double>::infinity()}}).holdMs == 1500);
    // seats (plan v2 §2.10): one probe-batch per scan, at most 12, the rest «Не проверено» (batch_cap);
    // include_config only when a full probe may follow; the server's 30 seats per device per minute hold for
    // two scans a minute (the 30 s cooldown), follow-ups included
    World wb = baseWorld("batch", hostMac(), ScanNetKind::Wifi);
    QList<NodeSpec> nodes;
    for (const NodeSpec &n : wb.nodes)
        if (!n.provider)
            nodes << n;
    for (int k = 1; k <= 15; ++k) {
        NodeSpec n = baseWorld("x", hostMac(), ScanNetKind::Wifi).nodes.at(11 + (k % 4));
        n.id = QStringLiteral("up:%1").arg(k, 16, 16, QLatin1Char('0'));
        n.rank = k;
        n.dnsThroughLeg = k % 3 != 0; // every third needs a full follow-up
        nodes << n;
    }
    wb.nodes = nodes;
    wb.out = allWork(wb.nodes);
    for (const NodeSpec &n : wb.nodes)
        if (!n.provider)
            wb.out[n.id].reachOk = false; // own nodes fail: the providers fill the list
    wb.current = QStringLiteral("1");
    wb.script << qMakePair(qint64(0), at("opened", openArgs(wb, wb.current, true)));
    wb.script << qMakePair(qint64(30000), at("retry"));
    wb.runMs = 59000;
    Driver db(wb);
    db.run();
    const QList<ScanAction> bs = actionsOf(db, ScanActionKind::RequestProbeBatch);
    CHECK(bs.size() == 2); // one per scan, two scans inside one minute
    int seats = 0;
    for (const ScanAction &a : bs) {
        CHECK(a.ids.size() == 12 && a.includeConfig);
        seats += a.ids.size();
    }
    CHECK(seats <= 30); // UPSTREAM_PROBE_DEVICE_PER_MIN
    CHECK(db.leasesAsked.size() == seats); // follow-ups never ask again
    bool followed = false;
    for (const ScanAction &a : actionsOf(db, ScanActionKind::AddHostCandidates))
        for (const ScanCandidate &c : a.candidates)
            followed = followed || c.followUp;
    CHECK(followed);
    CHECK(db.releases == seats && db.maxReleaseIds <= 12); // every seat goes back, in batch releases
    CHECK(db.m.lastSummary().value(QStringLiteral("not_verified_reasons")).toObject().value(QStringLiteral("batch_cap")).toInt() == 3);
    // a leg host where every leg's DNS plan is proven and no composite: no configs asked
    World wn = baseWorld("noconfig", hostMac(), ScanNetKind::Wifi);
    QList<NodeSpec> legsOnly;
    for (const NodeSpec &n : wn.nodes)
        if (!n.provider || (!n.composite && n.dnsThroughLeg))
            legsOnly << n;
    wn.nodes = legsOnly;
    ScanMachine mn(wn.caps);
    mn.opened(openOf(wn, QStringLiteral("1"), true), kT0);
    const ScanStep sn = mn.manifestReady(manifestInputFrom(manifestArgs(wn)), kT0 + 50);
    CHECK(sn.find(ScanActionKind::RequestProbeBatch) && !sn.find(ScanActionKind::RequestProbeBatch)->includeConfig);
    // one single provider whose DNS plan is not through its leg is enough to ask the configs
    World wd = baseWorld("dnsconfig", hostMac(), ScanNetKind::Wifi);
    QList<NodeSpec> oneDirect;
    for (const NodeSpec &n : wd.nodes)
        if (!n.provider || n.id == up(3)) // up(3): single, DNS direct
            oneDirect << n;
    wd.nodes = oneDirect;
    ScanMachine md(wd.caps);
    md.opened(openOf(wd, QStringLiteral("1"), true), kT0);
    const ScanStep sd = md.manifestReady(manifestInputFrom(manifestArgs(wd)), kT0 + 50);
    CHECK(sd.find(ScanActionKind::RequestProbeBatch) && sd.find(ScanActionKind::RequestProbeBatch)->includeConfig);
    // ... unless this host cannot run a full probe at all (the follow-up could never run)
    ScanHostCaps legsOnlyHost = hostMac();
    legsOnlyHost.maxFullConcurrent = 0;
    ScanMachine ml(legsOnlyHost);
    ml.opened(openOf(wd, QStringLiteral("1"), true), kT0);
    const ScanStep sl = ml.manifestReady(manifestInputFrom(manifestArgs(wd)), kT0 + 50);
    CHECK(sl.find(ScanActionKind::RequestProbeBatch) && !sl.find(ScanActionKind::RequestProbeBatch)->includeConfig);
}

// --- review v2 fixes (F1, F2, F5-F10, F12) and the second-round mutation survivors ---------------------------

static ScanHostProgress progressOf(const ScanMachine &m, QList<ScanProbeFacts> items, qint64 spent = 0, qint64 reserved = 0, bool done = false)
{
    ScanHostProgress p;
    p.scanId = m.scanId();
    p.phase = done ? QStringLiteral("done") : QStringLiteral("data");
    qint64 seq = 0;
    for (ScanProbeFacts &f : items)
        if (f.seq == 0)
            f.seq = ++seq;
    p.items = items;
    p.seq = seq;
    p.bytesSpent = spent;
    p.bytesReserved = reserved;
    p.done = done;
    p.reason = done ? QStringLiteral("deadline") : QString();
    return p;
}

static void reviewFixes()
{
    // F1 (a): switch off -> the last results + «Подключиться и проверить», nothing emitted until pressed
    {
        World w = baseWorld("f1", hostIosFull(), ScanNetKind::Wifi);
        ScanMachine m(w.caps);
        ScanOpen o = openOf(w, QString(), false);
        o.connectOnOpen = false;
        ScanStep s = m.opened(o, kT0);
        CHECK(s.actions.isEmpty() && m.phase() == ScanPhase::NoScan);
        ScanView v = m.view(kT0);
        CHECK(v.empty.reason == QLatin1String("vpn_off") && v.bar.button == ScanBarButton::ConnectAndScan && v.bar.buttonEnabled);
        CHECK(m.retryTapped(kT0 + 100).actions.isEmpty()); // «Повторить» does not connect with the switch off
        s = m.connectAndScanTapped(kT0 + 200);
        CHECK(s.has(ScanActionKind::UserConnectForScan) && s.has(ScanActionKind::RequestManifest) && m.phase() == ScanPhase::Connecting);
        CHECK(TuningStore::flag(QStringLiteral("scanner_connect_on_open"), true) && scanConnectOnOpenFlag()); // compiled default on
    }
    // F1 (b): after «Подключено» nothing turns the VPN off: stop, finish, close
    {
        World w = baseWorld("f1b", hostIosFull(), ScanNetKind::Wifi);
        w.lkg = QStringLiteral("2:xray");
        w.script << qMakePair(qint64(0), at("opened", openArgs(w, QString(), false)));
        w.script << qMakePair(qint64(12000), at("closed"));
        w.script << qMakePair(qint64(50000), at("opened", openArgs(w, QStringLiteral("2:xray"), true)));
        w.script << qMakePair(qint64(51000), at("stop"));
        w.runMs = 53000;
        Driver d(w);
        d.run();
        CHECK(countActions(d, ScanActionKind::UserConnectForScan) == 1 && countActions(d, ScanActionKind::CancelPendingConnect) == 0);
    }
    // F1: a relaunched app (a fresh machine) never cancels a connect it did not start
    {
        World w = baseWorld("f1r", hostIosFull(), ScanNetKind::Wifi);
        ScanMachine before(w.caps);
        CHECK(before.opened(openOf(w, QString(), false), kT0).has(ScanActionKind::UserConnectForScan));
        ScanMachine after(w.caps); // the process restarted while that connect is still coming up
        ScanOpen o = openOf(w, QString(), false);
        o.current.connecting = true;
        CHECK(!after.opened(o, kT0 + 500).has(ScanActionKind::UserConnectForScan) && !after.startedVpn());
        CHECK(!after.stopTapped(kT0 + 600).has(ScanActionKind::CancelPendingConnect));
    }
    // F1 (c): a host that probes with the VPN off never connects except from a tap
    {
        World w = baseWorld("f1c", hostMac(), ScanNetKind::Wifi);
        ScanMachine m(w.caps);
        ScanStep s = m.opened(openOf(w, QString(), false), kT0);
        CHECK(!s.has(ScanActionKind::UserConnectForScan) && m.phase() == ScanPhase::Preparing);
        CHECK(!m.connectAndScanTapped(kT0 + 40000).has(ScanActionKind::UserConnectForScan));
        m.closed(kT0 + 40100);
        CHECK(!m.retryTapped(kT0 + 80000).has(ScanActionKind::UserConnectForScan));
    }
    // F2: the live connection is a «Подключено» row, but verified only after the sized check through the tunnel
    {
        World w = baseWorld("f2", hostMac(), ScanNetKind::Wifi);
        ScanMachine m(w.caps);
        m.opened(openOf(w, QStringLiteral("1"), true), kT0);
        ScanStep s = m.manifestReady(manifestInputFrom(manifestArgs(w)), kT0 + 50);
        const ScanAction *lp = s.find(ScanActionKind::ProbeLiveTunnel);
        CHECK(lp && lp->nodeId == QLatin1String("1") && lp->bytes == 65536);
        ScanView v = m.view(kT0 + 60);
        CHECK(v.verifiedCount == 0 && v.rows.size() == 1 && v.rows.at(0).state == ScanRowState::Connected && !v.rows.at(0).verified);
        Driver dd(w);
        ScanProbeFacts bad = dd.liveFacts(QStringLiteral("1"));
        bad.bytesReceived = 18000; // frozen after 18 KB: not verified
        bad.error = ScanProbeError::Stalled;
        m.liveProbeResult(QStringLiteral("1"), bad, kT0 + 700);
        CHECK(m.view(kT0 + 700).verifiedCount == 0);
        CHECK(m.liveProbeResult(QStringLiteral("1"), dd.liveFacts(QStringLiteral("1")), kT0 + 800).actions.isEmpty()); // one per scan
        s = m.tick(kT0 + 50 + 8000);
        const ScanAction *pr = s.find(ScanActionKind::PersistResults);
        bool cached = false;
        if (pr)
            for (const ScanCachedRow &r : pr->cached.rows)
                cached = cached || r.id == QLatin1String("1");
        CHECK(pr && !cached); // never cached as works
        CHECK(m.lastSummary().value(QStringLiteral("counts")).toObject().value(QStringLiteral("not_verified")).toInt() >= 1);
        // a good answer verifies it
        ScanMachine g(w.caps);
        g.opened(openOf(w, QStringLiteral("1"), true), kT0);
        g.manifestReady(manifestInputFrom(manifestArgs(w)), kT0 + 50);
        g.liveProbeResult(QStringLiteral("1"), dd.liveFacts(QStringLiteral("1")), kT0 + 650);
        v = g.view(kT0 + 650);
        CHECK(v.verifiedCount == 1 && v.rows.at(0).verified && v.rows.at(0).state == ScanRowState::Connected);
    }
    // F5: Wi-Fi evidence never certifies a provider path on cellular when the new netinfo failed
    {
        World w = baseWorld("f5", hostMac(), ScanNetKind::Wifi);
        QList<NodeSpec> keep;
        for (const NodeSpec &n : w.nodes)
            if (n.id == QLatin1String("1") || n.id == up(1)) // the live node and one provider leg (free leg pool)
                keep << n;
        w.nodes = keep;
        const auto runOn = [&w](const ScanAccess &cellAccess) {
            ScanMachine m(w.caps);
            m.opened(openOf(w, QStringLiteral("1"), true), kT0);
            ScanManifestInput in = manifestInputFrom(manifestArgs(w)); // access {64500, net-access}
            m.manifestReady(in, kT0 + 50);
            m.networkChanged(ScanNetwork{ScanNetKind::Cellular, QStringLiteral("cell:250-02:4g"), 7}, ScanCachedResult(), true, kT0 + 300);
            ScanManifestInput cell = in;
            cell.access = cellAccess;
            const ScanStep s = m.manifestReady(cell, kT0 + 400);
            const ScanAction *b = s.find(ScanActionKind::RequestProbeBatch);
            checkMsg(b && b->ids.contains(up(1)), QStringLiteral("F5 batch"));
            const ScanStep g = m.probeLeaseGranted(up(1), ScanAccess(), kT0 + 500);
            checkMsg(g.has(ScanActionKind::AddHostCandidates), QStringLiteral("F5 provider leg enters the host"));
            ScanProbeFacts f = goodData();
            f.id = up(1);
            f.egressClass = QStringLiteral("other");
            f.egressAsn = 64600;               // differs from both access networks
            f.egressNetToken = QStringLiteral("net-exit");
            f.dnsExercised = true;
            m.hostProgress(progressOf(m, {f}), kT0 + 900);
            bool shownWorks = false;
            for (const ScanRowView &r : m.view(kT0 + 900).rows)
                shownWorks = shownWorks || (r.id == up(1) && r.verified);
            return shownWorks;
        };
        CHECK(!runOn(ScanAccess()));                                       // no fresh evidence: «Не проверено»
        ScanAccess fresh;
        fresh.asn = 64501;
        fresh.netToken = QStringLiteral("net-cell");
        CHECK(runOn(fresh));                                               // control: fresh evidence verifies it
    }
    // F6: the shared byte gate - atomic admission across pools and retries
    {
        ScanHostByteGate g(200000);
        CHECK(g.admit(QStringLiteral("a"), 83456) && g.admit(QStringLiteral("b"), 83456));
        CHECK(!g.admit(QStringLiteral("c"), 83456) && g.reserved() == 166912); // the third would pass the cap
        CHECK(!g.admit(QStringLiteral("a"), 10)); // one reservation per probe (a retry stays inside it)
        g.finish(QStringLiteral("a"), 90000);     // never more than its cost
        CHECK(g.spent() == 83456 && g.reserved() == 83456);
        CHECK(!g.admit(QStringLiteral("c"), 83456)); // 83456 + 83456 + 83456 > 200000
        g.finish(QStringLiteral("b"), 20000);
        CHECK(g.admit(QStringLiteral("c"), 83456) && g.spent() == 103456);
        CHECK(!g.charge(20000) && g.charge(13088) && g.spent() + g.reserved() == 200000);
        g.finish(QStringLiteral("nope"), 5000);
        CHECK(g.spent() == 116544);
        std::mt19937 rng(61);
        for (int k = 0; k < 300; ++k) {
            ScanHostByteGate x(qint64(rng() % 600000));
            QStringList open;
            for (int i = 0; i < 60; ++i) {
                const int op = int(rng() % 3);
                if (op == 0) {
                    const QString id = QStringLiteral("p%1").arg(i);
                    if (x.admit(id, qint64(rng() % 120000)))
                        open << id;
                } else if (op == 1 && !open.isEmpty()) {
                    x.finish(open.takeAt(int(rng() % open.size())), qint64(rng() % 150000));
                } else {
                    x.charge(qint64(rng() % 2000));
                }
                checkMsg(x.spent() + x.reserved() <= x.maxBytes() && x.spent() >= 0 && x.reserved() >= 0, QStringLiteral("byte gate cap"));
            }
        }
    }
    // F7: a stopped scan still gets its final bytes into the ledger: the cancel ack, a final poll, or the bound
    {
        World w = baseWorld("f7", hostMac(), ScanNetKind::Cellular);
        ScanMachine m(w.caps);
        m.opened(openOf(w, QStringLiteral("1"), true), kT0);
        m.manifestReady(manifestInputFrom(manifestArgs(w)), kT0 + 50);
        m.hostProgress(progressOf(m, {}, 100000, 60000), kT0 + 400);
        const QString id = m.scanId();
        ScanStep s = m.stopTapped(kT0 + 500);
        CHECK(s.has(ScanActionKind::StopHostScan) && !s.has(ScanActionKind::PersistBudget) && m.draining());
        s = m.hostCancelAck(id, 140000, kT0 + 600);
        CHECK(s.has(ScanActionKind::PersistBudget) && !m.draining() && m.ledger().spentInHour(kT0 + 600, true) == 140000);
        // no total in time: charged pessimistically (spent + reserved)
        ScanMachine p(w.caps);
        p.opened(openOf(w, QStringLiteral("1"), true), kT0);
        p.manifestReady(manifestInputFrom(manifestArgs(w)), kT0 + 50);
        p.hostProgress(progressOf(p, {}, 100000, 60000), kT0 + 400);
        p.stopTapped(kT0 + 500);
        CHECK(p.tick(kT0 + 500 + kScanDrainMs - 1).actions.isEmpty() && p.draining());
        s = p.tick(kT0 + 500 + kScanDrainMs);
        CHECK(s.has(ScanActionKind::PersistBudget) && p.ledger().spentInHour(kT0 + 3000, true) == 160000);
        // a final poll of the stopped scan closes it too
        ScanMachine q(w.caps);
        q.opened(openOf(w, QStringLiteral("1"), true), kT0);
        q.manifestReady(manifestInputFrom(manifestArgs(w)), kT0 + 50);
        q.hostProgress(progressOf(q, {}, 50000, 30000), kT0 + 400);
        const ScanHostProgress last = progressOf(q, {}, 70000, 0, true);
        q.tick(kT0 + 50 + 8000); // the deadline stops it
        CHECK(q.draining());
        s = q.hostProgress(last, kT0 + 8200);
        CHECK(s.has(ScanActionKind::PersistBudget) && q.ledger().spentInHour(kT0 + 8200, true) == 70000);
        // a host that reported done with nothing reserved is final at once
        ScanMachine r(w.caps);
        r.opened(openOf(w, QStringLiteral("1"), true), kT0);
        r.manifestReady(manifestInputFrom(manifestArgs(w)), kT0 + 50);
        r.hostProgress(progressOf(r, {}, 90000, 0, true), kT0 + 4000);
        r.tick(kT0 + 50 + 7000); // the card's bound ends the scan
        CHECK(!r.draining() && r.ledger().spentInHour(kT0 + 7100, true) == 90000);
    }
    // F8: leaving an unfinished scan does not reset the manual cooldown
    {
        World w = baseWorld("f8", hostMac(), ScanNetKind::Wifi);
        ScanMachine m(w.caps);
        m.opened(openOf(w, QStringLiteral("1"), true), kT0);
        m.manifestReady(manifestInputFrom(manifestArgs(w)), kT0 + 50);
        m.closed(kT0 + 1000);
        ScanStep s = m.opened(openOf(w, QStringLiteral("1"), true), kT0 + 2000);
        CHECK(!s.has(ScanActionKind::RequestManifest) && m.phase() == ScanPhase::NoScan);
        CHECK(m.view(kT0 + 2000).bar.button == ScanBarButton::RetryInSeconds && m.view(kT0 + 2000).bar.buttonValue == 28);
        m.closed(kT0 + 2100);
        CHECK(m.opened(openOf(w, QStringLiteral("1"), true), kT0 + 30000).has(ScanActionKind::RequestManifest));
    }
    // F9: the light checks run again on a second scan of the same connection
    {
        World w = baseWorld("f9", hostMac(), ScanNetKind::Wifi);
        w.current = QStringLiteral("1");
        w.script << qMakePair(qint64(0), at("opened", openArgs(w, w.current, true)));
        w.script << qMakePair(qint64(31000), at("retry"));
        w.runMs = 45000;
        Driver d(w);
        d.run();
        CHECK(countActions(d, ScanActionKind::StartLightChecks) == 2 && countActions(d, ScanActionKind::RequestManifest) == 2);
        CHECK(countActions(d, ScanActionKind::ProbeLiveTunnel) == 2); // and the live check too
    }
    // F10: another local network with the same operator key: the old results are not this network's
    {
        World w = baseWorld("f10", hostMac(), ScanNetKind::Wifi);
        w.net.generation = 1;
        w.current = QStringLiteral("1");
        w.script << qMakePair(qint64(0), at("opened", openArgs(w, w.current, true)));
        World w2 = w;
        w2.net.generation = 2; // another Wi-Fi of the same ISP (same wifi:asn key)
        w.script << qMakePair(qint64(9000), at("closed"));
        w.script << qMakePair(qint64(10000), at("network_changed", {{QStringLiteral("network"), netJson(w2.net)}, {QStringLiteral("app_in_front"), false}}));
        w.script << qMakePair(qint64(11000), at("opened", openArgs(w2, w2.current, true)));
        w.runMs = 20000;
        Driver d(w);
        d.run();
        const QJsonObject v = viewAt(d, 11000);
        CHECK(phaseOf(v) == QLatin1String("preparing")); // scans although the cooldown of the old network runs
        for (const QJsonValue &r : v.value(QStringLiteral("rows")).toArray())
            CHECK(r.toObject().value(QStringLiteral("flags")).toArray().contains(QStringLiteral("current"))); // only the live row
        CHECK(countActions(d, ScanActionKind::RequestManifest) == 2);
        // cached rows of another generation never show as a result
        ScanMachine m(w.caps);
        ScanCachedResult c;
        c.networkKey = w.net.key;
        c.generation = 1;
        c.savedAtMs = kT0 - 60000;
        ScanCachedRow row;
        row.id = QStringLiteral("4:xray");
        row.speed = ScanSpeed::Fast;
        c.rows << row;
        ScanOpen o = openOf(w2, QString(), false);
        o.cached = c;
        m.opened(o, kT0);
        CHECK(m.view(kT0).rows.isEmpty());
        // the generation never leaves the device: not in outcomes or the summary
        bool leaked = false;
        for (const ScanAction &a : actionsOf(d, ScanActionKind::SendOutcomes))
            for (const ScanOutcomeItem &it : a.outcomes)
                leaked = leaked || it.toJson(a.networkKey).contains(QStringLiteral("generation"));
        CHECK(!leaked && !d.m.lastSummary().contains(QStringLiteral("generation")));
    }
    // F12: the report is an immutable object with its own id; a done for another id changes nothing
    {
        World w = baseWorld("f12", hostMac(), ScanNetKind::Wifi);
        w.current = QStringLiteral("1");
        w.script << qMakePair(qint64(0), at("opened", openArgs(w, w.current, true)));
        w.script << qMakePair(qint64(9000), at("check_tapped"));
        w.script << qMakePair(qint64(9100), at("report_check_done", {{QStringLiteral("delivery"), QStringLiteral("sent")}, {QStringLiteral("report_id"), QStringLiteral("report-other")}}));
        w.runMs = 13000;
        Driver d(w);
        d.run();
        const ScanAction a = actionsOf(d, ScanActionKind::StartReportCheck).value(0);
        CHECK(a.reportId.startsWith(QLatin1String("report-")) && a.report.value(QStringLiteral("id")).toString() == a.reportId);
        CHECK(a.report.value(QStringLiteral("network_key")).toString() == QLatin1String("wifi:asn:64500") && a.report.value(QStringLiteral("scan")).isObject());
        CHECK(phaseOf(viewAt(d, 9150)) == QLatin1String("done") && viewAt(d, 9150).value(QStringLiteral("card")).toObject().value(QStringLiteral("mode")).toString() == QLatin1String("checking"));
        CHECK(shadeCount(d, "report_sent") == 1);
    }
    // mutation 32 (second round): provider probes never pass the cap when the host spent more than projected
    {
        World wb = baseWorld("m32", hostMac(), ScanNetKind::Cellular);
        QList<NodeSpec> only;
        for (const NodeSpec &n : wb.nodes)
            if (n.provider && !n.composite)
                only << n;
        wb.nodes = only;
        wb.numbers.insert(QStringLiteral("scan_budget_scan_bytes"), 180000);
        ScanMachine m(wb.caps);
        m.opened(openOf(wb, QString(), false), kT0);
        const ScanStep s = m.manifestReady(manifestInputFrom(manifestArgs(wb)), kT0 + 50);
        const ScanAction *b = s.find(ScanActionKind::RequestProbeBatch);
        CHECK(b && b->ids.size() == 2);
        m.hostProgress(progressOf(m, {}, 150000, 0), kT0 + 80); // the host already spent more than planned
        int adds = 0;
        for (const QString &id : b->ids)
            adds += m.probeLeaseGranted(id, ScanAccess(), kT0 + 100).count(ScanActionKind::AddHostCandidates);
        CHECK(adds == 0);
    }
    // mutation 37 (second round): a grant after a deadline stop goes back at once
    {
        World w = baseWorld("m37", hostMac(), ScanNetKind::Wifi);
        ScanMachine m(w.caps);
        m.opened(openOf(w, QStringLiteral("1"), true), kT0);
        const ScanStep s = m.manifestReady(manifestInputFrom(manifestArgs(w)), kT0 + 50);
        const ScanAction *b = s.find(ScanActionKind::RequestProbeBatch);
        CHECK(b && !b->ids.isEmpty());
        m.tick(kT0 + 50 + 8000); // the deadline: the scan stops with the batch still unanswered
        const ScanStep late = m.probeLeaseGranted(b->ids.value(0), ScanAccess(), kT0 + 8100);
        CHECK(late.has(ScanActionKind::ReleaseProbeLeases) && !late.has(ScanActionKind::AddHostCandidates));
    }
}

// --- properties --------------------------------------------------------------------------------------------

// Random worlds and random user/env events on top of the Driver: every invariant of every step holds.
static World randomWorld(std::mt19937 &rng, int k)
{
    const ScanHostCaps hosts[] = {hostIosMinimal(), hostIosFull(), hostMac(), hostMacMinimal()};
    World w = baseWorld("random", hosts[rng() % 4], rng() % 2 ? ScanNetKind::Cellular : ScanNetKind::Wifi);
    w.name = QStringLiteral("random_%1").arg(k);
    for (auto it = w.out.begin(); it != w.out.end(); ++it) {
        Outcome &o = it.value();
        o.reachOk = rng() % 5 != 0;
        o.works = rng() % 4 != 0;
        o.ttfb1 = 100 + int(rng() % 2500);
        o.rtt = 20 + int(rng() % 1400);
        o.t64 = 50 + int(rng() % 3500);
        o.durMs = 200 + int(rng() % 2500);
        o.handshake = rng() % 5 != 0;
        o.egressOther = rng() % 9 == 0;
        if (rng() % 9 == 0)
            o.egressNode = rng() % 2 ? QStringLiteral("-") : QStringLiteral("9");
        o.dnsOk = rng() % 3 != 0;
        o.sameNet = rng() % 10 == 0;
        o.fullWorks = int(rng() % 3) - 1;
        if (rng() % 12 == 0)
            o.error = ScanProbeError::Memory;
    }
    for (NodeSpec &n : w.nodes) {
        n.crowd = rng() % 3 == 0;
        n.awgProbe = rng() % 4 != 0;
    }
    w.awgMini = rng() % 2;
    w.awgIpKnown = rng() % 5 != 0;
    if (rng() % 2)
        w.numbers.insert(QStringLiteral("scan_awg_concurrency"), double(rng() % 4));
    const QStringList ids = {QStringLiteral("1"), QStringLiteral("2:xray"), QStringLiteral("4:xray"), up(1), QString()};
    w.current = ids.at(int(rng() % ids.size()));
    w.lkg = QStringLiteral("2:xray");
    if (rng() % 3 == 0)
        w.leaseRefuse.insert(up(int(1 + rng() % 4)), rng() % 2 ? QStringLiteral("no_seat") : QStringLiteral("disabled"));
    if (rng() % 3 == 0) {
        QJsonArray ledger;
        ledger << QJsonObject{{QStringLiteral("at_ms"), double(kT0 - qint64(rng() % 3600000))}, {QStringLiteral("bytes"), double(rng() % 6000000 + 1)},
                              {QStringLiteral("cellular"), true}};
        w.ledger = ledger;
    }
    if (rng() % 4 == 0)
        w.numbers.insert(QStringLiteral("scan_budget_scan_bytes"), 65536 + double(rng() % 500000));
    if (rng() % 4 == 0)
        w.numbers.insert(QStringLiteral("scan_stop_works"), 1 + double(rng() % 12));
    w.connectFails.insert(QStringLiteral("2:xray"));
    w.script << qMakePair(qint64(0), at("opened", openArgs(w, w.current, !w.current.isEmpty())));
    const char *user[] = {"row_tapped", "stop", "closed", "retry", "filter", "check_tapped", "report_link_tapped", "got_it", "app_foreground",
                          "network_changed", "opened", "connect_failed", "attempt_ended", "report_check_started", "host_failed", "lease_refused"};
    const int nUser = int(rng() % 7);
    for (int i = 0; i < nUser; ++i) {
        const qint64 t = qint64(rng() % 15000);
        const QString e = QLatin1String(user[rng() % 16]);
        const QString target = (QStringList{QStringLiteral("2:xray"), QStringLiteral("4:xray"), QStringLiteral("2"), up(1), up(2)}).at(int(rng() % 5));
        const ScanNetwork other = rng() % 2 ? ScanNetwork{ScanNetKind::Wifi, QStringLiteral("wifi:asn:64999")}
                                            : ScanNetwork{ScanNetKind::Cellular, QStringLiteral("cell:250-01:5g")};
        const World snapshot = w;
        w.script << qMakePair(t, std::function<QJsonObject(qint64)>([e, target, other, snapshot](qint64 at) {
            if (e == QLatin1String("row_tapped") || e == QLatin1String("connect_failed"))
                return ev(e.toUtf8().constData(), at, {{QStringLiteral("node_id"), target}});
            if (e == QLatin1String("filter"))
                return ev("filter", at, {{QStringLiteral("cc"), QStringLiteral("DE")}});
            if (e == QLatin1String("network_changed"))
                return ev("network_changed", at, {{QStringLiteral("network"), netJson(other)}, {QStringLiteral("cached"), QJsonObject()},
                                                  {QStringLiteral("app_in_front"), true}});
            if (e == QLatin1String("opened"))
                return ev("opened", at, openArgs(snapshot, snapshot.current, !snapshot.current.isEmpty()));
            if (e == QLatin1String("host_failed"))
                return ev("host_failed", at, {{QStringLiteral("scan_id"), QStringLiteral("scan-x")}, {QStringLiteral("error"), QStringLiteral("memory")}});
            if (e == QLatin1String("lease_refused"))
                return ev("lease_refused", at, {{QStringLiteral("node_id"), target}, {QStringLiteral("code"), QStringLiteral("no_seat")}});
            return ev(e.toUtf8().constData(), at);
        }));
    }
    w.runMs = 20000;
    return w;
}

// Order key of a shown verified row: (speed rank, ms or +inf, then a stable rest) - checked as a non-decreasing
// sequence; a pair of rows whose keys did not change keeps its relative order between two views.
static QString rowKey(const QJsonObject &r)
{
    const int rank = scanSpeedRank(scanSpeedFrom(r.value(QStringLiteral("speed")).toString()));
    return QStringLiteral("%1").arg(rank) + QLatin1Char('|') + r.value(QStringLiteral("speed")).toString();
}

static void properties()
{
    std::mt19937 rng(20261115);
    for (int k = 0; k < 160; ++k) {
        const World w = randomWorld(rng, k);
        Driver d(w);
        d.run();
        Fail f;
        checkAllSteps(d, f, w.name);
        // tier admission: a shown non-forced row of tier T means every working row of a tier below T is shown
        // (checked on the machine's final state)
        const qint64 end = d.now;
        const ScanView v = d.m.view(end);
        QSet<QString> shown;
        for (const ScanRowView &r : v.rows)
            if (r.verified)
                shown.insert(r.id);
        int maxShownTier = -1;
        const QList<ScanMachine::DebugRow> all = d.m.debugWorkingRows(end);
        for (const ScanMachine::DebugRow &r : all)
            if (shown.contains(r.id) && !r.forced)
                maxShownTier = qMax(maxShownTier, r.tier);
        if (v.bar.selected.isEmpty())
            for (const ScanMachine::DebugRow &r : all)
                if (r.tier < maxShownTier)
                    f.check(shown.contains(r.id), w.name + QStringLiteral(": a lower-tier working row left out: ") + r.id);
        // relative order stability between consecutive views
        for (int i = 1; i < d.steps.size(); ++i) {
            const QJsonArray a = d.steps.at(i - 1).view.value(QStringLiteral("rows")).toArray();
            const QJsonArray b = d.steps.at(i).view.value(QStringLiteral("rows")).toArray();
            QMap<QString, QPair<int, QString>> pa, pb;
            for (int x = 0; x < a.size(); ++x)
                pa.insert(a.at(x).toObject().value(QStringLiteral("id")).toString(),
                          qMakePair(x, rowKey(a.at(x).toObject()) + QString::number(a.at(x).toObject().value(QStringLiteral("ms")).toInt())
                                           + a.at(x).toObject().value(QStringLiteral("state")).toString()));
            for (int x = 0; x < b.size(); ++x)
                pb.insert(b.at(x).toObject().value(QStringLiteral("id")).toString(),
                          qMakePair(x, rowKey(b.at(x).toObject()) + QString::number(b.at(x).toObject().value(QStringLiteral("ms")).toInt())
                                           + b.at(x).toObject().value(QStringLiteral("state")).toString()));
            const QStringList common = [&] {
                QStringList c;
                for (auto it = pa.constBegin(); it != pa.constEnd(); ++it)
                    if (pb.contains(it.key()) && pb.value(it.key()).second == it.value().second)
                        c << it.key();
                return c;
            }();
            for (int x = 0; x < common.size(); ++x)
                for (int y = x + 1; y < common.size(); ++y) {
                    const bool before = pa.value(common.at(x)).first < pa.value(common.at(y)).first;
                    const bool after = pb.value(common.at(x)).first < pb.value(common.at(y)).first;
                    f.check(before == after, w.name + QStringLiteral(": two unchanged rows swapped"));
                }
        }
        for (const QString &x : f.list)
            checkMsg(false, x);
        if (f.list.isEmpty())
            checkMsg(true, QString());
    }
    // the schedule never contains the current node (random currents, every host)
    for (int k = 0; k < 300; ++k) {
        const ScanHostCaps hosts[] = {hostIosMinimal(), hostIosFull(), hostMac(), hostMacMinimal()};
        World w = baseWorld("s", hosts[rng() % 4], rng() % 2 ? ScanNetKind::Cellular : ScanNetKind::Wifi);
        const QString cur = w.nodes.at(int(rng() % w.nodes.size())).id;
        ScanPlanInput in = planInput(w.caps, w.net.kind, cur);
        in.lastKnownGood = w.nodes.at(int(rng() % w.nodes.size())).id;
        const ScanPlan p = buildScanPlan(in);
        for (const ScanCandidate &c : p.probe)
            checkMsg(c.id != cur, QStringLiteral("current scheduled"));
        for (const ScanCandidate &c : p.orderOnly)
            checkMsg(c.id != cur, QStringLiteral("current as order-only"));
        // deterministic and in tier order
        const ScanPlan p2 = buildScanPlan(in);
        checkMsg(p.probe.size() == p2.probe.size(), QStringLiteral("deterministic"));
        for (int i = 0; i < p.probe.size() && i < p2.probe.size(); ++i)
            checkMsg(p.probe.at(i).id == p2.probe.at(i).id, QStringLiteral("deterministic order"));
        for (int i = 1; i < p.probe.size(); ++i)
            checkMsg(p.probe.at(i - 1).tier <= p.probe.at(i).tier, QStringLiteral("tier order"));
    }
    // crowd marks never change order or verdict
    for (int k = 0; k < 30; ++k) {
        World a = randomWorld(rng, 1000 + k);
        a.script.erase(a.script.begin() + 1, a.script.end());
        World b = a;
        for (NodeSpec &n : b.nodes)
            n.crowd = !n.crowd;
        Driver da(a), db(b);
        da.run();
        db.run();
        QStringList ra, rb;
        for (const QJsonValue &r : lastView(da).value(QStringLiteral("rows")).toArray())
            ra << r.toObject().value(QStringLiteral("id")).toString() + r.toObject().value(QStringLiteral("state")).toString();
        for (const QJsonValue &r : lastView(db).value(QStringLiteral("rows")).toArray())
            rb << r.toObject().value(QStringLiteral("id")).toString() + r.toObject().value(QStringLiteral("state")).toString();
        checkMsg(ra == rb, QStringLiteral("crowd changed the list"));
    }
    // any prefix of any event stream is safe: random JSON events straight into the machine
    const char *names[] = {"opened", "closed", "stop", "retry", "got_it", "filter", "network_changed", "app_foreground", "vpn_state",
                           "manifest_ready", "manifest_unavailable", "host_failed", "host_progress", "lease_granted", "lease_refused",
                           "light_fact", "row_tapped", "connect_failed", "attempt_ended", "check_tapped", "report_link_tapped",
                           "report_check_started", "report_check_progress", "report_check_done", "tick", "garbage"};
    for (int k = 0; k < 300; ++k) {
        const ScanHostCaps hosts[] = {hostIosMinimal(), hostIosFull(), hostMac()};
        World w = baseWorld("fuzz", hosts[rng() % 3], rng() % 2 ? ScanNetKind::Cellular : ScanNetKind::Wifi);
        ScanMachine m(w.caps);
        qint64 now = kT0;
        QString prevPhase = QStringLiteral("idle");
        for (int i = 0; i < 80; ++i) {
            now += qint64(rng() % 1500) - 200;
            const QString e = QLatin1String(names[rng() % 26]);
            QJsonObject args;
            if (e == QLatin1String("opened"))
                args = openArgs(w, rng() % 2 ? QStringLiteral("1") : QString(), rng() % 2);
            else if (e == QLatin1String("vpn_state"))
                args = {{QStringLiteral("current"), currentJson(liveOf(w, rng() % 2 ? QStringLiteral("2:xray") : QString(), rng() % 2))}};
            else if (e == QLatin1String("manifest_ready"))
                args = manifestArgs(w);
            else if (e == QLatin1String("host_progress")) {
                ScanHostProgress p;
                p.scanId = rng() % 4 ? m.scanId() : QStringLiteral("other");
                p.phase = QStringLiteral("data");
                p.seq = qint64(rng() % 50);
                ScanProbeFacts f = goodData(int(rng() % 900), int(rng() % 4000));
                f.id = w.nodes.at(int(rng() % w.nodes.size())).id + (rng() % 5 == 0 ? QStringLiteral("#full") : QString());
                if (rng() % 4)
                    f.egressNode = scanHostPartOf(f.id.section(QLatin1Char('#'), 0, 0));
                f.seq = qint64(rng() % 60);
                f.stage = rng() % 3 ? ScanStage::Data : ScanStage::Reach;
                f.reachOk = rng() % 2;
                f.shaOk = rng() % 4;
                f.handshakeOk = rng() % 2;
                f.echoSent = 40;
                f.echoReplies = int(rng() % 41);
                p.items << f;
                p.bytesSpent = qint64(rng() % 3000000);
                p.done = rng() % 6 == 0;
                p.reason = (QStringList{QString(), QStringLiteral("complete"), QStringLiteral("deadline"), QStringLiteral("memory")}).at(int(rng() % 4));
                args = {{QStringLiteral("reply"), scanEncodeProgress(p)}};
            } else if (e == QLatin1String("lease_granted") || e == QLatin1String("lease_refused") || e == QLatin1String("row_tapped")
                       || e == QLatin1String("connect_failed"))
                args = {{QStringLiteral("node_id"), w.nodes.at(int(rng() % w.nodes.size())).id}, {QStringLiteral("code"), QStringLiteral("no_seat")}};
            else if (e == QLatin1String("light_fact"))
                args = {{QStringLiteral("kind"), (QStringList{QStringLiteral("server"), QStringLiteral("services"), QStringLiteral("sites"), QStringLiteral("speed")}).at(int(rng() % 4))},
                        {QStringLiteral("state"), rng() % 2 ? QStringLiteral("done") : QStringLiteral("running")}};
            else if (e == QLatin1String("network_changed"))
                args = {{QStringLiteral("network"), netJson(rng() % 2 ? w.net : ScanNetwork{ScanNetKind::Wifi, QStringLiteral("wifi")})},
                        {QStringLiteral("app_in_front"), bool(rng() % 2)}};
            else if (e == QLatin1String("host_failed"))
                args = {{QStringLiteral("scan_id"), m.scanId()}, {QStringLiteral("error"), QStringLiteral("internal")}};
            else if (e == QLatin1String("filter"))
                args = {{QStringLiteral("cc"), rng() % 2 ? QStringLiteral("DE") : QStringLiteral("ZZ")}};
            const QJsonObject event = ev(e.toUtf8().constData(), now, args);
            const ScanStep s = applyScanEvent(m, event);
            Recorded r{event, s, scanViewToJson(m.view(now)), m.spentBytes(), m.leaseReservedBytes(), m.capBytes()};
            Fail f;
            checkStepInvariants(r, prevPhase, m, QString(), f, QStringLiteral("fuzz"));
            // the current-node check needs the real current: done by checkAllSteps on driven runs
            for (const QString &x : f.list)
                if (!x.contains(QStringLiteral("current node")))
                    checkMsg(false, x);
            prevPhase = phaseOf(r.view);
        }
        checkMsg(true, QString());
    }
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    tunables();
    classify();
    dnsPlanAndManifest();
    plan();
    budget();
    outcomes();
    hostContract();
    shades();
    autoRace();
    scenariosAll();
    machineRules();
    extras();
    reviewFixes();
    properties();
    if (g_fail) {
        std::printf("scan_core_check: %d of %d FAILED\n", g_fail, g_total);
        return 1;
    }
    std::printf("scan_core_check: OK (%d checks)\n", g_total);
    return 0;
}
