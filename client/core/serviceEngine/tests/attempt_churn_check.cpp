// F8 / verification H4 (12.12.2026): the attempt owner under network-key churn (path/AttemptOwner.h, switch
// AttemptTimings::churnGuard = features.attempt_churn_guard). Built on the repo's path simulator (path_world.h) with
// the scenario of the verification harness ~/avpn-build/audit-verify-1212/h4/flap_repro.cpp: the key flips
// A, B, A, B, A, C, A every 1.2 s for 180 s on a network where nothing works.
// Build + run: tests/build_attempt_churn.sh
#include "path/AttemptOwner.h"
#include "path/NetworkKey.h"
#include "tests/path_world.h"

#include <cstdio>
#include <cstdlib>

using namespace avpn;
using namespace avpn::path;
using namespace avpn::path::sim;

static int g_fail = 0, g_checks = 0;
static void check(bool ok, const char *what, int line)
{
    ++g_checks;
    if (!ok) {
        ++g_fail;
        std::fprintf(stderr, "FAIL line %d: %s\n", line, what);
    }
}
#define CHECK(cond, what) check((cond), (what), __LINE__)

static PathCandidate own(const char *id, PathKind kind, const char *cc)
{
    PathCandidate c;
    c.id = PathId{ QString::fromLatin1(id), QStringLiteral("r1") };
    c.kind = kind;
    c.country = QString::fromLatin1(cc);
    c.rank = kind == PathKind::OwnAwg ? kTransportRankAwg : kTransportRankXray;
    c.weight = 1.0;
    return c;
}
static PathCandidate prov(const char *id, const char *cc, int prio)
{
    PathCandidate c = own(id, PathKind::Provider, cc);
    c.providerKind = UpstreamKind::Country;
    c.rank = 30;
    c.tier = 1;
    c.priority = prio;
    return c;
}
static NetworkObservation eth(const char *subnet)
{
    NetworkObservation o;
    o.medium = NetMedium::Ethernet;
    o.subnet = QString::fromLatin1(subnet);
    return o;
}

struct FlapRun {
    int legs = 0;
    int results = 0;
    bool running = false;
    int sameFirst = 0;   // network generations whose first leg was the most frequent first path
    int generations = 0; // network generations that started a leg
    int providerLegs = 0;
    qint64 endedAt = -1;
};

static FlapRun flap(bool guard, int flapMs = 1200, int totalMs = 180000)
{
    const NetworkObservation A = eth("192.168.1.0/24"), B = eth("10.66.0.2/32"), C = eth("172.16.0.0/12");
    World w; // nothing works anywhere
    QList<PathCandidate> pool{ prov("up:p1", "FI", 0), own("17", PathKind::OwnAwg, "EE"), prov("up:p2", "NL", 1),
                               own("16", PathKind::OwnAwg, "NL") };
    AttemptTimings t;
    t.churnGuard = guard;
    Sim s(pool, w, A, t);
    const NetworkObservation seq[] = { B, A, B, A, C, A };
    int n = 0;
    for (qint64 at = flapMs; at < totalMs; at += flapMs, ++n)
        s.changeNetworkAt(at, seq[n % 6]);
    s.deliver(AttemptEvent::userStart(s.now, UserChoice::automatic(), TransportMode::Auto, s.tracker.current()));
    s.run([&] { return !s.results.isEmpty(); }, totalMs + 60000);
    FlapRun r;
    r.legs = int(s.legs.size());
    r.results = int(s.results.size());
    r.running = s.owner.running();
    r.endedAt = s.results.isEmpty() ? -1 : s.now;
    QHash<QString, int> firsts;
    quint64 lastGen = 0;
    for (const LegTrace &l : s.legs) {
        if (l.path.startsWith(QLatin1String("up:")))
            ++r.providerLegs;
        if (l.stamp.network != lastGen) {
            lastGen = l.stamp.network;
            ++firsts[l.path];
            ++r.generations;
        }
    }
    for (auto it = firsts.begin(); it != firsts.end(); ++it)
        r.sameFirst = std::max(r.sameFirst, it.value());
    return r;
}

static void testFlapWithoutGuardReproduces()
{
    const FlapRun r = flap(false);
    std::printf("  guard off: legs=%d provider_legs=%d results=%d running=%d same_first=%d/%d\n", r.legs, r.providerLegs,
                r.results, int(r.running), r.sameFirst, r.generations);
    CHECK(r.legs > 100, "guard off reproduces the loop (H4: 153 legs in 180 s)");
    CHECK(r.sameFirst * 10 >= r.generations * 9, "guard off: the same first path after (almost) every change");
}

static void testFlapWithGuardEnds()
{
    AttemptTimings d;
    const FlapRun r = flap(true);
    std::printf("  guard on : legs=%d provider_legs=%d results=%d running=%d same_first=%d/%d ended_at_ms=%lld\n", r.legs,
                r.providerLegs, r.results, int(r.running), r.sameFirst, r.generations, (long long)r.endedAt);
    CHECK(r.results == 1 && !r.running, "guard on: the attempt ends under churn");
    CHECK(r.legs <= d.maxPathsTotal, "guard on: legs within the attempt-wide cap");
    CHECK(r.endedAt >= 0 && r.endedAt <= d.attemptWallMs + 15000, "guard on: ends within the attempt-wide wall (+stop)");
    CHECK(r.providerLegs <= 8, "guard on: provider seats requested a handful of times, not hundreds");
    CHECK(r.legs >= 2, "guard on: under endless churn a leg still starts once per hold window");
}

static void testRealChangeRestartsAtOnce()
{
    // One real move A -> C at 3 s (no churn): the walk restarts on C at once, as before.
    const NetworkObservation A = eth("192.168.1.0/24"), C = eth("172.16.0.0/12");
    World w;
    QList<PathCandidate> pool{ own("17", PathKind::OwnAwg, "EE"), own("16", PathKind::OwnAwg, "NL"),
                               own("15", PathKind::OwnAwg, "DE") };
    QString firstPath[2];
    for (bool guard : { false, true }) {
        AttemptTimings t;
        t.churnGuard = guard;
        Sim s(pool, w, A, t);
        s.changeNetworkAt(3000, C);
        s.deliver(AttemptEvent::userStart(s.now, UserChoice::automatic(), TransportMode::Auto, s.tracker.current()));
        s.run([&] { return !s.results.isEmpty(); }, 200000);
        qint64 firstOnC = -1;
        QString firstPathOnC;
        for (const LegTrace &l : s.legs)
            if (l.network == s.tracker.current().local && firstOnC < 0) {
                firstOnC = l.startedMs;
                firstPathOnC = l.path;
            }
        CHECK(firstOnC >= 3000 && firstOnC <= 3000 + 1500, guard ? "guard on: a lone change restarts at once" : "guard off: same");
        firstPath[guard ? 1 : 0] = firstPathOnC;
    }
    CHECK(!firstPath[0].isEmpty() && firstPath[0] == firstPath[1], "a lone change: the same first path with and without the guard");
}

static void testReturningKeyRotates()
{
    // A -> B at 2 s -> A at 14 s (not churn: 12 s apart). On the return to A the path tried on A first is not first again.
    const NetworkObservation A = eth("192.168.1.0/24"), B = eth("10.0.0.0/24");
    World w;
    QList<PathCandidate> pool{ own("17", PathKind::OwnAwg, "EE"), own("16", PathKind::OwnAwg, "NL"),
                               own("15", PathKind::OwnAwg, "DE") };
    for (bool guard : { false, true }) {
        AttemptTimings t;
        t.churnGuard = guard;
        Sim s(pool, w, A, t);
        s.changeNetworkAt(2000, B);
        s.changeNetworkAt(14000, A);
        s.deliver(AttemptEvent::userStart(s.now, UserChoice::automatic(), TransportMode::Auto, s.tracker.current()));
        s.run([&] { return !s.results.isEmpty(); }, 200000);
        QString firstOnA, firstOnReturn;
        quint64 genA = 0;
        for (const LegTrace &l : s.legs) {
            if (l.network == s.tracker.current().local && firstOnA.isEmpty()) {
                firstOnA = l.path;
                genA = l.stamp.network;
            }
            if (l.network == s.tracker.current().local && l.stamp.network != genA && firstOnReturn.isEmpty())
                firstOnReturn = l.path;
        }
        if (guard)
            CHECK(!firstOnReturn.isEmpty() && firstOnReturn != firstOnA, "guard on: back on A the walk moves on");
        else
            CHECK(firstOnReturn == firstOnA, "guard off: back on A the same first path again (the behaviour before)");
    }
}

static void testLoneChangeAfterChurnNotHeld()
{
    // Review f-20261212-203759-71ba F6: churn at 1..5 s builds a hold up to 17 s; a real move to C at 16 s is 11 s
    // after the last change (not churn) and must restart at once, not inherit the old hold.
    const NetworkObservation A = eth("192.168.1.0/24"), B = eth("10.0.0.0/24"), C = eth("172.16.0.0/12");
    World w;
    QList<PathCandidate> pool{ own("17", PathKind::OwnAwg, "EE"), own("16", PathKind::OwnAwg, "NL"),
                               own("15", PathKind::OwnAwg, "DE") };
    AttemptTimings t;
    t.churnGuard = true;
    Sim s(pool, w, A, t);
    s.changeNetworkAt(1000, B);
    s.changeNetworkAt(2000, A);
    s.changeNetworkAt(3000, B);
    s.changeNetworkAt(4000, A);
    s.changeNetworkAt(5000, B);
    s.changeNetworkAt(16000, C);
    s.deliver(AttemptEvent::userStart(s.now, UserChoice::automatic(), TransportMode::Auto, s.tracker.current()));
    s.run([&] { return !s.results.isEmpty(); }, 200000);
    qint64 firstOnC = -1;
    for (const LegTrace &l : s.legs)
        if (l.network == s.tracker.current().local && firstOnC < 0)
            firstOnC = l.startedMs;
    CHECK(firstOnC >= 16000 && firstOnC <= 16000 + 500, "guard on: a lone change after a churn burst restarts at once");
}

int main()
{
    testFlapWithoutGuardReproduces();
    testFlapWithGuardEnds();
    testRealChangeRestartsAtOnce();
    testReturningKeyRotates();
    testLoneChangeAfterChurnNotHeld();
    std::printf("attempt_churn_check: %d checks, %d failed\n", g_checks, g_fail);
    if (g_fail == 0)
        std::printf("ALL OK\n");
    return g_fail == 0 ? 0 : 1;
}
