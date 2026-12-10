// Release 148 (plan rel-148/plans/win-ru-split.md): core/protocols/xrayWinRuSplit.h - the RU split of a Windows Xray
// session (own and provider nodes), host-checked because the Windows code compiles only in CI.
//   W1  the client's config shaping: the kill switch and enablePeerTraffic get the full-tunnel shape (splitTunnelType 0,
//       no sites - the service never calls allowAllTraffic() and never loops over ~8,700 sites in one transaction); the
//       IPv4 ranges travel only under rangesKey(); IPv6 and duplicates dropped; no ranges = no key (full tunnel);
//   W2  the service's reading of the key: IPv4 addresses / CIDRs /8../32 only, the whole list refused on any bad entry
//       or above kMaxRanges;
//   W3  the Seeder against a fake system on a real-size list: chunks of 64, the permit of a chunk BEFORE any of its
//       routes (§15), no permit without the kill switch, one bulk window closed at the end, the counts;
//   W4  the Seeder's session end: a stop mid-seed (no tick after it, the window closed, the permits then the routes
//       removed), a new start ends the previous session, stop twice = once, a refused permit stops the seeding (no route
//       without its permit) but stop() still cleans the session;
//   W5  (review F3) no seeding on top of a refused kill-switch peer transaction;
//   W6  (review F4) a refused permit removal keeps the permits tracked: the next stop (and a new start) asks again,
//       only a committed removal forgets them;
//   W7  (review F6) the event-loop driver: a tick shot queued before a stop / a new start is delivered after it and
//       does nothing - no chunk of the new session, no second chain of ticks - through a queue the test delivers and
//       through the real QTimer::singleShot(0) path;
//   W8  (follow-up reviews of PR #27, F1) the seeding status the service reports in xrayRuntimeStatus and the client's
//       applied result over a session: placed only once a route is on the uplink and no permit was refused - an accepted
//       list whose first deferred permit is refused is never claimed, a later refusal drops the claim, the session's end
//       drops it, a session without a split is never touched; none / an older service = not placed.
// Run: tests/build_win_xray_ru_split.sh (QtCore + QtNetwork, no network access).
#include "core/protocols/xrayWinRuSplit.h"
#include "core/serviceEngine/DirectSplitList.h" // final follow-up (F1): the client side of the applied result

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QJsonArray>
#include <QJsonObject>
#include <QTimer>

#include <cstdio>

static int g_checks = 0;
static int g_failed = 0;
#define CHECK(cond)                                                                                                    \
    do {                                                                                                               \
        ++g_checks;                                                                                                    \
        if (!(cond)) {                                                                                                 \
            ++g_failed;                                                                                                \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                                       \
        }                                                                                                              \
    } while (0)

using namespace avpn::winxray;
using avpn::followServiceSeeding;
using avpn::RuSplitApplied;

static QJsonObject splitConfig(const QStringList &sites)
{
    QJsonObject c;
    c.insert(QStringLiteral("splitTunnelType"), 2);
    c.insert(QStringLiteral("splitTunnelSites"), QJsonArray::fromStringList(sites));
    c.insert(QStringLiteral("killSwitchOption"), QStringLiteral("true"));
    c.insert(QStringLiteral("dns1"), QStringLiteral("77.88.8.8"));
    return c;
}

static QStringList seedOf(int n)
{
    QStringList out;
    for (int i = 0; i < n; ++i)
        out << QStringLiteral("%1.%2.%3.0/24").arg(10 + i / 65536).arg((i / 256) % 256).arg(i % 256);
    return out;
}

static void clientShaping()
{
    const QStringList sites = { QStringLiteral("95.167.245.0/24"), QStringLiteral("2a00:1450::/32"),
                                QStringLiteral("95.167.245.0/24"), QStringLiteral(" 77.88.8.0/24 "), QString(),
                                QStringLiteral("213.180.193.3") };
    const QJsonObject raw = splitConfig(sites);
    const QStringList ranges = bypassRanges(raw);
    CHECK(ranges == (QStringList { QStringLiteral("95.167.245.0/24"), QStringLiteral("77.88.8.0/24"),
                                   QStringLiteral("213.180.193.3") })); // IPv6, duplicates, blanks dropped; order kept
    // full tunnel / forward-sites sessions have no RU ranges
    QJsonObject full = raw;
    full.insert(QStringLiteral("splitTunnelType"), 0);
    CHECK(bypassRanges(full).isEmpty());
    full.insert(QStringLiteral("splitTunnelType"), 1);
    CHECK(bypassRanges(full).isEmpty());

    // the kill switch: the full-tunnel shape (KillSwitch::enableKillSwitch calls allowAllTraffic() for type != 0)
    const QJsonObject ks = killSwitchConfig(raw);
    CHECK(ks.value(QStringLiteral("splitTunnelType")).toInt() == 0);
    CHECK(ks.value(QStringLiteral("splitTunnelSites")).toArray().isEmpty());
    CHECK(ks.value(QStringLiteral("killSwitchOption")).toString() == QLatin1String("true")); // the rest is kept
    CHECK(ks.value(QStringLiteral("dns1")).toString() == QLatin1String("77.88.8.8"));
    CHECK(!ks.contains(rangesKey()));
    // a full-tunnel session's config is untouched
    QJsonObject ft = raw;
    ft.insert(QStringLiteral("splitTunnelType"), 0);
    CHECK(killSwitchConfig(ft) == ft);

    // enablePeerTraffic: the full-tunnel shape + the ranges under their own key
    const QJsonObject peer = peerTrafficConfig(raw, ranges);
    CHECK(peer.value(QStringLiteral("splitTunnelType")).toInt() == 0);
    CHECK(peer.value(QStringLiteral("splitTunnelSites")).toArray().isEmpty());
    CHECK(peer.value(rangesKey()).toArray().size() == 3);
    CHECK(acceptRanges(peer) == ranges); // what the client sends is what the service accepts
    // no ranges (the resolvers' routes failed, no IPv4 list) -> no key -> a full tunnel; a stale key never survives
    QJsonObject stale = raw;
    stale.insert(rangesKey(), QJsonArray { QStringLiteral("1.2.3.0/24") });
    const QJsonObject none = peerTrafficConfig(stale, {});
    CHECK(!none.contains(rangesKey()));
    CHECK(none.value(QStringLiteral("splitTunnelType")).toInt() == 0);
    CHECK(acceptRanges(none).isEmpty());
    // a real-size seed passes whole
    const QStringList big = seedOf(8654);
    CHECK(acceptRanges(peerTrafficConfig(splitConfig(big), bypassRanges(splitConfig(big)))).size() == 8654);
}

static QJsonObject withKey(const QJsonArray &a)
{
    QJsonObject c;
    c.insert(rangesKey(), a);
    return c;
}

static void serviceReading()
{
    CHECK(acceptRanges(QJsonObject()).isEmpty());
    CHECK(acceptRanges(withKey({ QStringLiteral("95.167.245.0/24"), QStringLiteral("8.8.8.8") }))
          == (QStringList { QStringLiteral("95.167.245.0/24"), QStringLiteral("8.8.8.8") }));
    CHECK(acceptRanges(withKey({ QStringLiteral("1.2.3.0/24"), QStringLiteral("1.2.3.0/24") })).size() == 1);
    // any bad entry refuses the whole list (IPC input): IPv6, garbage, a too-wide range (a /0 or /1 would send the
    // whole net direct), a bad mask, a non-string
    CHECK(acceptRanges(withKey({ QStringLiteral("1.2.3.0/24"), QStringLiteral("2a00::/16") })).isEmpty());
    CHECK(acceptRanges(withKey({ QStringLiteral("1.2.3.0/24"), QStringLiteral("not-an-ip") })).isEmpty());
    CHECK(acceptRanges(withKey({ QStringLiteral("0.0.0.0/0") })).isEmpty());
    CHECK(acceptRanges(withKey({ QStringLiteral("128.0.0.0/1") })).isEmpty());
    CHECK(acceptRanges(withKey({ QStringLiteral("10.0.0.0/7") })).isEmpty());
    CHECK(acceptRanges(withKey({ QStringLiteral("10.0.0.0/8") })).size() == 1);
    CHECK(acceptRanges(withKey({ QStringLiteral("1.2.3.4/33") })).isEmpty());
    CHECK(acceptRanges(withKey({ QStringLiteral("1.2.3.0/24"), 5 })).isEmpty());
    QJsonObject notArray;
    notArray.insert(rangesKey(), QStringLiteral("1.2.3.0/24"));
    CHECK(acceptRanges(notArray).isEmpty());
    // above the cap: nothing
    CHECK(acceptRanges(withKey(QJsonArray::fromStringList(seedOf(kMaxRanges + 1)))).isEmpty());
    CHECK(acceptRanges(withKey(QJsonArray::fromStringList(seedOf(kMaxRanges)))).size() == kMaxRanges);
}

// The fake system: one event log, the permits and routes that are in place.
struct FakeSystem {
    QStringList log;
    QSet<QString> permits;
    QSet<QString> routes;
    bool bulkOpen = false;
    int bulkOpens = 0;
    int refuseChunk = -1; // the n-th permit chunk (0-based) is refused
    int refuseUnpermits = 0; // this many permit removals are refused (the WFP transaction failed)
    int unpermitCalls = 0;
    int permitChunks = 0;
    bool routeBeforePermit = false;
    bool routeOutsideBulk = false;

    SeederOps ops()
    {
        SeederOps o;
        o.beginBulk = [this]() { bulkOpen = true; ++bulkOpens; log << QStringLiteral("begin"); };
        o.endBulk = [this]() { bulkOpen = false; log << QStringLiteral("end"); };
        o.permit = [this](const QStringList &chunk) {
            const int n = permitChunks++;
            log << QStringLiteral("permit %1").arg(chunk.size());
            if (n == refuseChunk)
                return false;
            for (const QString &r : chunk)
                permits.insert(r);
            return true;
        };
        o.route = [this](const QString &r) {
            if (withPermits && !permits.contains(r))
                routeBeforePermit = true;
            if (!bulkOpen)
                routeOutsideBulk = true;
            routes.insert(r);
            return true;
        };
        o.removePermits = [this]() {
            ++unpermitCalls;
            if (refuseUnpermits > 0) {
                --refuseUnpermits;
                log << QStringLiteral("unpermit refused");
                return false;
            }
            permits.clear();
            log << QStringLiteral("unpermit");
            return true;
        };
        o.removeRoutes = [this]() { routes.clear(); log << QStringLiteral("unroute"); };
        return o;
    }
    bool withPermits = true;
};

static int runToEnd(Seeder &s)
{
    int ticks = 0;
    while (s.tick())
        ++ticks;
    return ticks + 1;
}

static void seeding()
{
    const QStringList seed = seedOf(8654);
    {
        FakeSystem sys;
        Seeder s(sys.ops());
        CHECK(s.start(seed, /*permits=*/true));
        CHECK(sys.bulkOpen && s.active() && s.seeding());
        const int ticks = runToEnd(s);
        CHECK(ticks == (8654 + kChunkSize - 1) / kChunkSize); // 136 chunks of at most 64
        CHECK(sys.permitChunks == ticks);
        CHECK(!sys.routeBeforePermit);  // every route had its permit first
        CHECK(!sys.routeOutsideBulk);   // every route inside the one bulk window
        CHECK(!sys.bulkOpen && sys.bulkOpens == 1);
        CHECK(sys.routes.size() == 8654 && sys.permits.size() == 8654);
        CHECK(s.routed() == 8654 && s.permitted() == 8654 && s.total() == 8654 && s.pending() == 0);
        CHECK(s.active() && !s.seeding() && !s.refused());
        CHECK(!s.tick()); // nothing more after the end
        CHECK(sys.log.count(QStringLiteral("end")) == 1);
        s.stop(); // the session's end: permits, then routes
        CHECK(sys.permits.isEmpty() && sys.routes.isEmpty() && !s.active());
        CHECK(sys.log.indexOf(QStringLiteral("unpermit")) < sys.log.indexOf(QStringLiteral("unroute")));
    }
    {
        // no kill switch: no permit at all, the routes alone
        FakeSystem sys;
        sys.withPermits = false;
        Seeder s(sys.ops());
        CHECK(s.start(seed.mid(0, 130), /*permits=*/false));
        runToEnd(s);
        CHECK(sys.permitChunks == 0 && sys.routes.size() == 130 && s.permitted() == 0);
        s.stop();
        CHECK(!sys.log.contains(QStringLiteral("unpermit")) && sys.log.contains(QStringLiteral("unroute")));
        CHECK(sys.routes.isEmpty());
    }
    {
        // nothing to seed: no session, no window
        FakeSystem sys;
        Seeder s(sys.ops());
        CHECK(!s.start({}, true));
        CHECK(!s.active() && sys.bulkOpens == 0 && sys.log.isEmpty());
        s.stop();
        CHECK(sys.log.isEmpty());
    }
}

static void sessionEnd()
{
    const QStringList seed = seedOf(1000);
    {
        // stop mid-seed: no tick after it, the window closed, permits then routes removed
        FakeSystem sys;
        Seeder s(sys.ops());
        s.start(seed, true);
        CHECK(s.tick() && s.tick() && s.tick());
        CHECK(sys.routes.size() == 3 * kChunkSize);
        s.stop();
        CHECK(!sys.bulkOpen && sys.permits.isEmpty() && sys.routes.isEmpty());
        CHECK(!s.active() && !s.seeding() && s.pending() == 0);
        const int before = int(sys.log.size());
        CHECK(!s.tick()); // a timer tick that was already queued does nothing
        CHECK(sys.log.size() == before && sys.routes.isEmpty());
        s.stop(); // twice = once
        CHECK(sys.log.size() == before);
    }
    {
        // a new start ends the previous session first
        FakeSystem sys;
        Seeder s(sys.ops());
        s.start(seed, true);
        s.tick();
        CHECK(s.start(seed.mid(0, 10), true));
        CHECK(sys.log.mid(0, 6) == (QStringList { QStringLiteral("begin"), QStringLiteral("permit 64"), QStringLiteral("end"),
                                                    QStringLiteral("unpermit"), QStringLiteral("unroute"), QStringLiteral("begin") }));
        runToEnd(s);
        CHECK(sys.routes.size() == 10 && s.total() == 10);
    }
    {
        // a refused permit chunk stops the seeding: no route of that chunk or after it, the window closed; stop() cleans
        FakeSystem sys;
        sys.refuseChunk = 2;
        Seeder s(sys.ops());
        s.start(seed, true);
        CHECK(s.tick() && s.tick());
        CHECK(!s.tick());
        CHECK(s.refused() && s.active() && !s.seeding());
        CHECK(sys.routes.size() == 2 * kChunkSize && s.routed() == 2 * kChunkSize && !sys.routeBeforePermit);
        CHECK(!sys.bulkOpen && sys.bulkOpens == 1);
        CHECK(!s.tick());
        s.stop();
        CHECK(sys.permits.isEmpty() && sys.routes.isEmpty() && !s.active());
    }
    {
        // the very first chunk refused: no route at all; the session still ends cleanly
        FakeSystem sys;
        sys.refuseChunk = 0;
        Seeder s(sys.ops());
        s.start(seed, true);
        CHECK(!s.tick());
        CHECK(sys.routes.isEmpty() && s.routed() == 0 && s.refused());
        s.stop();
        CHECK(!sys.log.contains(QStringLiteral("unpermit")) && sys.log.contains(QStringLiteral("unroute")));
    }
}

static void peerFirewallGate()
{
    CHECK(seedAllowed(/*killSwitch=*/false, /*peerFirewallOk=*/true));
    CHECK(seedAllowed(false, false)); // no kill switch: no peer transaction to wait for
    CHECK(seedAllowed(true, true));
    CHECK(!seedAllowed(true, false)); // refused peer filters: nothing seeded on top
}

static void permitRemovalRefused()
{
    const QStringList seed = seedOf(300);
    {
        FakeSystem sys;
        Seeder s(sys.ops());
        s.start(seed, true);
        runToEnd(s);
        CHECK(sys.permits.size() == 300 && s.permitsHeld());
        sys.refuseUnpermits = 1;
        s.stop(); // the removal is refused: the permits stay tracked, the routes go anyway
        CHECK(sys.permits.size() == 300 && s.permitsHeld() && !s.active());
        CHECK(sys.routes.isEmpty());
        s.stop(); // the next stop asks again
        CHECK(sys.unpermitCalls == 2 && sys.permits.isEmpty() && !s.permitsHeld());
        s.stop(); // removed: never asked again
        CHECK(sys.unpermitCalls == 2);
    }
    {
        // a new session after a refused removal asks for it first and keeps asking until it is committed
        FakeSystem sys;
        Seeder s(sys.ops());
        s.start(seed, true);
        runToEnd(s);
        sys.refuseUnpermits = 2;
        s.stop();
        CHECK(s.permitsHeld());
        CHECK(s.start(seed.mid(0, 10), true)); // asks (refused again) and starts
        CHECK(sys.unpermitCalls == 2 && s.permitsHeld());
        runToEnd(s);
        s.stop(); // removes the old and the new permits under the one key
        CHECK(sys.unpermitCalls == 3 && sys.permits.isEmpty() && !s.permitsHeld());
    }
}

static void staleTicks()
{
    const QStringList a = seedOf(1000);
    const QStringList b = seedOf(2000).mid(1000, 200); // disjoint from a
    {
        // a queue the test delivers: the shot of session A arrives after B started
        FakeSystem sys;
        Seeder s(sys.ops());
        QList<std::function<void()>> queue;
        int finished = 0;
        SeederLoop loop(s, [&queue](std::function<void()> fn) { queue << std::move(fn); }, [&finished]() { ++finished; });
        CHECK(s.start(a, true));
        loop.kick();
        CHECK(queue.size() == 1);
        s.stop();
        CHECK(s.start(b, true));
        loop.kick();
        CHECK(queue.size() == 2);
        const int permitsBefore = sys.permitChunks;
        queue.takeFirst()(); // A's stale shot
        CHECK(sys.permitChunks == permitsBefore && s.pending() == 200 && queue.size() == 1);
        int turns = 0;
        while (!queue.isEmpty() && turns < 100) {
            queue.takeFirst()();
            ++turns;
            CHECK(queue.size() <= 1); // one chain of ticks
        }
        CHECK(turns == (200 + kChunkSize - 1) / kChunkSize && finished == 1);
        CHECK(sys.routes.size() == 200 && s.routed() == 200);
        bool anyA = false;
        for (const QString &r : a)
            anyA = anyA || sys.routes.contains(r);
        CHECK(!anyA); // no range of the ended session
        s.stop();
    }
    {
        // the real path: QTimer::singleShot(0) on the event loop, as the service binds it
        FakeSystem sys;
        Seeder s(sys.ops());
        QObject ctx;
        int finished = 0;
        SeederLoop loop(s, [&ctx](std::function<void()> fn) { QTimer::singleShot(0, &ctx, std::move(fn)); },
                        [&finished]() { ++finished; });
        CHECK(s.start(a, true));
        loop.kick();                  // A's shot is queued
        s.stop();                     // ... the session ends before it runs
        CHECK(s.start(b, true));
        loop.kick();                  // B's own shot
        QElapsedTimer t;
        t.start();
        while (t.elapsed() < 2000 && (finished == 0 || t.elapsed() < 200))
            QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        CHECK(finished == 1); // a second chain would end a second time
        CHECK(sys.permitChunks == (200 + kChunkSize - 1) / kChunkSize);
        CHECK(sys.routes.size() == 200 && s.routed() == 200 && s.pending() == 0);
        bool anyA = false;
        for (const QString &r : a)
            anyA = anyA || sys.routes.contains(r);
        CHECK(!anyA); // no range of the ended session
        s.stop();
    }
}

// W8 (follow-up review of PR #27, F1): the status the service reports after enablePeerTraffic and the client's reading.
static void splitStatusReport()
{
    // the client's applied result as production keeps it: XrayProtocol's sample right after enablePeerTraffic, then
    // VpnConnectionTunnelControl::pollXrayRuntimeStatus on every stats poll (followServiceSeeding)
    auto sample = [](const Seeder &s) {
        QJsonObject rt{{QStringLiteral("unsupported"), true}};
        rt.insert(splitStatusKey(), splitStatus(s));
        return rt;
    };
    auto first = [](const QJsonObject &rt) { return splitPlaced(rt) ? RuSplitApplied::Applied : RuSplitApplied::NotApplied; };
    auto poll = [](RuSplitApplied cur, const QJsonObject &rt) { return followServiceSeeding(cur, splitPlaced(rt)); };

    QJsonObject old{{QStringLiteral("unsupported"), true}};
    CHECK(!splitPlaced(old) && !splitSeeding(old)); // an older service: no key - not placed
    {
        // no session: refused peer transaction, refused ranges, no LUID
        FakeSystem sys;
        Seeder s(sys.ops());
        CHECK(!splitPlaced(sample(s)) && !splitSeeding(sample(s)));
    }
    {
        // the final follow-up's case: the list accepted, the FIRST deferred permit refused - no route ever placed
        FakeSystem sys;
        sys.refuseChunk = 0;
        Seeder s(sys.ops());
        CHECK(s.start(seedOf(300), true));
        RuSplitApplied applied = first(sample(s));
        CHECK(splitSeeding(sample(s)));
        CHECK(applied == RuSplitApplied::NotApplied); // accepted is not placed: no route yet
        while (s.tick()) { }
        applied = poll(applied, sample(s));
        CHECK(s.refused() && s.routed() == 0 && sys.routes.isEmpty());
        CHECK(applied == RuSplitApplied::NotApplied); // never claimed
        s.stop();
    }
    {
        // normal seeding: not placed until the first chunk is on the uplink, then placed; the session's end drops it
        FakeSystem sys;
        Seeder s(sys.ops());
        CHECK(s.start(seedOf(300), true));
        RuSplitApplied applied = first(sample(s));
        CHECK(applied == RuSplitApplied::NotApplied);
        CHECK(s.tick());
        applied = poll(applied, sample(s));
        CHECK(s.routed() == kChunkSize && applied == RuSplitApplied::Applied);
        while (s.tick()) { }
        applied = poll(applied, sample(s));
        CHECK(s.routed() == 300 && applied == RuSplitApplied::Applied);
        CHECK(sample(s).value(splitStatusKey()).toObject().value(QStringLiteral("total")).toInt() == 300);
        s.stop();
        applied = poll(applied, sample(s));
        CHECK(applied == RuSplitApplied::NotApplied);
    }
    {
        // a later permit refused after routes were placed: the claim drops (the rest of the list stays in the tunnel)
        FakeSystem sys;
        sys.refuseChunk = 1;
        Seeder s(sys.ops());
        CHECK(s.start(seedOf(300), true));
        RuSplitApplied applied = first(sample(s));
        CHECK(s.tick());
        applied = poll(applied, sample(s));
        CHECK(applied == RuSplitApplied::Applied);
        while (s.tick()) { }
        applied = poll(applied, sample(s));
        CHECK(s.refused() && applied == RuSplitApplied::NotApplied);
        s.stop();
    }
    // a session that handed no split (the store left Unknown by XrayProtocol) is never touched by the poll
    {
        FakeSystem sys;
        Seeder s(sys.ops());
        CHECK(s.start(seedOf(10), false));
        while (s.tick()) { }
        CHECK(poll(RuSplitApplied::Unknown, sample(s)) == RuSplitApplied::Unknown);
        s.stop();
    }
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    clientShaping();
    serviceReading();
    seeding();
    sessionEnd();
    peerFirewallGate();
    permitRemovalRefused();
    staleTicks();
    splitStatusReport();
    if (g_failed) {
        std::fprintf(stderr, "win_xray_ru_split_check: %d of %d checks FAILED\n", g_failed, g_checks);
        return 1;
    }
    std::printf("win_xray_ru_split_check: all %d checks passed\n", g_checks);
    return 0;
}
