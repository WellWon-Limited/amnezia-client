// AVPN - failover of a live session (owner decisions D1 and D4 of 12.12.2026; reliability audit F5, F6).
// Part 1: the pure rules - the retry ladder and its episode (FailoverRetry.h), what a failed attempt does to the
// intent (DebugSnapshot.h failedAttemptIntent), how a failover begins (path/PathSelect.h decideFailoverStart), the
// proof tier of the ledger (path/PathLedger.h) and the order it gives, the per-platform switch keys and the clamps
// (ConnectTunables.h).
// Part 2: the real ServiceEngine with the attempt owner, driven the way the facade drives it, against a fake tunnel
// and a fake probe host: with every switch off nothing changes; with features.failover_race_<platform> the race
// runs next to the lost tunnel and its first proof is the failover's first leg; a fresh proof is used at once; the
// same-node re-up and an exact server are never raced; the tunnel going down or the person's stop during the race;
// the retry episode 30 / 60 / 120 s with a race in front of every retry, a network change, the give-up.
// Build/run: build_failover_race.sh. QtCore/QtNetwork, no event loop needed.
#include "../ConnectTunables.h"
#include "../DebugSnapshot.h"
#include "../FailoverRetry.h"
#include "../ServiceEngine.h"
#include "../SubscriptionParser.h"
#include "../TuningStore.h"

#include <QCoreApplication>
#include <cstdio>

using namespace avpn;

static int g_failed = 0, g_total = 0;
#define CHECK(expr)                                                                                 \
    do {                                                                                            \
        ++g_total;                                                                                  \
        if (!(expr)) {                                                                              \
            ++g_failed;                                                                             \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #expr);                       \
        }                                                                                           \
    } while (0)

struct FakeTunnel : ITunnelControl {
    QStringList ups;
    int downs = 0;
    TunnelStats st;
    TunnelResult up(const Subscription &, const SubscriptionNode &node) override
    {
        ups << node.nodeId;
        return TunnelResult::success();
    }
    TunnelStats readStats() override { return st; }
    bool rebindSocket() override { return false; }
    void down() override { ++downs; }
};

struct FakeProber : path::IPathProber {
    bool on = true;
    bool ready = true;
    QList<std::pair<path::ProbeStamp, QString>> started;
    int cancels = 0;
#ifdef Q_OS_WIN
    int prepares = 0;
    qint64 sessionFetchLimit() const override { return 280576; }
    void prepare(const path::NetworkKey &) override { ++prepares; }
#endif
    path::ProberCaps caps() const override
    {
        path::ProberCaps c;
        c.available = on;
        c.ready = ready;
        return c;
    }
    void start(const path::ProbeStamp &s, const path::PathCandidate &p, int) override { started.append({ s, p.id.id }); }
    void cancel(const path::ProbeStamp &) override { ++cancels; }
    bool probed(const char *node) const
    {
        for (const auto &e : started)
            if (e.second == QLatin1String(node))
                return true;
        return false;
    }
    path::ProbeStamp stampOf(const char *node) const
    {
        for (int i = int(started.size()) - 1; i >= 0; --i)
            if (started.at(i).second == QLatin1String(node))
                return started.at(i).first;
        return {};
    }
};

static QByteArray awg(const char *id, int host, const char *cc, const char *endpoint, double weight)
{
    return QByteArray(R"({ "node_id": ")") + id + R"(", "region": "eu", "host_id": )" + QByteArray::number(host)
         + R"(, "endpoint": ")" + endpoint + R"(", "server_pubkey": "K1nDpUbLiCkEyExAmPlE0000000000000000000000=",
        "proto": "awg", "weight": )" + QByteArray::number(weight) + R"(, "country_code": ")" + cc + R"(",
        "manual_only": false, "allowed_ips": ["0.0.0.0/0", "::/0"],
        "dns": ["1.1.1.1"], "mtu": 1280, "persistent_keepalive": 25,
        "awg_params": { "Jc": 4, "Jmin": 50, "Jmax": 1000, "S1": 86, "S2": 57, "H1": 1, "H2": 2, "H3": 3, "H4": 4 } })";
}
static QByteArray sub(const QList<QByteArray> &nodes)
{
    QByteArray joined;
    for (int i = 0; i < nodes.size(); ++i)
        joined += (i ? "," : "") + nodes[i];
    return R"({ "version": 1, "address": ["10.7.0.5/32"], "status": "active", "expires_at": "2027-09-01T00:00:00Z",
        "traffic": { "used": 0, "limit": 0 }, "pool_revision": 1, "nodes": [)" + joined + "] }";
}

static path::NetworkObservation wifi(const char *gw)
{
    path::NetworkObservation o;
    o.medium = path::NetMedium::Wifi;
    o.gateway = QLatin1String(gw);
    o.subnet = QLatin1String(gw) + QStringLiteral("/24");
    return o;
}

struct Rig {
    ServiceEngine eng;
    FakeTunnel tun;
    qint64 now = 1'800'000'000'000LL;
    QStringList journal;
    explicit Rig(const QByteArray &json)
    {
        eng.setTunnel(&tun);
        eng.setNowMsForTest([this] { return now; });
        eng.setAttemptTimingsForTest(path::AttemptTimings{});
        QString err;
        if (!eng.loadSubscription(json, err))
            fprintf(stderr, "subscription: %s\n", err.toUtf8().constData());
        eng.observeNetwork(wifi("192.168.1.1"));
    }
    void pass(qint64 ms)
    {
        for (qint64 t = 0; t < ms; t += 500) {
            now += 500;
            eng.attemptTick();
        }
        journal << eng.takeAttemptJournal();
    }
    void confirmStop()
    {
        now += 300;
        eng.onTunnelDisconnected();
        journal << eng.takeAttemptJournal();
    }
    void up() { now += 1000; eng.onTunnelConnected(); }
    QString last() const { return tun.ups.isEmpty() ? QString() : tun.ups.last(); }
    path::AttemptResult result()
    {
        journal << eng.takeAttemptJournal();
        return eng.takeAttemptResult().value_or(path::AttemptResult{});
    }
    // A leg that never handshakes: its deadline passes, the engine stops it, the stop is confirmed.
    void noHandshake()
    {
        const int downs = tun.downs;
        pass(eng.attemptRunning() ? 5000 : 0);
        if (tun.downs > downs)
            confirmStop();
    }
    // Every leg of the running attempt fails to handshake: the attempt ends "nothing proven".
    void allFail()
    {
        for (int i = 0; i < 40 && eng.attemptRunning(); ++i)
            noHandshake();
    }
    // The person's exact server comes up and carries data; then the choice is Auto again (the session stays).
    void liveOn(const char *node)
    {
        QString err;
        eng.setUserChoice(path::UserChoice::exactPath(QLatin1String(node)));
        eng.connect(err);
        up();
        eng.verifySucceeded(200);
        result();
        eng.setUserChoice(path::UserChoice::automatic());
    }
    void stopByPerson()
    {
        eng.requestStop();
        confirmStop();
        result();
    }
    // The live session stops carrying data (the data check of the live tunnel fails): a failover.
    void liveDies()
    {
        eng.reenterVerifying();
        eng.verifyFailed(QStringLiteral("live tunnel carries no data"));
        journal << eng.takeAttemptJournal();
    }
};

static bool journalHas(const QStringList &j, const char *needle)
{
    for (const QString &l : j)
        if (l.contains(QLatin1String(needle)))
            return true;
    return false;
}

static QMap<QString, bool> flags(bool race, bool retry, bool freshRank)
{
    return { { QStringLiteral("rebind_heal"), false },
             { QStringLiteral("xray_client"), true },
             { platformSwitchKey(kFailoverRaceSwitch), race },
             { platformSwitchKey(kFailoverRetrySwitch), retry },
             { platformSwitchKey(kPathFreshRankSwitch), freshRank } };
}

static void pureRules()
{
    // ---- the retry ladder: 30 / 60 / 120 / 120 ..., clamped by the cap; a give-up bound; 0 = no limit
    FailoverRetryPolicy p;
    CHECK(!p.on && p.baseS == 30 && p.maxS == 120 && p.maxRounds == 30); // compiled default: off
    CHECK(failoverRetryDelayMs(p, 0) == 30000 && failoverRetryDelayMs(p, 1) == 60000);
    CHECK(failoverRetryDelayMs(p, 2) == 120000 && failoverRetryDelayMs(p, 3) == 120000);
    CHECK(failoverRetryDelayMs(p, 500) == 120000); // no overflow far up the ladder
    FailoverRetryPolicy odd;
    odd.baseS = 45;
    odd.maxS = 100;
    CHECK(failoverRetryDelayMs(odd, 0) == 45000 && failoverRetryDelayMs(odd, 1) == 90000
          && failoverRetryDelayMs(odd, 2) == 100000);
    odd.maxS = 10; // a cap below the base: the base
    CHECK(failoverRetryDelayMs(odd, 3) == 45000);
    CHECK(!failoverRetryLeft(p, 0)); // the switch is off: never
    p.on = true;
    CHECK(failoverRetryLeft(p, 0) && failoverRetryLeft(p, 29) && !failoverRetryLeft(p, 30));
    p.maxRounds = 0;
    CHECK(failoverRetryLeft(p, 100000)); // 0 = no limit

    // ---- the episode: armed, due once, a new network moves it and restarts the ladder, an unusable one does not
    p.maxRounds = 30;
    FailoverRetryState s;
    CHECK(!s.waiting() && !s.episode);
    CHECK(failoverRetryArm(s, p, 1000, 7) == 30000 && s.waiting() && s.episode && s.rounds == 1 && s.dueAtMs == 31000);
    CHECK(!failoverRetryTakeDue(s, 30999) && failoverRetryTakeDue(s, 31000));
    CHECK(!s.waiting() && s.episode && !failoverRetryTakeDue(s, 99999)); // due only once; the episode goes on
    CHECK(failoverRetryArm(s, p, 40000, 7) == 60000 && s.rounds == 2);
    CHECK(!failoverRetryNetworkChanged(s, p, 41000, 7, true));  // the same network
    CHECK(!failoverRetryNetworkChanged(s, p, 41000, 8, false)); // no network at all: the wait stands
    CHECK(s.dueAtMs == 100000 && s.rounds == 2);
    CHECK(failoverRetryNetworkChanged(s, p, 42000, 8, true) && s.dueAtMs == 43500 && s.rounds == 0 && s.networkGen == 8);
    CHECK(failoverRetryTakeDue(s, 43500));
    CHECK(failoverRetryArm(s, p, 50000, 8) == 30000 && s.rounds == 1); // the ladder began again on the new network
    // review of PR #40 (Sol F3, Neon F2): the network changes while the retry ATTEMPT runs (nothing waits) - the ladder
    // still starts again, so the failure of that attempt arms the first wait of the new network, never its give-up
    {
        FailoverRetryPolicy cap = p;
        cap.maxRounds = 3;
        FailoverRetryState f;
        for (int i = 0; i < 3; ++i) {
            failoverRetryArm(f, cap, i * 200000, 5);
            CHECK(failoverRetryTakeDue(f, i * 200000 + 120000));
        }
        CHECK(!failoverRetryLeft(cap, f.rounds)); // the last allowed retry is in flight on network 5
        CHECK(failoverRetryNetworkChanged(f, cap, 700000, 6, true) && f.rounds == 0 && f.networkGen == 6 && !f.waiting());
        CHECK(failoverRetryLeft(cap, f.rounds) && failoverRetryArm(f, cap, 701000, 6) == 30000); // 30 s on the new one
        CHECK(!failoverRetryNetworkChanged(f, cap, 702000, 7, false) && f.rounds == 1); // no network: nothing moves
        FailoverRetryState noNet; // the no-network failure of a lost session: an episode with nothing armed yet
        noNet.episode = true;
        CHECK(failoverRetryNetworkChanged(noNet, cap, 0, 4, true) && !noNet.waiting() && noNet.rounds == 0);
        FailoverRetryState none; // no episode: nothing to move
        CHECK(!failoverRetryNetworkChanged(none, cap, 0, 4, true) && none.networkGen == 0);
    }
    FailoverRetryState soon;
    failoverRetryArm(soon, p, 0, 1);
    soon.dueAtMs = 500; // due sooner than the settle time: never later than it was
    CHECK(failoverRetryNetworkChanged(soon, p, 0, 2, true) && soon.dueAtMs == 500);
    failoverRetryEnd(s);
    CHECK(!s.episode && !s.waiting() && s.rounds == 0);

    // ---- what a failed attempt does to the intent
    CHECK(failedAttemptIntent(true, true, true) == FailedAttemptIntent::DropAndResume);        // switch off: as before
    CHECK(failedAttemptIntent(true, true, true, false) == FailedAttemptIntent::DropAndResume);  // retries used up
    CHECK(failedAttemptIntent(true, true, true, true) == FailedAttemptIntent::KeepAndRetry);
    CHECK(failedAttemptIntent(true, true, false, true) == FailedAttemptIntent::Drop);  // a tap that found nothing
    CHECK(failedAttemptIntent(true, false, true, true) == FailedAttemptIntent::Wait);  // no network: wait for it
    CHECK(failedAttemptIntent(false, true, true, true) == FailedAttemptIntent::Drop);  // exact server, permission

    // ---- how a failover begins
    path::FailoverStartInput in;
    in.raceOn = in.proberAvailable = in.networkUsable = in.haveCandidates = true;
    CHECK(path::decideFailoverStart(in) == path::FailoverStart::RaceFirst); // nothing known: race
    in.headKnown = true;
    CHECK(path::decideFailoverStart(in) == path::FailoverStart::RaceFirst); // a stale proof only: race
    in.headFresh = true;
    CHECK(path::decideFailoverStart(in) == path::FailoverStart::KnownAtOnce);
    for (int off = 0; off < 6; ++off) { // any one of these: the walk as before
        path::FailoverStartInput w = in;
        w.headFresh = false;
        if (off == 0) w.raceOn = false;
        if (off == 1) w.proberAvailable = false;
        if (off == 2) w.exactChoice = true;
        if (off == 3) w.sameNodeReup = true;
        if (off == 4) w.networkUsable = false;
        if (off == 5) w.haveCandidates = false;
        CHECK(path::decideFailoverStart(w) == path::FailoverStart::Walk);
    }

    // ---- the proof tier
    using namespace path;
    CHECK(proofTier(true, true, false, false) == kTierFreshData && proofTier(true, false, false, false) == kTierFreshData);
    CHECK(proofTier(false, false, true, false) == kTierProbe && proofTier(false, false, false, false) == kTierNone);
    CHECK(proofTier(true, true, true, true) == kTierFreshData);
    CHECK(proofTier(true, false, true, true) == kTierProbe);      // stale data beside a probe in force
    CHECK(proofTier(true, false, false, true) == kTierStaleData); // stale data alone
    CHECK(proofTier(false, false, true, true) == kTierProbe);

    // the ledger's view: 7 days against 2 minutes
    const qint64 day = 24LL * 3600 * 1000, minute = 60000;
    const qint64 t0 = 1'800'000'000'000LL;
    const PathId oldData{ QStringLiteral("old"), QStringLiteral("r") }, scanned{ QStringLiteral("scan"), QStringLiteral("r") },
        liveOne{ QStringLiteral("live"), QStringLiteral("r") };
    PathLedger led;
    led.record(QStringLiteral("n"), oldData, PathOutcome::DataOk, t0 - 6 * day, 900, 100);
    led.record(QStringLiteral("n"), scanned, PathOutcome::ProbeOk, t0 - 2 * minute, 300);
    led.notePing(QStringLiteral("n"), scanned, 42, 0, t0 - 2 * minute);
    led.record(QStringLiteral("n"), liveOne, PathOutcome::DataOk, t0 - 5 * 3600 * 1000, 900, 100);
    // switch off: the order before - both data proofs are the top tier
    PathView vo = led.view(QStringLiteral("n"), oldData, t0), vs = led.view(QStringLiteral("n"), scanned, t0);
    CHECK(vo.tier == kTierFreshData && vs.tier == kTierProbe && !vo.dataFresh && vs.probeValid);
    CHECK(vo.state == PathState::Working && !vo.freshProof() && vs.freshProof()); // freshness is told with the switch off too
    LedgerTunables on = led.tunables();
    on.rankByFreshness = true;
    led.setTunables(on);
    vo = led.view(QStringLiteral("n"), oldData, t0);
    vs = led.view(QStringLiteral("n"), scanned, t0);
    CHECK(vo.tier == kTierStaleData && vs.tier == kTierProbe && vo.state == PathState::Working); // still working, only ranked lower
    CHECK(vs.pingMs == 42);
    // the Scanner's proof is over (10 min): the path is not working any more, the old data proof leads again
    CHECK(led.view(QStringLiteral("n"), scanned, t0 + 9 * minute).state == PathState::Unknown);
    // the live session keeps its own proof fresh; the measured start figures stay
    CHECK(led.view(QStringLiteral("n"), liveOne, t0).tier == kTierStaleData);
    CHECK(led.noteLiveData(QStringLiteral("n"), liveOne, t0));
    const PathView vl = led.view(QStringLiteral("n"), liveOne, t0 + minute);
    CHECK(vl.tier == kTierFreshData && vl.dataFresh && vl.connectMs == 900 && vl.ttfbMs == 100 && vl.speedMs == 1000);
    CHECK(!led.noteLiveData(QString(), liveOne, t0) && !led.noteLiveData(QStringLiteral("n"), PathId{}, t0));
    // a data proof that failed since: live data ends the streak like any data ok
    led.record(QStringLiteral("n"), liveOne, PathOutcome::NoHandshake, t0 + 2 * minute);
    CHECK(led.view(QStringLiteral("n"), liveOne, t0 + 2 * minute).state == PathState::Suspect);
    led.noteLiveData(QStringLiteral("n"), liveOne, t0 + 3 * minute);
    CHECK(led.view(QStringLiteral("n"), liveOne, t0 + 3 * minute).state == PathState::Working);
    // setTunables changes the readers only: back off = the earlier reading
    on.rankByFreshness = false;
    led.setTunables(on);
    CHECK(led.view(QStringLiteral("n"), oldData, t0).tier == kTierFreshData);

    // the order (PathSelect): off = data before probe; on = the 2-minute Scanner proof before the 6-day data proof,
    // fresh data before both
    {
        PathCandidate a, b, c;
        a.id = oldData; b.id = scanned; c.id = liveOne;
        a.kind = b.kind = c.kind = PathKind::OwnAwg;
        PathLedger l2;
        l2.record(QStringLiteral("n"), oldData, PathOutcome::DataOk, t0 - 6 * day, 900, 100);
        l2.record(QStringLiteral("n"), scanned, PathOutcome::ProbeOk, t0 - 2 * minute, 300);
        l2.record(QStringLiteral("n"), liveOne, PathOutcome::DataOk, t0 - minute, 2000, 900); // fresh data, the slowest
        SelectInput si;
        si.pool = { a, b, c };
        si.nowMs = t0;
        si.evidence = l2.viewOf(QStringLiteral("n"), si.pool, t0);
        QList<RankedPath> o = selectPaths(si);
        CHECK(o.size() == 3 && o.at(0).path.id.id == QLatin1String("old") && o.at(2).path.id.id == QLatin1String("scan"));
        LedgerTunables t = l2.tunables();
        t.rankByFreshness = true;
        l2.setTunables(t);
        si.evidence = l2.viewOf(QStringLiteral("n"), si.pool, t0);
        o = selectPaths(si);
        CHECK(o.size() == 3 && o.at(0).path.id.id == QLatin1String("live") && o.at(1).path.id.id == QLatin1String("scan")
              && o.at(2).path.id.id == QLatin1String("old"));
        // two probe-tier paths: one also holds a stale data proof - the Scanner's figure decides when both have it,
        // else the one that also carried data goes first
        PathCandidate d;
        d.id = PathId{ QStringLiteral("both"), QStringLiteral("r") };
        d.kind = PathKind::OwnAwg;
        l2.record(QStringLiteral("n"), d.id, PathOutcome::DataOk, t0 - 3 * day, 900, 100);
        l2.record(QStringLiteral("n"), d.id, PathOutcome::ProbeOk, t0 - minute, 300);
        si.pool = { b, d };
        si.evidence = l2.viewOf(QStringLiteral("n"), si.pool, t0);
        CHECK(si.evidence.value(QStringLiteral("both")).tier == kTierProbe);
        o = selectPaths(si);
        CHECK(o.first().path.id.id == QLatin1String("both")); // no figure on either: data beside the probe leads
        l2.notePing(QStringLiteral("n"), scanned, 40, 0, t0);
        l2.notePing(QStringLiteral("n"), d.id, 90, 0, t0);
        si.evidence = l2.viewOf(QStringLiteral("n"), si.pool, t0);
        o = selectPaths(si);
        CHECK(o.first().path.id.id == QLatin1String("scan")); // both have the Scanner's figure: lower first
        // review of PR #40 (Sol F4, Neon F1): stale data + the Scanner's 90 ms (both), a race's probe without a figure
        // and faster (race), the Scanner's 40 ms (scan) - one order whatever the input order (a strict weak ordering):
        // the Scanner's figures first, lower first, then the proof without one
        PathCandidate e;
        e.id = PathId{ QStringLiteral("race"), QStringLiteral("r") };
        e.kind = PathKind::OwnAwg;
        l2.record(QStringLiteral("n"), e.id, PathOutcome::ProbeOk, t0, 50); // newer and faster than both others
        const QList<QList<PathCandidate>> perms = { { b, d, e }, { b, e, d }, { d, b, e }, { d, e, b }, { e, b, d }, { e, d, b } };
        for (const QList<PathCandidate> &pool : perms) {
            si.pool = pool;
            si.evidence = l2.viewOf(QStringLiteral("n"), si.pool, t0);
            o = selectPaths(si);
            CHECK(o.size() == 3 && o.at(0).path.id.id == QLatin1String("scan") && o.at(1).path.id.id == QLatin1String("both")
                  && o.at(2).path.id.id == QLatin1String("race"));
        }
        si.pool = { b, d, e };
        si.evidence = l2.viewOf(QStringLiteral("n"), si.pool, t0);
        QList<RankedPath> rs;
        for (const PathCandidate &pc : si.pool) {
            RankedPath r;
            r.path = pc;
            r.view = si.evidence.value(pc.id.id);
            rs << r;
        }
        const auto lt = [&](int i, int j) { return detail::workingLess(rs.at(i), rs.at(j), 0, 0, si.crowd); };
        bool swo = true;
        for (int i = 0; i < 3; ++i)
            for (int j = 0; j < 3; ++j)
                for (int k = 0; k < 3; ++k)
                    swo = swo && !lt(i, i) && !(lt(i, j) && lt(j, i)) && (!(lt(i, j) && lt(j, k)) || lt(i, k));
        CHECK(swo);
        // the tier switch off: the order of PR #34 (a data proof before every probe proof)
        LedgerTunables offT = l2.tunables();
        offT.rankByFreshness = false;
        l2.setTunables(offT);
        si.evidence = l2.viewOf(QStringLiteral("n"), si.pool, t0);
        o = selectPaths(si);
        CHECK(o.size() == 3 && o.at(0).path.id.id == QLatin1String("both") && o.at(1).path.id.id == QLatin1String("scan")
              && o.at(2).path.id.id == QLatin1String("race"));
    }

    // ---- switch keys per platform and the clamps
    CHECK(platformSwitchKey(kFailoverRaceSwitch, SwitchPlatform::Ios) == QLatin1String("failover_race_ios"));
    CHECK(platformSwitchKey(kFailoverRetrySwitch, SwitchPlatform::Android) == QLatin1String("failover_retry_android"));
    CHECK(platformSwitchKey(kPathFreshRankSwitch, SwitchPlatform::Macos) == QLatin1String("path_fresh_rank_macos"));
    CHECK(platformSwitchKey(kFailoverRaceSwitch, SwitchPlatform::Windows) == QLatin1String("failover_race_windows"));
    CHECK(platformSwitchKey(kFailoverRaceSwitch, SwitchPlatform::Windows7) == QLatin1String("failover_race_windows7"));
    CHECK(platformSwitchKey(kFailoverRaceSwitch, SwitchPlatform::Other) == QLatin1String("failover_race_other"));
    TuningStore::reset();
    CHECK(!platformSwitchOn(kFailoverRaceSwitch) && !platformSwitchOn(kFailoverRetrySwitch)
          && !platformSwitchOn(kPathFreshRankSwitch)); // compiled defaults: all off
    {
        const path::LedgerTunables d, t = ledgerTunablesTuned();
        CHECK(t.probeOkTtlMs == d.probeOkTtlMs && t.dataOkTtlMs == d.dataOkTtlMs && t.dataFreshMs == d.dataFreshMs
              && !t.rankByFreshness);
        const FailoverRetryPolicy rp = failoverRetryPolicyTuned();
        CHECK(!rp.on && rp.baseS == 30 && rp.maxS == 120 && rp.maxRounds == 30 && rp.netSettleMs == 1500);
    }
    // another platform's key does not turn this build on
    TuningStore::set({}, { { QStringLiteral("failover_race_other"), true }, { QStringLiteral("failover_race"), true } });
    CHECK(!platformSwitchOn(kFailoverRaceSwitch));
    TuningStore::set({ { QStringLiteral("ledger_probe_ttl_s"), 1 }, { QStringLiteral("ledger_data_ttl_s"), 10 },
                       { QStringLiteral("ledger_data_fresh_s"), 1e12 }, { QStringLiteral("failover_retry_base_s"), 0 },
                       { QStringLiteral("failover_retry_max_s"), 1 }, { QStringLiteral("failover_retry_max_rounds"), -5 },
                       { QStringLiteral("failover_retry_net_settle_ms"), 1e9 } },
                     { { platformSwitchKey(kPathFreshRankSwitch), true }, { platformSwitchKey(kFailoverRetrySwitch), true } });
    {
        const path::LedgerTunables t = ledgerTunablesTuned();
        CHECK(t.probeOkTtlMs == 60000 && t.dataOkTtlMs == 3600000 && t.dataFreshMs == 3600000 && t.rankByFreshness);
        PathLedger saved;
        saved.record(QStringLiteral("n"), oldData, PathOutcome::DataOk, t0 - 2 * 3600000);
        const auto plan = PathLedger::fromJson(saved.toJson(), ledgerTunablesTuned());
        CHECK(saved.view(QStringLiteral("n"), oldData, t0).state == PathState::Working);
        CHECK(plan.view(QStringLiteral("n"), oldData, t0).state == PathState::Unknown);
        const FailoverRetryPolicy rp = failoverRetryPolicyTuned();
        CHECK(rp.on && rp.baseS == 5 && rp.maxS == 5 && rp.maxRounds == 0 && rp.netSettleMs == 10000);
    }
    TuningStore::set({ { QStringLiteral("ledger_probe_ttl_s"), 1e300 }, { QStringLiteral("ledger_data_ttl_s"), 1e300 },
                       { QStringLiteral("failover_retry_base_s"), 1e9 }, { QStringLiteral("failover_retry_max_s"), 1e9 },
                       { QStringLiteral("failover_retry_max_rounds"), 1e9 } }, {});
    {
        const path::LedgerTunables t = ledgerTunablesTuned();
        CHECK(t.probeOkTtlMs == 86400000LL && t.dataOkTtlMs == 30LL * 86400000 && t.dataFreshMs == 1800000);
        const FailoverRetryPolicy rp = failoverRetryPolicyTuned();
        CHECK(rp.baseS == 600 && rp.maxS == 3600 && rp.maxRounds == 1000);
    }
    TuningStore::set({ { QStringLiteral("ledger_data_fresh_s"), -1e300 } }, {});
    CHECK(ledgerTunablesTuned().dataFreshMs == 60000);
    // review of PR #40 (Neon F4): numbers past int and past long long clamp, never wrap
    TuningStore::set({ { QStringLiteral("failover_retry_base_s"), 1e12 }, { QStringLiteral("failover_retry_max_s"), -1e12 },
                       { QStringLiteral("failover_retry_max_rounds"), 1e300 }, { QStringLiteral("failover_retry_net_settle_ms"), -1e300 } }, {});
    {
        const FailoverRetryPolicy rp = failoverRetryPolicyTuned();
        CHECK(rp.baseS == 600 && rp.maxS == 600 && rp.maxRounds == 1000 && rp.netSettleMs == 0);
    }
    TuningStore::reset();
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    pureRules();

    const QByteArray pool = sub({ awg("17", 17, "EE", "1.1.1.17:585", 4.0), awg("16", 16, "NL", "1.1.1.16:585", 3.0),
                                  awg("12", 12, "DE", "1.1.1.12:585", 2.0), awg("11", 11, "FI", "1.1.1.11:585", 1.0) });
    const qint64 day = 24LL * 3600 * 1000;
    path::RaceTimings slowHedge;
    slowHedge.hedgeMs = 5000;

    // The ledger of most blocks: 16 carried data here two days ago (a stale proof), the live session is on 17.
    const auto staleSixteenLiveSeventeen = [&](Rig &r) {
        r.liveOn("16");
        r.stopByPerson();
        r.now += 2 * day;
        r.liveOn("17");
    };

    // 1. Every switch off: the failover walks the ledger's order at once, as before - no probe, no new journal line,
    //    the stale proof leads.
    {
        TuningStore::set({}, flags(false, false, false));
        Rig r(pool);
        FakeProber prober;
        r.eng.setProber(&prober);
        staleSixteenLiveSeventeen(r);
        const int downs = r.tun.downs;
        r.liveDies();
        CHECK(r.tun.downs == downs + 1 && !r.eng.failoverRaceFirst() && prober.started.isEmpty());
        r.confirmStop();
        CHECK(r.last() == QLatin1String("16") && r.eng.attemptAfterLiveLoss());
        CHECK(!journalHas(r.journal, "failover_start") && !journalHas(r.journal, "race_begin"));
        // ... and a failed failover drops the intent, as before (DropAndResume)
        CHECK(!r.eng.failoverRetryLeft());
        CHECK(failedAttemptIntent(true, true, r.eng.attemptAfterLiveLoss(), r.eng.failoverRetryLeft())
              == FailedAttemptIntent::DropAndResume);
    }

#ifdef Q_OS_WIN
    for (qint64 budget : { 280575LL, 280576LL }) {
        TuningStore::set({}, flags(true, false, false));
        Rig r(pool);
        r.liveOn("17");
        FakeProber p;
        p.ready = false;
        r.eng.setProber(&p);
        r.eng.setProbeBudget([budget] { return budget; }, {});
        r.liveDies();
        CHECK(journalHas(r.journal, "failover_start decision=race"));
        CHECK(p.prepares == (budget < p.sessionFetchLimit() ? 0 : 1));
    }
#endif

    // 2. failover_race on, nothing fresh known: the race runs NEXT to the lost tunnel (it is not taken down, the lost
    //    node is not probed); the first proof is the failover's first leg, ahead of the stale data proof.
    {
        TuningStore::set({}, flags(true, false, false));
        Rig r(pool);
        FakeProber prober;
        r.eng.setProber(&prober);
        r.eng.setRaceTimingsForTest(slowHedge);
        staleSixteenLiveSeventeen(r);
        CHECK(prober.started.isEmpty()); // the taps were not raced (their own switch is off)
        const int downs = r.tun.downs;
        r.liveDies();
        CHECK(r.eng.failoverRaceFirst() && r.eng.attemptRunning() && r.eng.state() == EngineState::Switching);
        CHECK(r.tun.downs == downs && r.eng.raceRunning()); // the dead tunnel stays up while the race runs
        r.pass(1000);
        CHECK(prober.probed("16") && prober.probed("12") && !prober.probed("17")); // §32 p. 3: never the live node
        CHECK(journalHas(r.journal, "failover_start decision=race lost=17 head=16"));
        CHECK(!r.eng.tick(r.now / 1000)); // no health verdict judges the dead tunnel again meanwhile
        r.eng.onProbeResult(prober.stampOf("12"), path::PathOutcome::ProbeOk, 24000);
        r.journal << r.eng.takeAttemptJournal();
        CHECK(!r.eng.failoverRaceFirst() && r.tun.downs == downs + 1); // now the lost leg goes down
        CHECK(journalHas(r.journal, "race_winner node=12") && journalHas(r.journal, "race_owner_start why=winner lead=12"));
        CHECK(r.eng.pathStateHere(QStringLiteral("17")) == QLatin1String("suspect")); // the loss is recorded
        r.confirmStop();
        CHECK(r.last() == QLatin1String("12")); // not 16: the proof of a moment ago leads
        CHECK(journalHas(r.journal, "node=12 kind=awg") && journalHas(r.journal, "pick=proof"));
        r.up();
        CHECK(r.eng.verifySucceeded(150) && r.eng.state() == EngineState::Connected);
        const path::AttemptResult res = r.result();
        CHECK(res.connected && res.path.id.id == QLatin1String("12") && res.paths == 1);
    }

    // 3. The race proves nothing within its wait: the failover walks as before (the stale proof first).
    {
        TuningStore::set({}, flags(true, false, false));
        Rig r(pool);
        FakeProber prober;
        r.eng.setProber(&prober);
        staleSixteenLiveSeventeen(r);
        const int downs = r.tun.downs;
        r.liveDies();
        CHECK(r.eng.failoverRaceFirst() && r.tun.downs == downs);
        r.pass(3000); // hedgeAfterMs of the defaults: 2750 ms
        CHECK(!r.eng.failoverRaceFirst() && r.tun.downs == downs + 1 && journalHas(r.journal, "race_owner_start why=hedge"));
        r.confirmStop();
        CHECK(r.last() == QLatin1String("16"));
    }

    // 4. A fresh proof is used at once: the Scanner proved 12 two minutes ago - no race, straight to it; with the
    //    proof tier on it also leads the order over the stale data proof of 16.
    {
        TuningStore::set({}, flags(true, false, true));
        Rig r(pool);
        FakeProber prober;
        r.eng.setProber(&prober);
        staleSixteenLiveSeventeen(r);
        CHECK(r.eng.recordProbeProof(QStringLiteral("12"), QStringLiteral("scanner"), 38));
        r.pass(120000);
        const int downs = r.tun.downs;
        r.liveDies();
        CHECK(!r.eng.failoverRaceFirst() && prober.started.isEmpty() && r.tun.downs == downs + 1);
        CHECK(journalHas(r.journal, "failover_start decision=known lost=17 head=12 head_tier=2 head_fresh=1"));
        r.confirmStop();
        CHECK(r.last() == QLatin1String("12"));
    }
    // 4b. The same ledger with the proof tier off: the stale data proof still leads the order, so nothing fresh is
    //     at its head and the race runs (the Scanner's 12 is one of its candidates).
    {
        TuningStore::set({}, flags(true, false, false));
        Rig r(pool);
        FakeProber prober;
        r.eng.setProber(&prober);
        r.eng.setRaceTimingsForTest(slowHedge);
        staleSixteenLiveSeventeen(r);
        r.eng.recordProbeProof(QStringLiteral("12"), QStringLiteral("scanner"), 38);
        r.pass(120000);
        r.liveDies();
        CHECK(r.eng.failoverRaceFirst() && journalHas(r.journal, "failover_start decision=race lost=17 head=16 head_tier=3 head_fresh=0"));
    }

    // 5. The live session keeps the proof of its own path fresh: after hours of live data the tunnel goes away by
    //    itself - the same node is known and fresh, it comes up again at once, nothing is raced.
    {
        TuningStore::set({}, flags(true, false, true));
        Rig r(pool);
        FakeProber prober;
        r.eng.setProber(&prober);
        r.liveOn("17");
        for (int h = 0; h < 5; ++h) {
            r.now += 3600 * 1000;
            r.eng.feedProbeResult(true); // the live probe through the tunnel passes
        }
        r.journal << r.eng.takeAttemptJournal();
        CHECK(r.eng.notifyConnectionLost()); // the tunnel is gone, nothing proven against the node
        r.journal << r.eng.takeAttemptJournal();
        CHECK(journalHas(r.journal, "failover_start decision=known lost=17 head=17") && prober.started.isEmpty());
        CHECK(r.last() == QLatin1String("17") && r.tun.ups.size() == 2);
    }
    // 5b. Without live data for five hours (the app was asleep) the proof is stale: the race decides, and the node
    //     whose tunnel is gone is a candidate again (nothing live is left to protect).
    {
        TuningStore::set({}, flags(true, false, true));
        Rig r(pool);
        FakeProber prober;
        r.eng.setProber(&prober);
        r.eng.setRaceTimingsForTest(slowHedge);
        r.liveOn("17");
        r.now += 5 * 3600 * 1000;
        CHECK(r.eng.notifyConnectionLost());
        r.pass(1000);
        CHECK(r.eng.failoverRaceFirst() && prober.probed("17") && r.tun.ups.size() == 1);
        r.eng.onProbeResult(prober.stampOf("17"), path::PathOutcome::ProbeOk, 24000);
        CHECK(r.last() == QLatin1String("17") && r.tun.ups.size() == 2); // no stop to wait for: the leg starts at once
    }

    // 6. The same-node re-up of §20 (a first health DEAD does not blame the node) is a heal step: never raced.
    {
        TuningStore::set({}, flags(true, false, false));
        Rig r(pool);
        FakeProber prober;
        r.eng.setProber(&prober);
        r.liveOn("17");
        r.now += 2 * day;
        const int downs = r.tun.downs;
        // tx grows, rx stands, the handshake is old: health DEAD on a live tunnel
        qint64 epoch = r.now / 1000;
        bool dead = false;
        for (int i = 0; i < 40 && !dead; ++i) {
            TunnelStats st;
            st.valid = true;
            st.latestHandshakeEpoch = epoch - 1000;
            st.rxBytes = 5000;
            st.txBytes = 9000 + i * 500;
            r.tun.st = st;
            r.now += 4000;
            dead = r.eng.tick(r.now / 1000);
        }
        r.journal << r.eng.takeAttemptJournal();
        CHECK(dead);
        CHECK(journalHas(r.journal, "failover_start decision=walk lost=17") && prober.started.isEmpty());
        CHECK(!r.eng.failoverRaceFirst() && r.tun.downs == downs + 1);
        r.confirmStop();
        CHECK(r.last() == QLatin1String("17") && r.tun.ups.size() == 2); // the same node again
    }

    // 7. An exact server is the person's: its loss is never raced (and never falls to another server).
    {
        TuningStore::set({}, flags(true, false, false));
        Rig r(pool);
        FakeProber prober;
        r.eng.setProber(&prober);
        QString err;
        r.eng.setUserChoice(path::UserChoice::exactPath(QStringLiteral("17")));
        CHECK(r.eng.connect(err));
        r.up();
        CHECK(r.eng.verifySucceeded(100));
        r.result();
        r.liveDies();
        CHECK(!r.eng.failoverRaceFirst() && prober.started.isEmpty()
              && journalHas(r.journal, "failover_start decision=walk"));
    }

    // 8. The tunnel goes down by itself while the race runs: the failover goes on at once - not a loss of its own,
    //    never "disconnected".
    {
        TuningStore::set({}, flags(true, false, false));
        Rig r(pool);
        FakeProber prober;
        r.eng.setProber(&prober);
        r.eng.setRaceTimingsForTest(slowHedge);
        staleSixteenLiveSeventeen(r);
        const int downs = r.tun.downs;
        r.liveDies();
        CHECK(r.eng.failoverRaceFirst());
        r.now += 700;
        CHECK(r.eng.onTunnelDisconnected());
        r.journal << r.eng.takeAttemptJournal();
        CHECK(!r.eng.failoverRaceFirst() && r.tun.downs == downs && r.last() == QLatin1String("16"));
        CHECK(r.eng.state() == EngineState::Connecting && r.eng.attemptRunning());
        CHECK(journalHas(r.journal, "failover_race_cut why=live_lost_again tunnel_gone=1"));
        CHECK(r.eng.pathStateHere(QStringLiteral("17")) == QLatin1String("suspect")); // the first verdict is kept
        // a proof that lands while the leg is in flight is the next choice's (the race ran on beside the walk)
        r.eng.onProbeResult(prober.stampOf("12"), path::PathOutcome::ProbeOk, 24000);
        CHECK(r.eng.pathStateHere(QStringLiteral("12")) == QLatin1String("working"));
    }

    // 9. The person stops while the race runs: nothing starts later, the failover is gone with the race.
    {
        TuningStore::set({}, flags(true, false, false));
        Rig r(pool);
        FakeProber prober;
        r.eng.setProber(&prober);
        r.eng.setRaceTimingsForTest(slowHedge);
        staleSixteenLiveSeventeen(r);
        r.liveDies();
        CHECK(r.eng.failoverRaceFirst());
        const int ups = int(r.tun.ups.size());
        r.eng.requestStop();
        CHECK(!r.eng.failoverRaceFirst() && !r.eng.raceRunning());
        r.confirmStop();
        r.pass(8000);
        CHECK(r.tun.ups.size() == ups && r.eng.state() == EngineState::Disconnected && !r.eng.attemptRunning());
    }

    // 10. No probe host ready (its session is not there and is not coming): the failover walks at once.
    {
        TuningStore::set({}, flags(true, false, false));
        Rig r(pool);
        FakeProber prober;
        prober.ready = false;
        r.eng.setProber(&prober);
        staleSixteenLiveSeventeen(r);
        const int downs = r.tun.downs;
        r.liveDies();
        CHECK(!r.eng.failoverRaceFirst() && r.tun.downs == downs + 1 && prober.started.isEmpty());
        CHECK(journalHas(r.journal, "failover_start decision=race") && journalHas(r.journal, "race_done reason=no_session"));
        r.confirmStop();
        CHECK(r.last() == QLatin1String("16"));
    }

    // The operator revoked a wait after it was armed: the first look ends it, before its due (review of the P2 fixes, Neon F1).
    {
        TuningStore::set({}, flags(false, true, false));
        Rig r(pool);
        r.liveOn("17");
        r.liveDies();
        r.confirmStop();
        r.allFail();
        CHECK(r.result().reason == path::FailReason::NothingProven);
        CHECK(r.eng.armFailoverRetry() == 30000);
        TuningStore::set({}, flags(false, false, false));
        bool off = false;
        r.pass(1000);
        CHECK(!r.eng.takeFailoverRetryDue(&off) && off && !r.eng.failoverRetryEpisode() && !r.eng.failoverRetryWaiting());
        CHECK(journalHas(r.eng.takeAttemptJournal(), "ended why=switch_off"));
        CHECK(failedAttemptIntent(true, true, r.eng.attemptAfterLiveLoss(), r.eng.failoverRetryLeft())
              == FailedAttemptIntent::DropAndResume);
        CHECK(!r.eng.takeFailoverRetryDue(&off) && !off);
    }

    // 11. D1: a failover that finds nothing keeps the intent and is tried again after 30 / 60 / 120 / 120 s, each
    //     retry a full attempt that begins with the race; a new network retries at once and restarts the ladder;
    //     data through a tunnel ends the episode.
    {
        TuningStore::set({}, flags(true, true, false));
        Rig r(pool);
        FakeProber prober;
        r.eng.setProber(&prober);
        r.liveOn("17");
        r.liveDies();          // nothing known besides 17: the race, no proof, the walk
        r.pass(3000);
        r.confirmStop();
        r.allFail();
        path::AttemptResult res = r.result();
        CHECK(!res.connected && res.reason == path::FailReason::NothingProven && r.eng.attemptAfterLiveLoss());
        CHECK(r.eng.failoverRetryLeft() && !r.eng.failoverRetryEpisode());
        CHECK(failedAttemptIntent(true, /*uplinkUp=*/true, r.eng.attemptAfterLiveLoss(), r.eng.failoverRetryLeft())
              == FailedAttemptIntent::KeepAndRetry);
        CHECK(r.eng.armFailoverRetry() == 30000 && r.eng.failoverRetryWaiting() && r.eng.failoverRetryEpisode());
        CHECK(r.eng.failoverRetryInMs() == 30000 && r.eng.failoverRetryRound() == 1);
        r.pass(29000);
        CHECK(!r.eng.takeFailoverRetryDue() && r.eng.failoverRetryInMs() == 1000);
        r.pass(1000);
        CHECK(r.eng.takeFailoverRetryDue() && !r.eng.takeFailoverRetryDue() && !r.eng.failoverRetryWaiting());
        // the retry is an ordinary start (the facade's reconcile): it stays "after a live loss" and is raced first
        const int probesBefore = int(prober.started.size());
        QString err;
        CHECK(r.eng.connect(err) && r.eng.attemptRunning() && r.eng.attemptAfterLiveLoss());
        CHECK(int(prober.started.size()) > probesBefore && r.eng.raceRunning());
        r.pass(3000); // no proof: the owner walks
        r.allFail();
        res = r.result();
        CHECK(!res.connected && r.eng.attemptAfterLiveLoss() && r.eng.failoverRetryEpisode());
        CHECK(journalHas(r.journal, "failover_retry armed round=1 delay_ms=30000")
              && journalHas(r.journal, "failover_retry due round=1") && journalHas(r.journal, "failover_retry start round=1"));
        CHECK(r.eng.armFailoverRetry() == 60000);
        r.pass(60000);
        CHECK(r.eng.takeFailoverRetryDue() && r.eng.connect(err));
        r.pass(3000);
        r.allFail();
        r.result();
        CHECK(r.eng.armFailoverRetry() == 120000);
        r.pass(120000);
        CHECK(r.eng.takeFailoverRetryDue() && r.eng.connect(err));
        r.pass(3000);
        r.allFail();
        r.result();
        CHECK(r.eng.armFailoverRetry() == 120000 && r.eng.failoverRetryRound() == 4);
        // a new network: the retry goes after the settle time, the ladder starts again
        r.pass(10000);
        r.eng.observeNetwork(wifi("10.0.0.1"));
        r.journal << r.eng.takeAttemptJournal();
        CHECK(journalHas(r.journal, "failover_retry network_changed") && r.eng.failoverRetryInMs() == 1500);
        CHECK(!r.eng.takeFailoverRetryDue());
        r.pass(1500);
        CHECK(r.eng.takeFailoverRetryDue() && r.eng.connect(err) && r.eng.attemptAfterLiveLoss());
        r.pass(3000);
        r.allFail();
        r.result();
        CHECK(r.eng.armFailoverRetry() == 30000); // the first step again on the new network
        r.pass(30000);
        CHECK(r.eng.takeFailoverRetryDue() && r.eng.connect(err));
        // this time the race proves 12 and it carries data: the episode is over
        r.pass(500);
        r.eng.onProbeResult(prober.stampOf("12"), path::PathOutcome::ProbeOk, 24000);
        CHECK(r.last() == QLatin1String("12"));
        r.up();
        CHECK(r.eng.verifySucceeded(120) && r.result().connected);
        CHECK(!r.eng.failoverRetryEpisode() && !r.eng.failoverRetryWaiting() && r.eng.failoverRetryRound() == 0);
        CHECK(journalHas(r.journal, "failover_retry ended why=connected"));
        // the next tap is a tap again
        r.stopByPerson();
        CHECK(r.eng.connect(err) && !r.eng.attemptAfterLiveLoss());
    }

    // 12. D1: the person's action ends the episode (the next start is theirs); the bound of rounds ends it with the
    //     honest failure of before; with the system not fully awake a due retry waits.
    {
        TuningStore::set({}, flags(false, true, false));
        Rig r(pool);
        FailoverRetryPolicy two;
        two.on = true;
        two.maxRounds = 2;
        r.eng.setFailoverRetryPolicyForTest(two);
        r.liveOn("17");
        r.liveDies();
        r.confirmStop();
        r.allFail();
        r.result();
        CHECK(r.eng.failoverRetryLeft());
        r.eng.armFailoverRetry();
        r.eng.cancelFailoverRetry(QStringLiteral("person"));
        r.journal << r.eng.takeAttemptJournal();
        CHECK(!r.eng.failoverRetryEpisode() && !r.eng.failoverRetryWaiting() && journalHas(r.journal, "failover_retry ended why=person"));
        r.pass(40000);
        CHECK(!r.eng.takeFailoverRetryDue());
        QString err;
        CHECK(r.eng.connect(err) && !r.eng.attemptAfterLiveLoss()); // a tap: its failure would drop the intent
        r.allFail();
        r.result();
        CHECK(failedAttemptIntent(true, true, r.eng.attemptAfterLiveLoss(), r.eng.failoverRetryLeft()) == FailedAttemptIntent::Drop);
    }
    {
        TuningStore::set({}, flags(false, true, false));
        Rig r(pool);
        FailoverRetryPolicy two;
        two.on = true;
        two.maxRounds = 2;
        r.eng.setFailoverRetryPolicyForTest(two);
        r.liveOn("17");
        r.liveDies();
        r.confirmStop();
        r.allFail();
        r.result();
        QString err;
        for (int round = 0; round < 2; ++round) {
            CHECK(r.eng.failoverRetryLeft());
            r.eng.armFailoverRetry();
            r.pass(121000);
            if (round == 0) {
                r.eng.setSystemAwake(false);
                CHECK(!r.eng.takeFailoverRetryDue() && r.eng.failoverRetryWaiting()); // held until the awake edge
                r.eng.setSystemAwake(true);
            }
            CHECK(r.eng.takeFailoverRetryDue() && r.eng.connect(err));
            r.allFail();
            r.result();
        }
        CHECK(!r.eng.failoverRetryLeft()); // two retries on this network: no third
        CHECK(failedAttemptIntent(true, true, r.eng.attemptAfterLiveLoss(), r.eng.failoverRetryLeft())
              == FailedAttemptIntent::DropAndResume); // the visible failure + one attempt on the next network
        r.eng.cancelFailoverRetry(QStringLiteral("gave_up"));
        CHECK(!r.eng.failoverRetryEpisode());
    }

    // 13. A retry whose start finds no network keeps the episode: the facade waits for the uplink (Wait) and the
    //     start that follows is still the retry.
    {
        TuningStore::set({}, flags(false, true, false));
        Rig r(pool);
        r.liveOn("17");
        r.liveDies();
        r.confirmStop();
        r.allFail();
        r.result();
        r.eng.armFailoverRetry();
        r.pass(30000);
        CHECK(r.eng.takeFailoverRetryDue());
        r.eng.observeNetwork(path::withPhysicalUplink(wifi("192.168.1.1"), /*authoritative=*/true, /*up=*/false)); // the network went away
        QString err;
        CHECK(!r.eng.connect(err) && err == QLatin1String("no_network"));
        const path::AttemptResult res = r.result();
        CHECK(!res.connected && res.reason == path::FailReason::NoNetwork && r.eng.failoverRetryEpisode());
        CHECK(failedAttemptIntent(true, /*uplinkUp=*/false, r.eng.attemptAfterLiveLoss(), r.eng.failoverRetryLeft())
              == FailedAttemptIntent::Wait);
        r.eng.observeNetwork(path::withPhysicalUplink(wifi("192.168.1.1"), true, true));
        r.now += 1500;
        CHECK(r.eng.connect(err) && r.eng.attemptAfterLiveLoss());
    }

    // 14. D1, the airplane case (device round 19.11): the session is lost with no network under it. The failover ends
    //     NoNetwork (the facade waits for the uplink); the start that comes with the uplink is still the lost session's -
    //     when it finds nothing it is retried, not dropped. With the switch off it is a plain start, as before.
    for (const bool retryOn : { true, false }) {
        TuningStore::set({}, flags(false, retryOn, false));
        Rig r(pool);
        r.liveOn("17");
        r.eng.observeNetwork(path::withPhysicalUplink(wifi("192.168.1.1"), /*authoritative=*/true, /*up=*/false));
        r.liveDies();
        if (r.eng.attemptRunning())
            r.confirmStop();
        const path::AttemptResult res = r.result();
        CHECK(!res.connected && res.reason == path::FailReason::NoNetwork && r.eng.attemptAfterLiveLoss());
        CHECK(r.eng.failoverRetryEpisode() == retryOn && !r.eng.failoverRetryWaiting());
        r.eng.observeNetwork(path::withPhysicalUplink(wifi("192.168.1.1"), true, true));
        r.now += 1500;
        QString err;
        CHECK(r.eng.connect(err) && r.eng.attemptAfterLiveLoss() == retryOn);
        r.allFail();
        r.result();
        CHECK(failedAttemptIntent(true, true, r.eng.attemptAfterLiveLoss(), r.eng.failoverRetryLeft())
              == (retryOn ? FailedAttemptIntent::KeepAndRetry : FailedAttemptIntent::Drop));
    }

    // 15. The wake probe found the live session dead (ServiceEngine::wakeSessionLost, CONNECT-INVARIANTS §18): the
    //     failover of a session lost by itself. Nothing is recorded against the server and it is raised again first;
    //     never raced (a re-up of the same server), also with the race's switch on; taken once.
    for (const bool raceOn : { false, true }) {
        TuningStore::set({}, flags(raceOn, true, false));
        Rig r(pool);
        FakeProber prober;
        r.eng.setProber(&prober);
        r.liveOn("17");
        CHECK(r.eng.ownerHoldsLiveSession() && !r.eng.inTransition());
        const int downs = r.tun.downs;
        CHECK(r.eng.wakeSessionLost(QStringLiteral("wake_probe")));
        r.journal << r.eng.takeAttemptJournal();
        CHECK(r.journal.filter(QStringLiteral("wake_lost node=17 why=wake_probe")).size() == 1);
        CHECK(r.journal.filter(QStringLiteral("live_lost node=17 outcome=inconclusive tunnel_gone=0 failover=1")).size() == 1);
        CHECK(r.eng.state() == EngineState::Switching && r.eng.attemptRunning() && r.tun.downs == downs + 1);
        CHECK(r.eng.inTransition() && !r.eng.ownerHoldsLiveSession() && r.eng.attemptAfterLiveLoss());
        CHECK(r.eng.pathStateHere(QStringLiteral("17")) == QLatin1String("working") && prober.started.isEmpty());
        // a second verdict while the failover runs - stopping, starting, checking - is not taken
        CHECK(!r.eng.wakeSessionLost(QStringLiteral("wake_probe")));
        r.confirmStop();
        CHECK(r.last() == QLatin1String("17") && r.tun.ups.size() == 2);
        CHECK(r.eng.state() == EngineState::Connecting && !r.eng.wakeSessionLost(QStringLiteral("wake_probe")));
        r.up();
        CHECK(r.eng.isVerifying() && r.eng.inTransition() && !r.eng.wakeSessionLost(QStringLiteral("wake_probe")));
        r.journal.clear();
        r.journal << r.eng.takeAttemptJournal();
        CHECK(!journalHas(r.journal, "wake_lost") && !journalHas(r.journal, "live_lost") && r.tun.downs == downs + 1);
        CHECK(r.eng.verifySucceeded(150) && r.result().connected && r.eng.ownerHoldsLiveSession());
    }

    // 16. The evening of 14.12 with the hand-over: dead after the wake, the uplink goes away under the recovery, returns
    //     nine minutes later, no server answers. Switch on: waited for, then retried. Off: the start with the uplink is a
    //     plain one (block 14) and its failure still drops the intent - the hand-over alone does not cure this course.
    //     With the uplink up all along the refusal is DropAndResume, not the bare Drop of the facade's restart.
    for (const bool retryOn : { true, false }) {
        TuningStore::set({}, flags(false, retryOn, false));
        Rig r(pool);
        r.liveOn("17");
        CHECK(r.eng.wakeSessionLost(QStringLiteral("wake_probe")));
        r.eng.observeNetwork(path::withPhysicalUplink(wifi("192.168.1.1"), /*authoritative=*/true, /*up=*/false));
        r.confirmStop();
        const path::AttemptResult res = r.result();
        CHECK(!res.connected && res.reason == path::FailReason::NoNetwork);
        CHECK(failedAttemptIntent(true, /*uplinkUp=*/false, r.eng.attemptAfterLiveLoss(), r.eng.failoverRetryLeft())
              == FailedAttemptIntent::Wait);
        CHECK(journalHas(r.journal, "failover_retry episode why=no_network") == retryOn);
        r.pass(9 * 60 * 1000);
        r.eng.observeNetwork(path::withPhysicalUplink(wifi("192.168.1.1"), true, true));
        r.now += 1500;
        QString err;
        CHECK(r.eng.connect(err) && r.eng.attemptAfterLiveLoss() == retryOn);
        r.allFail();
        CHECK(r.result().reason == path::FailReason::NothingProven);
        CHECK(failedAttemptIntent(true, true, r.eng.attemptAfterLiveLoss(), r.eng.failoverRetryLeft())
              == (retryOn ? FailedAttemptIntent::KeepAndRetry : FailedAttemptIntent::Drop));

        Rig u(pool);
        u.liveOn("17");
        CHECK(u.eng.wakeSessionLost(QStringLiteral("wake_probe")));
        u.confirmStop();
        u.allFail();
        CHECK(u.result().reason == path::FailReason::NothingProven);
        CHECK(failedAttemptIntent(true, true, u.eng.attemptAfterLiveLoss(), u.eng.failoverRetryLeft())
              == (retryOn ? FailedAttemptIntent::KeepAndRetry : FailedAttemptIntent::DropAndResume));
    }

    // 17. An adopted tunnel: while its data check runs the owner does not hold it - nothing is taken, nothing is fed.
    //     Past the check the owner holds it like any other, a session of an unknown server included.
    for (const bool known : { true, false }) {
        TuningStore::set({}, flags(false, true, false));
        Rig r(pool);
        CHECK(!r.eng.wakeSessionLost(QStringLiteral("wake_probe"))); // no session at all
        CHECK(known ? r.eng.adoptTunnelConnected(QStringLiteral("17"), QStringLiteral("awg"), QStringLiteral("1.1.1.17:585"))
                    : r.eng.adoptTunnelConnected());
        r.eng.takeAttemptJournal();
        CHECK(r.eng.isVerifying() && !r.eng.wakeSessionLost(QStringLiteral("wake_probe")));
        CHECK(r.eng.takeAttemptJournal().isEmpty() && r.tun.downs == 0 && r.eng.isVerifying());
        CHECK(r.eng.verifySucceeded(100) && r.eng.currentIdentityKnown() == known && r.eng.ownerHoldsLiveSession());
        CHECK(r.eng.wakeSessionLost(QStringLiteral("wake_probe")) && r.tun.downs == 1);
        r.confirmStop();
        CHECK(r.tun.ups.size() == 1 && r.eng.attemptRunning());
    }

    TuningStore::reset();
    std::printf("failover_race_check: %d/%d passed\n", g_total - g_failed, g_total);
    return g_failed ? 1 : 0;
}

// --- link stubs (no network in this test) ---
namespace avpn {
bool Enrollment::enroll(QNetworkAccessManager *, const QString &, Identity &, SecureAppSettingsRepository *,
                        TrialResponse &, QString &error, FetchOutcome *)
{
    error = QStringLiteral("stub");
    return false;
}
bool Enrollment::fetchSubscription(QNetworkAccessManager *, const QString &, const QString &, QByteArray &,
                                   QString &error, FetchOutcome *)
{
    error = QStringLiteral("stub");
    return false;
}
void Enrollment::saveLkgSubscription(const QByteArray &) { }
QByteArray Enrollment::loadLkgSubscription() { return {}; }
QString Enrollment::loadToken() { return {}; }
void Enrollment::clearToken() { }
bool Identity::ensureKeys(SecureAppSettingsRepository *, QString &) { return true; }
} // namespace avpn
