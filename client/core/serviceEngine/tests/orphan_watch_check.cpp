// F9 (reliability audit 12.12.2026) - the desktop service's watch of a session that no app is attached to
// (client/daemon/orphanwatchpolicy.h) and the session switch that carries it (client/daemon/tribesessionflags.h).
// Build + run: tests/build_orphan_watch.sh
#include "../../../daemon/orphanwatchpolicy.h"
#include "../../../daemon/tribesessionflags.h"

#include <cstdio>

using namespace avpn;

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

namespace {
// A simulated orphan session ticking every 10 s.
struct Sim {
    OrphanWatchState st;
    OrphanWatchInput in;
    qint64 t = 1'000'000'000;
    Sim()
    {
        in.sessionUp = true;
        in.uplink = OrphanUplink::Up;
        in.handshakeMs = t;
        in.nowMs = t;
    }
    OrphanAction tick(qint64 txDelta, qint64 rxDelta)
    {
        t += kOrphanWatchTickMs;
        in.nowMs = t;
        in.txBytes += quint64(txDelta);
        in.rxBytes += quint64(rxDelta);
        return decideOrphanWatch(in, st);
    }
};
} // namespace

static void testAttachedNeverActs()
{
    Sim s;
    s.in.appAttached = true;
    s.in.handshakeMs = 1; // ancient
    for (int i = 0; i < 100; ++i)
        CHECK(s.tick(1000, 0) == OrphanAction::None, "an attached app owns the session: the watch never acts");
}

static void testAliveWithKeepaliveNeverActs()
{
    Sim s;
    CHECK(s.tick(0, 0) == OrphanAction::StartWatch, "first orphan tick = baseline");
    int stops = 0, rebinds = 0;
    for (int i = 0; i < 180; ++i) { // 30 min: keepalive tx every tick, a handshake every 120 s, no rx (idle)
        if (i % 12 == 0)
            s.in.handshakeMs = s.t;
        const OrphanAction a = s.tick(148, 0);
        stops += a == OrphanAction::Stop;
        rebinds += a == OrphanAction::Rebind;
    }
    CHECK(stops == 0 && rebinds == 0, "idle live tunnel (handshake renewed every 2 min) is never touched");
}

static void testIdleWithoutTrafficNeverActs()
{
    Sim s;
    s.tick(0, 0);
    int acts = 0;
    for (int i = 0; i < 360; ++i) // 1 h, nothing sent, the handshake ages
        acts += s.tick(0, 0) != OrphanAction::None;
    CHECK(acts == 0, "nobody sends: an old handshake alone is no verdict");
}

static qint64 runDeadUntil(Sim &s, OrphanAction want, int maxTicks, int *ticksOut)
{
    for (int i = 1; i <= maxTicks; ++i) {
        const OrphanAction a = s.tick(500, 0);
        if (a == want) {
            *ticksOut = i;
            return s.t;
        }
    }
    *ticksOut = -1;
    return 0;
}

static void testDeadLadder()
{
    Sim s;
    s.tick(0, 0); // baseline, handshake fresh at start
    const qint64 died = s.in.handshakeMs;
    int ticks = 0;
    const qint64 tRebind = runDeadUntil(s, OrphanAction::Rebind, 100, &ticks);
    CHECK(ticks > 0, "dead session: a rebind comes");
    CHECK(tRebind - died > kOrphanDeadHandshakeAgeMs, "not before the handshake is older than 180 s");
    CHECK(tRebind - died <= kOrphanDeadHandshakeAgeMs + 3 * kOrphanWatchTickMs, "and within ~2 ticks after that");
    const qint64 tStop = runDeadUntil(s, OrphanAction::Stop, 100, &ticks);
    CHECK(ticks > 0, "still dead after the rebind: a clean stop");
    CHECK(tStop - tRebind >= kOrphanRebindWaitMs, "not before 60 s after the rebind");
    CHECK(tStop - died <= 5 * 60 * 1000, "the computer is back online within 5 min of the node dying");
    std::printf("  dead ladder: rebind at %llds, stop at %llds after the last handshake\n",
                (long long)((tRebind - died) / 1000), (long long)((tStop - died) / 1000));
}

static void testRebindHeals()
{
    Sim s;
    s.tick(0, 0);
    int ticks = 0;
    runDeadUntil(s, OrphanAction::Rebind, 100, &ticks);
    s.in.handshakeMs = s.t + 2000; // the new port got through
    CHECK(s.tick(500, 300) == OrphanAction::None, "healed by the rebind");
    CHECK(!s.st.rebound, "the ladder starts over");
    int stops = 0;
    for (int i = 0; i < 6; ++i) {
        s.in.handshakeMs = s.t;
        stops += s.tick(500, 300) == OrphanAction::Stop;
    }
    CHECK(stops == 0, "a healed session is not stopped");
}

static void testKillSwitchHolds()
{
    Sim s;
    s.in.killSwitch = true;
    s.tick(0, 0);
    int holds = 0, stops = 0, rebinds = 0;
    for (int i = 0; i < 200; ++i) {
        const OrphanAction a = s.tick(500, 0);
        holds += a == OrphanAction::HoldKillSwitch;
        stops += a == OrphanAction::Stop;
        rebinds += a == OrphanAction::Rebind;
    }
    CHECK(rebinds == 1, "kill switch: the rebind still runs (it keeps the VPN)");
    CHECK(holds == 1 && stops == 0, "kill switch: never stopped, held and logged once");
}

static void testUplinkDownAndUnknown()
{
    Sim down;
    down.in.uplink = OrphanUplink::Down;
    down.tick(0, 0);
    int actsDown = 0;
    for (int i = 0; i < 200; ++i)
        actsDown += down.tick(500, 0) != OrphanAction::None;
    CHECK(actsDown == 0, "no physical network: nothing is judged");

    Sim unk;
    unk.in.uplink = OrphanUplink::Unknown;
    unk.tick(0, 0);
    int stops = 0, rebinds = 0;
    for (int i = 0; i < 200; ++i) {
        const OrphanAction a = unk.tick(500, 0);
        stops += a == OrphanAction::Stop;
        rebinds += a == OrphanAction::Rebind;
    }
    CHECK(rebinds == 1 && stops == 0, "unknown uplink: a rebind, never a stop on a guess");
}

static void testAttachResets()
{
    Sim s;
    s.tick(0, 0);
    int ticks = 0;
    runDeadUntil(s, OrphanAction::Rebind, 100, &ticks);
    s.in.appAttached = true;
    CHECK(s.tick(500, 0) == OrphanAction::None, "the app is back: it decides");
    CHECK(!s.st.watching, "state cleared");
    s.in.appAttached = false;
    CHECK(s.tick(500, 0) == OrphanAction::StartWatch, "the app left again: a fresh baseline");
    CHECK(s.tick(500, 0) != OrphanAction::Stop, "no stop carried over from the previous episode");
}

static void testSessionEndsResets()
{
    Sim s;
    s.tick(0, 0);
    s.in.sessionUp = false; // deactivated (our stop or the app's)
    CHECK(s.tick(0, 0) == OrphanAction::None && !s.st.watching, "no session: nothing to watch");
}

// Review f-20261212-204033-c36a F2: a verdict needs tx growing on the tick it is taken; old evidence does not stop.
static void testNoVerdictOnOldEvidence()
{
    Sim s;
    s.tick(0, 0);
    int ticks = 0;
    runDeadUntil(s, OrphanAction::Rebind, 100, &ticks);
    CHECK(ticks > 0, "rebind");
    CHECK(s.tick(500, 0) == OrphanAction::None && s.tick(500, 0) == OrphanAction::None, "two bad ticks early in the wait");
    int stops = 0;
    for (int i = 0; i < 30; ++i) // then quiet for 5 min: nobody sends, nothing proves the path dead now
        stops += s.tick(0, 0) == OrphanAction::Stop;
    CHECK(stops == 0, "an idle tunnel is not stopped on traffic seen early in the rebind wait");
    CHECK(s.tick(500, 0) == OrphanAction::None && s.tick(500, 0) == OrphanAction::Stop,
          "two fresh bad ticks in a row with the old handshake: the stop is due");
}

// Followup f-20261212-210931-ecf2 F2: bursts separated by quiet ticks are not two bad ticks in a row.
static void testSeparatedBurstsDoNotAct()
{
    Sim s;
    s.tick(0, 0);
    s.in.handshakeMs = s.t - 10 * 60 * 1000; // long dead
    int acts = 0;
    for (int i = 0; i < 60; ++i) // 10 min: a burst every other tick
        acts += s.tick(i % 2 == 0 ? 500 : 0, 0) != OrphanAction::None;
    CHECK(acts == 0, "scattered tx never makes two bad ticks in a row: no rebind, no stop");
    CHECK(s.tick(500, 0) == OrphanAction::None && s.tick(500, 0) == OrphanAction::Rebind, "two in a row: the rebind");
}

// Review f-20261212-204054-a61a F2: a tick without the peer's counters is no reading.
static void testMissingPeerIsNoReading()
{
    Sim s;
    s.tick(0, 0);
    s.tick(500, 0);
    s.in.handshakeMs = s.t - 10 * 60 * 1000; // dead
    const quint64 tx = s.in.txBytes, rx = s.in.rxBytes = 7000;
    s.st.prevRx = rx;
    OrphanWatchInput miss = s.in;
    miss.peerRead = false;
    miss.txBytes = 0;
    miss.rxBytes = 0;
    miss.nowMs = s.t + kOrphanWatchTickMs;
    CHECK(decideOrphanWatch(miss, s.st) == OrphanAction::None, "UAPI miss: nothing judged");
    CHECK(s.st.prevTx == tx && s.st.prevRx == rx, "the counters' baseline is kept (not reset to 0)");
    s.t += kOrphanWatchTickMs;
    int ticks = 0;
    runDeadUntil(s, OrphanAction::Rebind, 10, &ticks);
    CHECK(ticks > 0, "the next real readings keep the dead ladder going (no false 'rx grew')");
}

// Review f-20261212-204054-a61a F3: an offline period restarts the ladder for the network that comes back.
static void testOfflineRestartsLadder()
{
    Sim s;
    s.tick(0, 0);
    int ticks = 0;
    runDeadUntil(s, OrphanAction::Rebind, 100, &ticks);
    s.in.uplink = OrphanUplink::Down;
    for (int i = 0; i < 12; ++i) // 2 min offline
        s.tick(500, 0);
    s.in.uplink = OrphanUplink::Up;
    int rebinds = 0, stopsBeforeRebind = 0;
    for (int i = 0; i < 40 && rebinds == 0; ++i) {
        const OrphanAction a = s.tick(500, 0);
        rebinds += a == OrphanAction::Rebind;
        stopsBeforeRebind += a == OrphanAction::Stop;
    }
    CHECK(rebinds == 1 && stopsBeforeRebind == 0, "back online: a rebind on the new network first, no immediate stop");
}

// Review f-20261212-204033-c36a F3: an app that attached and left between two ticks ends the episode.
static void testBriefAttachEndsEpisode()
{
    Sim s;
    s.tick(0, 0);
    int ticks = 0;
    runDeadUntil(s, OrphanAction::Rebind, 100, &ticks);
    s.in.attachEpoch += 1; // attached and detached within one tick
    CHECK(s.tick(500, 0) == OrphanAction::None && !s.st.watching, "the episode ends");
    CHECK(s.tick(500, 0) == OrphanAction::StartWatch, "a fresh baseline after the app left");
    int stopsEarly = 0;
    for (int i = 0; i < 3; ++i)
        stopsEarly += s.tick(500, 0) == OrphanAction::Stop;
    CHECK(stopsEarly == 0, "no stop carried over from the previous episode");
}

static void testSessionFlag()
{
    QJsonObject on;
    on.insert(QLatin1String(kSessionKeyOrphanWatch), true);
    CHECK(parseTribeSessionFlags(on).orphanWatch, "key true = on");
    CHECK(!parseTribeSessionFlags(QJsonObject()).orphanWatch, "absent (older app) = off");
    QJsonObject json;
    insertTribeSessionFlags(json, [](const char *k) { return QString::fromLatin1(k).startsWith(QLatin1String("orphan_watch_")); });
#if defined(Q_OS_MACOS) && !defined(MACOS_NE)
    CHECK(json.value(QLatin1String(kSessionKeyOrphanWatch)).toBool(), "macOS daemon build passes orphan_watch_macos");
#endif
}

int main()
{
    testAttachedNeverActs();
    testAliveWithKeepaliveNeverActs();
    testIdleWithoutTrafficNeverActs();
    testDeadLadder();
    testRebindHeals();
    testKillSwitchHolds();
    testUplinkDownAndUnknown();
    testAttachResets();
    testSessionEndsResets();
    testSessionFlag();
    testNoVerdictOnOldEvidence();
    testSeparatedBurstsDoNotAct();
    testMissingPeerIsNoReading();
    testOfflineRestartsLadder();
    testBriefAttachEndsEpisode();
    std::printf("orphan_watch_check: %d checks, %d failed\n", g_checks, g_fail);
    if (g_fail == 0)
        std::printf("ALL OK\n");
    return g_fail == 0 ? 0 : 1;
}
