// Unit check of DesktopAwgStats.h (desktop daemon builds: the AmneziaWG status poll -> health loop gate) and of the health
// loop fed through it: a dead tunnel reaches DEAD, an idle live one does not, an old daemon changes nothing.
// QtCore only. Run: build_desktop_awg_stats.sh
#include "../DesktopAwgStats.h"
#include "../HealthLoop.h"

#include <QtGlobal>
#include <cstdio>

static int g_fail = 0;
#define CHECK(cond, name)                                                                          \
    do {                                                                                           \
        if (cond) {                                                                                \
            std::printf("OK   %s\n", name);                                                        \
        } else {                                                                                   \
            std::printf("FAIL %s\n", name);                                                        \
            ++g_fail;                                                                              \
        }                                                                                          \
    } while (0)

using namespace avpn;

static DesktopAwgSample sample(quint64 rx, quint64 tx, bool hasField, qint64 hsMs)
{
    DesktopAwgSample s;
    s.rxBytes = rx;
    s.txBytes = tx;
    s.hasHandshakeField = hasField;
    s.handshakeMs = hsMs;
    return s;
}

// A tunnel simulated second by second: the adapter polls every 2 s (DesktopAwgStats gate -> TunnelStats), the engine
// ticks every 4 s (HealthLoop::feed). The traffic model is given as functions of the time.
struct Sim {
    TunnelStats stats;
    DesktopAwgFeedState st;
    HealthLoop health;
    quint64 session = 7;
    qint64 deadAt = -1;
};

template <typename RxFn, typename TxFn, typename HsFn>
static void run(Sim &sim, qint64 t0, qint64 seconds, bool flagOn, bool hasField, RxFn rxAt, TxFn txAt, HsFn hsAt)
{
    updateHandshakeEpoch(sim.stats, t0); // the adapter's seed on Connected (epoch ~ now)
    for (qint64 t = t0; t <= t0 + seconds; ++t) {
        if ((t - t0) % 2 == 0) {
            const DesktopAwgFeed f = decideDesktopAwgFeed(flagOn, sim.session, sim.session,
                                                          sample(rxAt(t), txAt(t), hasField, hsAt(t) * 1000), sim.st);
            applyDesktopAwgFeed(sim.stats, sim.st, f);
        }
        if ((t - t0) % 4 == 0 && sim.health.feed(sim.stats, t) && sim.deadAt < 0)
            sim.deadAt = t;
    }
}

int main()
{
    // ---- the gate ----
    {
        DesktopAwgFeedState st;
        TunnelStats stats;
        DesktopAwgFeed f = decideDesktopAwgFeed(false, 1, 1, sample(100, 200, true, 5'000'000), st);
        applyDesktopAwgFeed(stats, st, f);
        CHECK(f.verdict == DesktopAwgVerdict::FlagOff && !f.feeds() && !stats.valid, "flag off -> nothing fed");
        CHECK(!st.hasPrev, "flag off -> series untouched");

        f = decideDesktopAwgFeed(true, 1, 1, sample(100, 200, false, 0), st);
        applyDesktopAwgFeed(stats, st, f);
        CHECK(f.verdict == DesktopAwgVerdict::NoHandshakeField && !stats.valid,
              "old daemon (no lastHandshakeMs) -> nothing fed");

        f = decideDesktopAwgFeed(true, 1, 2, sample(100, 200, true, 5'000'000), st);
        applyDesktopAwgFeed(stats, st, f);
        CHECK(f.verdict == DesktopAwgVerdict::StaleSession && !stats.valid, "reply of an earlier session -> dropped");

        f = decideDesktopAwgFeed(true, 3, 3, sample(1000, 2000, true, 5'000'500), st);
        applyDesktopAwgFeed(stats, st, f);
        CHECK(f.verdict == DesktopAwgVerdict::Fed, "valid reply -> fed");
        CHECK(stats.valid && stats.rxBytes == 1000 && stats.txBytes == 2000, "valid reply -> cumulatives written as is");
        CHECK(stats.latestHandshakeEpoch == 5000, "valid reply -> handshake ms -> epoch sec");

        f = decideDesktopAwgFeed(true, 3, 3, sample(1500, 2600, true, 0), st);
        applyDesktopAwgFeed(stats, st, f);
        CHECK(f.verdict == DesktopAwgVerdict::Fed && f.handshakeEpochSec == 0, "hs=0 -> unknown");
        CHECK(stats.latestHandshakeEpoch == 5000, "hs=0 never overwrites a known handshake");
        CHECK(stats.rxBytes == 1500 && stats.txBytes == 2600, "next reply -> cumulatives follow");

        // A new daemon session under the same tunnel session: counters restart from small values.
        f = decideDesktopAwgFeed(true, 3, 3, sample(10, 40, true, 6'000'000), st);
        applyDesktopAwgFeed(stats, st, f);
        CHECK(f.verdict == DesktopAwgVerdict::Rebased, "counters went down -> re-based");
        CHECK(stats.rxBytes == 1500 && stats.txBytes == 2600, "re-base sample repeats the last fed values (neutral)");
        CHECK(stats.latestHandshakeEpoch == 6000, "re-base sample still carries the handshake");
        f = decideDesktopAwgFeed(true, 3, 3, sample(110, 90, true, 6'000'000), st);
        applyDesktopAwgFeed(stats, st, f);
        CHECK(f.verdict == DesktopAwgVerdict::Fed && stats.rxBytes == 1600 && stats.txBytes == 2650,
              "after re-base -> new counters added on top (continuous series)");
        // Only one counter down is a new daemon session as well.
        f = decideDesktopAwgFeed(true, 3, 3, sample(120, 50, true, 6'000'000), st);
        CHECK(f.verdict == DesktopAwgVerdict::Rebased && f.rxBytes == 1600 && f.txBytes == 2650,
              "tx alone went down -> re-based, neutral");

        // A new tunnel session starts a fresh series (no base carried over).
        f = decideDesktopAwgFeed(true, 4, 4, sample(5, 7, true, 7'000'000), st);
        CHECK(f.verdict == DesktopAwgVerdict::Fed && f.rxBytes == 5 && f.txBytes == 7 && st.session == 4,
              "new tunnel session -> fresh series from the daemon's counters");

        f = decideDesktopAwgFeed(true, 4, 4, sample(Q_UINT64_C(1) << 62, 8, true, 7'000'000), st);
        CHECK(f.verdict == DesktopAwgVerdict::Absurd && !f.feeds() && st.lastRx == 5, "absurd counter -> dropped, series kept");

        // A stale reply after down() never touches the series of the current session.
        const DesktopAwgFeedState before = st;
        f = decideDesktopAwgFeed(true, 3, 4, sample(0, 0, true, 0), st);
        CHECK(f.verdict == DesktopAwgVerdict::StaleSession && st.lastRx == before.lastRx && st.session == 4,
              "stale reply -> current series untouched");
    }

    // ---- the server flag: opt-in, default off ----
    {
        TuningStore::set({}, {});
        CHECK(!desktopAwgLiveStatsEnabled(), "flag absent -> off (shipping the build changes nothing)");
        TuningStore::set({}, {{QStringLiteral("desktop_awg_live_stats"), true}});
        CHECK(desktopAwgLiveStatsEnabled(), "server flag on -> on");
        TuningStore::set({}, {{QStringLiteral("desktop_awg_live_stats"), false}});
        CHECK(!desktopAwgLiveStatsEnabled(), "server flag off -> off");
        TuningStore::set({}, {});
    }

    const qint64 t0 = 1'800'000'000; // connect time, epoch sec
    const int probeAge = awgProbeDeadHandshakeAgeSTuned(); // 135 by default
    const int probeCycles = awgProbeFailCyclesTuned();     // 4 by default

    // ---- the bug as it was: a tunnel that dies at t0+60, nothing fed ----
    {
        Sim sim;
        // the adapter never receives counters: TunnelStats.valid stays false (the seed alone)
        updateHandshakeEpoch(sim.stats, t0);
        for (qint64 t = t0; t <= t0 + 1800; t += 4)
            if (sim.health.feed(sim.stats, t) && sim.deadAt < 0)
                sim.deadAt = t;
        CHECK(sim.deadAt < 0, "before the fix: dead tunnel never DEAD (health loop blind)");
        CHECK(sim.health.latestHandshakeEpoch() == 0, "before the fix: handshake unknown to the loop");
        CHECK(!HealthLoop::probeDeadCorroborated(probeCycles, probeCycles, false, sim.health.latestHandshakeEpoch(),
                                                 t0 + 1800, probeAge),
              "before the fix: failing live probe never corroborated");
    }

    // ---- dead tunnel with the feed: alive until t0+60, then tx grows (keepalives, handshake initiations), rx flat ----
    {
        Sim sim;
        const qint64 death = t0 + 60;
        auto rx = [&](qint64 t) { return quint64(10'000 + 500 * (qMin(t, death) - t0)); };
        auto tx = [&](qint64 t) { return quint64(8'000 + 400 * (t - t0)); };
        auto hs = [&](qint64) { return t0; }; // the last handshake was at connect; no rekey succeeds after death
        run(sim, t0, 600, true, true, rx, tx, hs);
        CHECK(sim.deadAt > 0, "dead tunnel + feed -> DEAD");
        CHECK(sim.deadAt > t0 + 180, "dead tunnel -> not DEAD before the handshake is older than health_dead_max_age_s");
        CHECK(sim.deadAt <= t0 + 180 + 12, "dead tunnel -> DEAD within ~2 health cycles after that");
        CHECK(sim.health.latestHandshakeEpoch() == t0, "the loop knows the daemon's handshake");
        CHECK(HealthLoop::probeDeadCorroborated(probeCycles, probeCycles, false, sim.health.latestHandshakeEpoch(),
                                                t0 + probeAge + 10, probeAge),
              "dead tunnel -> failing live probe corroborated once the handshake is older than awg_probe_dead_hs_age_s");
    }

    // ---- idle live tunnel: keepalive tx every 25 s, a handshake (rx) every ~120 s, nothing else ----
    {
        Sim sim;
        auto lastHs = [&](qint64 t) { return t0 + ((t - t0) / 120) * 120; };
        auto rx = [&](qint64 t) { return quint64(1'000 + 92 * ((t - t0) / 120)); };
        auto tx = [&](qint64 t) { return quint64(1'000 + 32 * ((t - t0) / 25) + 148 * ((t - t0) / 120)); };
        run(sim, t0, 1800, true, true, rx, tx, lastHs);
        CHECK(sim.deadAt < 0, "idle live tunnel (hs refreshed every 120 s) -> never DEAD in 30 min");
        bool corroborated = false;
        for (qint64 t = t0; t <= t0 + 1800; t += 4)
            corroborated = corroborated
                           || HealthLoop::probeDeadCorroborated(probeCycles, probeCycles, false, lastHs(t), t, probeAge);
        CHECK(!corroborated, "idle live tunnel -> a failing probe is never corroborated by its handshake");
    }

    // ---- why the field is required: a LIVE tunnel whose user traffic gets no answer (one-way sends to a destination
    // that does not reply: tx grows every second, rx only from the handshakes every ~120 s) ----
    {
        auto lastHs = [&](qint64 t) { return t0 + ((t - t0) / 120) * 120; };
        auto rx = [&](qint64 t) { return quint64(1'000 + 92 * ((t - t0) / 120)); };
        auto tx = [&](qint64 t) { return quint64(1'000 + 120 * (t - t0)); };
        Sim withField;
        run(withField, t0, 1800, true, true, rx, tx, lastHs);
        CHECK(withField.deadAt < 0, "live tunnel, unanswered traffic, fresh handshakes -> never DEAD");

        Sim sim;
        // what feeding an old daemon's counters would do: valid stats, handshake = the Connected seed forever
        updateHandshakeEpoch(sim.stats, t0);
        for (qint64 t = t0; t <= t0 + 1800; ++t) {
            if ((t - t0) % 2 == 0) {
                sim.stats.rxBytes = qint64(rx(t));
                sim.stats.txBytes = qint64(tx(t));
                sim.stats.valid = true;
            }
            if ((t - t0) % 4 == 0 && sim.health.feed(sim.stats, t) && sim.deadAt < 0)
                sim.deadAt = t;
        }
        CHECK(sim.deadAt > 0, "control: the same counters without a handshake (seed only) -> false DEAD");

        Sim gated;
        run(gated, t0, 1800, true, false, rx, tx, [&](qint64) { return qint64(0); });
        CHECK(gated.deadAt < 0 && !gated.stats.valid, "old daemon through the gate -> nothing fed, never DEAD");

        Sim off;
        auto hs = [&](qint64) { return t0; };
        auto deadTx = [&](qint64 t) { return quint64(8'000 + 400 * (t - t0)); };
        run(off, t0, 1800, false, true, [&](qint64) { return quint64(10'000); }, deadTx, hs);
        CHECK(off.deadAt < 0 && !off.stats.valid, "flag off -> dead tunnel behaves as before the fix");
    }

    // ---- a daemon restart mid-session does not make up a bad cycle ----
    {
        Sim sim;
        const qint64 restart = t0 + 100;
        auto rx = [&](qint64 t) { return t < restart ? quint64(50'000 + 300 * (t - t0)) : quint64(20 + 300 * (t - restart)); };
        auto tx = [&](qint64 t) { return t < restart ? quint64(40'000 + 200 * (t - t0)) : quint64(30 + 200 * (t - restart)); };
        auto hs = [&](qint64 t) { return t < restart ? t0 : restart; };
        run(sim, t0, 600, true, true, rx, tx, hs);
        CHECK(sim.deadAt < 0 && sim.health.badCycles() == 0, "daemon restart (counters reset) -> no false DEAD");
    }

    // ---- the switch rolled back mid-session (review of PR #35: Sol F3, Neon F1) ----
    {
        // Fed for a while (hs = t0), then the operator turns the switch off; the tunnel stays up and alive, its live
        // probe starts failing for an unrelated reason (probe targets unreachable) long after t0.
        Sim sim;
        auto rx = [&](qint64 t) { return quint64(10'000 + 500 * (t - t0)); };
        auto tx = [&](qint64 t) { return quint64(8'000 + 400 * (t - t0)); };
        run(sim, t0, 60, true, true, rx, tx, [&](qint64) { return t0; });
        CHECK(sim.stats.valid && sim.health.latestHandshakeEpoch() == t0, "rollback: fed before the switch goes off");
        const qint64 later = t0 + probeAge + 300;
        CHECK(HealthLoop::probeDeadCorroborated(probeCycles, probeCycles, false, sim.health.latestHandshakeEpoch(), later,
                                                probeAge),
              "rollback control: without the withdraw the frozen handshake corroborates a failing probe");
        // The adapter's withdraw on the config apply + the engine's HealthLoop::reset it asks for.
        CHECK(withdrawDesktopAwgFeed(sim.stats, sim.st), "rollback: withdraw reports something put back");
        sim.health.reset();
        CHECK(!sim.stats.valid && sim.stats.rxBytes == 0 && sim.stats.txBytes == 0, "rollback: counters and valid as before");
        CHECK(sim.stats.latestHandshakeEpoch == t0, "rollback: the Connected seed is back (what the build before held)");
        CHECK(!sim.st.applied && !sim.st.hasPrev, "rollback: series forgotten");
        // The rest of the session runs with the switch off: polls are not even asked, a late reply is FlagOff.
        for (qint64 t = t0 + 64; t <= later; ++t) {
            if ((t - t0) % 2 == 0)
                applyDesktopAwgFeed(sim.stats, sim.st,
                                    decideDesktopAwgFeed(false, sim.session, sim.session, sample(rx(t), tx(t), true, t0 * 1000),
                                                         sim.st));
            if ((t - t0) % 4 == 0 && sim.health.feed(sim.stats, t) && sim.deadAt < 0)
                sim.deadAt = t;
        }
        CHECK(sim.deadAt < 0 && sim.health.latestHandshakeEpoch() == 0, "rollback: the loop is blind again, as before");
        CHECK(!HealthLoop::probeDeadCorroborated(probeCycles, probeCycles, false, sim.health.latestHandshakeEpoch(), later,
                                                 probeAge),
              "rollback: a failing probe is never corroborated after the switch went off");
        CHECK(!withdrawDesktopAwgFeed(sim.stats, sim.st) && sim.stats.latestHandshakeEpoch == t0,
              "rollback: a second withdraw changes nothing");

        // Switch never on: the withdraw is a no-op on the stats (the off build stays as before).
        TunnelStats untouched;
        updateHandshakeEpoch(untouched, t0);
        DesktopAwgFeedState none;
        const DesktopAwgFeed offFeed = decideDesktopAwgFeed(false, 1, 1, sample(5, 5, true, 1), none);
        applyDesktopAwgFeed(untouched, none, offFeed);
        CHECK(!withdrawDesktopAwgFeed(untouched, none) && !untouched.valid && untouched.latestHandshakeEpoch == t0,
              "switch never on -> withdraw changes nothing");

        // The pre-feed snapshot survives a re-start of the series (a later tunnel session without down()).
        TunnelStats s2;
        updateHandshakeEpoch(s2, t0);
        DesktopAwgFeedState st2;
        applyDesktopAwgFeed(s2, st2, decideDesktopAwgFeed(true, 1, 1, sample(100, 100, true, (t0 + 5) * 1000), st2));
        applyDesktopAwgFeed(s2, st2, decideDesktopAwgFeed(true, 2, 2, sample(10, 10, true, (t0 + 9) * 1000), st2));
        CHECK(s2.latestHandshakeEpoch == t0 + 9 && st2.session == 2, "series re-start: second session fed");
        CHECK(withdrawDesktopAwgFeed(s2, st2) && !s2.valid && s2.latestHandshakeEpoch == t0,
              "series re-start: withdraw still puts back the stats from before the first feed");
    }

    if (g_fail) {
        std::printf("FAILED: %d\n", g_fail);
        return 1;
    }
    std::printf("ALL OK\n");
    return 0;
}
