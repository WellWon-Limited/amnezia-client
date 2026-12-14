package org.amnezia.vpn.util

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import org.amnezia.vpn.util.TribeServiceWatch.Decision
import org.amnezia.vpn.util.TribeServiceWatch.Phase

// AVPN (reliability audit 12.12.2026 F4, CONNECT-INVARIANTS §20a): the service-side dead-tunnel watch (TribeServiceWatch.kt).
class TribeServiceWatchTest {

    private val on = ServiceWatchConfig(on = true)

    /** A session looked at every 5 s; the clock and the phase are moved by the test. */
    private class Look(val watch: TribeServiceWatch = TribeServiceWatch()) {
        var now = 1_000_000L
        var phase = Phase.STARTING
        var phaseSince = now
        var app = false
        var uplink = true
        var awg = true
        var stall = -1L
        var rx = 0L
        var hs = 0L
        fun enter(p: Phase) { phase = p; phaseSince = now }
        fun at(cfg: ServiceWatchConfig): Decision =
            watch.decide(TribeServiceWatch.Sample(now, phase, phaseSince, app, uplink, awg, stall, rx, hs), cfg)
        fun after(ms: Long, cfg: ServiceWatchConfig): Decision { now += ms; return at(cfg) }
        /** Every 5 s for [ms]: the decisions that were re-ups. */
        fun run(ms: Long, cfg: ServiceWatchConfig, onReup: (Decision.Reup) -> Unit = {}): List<Decision.Reup> {
            val out = mutableListOf<Decision.Reup>()
            var t = 0L
            while (t < ms) {
                t += 5000
                val d = after(5000, cfg)
                if (d is Decision.Reup) { out += d; onReup(d) }
            }
            return out
        }
    }

    @Test
    fun failedRebuildKeepsTheDeadlineAndBackoff() {
        assertTrue(!TribeServiceWatch.keepRebuild(ServiceWatchConfig.OFF, true, false))
        assertTrue(!TribeServiceWatch.keepRebuild(on, true, true))
        assertTrue(!TribeServiceWatch.keepRebuild(on, false, false))
        assertTrue(TribeServiceWatch.keepRebuild(on, true, false))
        val l = Look()
        l.enter(Phase.UP)
        l.stall = 25
        assertEquals("stall", assertIs<Decision.Reup>(l.at(on)).cause)
        l.enter(Phase.STARTING)
        assertEquals(Decision.None("wait"), l.after(20_000, on))
        assertEquals(Decision.Reup(2, "no_handshake", 60_000), l.after(10_000, on))
        val network = Look()
        assertIs<Decision.None>(network.after(19_999, on))
        assertEquals(Decision.Reup(1, "no_handshake", 30_000), network.after(1, on))
    }

    @Test
    fun deathAndUnregisterReleaseOnlyTheirOwnRegistration() {
        val clients = ServiceClients<Int, Any>()
        val first = Any()
        val second = Any()
        var unlinked = 0
        clients.register(1, first) { unlinked++ }
        clients.register(1, second) { unlinked++ }
        assertEquals(1, unlinked)
        assertTrue(clients.unregister(1, first) == null)
        assertTrue(clients[1] === second)
        val l = Look()
        l.app = clients.isNotEmpty()
        assertEquals(Decision.None("app"), l.after(60_000, on))
        clients.unregister(1, second)?.let { l.watch.appSeen(l.now) }
        assertTrue(clients.unregister(1) == null)
        assertEquals(2, unlinked)
        l.app = clients.isNotEmpty()
        assertEquals(Decision.None("app"), l.after(19_999, on))
        assertIs<Decision.Reup>(l.after(1, on))
    }

    @Test
    fun switchOffNeverActs() {
        val l = Look()
        assertTrue(l.run(10 * 60_000, ServiceWatchConfig.OFF).isEmpty())
        l.enter(Phase.UP); l.stall = 300
        assertTrue(l.run(10 * 60_000, ServiceWatchConfig.OFF).isEmpty())
    }

    @Test
    fun alwaysOnStartOfADeadNodeIsReuppedWithBackoffAndNeverStops() {
        // an Always-on / boot start: no app ever registered, the first handshake never comes
        val l = Look()
        val times = mutableListOf<Long>()
        val reups = l.run(10 * 60_000, on) { times += l.now; l.enter(Phase.STARTING) } // the re-up: RECONNECTING again
        assertEquals("no_handshake", reups.first().cause)
        assertEquals(1_000_000L + 20_000, times[0])       // the start deadline (20 s), not before
        assertEquals(30_000L, times[1] - times[0])        // D1: 30 / 60 / 120 / 120 ...
        assertEquals(60_000L, times[2] - times[1])
        assertEquals(120_000L, times[3] - times[2])
        assertEquals(120_000L, times[4] - times[3])
        assertTrue(reups.size >= 6)                       // it never gives up (the VPN stays on)
    }

    @Test
    fun aHandshakeWithinTheDeadlineIsLeftAlone() {
        val l = Look()
        l.after(15_000, on)
        l.enter(Phase.UP); l.stall = 0; l.hs = 100; l.rx = 1000
        assertTrue(l.run(30 * 60_000, on) { }.isEmpty())
    }

    @Test
    fun theAppOwnsTheTunnelWhileRegisteredAndForTheDeadlineAfter() {
        val l = Look(); l.app = true
        assertTrue(l.run(5 * 60_000, on).isEmpty())       // a connect the app's engine runs: its own deadlines
        l.app = false; l.watch.appSeen(l.now)              // the activity unbinds (onStop)
        assertIs<Decision.None>(l.after(15_000, on))       // still the app's: its engine may finish the attempt
        assertIs<Decision.Reup>(l.after(5_000, on))        // 20 s after it left: the service acts
    }

    @Test
    fun aStallUnderDemandIsReuppedAndDataBackEndsTheEpisode() {
        val l = Look(); l.enter(Phase.UP); l.hs = 100; l.rx = 50_000; l.stall = 0
        l.after(5_000, on)
        l.stall = 15
        assertIs<Decision.None>(l.after(5_000, on))        // 15 s < 20 s
        l.stall = 20
        val d = l.after(5_000, on)
        assertIs<Decision.Reup>(d); assertEquals("stall", d.cause); assertEquals(1, d.attempt)
        // the re-up: reconnecting, then a handshake on the new handle, and data comes back
        l.enter(Phase.STARTING); l.stall = -1; l.rx = 0; l.hs = 0
        l.after(3_000, on)
        l.enter(Phase.UP); l.hs = 200; l.rx = 300; l.stall = 0
        l.after(2_000, on)
        l.rx = 9_000
        l.after(5_000, on)
        assertEquals(0, l.watch.episodeAttempts)           // data: the episode is over
        l.stall = 25                                       // a new stall later starts at attempt 1 again, at once
        val again = l.after(5_000, on)
        assertIs<Decision.Reup>(again); assertEquals(1, again.attempt)
    }

    @Test
    fun handshakesWithoutDataDoNotEndTheEpisode() {
        // the operator lets handshakes through and drops data: rx grows by handshake responses only
        val l = Look(); l.enter(Phase.UP); l.hs = 100; l.rx = 1_000; l.stall = 30
        assertIs<Decision.Reup>(l.after(5_000, on))
        repeat(5) { l.hs += 5; l.rx += 92; l.after(5_000, on) } // 25 s: handshakes only, still stalled
        assertEquals(1, l.watch.episodeAttempts)
        val d = l.after(5_000, on)                          // 30 s after the first action: the second one
        assertIs<Decision.Reup>(d); assertEquals(2, d.attempt)
    }

    @Test
    fun anIdleTunnelIsNeverTouched() {
        val l = Look(); l.enter(Phase.UP); l.hs = 100; l.rx = 1000; l.stall = 0 // nobody sends: verdict 0
        assertTrue(l.run(60 * 60_000, on).isEmpty())
    }

    @Test
    fun noUplinkWaitsForTheNetwork() {
        val l = Look(); l.uplink = false
        assertTrue(l.run(5 * 60_000, on).isEmpty())
        l.uplink = true
        assertIs<Decision.Reup>(l.after(5_000, on))
    }

    @Test
    fun xrayIsNotReupped() {
        val l = Look(); l.awg = false; l.enter(Phase.UP); l.stall = 60
        assertTrue(l.run(5 * 60_000, on).isEmpty())
    }

    @Test
    fun theSessionEndingEndsTheEpisode() {
        val l = Look()
        l.run(60_000, on) { l.enter(Phase.STARTING) }
        assertTrue(l.watch.episodeAttempts > 0)
        l.enter(Phase.DOWN); l.after(5_000, on)
        assertEquals(0, l.watch.episodeAttempts)
    }

    @Test
    fun theConfigFileIsReadWithClamps() {
        assertEquals(ServiceWatchConfig.OFF, ServiceWatchConfig.parse(null))
        assertEquals(ServiceWatchConfig.OFF, ServiceWatchConfig.parse(""))
        assertEquals(ServiceWatchConfig.OFF, ServiceWatchConfig.parse("garbage"))
        assertEquals(ServiceWatchConfig.OFF, ServiceWatchConfig.parse("{\"on\":false,\"stall_s\":30}"))
        assertEquals(on, ServiceWatchConfig.parse("{\"on\":true}"))
        val c = ServiceWatchConfig.parse("{\"on\":true,\"start_deadline_s\":1,\"stall_s\":1000,\"backoff_s\":45,\"backoff_max_s\":10}")
        assertEquals(10_000L, c.startDeadlineMs)            // clamped up
        assertEquals(120_000L, c.stallMs)                   // clamped down
        assertEquals(45_000L, c.backoffMs)
        assertEquals(45_000L, c.backoffMaxMs)               // never below the first backoff
        assertEquals("tribe-service-watch.json", ServiceWatchConfig.FILE) // avpn::kAndroidServiceWatchFile
    }

    // review of PR #38 (Sol F5, Neon F1): an UP look without a statistics read keeps the last valid baseline
    @Test
    fun aMissingReadDoesNotResetTheBaselineOrTheBackoff() {
        val l = Look(); l.enter(Phase.UP); l.hs = 100; l.rx = 50_000; l.stall = 30
        assertIs<Decision.Reup>(l.after(5_000, on))          // attempt 1; the next one is allowed 30 s later
        l.after(5_000, on)                                   // a valid stalled look: baseline 50_000
        val rx = l.rx; val hs = l.hs
        l.stall = -1; l.rx = 0; l.hs = 0                      // the sampler is late (sleep, Doze): no read
        assertIs<Decision.None>(l.after(5_000, on))
        l.stall = 30; l.rx = rx; l.hs = hs                    // the read again: the same lifetime counters, no new data
        assertIs<Decision.None>(l.after(5_000, on))          // 15 s after attempt 1: still waiting, never attempt 1 again
        assertEquals(1, l.watch.episodeAttempts)
        val d = l.after(15_000, on)                          // 30 s after attempt 1: the second action
        assertIs<Decision.Reup>(d); assertEquals(2, d.attempt)
    }

    @Test
    fun theFirstReadAfterARebuildIsTheBaselineEvenAfterAMissingLook() {
        val l = Look(); l.enter(Phase.UP); l.hs = 100; l.rx = 50_000; l.stall = 30
        assertIs<Decision.Reup>(l.after(5_000, on))
        l.enter(Phase.STARTING); l.stall = -1; l.rx = 0; l.hs = 0
        l.after(3_000, on)
        l.enter(Phase.UP)                                    // connected, the sampler has not read yet
        l.after(2_000, on)
        l.hs = 200; l.rx = 40_000; l.stall = 30              // the first read: handshakes and a stall, no data after it
        l.after(5_000, on)
        assertEquals(1, l.watch.episodeAttempts)             // never compared with zeros: the episode goes on
    }

    // review of PR #38 (Neon F2): a re-up from RECONNECTING (the state does not change, phaseSince stays) waits for the
    // start deadline again
    @Test
    fun aReupFromReconnectingWaitsForTheStartDeadlineAgain() {
        val cfg = ServiceWatchConfig(on = true, startDeadlineMs = 60_000, backoffMs = 30_000, backoffMaxMs = 120_000)
        val l = Look()
        val times = mutableListOf<Long>()
        l.run(5 * 60_000, cfg) { times += l.now }           // no enter(): the service's phaseSince never moves
        assertEquals(1_000_000L + 60_000, times[0])
        assertEquals(60_000L, times[1] - times[0])           // the deadline (60 s), not the backoff (30 s)
        assertEquals(60_000L, times[2] - times[1])
        assertEquals(120_000L, times[3] - times[2])          // then the backoff, once it is the longer wait
    }

    // review of PR #38 (Sol F7, Neon F3): the network is queried only when the watch can act on it
    @Test
    fun theUplinkIsQueriedOnlyWhenTheWatchCanAct() {
        assertTrue(TribeServiceWatch.needsUplink(on, true, Phase.STARTING, false))
        assertTrue(TribeServiceWatch.needsUplink(on, true, Phase.UP, false))
        assertTrue(!TribeServiceWatch.needsUplink(ServiceWatchConfig.OFF, true, Phase.UP, false))
        assertTrue(!TribeServiceWatch.needsUplink(on, false, Phase.UP, false))
        assertTrue(!TribeServiceWatch.needsUplink(on, true, Phase.DOWN, false))
        assertTrue(!TribeServiceWatch.needsUplink(on, true, Phase.UP, true))
        // where it is not queried the decision does not depend on it
        for (cfg in listOf(on, ServiceWatchConfig.OFF)) for (awg in listOf(true, false)) for (app in listOf(true, false))
            for (phase in Phase.values()) {
                if (TribeServiceWatch.needsUplink(cfg, awg, phase, app)) continue
                fun d(uplink: Boolean): Decision {
                    val w = TribeServiceWatch()
                    return w.decide(TribeServiceWatch.Sample(1_000_000, phase, 0, app, uplink, awg, 60, 0, 0), cfg)
                }
                assertEquals(d(true), d(false))
            }
    }
}
