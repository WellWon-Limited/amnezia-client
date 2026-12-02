package org.amnezia.vpn.util

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

// AVPN (AND-76, 02.12.2026): the AmneziaWG stall verdict of the Android service (TribeDataStall.kt), the iOS extension's
// data_stall_s for a tunnel without a repair ladder. Emulator round 143 (emu-3 B2b): a dead AmneziaWG session with no
// network change stayed "Connected, but traffic is not getting through" for minutes - the app's engine had no AmneziaWG
// input on Android to corroborate its failing live probe.
class TribeDataStallTest {

    /** A session sampled every second: [rx]/[tx] as functions of the second; the handshake time as given. */
    private class Session(traffic: TribeServiceTraffic = TribeServiceTraffic.PLAIN) {
        val stall = TribeDataStall(traffic)
        var t = 1_000_000L
        var rx = 10_000L
        var tx = 10_000L
        var hs = 1_000L
        fun second(rxDelta: Long, txDelta: Long, handshakeAt: Long? = null): Long {
            t += 1000; rx += rxDelta; tx += txDelta
            if (handshakeAt != null) hs = handshakeAt
            stall.observe(t, rx, tx, hs)
            return stall.verdictSec(t)
        }
        fun start() = stall.observe(t, rx, tx, hs)
    }

    @Test
    fun aHealthyFlowIsNeverStalled() {
        val s = Session(); s.start()
        repeat(120) { assertEquals(0L, s.second(rxDelta = 3000, txDelta = 1500)) }
    }

    @Test
    fun aDeadPathUnderDemandIsReportedFromTheLastData() {
        val s = Session(); s.start()
        repeat(10) { s.second(3000, 1500) }          // data until second 10
        val verdicts = (1..40).map { s.second(0, 2000) } // then nothing comes back while the person sends
        assertEquals(0L, verdicts[2])                 // 3 s: not stalled yet (4 s rule)
        assertEquals(4L, verdicts[3])                 // 4 s without data, 8 KiB out: stalled, 4 s since the last data
        assertEquals(40L, verdicts.last())            // counted from the last data, not from the stall
    }

    @Test
    fun anIdleTunnelIsNeverReported() {
        val s = Session(); s.start()
        repeat(10) { s.second(3000, 1500) }
        // only keepalives go out (32 B every 25 s), nothing comes back: no demand, no stall
        for (i in 1..300) assertEquals(0L, s.second(0, if (i % 25 == 0) 32 else 0))
    }

    @Test
    fun handshakesThatCompleteAreNotData() {
        // the operator lets the handshake through and freezes the data (TODO-PLATFORMS AND-76): the server's handshake
        // responses add to rx, but the handshake time moves with them - not data
        val s = Session(); s.start()
        repeat(5) { s.second(3000, 1500) }
        var last = 0L
        for (i in 1..60) {
            val hs = if (i % 5 == 0) s.hs + 5 else null
            last = s.second(if (hs != null) 92 else 0, 2000, hs)
        }
        assertEquals(60L, last)
    }

    @Test
    fun dataBetweenStallsStartsTheWaitOver() {
        // Review of 145: the wait starts with the unanswered demand, and any answer ends it - a path that still answers
        // now and then is judged by the live probe, not by this number alone
        val s = Session(); s.start()
        repeat(10) { s.second(3000, 1500) }
        repeat(20) { s.second(0, 2000) }               // stalled
        assertEquals(0L, s.second(4000, 2000))         // a burst: not stalled now (data came in)
        repeat(3) { s.second(0, 2000) }
        val v = s.second(0, 2000)                      // stalled again: 4 s later
        assertEquals(4L, v)                            // counted from the demand after the burst
    }

    @Test
    fun aBurstAfterAnIdleMinuteAnsweredInTheNextSampleIsNoStall() {
        // Review of 145 (F1): 60 s of reading (nothing sent), then a QUIC burst whose reply lands one sample later. Before:
        // stalled at once with a verdict of 70 s (>= the 20 s check threshold) - a data check after every pause.
        val s = Session(); s.start()
        repeat(10) { s.second(3000, 1500) }
        repeat(60) { s.second(0, 0) }
        assertEquals(0L, s.second(0, 6000))            // the burst went out, its reply is not here yet
        assertEquals(0L, s.second(8000, 500))          // the reply
        repeat(30) { assertEquals(0L, s.second(3000, 1500)) }
    }

    @Test
    fun anUnansweredBurstAfterAnIdleMinuteCountsFromTheBurst() {
        val s = Session(); s.start()
        repeat(10) { s.second(3000, 1500) }
        repeat(60) { s.second(0, 0) }
        val verdicts = (1..25).map { s.second(0, 2000) } // the person sends, nothing comes back
        assertEquals(0L, verdicts[2])                    // 3 s of unanswered demand: not stalled yet
        assertEquals(4L, verdicts[3])                    // 4 s: stalled, 4 s since the burst - not 74 s since the last data
        assertEquals(19L, verdicts[18])                  // below the 20 s threshold for 19 s
        assertEquals(20L, verdicts[19])                  // 20 s of unanswered traffic: the check may start
    }

    @Test
    fun lastingDataEndsTheCount() {
        val s = Session(); s.start()
        repeat(10) { s.second(3000, 1500) }
        repeat(20) { s.second(0, 2000) }
        repeat(70) { s.second(3000, 1500) }            // data for 70 s: lasting
        repeat(3) { s.second(0, 2000) }
        assertEquals(4L, s.second(0, 2000))            // counted from the last lasting data (the end of the 70 s run)
    }

    @Test
    fun aSamplingGapIsNeitherSilenceNorData() {
        val s = Session(); s.start()
        repeat(10) { s.second(3000, 1500) }
        repeat(30) { s.second(0, 2000) }
        assertEquals(30L, s.stall.verdictSec(s.t))
        s.t += 60_000                                  // the service did not sample for a minute (deep doze)
        assertEquals(0L, s.second(0, 2000))            // after the gap: observation starts again
        repeat(4) { s.second(0, 2000) }
        assertEquals(4L, s.stall.verdictSec(s.t))      // counted from the first sample after the gap, not across it
    }

    @Test
    fun aStaleOrMissingSampleIsUnknown() {
        val fresh = TribeDataStall(TribeServiceTraffic.PLAIN)
        assertEquals(-1L, fresh.verdictSec(5_000))
        fresh.observe(1_000, 100, 100, 1)
        assertEquals(0L, fresh.verdictSec(1_000))
        assertEquals(-1L, fresh.verdictSec(1_000 + TribeDataStall.QUIET_SAMPLE_MAX_AGE_MS + 1))
    }

    @Test
    fun beforeTheFirstHandshakeAwgRetriesFirst() {
        val stall = TribeDataStall(TribeServiceTraffic.PLAIN)
        var t = 0L
        var tx = 0L
        stall.observe(t, 0, 0, 0)
        val verdicts = (1..14).map { t += 1000; tx += 400; stall.observe(t, 0, tx, 0); stall.verdictSec(t) }
        assertEquals(0L, verdicts[10])                // 11 s: AWG's own handshake retries are still running
        assertEquals(12L, verdicts[11])               // 12 s with demand and no handshake: stalled since the start
    }

    @Test
    fun aRebuiltTunnelIsNotAStall() {
        val s = Session(); s.start()
        repeat(10) { s.second(3000, 1500) }
        repeat(10) { s.second(0, 2000) }
        // the service rebuilt the session (counters start from zero): not data, not a stall
        s.rx = 0; s.tx = 0
        assertEquals(0L, s.second(0, 0))
    }

    @Test
    fun serviceTrafficFromTheConfig() {
        // plain WireGuard numbers
        val plain = TribeServiceTraffic.fromConfig(null, null, null, null, emptyList(), null, null, null, "25")
        assertEquals(TribeServiceTraffic(180, 32, 25), plain)
        // AmneziaWG 1.5: Jc 4 x Jmax 70 junk + S1 50 + 148, keepalive S4 0 + 32
        val awg = TribeServiceTraffic.fromConfig(4, 70, 50, 0, listOf("<b 0x0102><r 10><t>", null), null, null, 1280, "25")
        assertEquals(16L + 280 + 198 + 32, awg.handshakeTxBytes)
        assertEquals(32L, awg.keepaliveTxBytes)
        // random trailers: every packet up to the UDP window
        val trailers = TribeServiceTraffic.fromConfig(0, 0, 0, 16, emptyList(), null, "1", 1280, null)
        assertEquals(1500L, trailers.keepaliveTxBytes)
        assertEquals(0L, trailers.keepaliveIntervalSec)
        // content padding
        assertEquals(16L + 32 + 100, TribeServiceTraffic.fromConfig(0, 0, 0, 16, emptyList(), "10-100", null, 1280, "25").keepaliveTxBytes)
        assertEquals(16, TribeServiceTraffic.specialJunkLength("<b 0x0102><r 10><t>"))
        assertNull(TribeServiceTraffic.specialJunkLength("<zz 3>"))
        assertTrue(TribeServiceTraffic.engineBool(" On "))
    }

    @Test
    fun keepalivesAreNotDemand() {
        val credit = LongArray(1)
        assertEquals(0L, TribeServiceTraffic.PLAIN.demand(32, 25_000, credit))
        assertEquals(3_998L, TribeServiceTraffic.PLAIN.demand(4_000, 1_000, credit)) // one second of keepalive credit: 2 B
    }
}
