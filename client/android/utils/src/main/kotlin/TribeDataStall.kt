package org.amnezia.vpn.util

// AVPN (AND-76, 02.12.2026): the tunnel-side stall verdict of an AmneziaWG session on Android - the same number the iOS
// extension exports as `data_stall_s` (awg-apple tribe.22, recipes/awg-apple/tribe/TribeRoaming.swift:
// TribeDataFlow, TribeServiceTraffic, TribeStallTracker's counting and TribeRecoveryArbiter.dataQuietSeconds), ported
// for a tunnel without a repair ladder (Android has no fresh port or soft restart: CONNECT-INVARIANTS §23 p. 9).
// Pure: no Android API, JVM unit tests (src/test TribeDataStallTest).
//
// Who uses it: the AmneziaWG service (Wireguard.statistics) feeds it every counter read of the session (awgGetConfig:
// rx_bytes, tx_bytes, last_handshake_time_sec) and sends its verdict with the statistics; the app's engine reads it
// exactly as it reads the iOS extension's: it corroborates the failing live probe (HealthLoop::probeDeadCorroborated,
// numbers.awg_probe_dead_stall_s) and judges the first statistics after a return from the background
// (DebugSnapshot.h judgeThawStall). It decides nothing by itself.
//
// The verdict (verdictSec): how long the path has gone without inbound data that proved it, reported ONLY while the
// session is stalled right now - nothing came in for STALL_PROBE_MS of unanswered demand while at least MIN_DEMAND_BYTES
// of demand went out (the session's own handshakes and keepalives are not demand). 0 = not stalled now (data comes in,
// or nobody sends: an idle phone is never reported). Counted from the later of the last LASTING data (data that comes in
// at least LASTING_MS after the last stall: the server's handshakes and stray retransmissions of a dying path do not
// start the wait over) and the start of the current unanswered demand, never across a sampling gap. -1 = unknown (no
// sample yet, or the last one is older than QUIET_SAMPLE_MAX_AGE_MS).
// Review of 145 (02.12.2026): the stall and the verdict both start with the demand, not with the last data. Before, an
// idle but healthy link (60 s of reading, nothing sent) followed by one burst whose reply landed in the next 1-s sample
// was "stalled" at once (no data for 60 s >= 4 s) with a verdict of 60 s >= awg_probe_dead_stall_s - a data check after
// every pause. Now the burst is stalled only after STALL_PROBE_MS of its own unanswered demand, and the verdict grows
// from that demand's start: the 20 s rule needs ~20 s of unanswered traffic, as on a path that dies while in use.

/** The session's own outbound traffic (what it sends without any user traffic), from its AmneziaWG configuration. */
data class TribeServiceTraffic(
    val handshakeTxBytes: Long,
    val keepaliveTxBytes: Long,
    val keepaliveIntervalSec: Long,
) {
    /**
     * Demand of one sample: its outbound growth minus the keepalives, paid from [credit] (one slot), which grows by one
     * keepalive per interval and holds at most two. A handshake is not settled here: the tracker settles
     * [handshakeTxBytes] against everything sent since the previous handshake.
     */
    fun demand(txDelta: Long, elapsedMs: Long, credit: LongArray): Long {
        if (keepaliveIntervalSec > 0 && elapsedMs > 0) {
            val grown = Math.ceil(keepaliveTxBytes.toDouble() * elapsedMs / (keepaliveIntervalSec * 1000.0)).toLong()
            credit[0] = minOf(2 * keepaliveTxBytes, credit[0] + grown)
        }
        val paid = minOf(txDelta, credit[0])
        credit[0] -= paid
        return txDelta - paid
    }

    companion object {
        /** Plain WireGuard: initiation 148 + its confirming keepalive 32; keepalive 32; 25 s. */
        val PLAIN = TribeServiceTraffic(148 + 32, 32, 25)

        /** How the engine reads RandomTrailers (the same set as the iOS generator's uapiBool). */
        val ENGINE_TRUE_SPELLINGS = setOf("on", "1", "true", "t", "yes")

        fun engineBool(raw: String?): Boolean = raw != null && raw.trim().lowercase() in ENGINE_TRUE_SPELLINGS

        /** A packet with random trailers grows up to the UDP window: bounded by the own MTU path or 1500 bytes. */
        fun udpWindowBound(mtu: Int, s4: Int, contentPadding: Int): Int = maxOf(mtu + s4 + 32 + contentPadding, 1500)

        /** "10-100" -> 100, "50" -> 50, absent -> 0. */
        fun rangeMax(raw: String?): Int =
            raw?.trim()?.takeIf { it.isNotEmpty() }?.split("-")?.mapNotNull { it.trim().toIntOrNull() }?.maxOrNull() ?: 0

        /**
         * Length of one special junk packet (I1-I5) with no payload: <b 0x..> its bytes, <t> 4, <r N> / <rc N> /
         * <rd N> / <dz N> N, <d> / <ds> 0. null = a tag this parser does not know.
         */
        fun specialJunkLength(spec: String): Int? {
            var total = 0
            var rest = spec
            while (true) {
                val open = rest.indexOf('<')
                if (open < 0) return total
                val close = rest.indexOf('>', open)
                if (close < 0) return null
                val parts = rest.substring(open + 1, close).split(' ').filter { it.isNotEmpty() }
                rest = rest.substring(close + 1)
                val key = parts.firstOrNull() ?: return null
                val value = if (parts.size > 1) parts[1] else ""
                when (key) {
                    "b" -> {
                        val hex = if (value.startsWith("0x")) value.substring(2) else value
                        if (hex.length % 2 != 0) return null
                        total += hex.length / 2
                    }
                    "t" -> total += 4
                    "r", "rc", "rd", "dz" -> total += value.toIntOrNull()?.takeIf { it >= 0 } ?: return null
                    "d", "ds" -> {}
                    else -> return null
                }
            }
        }

        /**
         * From the session's configuration (absent or unparseable numbers are 0; a special junk spec this parser does not
         * know counts as one MTU-sized packet) - the same bounds as the iOS TribeServiceTraffic.fromConfig.
         */
        fun fromConfig(
            jc: Int?, jmax: Int?, s1: Int?, s4: Int?, specialJunk: List<String?>, contentPaddingAddition: String?,
            randomTrailers: String?, mtu: Int?, persistentKeepalive: String?,
        ): TribeServiceTraffic {
            fun pos(v: Int?): Int = if (v != null && v > 0) v else 0
            val mtuBytes = if (pos(mtu) > 0) pos(mtu) else 1280
            val trailers = engineBool(randomTrailers)
            val contentPadding = rangeMax(contentPaddingAddition)
            val window = udpWindowBound(mtuBytes, pos(s4), contentPadding)
            val keepalive = when {
                contentPadding > 0 -> pos(s4) + 32 + contentPadding
                trailers -> window
                else -> pos(s4) + 32
            }
            var special = 0
            for (spec in specialJunk) {
                val s = spec?.trim()?.takeIf { it.isNotEmpty() } ?: continue
                special += specialJunkLength(s) ?: mtuBytes
            }
            val initiation = special + pos(jc) * pos(jmax) + (if (trailers) window else pos(s1) + 148)
            val interval = persistentKeepalive?.trim()?.toLongOrNull()?.takeIf { it > 0 } ?: 0L
            return TribeServiceTraffic((initiation + keepalive).toLong(), keepalive.toLong(), interval)
        }
    }
}

/** One stall verdict per AmneziaWG session (a new tunnel handle = a new instance). Thread-safe. */
class TribeDataStall(
    private val traffic: TribeServiceTraffic,
    private val stallProbeMs: Long = STALL_PROBE_MS,
    private val minDemandBytes: Long = MIN_DEMAND_BYTES,
) {
    companion object {
        /** Nothing in for this long while demand went out = stalled now (iOS ios_roam_stall_probe_s default). */
        const val STALL_PROBE_MS = 4_000L
        /** Demand since the last inbound data before a stall is believed (iOS stallMinTxBytes; filters idle). */
        const val MIN_DEMAND_BYTES = 4_096L
        /** Before the first handshake (rx = 0, handshake = 0): AWG's own retries first, a smaller demand floor. */
        const val BOOTSTRAP_PROBE_MS = 12_000L
        const val BOOTSTRAP_DEMAND_BYTES = 256L
        /** A handshake message counted in rx_bytes is not data (response 92 B, a server initiation 148 B). */
        const val HANDSHAKE_RX_BYTES = 148L
        /** A pause between two samples longer than this is not an observation: everything starts again after it. */
        const val SAMPLING_GAP_MS = 10_000L
        /** No demand for this long = idle: the demand count starts over. Also the LASTING window of the verdict. */
        const val IDLE_MS = 60_000L
        const val LASTING_MS = IDLE_MS
        /** A verdict whose last sample is older than this is unknown (-1). */
        const val QUIET_SAMPLE_MAX_AGE_MS = 12_000L

        /** Inbound data of one sample: the rx growth minus one handshake when the handshake time moved; none without a session. */
        fun dataBytes(rxDelta: Long, handshakeChanged: Boolean, hasSession: Boolean): Long = when {
            !hasSession -> 0L
            !handshakeChanged -> rxDelta
            rxDelta > HANDSHAKE_RX_BYTES -> rxDelta - HANDSHAKE_RX_BYTES
            else -> 0L
        }
    }

    private var started = false
    private var lastRx = 0L
    private var lastTx = 0L
    private var lastHandshake = 0L
    private var lastSampleAt = 0L
    private var lastProgressAt = 0L
    private var demandSinceProgress = 0L
    private var demandSinceHandshake = 0L
    private var lastDemandAt = 0L
    private var lastDemandAtBeforeWindow = 0L
    private val keepaliveCredit = LongArray(1)
    private var observedSince = 0L
    private var lastFlowAt: Long? = null
    private var demandStartAt: Long? = null // the first sample of the current unanswered demand (its previous sample's time)
    private var lastStallAt: Long? = null
    private var stalledNow = false

    /** True while the last sample judged the session stalled (for the log). */
    @get:Synchronized
    val isStalledNow: Boolean
        get() = stalledNow

    /** One counter read of the session at [atMs] (wall clock). Counters are cumulative since the tunnel started. */
    @Synchronized
    fun observe(atMs: Long, rxBytes: Long, txBytes: Long, lastHandshakeSec: Long) {
        if (!started) {
            started = true
            lastRx = rxBytes; lastTx = txBytes; lastHandshake = lastHandshakeSec
            lastSampleAt = atMs; lastProgressAt = atMs; lastDemandAt = atMs; lastDemandAtBeforeWindow = atMs
            observedSince = atMs
            stalledNow = false
            return
        }
        val elapsed = atMs - lastSampleAt
        if (elapsed > SAMPLING_GAP_MS || elapsed < 0) observedSince = atMs // the end of a gap (or a clock step back)
        stalledNow = false
        val bootstrap = lastHandshakeSec == 0L && rxBytes == 0L
        val requiredTx = if (bootstrap) BOOTSTRAP_DEMAND_BYTES else minDemandBytes
        val countersReset = txBytes < lastTx || rxBytes < lastRx
        val handshakeChanged = lastHandshakeSec > lastHandshake
        val data = if (countersReset) 0L else dataBytes(rxBytes - lastRx, handshakeChanged, lastHandshakeSec > 0)
        val demand = if (countersReset) 0L else traffic.demand(txBytes - lastTx, elapsed, keepaliveCredit)
        lastRx = rxBytes; lastTx = txBytes; lastHandshake = lastHandshakeSec; lastSampleAt = atMs
        if (elapsed > SAMPLING_GAP_MS || elapsed < 0) {
            // nothing was observed in between: neither silence nor data; the clocks and the demand count start again
            lastProgressAt = atMs
            demandStartAt = null
            demandSinceProgress = 0; demandSinceHandshake = 0
            lastDemandAt = atMs; lastDemandAtBeforeWindow = atMs
            return
        }
        if (countersReset || data > 0) {
            lastProgressAt = atMs
            demandSinceProgress = 0
            demandStartAt = null // the path answered: the next unanswered demand starts a new wait
            // lasting data only: the stray data of a dying path between two stalls does not start the wait over
            if (data > 0 && lastStallAt.let { it == null || atMs - it >= LASTING_MS }) lastFlowAt = atMs
            return
        }
        // the wait starts with the demand: the sample before the first one that sent demand after the last answer
        if (demand > 0 && demandStartAt == null) demandStartAt = atMs - elapsed
        demandSinceProgress += demand
        demandSinceHandshake += demand
        if (demand > 0) lastDemandAt = atMs
        val handshakeTx = traffic.handshakeTxBytes
        if (handshakeChanged) {
            // the handshake's own bytes are settled against everything sent since the previous one; a completed
            // handshake while less than a stall's demand went out: the session answers, the count starts over
            val window = demandSinceHandshake
            val settled = minOf(handshakeTx, window)
            demandSinceProgress = maxOf(0L, demandSinceProgress - settled)
            if (window <= handshakeTx) lastDemandAt = lastDemandAtBeforeWindow
            demandSinceHandshake = 0
            lastDemandAtBeforeWindow = lastDemandAt
            if (demandSinceProgress < requiredTx) {
                demandSinceProgress = 0
                demandStartAt = null
            }
        }
        if (atMs - lastDemandAt >= IDLE_MS) { // nobody sends anything: no stall to judge
            demandSinceProgress = 0
            demandStartAt = null
        }
        val stalledFor = atMs - maxOf(lastProgressAt, demandStartAt ?: atMs)
        val probeMs = if (bootstrap) maxOf(BOOTSTRAP_PROBE_MS, stallProbeMs) else stallProbeMs
        // one handshake's worth of what went out since the last handshake may be its unanswered initiation
        val held = minOf(demandSinceHandshake, handshakeTx)
        val demandNow = maxOf(0L, demandSinceProgress - held)
        stalledNow = stallProbeMs > 0 && stalledFor >= probeMs && demandNow >= requiredTx
        if (stalledNow) lastStallAt = atMs
    }

    /** The verdict at [nowMs]: -1 unknown, 0 not stalled now, else whole seconds without lasting data. */
    @Synchronized
    fun verdictSec(nowMs: Long): Long {
        if (!started || nowMs - lastSampleAt > QUIET_SAMPLE_MAX_AGE_MS || nowMs < lastSampleAt) return -1
        if (!stalledNow) return 0
        val since = maxOf(lastFlowAt ?: observedSince, observedSince, demandStartAt ?: nowMs)
        return maxOf(0L, nowMs - since) / 1000
    }
}
