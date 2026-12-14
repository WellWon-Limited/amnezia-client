package org.amnezia.vpn.util

import org.json.JSONObject

// AVPN (reliability audit 12.12.2026 F4; CONNECT-INVARIANTS §20a; features.android_service_watch, default off): the dead-
// tunnel watch of the Android VPN SERVICE process. The app's engine (the §20 ladder, the health loop) lives in the UI
// process, and the activity unbinds from the service on every onStop (AmneziaActivity.onStop): from then on no command of
// the engine reaches the service, and Android may freeze or kill the UI process. Before this watch nothing healed a tunnel
// that died while the app was away, and an Always-on / boot / tile start of a dead node stayed "connecting" forever
// (Wireguard.launchStatusJob polls the first handshake without a deadline).
//
// One owner at a time (§26): the app owns the tunnel while its activity is registered and for [ServiceWatchConfig.
// startDeadlineMs] after it left (its engine may still finish an attempt); only then the service may act. The service's
// one action is the iOS NE's first step (§23: a fresh port on the same node) - a re-up of the SAME node through the
// existing rebuild path (a new TUN and a new AmneziaWG handle: a new socket, a fresh handshake). It never turns the VPN
// off and never picks another node (it has no pool): an unhealthy session is re-upped at once, then again after
// backoff, 2x backoff, ... capped at backoffMax (D1: 30 / 60 / 120 s), only while the cause lasts - an idle tunnel
// (nobody sends) is never touched, a tunnel without a physical uplink waits for the network (the network-change rebuild
// is the existing actor there).
//
// Causes: STARTING (connecting / reconnecting: no first handshake) longer than startDeadline; UP with the AmneziaWG
// stall verdict (TribeDataStall: demand went out, nothing came back) of at least stall. The episode ends when data
// comes back after the last action (TribeDataStall.dataBytes - a completed handshake is not data), when the session
// ends, or when the app takes over. Pure, single-threaded (the service's main thread). Tests: TribeServiceWatchTest.

/** The server switch and numbers, as the app wrote them (AndroidServiceWatch.h, file [FILE] in the files dir). */
data class ServiceWatchConfig(
    val on: Boolean,
    val startDeadlineMs: Long = DEFAULT_START_DEADLINE_S * 1000,
    val stallMs: Long = DEFAULT_STALL_S * 1000,
    val backoffMs: Long = DEFAULT_BACKOFF_S * 1000,
    val backoffMaxMs: Long = DEFAULT_BACKOFF_MAX_S * 1000,
) {
    companion object {
        const val FILE = "tribe-service-watch.json" // = avpn::kAndroidServiceWatchFile
        const val DEFAULT_START_DEADLINE_S = 20L
        const val DEFAULT_STALL_S = 20L
        const val DEFAULT_BACKOFF_S = 30L
        const val DEFAULT_BACKOFF_MAX_S = 120L
        val OFF = ServiceWatchConfig(on = false)

        private fun clamp(v: Long, lo: Long, hi: Long) = if (v < lo) lo else if (v > hi) hi else v

        /**
         * The file's text -> the config; null / unreadable / no "on":true = OFF (the switch's default). The same clamps as
         * the writer (AndroidServiceWatch.h), so a file from another build cannot set a number outside them.
         */
        fun parse(text: String?): ServiceWatchConfig {
            if (text.isNullOrBlank()) return OFF
            val o = runCatching { JSONObject(text) }.getOrNull() ?: return OFF
            if (!o.optBoolean("on", false)) return OFF
            fun sec(key: String, def: Long, lo: Long, hi: Long): Long {
                val raw = o.opt(key)
                val v = if (raw is Number) raw.toLong() else def
                return clamp(v, lo, hi) * 1000
            }
            val backoff = sec("backoff_s", DEFAULT_BACKOFF_S, 15, 600)
            val backoffMax = maxOf(backoff, sec("backoff_max_s", DEFAULT_BACKOFF_MAX_S, 15, 1800))
            return ServiceWatchConfig(
                on = true,
                startDeadlineMs = sec("start_deadline_s", DEFAULT_START_DEADLINE_S, 10, 120),
                stallMs = sec("stall_s", DEFAULT_STALL_S, 8, 120),
                backoffMs = backoff,
                backoffMaxMs = backoffMax,
            )
        }
    }
}

class TribeServiceWatch {
    enum class Phase { STARTING, UP, DOWN }

    /** One look at the session (every few seconds while a start or a session runs). */
    data class Sample(
        val nowMs: Long,              // monotonic clock (SystemClock.elapsedRealtime)
        val phase: Phase,
        val phaseSinceMs: Long,       // when the session entered [phase] (same clock)
        val appRegistered: Boolean,   // the app's activity is registered with the service now
        val uplinkUp: Boolean,        // a physical (non-VPN) network with INTERNET exists
        val awg: Boolean,             // an AmneziaWG / WireGuard session (the only one the service can re-up)
        val stallSec: Long = -1,      // TribeDataStall verdict (-1 unknown, 0 not stalled, else seconds)
        val rxBytes: Long = 0,        // the session's cumulative counters (UP only; 0 otherwise)
        val lastHandshakeSec: Long = 0,
    )

    sealed class Decision {
        /** Nothing to do; [why] for the log ("off", "app", "ok", "wait", ...). */
        data class None(val why: String) : Decision()

        /** Re-up the same node now: the [attempt]-th action of this episode, for [cause] ("no_handshake" / "stall"). */
        data class Reup(val attempt: Int, val cause: String, val nextInMs: Long) : Decision()
    }

    private var appSeenAtMs: Long? = null // never seen = away since the service started (Always-on, boot, tile)
    private var attempts = 0
    private var nextAllowedAtMs = 0L
    private var lastRx = -1L
    private var lastHandshake = 0L
    private var lastActionAtMs = 0L // the last re-up of this episode (0 = none)

    /** Actions of the running episode (for the log and the tests). */
    val episodeAttempts: Int
        get() = attempts

    companion object {
        /**
         * Whether [decide] can reach the uplink check for this look: the switch on, an AmneziaWG session, a start or a
         * session running, the app away. Otherwise the caller skips the ConnectivityManager query (the switch off = the
         * default, Xray) - review of PR #38: Sol F7, Neon F3.
         */
        fun needsUplink(cfg: ServiceWatchConfig, awg: Boolean, phase: Phase, appRegistered: Boolean): Boolean =
            cfg.on && awg && phase != Phase.DOWN && !appRegistered

        // AVPN AND-SW7. AWG rebuilds only. Retaining the phase grants no immediate retry.
        fun keepRebuild(cfg: ServiceWatchConfig, reconnecting: Boolean, appRegistered: Boolean): Boolean =
            cfg.on && reconnecting && !appRegistered
    }

    /** The app's activity registered or unregistered just now: either way it watched until [nowMs]. */
    fun appSeen(nowMs: Long) {
        appSeenAtMs = nowMs
    }

    private fun endEpisode() {
        attempts = 0
        nextAllowedAtMs = 0L
        lastActionAtMs = 0L
    }

    private fun backoffFor(attempt: Int, cfg: ServiceWatchConfig): Long {
        var d = cfg.backoffMs
        repeat(maxOf(0, attempt - 1)) { d = minOf(cfg.backoffMaxMs, d * 2) }
        return minOf(cfg.backoffMaxMs, d)
    }

    fun decide(s: Sample, cfg: ServiceWatchConfig): Decision {
        // data that came back since the previous look (a completed handshake alone is not data). An UP look without a
        // statistics read (stallSec < 0: none yet, or older than the service's max age) carries no counters: the last
        // valid baseline of this handle stays, so the next read is compared with it, never with zeros (review of PR #38:
        // Sol F5, Neon F1 - zeros made the handle's lifetime counters look like new data and reset the backoff)
        val statsKnown = s.phase == Phase.UP && s.stallSec >= 0
        val dataFlowed = if (statsKnown && lastRx >= 0 && s.rxBytes >= lastRx) {
            TribeDataStall.dataBytes(s.rxBytes - lastRx, s.lastHandshakeSec > lastHandshake, s.lastHandshakeSec > 0) > 0
        } else false
        if (statsKnown) {
            lastRx = s.rxBytes; lastHandshake = s.lastHandshakeSec
        } else if (s.phase != Phase.UP) {
            lastRx = -1L; lastHandshake = 0L
        }
        if (s.appRegistered) appSeenAtMs = s.nowMs
        if (s.phase == Phase.DOWN) { endEpisode(); return Decision.None("down") }
        if (!cfg.on) { endEpisode(); return Decision.None("off") }
        val seen = appSeenAtMs
        if (s.appRegistered || (seen != null && s.nowMs - seen < cfg.startDeadlineMs)) {
            endEpisode() // the app's engine owns the tunnel (§26); its own ladder decides
            return Decision.None("app")
        }
        if (!s.awg) return Decision.None("not_awg")
        if (dataFlowed) endEpisode()
        val cause = when {
            // a re-up starts the start deadline again even when the service's state did not change (a re-up from
            // RECONNECTING: the state flow conflates the equal value, so phaseSinceMs stays; review of PR #38, Neon F2)
            s.phase == Phase.STARTING && s.nowMs - maxOf(s.phaseSinceMs, lastActionAtMs) >= cfg.startDeadlineMs -> "no_handshake"
            s.phase == Phase.UP && s.stallSec >= 0 && s.stallSec * 1000 >= cfg.stallMs -> "stall"
            else -> null
        } ?: return Decision.None(if (attempts > 0) "watching" else "ok")
        if (!s.uplinkUp) return Decision.None("no_uplink")
        if (attempts > 0 && s.nowMs < nextAllowedAtMs) return Decision.None("wait")
        attempts++
        val next = backoffFor(attempts, cfg)
        nextAllowedAtMs = s.nowMs + next
        lastActionAtMs = s.nowMs
        return Decision.Reup(attempts, cause, next)
    }
}
