package org.amnezia.vpn.protocol.wireguard

import java.io.File
import org.amnezia.awg.DirectSplitProtector
import org.amnezia.awg.GoBackend
import org.json.JSONObject

// AVPN (Android userspace RU split for AmneziaWG, CONNECT-INVARIANTS §28-A, lane B; features.android_userspace_split):
// the AmneziaWG twin of XrayDirectSplit.kt. On Android 13+ the RU split cannot be handed to the system as routes
// (RouteBudget.h: route budget 0), so RU sites went through the VPN. With the switch on, the app's seed writes the list
// to <files dir>/direct-split.txt (DirectSplitList.h) and an OWN AmneziaWG start carries "directSplit" = "1"; here the
// list goes to libwg-go (awg-android patch 0002, directsplit.go) before awgTurnOn: its gVisor userspace stack terminates
// the listed TCP/UDP flows and re-dials them through sockets protected with VpnService.protect. Everything else goes
// into the tunnel as before.
//
// Switch off (no key) = no native call at all: awgTurnOn gets the TUN untouched (byte-identical to before). Safe
// failures, as on iOS: an unreadable list or no valid range = -1, the split stays off, the start goes on.
// The native side is one per process (one libwg-go), so is this state. Tests: src/test/kotlin/AwgDirectSplitTest.kt.
object AwgDirectSplit {
    const val LIST_FILE = "direct-split.txt" // = avpn::kDirectSplitListFile, XrayDirectSplit.LIST_FILE
    const val ENVELOPE_KEY = "directSplit"
    // What this start applied, for the app's live fact (DirectSplitList.h kDirectSplitAppliedFile,
    // XrayDirectSplit.APPLIED_FILE): "<ranges>\n", > 0 = libwg-go splits them, <= 0 = nothing (all through the tunnel).
    const val APPLIED_FILE = "direct-split-applied.txt"
    const val NOT_WANTED = -2
    const val NO_RANGES = -1

    /** The start asks for the split (AmneziaWG sessions are always our own: no provider session runs AmneziaWG). */
    fun wanted(envelope: JSONObject): Boolean = envelope.optString(ENVELOPE_KEY) == "1"

    /** Writes the applied result of a start that asked for the split; atomic (temp + rename). false = not written. */
    fun recordApplied(filesDir: File, result: Int): Boolean {
        if (result == NOT_WANTED) return false
        return runCatching {
            val tmp = File(filesDir, "$APPLIED_FILE.tmp")
            tmp.writeText("$result\n", Charsets.US_ASCII)
            tmp.renameTo(File(filesDir, APPLIED_FILE))
        }.getOrDefault(false)
    }

    /** The libwg-go calls (GoBackend); a seam for the unit tests. */
    interface Native {
        fun set(listPath: String, enabled: Boolean, protector: DirectSplitProtector?): Int
        fun pathChanged(): Int
        fun stats(): String?
    }

    object GoNative : Native {
        override fun set(listPath: String, enabled: Boolean, protector: DirectSplitProtector?): Int =
            GoBackend.awgSetDirectSplit(listPath, if (enabled) 1 else 0, protector)

        override fun pathChanged(): Int = GoBackend.awgDirectSplitPathChanged()
        override fun stats(): String? = GoBackend.awgDirectSplitStats()
    }

    class Session(private val native: Native) {
        /** The split is in force in libwg-go (a list was applied and not ended since). */
        @Volatile
        var active: Boolean = false
            private set
        private var ranges = NO_RANGES

        /**
         * A new session (not a reconnect): when [wanted], hands the list file and [protect] to libwg-go before
         * awgTurnOn. Returns NOT_WANTED (no native call - unless a split of an earlier session is still in force, which
         * is ended), -1 (wanted, nothing usable: the split stays off) or the ranges in force.
         */
        @Synchronized
        fun begin(wanted: Boolean, filesDir: File, protect: (Int) -> Boolean): Int {
            if (!wanted) {
                if (active) end()
                return NOT_WANTED
            }
            val ranges = native.set(File(filesDir, LIST_FILE).path, true, DirectSplitProtector { fd -> protect(fd) })
            active = ranges > 0
            this.ranges = if (active) ranges else NO_RANGES
            return ranges
        }

        /**
         * After awgTurnOn: the ranges libwg-go really splits - the list is in force AND its engine wraps a TUN (its
         * counters exist) - else NO_RANGES. What the app's fact may rely on (review of PR #28, Astra F2).
         */
        @Synchronized
        fun confirmed(): Int {
            if (!active) return NO_RANGES
            val stats = native.stats()
            return if (stats == null || stats == "off") NO_RANGES else ranges
        }

        /** The uplink changed (the service's reconnect): the direct TCP flows are reset. null = no split in force. */
        @Synchronized
        fun pathChanged(): Int? = if (active) native.pathChanged() else null

        /** The session ended: the counters for the log, then the split off. null = there was none (no native call). */
        @Synchronized
        fun end(): String? {
            if (!active) return null
            val stats = native.stats()
            native.set("", false, null)
            active = false
            ranges = NO_RANGES
            return stats ?: "off"
        }
    }

    /** The process's one session (libwg-go is one per process). */
    val session = Session(GoNative)
}
