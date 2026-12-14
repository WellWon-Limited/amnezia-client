package org.amnezia.vpn.protocol.wireguard

import java.io.File
import org.amnezia.awg.DirectSplitProtector
import org.amnezia.awg.GoBackend
import org.amnezia.vpn.util.DirectSplitRevision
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
    // Follow-up review of PR #27 (R2; DirectSplitList.h kDirectSplitDnsKey, XrayDirectSplit.DNS_FALLBACK_KEY): the resolvers
    // of a plain start {dns1, dns2}, sent with a start whose RU resolver mask stands only on the split.
    const val DNS_FALLBACK_KEY = "directSplitDns"
    const val NOT_WANTED = -2
    const val NO_RANGES = -1

    /** The start asks for the split (AmneziaWG sessions are always our own: no provider session runs AmneziaWG). */
    fun wanted(envelope: JSONObject): Boolean = envelope.optString(ENVELOPE_KEY) == "1"

    /**
     * Writes the applied result of a start that asked for the split; atomic (temp + rename). false = not written - then
     * the previous file is revoked (removed, or emptied when the removal fails, as lane A's list revoke), so a previous
     * tunnel's positive result never survives a start that could not write its own (follow-up review of PR #28, F2): no
     * file or an empty one reads as "not applied" (DirectSplitList.h appliedFromFile).
     */
    fun recordApplied(filesDir: File, result: Int, revision: String? = null): Boolean {
        if (result == NOT_WANTED) return false
        val tmp = File(filesDir, "$APPLIED_FILE.tmp")
        val written = runCatching {
            tmp.writeText(DirectSplitRevision.report(result, revision), Charsets.US_ASCII)
            tmp.renameTo(File(filesDir, APPLIED_FILE))
        }.getOrDefault(false)
        if (!written) {
            runCatching { tmp.delete() }
            revokeApplied(filesDir)
        }
        return written
    }

    /** No result readable any more: the file removed, or emptied when the removal fails. true = nothing positive left. */
    fun revokeApplied(filesDir: File): Boolean {
        val f = File(filesDir, APPLIED_FILE)
        if (!f.exists() || runCatching { f.delete() }.getOrDefault(false)) return true
        return runCatching { java.io.FileOutputStream(f, false).use { } ; f.length() == 0L }.getOrDefault(false)
    }

    /** The list file as it is now (null = missing or unreadable); read on every start, a replay included - never cached. */
    fun readListFile(filesDir: File): String? =
        runCatching { File(filesDir, LIST_FILE).readText(Charsets.US_ASCII) }.getOrNull()

    /**
     * Follow-up review of PR #27 (R2), the AmneziaWG twin of XrayDirectSplit.settleDns: before the VPN interface takes
     * dns1/dns2, the RU resolver pair of a mask that stands only on the split is kept only while [listText] (the list this
     * start reads, the same file libwg-go loads next) sends BOTH resolvers direct; otherwise dns1/dns2 become the plain
     * resolvers of [DNS_FALLBACK_KEY] - what a start without the split installs. This is the Always-on replay of a saved
     * envelope after the switch went off: the list is revoked (removed or emptied), so no RU resolver either. A start that
     * did not ask for the split, or an envelope without the key, is untouched. Returns whether dns1/dns2 were replaced.
     */
    fun settleDns(envelope: JSONObject, listText: String?): Boolean {
        if (!wanted(envelope)) return false
        val plain = envelope.optJSONObject(DNS_FALLBACK_KEY) ?: return false
        val plain1 = plain.optString("dns1")
        if (plain1.isBlank()) return false
        val masked = listOf(envelope.optString("dns1"), envelope.optString("dns2")).filter { it.isNotBlank() }
        if (listText != null && masked.isNotEmpty() && masked.all { sendsDirect(listText, it) }) return false
        envelope.put("dns1", plain1)
        envelope.put("dns2", plain.optString("dns2").ifBlank { plain1 })
        return true
    }

    /** Whether a range of [listText] holds the literal address [addr] - the lines libwg-go's parsePrefixSet accepts. */
    fun sendsDirect(listText: String, addr: String): Boolean {
        val a = literal(addr.trim()) ?: return false
        for (raw in listText.split('\n')) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val parts = line.split('/')
            if (parts.size > 2) continue
            val net = literal(parts[0]) ?: continue
            val max = net.size * 8
            val bits = if (parts.size == 2) parts[1].toIntOrNull()?.takeIf { parts[1].all { c -> c in '0'..'9' } } else max
            if (bits == null || bits > max || net.size != a.size) continue
            if ((0 until bits).all { i -> ((net[i / 8].toInt() shr (7 - i % 8)) and 1) == ((a[i / 8].toInt() shr (7 - i % 8)) and 1) })
                return true
        }
        return false
    }

    // A literal address's bytes (4, or 16; an IPv4-mapped IPv6 address is unmapped, as netip.Unmap); never resolves a name:
    // dotted IPv4 is parsed here, and InetAddress gets only text with ':' (an IPv6 literal - it never looks such text up).
    private fun literal(s: String): ByteArray? {
        if (s.isEmpty() || '%' in s) return null
        if (':' !in s) {
            val o = s.split('.')
            if (o.size != 4 || o.any { it.isEmpty() || it.length > 3 || !it.all { c -> c in '0'..'9' } || it.toInt() > 255 }) return null
            return ByteArray(4) { o[it].toInt().toByte() }
        }
        if (!s.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }) return null
        return runCatching { java.net.InetAddress.getByName(s).address }.getOrNull()
    }

    /**
     * Contract Addendum 3: the one write of a start's applied result. A start that asked ([wanted]) - a fresh connect,
     * an Always-on or boot replay of the saved envelope alike - (re)writes the file atomically with what libwg-go
     * confirmed, -1 when nothing was enabled (no list after a switch-off, a failed start), so the app never reads a
     * previous tunnel's result; called before the status job can report CONNECTED. A start that did not ask writes
     * nothing (the app removed the file before its own start). Returns whether the file was written.
     */
    fun recordStart(filesDir: File, wanted: Boolean, result: Int): Boolean =
        wanted && recordApplied(filesDir, if (result > 0) result else NO_RANGES)

    // AVPN AND-SW9. Already-up starts report the running session's snapshot too.
    fun recordStart(filesDir: File, wanted: Boolean, source: Session): Boolean =
        wanted && synchronized(source) { recordApplied(filesDir, source.confirmed(), source.revision) }

    // A start's private copy of the list (prepare): libwg-go reads exactly the text the resolvers were settled by.
    const val START_COPY = "direct-split.start.txt"

    /**
     * The split's part of a new session (a replay of a saved envelope included), before the VPN interface takes dns1/dns2.
     * A start that asked first revokes the previous applied result (a replay does not pass the app's removal - review of
     * PR #28, F2); when that fails (storage that keeps the file and refuses to empty it) the split is NOT enabled - fail
     * closed: everything through the tunnel with the plain resolvers, the old file's count describes nothing that runs
     * (final review, Astra F2). Then [prepare].
     */
    fun startSession(envelope: JSONObject, filesDir: File, session: Session, protect: (Int) -> Boolean,
                     readList: () -> String? = { readListFile(filesDir) }): Int {
        if (!wanted(envelope)) return prepare(envelope, filesDir, session, protect, readList)
        val clean = revokeApplied(filesDir)
        return prepare(envelope, filesDir, session, protect, if (clean) readList else { -> null })
    }

    /**
     * Follow-up review of PR #28 (R1): the list is read ONCE; libwg-go gets that very text (a private copy, removed once
     * read - it reads it synchronously), and the RU resolver pair stays only when libwg-go accepted the list AND that list
     * sends both resolvers direct. A copy that could not be written is never handed over - libwg-go gets no path at all
     * (-1), so neither a partial copy nor one a dead earlier start left behind can enable a list (final review: Neon F4,
     * Astra R3). Returns what [Session.beginFrom] returns. A start that did not ask: no read, no copy, the envelope
     * untouched.
     */
    fun prepare(envelope: JSONObject, filesDir: File, session: Session, protect: (Int) -> Boolean,
                readList: () -> String? = { readListFile(filesDir) }): Int {
        if (!wanted(envelope)) return session.beginFrom(false, "", protect)
        val text = runCatching { readList() }.getOrNull()
        val copy = File(filesDir, START_COPY)
        runCatching { copy.delete() } // a copy an earlier start left behind
        val copied = text != null && runCatching { copy.writeText(text, Charsets.US_ASCII) }.isSuccess &&
            runCatching { copy.readText(Charsets.US_ASCII) == text }.getOrDefault(false)
        val ranges = try {
            session.beginFrom(true, if (copied) copy.path else "", protect, text)
        } finally {
            runCatching { copy.delete() }
        }
        settleDns(envelope, if (ranges > 0 && copied) text else null)
        return ranges
    }

    /**
     * Follow-up review of PR #28 (F4) and its final review (Astra F4, R2; Neon F5): the physical default network as a
     * session's split sees it from its start until the service's own listener has taken over (it binds only at
     * CONNECTED and takes the network of that moment as its baseline). Pure; fed by AwgUplinkWatch.
     * - Seeded at the start; ANY change of the default physical network is a change - validated or not: a network that
     *   Android cannot validate may still carry RU sites, and the old sockets are dead either way. A loss of the current
     *   network is the change itself (the next network after a loss is not a second one).
     * - One reset per change, shared with the service's reconnect: a change seen while the reconnect swaps the TUN is
     *   left pending for it ([endSwap], after the new TUN is attached), and the reconnect resets only for a pending
     *   change - one handoff never resets twice (a browser's retry opened between two resets survives).
     * - [close]: a callback already queued after the watch stopped does nothing.
     */
    class UplinkGate {
        private var current: Long? = null
        private var known = false
        private var swapping = false
        private var pending = false
        private var closed = false

        /** The physical default network at the start (before the VPN interface exists); ignored once one is known. */
        @Synchronized
        fun seed(network: Long) {
            if (known) return
            current = network
            known = true
        }

        /** The default physical network is [network] now: true = reset the direct flows now. */
        @Synchronized
        fun onNetwork(network: Long): Boolean {
            if (closed) return false
            if (!known || current == null) { // the baseline, or the network after a loss (the loss was the change)
                current = network
                known = true
                return false
            }
            if (current == network) return false
            current = network
            return changed()
        }

        /** [network] was lost: true = reset now when it was the current one. */
        @Synchronized
        fun onLost(network: Long): Boolean {
            if (closed || current != network) return false
            current = null
            return changed()
        }

        private fun changed(): Boolean {
            if (swapping) {
                pending = true
                return false
            }
            return true
        }

        /** The service's reconnect starts swapping the TUN. */
        @Synchronized
        fun beginSwap() {
            swapping = true
        }

        /** The new TUN is attached: true = a change happened that nobody has reset for yet - the reconnect resets once. */
        @Synchronized
        fun endSwap(): Boolean {
            swapping = false
            val p = pending
            pending = false
            return p
        }

        @Synchronized
        fun close() {
            closed = true
        }
    }

    /**
     * Final review of PR #28 (Neon F1): the one uplink watch of the process, with a generation per installed watch - a
     * delayed stop scheduled for one session's watch never stops the next session's.
     */
    class WatchSlot<T : Any>(private val stopWatch: (T) -> Unit) {
        private var current: T? = null
        private var generation = 0L

        @Synchronized
        fun install(watch: T, start: (T) -> Boolean = { true }) {
            stopNow()
            if (start(watch)) current = watch else stopWatch(watch)
        }

        /** The generation of the installed watch, null = none. */
        @Synchronized
        fun installed(): Long? = if (current != null) generation else null

        @Synchronized
        fun get(): T? = current

        /** Stops the watch only when it is still the one of [gen]. */
        @Synchronized
        fun stopIf(gen: Long): Boolean {
            if (gen != generation || current == null) return false
            stopNow()
            return true
        }

        @Synchronized
        fun stopNow() {
            current?.let(stopWatch)
            current = null
            generation++
        }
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
        var revision: String? = null
            private set

        /**
         * A new session (not a reconnect): when [wanted], hands the list file and [protect] to libwg-go before
         * awgTurnOn. Returns NOT_WANTED (no native call - unless a split of an earlier session is still in force, which
         * is ended), -1 (wanted, nothing usable: the split stays off) or the ranges in force.
         */
        @Synchronized
        fun begin(wanted: Boolean, filesDir: File, protect: (Int) -> Boolean): Int =
            beginFrom(wanted, File(filesDir, LIST_FILE).path, protect)

        /** [begin] with the list at [listPath] (a start's private copy of the list: [prepare]). */
        @Synchronized
        fun beginFrom(wanted: Boolean, listPath: String, protect: (Int) -> Boolean, text: String? = null): Int {
            if (!wanted) {
                if (active) end()
                return NOT_WANTED
            }
            val ranges = native.set(listPath, true, DirectSplitProtector { fd -> protect(fd) })
            active = ranges > 0
            this.ranges = if (active) ranges else NO_RANGES
            revision = if (active) DirectSplitRevision.of(text) else null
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

        /** AVPN (F10 diagnosis): the split's counters now, for the log; null = no split in force. */
        @Synchronized
        fun statsLine(): String? = if (active) native.stats() else null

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
            revision = null
            return stats ?: "off"
        }
    }

    /** The process's one session (libwg-go is one per process). */
    val session = Session(GoNative)
}
