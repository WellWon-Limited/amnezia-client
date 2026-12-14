package org.amnezia.vpn.protocol.xray

import java.io.File
import org.amnezia.vpn.util.DirectSplitRevision
import org.json.JSONArray
import org.json.JSONObject

// AVPN (Android userspace RU split, CONNECT-INVARIANTS §28 extended to Android; features.android_userspace_split):
// the Kotlin twin of client/platforms/ios/XrayDirectSplit.swift. On Android 13+ the RU split cannot be handed to the
// system as routes (RouteBudget.h: route budget 0 - 10,841 excludeRoutes broke connects), so RU sites went through the
// VPN. With the switch on, the app's seed writes the list to <files dir>/direct-split.txt (DirectSplitList.h) and an
// OWN Xray start carries "directSplit" = "1"; here the list becomes one routing rule of the core: destinations in it
// leave through a `freedom` outbound, whose sockets the protect callback (LibXray.registerSocketControllers, libxray
// patch 0003) binds outside the tunnel like every dial of the core. Everything else goes to the first outbound, as
// before. This is what the Xray and sing-box clients in docs/xray-research do (geoip:ru -> direct).
//
// Never for a provider (upstream) session or an imported config: their routing is not ours (RuSplitPolicy.h, review
// F3/F4/F5/F7/F13). Safe failures, as on iOS: a list that cannot be read, or has no valid range, adds nothing - all
// traffic goes through the tunnel and the start goes on. An invalid line is skipped (one bad CIDR would make the core
// refuse the whole config). Pure apart from reading the file; tests: src/test/kotlin/runtime/XrayDirectSplitTest.kt.
object XrayDirectSplit {
    const val OUTBOUND_TAG = "tribe-direct"
    const val LIST_FILE = "direct-split.txt"
    const val ENVELOPE_KEY = "directSplit"
    // What this start applied, for the app's live fact (review of PR #27, F1; DirectSplitList.h kDirectSplitAppliedFile):
    // "<ranges>\n", ranges > 0 = the rule holds them, <= 0 = nothing applied (everything through the tunnel).
    const val APPLIED_FILE = "direct-split-applied.txt"
    // Follow-up review of PR #27 (R2; DirectSplitList.h kDirectSplitDnsKey): the resolvers of a plain start {dns1, dns2},
    // sent with a start whose RU resolver mask stands only on the core rule.
    const val DNS_FALLBACK_KEY = "directSplitDns"

    // apply() results besides a count of injected ranges
    const val NOT_WANTED = -2
    const val NO_RANGES = -1

    /** The start asks for the split: the key of an own start, never for a provider session. */
    fun wanted(envelope: JSONObject, upstreamSession: Boolean): Boolean =
        !upstreamSession && envelope.optString(ENVELOPE_KEY) == "1"

    /**
     * The whole step of a start: when [wanted], reads the list ([readList]: null = unreadable) and injects it into
     * [core]. Returns NOT_WANTED (core untouched), NO_RANGES (wanted, nothing usable - core untouched) or the number of
     * ranges in the rule.
     */
    fun apply(envelope: JSONObject, core: JSONObject, upstreamSession: Boolean, readList: () -> String?): Int {
        if (!wanted(envelope, upstreamSession)) return NOT_WANTED
        val text = runCatching { readList() }.getOrNull()
        val ranges = if (text == null) emptyList() else ranges(text)
        settleDns(envelope, ranges)
        return if (inject(core, ranges)) ranges.size else NO_RANGES
    }

    /**
     * Follow-up review of PR #27 (R2): the RU resolver pair of a mask that stands only on the core rule is kept only while
     * [ranges] (the list this start really loaded) send BOTH resolvers direct; otherwise the envelope's dns1/dns2 become
     * the plain resolvers of [DNS_FALLBACK_KEY] - what a start without the split would install. This is the Always-on
     * replay of a saved envelope after the switch went off: no list on disk, so no RU resolver either. Without the key
     * (the mask stands on OS routes, or there is no mask) nothing changes. Returns whether dns1/dns2 were replaced.
     */
    fun settleDns(envelope: JSONObject, ranges: List<String>): Boolean {
        val plain = envelope.optJSONObject(DNS_FALLBACK_KEY) ?: return false
        val plain1 = plain.optString("dns1")
        if (plain1.isBlank()) return false
        val masked = listOf(envelope.optString("dns1"), envelope.optString("dns2")).filter { it.isNotBlank() }
        if (masked.isNotEmpty() && masked.all { addr -> ranges.any { covers(it, addr) } }) return false
        envelope.put("dns1", plain1)
        envelope.put("dns2", plain.optString("dns2").ifBlank { plain1 })
        return true
    }

    /** Whether the range (CIDR or bare address, [isValidRange]) holds the literal address [addr]. */
    fun covers(range: String, addr: String): Boolean {
        if (!isValidRange(range) || !isValidRange(addr) || addr.contains('/')) return false
        val parts = range.split('/')
        val net = literalBytes(parts[0]) ?: return false
        val a = literalBytes(addr) ?: return false
        if (net.size != a.size) return false
        val prefix = if (parts.size == 2) parts[1].toInt() else net.size * 8
        for (i in 0 until prefix) {
            val bit = 7 - (i % 8)
            if (((net[i / 8].toInt() shr bit) and 1) != ((a[i / 8].toInt() shr bit) and 1)) return false
        }
        return true
    }

    // A validated literal's bytes (4 or 16); never resolves a name (the input passed isValidRange: a literal only).
    private fun literalBytes(literal: String): ByteArray? =
        runCatching { java.net.InetAddress.getByName(literal).address }.getOrNull()?.let { b ->
            // ::ffff:a.b.c.d comes back as 4 bytes from the JDK - keep the family the text names
            if (literal.contains(':') && b.size == 4) ByteArray(10) + byteArrayOf(-1, -1) + b else b
        }

    /** Writes the applied result of a start that asked for the split (never for NOT_WANTED); atomic (temp + rename). */
    fun recordApplied(filesDir: File, result: Int, revision: String? = null): Boolean {
        if (result == NOT_WANTED) return false
        val tmp = File(filesDir, "$APPLIED_FILE.tmp")
        val applied = File(filesDir, APPLIED_FILE)
        val written = runCatching {
            tmp.writeText(DirectSplitRevision.report(result, revision), Charsets.US_ASCII)
            tmp.renameTo(applied)
        }.getOrDefault(false)
        if (!written) {
            runCatching { tmp.delete() }
            // A replay must not inherit a positive result, even if only the file is writable.
            if (!runCatching { applied.delete() }.getOrDefault(false)) {
                runCatching { if (applied.isFile) applied.writeText("") }
            }
        }
        return written
    }

    fun readListFile(filesDir: File): String? =
        runCatching { File(filesDir, LIST_FILE).readText(Charsets.US_ASCII) }.getOrNull()

    /** The valid ranges of the list text (one CIDR or bare address per line), in order, without duplicates. */
    fun ranges(text: String): List<String> {
        val seen = HashSet<String>()
        val out = ArrayList<String>()
        for (raw in text.split('\n', '\r')) {
            val line = raw.trim()
            if (line.isEmpty() || !isValidRange(line) || !seen.add(line)) continue
            out.add(line)
        }
        return out
    }

    /** A literal IPv4 / IPv6 address with an optional prefix in range; never resolves a name. */
    fun isValidRange(value: String): Boolean {
        val parts = value.split('/')
        if (parts.size !in 1..2) return false
        val address = parts[0]
        val maxPrefix = when {
            address.contains(':') -> if (isIpv6Literal(address)) 128 else return false
            isIpv4Literal(address) -> 32
            else -> return false
        }
        if (parts.size == 1) return true
        val p = parts[1]
        if (p.isEmpty() || p.length > 3 || !p.all { it in '0'..'9' }) return false
        if (p.length > 1 && p[0] == '0') return false // "08": not the canonical number (the Swift twin's check)
        return p.toInt() <= maxPrefix
    }

    /**
     * Adds the direct outbound (last, so the default outbound stays the first one) and the rule (first, so it is
     * matched before any rule the config already has). false = nothing changed (no ranges).
     */
    fun inject(core: JSONObject, ranges: List<String>): Boolean {
        if (ranges.isEmpty()) return false
        val outbounds = core.optJSONArray("outbounds") ?: JSONArray()
        var hasDirect = false
        for (i in 0 until outbounds.length()) {
            if (outbounds.optJSONObject(i)?.optString("tag") == OUTBOUND_TAG) hasDirect = true
        }
        if (!hasDirect) outbounds.put(JSONObject().put("protocol", "freedom").put("tag", OUTBOUND_TAG))
        core.put("outbounds", outbounds)

        val routing = core.optJSONObject("routing") ?: JSONObject()
        val oldRules = routing.optJSONArray("rules") ?: JSONArray()
        val rules = JSONArray()
        rules.put(
            JSONObject()
                .put("type", "field")
                .put("ip", JSONArray(ranges))
                .put("outboundTag", OUTBOUND_TAG)
        )
        for (i in 0 until oldRules.length()) {
            val rule = oldRules.opt(i)
            if (rule is JSONObject && rule.optString("outboundTag") == OUTBOUND_TAG) continue
            rules.put(rule)
        }
        routing.put("rules", rules)
        core.put("routing", routing)
        return true
    }

    private fun isIpv4Literal(s: String): Boolean {
        val octets = s.split('.')
        if (octets.size != 4) return false
        return octets.all { o ->
            o.isNotEmpty() && o.length <= 3 && o.all { it in '0'..'9' } && (o.length == 1 || o[0] != '0') && o.toInt() <= 255
        }
    }

    private fun isIpv6Literal(s: String): Boolean {
        if (s.isEmpty() || '%' in s) return false // no zone ids in a range
        var groups = s
        val lastColon = s.lastIndexOf(':')
        if (s.indexOf('.', lastColon) >= 0) { // embedded IPv4 tail (::ffff:1.2.3.4)
            if (!isIpv4Literal(s.substring(lastColon + 1))) return false
            groups = s.substring(0, lastColon + 1) + "0:0" // two groups stand for the four octets
        }
        val doubles = groups.split("::")
        if (doubles.size > 2) return false
        fun hexGroups(part: String): List<String>? {
            if (part.isEmpty()) return emptyList()
            val g = part.split(':')
            return if (g.all { it.length in 1..4 && it.all { c -> c in '0'..'9' || c in 'a'..'f' || c in 'A'..'F' } }) g else null
        }
        return if (doubles.size == 2) {
            val head = hexGroups(doubles[0]) ?: return false
            val tail = hexGroups(doubles[1]) ?: return false
            head.size + tail.size <= 7
        } else {
            (hexGroups(groups) ?: return false).size == 8
        }
    }
}
