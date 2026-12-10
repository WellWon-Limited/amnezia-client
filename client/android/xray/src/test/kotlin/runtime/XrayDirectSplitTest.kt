package org.amnezia.vpn.protocol.xray.runtime

import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.amnezia.vpn.protocol.xray.XrayDirectSplit
import org.json.JSONArray
import org.json.JSONObject

// AVPN (Android userspace RU split, §28 on Android): the Kotlin twin of client/platforms/ios/tests/XrayDirectSplitTests.swift
// - same inputs, same expectations - plus the Android gate: the envelope key of an own start, never a provider session,
// and a config that is byte-identical when the split is not wanted or has no range.
class XrayDirectSplitTest {

    // The list as the app writes it (DirectSplitList.h directSplitListText: one entry per line, trailing newline).
    private val text =
        "5.8.0.0/16\n2a00:1fa0::/29\n 31.13.0.0/20 \n\nnot-a-cidr\n10.0.0.0/33\n2a00::/129\n1.2.3.4\n5.8.0.0/16\n1.2.3.0/024\n"
    private val expected = listOf("5.8.0.0/16", "2a00:1fa0::/29", "31.13.0.0/20", "1.2.3.4")

    // The own Xray config as XrayConfigBuilder.cpp builds it: one socks inbound, one untagged vless outbound, no routing.
    private fun ownCore() = JSONObject(
        """{"inbounds":[{"protocol":"socks","port":10808}],"outbounds":[{"protocol":"vless"}],"policy":{}}"""
    )

    private fun ownEnvelope(directSplit: String? = "1") = JSONObject().apply {
        put("protocol", "xray")
        put("tribeSessionMetadata", JSONObject().put("node_id", 7))
        if (directSplit != null) put("directSplit", directSplit)
    }

    @Test
    fun rangesKeepValidInOrderWithoutDuplicates() {
        assertEquals(expected, XrayDirectSplit.ranges(text),
            "valid v4/v6 CIDRs and bare addresses kept in order; garbage, bad prefixes and duplicates dropped")
        assertTrue(XrayDirectSplit.ranges("").isEmpty(), "an empty list has no range")
        assertTrue(XrayDirectSplit.ranges("\r\n").isEmpty(), "blank lines only: no range")
    }

    @Test
    fun rangeLiteralsOnly() {
        for (ok in listOf("0.0.0.0/0", "255.255.255.255/32", "::/0", "::1", "2a00:1fa0::/29", "::ffff:1.2.3.4",
                          "2001:db8:0:0:0:0:0:1/128", "fe80::1")) {
            assertTrue(XrayDirectSplit.isValidRange(ok), "valid: $ok")
        }
        for (bad in listOf("256.1.1.1", "1.2.3", "1.2.3.4/", "1.2.3.4/-1", "01.2.3.4", "1.2.3.4/33", "2a00::/129",
                           "1::2::3", "2001:db8:0:0:0:0:0:0:1", "fe80::1%wlan0", "ya.ru", "1.2.3.4/8/8", ":::", "12345::",
                           "\u0661::1", "2a00:\u0660::/29", "\uFF11.2.3.4")) { // non-ASCII digits (Neon F4)
            assertFalse(XrayDirectSplit.isValidRange(bad), "invalid: $bad")
        }
    }

    @Test
    fun injectsRuleFirstAndOutboundLast() {
        val own = ownCore()
        assertTrue(XrayDirectSplit.inject(own, expected), "ranges injected")
        val outbounds = own.getJSONArray("outbounds")
        assertEquals(2, outbounds.length())
        assertEquals("vless", outbounds.getJSONObject(0).getString("protocol"),
            "the vless outbound stays first - everything not in the list goes through the tunnel's exit")
        assertEquals("freedom", outbounds.getJSONObject(1).getString("protocol"))
        assertEquals(XrayDirectSplit.OUTBOUND_TAG, outbounds.getJSONObject(1).getString("tag"),
            "a freedom outbound carries the list's destinations (its dials go through the protect callback)")
        val rules = own.getJSONObject("routing").getJSONArray("rules")
        assertEquals(1, rules.length())
        val rule = rules.getJSONObject(0)
        assertEquals("field", rule.getString("type"))
        assertEquals(XrayDirectSplit.OUTBOUND_TAG, rule.getString("outboundTag"))
        assertEquals(expected, rule.getJSONArray("ip").let { a -> (0 until a.length()).map { a.getString(it) } },
            "one ip rule routes the list to the direct outbound")
        // the result parses back (what the core reads)
        assertEquals(own.toString(), JSONObject(own.toString()).toString())
    }

    @Test
    fun injectIsIdempotent() {
        val own = ownCore()
        XrayDirectSplit.inject(own, expected)
        assertTrue(XrayDirectSplit.inject(own, listOf("1.1.1.0/24")), "second injection")
        assertEquals(2, own.getJSONArray("outbounds").length(), "no duplicate outbound")
        val rules = own.getJSONObject("routing").getJSONArray("rules")
        assertEquals(1, rules.length(), "no duplicate rule")
        assertEquals("1.1.1.0/24", rules.getJSONObject(0).getJSONArray("ip").getString(0))
    }

    @Test
    fun existingRoutingStaysAfterOurRule() {
        val core = JSONObject(
            """{"outbounds":[{"protocol":"vless","tag":"proxy"},{"protocol":"blackhole","tag":"block"}],""" +
                """"routing":{"domainStrategy":"AsIs","rules":[{"type":"field","ip":["geoip:private"],"outboundTag":"block"}]}}"""
        )
        XrayDirectSplit.inject(core, listOf("5.8.0.0/16"))
        val routing = core.getJSONObject("routing")
        val rules = routing.getJSONArray("rules")
        assertEquals(2, rules.length())
        assertEquals(XrayDirectSplit.OUTBOUND_TAG, rules.getJSONObject(0).getString("outboundTag"))
        assertEquals("block", rules.getJSONObject(1).getString("outboundTag"))
        assertEquals("AsIs", routing.getString("domainStrategy"), "its settings untouched")
        assertEquals("proxy", core.getJSONArray("outbounds").getJSONObject(0).getString("tag"))
    }

    @Test
    fun noRangesLeavesTheConfigUntouched() {
        val core = ownCore()
        val before = core.toString()
        assertFalse(XrayDirectSplit.inject(core, emptyList()))
        assertEquals(before, core.toString(), "no ranges: byte-identical config")
    }

    // ---- the start's gate (XrayDirectSplit.apply, what Xray.startVpn calls) ----

    @Test
    fun ownStartWithTheKeyGetsTheRule() {
        val core = ownCore()
        val n = XrayDirectSplit.apply(ownEnvelope(), core, upstreamSession = false) { text }
        assertEquals(expected.size, n)
        assertEquals(XrayDirectSplit.OUTBOUND_TAG,
            core.getJSONObject("routing").getJSONArray("rules").getJSONObject(0).getString("outboundTag"))
    }

    @Test
    fun switchOffIsByteIdentical() {
        // no key (features.android_userspace_split off: the engine never sends it), or any other value
        for (env in listOf(ownEnvelope(null), ownEnvelope("0"), ownEnvelope(""), JSONObject())) {
            val core = ownCore()
            val before = core.toString()
            var read = false
            val n = XrayDirectSplit.apply(env, core, upstreamSession = false) { read = true; text }
            assertEquals(XrayDirectSplit.NOT_WANTED, n)
            assertFalse(read, "the list file is not even read")
            assertEquals(before, core.toString(), "switch off: the config is byte-identical to before")
        }
    }

    @Test
    fun providerSessionIsNeverTouched() {
        // a provider profile with routing of its own, even if a key slipped into its envelope
        val providerCore = JSONObject(
            """{"outbounds":[{"protocol":"vless","tag":"proxy"},{"protocol":"freedom","tag":"direct"}],""" +
                """"routing":{"rules":[{"type":"field","domain":["geosite:category-ru"],"outboundTag":"direct"}]}}"""
        )
        val before = providerCore.toString()
        var read = false
        val n = XrayDirectSplit.apply(ownEnvelope(), providerCore, upstreamSession = true) { read = true; text }
        assertEquals(XrayDirectSplit.NOT_WANTED, n)
        assertFalse(read)
        assertEquals(before, providerCore.toString(), "a provider config is never edited")
    }

    @Test
    fun appliedResultIsRecordedForTheApp() {
        val dir = Files.createTempDirectory("dsplit").toFile()
        try {
            val f = java.io.File(dir, XrayDirectSplit.APPLIED_FILE)
            assertFalse(XrayDirectSplit.recordApplied(dir, XrayDirectSplit.NOT_WANTED), "not wanted: nothing written")
            assertFalse(f.exists())
            assertTrue(XrayDirectSplit.recordApplied(dir, 10808))
            assertEquals("10808\n", f.readText(), "the rule's ranges (DirectSplitList.h directSplitAppliedFrom)")
            assertTrue(XrayDirectSplit.recordApplied(dir, XrayDirectSplit.NO_RANGES))
            assertEquals("-1\n", f.readText(), "nothing applied: the app's fact turns false")
            assertFalse(java.io.File(dir, XrayDirectSplit.APPLIED_FILE + ".tmp").exists(), "atomic: no temp left")
            assertEquals(XrayDirectSplit.APPLIED_FILE, "direct-split-applied.txt")
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun unreadableOrEmptyListIsASafeFailure() {
        for (reader in listOf<() -> String?>({ null }, { "" }, { "garbage\n10.0.0.0/99\n" }, { throw RuntimeException("io") })) {
            val core = ownCore()
            val before = core.toString()
            assertEquals(XrayDirectSplit.NO_RANGES, XrayDirectSplit.apply(ownEnvelope(), core, upstreamSession = false, reader))
            assertEquals(before, core.toString(), "nothing usable: all traffic through the tunnel, config untouched")
        }
    }
}
