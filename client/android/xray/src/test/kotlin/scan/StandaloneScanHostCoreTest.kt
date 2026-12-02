package org.amnezia.vpn.protocol.xray.scan

import java.io.File
import java.net.URI
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.json.JSONArray
import org.json.JSONObject

// AVPN (Scanner on Android, plan android-scan-process-plan.md v3 §3.2, §3.3; wire android-scan-process-wire.md §1):
// the probe-only process's host with a stub engine and a fake device. Covered: SCAN_HOST_STATE exactly as the wire
// file; a scan_start without probe.base_ips gets the probe host's addresses resolved through the pin; a resolver
// failure still calls the engine only with the process pinned; a pin that is not armed refuses the start
// (network_bind) and the engine is never called; the other-VPN / blocked check runs before every start and add and a
// refusal never calls the engine; caps carry needs_vpn:false and gen source scan_service; the byte-for-byte replay of
// the shared scan_host_vectors.json through the standalone relay.
class StandaloneScanHostCoreTest {

    private val element = ScanNetElement(0x5eed5eed5eed5eedL, 3, ScanNetElement.SCAN_SERVICE_SOURCE)
    private val wifiPin = ScanPin(101, ScanNetKind.WIFI)

    private class FakePlatform(var picked: ScanPin?) : StandaloneScanPlatform {
        var physical = true
        var bindOk = true
        var armsTheProcess = true          // bindProcessToNetwork really changes getBoundNetworkForProcess
        var bound: Long? = null
        var policyAnswer = ""
        var violationCount = 0L
        var lastViolationReason = ""
        var resolveAnswer: () -> List<String> = { listOf("192.0.2.10", "2001:db8::10") }
        val log = ArrayList<String>()
        val policyAsked = ArrayList<OwnTunnel?>()
        val resolved = ArrayList<Triple<ScanPin, String, Long>>()
        val armed = ArrayList<ScanPin>()

        override fun pick(): ScanPin? = picked
        override fun hasPhysicalNetwork(): Boolean = physical
        override fun bindProcess(pin: ScanPin): Boolean {
            log += "bind:${pin.id}"
            if (bindOk && armsTheProcess) bound = pin.id
            return bindOk
        }
        override fun processPin(): Long? = bound
        override fun resolve(pin: ScanPin, host: String, timeoutMs: Long): List<String> {
            log += "resolve"
            resolved += Triple(pin, host, timeoutMs)
            return resolveAnswer()
        }
        override fun policy(ownTunnel: OwnTunnel?): String {
            policyAsked += ownTunnel
            return policyAnswer
        }
        override fun armProtector(pin: ScanPin) {
            log += "protector:${pin.id}"
            armed += pin
        }
        override fun violations(): Long = violationCount
        override fun lastViolation(): String = lastViolationReason

        // The live check sees another VPN (or a block): the verdict now, and one more counted violation.
        fun foreignVpnAppears(reason: String = "vpn_blocked") {
            policyAnswer = reason
            violationCount++
            lastViolationReason = reason
        }
    }

    private class StubEngine(val platform: FakePlatform, var reply: String = "{\"type\":\"scan_ack\",\"scan_id\":\"v\",\"accepted\":1}") : ScanEngine {
        val calls = ArrayList<Pair<String, String>>()
        val pinnedAtCall = ArrayList<Long?>()
        var stopReply = "{\"stopped\":true}"
        var stops = 0
        var duringCall: () -> Unit = {}
        override fun message(request: String, hostOptions: String): String {
            calls += request to hostOptions
            pinnedAtCall += platform.processPin()
            platform.log += "engine"
            duringCall()
            return reply
        }
        override fun stopAll(waitMs: Long): String {
            stops++
            return stopReply
        }
    }

    private fun host(platform: FakePlatform, engine: ScanEngine, open: Boolean = true) =
        StandaloneScanHostCore(engine, platform, { element }, { null }).also { if (open) it.open() }

    private val start =
        "{\"action\":\"scan_start\",\"scan_id\":\"scan-1\",\"probe\":{\"base\":\"https://api.example.test\",\"base_ips\":[],\"token\":\"tsc1.TEST-NOT-A-TOKEN\"},\"candidates\":[]}"

    private fun opts(epoch: Long, extra: String = "") = "{\"gen\":${element.json},\"host_epoch\":$epoch$extra}"

    // ---- state -------------------------------------------------------------------------------------------------

    @Test
    fun stateJsonAsTheWireFile() {
        val p = FakePlatform(wifiPin)
        val h = host(p, StubEngine(p))
        assertEquals("{\"open\":true,\"gen\":{\"source\":\"scan_service\",\"epoch\":\"5eed5eed5eed5eed\",\"counter\":3},\"kind\":\"wifi\",\"reason\":\"\"}",
            h.stateJson())
        p.policyAnswer = "vpn_blocked"
        assertEquals("{\"open\":false,\"gen\":{\"source\":\"scan_service\",\"epoch\":\"5eed5eed5eed5eed\",\"counter\":3},\"kind\":\"wifi\",\"reason\":\"vpn_blocked\"}",
            h.stateJson())
        p.policyAnswer = "tunnel_changed"
        assertEquals("tunnel_changed", JSONObject(h.stateJson()).getString("reason"))
        p.policyAnswer = ""
        p.picked = null
        assertEquals("{\"open\":false,\"gen\":{\"source\":\"scan_service\",\"epoch\":\"5eed5eed5eed5eed\",\"counter\":3},\"kind\":\"unknown\",\"reason\":\"connecting\"}",
            h.stateJson(), "physical networks up, none picked yet (API 31+ best-matching not reported)")
        p.physical = false
        assertEquals("no_network", JSONObject(h.stateJson()).getString("reason"))
        p.physical = true
        p.picked = ScanPin(7, ScanNetKind.CELLULAR)
        assertEquals("cellular", JSONObject(h.stateJson()).getString("kind"))
        assertEquals("vpn_blocked", JSONObject(h.stateJson("vpn_blocked")).getString("reason"), "the live check's reason")
        assertFalse(JSONObject(h.stateJson("vpn_blocked")).getBoolean("open"))
        assertEquals("", JSONObject(h.stateJson("")).getString("reason"))
        val closed = host(p, StubEngine(p), open = false)
        assertEquals("scan_process", JSONObject(closed.stateJson()).getString("reason"))
        // Before the app sent its own-tunnel state the state reads it as "up"; the start reads the message's value.
        assertEquals(OwnTunnel.UP, p.policyAsked.last())
    }

    // ---- the checks before the engine -----------------------------------------------------------------------

    @Test
    fun emptyBaseIpsGetAddressesResolvedThroughThePin() {
        val p = FakePlatform(wifiPin)
        val e = StubEngine(p)
        val h = host(p, e)
        val epoch = h.receive()
        assertEquals(e.reply, h.handle(start, "up", epoch))
        assertEquals(listOf(Triple(wifiPin, "api.example.test", 2000L)), p.resolved)
        assertEquals(start, e.calls.single().first, "the request bytes are the app's")
        assertEquals(opts(epoch, ",\"probe_base_ips\":[\"192.0.2.10\",\"2001:db8::10\"]"), e.calls.single().second)
        assertEquals(listOf<Long?>(wifiPin.id), e.pinnedAtCall, "the engine ran with the process pinned")
        assertEquals(listOf("bind:101", "protector:101", "resolve", "engine"), p.log, "pin, protector, lookup, then the engine")
        assertTrue(h.scanMayBeActive())
        assertEquals(wifiPin, h.currentPin())
        // No base_ips key at all: the same.
        val p2 = FakePlatform(wifiPin)
        val e2 = StubEngine(p2)
        val h2 = host(p2, e2)
        h2.handle(start.replace("\"base_ips\":[],", ""), "down", h2.receive())
        assertTrue(e2.calls.single().second.contains("\"probe_base_ips\":[\"192.0.2.10\",\"2001:db8::10\"]"))
        // Only literals (no zone), at most 8, no duplicates.
        val p3 = FakePlatform(wifiPin).apply {
            resolveAnswer = { listOf("fe80::1%wlan0", "api.example.test", "192.0.2.1", "192.0.2.1") + (2..12).map { "192.0.2.$it" } }
        }
        val e3 = StubEngine(p3)
        val h3 = host(p3, e3)
        h3.handle(start, "up", h3.receive())
        val injected = JSONObject(e3.calls.single().second).getJSONArray("probe_base_ips")
        assertEquals((1..8).map { "192.0.2.$it" }, (0 until injected.length()).map { injected.getString(it) })
    }

    @Test
    fun noLookupWhenTheRequestCarriesAddressesOrALiteral() {
        val p = FakePlatform(wifiPin)
        val e = StubEngine(p)
        val h = host(p, e)
        val withIps = start.replace("\"base_ips\":[]", "\"base_ips\":[\"198.51.100.7\"]")
        val epoch = h.receive()
        h.handle(withIps, "up", epoch)
        assertEquals(opts(epoch), e.calls.single().second)
        val literal = start.replace("https://api.example.test", "https://198.51.100.9:8443")
        val epoch2 = h.receive()
        h.handle(literal, "up", epoch2)
        assertEquals(opts(epoch2), e.calls.last().second)
        h.handle(start.replace("https://api.example.test", "https://[2001:db8::9]"), "up", h.receive())
        assertTrue(p.resolved.isEmpty())
        assertEquals(listOf<Long?>(101, 101, 101), e.pinnedAtCall, "pinned anyway")
    }

    @Test
    fun resolverFailureStillCallsTheEngineOnlyPinned() {
        for (failure in listOf<() -> List<String>>({ emptyList() }, { throw java.net.UnknownHostException("x") }, { listOf("not-an-ip") })) {
            val p = FakePlatform(wifiPin).apply { resolveAnswer = failure }
            val e = StubEngine(p)
            val h = host(p, e)
            val epoch = h.receive()
            assertEquals(e.reply, h.handle(start, "up", epoch))
            assertEquals(opts(epoch), e.calls.single().second, "no addresses: the engine's own lookup runs on the pinned process")
            assertEquals(listOf<Long?>(wifiPin.id), e.pinnedAtCall)
            assertEquals(listOf(wifiPin), p.armed)
        }
    }

    @Test
    fun pinNotArmedRefusesNetworkBind() {
        val refused = "{\"error\":\"internal\",\"detail\":\"network_bind\"}"
        // bindProcessToNetwork answered true but the process is not bound to the pin.
        val p = FakePlatform(wifiPin).apply { armsTheProcess = false }
        val e = StubEngine(p)
        val h = host(p, e)
        assertEquals(refused, h.handle(start, "up", h.receive()))
        p.bound = 555 // bound to another network
        assertEquals(refused, h.handle(start, "up", h.receive()))
        assertTrue(p.armed.isEmpty() && p.resolved.isEmpty(), "nothing past a pin that is not armed: no protector, no lookup")
        assertEquals(null, h.currentPin())
        // bindProcessToNetwork failed.
        val p2 = FakePlatform(wifiPin).apply { bindOk = false }
        val e2 = StubEngine(p2)
        val h2 = host(p2, e2)
        assertEquals(refused, h2.handle(start, "up", h2.receive()))
        // No physical network to pin.
        val p3 = FakePlatform(null)
        val e3 = StubEngine(p3)
        val h3 = host(p3, e3)
        assertEquals(refused, h3.handle(start, "up", h3.receive()))
        assertTrue(e.calls.isEmpty() && e2.calls.isEmpty() && e3.calls.isEmpty(), "the engine is never called")
        assertTrue(p2.armed.isEmpty() && p3.armed.isEmpty(), "no protector without a pin")
        assertFalse(h.scanMayBeActive())
        // The pin lost during the lookup: refused right before the engine.
        val p4 = FakePlatform(wifiPin)
        p4.resolveAnswer = { p4.bound = null; emptyList() }
        val e4 = StubEngine(p4)
        val h4 = host(p4, e4)
        assertEquals(refused, h4.handle(start, "up", h4.receive()))
        assertTrue(e4.calls.isEmpty())
    }

    @Test
    fun blockedOrForeignVpnNeverCallsTheEngine() {
        for (reason in listOf("vpn_blocked", "tunnel_changed")) {
            val p = FakePlatform(wifiPin).apply { policyAnswer = reason }
            val e = StubEngine(p)
            val h = host(p, e)
            assertEquals("{\"error\":\"internal\",\"detail\":\"$reason\"}", h.handle(start, "changing", h.receive()))
            assertEquals(OwnTunnel.CHANGING, p.policyAsked.last(), "the message's own-tunnel state decides")
            assertEquals("{\"error\":\"internal\",\"detail\":\"$reason\"}",
                h.handle("{\"action\":\"scan_add\",\"scan_id\":\"scan-1\",\"candidates\":[]}", "up", h.receive()))
            assertTrue(e.calls.isEmpty(), "$reason: the engine is never called")
            assertTrue(p.log.isEmpty(), "$reason: no pin, no protector, no lookup")
        }
        // A message without the own-tunnel state: the policy gets null (API 28-29 then refuse as tunnel_changed).
        val p = FakePlatform(wifiPin)
        val h = host(p, StubEngine(p))
        h.handle(start, null, h.receive())
        assertEquals(null, p.policyAsked.last())
    }

    // Review R2: no window between the pre-start checks and the live check. Another VPN (or a block) that appears
    // during the name lookup refuses the start before the engine; one that appears while the engine takes the start
    // (before the scan is marked active, where the live check does not stop anything) stops the engine at once and
    // the start is answered as refused; one that came and went during the lookup still refuses it.
    @Test
    fun foreignVpnDuringTheLookupRefusesTheStart() {
        val p = FakePlatform(wifiPin)
        p.resolveAnswer = { p.foreignVpnAppears(); listOf("192.0.2.10") }
        val e = StubEngine(p)
        val h = host(p, e)
        assertEquals("{\"error\":\"internal\",\"detail\":\"vpn_blocked\"}", h.handle(start, "down", h.receive()))
        assertTrue(e.calls.isEmpty(), "the engine is never called")
        assertFalse(h.scanMayBeActive())
        // came and went: the verdict is clean again at the check, the count moved
        val q = FakePlatform(wifiPin)
        q.resolveAnswer = { q.foreignVpnAppears(); q.policyAnswer = ""; listOf("192.0.2.10") }
        val f = StubEngine(q)
        val g = host(q, f)
        assertEquals("{\"error\":\"internal\",\"detail\":\"vpn_blocked\"}", g.handle(start, "down", g.receive()))
        assertTrue(f.calls.isEmpty())
        // a transient VPN change (tunnel_changed) is refused as such
        val r = FakePlatform(wifiPin)
        r.resolveAnswer = { r.foreignVpnAppears("tunnel_changed"); r.policyAnswer = ""; emptyList() }
        val k = host(r, StubEngine(r))
        assertEquals("{\"error\":\"internal\",\"detail\":\"tunnel_changed\"}", k.handle(start, "up", k.receive()))
    }

    @Test
    fun foreignVpnWhileTheEngineTakesTheStartStopsIt() {
        for (stillThere in listOf(true, false)) {
            val p = FakePlatform(wifiPin)
            val e = StubEngine(p)
            e.duringCall = { p.foreignVpnAppears(); if (!stillThere) p.policyAnswer = "" }
            val h = host(p, e)
            assertEquals("{\"error\":\"internal\",\"detail\":\"vpn_blocked\"}", h.handle(start, "down", h.receive()))
            assertEquals(1, e.calls.size, "the engine took it")
            assertEquals(1, e.stops, "and was stopped at once")
            assertFalse(h.scanMayBeActive())
        }
        // nothing happened: the start stands, the engine keeps it
        val p = FakePlatform(wifiPin)
        val e = StubEngine(p)
        val h = host(p, e)
        assertEquals(e.reply, h.handle(start, "up", h.receive()))
        assertEquals(0, e.stops)
        assertTrue(h.scanMayBeActive())
    }

    @Test
    fun scanAddChecksTheScansPin() {
        val p = FakePlatform(wifiPin)
        val e = StubEngine(p)
        val h = host(p, e)
        val add = "{\"action\":\"scan_add\",\"scan_id\":\"scan-1\",\"candidates\":[]}"
        assertEquals("{\"error\":\"internal\",\"detail\":\"network_bind\"}", h.handle(add, "up", h.receive()), "no scan pinned")
        h.handle(start, "up", h.receive())
        val epoch = h.receive()
        assertEquals(e.reply, h.handle(add, "up", epoch))
        assertEquals(opts(epoch), e.calls.last().second)
        p.bound = 999
        assertEquals("{\"error\":\"internal\",\"detail\":\"network_bind\"}", h.handle(add, "up", h.receive()))
        assertEquals(2, e.calls.size)
    }

    @Test
    fun stopAllKeepsTheHostOpenAndRefusesOlderStarts() {
        val p = FakePlatform(wifiPin)
        val e = StubEngine(p).apply { stopReply = "{\"stopped\":false,\"instances\":1}" }
        val h = host(p, e)
        h.handle(start, "up", h.receive())
        assertTrue(h.scanMayBeActive())
        val old = h.receive()
        assertFalse(h.stopAll("vpn_blocked"))
        assertTrue(h.isOpen(), "the scan process has no tunnel whose change closes it")
        assertFalse(h.scanMayBeActive())
        assertEquals(ScanHostCore.TUNNEL_CHANGED, h.handle(start, "up", old), "a start received before the stop")
        assertEquals(e.reply, h.handle(start, "up", h.receive()))
        h.handle("{\"action\":\"scan_poll\",\"scan_id\":\"v\",\"since\":0}", "up", h.receive())
        assertTrue(h.scanMayBeActive())
        e.reply = "{\"type\":\"scan_progress\",\"done\":true,\"gen\":null}"
        h.handle("{\"action\":\"scan_poll\",\"scan_id\":\"v\",\"since\":0}", "up", h.receive())
        assertFalse(h.scanMayBeActive(), "a final poll ends it")
        assertEquals(ScanHostCore.SCAN_PROCESS_CLOSED, host(p, e, open = false).handle(start, "up", 0L))
    }

    @Test
    fun capsCarryNeedsVpnFalseAndTheScanServiceGen() {
        val p = FakePlatform(wifiPin)
        val caps = "{\"type\":\"scan_caps\",\"version\":\"tribe-scan-v1\",\"kinds\":[\"xray_full\",\"xray_leg\"],\"max_full_concurrent\":1,\"max_leg_concurrent\":4,\"needs_vpn\":true}"
        val h = host(p, StubEngine(p, caps))
        val out = h.handle("{\"action\":\"scan_caps\"}", "up", h.receive())
        assertEquals(caps.replace("\"needs_vpn\":true", "\"needs_vpn\":false").dropLast(1) + ",\"gen\":${element.json}}", out)
        val noKey = "{\"type\":\"scan_caps\",\"version\":\"tribe-scan-v1\",\"kinds\":[\"xray_leg\"],\"max_leg_concurrent\":4}"
        val h2 = host(p, StubEngine(p, noKey))
        assertFalse(JSONObject(h2.handle("{\"action\":\"scan_caps\"}", "up", h2.receive())).getBoolean("needs_vpn"))
        val already = "{\"type\":\"scan_caps\",\"needs_vpn\":false,\"gen\":{\"source\":\"scan_service\",\"epoch\":\"0000000000000001\",\"counter\":0}}"
        val h3 = host(p, StubEngine(p, already))
        assertEquals(already, h3.handle("{\"action\":\"scan_caps\"}", "up", h3.receive()), "nothing to change: the engine's bytes")
        // Pools: a measurable headroom with no tunnel share of the Go runtime (no Go limit in this process).
        assertEquals(ScanCapsPolicy.Pools(1, 4), ScanCapsPolicy.pools(ScanCapsPolicy.Pools(1, 4), 500.0, 24.0, tunnelShareMb = 0.0))
        assertEquals(ScanCapsPolicy.Pools(0, 0), ScanCapsPolicy.pools(ScanCapsPolicy.Pools(1, 4), 500.0, 24.0),
            "with a tunnel's share the same Go limit leaves nothing")
    }

    // ---- shared vectors -------------------------------------------------------------------------------------

    private fun vectorsFile(): File {
        System.getenv("TRIBE_UPSTREAM_VECTORS")?.let { dir -> File(dir, "scan_host_vectors.json").takeIf { it.isFile }?.let { return it } }
        var d: File? = File(System.getProperty("user.dir")).absoluteFile
        while (d != null) {
            val f = File(File(d, "client/core/serviceEngine/tests/vectors"), "scan_host_vectors.json")
            if (f.isFile) return f
            d = d.parentFile
        }
        error("scan_host_vectors.json not found (set TRIBE_UPSTREAM_VECTORS)")
    }

    private fun encode(v: Any?): String = when (v) {
        null, JSONObject.NULL -> "null"
        is JSONObject -> v.keys().asSequence().sorted().joinToString(",", "{", "}") { quote(it) + ":" + encode(v.get(it)) }
        is JSONArray -> (0 until v.length()).joinToString(",", "[", "]") { encode(v.get(it)) }
        is String -> quote(v)
        is Boolean -> v.toString()
        is Number -> JSONObject.numberToString(v)
        else -> error("unexpected ${v.javaClass}")
    }

    private fun quote(s: String): String {
        val sb = StringBuilder("\"")
        for (c in s) {
            when {
                c == '"' -> sb.append("\\\"")
                c == '\\' -> sb.append("\\\\")
                c < ' ' -> sb.append(String.format("\\u%04x", c.code))
                else -> sb.append(c)
            }
        }
        return sb.append('"').toString()
    }

    private fun vectorText(v: Any?): String = if (v is String) v else encode(v)

    // The test's own reading of "needs addresses" (not the code under test): a scan_start whose probe has no
    // base_ips and whose base host is a name.
    private fun needsAddresses(request: String): Boolean {
        val o = runCatching { JSONObject(request) }.getOrNull() ?: return false
        if (o.optString("action") != "scan_start") return false
        val probe = o.optJSONObject("probe") ?: return false
        if ((probe.optJSONArray("base_ips")?.length() ?: 0) > 0) return false
        val host = runCatching { URI(probe.optString("base")).host }.getOrNull() ?: return false
        return host.isNotEmpty() && !host.startsWith("[") && !host.all { it.isDigit() || it == '.' }
    }

    @Test
    fun replaysEveryRequestByteForByte() {
        val root = JSONObject(vectorsFile().readText())
        val requests = root.getJSONArray("requests")
        var relayed = 0
        var injected = 0
        var local = 0
        for (i in 0 until requests.length()) {
            val v = requests.getJSONObject(i)
            val name = v.getString("name")
            val input = vectorText(v.get("json"))
            val p = FakePlatform(wifiPin)
            val e = StubEngine(p)
            val h = host(p, e)
            val epoch = h.receive()
            val out = h.handle(input, "up", epoch)
            val action = runCatching { JSONObject(input).optString("action") }.getOrNull()
            if (action != null && action in ScanHostCore.RELAYED && action != "scan_add") {
                relayed++
                assertEquals(1, e.calls.size, "request $name relayed once")
                assertEquals(input, e.calls[0].first, "request $name: the engine got the vector bytes unchanged")
                val extra = if (needsAddresses(input)) ",\"probe_base_ips\":[\"192.0.2.10\",\"2001:db8::10\"]" else ""
                if (extra.isNotEmpty()) injected++
                assertEquals(opts(epoch, extra), e.calls[0].second, "request $name: host options")
                assertEquals(e.reply, out, "request $name: the engine's answer unchanged")
                if (action == "scan_start") assertEquals(listOf<Long?>(wifiPin.id), e.pinnedAtCall, "request $name: pinned")
            } else if (action == "scan_add") {
                // A scan_add with no pinned scan before it is refused by the pin check; after a start it is relayed.
                assertEquals("{\"error\":\"internal\",\"detail\":\"network_bind\"}", out)
                h.handle(start, "up", h.receive())
                val ep = h.receive()
                assertEquals(e.reply, h.handle(input, "up", ep))
                assertEquals(input to opts(ep), e.calls.last(), "request $name after a start")
                relayed++
            } else {
                local++
                assertTrue(e.calls.isEmpty(), "request $name: answered here")
                val expectError = v.getJSONObject("expect").optString("error")
                assertEquals(expectError, JSONObject(out).getString("error"), "request $name: the local answer is the vector's error")
            }
        }
        assertEquals(requests.length(), relayed + local)
        assertTrue(relayed >= 15 && injected >= 5 && local >= 3, "relayed $relayed, injected $injected, local $local")
    }

    @Test
    fun replaysEveryReplyByteForByteOrWithTheHostSplice() {
        val root = JSONObject(vectorsFile().readText())
        val replies = root.getJSONArray("replies")
        var unchanged = 0
        var spliced = 0
        for (i in 0 until replies.length()) {
            val v = replies.getJSONObject(i)
            val name = v.getString("name")
            val input = vectorText(v.get("json"))
            val p = FakePlatform(wifiPin)
            val h = host(p, StubEngine(p, input))
            val out = h.handle("{\"action\":\"scan_poll\",\"scan_id\":\"s\",\"since\":0}", "up", h.receive())
            val o = runCatching { JSONObject(input) }.getOrNull()
            val type = o?.optString("type")
            if (o == null || o.has("error") || (type != "scan_caps" && type != "scan_progress")) {
                unchanged++
                assertEquals(input, out, "reply $name: relayed byte for byte")
                continue
            }
            val genAbsent = !o.has("gen") || o.isNull("gen")
            val edited = genAbsent || (type == "scan_caps" && (o.optBoolean("needs_vpn", true) || o.optInt("max_awg_concurrent", 0) > 0))
            if (!edited) {
                unchanged++
                assertEquals(input, out, "reply $name: nothing to change")
                continue
            }
            spliced++
            val r = JSONObject(out)
            if (type == "scan_caps") {
                assertFalse(r.getBoolean("needs_vpn"), "reply $name: needs_vpn:false in the scan process")
                assertEquals(0, r.optInt("max_awg_concurrent", 0), "reply $name: no awg_mini on Android")
            }
            if (genAbsent) {
                assertEquals("scan_service", r.getJSONObject("gen").getString("source"), "reply $name")
                assertEquals(element.epochHex, r.getJSONObject("gen").getString("epoch"))
            } else {
                assertEquals(o.getJSONObject("gen").toString(), r.getJSONObject("gen").toString(), "reply $name: the engine's gen kept")
            }
            // Every other member keeps its value.
            for (k in o.keys()) {
                if (k in setOf("gen", "needs_vpn", "max_awg_concurrent", "kinds", "max_full_concurrent", "max_leg_concurrent",
                        "dns_plan", "can_verify_composite")) continue
                assertEquals(encode(o.get(k)), encode(r.get(k)), "reply $name: member $k unchanged")
            }
        }
        assertTrue(unchanged >= 20 && spliced >= 4, "replies: $unchanged unchanged, $spliced spliced")
    }
}
