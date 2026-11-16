package org.amnezia.vpn.util.net

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

// AVPN (Scanner on Android, plan android-scan-process-plan.md v3 §3.2, §3.5): the app process's network element.
// An explicit start is seeded (the first element is complete) and gets a new epoch; stop clears it and
// elementIfRunning then answers ""; the additive default_kind follows the plan's API rule; the legacy start of
// release 140 (no seed, counter on signature changes only) is unchanged.
class ScanAppNetworkStateTest {
    private val epochs = ArrayDeque(listOf(0x1111L, 0x2222L, 0x3333L, 0x4444L))
    private val state = ScanAppNetworkState { epochs.removeFirst() }
    private val wifi = "wlan" to ScanAppNetworkState.Net("wifi", "wlan0|192.0.2.2/24", validated = true)
    private val cell = "rmnet" to ScanAppNetworkState.Net("cellular", "rmnet0|198.51.100.2/30", validated = true)

    @Test
    fun explicitStartIsSeededAndStopClears() {
        assertEquals("", state.elementWithDefault(34), "not running: nothing, and nothing is started")
        state.begin(explicit = true, seed = mapOf(wifi, cell))
        assertEquals("{\"source\":\"app\",\"epoch\":\"0000000000001111\",\"counter\":0,\"kind\":\"wifi\"}", state.element(),
            "complete at once, before any callback")
        assertEquals("{\"source\":\"app\",\"epoch\":\"0000000000001111\",\"counter\":0,\"kind\":\"wifi\",\"default_kind\":\"wifi\"}",
            state.elementWithDefault(30))
        state.remove("rmnet")
        assertTrue(state.element().contains("\"counter\":1"), "a change of the set after the seed counts")
        state.end()
        assertEquals("", state.elementWithDefault(34))
        assertEquals("", state.element())
        state.update("wlan") { wifi.second }
        assertEquals("", state.element(), "a late callback after stop changes nothing")
        state.begin(explicit = true, seed = emptyMap())
        assertEquals("{\"source\":\"app\",\"epoch\":\"0000000000002222\",\"counter\":0,\"kind\":\"\"}", state.element(),
            "a new monitor start: a new epoch; no network is a complete answer too")
        assertEquals("{\"source\":\"app\",\"epoch\":\"0000000000002222\",\"counter\":0,\"kind\":\"\",\"default_kind\":\"unknown\"}",
            state.elementWithDefault(34))
    }

    @Test
    fun legacyStartUnchanged() {
        state.begin(explicit = false, seed = null)
        assertEquals("", state.element(), "release 140: empty until the first network")
        state.update("wlan") { old -> ScanAppNetworkState.Net("wifi", old?.link ?: "") }
        assertEquals("{\"source\":\"app\",\"epoch\":\"0000000000001111\",\"counter\":0,\"kind\":\"wifi\"}", state.element())
        state.update("wlan") { old -> ScanAppNetworkState.Net(old?.transport ?: "other", "wlan0|192.0.2.2/24") }
        assertTrue(state.element().contains("\"counter\":1"))
        state.update("wlan") { old -> old!!.copy(validated = true) }
        assertTrue(state.element().contains("\"counter\":1"), "validation is not part of the signature")
        state.update("eth") { ScanAppNetworkState.Net("ethernet", "eth0|") }
        assertTrue(state.element().endsWith("\"counter\":2,\"kind\":\"ethernet\"}"))
    }

    @Test
    fun defaultKindPerApiLevel() {
        state.begin(explicit = true, seed = mapOf(wifi, cell))
        assertEquals("unknown", state.defaultKind(31), "API 31+: only the best-matching network, not reported yet")
        state.setBest("rmnet")
        assertEquals("cellular", state.defaultKind(31))
        state.setBest(null)
        assertEquals("unknown", state.defaultKind(34))
        // API 28-30: the active network when it is not a VPN.
        state.setActive("rmnet", vpn = false, transport = "cellular")
        assertEquals("cellular", state.defaultKind(30))
        // The active network is a VPN: the validated physical networks, ethernet before Wi-Fi before cellular.
        state.setActive("tun", vpn = true, transport = null)
        assertEquals("wifi", state.defaultKind(29))
        state.update("wlan") { old -> old!!.copy(validated = false) }
        assertEquals("cellular", state.defaultKind(28))
        state.update("eth") { ScanAppNetworkState.Net("ethernet", "eth0|", validated = true) }
        assertEquals("ethernet", state.defaultKind(28))
        // Active non-VPN not yet in the set (callback lag): its own transport.
        state.setActive("other", vpn = false, transport = "wifi")
        assertEquals("wifi", state.defaultKind(30))
    }
}
