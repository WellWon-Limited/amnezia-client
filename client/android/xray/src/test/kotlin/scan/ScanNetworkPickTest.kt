package org.amnezia.vpn.protocol.xray.scan

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

// AVPN (Scanner on Android, plan android-scan-process-plan.md v3 §3.3): the physical network a scan pins, per API
// level exactly as the plan's table - API 31+ only the best-matching callback's network; API 28-30 the active
// network when it is not a VPN, else the validated physical networks, ethernet before Wi-Fi before cellular.
class ScanNetworkPickTest {
    private val wifi = ScanNetFacts(id = 11, kind = ScanNetKind.WIFI, validated = true)
    private val cell = ScanNetFacts(id = 12, kind = ScanNetKind.CELLULAR, validated = true)
    private val eth = ScanNetFacts(id = 13, kind = ScanNetKind.ETHERNET, validated = true)
    private val vpn = ScanNetFacts(id = 99, kind = ScanNetKind.UNKNOWN, validated = true, vpn = true)

    // Review R3: the best physical network moving from Wi-Fi to cellular while both stay up is a new generation of the
    // scan process's element (a network change for the app), not only a new `kind` in its state; the first known pick
    // is the baseline; an unknown pick keeps the last known one.
    @Test
    fun bestNetworkMoveIsANewGeneration() {
        val links = listOf("wifi|wlan0|10.0.0.5/24", "cellular|rmnet0|100.64.0.9/32")
        val g = ScanPathGeneration(7, ScanNetElement.SCAN_SERVICE_SOURCE)
        var pick: String? = null
        fun seen(best: ScanPin?): Long {
            val previous = pick
            pick = ScanNetworkPick.pickPart(previous, best)
            val sig = ScanNetworkPick.generationSignature(links, pick)
            if (previous == null && pick != null) g.rebase(sig) else g.observe(sig)
            return g.element().counter
        }
        assertEquals(0, seen(null), "the monitor started, no pick yet")
        assertEquals(0, seen(ScanPin(11, ScanNetKind.WIFI)), "the first known pick is the baseline")
        assertEquals(0, seen(ScanPin(11, ScanNetKind.WIFI)))
        assertEquals(0, seen(null), "no pick right now: the last known one stays")
        assertEquals(1, seen(ScanPin(12, ScanNetKind.CELLULAR)), "Wi-Fi -> cellular, both still up: a new generation")
        assertEquals(1, seen(ScanPin(12, ScanNetKind.CELLULAR)))
        assertEquals(ScanNetworkPick.generationSignature(links.reversed(), "x"), ScanNetworkPick.generationSignature(links, "x"))
    }

    @Test
    fun api31UsesOnlyTheBestMatchingNetwork() {
        // The system's best physical network is cellular (e.g. Wi-Fi without internet): Wi-Fi is not preferred.
        assertEquals(cell, ScanNetworkPick.pick(31, listOf(wifi, cell), bestMatching = cell, active = null))
        assertEquals(cell, ScanNetworkPick.pick(34, listOf(wifi, cell), bestMatching = cell, active = wifi),
            "API 31+: the active network is not consulted")
        assertNull(ScanNetworkPick.pick(31, listOf(wifi, cell), bestMatching = null, active = wifi),
            "API 31+ before the callback reported: no pin (connecting), no fallback rule")
        assertNull(ScanNetworkPick.pick(31, listOf(wifi), bestMatching = vpn, active = null), "never a VPN")
        assertNull(ScanNetworkPick.pick(31, listOf(wifi), bestMatching = cell.copy(internet = false), active = null))
    }

    @Test
    fun api30ActiveNetworkWhenItIsNotAVpn() {
        assertEquals(cell, ScanNetworkPick.pick(30, listOf(wifi, cell), bestMatching = wifi, active = cell),
            "API 30: the active non-VPN network, the best-matching facts are ignored")
        assertEquals(wifi, ScanNetworkPick.pick(29, listOf(wifi, cell), bestMatching = null, active = wifi))
        // The active network may not be in the monitor's set yet (callback lag): its own facts are used.
        val lagging = ScanNetFacts(id = 21, kind = ScanNetKind.WIFI, validated = false)
        assertEquals(lagging, ScanNetworkPick.pick(30, listOf(cell), bestMatching = null, active = lagging))
    }

    @Test
    fun api28ActiveVpnRanksTheValidatedPhysicalNetworks() {
        assertEquals(eth, ScanNetworkPick.pick(28, listOf(cell, wifi, eth), bestMatching = null, active = vpn))
        assertEquals(wifi, ScanNetworkPick.pick(28, listOf(cell, wifi), bestMatching = null, active = vpn))
        assertEquals(cell, ScanNetworkPick.pick(30, listOf(cell, wifi.copy(validated = false)), bestMatching = null, active = vpn),
            "an unvalidated network is not picked")
        assertNull(ScanNetworkPick.pick(28, listOf(wifi.copy(validated = false)), bestMatching = null, active = vpn))
        assertNull(ScanNetworkPick.pick(28, emptyList(), bestMatching = null, active = null))
        val wifi2 = ScanNetFacts(id = 5, kind = ScanNetKind.WIFI, validated = true)
        assertEquals(wifi2, ScanNetworkPick.pick(28, listOf(wifi, wifi2), bestMatching = null, active = vpn),
            "ties: the lower id, a stable choice")
        assertEquals(wifi, ScanNetworkPick.pick(28, listOf(wifi, vpn), bestMatching = null, active = null),
            "no active network: the same rank; a VPN in the set is never picked")
    }

    @Test
    fun defaultKindAndTransportOrder() {
        assertEquals(ScanNetKind.CELLULAR, ScanNetworkPick.defaultKind(31, listOf(wifi), cell, null))
        assertEquals(ScanNetKind.UNKNOWN, ScanNetworkPick.defaultKind(31, listOf(wifi), null, wifi))
        assertEquals(ScanNetKind.WIFI, ScanNetworkPick.defaultKind(28, listOf(wifi, cell), null, vpn))
        assertEquals(ScanNetKind.ETHERNET, ScanNetKind.of(ethernet = true, wifi = true, cellular = true))
        assertEquals(ScanNetKind.WIFI, ScanNetKind.of(ethernet = false, wifi = true, cellular = true))
        assertEquals(ScanNetKind.CELLULAR, ScanNetKind.of(ethernet = false, wifi = false, cellular = true))
        assertEquals(ScanNetKind.UNKNOWN, ScanNetKind.of(ethernet = false, wifi = false, cellular = false))
        assertEquals(listOf("ethernet", "wifi", "cellular", "unknown"), ScanNetKind.entries.map { it.wire })
    }
}
