package org.amnezia.vpn.protocol.xray.scan

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

// AVPN (Scanner on Android, plan android-scan-process-plan.md v3 §3.3, lead's decision F4): a VPN that is not
// Tribe's own and applies to this app refuses the scan (vpn_blocked), even when a bind would succeed. API 28 and 29
// read the app's own-tunnel state (no owner UID there); API 30+ read the owner UID only. A block (another app's
// lockdown) refuses too.
class ForeignVpnPolicyTest {
    private val me = 10123
    private val other = 10999
    private fun known(vpn: Boolean, owner: Int? = null) = ScanDefaultNet.Known(vpn, owner)
    private fun verdict(api: Int, d: ScanDefaultNet, own: OwnTunnel?, blocked: Boolean = false) =
        ForeignVpnPolicy.verdict(api, d, me, own, blocked)

    @Test
    fun api28And29UseTheAppsOwnTunnelState() {
        for (api in listOf(28, 29)) {
            val vpnUp = known(vpn = true)
            assertEquals("", verdict(api, vpnUp, OwnTunnel.UP), "API $api: Tribe's own tunnel")
            assertEquals("tunnel_changed", verdict(api, vpnUp, OwnTunnel.CHANGING), "API $api: changing")
            assertEquals("vpn_blocked", verdict(api, vpnUp, OwnTunnel.DOWN), "API $api: a VPN while ours is down = foreign")
            assertEquals("tunnel_changed", verdict(api, vpnUp, null), "API $api: the app's state not known yet")
            // Even if an owner UID were passed below API 30, it is not what decides there.
            assertEquals("vpn_blocked", verdict(api, known(vpn = true, owner = me), OwnTunnel.DOWN))
            assertEquals("", verdict(api, known(vpn = true, owner = other), OwnTunnel.UP))
        }
    }

    // Integration seam: C++ sends "changing" while it does not know the own tunnel yet. With no tunnel service process
    // at all the app knows Tribe has no VPN: relayed as "down", so another VPN reads vpn_blocked (not "VPN is
    // switching" forever on a cold start without a tunnel). A live tunnel process keeps "changing"; up / down pass.
    @Test
    fun changingWithoutAnyTunnelProcessIsRelayedAsDown() {
        assertEquals("down", OwnTunnel.relayed("changing") { false })
        assertEquals("changing", OwnTunnel.relayed("changing") { true })
        assertEquals("changing", OwnTunnel.relayed("changing") { null }, "unreadable: unchanged")
        var asked = 0
        assertEquals("up", OwnTunnel.relayed("up") { asked++; false })
        assertEquals("down", OwnTunnel.relayed("down") { asked++; true })
        assertEquals(0, asked, "the process list is read only for changing")
        val relayed = OwnTunnel.parse(OwnTunnel.relayed("changing") { false })
        assertEquals("vpn_blocked", verdict(29, known(vpn = true), relayed), "another VPN on a cold start without a tunnel")
    }

    @Test
    fun api30AndAboveUseTheOwnerUid() {
        for (api in listOf(30, 31, 34, 35)) {
            assertEquals("", verdict(api, known(vpn = true, owner = me), OwnTunnel.DOWN), "API $api: owner = Tribe")
            assertEquals("", verdict(api, known(vpn = true, owner = me), OwnTunnel.CHANGING),
                "API $api: the app state does not decide")
            assertEquals("vpn_blocked", verdict(api, known(vpn = true, owner = other), OwnTunnel.UP), "API $api: foreign owner")
            assertEquals("vpn_blocked", verdict(api, known(vpn = true, owner = -1), OwnTunnel.UP),
                "API $api: owner hidden (INVALID_UID) counts as foreign - fails closed")
            assertEquals("vpn_blocked", verdict(api, known(vpn = true, owner = null), OwnTunnel.UP))
        }
    }

    @Test
    fun otherVpnShapes() {
        // A bypassable VPN of another app applies to Tribe: the default network of Tribe's UID is that VPN. A bind
        // to the physical network would succeed - refused anyway.
        assertEquals("vpn_blocked", verdict(34, known(vpn = true, owner = other), OwnTunnel.DOWN))
        assertEquals("vpn_blocked", verdict(29, known(vpn = true), OwnTunnel.DOWN))
        // A per-app VPN that includes Tribe: the same default network shape.
        assertEquals("vpn_blocked", verdict(30, known(vpn = true, owner = other), null))
        // A per-app VPN that excludes Tribe: Tribe's default network is the physical one - the scan runs.
        assertEquals("", verdict(34, known(vpn = false), OwnTunnel.DOWN))
        assertEquals("", verdict(28, known(vpn = false), null))
        // No default network: no VPN applies (the pin decides about "no network").
        assertEquals("", verdict(29, ScanDefaultNet.None, null))
        // Capabilities could not be read: fail closed as tunnel_changed, then retry.
        assertEquals("tunnel_changed", verdict(34, ScanDefaultNet.Unreadable, OwnTunnel.UP))
        assertEquals("tunnel_changed", verdict(28, ScanDefaultNet.Unreadable, OwnTunnel.UP))
    }

    @Test
    fun blockedRefusesWhateverTheNetwork() {
        for (api in listOf(28, 29, 30, 34)) {
            assertEquals("vpn_blocked", verdict(api, known(vpn = false), OwnTunnel.UP, blocked = true))
            assertEquals("vpn_blocked", verdict(api, known(vpn = true, owner = me), OwnTunnel.UP, blocked = true))
            assertEquals("vpn_blocked", verdict(api, ScanDefaultNet.None, null, blocked = true))
        }
        // API 29+: the blocked callback; API 28: the BLOCKED detailed state; any level: EPERM on a bind.
        assertTrue(ScanBlocked.isBlocked(29, callbackBlocked = true, detailedStateBlocked = false, bindEperm = false))
        assertFalse(ScanBlocked.isBlocked(29, callbackBlocked = false, detailedStateBlocked = true, bindEperm = false),
            "API 29+: the deprecated detailed state is not read")
        assertTrue(ScanBlocked.isBlocked(28, callbackBlocked = false, detailedStateBlocked = true, bindEperm = false))
        assertFalse(ScanBlocked.isBlocked(28, callbackBlocked = true, detailedStateBlocked = false, bindEperm = false),
            "API 28 has no blocked callback")
        assertTrue(ScanBlocked.isBlocked(28, callbackBlocked = false, detailedStateBlocked = false, bindEperm = true))
        assertTrue(ScanBlocked.isBlocked(34, callbackBlocked = false, detailedStateBlocked = false, bindEperm = true))
        assertFalse(ScanBlocked.isBlocked(34, callbackBlocked = false, detailedStateBlocked = false, bindEperm = false))
    }

    @Test
    fun defaultNetworkChangeStopsAScanOnlyWithoutOwnerUid() {
        assertTrue(ForeignVpnPolicy.defaultChangeStopsScan(28))
        assertTrue(ForeignVpnPolicy.defaultChangeStopsScan(29))
        assertFalse(ForeignVpnPolicy.defaultChangeStopsScan(30))
        assertFalse(ForeignVpnPolicy.defaultChangeStopsScan(35))
        assertEquals(OwnTunnel.CHANGING, OwnTunnel.parse("changing"))
        assertEquals(OwnTunnel.UP, OwnTunnel.parse("up"))
        assertEquals(OwnTunnel.DOWN, OwnTunnel.parse("down"))
        assertEquals(null, OwnTunnel.parse("UP"))
        assertEquals(null, OwnTunnel.parse(null))
    }
}
