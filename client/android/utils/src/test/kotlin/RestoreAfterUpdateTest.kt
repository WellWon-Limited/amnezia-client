package org.amnezia.vpn.util

import kotlin.test.Test
import kotlin.test.assertEquals

class RestoreAfterUpdateTest {
    @Test
    fun onlyAnAuthorizedIdleRestoreOfALiveSessionStarts() {
        val states = mapOf(
            "DISCONNECTED" to false,
            "CONNECTED" to true,
            "CONNECTING" to true,
            "DISCONNECTING" to false,
            "RECONNECTING" to true,
            "UNKNOWN" to false
        )
        for ((state, wasLive) in states) {
            for (mask in 0..15) {
                val start = shouldRestoreAfterUpdate(
                    switchOn = (mask and 1) != 0,
                    intentOn = (mask and 2) != 0,
                    vpnPermissionHeld = (mask and 4) != 0,
                    serviceRunning = (mask and 8) != 0,
                    protocolState = state
                )
                assertEquals(wasLive && mask == 7, start, "state=$state mask=$mask")
            }
        }
    }
}
