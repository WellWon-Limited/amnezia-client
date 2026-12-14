package org.amnezia.vpn.util

fun shouldRestoreAfterUpdate(
    switchOn: Boolean,
    intentOn: Boolean,
    vpnPermissionHeld: Boolean,
    serviceRunning: Boolean,
    protocolState: String
): Boolean {
    // Tile and notification stops can leave the GUI intent on. :protocolApi depends on :utils, so use ProtocolState.name.
    val wasLive = when (protocolState) {
        "CONNECTED", "CONNECTING", "RECONNECTING" -> true
        else -> false
    }
    return switchOn && intentOn && vpnPermissionHeld && !serviceRunning && wasLive
}
