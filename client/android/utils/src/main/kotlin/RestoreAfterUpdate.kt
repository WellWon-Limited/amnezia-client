package org.amnezia.vpn.util

fun shouldRestoreAfterUpdate(
    switchOn: Boolean,
    vpnPermissionHeld: Boolean,
    serviceRunning: Boolean,
    protocolState: String
): Boolean {
    // The service records changes from every control surface. :protocolApi depends on :utils, so use ProtocolState.name.
    val wasLive = when (protocolState) {
        "CONNECTED", "CONNECTING", "RECONNECTING" -> true
        else -> false
    }
    return switchOn && vpnPermissionHeld && !serviceRunning && wasLive
}
