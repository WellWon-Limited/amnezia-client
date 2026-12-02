package org.amnezia.vpn.protocol.xray.scan

import java.io.File

// AVPN (Scanner on Android; plan ~/avpn-build/plans/provider-pool/android-scan-process-plan.md v3 §3.6): the
// tunnel service's flag "in-tunnel scan host wanted". Process mode moves the probes to :tribeScan, so the in-tunnel
// host (XrayScanHost) of a running Xray core is closed while the flag is off and opened again when it is on - live,
// without touching the tunnel: the only things this class can call are the two hooks it is given (Xray.kt passes
// XrayScanHost.open and XrayScanHost.stopAllAndClose). Idempotent: a repeated value does nothing. Default "on"
// (release 140) while the flag was never set. Pure, JVM-tested (InTunnelScanHostSwitchTest).
class InTunnelScanHostSwitch(
    private val open: () -> Boolean,
    private val close: (reason: String) -> Unit,
    wanted: Boolean = true,
) {
    companion object {
        const val MODE_OFF = "mode_off"

        // SCAN_HOST_STATE of a tunnel service that has no in-tunnel host (AmneziaWG, OpenVPN, no session yet): the
        // acknowledgement of Action.SCAN_IN_TUNNEL_HOST (the flag is stored, nothing else happens).
        const val NO_HOST_STATE =
            "{\"open\":false,\"gen\":{\"source\":\"${ScanNetElement.SOURCE}\",\"epoch\":\"0000000000000000\",\"counter\":0},\"in_tunnel\":false}"
    }

    private var wantedFlag = wanted
    private var coreRunning = false
    private var opened = false

    val wanted: Boolean
        @Synchronized get() = wantedFlag

    // The host was opened through this switch and not closed since.
    val isOpen: Boolean
        @Synchronized get() = opened

    // Action.SCAN_IN_TUNNEL_HOST (or the value stored by the service before a start).
    @Synchronized
    fun set(on: Boolean) {
        if (on == wantedFlag) return
        wantedFlag = on
        if (!coreRunning) return
        if (on && !opened) {
            opened = open()
        } else if (!on && opened) {
            opened = false
            close(MODE_OFF)
        }
    }

    // The tunnel core runs (after a successful start).
    @Synchronized
    fun onCoreStarted() {
        coreRunning = true
        if (wantedFlag && !opened) opened = open()
    }

    // Before the tunnel core stops (user stop, node switch, terminal lease, service end).
    @Synchronized
    fun onCoreStopping(reason: String) {
        coreRunning = false
        if (opened) {
            opened = false
            close(reason)
        }
    }
}

// The tunnel service's own store of the flag: one small file written only by tunnel service processes, read fresh
// at every start (a process cache of SharedPreferences would not see another tunnel process's write; the shared
// Prefs file is left alone, so no process overwrites another one's keys). Absent or unreadable = "on" (140).
// Written atomically (temporary file + rename), only when the value changes.
class InTunnelScanHostFlagFile(private val file: File) {
    fun load(): Boolean = runCatching { file.readText().trim() }.getOrNull() != "0"

    fun store(on: Boolean): Boolean {
        if (load() == on && file.isFile) return true
        val dir = file.absoluteFile.parentFile ?: return false
        return runCatching {
            dir.mkdirs()
            // A unique temporary name: two tunnel processes may write at the same time.
            val temp = File.createTempFile("." + file.name, ".tmp", dir)
            temp.writeText(if (on) "1" else "0")
            if (!temp.renameTo(file)) {
                temp.delete()
                false
            } else true
        }.getOrDefault(false)
    }
}
