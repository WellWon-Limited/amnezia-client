package org.amnezia.vpn.protocol.xray.scan

import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

// AVPN (Scanner on Android, plan android-scan-process-plan.md v3 §3.6): the tunnel service's flag "in-tunnel scan
// host wanted". With a running core: off closes the host once (monitor stopped), on opens it once; a repeated value
// does nothing; a core start with the flag off does not open the host; nothing but the two hooks is reachable from
// the class (it cannot touch the tunnel). The service's flag file: absent = on (release 140).
class InTunnelScanHostSwitchTest {

    private class Hooks {
        var opens = 0
        var closes = 0
        var monitor = false
        val reasons = ArrayList<String>()
        var openResult = true
        val switch = InTunnelScanHostSwitch(
            open = { opens++; monitor = openResult; openResult },
            close = { r -> closes++; reasons += r; monitor = false },
        )
    }

    @Test
    fun processModeOnWithARunningCoreClosesOnce() {
        val h = Hooks()
        assertTrue(h.switch.wanted, "default on (release 140)")
        h.switch.onCoreStarted()
        assertEquals(1, h.opens)
        h.switch.set(false)
        assertEquals(1, h.closes)
        assertEquals(listOf("mode_off"), h.reasons)
        assertFalse(h.monitor, "the monitor stopped with the host")
        assertFalse(h.switch.isOpen)
        h.switch.set(false)
        assertEquals(1, h.closes, "a repeated value does nothing")
        assertEquals(1, h.opens)
    }

    @Test
    fun processModeOffWithARunningCoreOpensOnce() {
        val h = Hooks()
        h.switch.set(false)
        h.switch.onCoreStarted()
        assertEquals(0, h.opens, "a core start with the flag off does not open the host")
        h.switch.set(true)
        assertEquals(1, h.opens)
        assertTrue(h.monitor)
        h.switch.set(true)
        assertEquals(1, h.opens, "a repeated value does nothing")
        assertEquals(0, h.closes)
    }

    @Test
    fun coreLifecycle() {
        val h = Hooks()
        h.switch.set(false)
        h.switch.set(true) // core not running: stored only
        assertEquals(0, h.opens)
        h.switch.onCoreStarted()
        assertEquals(1, h.opens)
        h.switch.onCoreStopping("tunnel_stop")
        assertEquals(listOf("tunnel_stop"), h.reasons)
        h.switch.onCoreStopping("tunnel_stop")
        assertEquals(1, h.closes, "closed once")
        h.switch.set(false)
        h.switch.set(true) // core stopped (terminal lease, user stop): nothing opens until the next start
        assertEquals(1, h.opens)
        h.switch.onCoreStarted()
        assertEquals(2, h.opens)
        // An open that failed leaves the host closed; turning the flag off then closes nothing.
        val f = Hooks().apply { openResult = false }
        f.switch.onCoreStarted()
        assertFalse(f.switch.isOpen)
        f.switch.set(false)
        assertEquals(0, f.closes)
    }

    @Test
    fun noTunnelHookIsReachableFromTheClass() {
        // State: the two hooks and three booleans - no reference to a protocol, a service or the native library.
        val fieldTypes = InTunnelScanHostSwitch::class.java.declaredFields
            .filterNot { it.isSynthetic || java.lang.reflect.Modifier.isStatic(it.modifiers) }
            .map { it.type }
        assertEquals(5, fieldTypes.size, "fields: $fieldTypes")
        assertTrue(fieldTypes.all { it == Boolean::class.javaPrimitiveType || kotlin.Function::class.java.isAssignableFrom(it) },
            "fields: $fieldTypes")
        // Source: no tunnel, protocol or native call at all.
        val src = generateSequence(File(System.getProperty("user.dir")).absoluteFile) { it.parentFile }
            .map { File(it, "src/main/kotlin/scan/InTunnelScanHostSwitch.kt") }.firstOrNull { it.isFile }
            ?: generateSequence(File(System.getProperty("user.dir")).absoluteFile) { it.parentFile }
                .map { File(it, "client/android/xray/src/main/kotlin/scan/InTunnelScanHostSwitch.kt") }.first { it.isFile }
        val code = src.readText().lines().filterNot { it.trimStart().startsWith("//") }.joinToString("\n")
        for (forbidden in listOf("LibXray", "Xray", "stopVpn", "startVpn", "reconnect", "establish(", "stopXray", "runXray",
                "stopTun2Socks", "SocketControllers", "VpnService", "import android")) {
            assertFalse(code.contains(forbidden), "InTunnelScanHostSwitch must not reference $forbidden")
        }
    }

    @Test
    fun flagFile() {
        val dir = Files.createTempDirectory("scan-flag").toFile()
        try {
            val f = InTunnelScanHostFlagFile(File(File(dir, "tribe"), "scan_in_tunnel_host"))
            assertTrue(f.load(), "absent = on")
            assertTrue(f.store(false))
            assertFalse(f.load())
            assertFalse(InTunnelScanHostFlagFile(File(File(dir, "tribe"), "scan_in_tunnel_host")).load(), "read fresh by another reader")
            assertTrue(f.store(false))
            assertTrue(f.store(true))
            assertTrue(f.load())
            File(File(dir, "tribe"), "scan_in_tunnel_host").writeText("garbage")
            assertTrue(f.load(), "unreadable = on")
            assertEquals(listOf("scan_in_tunnel_host"), File(dir, "tribe").list()!!.sorted(), "no temporary file left")
        } finally {
            dir.deleteRecursively()
        }
    }
}
