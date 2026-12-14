package org.amnezia.vpn.util

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.amnezia.vpn.util.DevDropRule.Mode

// AVPN: opt-in at session start and loss while connected are separate decisions.
class DevDropRuleTest {
    @Test fun controls() {
        for (value in listOf("", "20", "20:syn", "20:unknown")) {
            assertEquals(value, DevDropRule.parse("""{"other":true,"dev_drop_node":"$value"}"""))
        }
        for (json in listOf(
            "", "{}", "[]", "{", """{"dev_drop_node":20}""", """{"dev_drop_node":true}""",
            """{"dev_drop_node":null}""", """{"dev_drop_node":"20"} trailing""",
            """{"dev_drop_node":"20","dev_drop_node":"20"}""",
            "{\"dev_drop_node\":\"20\"", """{dev_drop_node:'20'}"""
        )) assertNull(DevDropRule.parse(json), json)
    }

    @Test fun exactSession() {
        assertEquals(Mode.ALL, DevDropRule.mode("20", "20"))
        assertEquals(Mode.SYN, DevDropRule.mode("20:syn", "20"))
        assertEquals(Mode.SYN, DevDropRule.mode("up:42:syn", "up:42"))
        for (value in listOf(null, "", "2", "020", " 20", "2:syn", ":syn", "20:SYN", "20:syn:syn")) {
            assertEquals(Mode.OFF, DevDropRule.mode(value, "20"))
        }
        assertEquals(Mode.OFF, DevDropRule.mode(":syn", ""))
    }

    private fun packet(v6: Boolean, flags: Int, protocol: Int = 6): ByteArray {
        val tcp = if (v6) 40 else 20
        return ByteArray(tcp + 20).apply {
            this[0] = if (v6) 0x60 else 0x45
            this[if (v6) 5 else 3] = if (v6) 20 else size.toByte()
            this[if (v6) 6 else 9] = protocol.toByte()
            this[tcp + 12] = 0x50
            this[tcp + 13] = flags.toByte()
        }
    }

    @Test fun directionsAndModes() {
        val syn = packet(false, 2)
        for (outbound in listOf(false, true)) {
            assertTrue(DevDropRule.drop(Mode.ALL, outbound, syn, syn.size))
            assertFalse(DevDropRule.drop(Mode.OFF, outbound, syn, syn.size))
            assertEquals(outbound, DevDropRule.drop(Mode.SYN, outbound, syn, syn.size))
        }
    }

    @Test fun onlyOpeningSyn() {
        fun drops(p: ByteArray, size: Int = p.size) = DevDropRule.drop(Mode.SYN, true, p, size)
        for (v6 in listOf(false, true)) {
            val syn = packet(v6, 2)
            assertTrue(drops(syn))
            assertFalse(drops(packet(v6, 0x12)))
            assertFalse(drops(packet(v6, 0x10)))
            assertFalse(drops(packet(v6, 0x06)))
            assertFalse(drops(packet(v6, 0x03)))
            assertFalse(drops(packet(v6, 2, 17)))
            for (size in syn.indices) {
                assertFalse(drops(syn, size))
                assertFalse(drops(syn.copyOf(size)))
            }
            assertFalse(drops(syn.apply { this[size - 8] = 0x60 }))
        }
        assertFalse(drops(packet(false, 2).apply { this[7] = 1 }))
        val ext = packet(true, 2).copyOf(68)
        ext.copyInto(ext, 48, 40, 60)
        ext[5] = 28
        ext[6] = 60
        ext[40] = 6
        assertTrue(drops(ext))
        ext[41] = 127
        assertFalse(drops(ext))
    }
}
