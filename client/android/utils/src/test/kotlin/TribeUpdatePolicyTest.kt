package org.amnezia.vpn.util

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.amnezia.vpn.util.TribeUpdatePolicy.Step

class TribeUpdatePolicyTest {
    // The cases ApkUpdatePolicy.h passes too (apk_update_policy_check.cpp).
    @Test
    fun agreesWithTheCppPolicy() {
        val name = "client/core/serviceEngine/tests/vectors/apk_update_policy.tsv"
        val file = generateSequence(File("").absoluteFile) { it.parentFile }.map { File(it, name) }.first { it.isFile }
        val cases = file.readLines().filter { it.isNotEmpty() && !it.startsWith("#") }.map { it.split('\t') }
        for (c in cases) when (c[0]) {
            "url" -> assertEquals(c[1] == "yes", TribeUpdatePolicy.urlAllowed(c[2]), c.toString())
            "verdict" -> {
                val f = c[2].split('|')
                val apk = if (f[0] != "ok") null
                else ApkFacts(f[1], f[2].toLong(), f[3], signerMatches = f[4] == "1", abiMatches = f[5] == "1")
                assertEquals(c[1], TribeUpdatePolicy.verdict(apk, c[3], c[4].toLong(), c[5]).name, c.toString())
            }
            else -> error("unknown case $c")
        }
        assertTrue(cases.size >= 25)
    }

    private fun next(ready: Boolean = true, asked: Boolean = false, offered: Boolean = false, failures: Int = 0,
                     vpn: Boolean = false, ui: Boolean = false, readyMs: Long = 0) =
        TribeUpdatePolicy.next(ready, asked, offered, failures, vpn, ui, readyMs)

    @Test
    fun installsWithoutATapOnlyWithTheVpnOffAndNoScreenOpen() {
        for (vpn in listOf(false, true)) for (ui in listOf(false, true)) for (hours in listOf(0L, 23L, 24L, 500L)) {
            val step = next(vpn = vpn, ui = ui, readyMs = hours * 3_600_000)
            assertEquals(!vpn && !ui, step == Step.INSTALL, "vpn=$vpn ui=$ui hours=$hours")
        }
    }

    @Test
    fun downloadsWhateverTheVpnAndTheScreenAre() {
        for (vpn in listOf(false, true)) for (ui in listOf(false, true))
            assertEquals(Step.DOWNLOAD, next(ready = false, vpn = vpn, ui = ui))
    }

    @Test
    fun aVpnThatStaysOnGetsOneOfferAfterADay() {
        assertEquals(Step.WAIT, next(vpn = true, readyMs = 24L * 3_600_000 - 1))
        assertEquals(Step.ASK, next(vpn = true, readyMs = 24L * 3_600_000))
        assertEquals(Step.WAIT, next(vpn = true, readyMs = 48L * 3_600_000, offered = true))
        // not answered, and then the VPN goes off: the switch is on, so it installs itself
        assertEquals(Step.INSTALL, next(vpn = false, readyMs = 48L * 3_600_000, offered = true))
    }

    @Test
    fun aDeclinedOrBrokenVersionIsLeftAlone() {
        for (ready in listOf(false, true)) {
            assertEquals(Step.STOP, next(ready = ready, asked = true))
            assertEquals(Step.STOP, next(ready = ready, failures = TribeUpdatePolicy.MAX_FAILURES))
        }
    }
}
