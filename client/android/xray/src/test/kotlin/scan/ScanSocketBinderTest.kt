package org.amnezia.vpn.protocol.xray.scan

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

// AVPN (Scanner on Android, plan android-scan-process-plan.md v3 §3.3): the probe protector of the scan process -
// dup the fd, bind the duplicate to the pinned network, close the duplicate. EPERM, a lost or changed pin and any
// failure return false; no path returns true without a successful bind; the duplicate is always closed.
class ScanSocketBinderTest {
    private val pin = ScanPin(42, ScanNetKind.WIFI)

    private class FakePort(var outcome: ScanSocketBinder.Outcome = ScanSocketBinder.Outcome.OK) : ScanSocketBinder.Port<Int> {
        var dupFails = false
        var dupThrows = false
        var bindThrows = false
        var afterBind: () -> Unit = {}
        val dups = ArrayList<Int>()
        val binds = ArrayList<Pair<ScanPin, Int>>()
        val closed = ArrayList<Int>()
        override fun duplicate(fd: Int): Int? {
            if (dupThrows) throw IllegalStateException("dup")
            if (dupFails) return null
            return (fd + 1000).also { dups += it }
        }
        override fun bind(pin: ScanPin, dup: Int): ScanSocketBinder.Outcome {
            if (bindThrows) throw java.io.IOException("bind")
            binds += pin to dup
            afterBind()
            return outcome
        }
        override fun close(dup: Int) { closed += dup }
    }

    @Test
    fun boundToThePinAndTheDuplicateClosed() {
        val port = FakePort()
        val b = ScanSocketBinder(pin, { pin }, port)
        assertTrue(b.protect(7))
        assertEquals(listOf(pin to 1007), port.binds)
        assertEquals(listOf(1007), port.closed)
    }

    @Test
    fun epermFailsAndReportsTheBlock() {
        val port = FakePort(ScanSocketBinder.Outcome.EPERM)
        var eperm = 0
        val b = ScanSocketBinder(pin, { pin }, port) { eperm++ }
        assertFalse(b.protect(7))
        assertEquals(1, eperm)
        assertEquals(listOf(1007), port.closed)
    }

    // Review R2: the current other-VPN / blocked verdict refuses every socket, also before the live check stopped the
    // scan; a verdict that turns up during the bind fails the socket too.
    @Test
    fun foreignVpnVerdictRefusesTheSocket() {
        val port = FakePort()
        assertFalse(ScanSocketBinder(pin, { pin }, port, policyNow = { "vpn_blocked" }).protect(7))
        assertTrue(port.binds.isEmpty(), "never bound")
        var verdict = ""
        port.afterBind = { verdict = "vpn_blocked" }
        assertFalse(ScanSocketBinder(pin, { pin }, port, policyNow = { verdict }).protect(7))
        assertEquals(listOf(1007), port.closed)
        assertTrue(ScanSocketBinder(pin, { pin }, FakePort(), policyNow = { "" }).protect(8))
    }

    @Test
    fun lostOrChangedPinNeverBinds() {
        val port = FakePort()
        assertFalse(ScanSocketBinder(pin, { null }, port).protect(7), "pin lost (network gone / violation)")
        assertFalse(ScanSocketBinder(pin, { ScanPin(43, ScanNetKind.WIFI) }, port).protect(7), "a newer scan's pin")
        assertFalse(ScanSocketBinder(pin, { pin.copy(kind = ScanNetKind.CELLULAR) }, port).protect(7))
        assertTrue(port.dups.isEmpty() && port.binds.isEmpty())
        // Lost while binding: the socket is bound to a gone network - the probe fails.
        var now: ScanPin? = pin
        port.afterBind = { now = null }
        assertFalse(ScanSocketBinder(pin, { now }, port).protect(7))
        assertEquals(1, port.closed.size)
    }

    @Test
    fun failuresReturnFalse() {
        val failed = FakePort(ScanSocketBinder.Outcome.FAILED)
        assertFalse(ScanSocketBinder(pin, { pin }, failed).protect(7))
        assertEquals(1, failed.closed.size)
        val throws = FakePort().apply { bindThrows = true }
        assertFalse(ScanSocketBinder(pin, { pin }, throws).protect(7))
        assertEquals(1, throws.closed.size, "closed after a throwing bind")
        val noDup = FakePort().apply { dupFails = true }
        assertFalse(ScanSocketBinder(pin, { pin }, noDup).protect(7))
        assertTrue(noDup.binds.isEmpty())
        val dupThrows = FakePort().apply { this.dupThrows = true }
        assertFalse(ScanSocketBinder(pin, { pin }, dupThrows).protect(7))
        assertFalse(ScanSocketBinder(pin, { pin }, FakePort()).protect(-1), "an invalid fd")
    }

    @Test
    fun noPathReturnsTrueWithoutABind() {
        var trues = 0
        for (outcome in ScanSocketBinder.Outcome.entries) for (pinState in 0..2) for (dupMode in 0..2) for (bindThrow in listOf(false, true)) {
            val port = FakePort(outcome).apply {
                dupFails = dupMode == 1
                dupThrows = dupMode == 2
                bindThrows = bindThrow
            }
            val now: ScanPin? = when (pinState) { 0 -> pin; 1 -> null; else -> ScanPin(1, ScanNetKind.WIFI) }
            val result = ScanSocketBinder(pin, { now }, port).protect(9)
            if (result) {
                trues++
                assertEquals(listOf(pin to 1009), port.binds, "true only after a bind to the pin")
                assertEquals(ScanSocketBinder.Outcome.OK, outcome)
            }
            assertEquals(port.dups, port.closed, "every duplicate closed")
        }
        assertEquals(1, trues, "exactly one combination binds: pin held, dup made, bind OK")
    }
}
