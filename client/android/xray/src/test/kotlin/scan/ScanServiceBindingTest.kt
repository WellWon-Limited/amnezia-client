package org.amnezia.vpn.protocol.xray.scan

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

// AVPN (Scanner on Android, plan android-scan-process-plan.md v3 §3.5, §3.6, amendment A-1): the app side's
// decisions (TribeScanServiceClient). :tribeScan is bound only while wanted; 5 s after the activity stops it is
// unbound whatever C++ wants; a dead process is never rebound by itself (no rebind loop). SCAN_IN_TUNNEL_HOST reaches
// every running tunnel service - through the activity, or a short-lived binding without auto-create when the activity
// is not bound - and "no tunnel service running" is the only false.
class ScanServiceBindingTest {

    private class Clock {
        var now = 0L
        private val tasks = ArrayList<Triple<Long, Int, () -> Unit>>()
        private var seq = 0
        val schedule: ScanScheduler = { delay, task ->
            val id = ++seq
            tasks += Triple(now + delay, id, task)
            ScanCancellable { tasks.removeAll { it.second == id } }
        }

        fun advance(ms: Long) {
            val until = now + ms
            while (true) {
                val next = tasks.filter { it.first <= until }.minByOrNull { it.first } ?: break
                tasks.remove(next)
                now = next.first
                next.third()
            }
            now = until
        }

        val pending: Int
            get() = tasks.size
    }

    private class Fixture(var bindResult: Boolean = true) {
        val clock = Clock()
        var binds = 0
        var unbinds = 0
        var lost = 0
        val binding = ScanServiceBinding({ binds++; bindResult }, { unbinds++ }, clock.schedule, { lost++ })
    }

    @Test
    fun boundOnlyWhileWanted() {
        val f = Fixture()
        f.binding.setWanted(true)
        assertEquals(1, f.binds)
        repeat(5) { f.binding.setWanted(true) } // C++ calls it after every step
        assertEquals(1, f.binds, "a repeated wish does nothing")
        f.binding.onConnected()
        assertTrue(f.binding.isConnected)
        f.binding.setWanted(false)
        assertEquals(1, f.unbinds)
        assertFalse(f.binding.isBound)
        f.binding.setWanted(false)
        assertEquals(1, f.unbinds)
        assertEquals(0, f.lost, "an unbind C++ asked for is not a lost host")
    }

    @Test
    fun backstopUnbindsFiveSecondsAfterTheActivityStopped() {
        val f = Fixture()
        f.binding.setWanted(true)
        f.binding.setForeground(false)
        f.clock.advance(4999)
        assertTrue(f.binding.isBound)
        f.clock.advance(1)
        assertFalse(f.binding.isBound, "5 s after onStop: unbound whatever C++ wants")
        assertEquals(1, f.unbinds)
        assertEquals(1, f.lost, "C++ is told the host is gone")
        f.binding.setWanted(true)
        f.binding.setForeground(false)
        f.clock.advance(60_000)
        assertEquals(1, f.binds, "no bind while still in the background")
        f.binding.setForeground(true)
        assertEquals(2, f.binds, "back in the foreground and still wanted: bound again")
        // Back within 5 s: the backstop is cancelled.
        f.binding.setForeground(false)
        f.clock.advance(3000)
        f.binding.setForeground(true)
        f.clock.advance(10_000)
        assertTrue(f.binding.isBound)
        assertEquals(1, f.unbinds)
        assertEquals(0, f.clock.pending)
        // Not wanted while in the background: the backstop finds nothing to do.
        f.binding.setWanted(false)
        f.binding.setForeground(false)
        f.clock.advance(5000)
        assertEquals(2, f.unbinds)
        assertEquals(1, f.lost)
    }

    @Test
    fun noRebindAfterTheProcessDied() {
        val f = Fixture()
        f.binding.setWanted(true)
        f.binding.onConnected()
        f.binding.onDied()
        assertEquals(1, f.unbinds, "unbound at once, so the system does not restart the service")
        assertEquals(1, f.lost)
        repeat(10) { f.binding.setWanted(true) }
        f.binding.setForeground(false)
        f.binding.setForeground(true)
        f.clock.advance(10_000)
        assertEquals(1, f.binds, "no automatic rebind")
        f.binding.onDied()
        assertEquals(1, f.unbinds, "a second death notice changes nothing")
        // C++ withdraws the wish and wants it again (the screen reopened): one new bind.
        f.binding.setWanted(false)
        f.binding.setWanted(true)
        assertEquals(2, f.binds)
    }

    @Test
    fun refusedBindIsNotRetriedInALoop() {
        val f = Fixture(bindResult = false)
        f.binding.setWanted(true)
        repeat(10) { f.binding.setWanted(true) }
        f.binding.setForeground(true)
        assertEquals(1, f.binds)
        assertEquals(1, f.lost)
        assertEquals(0, f.unbinds, "nothing bound, nothing to unbind")
        f.bindResult = true
        f.binding.setWanted(false)
        f.binding.setWanted(true)
        assertEquals(2, f.binds)
        assertTrue(f.binding.isBound)
    }

    // ---- amendment A-1: SCAN_IN_TUNNEL_HOST to every running tunnel service ------------------------------------

    private class Delivery(var activity: String? = null, var running: List<String> = emptyList(), var activitySends: Boolean = true) {
        val viaActivity = ArrayList<Boolean>()
        val transient = ArrayList<Pair<String, Boolean>>()
        val d = InTunnelDelivery(
            activityService = { activity },
            sendViaActivity = { on -> viaActivity += on; activitySends },
            runningServices = { running },
            transient = { s, on -> transient += s to on },
        )
    }

    @Test
    fun runningUnboundServiceGetsAShortLivedDelivery() {
        val x = Delivery(activity = null, running = listOf("XrayService"))
        assertTrue(x.d.deliver(false), "a running tunnel service = delivered (the ack comes later)")
        assertEquals(listOf("XrayService" to false), x.transient)
        assertTrue(x.viaActivity.isEmpty())
    }

    @Test
    fun notRunningIsTheOnlyFalse() {
        val x = Delivery(activity = null, running = emptyList())
        assertFalse(x.d.deliver(true))
        assertTrue(x.transient.isEmpty() && x.viaActivity.isEmpty())
        // The activity connected to a service: delivered through it, even when the process check misses it.
        val y = Delivery(activity = "AwgService", running = emptyList())
        assertTrue(y.d.deliver(true))
        assertEquals(listOf(true), y.viaActivity)
        assertTrue(y.transient.isEmpty())
    }

    @Test
    fun activityBindingIsUsedAndOtherRunningServicesStillReached() {
        val x = Delivery(activity = "XrayService", running = listOf("XrayService"))
        assertTrue(x.d.deliver(false))
        assertEquals(listOf(false), x.viaActivity)
        assertTrue(x.transient.isEmpty(), "no second binding to the service the activity holds")
        // A switch in progress: the activity holds AmneziaWG, Xray still runs.
        val y = Delivery(activity = "AwgService", running = listOf("AwgService", "XrayService", "XrayService"))
        assertTrue(y.d.deliver(false))
        assertEquals(listOf("XrayService" to false), y.transient)
        // The activity's messenger is gone: the running service is reached through a short-lived binding.
        val z = Delivery(activity = "XrayService", running = listOf("XrayService"), activitySends = false)
        assertTrue(z.d.deliver(true))
        assertEquals(listOf("XrayService" to true), z.transient)
    }

    private class Transient(var bindOk: Boolean = true, var sendOk: Boolean = true) {
        val clock = Clock()
        var binds = 0
        var sends = 0
        var unbinds = 0
        val s = TransientInTunnelDelivery({ binds++; bindOk }, { sends++; sendOk }, { unbinds++ }, clock.schedule)
    }

    @Test
    fun shortLivedDeliveryLifecycle() {
        val t = Transient()
        t.s.start()
        assertEquals(1, t.binds)
        t.s.onConnected()
        assertEquals(1, t.sends)
        t.s.onAck()
        t.s.onAck()
        t.clock.advance(60_000)
        assertEquals(1, t.unbinds, "unbound once, on the acknowledgement")
        assertTrue(t.s.isFinished)
        // Not running after all: never connects; unbound when the connect bound expires, nothing sent.
        val n = Transient()
        n.s.start()
        n.clock.advance(TransientInTunnelDelivery.CONNECT_TIMEOUT_MS)
        assertEquals(0, n.sends)
        assertEquals(1, n.unbinds)
        n.s.onConnected()
        assertEquals(0, n.sends, "a late connect after the bound sends nothing")
        // Connected, never answered: unbound after the acknowledgement bound.
        val q = Transient()
        q.s.start()
        q.s.onConnected()
        q.clock.advance(TransientInTunnelDelivery.ACK_TIMEOUT_MS - 1)
        assertEquals(0, q.unbinds)
        q.clock.advance(1)
        assertEquals(1, q.unbinds)
        // The service died while we waited; a refused bind; a send that failed.
        val d = Transient()
        d.s.start(); d.s.onConnected(); d.s.onLost(); d.clock.advance(60_000)
        assertEquals(1, d.unbinds)
        val r = Transient(bindOk = false)
        r.s.start()
        assertEquals(0, r.unbinds)
        assertTrue(r.s.isFinished)
        val f = Transient(sendOk = false)
        f.s.start(); f.s.onConnected()
        assertEquals(1, f.unbinds)
    }

    // Amendment A-1 end to end, in pure form: the activity is stopped (not bound), an Xray tunnel runs. Mode ON
    // (in-tunnel host off) closes the in-tunnel host and its monitor; mode OFF opens it again; each acknowledged
    // with in_tunnel, then the short-lived binding is released. The tunnel is never touched.
    @Test
    fun modeSwitchReachesARunningXrayServiceWhileTheActivityIsStopped() {
        val clock = Clock()
        var hostOpen = 0
        var hostClose = 0
        var monitorRunning = false
        val closeReasons = ArrayList<String>()
        val inTunnel = InTunnelScanHostSwitch(
            open = { hostOpen++; monitorRunning = true; true },
            close = { reason -> hostClose++; closeReasons += reason; monitorRunning = false },
        )
        inTunnel.onCoreStarted() // the Xray tunnel was up before the mode change, host open (release 140)
        assertEquals(1, hostOpen)
        val acks = ArrayList<Boolean>()
        var binds = 0
        var unbinds = 0
        // The "service": the transient session's send applies the flag and acknowledges with in_tunnel at once.
        val delivery = InTunnelDelivery(
            activityService = { null },
            sendViaActivity = { error("the activity is stopped") },
            runningServices = { listOf("XrayService") },
            transient = { _, on ->
                lateinit var session: TransientInTunnelDelivery
                session = TransientInTunnelDelivery(
                    bindNoCreate = { binds++; true },
                    send = {
                        inTunnel.set(on)
                        acks += inTunnel.isOpen
                        clock.schedule(1) { session.onAck() }
                        true
                    },
                    unbind = { unbinds++ },
                    schedule = clock.schedule,
                )
                session.start()
                clock.schedule(5) { session.onConnected() }
            },
        )
        assertTrue(delivery.deliver(false), "mode ON")
        clock.advance(100)
        assertEquals(1, hostClose)
        assertEquals(listOf(InTunnelScanHostSwitch.MODE_OFF), closeReasons)
        assertFalse(monitorRunning)
        assertEquals(listOf(false), acks, "acknowledged with in_tunnel:false")
        assertEquals(1, binds)
        assertEquals(1, unbinds, "the short-lived binding is released after the acknowledgement")
        assertTrue(delivery.deliver(true), "mode OFF")
        clock.advance(100)
        assertEquals(2, hostOpen)
        assertTrue(monitorRunning)
        assertEquals(listOf(false, true), acks)
        assertEquals(2, unbinds)
        assertEquals(1, hostClose)
    }
}
