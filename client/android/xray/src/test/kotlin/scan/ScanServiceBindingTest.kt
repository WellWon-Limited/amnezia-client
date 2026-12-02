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
        val clock = Clock()
        val viaActivity = ArrayList<Boolean>()
        val transient = ArrayList<Pair<String, Boolean>>()
        val activityAck = ArrayList<(String) -> Unit>()
        val transientAck = HashMap<String, Pair<(String) -> Unit, () -> Unit>>()
        val forwarded = ArrayList<String>()
        val d = InTunnelDelivery(
            activityService = { activity },
            sendViaActivity = { on, ack -> viaActivity += on; if (activitySends) activityAck += ack; activitySends },
            runningServices = { running },
            transient = { s, on, ack, gone -> transient += s to on; transientAck[s] = ack to gone },
            schedule = clock.schedule,
            forward = { forwarded += it },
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

    // ---- one acknowledgement per change (integration seam: two tunnel service processes) -------------------------

    private fun state(open: Boolean, inTunnel: Boolean?, counter: Int = 1): String =
        "{\"open\":$open,\"gen\":{\"source\":\"xray_service\",\"epoch\":\"00000000000000aa\",\"counter\":$counter}" +
            (if (inTunnel == null) "" else ",\"in_tunnel\":$inTunnel") + "}"

    private val awgAck = InTunnelScanHostSwitch.NO_HOST_STATE // AmneziaWG service: stored, no in-tunnel host

    private fun inTunnelOf(json: String) = org.json.JSONObject(json).getBoolean(InTunnelAck.KEY)

    // The AmneziaWG service (the activity's) answers in_tunnel:false at once while the Xray service's in-tunnel host
    // is still closing: C++ must not hear "closed" before the Xray service said so.
    @Test
    fun offIsAcknowledgedOnlyAfterEveryRunningServiceAnswered() {
        val x = Delivery(activity = "AwgService", running = listOf("AwgService", "XrayService"))
        assertTrue(x.d.deliver(false))
        assertTrue(x.d.roundOpen)
        x.activityAck.single()(awgAck)
        assertTrue(x.forwarded.isEmpty(), "the AmneziaWG answer alone is not the acknowledgement")
        x.clock.advance(1000)
        assertTrue(x.forwarded.isEmpty())
        x.transientAck.getValue("XrayService").first(state(open = false, inTunnel = false))
        assertEquals(1, x.forwarded.size, "one acknowledgement, after both answered")
        assertFalse(inTunnelOf(x.forwarded[0]))
        assertFalse(x.d.roundOpen)
        // Late or repeated answers change nothing.
        x.transientAck.getValue("XrayService").first(state(open = false, inTunnel = false))
        x.activityAck.single()(awgAck)
        x.clock.advance(60_000)
        assertEquals(1, x.forwarded.size)
    }

    @Test
    fun offFailsClosedWhileAnyServiceIsOpenOrSilent() {
        // The Xray service still reports its in-tunnel host open.
        val open = Delivery(activity = "AwgService", running = listOf("AwgService", "XrayService"))
        open.d.deliver(false)
        open.activityAck.single()(awgAck)
        open.transientAck.getValue("XrayService").first(state(open = false, inTunnel = true))
        assertTrue(inTunnelOf(open.forwarded.single()), "open somewhere = not closed")
        // The Xray service never answers: one acknowledgement when the round's bound passes, inside C++'s 6 s.
        val silent = Delivery(activity = "AwgService", running = listOf("AwgService", "XrayService"))
        silent.d.deliver(false)
        silent.activityAck.single()(awgAck)
        silent.clock.advance(InTunnelAckRound.ROUND_TIMEOUT_MS - 1)
        assertTrue(silent.forwarded.isEmpty())
        silent.clock.advance(1)
        assertTrue(inTunnelOf(silent.forwarded.single()), "unanswered = fail closed")
        assertTrue(InTunnelAckRound.ROUND_TIMEOUT_MS < 6000, "inside AndroidScanModeSwitch's 6 s bound")
        assertTrue(
            TransientInTunnelDelivery.CONNECT_TIMEOUT_MS + TransientInTunnelDelivery.ACK_TIMEOUT_MS <= InTunnelAckRound.ROUND_TIMEOUT_MS,
            "a short-lived delivery ends inside the round",
        )
        // Its short-lived delivery ended without an answer (not running after all, lost, refused): at once, closed.
        val gone = Delivery(activity = "AwgService", running = listOf("AwgService", "XrayService"))
        gone.d.deliver(false)
        gone.transientAck.getValue("XrayService").second()
        assertTrue(gone.forwarded.isEmpty())
        gone.activityAck.single()(awgAck)
        assertTrue(inTunnelOf(gone.forwarded.single()))
        // An answer without the key is not proof of "closed".
        val bare = Delivery(activity = "XrayService", running = listOf("XrayService"))
        bare.d.deliver(false)
        bare.activityAck.single()(state(open = false, inTunnel = null))
        assertTrue(inTunnelOf(bare.forwarded.single()))
    }

    @Test
    fun onCarriesTheOpenHostAndClaimsOpenOnlyWhenReported() {
        val x = Delivery(activity = "AwgService", running = listOf("AwgService", "XrayService"))
        x.d.deliver(true)
        x.activityAck.single()(awgAck)
        x.transientAck.getValue("XrayService").first(state(open = true, inTunnel = true, counter = 7))
        val ack = org.json.JSONObject(x.forwarded.single())
        assertTrue(ack.getBoolean("in_tunnel"))
        assertTrue(ack.getBoolean("open"), "the open in-tunnel host's own state is the one carried")
        assertEquals(7, ack.getJSONObject("gen").getInt("counter"))
        // The Xray service is silent: answered (C++'s "on" step ends) but not claimed open (C++ keeps "on" owed).
        val silent = Delivery(activity = "AwgService", running = listOf("AwgService", "XrayService"))
        silent.d.deliver(true)
        silent.activityAck.single()(awgAck)
        silent.clock.advance(InTunnelAckRound.ROUND_TIMEOUT_MS)
        assertFalse(inTunnelOf(silent.forwarded.single()))
    }

    @Test
    fun nobodyAnsweredForwardsNothingAndANewChangeSupersedes() {
        val x = Delivery(activity = null, running = listOf("XrayService"))
        x.d.deliver(false)
        x.clock.advance(60_000)
        assertTrue(x.forwarded.isEmpty(), "no answer at all: C++'s own bound fails the step closed")
        val y = Delivery(activity = null, running = listOf("XrayService"))
        y.d.deliver(false)
        val oldAck = y.transientAck.getValue("XrayService").first
        y.d.deliver(true)
        oldAck(state(open = false, inTunnel = false))
        assertTrue(y.forwarded.isEmpty(), "an answer of a superseded change is dropped")
        y.transientAck.getValue("XrayService").first(state(open = true, inTunnel = true))
        assertTrue(inTunnelOf(y.forwarded.single()))
        // No tunnel service at all: false, no round.
        val z = Delivery(activity = null, running = emptyList())
        assertFalse(z.d.deliver(false))
        assertFalse(z.d.roundOpen)
        z.clock.advance(60_000)
        assertTrue(z.forwarded.isEmpty())
    }

    @Test
    fun serviceStatesPassWithoutInTunnelOnlyWhileARoundIsOpen() {
        val s = state(open = true, inTunnel = false)
        assertEquals(s, InTunnelAck.passing(s, roundOpen = false))
        val stripped = org.json.JSONObject(InTunnelAck.passing(s, roundOpen = true))
        assertFalse(stripped.has("in_tunnel"))
        assertTrue(stripped.getBoolean("open"), "open and gen still pass")
        assertEquals(1, stripped.getJSONObject("gen").getInt("counter"))
        assertEquals("not json", InTunnelAck.passing("not json", roundOpen = true))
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
        val forwarded = ArrayList<String>()
        val delivery = InTunnelDelivery(
            activityService = { null },
            sendViaActivity = { _, _ -> error("the activity is stopped") },
            runningServices = { listOf("XrayService") },
            transient = { _, on, ack, gone ->
                lateinit var session: TransientInTunnelDelivery
                session = TransientInTunnelDelivery(
                    bindNoCreate = { binds++; true },
                    send = {
                        inTunnel.set(on)
                        acks += inTunnel.isOpen
                        val state = "{\"open\":${inTunnel.isOpen},\"gen\":{\"source\":\"xray_service\",\"epoch\":\"00000000000000aa\",\"counter\":1},\"in_tunnel\":${inTunnel.isOpen}}"
                        clock.schedule(1) { ack(state); session.onAck() }
                        true
                    },
                    unbind = { unbinds++ },
                    schedule = clock.schedule,
                    done = { ok -> if (!ok) gone() },
                )
                session.start()
                clock.schedule(5) { session.onConnected() }
            },
            schedule = clock.schedule,
            forward = { forwarded += it },
        )
        assertTrue(delivery.deliver(false), "mode ON")
        clock.advance(100)
        assertEquals(1, hostClose)
        assertEquals(listOf(InTunnelScanHostSwitch.MODE_OFF), closeReasons)
        assertFalse(monitorRunning)
        assertEquals(listOf(false), acks, "acknowledged with in_tunnel:false")
        assertEquals(1, forwarded.size, "one acknowledgement to C++")
        assertEquals(false, org.json.JSONObject(forwarded[0]).getBoolean("in_tunnel"))
        assertEquals(1, binds)
        assertEquals(1, unbinds, "the short-lived binding is released after the acknowledgement")
        assertTrue(delivery.deliver(true), "mode OFF")
        clock.advance(100)
        assertEquals(2, hostOpen)
        assertTrue(monitorRunning)
        assertEquals(listOf(false, true), acks)
        assertEquals(2, forwarded.size)
        assertEquals(true, org.json.JSONObject(forwarded[1]).getBoolean("in_tunnel"))
        assertEquals(2, unbinds)
        assertEquals(1, hostClose)
    }
}
