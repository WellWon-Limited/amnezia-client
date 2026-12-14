package org.amnezia.vpn.protocol.wireguard

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.amnezia.awg.DirectSplitProtector
import org.json.JSONObject

// AVPN (Android userspace RU split for AmneziaWG, CONNECT-INVARIANTS §28-A): the wiring of a session's split to libwg-go
// (AwgDirectSplit.kt) against a recording stand-in for GoBackend. The engine itself is tested in Go
// (recipes/awg-android/tests/run_directsplit_tests.sh).
class AwgDirectSplitTest {

    private class Recorder(var result: Int = 10808, var engineStats: String? = "tcp=0/3") : AwgDirectSplit.Native {
        val calls = mutableListOf<String>()
        var protector: DirectSplitProtector? = null
        override fun set(listPath: String, enabled: Boolean, protector: DirectSplitProtector?): Int {
            calls += "set($listPath,$enabled,${protector != null})"
            this.protector = protector
            return if (enabled) result else 0
        }

        override fun pathChanged(): Int {
            calls += "pathChanged"
            return 3
        }

        override fun stats(): String? {
            calls += "stats"
            return engineStats
        }
    }

    private val files = File("/data/user/0/org.amnezia.vpn/files")

    @Test
    fun switchOffMakesNoNativeCall() {
        // no "directSplit" key = the start before this change: awgTurnOn gets the TUN untouched
        val native = Recorder()
        val session = AwgDirectSplit.Session(native)
        assertFalse(AwgDirectSplit.wanted(JSONObject().put("protocol", "awg")))
        assertEquals(AwgDirectSplit.NOT_WANTED, session.begin(false, files) { true })
        assertNull(session.pathChanged())
        assertNull(session.end())
        assertEquals(emptyList(), native.calls)
        assertFalse(session.active)
    }

    @Test
    fun envelopeKeyIsTheStringOne() {
        assertTrue(AwgDirectSplit.wanted(JSONObject().put("directSplit", "1")))
        assertFalse(AwgDirectSplit.wanted(JSONObject().put("directSplit", "0")))
        assertFalse(AwgDirectSplit.wanted(JSONObject().put("directSplit", "")))
        assertFalse(AwgDirectSplit.wanted(JSONObject()))
    }

    @Test
    fun wantedHandsTheListFileAndTheProtector() {
        val native = Recorder()
        val session = AwgDirectSplit.Session(native)
        val asked = mutableListOf<Int>()
        assertEquals(10808, session.begin(true, files) { fd -> asked += fd; fd != 13 })
        assertEquals(listOf("set(/data/user/0/org.amnezia.vpn/files/direct-split.txt,true,true)"), native.calls)
        assertTrue(session.active)
        // the protector JNI calls is the service's protect: true and false pass through
        assertTrue(native.protector!!.protect(42))
        assertFalse(native.protector!!.protect(13))
        assertEquals(listOf(42, 13), asked)
    }

    @Test
    fun listFileNameIsTheContractOne() {
        assertEquals("direct-split.txt", AwgDirectSplit.LIST_FILE) // avpn::kDirectSplitListFile, XrayDirectSplit.LIST_FILE
        assertEquals("directSplit", AwgDirectSplit.ENVELOPE_KEY)
    }

    @Test
    fun unusableListLeavesTheSplitOff() {
        val native = Recorder(result = -1)
        val session = AwgDirectSplit.Session(native)
        assertEquals(-1, session.begin(true, files) { true })
        assertFalse(session.active)
        native.calls.clear()
        assertNull(session.pathChanged())
        assertNull(session.end())
        assertEquals(emptyList(), native.calls) // nothing in force: nothing to reset or end
    }

    @Test
    fun reconnectResetsAndStopEnds() {
        val native = Recorder()
        val session = AwgDirectSplit.Session(native)
        session.begin(true, files) { true }
        assertEquals(3, session.pathChanged())
        assertEquals("tcp=0/3", session.end())
        assertEquals(
            listOf("set(${files.path}/direct-split.txt,true,true)", "pathChanged", "stats", "set(,false,false)"),
            native.calls
        )
        assertFalse(session.active)
        assertNull(session.end()) // idempotent
    }

    @Test
    fun aSessionWithoutTheKeyEndsAnEarlierSplit() {
        // the switch went off between two sessions without a stop (a start over a failed one): the old split must not
        // stay in force for a start that did not ask for it
        val native = Recorder()
        val session = AwgDirectSplit.Session(native)
        session.begin(true, files) { true }
        native.calls.clear()
        assertEquals(AwgDirectSplit.NOT_WANTED, session.begin(false, files) { true })
        assertEquals(listOf("stats", "set(,false,false)"), native.calls)
        assertFalse(session.active)
    }

    @Test
    fun confirmedOnlyWhenTheEngineWrapsTheTunnel() {
        // review of PR #28 (Astra F2): the app's fact follows what libwg-go really applied
        val native = Recorder()
        val session = AwgDirectSplit.Session(native)
        assertEquals(AwgDirectSplit.NO_RANGES, session.confirmed()) // nothing begun
        session.begin(true, files) { true }
        assertEquals(10808, session.confirmed())
        native.engineStats = "off" // list set, but no engine wraps a TUN (awgTurnOn did not wrap)
        assertEquals(AwgDirectSplit.NO_RANGES, session.confirmed())
        val rejected = AwgDirectSplit.Session(Recorder(result = -1))
        rejected.begin(true, files) { true }
        assertEquals(AwgDirectSplit.NO_RANGES, rejected.confirmed()) // libwg-go rejected the list
        session.end()
        assertEquals(AwgDirectSplit.NO_RANGES, session.confirmed())
    }

    @Test
    fun appliedResultIsRecordedForTheApp() {
        val dir = kotlin.io.path.createTempDirectory("awg-applied").toFile()
        try {
            assertTrue(AwgDirectSplit.recordApplied(dir, 10808))
            assertEquals("10808\n", File(dir, AwgDirectSplit.APPLIED_FILE).readText()) // directSplitAppliedFrom
            assertTrue(AwgDirectSplit.recordApplied(dir, AwgDirectSplit.NO_RANGES))
            assertEquals("-1\n", File(dir, AwgDirectSplit.APPLIED_FILE).readText())
            assertFalse(AwgDirectSplit.recordApplied(dir, AwgDirectSplit.NOT_WANTED))
            assertEquals("-1\n", File(dir, AwgDirectSplit.APPLIED_FILE).readText())
            assertFalse(File(dir, AwgDirectSplit.APPLIED_FILE + ".tmp").exists())
            assertEquals("direct-split-applied.txt", AwgDirectSplit.APPLIED_FILE) // avpn::kDirectSplitAppliedFile
        } finally {
            dir.deleteRecursively()
        }
    }

    // ---- follow-up review of PR #27 (R2) / contract Addendum 2: the replay's list and resolvers ----

    // libwg-go's list contract (directsplit.go setDirectSplitFromFile): read on every set; missing, empty or no valid
    // range = -1. A stand-in that really reads the file, so a replay re-reads what is on disk now.
    private class FileNative : AwgDirectSplit.Native {
        override fun set(listPath: String, enabled: Boolean, protector: DirectSplitProtector?): Int {
            if (!enabled) return 0
            val text = runCatching { File(listPath).readText() }.getOrNull() ?: return -1
            val n = text.lines().count { it.isNotBlank() && !it.trim().startsWith("#") }
            return if (n > 0) n else -1
        }

        override fun pathChanged(): Int = 0
        override fun stats(): String? = "tcp=0/0"
    }

    private fun maskedEnvelope() = JSONObject()
        .put("protocol", "awg")
        .put("directSplit", "1")
        .put("dns1", "77.88.8.8")
        .put("dns2", "77.88.8.1")
        .put(AwgDirectSplit.DNS_FALLBACK_KEY, JSONObject().put("dns1", "1.1.1.1").put("dns2", "1.0.0.1"))

    @Test
    fun rangeCoversAddress() {
        val list = "# comment\n77.88.8.0/24\n2a02:6b8::/32\nbogus\n10.0.0.1\n"
        assertTrue(AwgDirectSplit.sendsDirect(list, "77.88.8.8"))
        assertTrue(AwgDirectSplit.sendsDirect(list, "2a02:6b8::feed:0ff"))
        assertTrue(AwgDirectSplit.sendsDirect(list, "10.0.0.1"))
        assertFalse(AwgDirectSplit.sendsDirect(list, "10.0.0.2"))
        assertFalse(AwgDirectSplit.sendsDirect(list, "1.1.1.1"))
        assertFalse(AwgDirectSplit.sendsDirect("77.88.8.0/33\n", "77.88.8.8")) // invalid prefix: no range
        assertFalse(AwgDirectSplit.sendsDirect(list, "yandex.ru")) // a name is never resolved
    }

    @Test
    fun maskKeptWhileTheLoadedListSendsTheResolversDirect() {
        val env = maskedEnvelope()
        assertFalse(AwgDirectSplit.settleDns(env, "5.0.0.0/8\n77.88.8.0/24\n"))
        assertEquals("77.88.8.8", env.getString("dns1"))
        assertEquals("77.88.8.1", env.getString("dns2"))
        // one resolver outside the list: the pair is not direct - the plain resolvers
        val half = maskedEnvelope().put("dns2", "8.8.8.8")
        assertTrue(AwgDirectSplit.settleDns(half, "77.88.8.0/24\n"))
        assertEquals("1.1.1.1", half.getString("dns1"))
    }

    @Test
    fun replayWithoutListGetsThePlainResolvers() {
        for (list in listOf(null, "", "\n", "# only a comment\n")) {
            val env = maskedEnvelope()
            assertTrue(AwgDirectSplit.settleDns(env, list))
            assertEquals("1.1.1.1", env.getString("dns1"))
            assertEquals("1.0.0.1", env.getString("dns2"))
        }
        val one = maskedEnvelope().put(AwgDirectSplit.DNS_FALLBACK_KEY, JSONObject().put("dns1", "9.9.9.9"))
        assertTrue(AwgDirectSplit.settleDns(one, null))
        assertEquals("9.9.9.9", one.getString("dns2")) // dns2 = dns1 when the plain pair has one resolver
    }

    @Test
    fun withoutTheFallbackKeyTheResolversStay() {
        // the mask stands on OS routes (Android <= 12), or no mask at all: nothing changes, list or not
        val env = maskedEnvelope().apply { remove(AwgDirectSplit.DNS_FALLBACK_KEY) }
        val before = env.toString()
        assertFalse(AwgDirectSplit.settleDns(env, null))
        assertEquals(before, env.toString())
        // a start that did not ask for the split is never touched
        val plainStart = maskedEnvelope().put("directSplit", "0")
        val plainBefore = plainStart.toString()
        assertFalse(AwgDirectSplit.settleDns(plainStart, null))
        assertEquals(plainBefore, plainStart.toString())
    }

    @Test
    fun alwaysOnReplayAfterSwitchOff() {
        // Addendum 2: a saved envelope with "directSplit" and the RU pair is replayed by Always-on after the switch went off.
        // The app revoked the list (removed, or emptied when removal failed); the replay re-reads it like a fresh start:
        // plain resolvers, libwg-go gets no range (-1), and the applied file says -1 - all traffic through the tunnel.
        val dir = kotlin.io.path.createTempDirectory("awg-replay").toFile()
        try {
            val list = File(dir, AwgDirectSplit.LIST_FILE)
            val session = AwgDirectSplit.Session(FileNative())
            // the first start: the list sends the RU resolvers direct
            list.writeText("77.88.8.0/24\n95.0.0.0/8\n")
            val first = maskedEnvelope()
            assertFalse(AwgDirectSplit.settleDns(first, AwgDirectSplit.readListFile(dir)))
            assertEquals(2, session.begin(AwgDirectSplit.wanted(first), dir) { true })
            assertTrue(AwgDirectSplit.recordApplied(dir, session.confirmed()))
            assertEquals("2\n", File(dir, AwgDirectSplit.APPLIED_FILE).readText())
            session.end()
            for (revoke in listOf<(File) -> Unit>({ it.delete() }, { it.writeText("") })) {
                list.writeText("77.88.8.0/24\n95.0.0.0/8\n")
                revoke(list) // the switch went off
                val replay = maskedEnvelope() // the same saved envelope
                assertTrue(AwgDirectSplit.settleDns(replay, AwgDirectSplit.readListFile(dir)))
                assertEquals("1.1.1.1", replay.getString("dns1"))
                assertEquals(AwgDirectSplit.NO_RANGES, session.begin(AwgDirectSplit.wanted(replay), dir) { true })
                assertFalse(session.active)
                assertTrue(AwgDirectSplit.recordApplied(dir, session.confirmed()))
                assertEquals("-1\n", File(dir, AwgDirectSplit.APPLIED_FILE).readText())
            }
            // the switch back on: the next replay reads the new list - nothing was cached
            list.writeText("77.88.8.0/24\n")
            val again = maskedEnvelope()
            assertFalse(AwgDirectSplit.settleDns(again, AwgDirectSplit.readListFile(dir)))
            assertEquals(1, session.begin(true, dir) { true })
            assertEquals(1, session.confirmed())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun everyStartThatAskedRewritesTheAppliedFile() {
        // contract Addendum 3: the app reads the file on every refresh, so a start that asked - fresh, Always-on or boot
        // replay alike (the same startVpn -> start path) - must replace a previous tunnel's result before CONNECTED;
        // -1 when nothing was enabled; a start that did not ask never writes.
        val dir = kotlin.io.path.createTempDirectory("awg-applied-every").toFile()
        try {
            val applied = File(dir, AwgDirectSplit.APPLIED_FILE)
            val list = File(dir, AwgDirectSplit.LIST_FILE)
            val session = AwgDirectSplit.Session(FileNative())
            fun startAsked(): Boolean {
                session.begin(true, dir) { true }
                return AwgDirectSplit.recordStart(dir, true, session.confirmed())
            }
            // a fresh start over a previous tunnel's result
            applied.writeText("10808\n")
            list.writeText("77.88.8.0/24\n95.0.0.0/8\n5.0.0.0/8\n")
            assertTrue(startAsked())
            assertEquals("3\n", applied.readText())
            // Always-on / boot replay of the same envelope after the switch went off: the list is gone, the file says -1
            list.delete()
            assertTrue(startAsked())
            assertEquals("-1\n", applied.readText())
            // the replay again with an emptied list: still rewritten
            list.writeText("")
            applied.writeText("3\n")
            assertTrue(startAsked())
            assertEquals("-1\n", applied.readText())
            // libwg-go took the list but its engine does not wrap the TUN: nothing enabled
            val unwrapped = AwgDirectSplit.Session(Recorder(engineStats = "off"))
            unwrapped.begin(true, dir) { true }
            applied.writeText("10808\n")
            assertTrue(AwgDirectSplit.recordStart(dir, true, unwrapped.confirmed()))
            assertEquals("-1\n", applied.readText())
            // a failed start that asked
            applied.writeText("10808\n")
            assertTrue(AwgDirectSplit.recordStart(dir, true, AwgDirectSplit.NO_RANGES))
            assertEquals("-1\n", applied.readText())
            // a start that did not ask: no write - the app removed the file before its start, a replay finds none
            applied.delete()
            assertFalse(AwgDirectSplit.recordStart(dir, false, 10808))
            assertFalse(AwgDirectSplit.recordStart(dir, false, AwgDirectSplit.NO_RANGES))
            assertFalse(applied.exists())
            // written through a temp file and a rename: no partial file, no temp left
            assertFalse(File(dir, AwgDirectSplit.APPLIED_FILE + ".tmp").exists())
        } finally {
            dir.deleteRecursively()
        }
    }

    // ---- follow-up review of PR #28 (Astra, round 2) ----

    @Test
    fun appliedWriteFailureLeavesNothingPositive() {
        // F2: an Always-on replay that cannot write its result (no space, a read-only directory) must not leave the
        // previous tunnel's positive one - removed, or emptied when the removal fails
        val dir = kotlin.io.path.createTempDirectory("awg-applied-fail").toFile()
        val applied = File(dir, AwgDirectSplit.APPLIED_FILE)
        try {
            applied.writeText("10808\n")
            assertTrue(dir.setWritable(false)) // no temp file, no rename, no removal: only the file itself is writable
            assertFalse(AwgDirectSplit.recordStart(dir, true, AwgDirectSplit.NO_RANGES))
            assertTrue(applied.exists())
            assertEquals("", applied.readText()) // emptied: DirectSplitList.h reads it as "not applied"
            dir.setWritable(true)
            applied.writeText("10808\n")
            // the directory writable but the temp name taken by a directory: the write fails, the file is removed
            File(dir, AwgDirectSplit.APPLIED_FILE + ".tmp").mkdir()
            assertFalse(AwgDirectSplit.recordStart(dir, true, 2))
            assertFalse(applied.exists())
            // and the revoke a start that asked runs first
            File(dir, AwgDirectSplit.APPLIED_FILE + ".tmp").delete()
            applied.writeText("10808\n")
            assertTrue(AwgDirectSplit.revokeApplied(dir))
            assertFalse(applied.exists())
        } finally {
            dir.setWritable(true)
            dir.deleteRecursively()
        }
    }

    // libwg-go as a stand-in that reads the path it is given; [beforeRead] runs between the app's read and libwg-go's
    private class ReadingNative(val beforeRead: () -> Unit = {}) : AwgDirectSplit.Native {
        var lastPath: String? = null
        override fun set(listPath: String, enabled: Boolean, protector: DirectSplitProtector?): Int {
            if (!enabled) return 0
            beforeRead()
            lastPath = listPath
            val text = runCatching { File(listPath).readText() }.getOrNull() ?: return -1
            val n = text.lines().count { it.isNotBlank() && !it.trim().startsWith("#") }
            return if (n > 0) n else -1
        }

        override fun pathChanged(): Int = 0
        override fun stats(): String? = "tcp=0/0"
    }

    @Test
    fun switchOffDuringStartupKeepsDnsAndSplitTogether() {
        // R1: the server switch goes off (the list is revoked) between the read the resolvers are settled by and the
        // read libwg-go makes. One read for both: the pair and the split agree.
        val dir = kotlin.io.path.createTempDirectory("awg-prepare").toFile()
        try {
            val list = File(dir, AwgDirectSplit.LIST_FILE)
            list.writeText("77.88.8.0/24\n95.0.0.0/8\n")
            val native = ReadingNative(beforeRead = { list.delete() })
            val session = AwgDirectSplit.Session(native)
            val env = maskedEnvelope()
            val ranges = AwgDirectSplit.startSession(env, dir, session, { true })
            // libwg-go read the start's copy - the list the resolvers were settled by
            assertEquals(2, ranges)
            assertTrue(session.active)
            assertEquals("77.88.8.8", env.getString("dns1"))
            assertFalse(File(dir, AwgDirectSplit.START_COPY).exists()) // the copy is gone once read
            assertTrue(native.lastPath!!.endsWith(AwgDirectSplit.START_COPY))
            assertTrue(AwgDirectSplit.recordStart(dir, true, session))
            val report = File(dir, AwgDirectSplit.APPLIED_FILE)
            assertEquals("2\nf76486117cb8e5f1355d2e469b204eb2f54793f5a27dd77f19c9c27cca2e373f\n", report.readText())
            session.end()
            assertTrue(AwgDirectSplit.recordStart(dir, true, session))
            assertEquals("-1\n", report.readText())
            // libwg-go refuses a list the app would accept (too large, say): the plain pair, not the RU one
            list.writeText("77.88.8.0/24\n")
            val refused = AwgDirectSplit.Session(Recorder(result = -1))
            val env2 = maskedEnvelope()
            assertEquals(-1, AwgDirectSplit.prepare(env2, dir, refused, { true }))
            assertEquals("1.1.1.1", env2.getString("dns1"))
            // no list at all (a replay after the switch-off): -1 and the plain pair
            list.delete()
            val env3 = maskedEnvelope()
            assertEquals(-1, AwgDirectSplit.prepare(env3, dir, AwgDirectSplit.Session(ReadingNative()), { true }))
            assertEquals("1.1.1.1", env3.getString("dns1"))
            // a start that did not ask: no read, no native call, the envelope untouched
            val plain = maskedEnvelope().put("directSplit", "0")
            val before = plain.toString()
            val untouched = Recorder()
            assertEquals(AwgDirectSplit.NOT_WANTED, AwgDirectSplit.prepare(plain, dir, AwgDirectSplit.Session(untouched), { true }) {
                error("the list must not be read")
            })
            assertEquals(before, plain.toString())
            assertEquals(emptyList(), untouched.calls)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun uplinkChangeWhileConnectingIsSeen() {
        // F4 (follow-up 1): seeded with the network at the start; the service's listener (bound at CONNECTED) would take
        // the new network as its baseline and never report the handoff
        val g = AwgDirectSplit.UplinkGate()
        g.seed(100) // Wi-Fi when the session started
        assertFalse(g.onNetwork(100)) // the first callback: the same network
        assertTrue(g.onNetwork(200)) // cellular is the default now - validated or not (final review, Astra F4)
        assertFalse(g.onNetwork(200)) // told once
        // a handoff before the first callback is still seen, thanks to the seed
        val early = AwgDirectSplit.UplinkGate()
        early.seed(100)
        assertTrue(early.onNetwork(200))
        // without a seed the first network is the baseline
        val unseeded = AwgDirectSplit.UplinkGate()
        assertFalse(unseeded.onNetwork(300))
        assertTrue(unseeded.onNetwork(400))
        unseeded.seed(500) // a late seed never moves a known baseline
        assertFalse(unseeded.onNetwork(400))
    }

    // ---- final review of PR #28 (Astra follow-up 2, Neon final) ----

    @Test
    fun unvalidatedOrLostUplinkStillResets() {
        // Astra F4: Wi-Fi goes, cellular cannot be validated by Android (its check endpoint blocked) but carries RU sites
        val g = AwgDirectSplit.UplinkGate()
        g.seed(100)
        assertTrue(g.onNetwork(200)) // no VALIDATED needed
        // the loss of the current network is the change; the network that follows is not a second one
        val lost = AwgDirectSplit.UplinkGate()
        lost.seed(100)
        assertFalse(lost.onLost(999)) // not ours
        assertTrue(lost.onLost(100))
        assertFalse(lost.onNetwork(200))
        assertTrue(lost.onNetwork(300)) // a further change is
    }

    @Test
    fun oneHandoffResetsOnce() {
        // Astra R2: the watch and the service's reconnect see the same handoff - one reset, whichever comes first
        val watchFirst = AwgDirectSplit.UplinkGate()
        watchFirst.seed(100)
        assertTrue(watchFirst.onNetwork(200)) // the watch resets now
        watchFirst.beginSwap() // then the service rebuilds the tunnel
        assertFalse(watchFirst.endSwap()) // nothing left: the browser's retry on cellular survives
        val reconnectFirst = AwgDirectSplit.UplinkGate()
        reconnectFirst.seed(100)
        reconnectFirst.beginSwap()
        assertFalse(reconnectFirst.onNetwork(200)) // seen during the swap: left to the reconnect
        assertTrue(reconnectFirst.endSwap()) // the reconnect resets once, after the new TUN is attached
        assertFalse(reconnectFirst.onNetwork(200))
        // a second, real handoff later is reset again
        assertTrue(reconnectFirst.onNetwork(300))
    }

    @Test
    fun stoppedWatchIgnoresQueuedCallbacks() {
        // Neon F5: a callback already queued when the watch stops does nothing (it could hit the next session)
        val g = AwgDirectSplit.UplinkGate()
        g.seed(100)
        g.close()
        assertFalse(g.onNetwork(200))
        assertFalse(g.onLost(100))
    }

    @Test
    fun failedRegistrationLeavesReconnectInCharge() {
        val slot = AwgDirectSplit.WatchSlot<AwgDirectSplit.UplinkGate> { it.close() }
        val gate = AwgDirectSplit.UplinkGate()
        slot.install(gate) { true }
        val old = slot.installed()!!
        slot.install(AwgDirectSplit.UplinkGate()) { false }
        assertNull(slot.installed())
        assertNull(slot.get())
        fun reset(changed: Boolean) = slot.get()?.endSwap() ?: changed
        assertTrue(reset(true))
        assertFalse(reset(false))
        slot.install(AwgDirectSplit.UplinkGate()) { true }
        assertFalse(slot.stopIf(old))
        assertFalse(reset(true))
    }

    @Test
    fun delayedStopNeverStopsTheNextSessionsWatch() {
        // Neon F1: session 1 connected (its 15 s stop is scheduled), stopped, session 2 started within 15 s
        val stopped = mutableListOf<String>()
        val slot = AwgDirectSplit.WatchSlot<String> { stopped += it }
        slot.install("session-1")
        val gen1 = slot.installed()!!
        slot.stopNow() // session 1 ends
        slot.install("session-2")
        assertFalse(slot.stopIf(gen1)) // session 1's delayed stop wakes up
        assertEquals("session-2", slot.get())
        assertEquals(listOf("session-1"), stopped)
        assertTrue(slot.stopIf(slot.installed()!!)) // session 2's own stop
        assertNull(slot.get())
        // installing a new watch stops the previous one
        slot.install("a")
        slot.install("b")
        assertEquals(listOf("session-1", "session-2", "a"), stopped)
    }

    @Test
    fun aCopyThatCannotBeWrittenIsNeverHandedOver() {
        // Neon F4 / Astra R3: a copy left by a dead earlier start (valid ranges), a revoked list, and the copy can be
        // neither removed nor rewritten - libwg-go must get no path, not that stale copy
        val dir = kotlin.io.path.createTempDirectory("awg-copy").toFile()
        try {
            val stale = File(dir, AwgDirectSplit.START_COPY)
            stale.writeText("77.88.8.0/24\n95.0.0.0/8\n")
            stale.setWritable(false)
            assertTrue(dir.setWritable(false))
            val native = ReadingNative()
            val env = maskedEnvelope()
            assertEquals(-1, AwgDirectSplit.prepare(env, dir, AwgDirectSplit.Session(native), { true }))
            assertEquals("", native.lastPath)
            assertEquals("1.1.1.1", env.getString("dns1"))
            // the list present but the copy cannot be written: no path either
            dir.setWritable(true)
            File(dir, AwgDirectSplit.LIST_FILE).writeText("77.88.8.0/24\n")
            stale.setWritable(true)
            stale.delete()
            stale.mkdir()
            File(stale, "x").writeText("x") // a directory in the copy's place: not writable, not removable
            val native2 = ReadingNative()
            assertEquals(-1, AwgDirectSplit.prepare(maskedEnvelope(), dir, AwgDirectSplit.Session(native2), { true }))
            assertEquals("", native2.lastPath)
        } finally {
            dir.setWritable(true)
            File(dir, AwgDirectSplit.START_COPY).setWritable(true)
            dir.deleteRecursively()
        }
    }

    @Test
    fun unremovableAppliedResultKeepsTheSplitOff() {
        // Astra F2 (minor): storage that neither removes nor empties the previous result - fail closed: the split is not
        // enabled (all through the tunnel, plain resolvers), whatever the old entry says. Simulated by a non-empty
        // directory in the file's place: delete() and truncation both fail, the list and the copy stay writable.
        val dir = kotlin.io.path.createTempDirectory("awg-stuck").toFile()
        val applied = File(dir, AwgDirectSplit.APPLIED_FILE)
        try {
            File(dir, AwgDirectSplit.LIST_FILE).writeText("77.88.8.0/24\n95.0.0.0/8\n")
            applied.mkdir()
            File(applied, "stuck").writeText("10808\n")
            assertFalse(AwgDirectSplit.revokeApplied(dir))
            val session = AwgDirectSplit.Session(ReadingNative())
            val env = maskedEnvelope()
            assertEquals(-1, AwgDirectSplit.startSession(env, dir, session, { true }))
            assertFalse(session.active)
            assertEquals("1.1.1.1", env.getString("dns1"))
            // removable: the split goes on as usual
            applied.deleteRecursively()
            applied.writeText("10808\n")
            assertEquals(2, AwgDirectSplit.startSession(maskedEnvelope(), dir, AwgDirectSplit.Session(ReadingNative()), { true }))
            assertFalse(applied.exists())
        } finally {
            dir.deleteRecursively()
        }
    }
}
