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
}
