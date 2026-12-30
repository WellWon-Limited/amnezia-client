package org.amnezia.vpn.util

import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import org.amnezia.vpn.util.TribeUpdatePolicy.Step

private const val HOUR = 3_600_000L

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

    private val order = UpdateOrder(1, "https://tribevpn.com/dl/TribeVPN.apk", "5.1.127", readyAt = 1)

    private fun next(
        order: UpdateOrder = this.order, ready: Boolean = true, vpn: Boolean = false, ui: Boolean = false,
        silent: Boolean = true, canNotify: Boolean = true, hours: Long = 0
    ) = TribeUpdatePolicy.next(order, ready, vpn, ui, silent, canNotify, 1 + hours * HOUR)

    private val anyTwo = listOf(false, true)

    @Test
    fun installsWithoutATapOnlyWithTheVpnOffAndNoScreenOpen() {
        for (vpn in anyTwo) for (ui in anyTwo) for (hours in listOf(0L, 23L, 24L, 500L))
            assertEquals(!vpn && !ui, next(vpn = vpn, ui = ui, hours = hours) == Step.INSTALL, "vpn=$vpn ui=$ui $hours h")
    }

    @Test
    fun downloadsWhateverTheVpnAndTheScreenAre() {
        for (vpn in anyTwo) for (ui in anyTwo) assertEquals(Step.DOWNLOAD, next(ready = false, vpn = vpn, ui = ui))
    }

    // ---- F4: one question per version in total ----
    @Test
    fun aVpnThatStaysOnGetsOneOfferAfterADay() {
        assertEquals(Step.WAIT, next(vpn = true, hours = 23))
        assertEquals(Step.ASK, next(vpn = true, hours = 24))
        assertEquals(Step.WAIT, next(vpn = true, hours = 24, canNotify = false))
        val offered = order.asked(offer = true, shown = true, now = 1)
        assertEquals(Step.WAIT, next(offered, vpn = true, hours = 48))
        // not answered, and then the VPN goes off: only an install that needs no question
        assertEquals(Step.INSTALL, next(offered))
        assertEquals(Step.WAIT, next(offered, silent = false))
        // Android insists all the same: no second question, whether or not it could be shown
        assertEquals(Step.STOP, next(offered.asked(offer = false, shown = false, now = 1)))
    }

    // ---- F5: a question counts only when the person could see it ----
    @Test
    fun aQuestionNobodySawIsNotAQuestion() {
        for (offer in anyTwo) assertEquals(Question.NONE, order.asked(offer, shown = false, now = 1).past.question)
        assertEquals(Step.STOP, next(order.asked(offer = false, shown = true, now = 1)))
        assertEquals(Step.INSTALL, next(silent = false))
        assertEquals(Step.WAIT, next(silent = false, canNotify = false))
    }

    // ---- F7: only a bad file uses up the allowance ----
    @Test
    fun anotherFileOnTheSiteIsRetriedAndABadOneIsNot() {
        val later = setOf(ApkVerdict.WrongVersion, ApkVerdict.NotNewer, ApkVerdict.WrongAbi)
        for (v in ApkVerdict.entries) assertEquals(v in later, TribeUpdatePolicy.retryLater(v), v.name)
        // PackageInstaller.STATUS_*: 1 failure, 2 blocked, 3 aborted, 6 storage are the phone's state, not the file's
        for (status in -1..8) assertEquals(status in setOf(4, 5, 7), TribeUpdatePolicy.installerRefusedFile(status), "$status")
        var o = order.copy(etag = "a")
        repeat(TribeUpdatePolicy.MAX_FAILURES) {
            assertEquals(Step.INSTALL, next(o))
            o = o.badFile()
            assertEquals(null, o.etag)
        }
        for (ready in anyTwo) assertEquals(Step.STOP, next(o, ready = ready))
    }

    // ---- F3: a withdrawn order can do nothing more ----
    private fun book(): UpdateOrderBook {
        var stored = UpdateState()
        return UpdateOrderBook({ stored }, { stored = it })
    }

    @Test
    fun aSessionIsNotHandedOverForAWithdrawnOrder() {
        val book = book()
        val old = book.place("u", "5.1.127", now = 100)
        assertEquals(-1, book.withdraw()?.session)
        var committed = false
        assertFailsWith<OrderWithdrawn> { book.handOver(old.id, 7) { committed = true } }
        // the switch went off and on again: the same version, another order, within the same millisecond
        val new = book.place("u", "5.1.127", now = 100)
        assertFailsWith<OrderWithdrawn> { book.handOver(old.id, 7) { committed = true } }
        assertFailsWith<OrderWithdrawn> { book.change(old.id) { it.copy(readyAt = 5) } }
        assertEquals(false, committed)
        assertEquals(new, book.current())
    }

    @Test
    fun aWithdrawalAfterTheHandOverReturnsTheSessionToAbandon() {
        val book = book()
        val order = book.place("u", "5.1.127", now = 100)
        val inCommit = CountDownLatch(1)
        val withdrawn = AtomicReference<UpdateOrder?>()
        val cancel = Thread { inCommit.await(); withdrawn.set(book.withdraw()) }.apply { start() }
        book.handOver(order.id, 7) {
            inCommit.countDown()
            Thread.sleep(100)
            assertEquals(null, withdrawn.get(), "the withdrawal waits for the commit")
        }
        cancel.join()
        assertEquals(7, withdrawn.get()?.session)
        assertEquals(null, book.current())
    }

    @Test
    fun aRefusedHandOverKeepsTheOfferThatWaits() {
        val book = book()
        val order = book.place("u", "5.1.127", now = 100)
        book.handOver(order.id, 7) { assertEquals(-1, it) }
        assertFailsWith<IllegalStateException> { book.handOver(order.id, 8) { throw IllegalStateException("$it") } }
        assertEquals(7, book.current()?.session)
        book.handOver(order.id, 9) { assertEquals(7, it) }
        assertEquals(9, book.current()?.session)
    }

    // ---- F12: the refusal may come while the file is being copied ----
    @Test
    fun anAnsweredOrderIsNotCarriedOut() {
        val book = book()
        val order = book.place("u", "5.1.127", now = 100)
        book.handOver(order.id, 7) { }
        book.answer(7) { it.closed().copy(session = -1) }
        assertFailsWith<OrderWithdrawn> { book.handOver(order.id, 8) { error("committed after the refusal") } }
        assertEquals(-1, book.current()?.session)
    }

    // ---- F13: a version is asked about once, whatever happens to its order ----
    @Test
    fun theAnswerOutlivesTheOrder() {
        val book = book()
        fun placed(url: String, version: String) = book.withdraw().let { book.place(url, version, now = 100) }
        book.change(placed("u", "5.1.127").id) { it.closed() }
        assertEquals(Step.STOP, next(placed("u", "5.1.127")))
        assertEquals(Step.STOP, next(placed("other", "5.1.127")))
        // a recall and back: 5.1.128 was recommended for a while
        val other = placed("u", "5.1.128")
        assertEquals(VersionPast(), other.past)
        book.change(other.id) { it.asked(offer = true, shown = true, now = 1) }
        assertEquals(Question.CLOSED, placed("u", "5.1.127").past.question)
        assertEquals(Question.OFFERED, placed("u", "5.1.128").past.question)
    }

    // ---- F14: a phone that does not let the install through is not worked at after every closed screen ----
    @Test
    fun anInstallAndroidDidNotCarryOutIsRetriedAfterHours() {
        var o = order
        var now = 1L
        for (hours in listOf(6, 12, 24, 48, 72, 72)) {
            o = if (hours == 12) o.asked(offer = false, shown = false, now = now) else o.setback(now)
            for (vpn in anyTwo) for (silent in anyTwo) assertEquals(
                Step.WAIT, TribeUpdatePolicy.next(o, true, vpn, false, silent, true, now + hours * HOUR - 1), "$hours h"
            )
            now += hours * HOUR
            assertEquals(Step.INSTALL, TribeUpdatePolicy.next(o, true, false, false, true, true, now), "$hours h")
        }
        assertEquals(0, o.failures)
        assertTrue(o.past.mayInstall(now - 1000 * HOUR), "the clock was moved back")
        val book = book()
        book.change(book.place("u", "5.1.127", now = 100).id) { it.setback(100) }
        book.withdraw()
        assertEquals(1, book.place("u", "5.1.127", now = 100).past.setbacks)
    }

    // ---- F15: an answer belongs to its session ----
    @Test
    fun anAnswerToAReplacedSessionChangesNothing() {
        val book = book()
        val order = book.place("u", "5.1.127", now = 100)
        book.handOver(order.id, 7) { }
        book.handOver(order.id, 8) { }
        val before = book.current()
        assertEquals(null, book.answer(7) { error("the old session's answer was heard") })
        assertEquals(null, book.answer(-1) { error("no session") })
        assertEquals(before, book.current())
        assertEquals(Question.CLOSED, book.answer(8) { it.closed() }?.past?.question)
        book.withdraw()
        assertEquals(null, book.answer(8) { error("withdrawn") })
    }

    // ---- F16: the dialog of the person's own tap ----
    @Test
    fun thePersonsOwnDialogSettlesItsVersionOnly() {
        val book = book()
        val order = book.place("u", "5.1.128", now = 100)
        book.handOver(order.id, 7) { }
        assertEquals(-1, book.personAsked("5.1.127"))
        assertEquals(Step.INSTALL, next(book.current()!!.copy(readyAt = 1)))
        assertEquals(7, book.current()?.session)
        assertEquals(7, book.personAsked("5.1.128"))
        assertEquals(-1, book.current()?.session)
        assertEquals(Step.STOP, next(book.current()!!))
        book.withdraw()
        assertEquals(Step.STOP, next(book.place("u", "5.1.127", now = 100)))
    }
}
