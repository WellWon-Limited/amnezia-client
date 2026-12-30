package org.amnezia.vpn.util

import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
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

    private val order = UpdateOrder(1, "https://tribevpn.com/dl/TribeVPN.apk", "5.1.127", readyAt = 1)

    private fun next(
        order: UpdateOrder = this.order, ready: Boolean = true, vpn: Boolean = false, ui: Boolean = false,
        silent: Boolean = true, canNotify: Boolean = true, hours: Long = 0
    ) = TribeUpdatePolicy.next(order, ready, vpn, ui, silent, canNotify, hours * 3_600_000)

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
        val offered = order.asked(offer = true, shown = true)
        assertEquals(Step.WAIT, next(offered, vpn = true, hours = 48))
        // not answered, and then the VPN goes off: only an install that needs no question
        assertEquals(Step.INSTALL, next(offered))
        assertEquals(Step.WAIT, next(offered, silent = false))
        // Android insists all the same: no second question, whether or not it could be shown
        assertEquals(Step.STOP, next(offered.asked(offer = false, shown = false)))
    }

    // ---- F5: a question counts only when the person could see it ----
    @Test
    fun aQuestionNobodySawIsNotAQuestion() {
        for (offer in anyTwo) assertEquals(Question.NONE, order.asked(offer, shown = false).question)
        assertEquals(Step.STOP, next(order.asked(offer = false, shown = true)))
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
        var stored: UpdateOrder? = null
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
}
