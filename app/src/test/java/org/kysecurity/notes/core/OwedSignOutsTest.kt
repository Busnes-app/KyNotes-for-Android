package org.kysecurity.notes.core

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.kysecurity.notes.storage.TestSeal
import java.io.IOException

@OptIn(ExperimentalCoroutinesApi::class)
class OwedSignOutsTest {
    @get:Rule
    val dir = TemporaryFolder()

    private val phone = OwedSignOut("https://notes.example", "pin", "dev-1", "sec-1")
    private var disk: List<OwedSignOut>? = emptyList()
    private var full = false
    private val day = 24L * 60 * 60_000
    private var clock = 1_000_000L
    private val sent = mutableListOf<String>()
    private val answers = mutableMapOf<String, SignOutAnswer>()

    /** Disk null means that it can't be read now; an unset answer means no connection. */
    private fun TestScope.list(app: Job = Job()) = OwedSignOuts(
        load = { disk ?: throw IOException("locked") },
        save = { if (full) throw IOException("full") else disk = it },
        send = {
            sent += it.deviceId
            answers[it.deviceId] ?: throw IOException("offline")
        },
        scope = CoroutineScope(backgroundScope.coroutineContext + app),
        dispatcher = StandardTestDispatcher(testScheduler),
        now = { clock + testScheduler.currentTime },
    )

    @Test
    fun aSignOutIsToldUntilTheServerConfirmsAlsoAfterARestart() = runTest {
        val first = list()
        first.add(phone)
        assertEquals("on disk before anything is sent", listOf("dev-1"), disk!!.map { it.deviceId })
        assertNull("nothing to say before the first try", first.notice.value)
        runCurrent()
        assertEquals(SignOutNotice(phone.origin, gaveUp = false), first.notice.value)
        advanceTimeBy(5_001)
        assertEquals(2, sent.size)

        val second = list()
        answers["dev-1"] = SignOutAnswer.Retry
        second.retry()
        runCurrent()
        assertEquals(3, sent.size)
        answers["dev-1"] = SignOutAnswer.Ended
        advanceTimeBy(5_001)
        assertTrue(disk!!.isEmpty())
        assertNull(second.notice.value)
        val before = sent.size
        advanceUntilIdle()
        assertTrue("a confirmed one isn't sent again", sent.size <= before + 1)
    }

    @Test
    fun onePhoneNeverHoldsUpAnother() = runTest {
        val list = list()
        list.add(phone)
        answers["dev-2"] = SignOutAnswer.Ended
        list.add(phone.copy(deviceId = "dev-2"))
        list.add(phone)
        runCurrent()
        assertEquals(listOf("dev-1"), disk!!.map { it.deviceId })
    }

    /** One more try, [days] later by the phone's clock. */
    private fun TestScope.later(list: OwedSignOuts, days: Long) {
        clock += days * day
        list.retry()
        runCurrent()
    }

    @Test
    fun aPhoneTheServerDoesNotKnowCountsAsEndedOnlyADayLaterByTheServersClock() = runTest {
        val server = 5_000_000L
        fun unknown(at: Long?) {
            answers["dev-1"] = SignOutAnswer.Unknown(at)
        }
        val list = list()
        unknown(server)
        list.add(phone)
        runCurrent()
        later(list, days = 40)
        later(list, days = -40)
        assertEquals("the phone's clock says nothing about it", 1, disk!!.size)
        unknown(null)
        later(list, days = 1)
        assertEquals("nor does an answer without the time", 1, disk!!.size)

        val restarted = list()
        unknown(server + day - 1)
        later(restarted, days = 0)
        assertEquals("the server's lock after failed tries says the same", 1, disk!!.size)
        unknown(server + day)
        later(restarted, days = 0)
        assertTrue(disk!!.isEmpty())
        assertNull(restarted.notice.value)
    }

    @Test
    fun aPhoneClockThatJumpsNeverUsesUpTheWait() = runTest {
        var list = list()
        list.add(phone)
        runCurrent()
        for (jump in listOf(400L, -400L, 90L, -9_000L)) {
            later(list, jump)
            list = list() // and the phone starts again
            later(list, days = 0)
        }
        assertEquals("sec-1", disk!!.single().deviceSecret)
        assertEquals("a jump counts as one day at most, one back as none", 2 * day, disk!!.single().waitedMs)
    }

    @Test
    fun aListThatCouldNotBeSavedIsSavedByALaterTry() = runTest {
        full = true
        val app = Job()
        val list = list(app)
        list.add(phone)
        runCurrent()
        assertTrue(disk!!.isEmpty())
        full = false
        list.dismiss() // changes nothing itself
        assertEquals(listOf("dev-1"), disk!!.map { it.deviceId })

        app.cancel() // the app is killed; the next start still knows it
        answers["dev-1"] = SignOutAnswer.Ended
        full = true
        val next = list()
        next.retry()
        runCurrent()
        assertEquals("told, but not written down", 1, disk!!.size)
        full = false
        advanceTimeBy(5_001)
        assertTrue(disk!!.isEmpty())
        assertEquals("not sent again for it", 2, sent.size)
    }

    @Test
    fun afterTheLimitItGivesUpDropsTheSecretAndSaysSoUntilDismissed() = runTest {
        val list = list()
        list.add(phone)
        runCurrent()
        repeat(89) { later(list, days = 1) }
        assertEquals("sec-1", disk!!.single().deviceSecret)
        later(list, days = 1)
        assertEquals(SignOutNotice(phone.origin, gaveUp = true), list.notice.value)
        assertEquals("", disk!!.single().deviceSecret)
        val tries = sent.size
        val later = list()
        later.retry()
        advanceTimeBy(24 * 60 * 60_000)
        assertEquals("given up", tries, sent.size)
        assertTrue(later.notice.value!!.gaveUp)
        later.dismiss()
        assertNull(later.notice.value)
        assertTrue(disk!!.isEmpty())
    }

    @Test
    fun aListThatCannotBeReadIsNotWrittenOverAndIsReadLater() = runTest {
        val old = phone.copy(deviceId = "dev-0", lastMs = clock)
        disk = null
        val list = list()
        list.add(phone)
        runCurrent()
        assertNull(disk)
        assertEquals(listOf("dev-1"), sent)
        disk = listOf(old)
        list.retry()
        runCurrent()
        assertEquals(listOf("dev-0", "dev-1"), disk!!.map { it.deviceId })
    }

    @Test
    fun aFullDiskDoesNotStopTheSignOutFromBeingTold() = runTest {
        full = true
        val list = list()
        list.add(phone)
        runCurrent()
        assertEquals(listOf("dev-1"), sent)
        assertFalse(list.notice.value!!.gaveUp)
        answers["dev-1"] = SignOutAnswer.Ended
        advanceTimeBy(5_001)
        assertNull(list.notice.value)
    }

    @Test
    fun theFileKeepsWhatTheRevokeNeedsSealed() {
        val file = dir.root.resolve("owed.sealed")
        val seal = TestSeal()
        var broken: Exception? = null
        val store = OwedSignOutFile(file, seal::seal, { b, aad -> broken?.let { throw it }; seal.open(b, aad) }, { it is IllegalStateException })
        assertTrue(store.load().isEmpty())
        val entries = listOf(phone.copy(waitedMs = 4, lastMs = 5, unknownSinceMs = 6), OwedSignOut("https://b.example", null, "dev-2", "s", 7, 8))
        store.save(entries)
        assertEquals(entries, store.load())
        assertFalse(String(file.readBytes(), Charsets.ISO_8859_1).contains("sec-1"))

        // Locked for now: it stays. Unreadable for good: the person is told.
        broken = IOException("locked")
        assertThrows(IOException::class.java) { store.load() }
        broken = IllegalStateException("key gone")
        assertTrue(store.load().single().gaveUp)
        broken = null
        file.writeBytes(ByteArray(64))
        assertTrue(store.load().single().gaveUp)
        store.save(emptyList())
        assertFalse(file.exists())
    }
}
