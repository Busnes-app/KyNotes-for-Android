package org.kysecurity.notes.core

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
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
    private var clock = 1_000_000L
    private val sent = mutableListOf<String>()
    private val answers = mutableMapOf<String, SignOutAnswer>()

    /** Disk null means that it can't be read now; an unset answer means no connection. */
    private fun TestScope.list() = OwedSignOuts(
        load = { disk ?: throw IOException("locked") },
        save = { if (full) throw IOException("full") else disk = it },
        send = {
            sent += it.deviceId
            answers[it.deviceId] ?: throw IOException("offline")
        },
        scope = CoroutineScope(backgroundScope.coroutineContext),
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
        answers["dev-1"] = SignOutAnswer.RETRY
        second.retry()
        runCurrent()
        assertEquals(3, sent.size)
        answers["dev-1"] = SignOutAnswer.ENDED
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
        answers["dev-2"] = SignOutAnswer.ENDED
        list.add(phone.copy(deviceId = "dev-2"))
        list.add(phone)
        runCurrent()
        assertEquals(listOf("dev-1"), disk!!.map { it.deviceId })
    }

    @Test
    fun aPhoneTheServerDoesNotKnowCountsAsEndedOnlyAfterADay() = runTest {
        val list = list()
        answers["dev-1"] = SignOutAnswer.UNKNOWN
        list.add(phone)
        advanceTimeBy(OwedSignOuts.UNKNOWN_MS - 1)
        assertEquals("the server's lock after failed tries says the same", 1, disk!!.size)
        advanceTimeBy(2 * 60 * 60_000)
        assertTrue(disk!!.isEmpty())
        assertNull(list.notice.value)
    }

    @Test
    fun afterTheLimitItGivesUpDropsTheSecretAndSaysSoUntilDismissed() = runTest {
        val list = list()
        list.add(phone)
        runCurrent()
        clock += OwedSignOuts.LIMIT_MS
        list.retry()
        runCurrent()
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
    fun aClockSetBackNeverMakesTheWaitEndless() = runTest {
        val list = list()
        list.add(phone)
        runCurrent()
        clock = 1_000
        list.retry()
        runCurrent()
        assertTrue(disk!!.single().sinceMs <= clock + testScheduler.currentTime)
    }

    @Test
    fun aListThatCannotBeReadIsNotWrittenOverAndIsReadLater() = runTest {
        val old = phone.copy(deviceId = "dev-0", sinceMs = clock)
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
        answers["dev-1"] = SignOutAnswer.ENDED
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
        val entries = listOf(phone.copy(sinceMs = 5, unknownSinceMs = 6), OwedSignOut("https://b.example", null, "dev-2", "s", 7))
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
