package org.kysecurity.notes.core

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.job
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
import org.kysecurity.notes.core.keyring.lifecycle.PhoneTime
import org.kysecurity.notes.core.keyring.lifecycle.SignOutNotSavedException
import org.kysecurity.notes.storage.TestSeal
import java.io.IOException
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

@OptIn(ExperimentalCoroutinesApi::class)
class OwedSignOutsTest {
    @get:Rule
    val dir = TemporaryFolder()

    private val phone = OwedSignOut("https://notes.example", "pin", "dev-1", "sec-1")
    private var disk: List<OwedSignOut>? = emptyList()
    private var full = false
    private val day = 24L * 60 * 60_000
    private var elapsed = 1_000_000L
    private var boot = 5

    /** A save that replaces the file and then fails. */
    private var failsAfterWriting = false
    private var onSend: () -> Unit = {}
    private val sent = mutableListOf<String>()

    /** What is on the phone now. */
    private var wipes: List<WipeTarget>? = emptyList()
    private var signedIn: Pair<String, String>? = phone.origin to phone.deviceId
    private var sessionUnread = false
    private fun traces() = SignOutTraces(wipes, signedIn, sessionUnread)
    private val wipe = WipeTarget(phone.origin, "usr-1", phone.deviceId, hosted = true)
    private val answers = mutableMapOf<String, SignOutAnswer>()

    /** One start of the app; it ends with the test at the latest. */
    private fun TestScope.app() = Job(backgroundScope.coroutineContext.job)

    /** Disk null means that it can't be read now; an unset answer means no connection. */
    private fun TestScope.list(app: Job = app()) = OwedSignOuts(
        load = { disk ?: throw IOException("locked") },
        save = {
            if (full) throw IOException("full")
            disk = it
            if (failsAfterWriting) throw IOException("the folder could not be synced")
        },
        send = {
            sent += it.deviceId
            onSend()
            answers[it.deviceId] ?: throw IOException("offline")
        },
        scope = CoroutineScope(backgroundScope.coroutineContext + app),
        dispatcher = StandardTestDispatcher(testScheduler),
        now = { PhoneTime(wallMs = -1, elapsedMs = elapsed + testScheduler.currentTime, boot = boot) },
        wentThrough = signOutSettler(traces(), ::traces),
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

    /** One more try, [ms] later by the clock that nobody can set. */
    private fun TestScope.later(list: OwedSignOuts, ms: Long) {
        elapsed += ms
        list.retry()
        runCurrent()
    }

    /** The phone starts again and has run for [ms] at the next try. */
    private fun TestScope.restarted(ms: Long, boot: Int = this@OwedSignOutsTest.boot + 1): OwedSignOuts {
        this@OwedSignOutsTest.boot = boot
        elapsed = ms - testScheduler.currentTime
        return list().also { later(it, 0) }
    }

    private fun waited() = disk!!.single().waitedMs

    /** Both kinds of answer that count only after a day, and what they lead to. */
    private fun TestScope.aDoubtTakesADayByBothClocks(answer: (Long?) -> SignOutAnswer, end: () -> Unit) {
        val server = 5_000_000L
        val hour = day / 24
        val list = list()
        fun answers(at: Long?) {
            answers["dev-1"] = answer(at)
        }
        answers(server)
        list.add(phone)
        runCurrent()
        answers(server + 2 * day)
        later(list, hour)
        assertEquals("only the server's clock went on", "sec-1", disk!!.single().deviceSecret)
        answers(server + day - 1)
        later(list, 2 * day)
        assertEquals("only the phone waited long enough", "sec-1", disk!!.single().deviceSecret)
        answers(null)
        later(list, day)
        assertEquals("an answer without the time", "sec-1", disk!!.single().deviceSecret)
        answers(server + day)
        restarted(hour)
        end()
    }

    @Test
    fun aPhoneTheServerDoesNotKnowCountsAsEndedAfterADayByBothClocks() = runTest {
        aDoubtTakesADayByBothClocks(SignOutAnswer::Unknown) { assertTrue(disk!!.isEmpty()) }
    }

    @Test
    fun aServerWithoutTheRouteIsGivenUpAfterADayAndNeverCountsAsConfirmed() = runTest {
        aDoubtTakesADayByBothClocks(SignOutAnswer::NoRoute) {
            assertTrue("the person has to remove the phone in the browser", disk!!.single().gaveUp)
        }
    }

    @Test
    fun aFailedTryInBetweenBreaksTheSeries() = runTest {
        for (answer in listOf<(Long?) -> SignOutAnswer>(SignOutAnswer::Unknown, SignOutAnswer::NoRoute)) {
            for (failed in listOf(SignOutAnswer.Retry, null)) {
                disk = emptyList()
                val app = app()
                val list = list(app)
                val hour = day / 24
                answers["dev-1"] = answer(day)
                list.add(phone)
                runCurrent()
                if (failed == null) answers.remove("dev-1") else answers["dev-1"] = failed
                later(list, hour)
                assertNull(disk!!.single().doubt)
                answers["dev-1"] = answer(2 * day + hour)
                later(list, day)
                assertEquals("two separate answers", "sec-1", disk!!.single().deviceSecret)
                answers["dev-1"] = answer(2 * day + 2 * hour)
                later(list, hour)
                answers["dev-1"] = answer(3 * day + hour)
                later(list, day - hour)
                assertTrue("a day without a gap", disk!!.none { !it.gaveUp })
                app.cancel()
            }
        }
    }

    @Test
    fun anAnswerOfAnotherKindWithoutTheTimeBreaksTheSeriesToo() = runTest {
        val list = list()
        answers["dev-1"] = SignOutAnswer.Unknown(day)
        list.add(phone)
        runCurrent()
        answers["dev-1"] = SignOutAnswer.NoRoute(null)
        later(list, 1)
        assertNull(disk!!.single().doubt)
    }

    @Test
    fun aDoubtStartsAgainWithAnotherAnswerOrAnEarlierTime() = runTest {
        val list = list()
        answers["dev-1"] = SignOutAnswer.NoRoute(9 * day)
        list.add(phone)
        runCurrent()
        answers["dev-1"] = SignOutAnswer.Unknown(11 * day)
        later(list, 2 * day)
        assertEquals(SignOutDoubt(noRoute = false, 11 * day, 2 * day), disk!!.single().doubt)
        answers["dev-1"] = SignOutAnswer.Unknown(3 * day)
        later(list, 2 * day)
        assertEquals(SignOutDoubt(noRoute = false, 3 * day, 4 * day), disk!!.single().doubt)
    }

    @Test
    fun theWaitNeverCountsMoreThanWhatIsCertain() = runTest {
        val list = list()
        list.add(phone)
        runCurrent()
        later(list, 3 * day)
        assertEquals(3 * day, waited())
        restarted(ms = 2_000)
        assertEquals("only since that start", 3 * day + 2_000, waited())
        restarted(ms = 50 * day)
        assertEquals("another start, also if it ran longer than the last one", 53 * day + 2_000, waited())

        // This phone doesn't count its starts: a new number at each start of the app.
        restarted(ms = 51 * day, boot = -7)
        restarted(ms = 51 * day + 5, boot = -8)
        assertEquals("the same time isn't counted twice", 54 * day + 2_005, waited())
        restarted(ms = 10, boot = -9)
        assertEquals("less than before is a new start", 54 * day + 2_015, waited())

        restarted(ms = 2 * day, boot = 90)
        assertEquals(56 * day + 2_005, waited())
        restarted(ms = 2 * day - 1, boot = 90)
        assertEquals("less than before in the same start proves nothing", 56 * day + 2_005, waited())
        assertFalse("still tried, or the lines above prove nothing", disk!!.single().gaveUp)
    }

    /** Real threads: a request can't be interrupted, so the try that was replaced still waits for its answer. */
    @Test
    fun onlyOneTryRunsAtATime() {
        val running = AtomicInteger()
        val most = AtomicInteger()
        val tries = AtomicInteger()
        val threads = Executors.newFixedThreadPool(4).asCoroutineDispatcher()
        val scope = CoroutineScope(Job())
        val list = OwedSignOuts(
            load = { emptyList() },
            save = {},
            send = {
                most.accumulateAndGet(running.incrementAndGet(), ::maxOf)
                Thread.sleep(100)
                running.decrementAndGet()
                tries.incrementAndGet()
                SignOutAnswer.Retry
            },
            scope = scope,
            dispatcher = threads,
            now = { PhoneTime(wallMs = -1, elapsedMs = 1, boot = 1) },
            wentThrough = { null },
        )
        try {
            list.add(phone)
            repeat(3) {
                Thread.sleep(30)
                list.retry()
            }
            val until = System.nanoTime() + 5_000_000_000
            while (tries.get() < 2 && System.nanoTime() < until) Thread.sleep(10)
            assertTrue("$tries", tries.get() >= 2)
            assertEquals(1, most.get())
        } finally {
            scope.cancel()
            threads.close()
        }
    }

    @Test
    fun aListThatCouldNotBeSavedIsSavedByALaterTry() = runTest {
        full = true
        val app = app()
        val list = list(app)
        list.add(phone)
        runCurrent()
        assertTrue(disk!!.isEmpty())
        full = false
        advanceTimeBy(5_001)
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
        assertEquals("not sent again for it", 3, sent.size)
    }

    @Test
    fun afterTheLimitItGivesUpDropsTheSecretAndSaysSoUntilDismissed() = runTest {
        val list = list()
        list.add(phone)
        runCurrent()
        repeat(89) { later(list, day) }
        assertEquals("sec-1", disk!!.single().deviceSecret)
        later(list, day)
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
    fun theServersPartIsSavedFirstAndSentOnlyOnceTheWipeIsRecorded() = runTest {
        val list = list()
        var recorded = 0
        list.signOut(phone) {
            recorded++
            assertEquals(listOf("dev-1"), disk!!.map { it.deviceId })
            wipes = listOf(wipe) // written, but not certain yet: it may still be taken back
            signedIn = null
            list.retry() // the person comes back to the app right now
            runCurrent()
            assertTrue("the phone is still signed in", sent.isEmpty())
        }
        assertEquals(1, recorded)
        runCurrent()
        assertEquals(listOf("dev-1"), sent)

        list.signOut(phone.copy(deviceSecret = "")) { recorded++ }
        assertEquals("nothing to tell", 2, recorded)
    }

    @Test
    fun aSignOutThatCannotBeSavedHasNotStarted() = runTest {
        for (break_ in listOf<(Boolean) -> Unit>({ full = it }, { failsAfterWriting = it }, { disk = if (it) null else emptyList() })) {
            sent.clear()
            answers.clear()
            val app = app()
            val list = list(app)
            var recorded = 0
            break_(true)
            assertThrows(SignOutNotSavedException::class.java) { list.signOut(phone) { recorded++ } }
            advanceTimeBy(60_000)
            assertEquals("nothing is deleted", 0, recorded)
            assertTrue("and the server hears nothing", sent.isEmpty())
            assertNull(list.notice.value)

            break_(false)
            advanceTimeBy(10 * 60_000)
            assertTrue("nothing is left of it", disk!!.isEmpty())
            answers["dev-1"] = SignOutAnswer.Ended
            list.signOut(phone) { recorded++ }
            runCurrent()
            assertEquals(1, recorded)
            assertEquals(listOf("dev-1"), sent)
            assertTrue(disk!!.isEmpty())
            app.cancel()
        }
    }

    @Test
    fun aWipeThatCannotBeRecordedTakesTheEntryBack() = runTest {
        val app = app()
        val list = list(app)
        val thrown = assertThrows(IOException::class.java) { list.signOut(phone) { throw IOException("no wipe") } }
        assertEquals("no wipe", thrown.message)
        assertTrue(disk!!.isEmpty())

        // Taking it back fails as well.
        assertThrows(IOException::class.java) {
            list.signOut(phone) {
                full = true
                throw IOException("no wipe")
            }
        }
        runCurrent()
        assertEquals(1, disk!!.size)
        val left = disk
        full = false
        advanceTimeBy(5_001)
        assertTrue("a later try does it", disk!!.isEmpty())
        app.cancel()

        disk = left // or the next start
        list().retry()
        advanceTimeBy(60 * 60_000)
        assertTrue(disk!!.isEmpty())
        assertTrue("the phone is still signed in", sent.isEmpty())
    }

    /** The app stops while the wipe is being recorded. */
    private fun TestScope.stopped() {
        val app = app()
        var between: List<OwedSignOut>? = null
        list(app).signOut(phone) { between = disk }
        app.cancel()
        disk = between
        assertFalse(disk!!.single().started)
    }

    @Test
    fun aStopBetweenTheTwoWritesIsSettledAtTheNextStart() = runTest {
        stopped()
        list().retry()
        advanceTimeBy(60 * 60_000)
        assertTrue("still signed in: it goes away", disk!!.isEmpty())
        assertTrue(sent.isEmpty())

        for (found in listOf<() -> Unit>(
            { wipes = listOf(wipe) },
            { wipes = listOf(wipe); sessionUnread = true; signedIn = null },
            { signedIn = null }, // the wipe has finished
            { signedIn = phone.origin to "dev-2" },
        )) {
            sent.clear()
            stopped()
            wipes = emptyList()
            sessionUnread = false
            signedIn = phone.origin to phone.deviceId
            found()
            val app = app()
            list(app).retry()
            runCurrent()
            assertEquals("the wipe was recorded: the server hears of it", listOf("dev-1"), sent)
            assertTrue(disk!!.single().started)
            app.cancel()
        }
    }

    @Test
    fun whileNobodyCanSayWhetherItWentThroughItIsNeitherSentNorDropped() = runTest {
        for (found in listOf<() -> Unit>({ wipes = null }, { wipes = emptyList(); signedIn = null; sessionUnread = true })) {
            stopped()
            found()
            val app = app()
            list(app).retry()
            advanceTimeBy(60 * 60_000)
            assertFalse(disk!!.single().started)
            assertTrue(sent.isEmpty())
            app.cancel()
        }
    }

    /** A start that can't tell, and then what a later try finds. */
    private fun TestScope.undecidedThen(later: () -> Unit) {
        for (unread in listOf<() -> Unit>({ wipes = null }, { signedIn = null; sessionUnread = true })) {
            sent.clear()
            stopped()
            wipes = emptyList()
            sessionUnread = false
            signedIn = phone.origin to phone.deviceId
            unread()
            val app = app()
            list(app).retry()
            runCurrent()
            assertFalse(disk!!.single().started)
            assertTrue(sent.isEmpty())
            wipes = emptyList()
            sessionUnread = false
            signedIn = phone.origin to phone.deviceId
            later()
            advanceTimeBy(5_001) // nobody starts the app again
            app.cancel()
        }
    }

    @Test
    fun anUndecidedSignOutIsSentOnceItsWipeCanBeRead() = runTest {
        undecidedThen {
            wipes = listOf(wipe)
            answers["dev-1"] = SignOutAnswer.Ended
        }
        assertEquals(listOf("dev-1"), sent)
        assertTrue(disk!!.isEmpty())
    }

    @Test
    fun anUndecidedSignOutGoesAwayOnceThePhoneProvesToBeSignedIn() = runTest {
        undecidedThen {}
        assertTrue(disk!!.isEmpty())
        assertTrue(sent.isEmpty())
    }

    @Test
    fun aNewSignInMeanwhileNeitherHidesTheOldOneNorIsTakenForIt() = runTest {
        undecidedThen { signedIn = phone.origin to "dev-2" }
        assertEquals("only the old access ends", listOf("dev-1"), sent)
        assertEquals("dev-1", disk!!.single().deviceId)
    }

    @Test
    fun aFailedSaveMayHaveReplacedTheFile() = runTest {
        failsAfterWriting = true
        answers["dev-1"] = SignOutAnswer.Ended
        val list = list()
        list.add(phone)
        assertEquals("the secret got there all the same", "sec-1", disk!!.single().deviceSecret)
        onSend = { failsAfterWriting = false } // every save before the answer failed
        runCurrent()
        assertTrue("so the confirmation has to delete it", disk!!.isEmpty())
    }

    @Test
    fun aDismissedNoteThatCouldNotBeDeletedIsTriedAgain() = runTest {
        disk = listOf(phone.copy(deviceSecret = ""))
        val list = list()
        list.retry()
        runCurrent()
        full = true
        list.dismiss()
        runCurrent()
        assertEquals(1, disk!!.size)
        full = false
        advanceTimeBy(5_001)
        assertTrue("it would be back at the next start", disk!!.isEmpty())
        assertNull(list.notice.value)
    }

    @Test
    fun aListThatCannotBeReadIsNotWrittenOverAndIsReadLater() = runTest {
        val old = phone.copy(deviceId = "dev-0", lastElapsedMs = elapsed, lastBoot = boot)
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
        val entries = listOf(phone.copy(waitedMs = 4, lastElapsedMs = 5, lastBoot = 6, doubt = SignOutDoubt(noRoute = true, 7, 8)), OwedSignOut("https://b.example", null, "dev-2", "s", 9, 10, 11, started = false))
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
