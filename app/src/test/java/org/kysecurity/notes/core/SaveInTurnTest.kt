package org.kysecurity.notes.core

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

/** Back, reopen, edit and Back again while the first save is still on its way. */
@OptIn(ExperimentalCoroutinesApi::class)
class SaveInTurnTest {
    private val coordinator = WorkspaceCoordinator()
    private val epoch = coordinator.currentEpoch()
    private val store = DraftStore(coordinator, save = { _, _, _ -> }, launch = { Job() })
    private val key = DraftKey("cnt_a", "obj_a")
    private val page = NotePage("obj_a", "Old", NoteDocument.empty().toWireJson(), null, "a0", 0, 1L, "", null)
    private val sent = mutableListOf<Pair<String, Long>>()

    private fun type(title: String, shownVersion: Long = 1L): PageDraft =
        PageDrafts.edit(live(), shownVersion, title, NoteDocument.empty()).also { store.edited("o", "u", epoch, key, it) }

    private fun live() = store.current("o", "u", key)

    private suspend fun save(submitted: PageDraft?, answer: suspend () -> Unit = {}): Long? = coordinator.savePage(
        expectedEpoch = epoch,
        edited = PageDrafts.pageForSave(page, submitted),
        submitted = submitted,
        current = ::live,
        save = { now ->
            sent += now.title to now.version
            answer()
            now.version + 1L
        },
        saved = { version, draft -> store.saved("o", "u", epoch, key, draft, version) },
    )

    @Test
    fun theSecondSaveGoesOutOnTheVersionTheFirstOneMade() = runBlocking {
        val answer = CompletableDeferred<Unit>()
        val firstDraft = type("One")
        val first = async { save(firstDraft) { answer.await() } }
        yield()
        val secondDraft = type("Two")
        val second = async { save(secondDraft) }
        yield()
        assertEquals(listOf("One" to 1L), sent)
        answer.complete(Unit)
        assertEquals(2L, first.await())
        assertEquals(3L, second.await())
        assertEquals(listOf("One" to 1L, "Two" to 2L), sent)
        assertNull(live())
    }

    @Test
    fun aSaveWhoseDraftWentAlongWithTheOneBeforeSendsNothing() = runBlocking {
        val sync = CompletableDeferred<Unit>()
        val running = async { coordinator.run(epoch) { sync.await() } }
        yield()
        val firstDraft = type("One")
        val first = async { save(firstDraft) }
        val secondDraft = type("Two")
        val second = async { save(secondDraft) }
        yield()
        sync.complete(Unit)
        running.await()
        assertEquals(2L, first.await())
        assertNull(second.await())
        assertEquals("The newest text, once", listOf("Two" to 1L), sent)
        assertNull(live())
    }

    @Test
    fun typingIsSavedTogetherAndLeavingWaitsForNothing() = runTest {
        val writes = mutableListOf<Pair<Long, Map<DraftKey, PageDraft>>>()
        val typed = DraftStore(coordinator, save = { _, _, drafts -> writes += currentTime to drafts }, launch = { block -> backgroundScope.launch { block() } })
        fun type(title: String, at: Long = epoch) = typed.edited("o", "u", at, key, PageDraft(title, NoteDocument.empty(), 1L, 1L))
        fun titles() = writes.map { (at, drafts) -> at to drafts[key]?.title }

        for (title in listOf("P", "Pl", "Pla")) {
            type(title)
            advanceTimeBy(80)
        }
        assertEquals("on the screen at once", "Pla", typed.current("o", "u", key)?.title)
        assertEquals(emptyList<Any>(), titles())
        advanceTimeBy(1_000)
        assertEquals(listOf(DraftStore.SAVE_EVERY_MS to "Pla"), titles())

        // Longer typing is saved again and again, not only once it stops.
        writes.clear()
        repeat(20) {
            type("Plan $it")
            advanceTimeBy(100)
        }
        assertTrue("${titles()}", writes.size >= 5)
        advanceTimeBy(1_000)

        writes.clear()
        val leftAt = currentTime
        type("Plan, last word")
        typed.saveNow()
        runCurrent()
        assertEquals(listOf(leftAt to "Plan, last word"), titles())
        advanceTimeBy(1_000)
        assertEquals("only once", 1, writes.size)

        // A sign-out and a new sign-in while the old write still waits: the new text is saved, the old isn't.
        writes.clear()
        type("Old")
        val afterWipe = coordinator.invalidateForWipe("o" to "u")
        typed.forget("o", "u")
        type("New", afterWipe)
        advanceTimeBy(1_000)
        assertEquals(listOf("New"), titles().map { it.second })
    }

    @Test
    fun aFailedWriteAndACancelledTimerLeaveNothingUnsaved() = runTest {
        val writes = mutableListOf<String?>()
        val timers = mutableListOf<Job>()
        var full = true
        val typed = DraftStore(
            coordinator,
            save = { _, _, drafts -> if (full) throw IOException("full") else writes += drafts[key]?.title },
            launch = { block -> backgroundScope.launch { block() }.also { timers += it } },
        )
        fun type(title: String) = typed.edited("o", "u", epoch, key, PageDraft(title, NoteDocument.empty(), 1L, 1L))

        type("One")
        advanceTimeBy(1_000)
        assertTrue(typed.persistenceError.value != null)
        full = false
        typed.saveNow()
        runCurrent()
        assertEquals("leaving the app tries again", listOf("One"), writes)
        assertNull(typed.persistenceError.value)

        type("Two")
        timers.last().cancel()
        type("Three")
        advanceTimeBy(1_000)
        assertEquals("a timer runs again", listOf("One", "Three"), writes)

        // After a wipe a failed write leaves nothing to try again.
        full = true
        type("Four")
        typed.saveNow()
        coordinator.invalidateForWipe("o" to "u")
        typed.forget("o", "u")
        full = false
        runCurrent()
        typed.saveNow()
        advanceTimeBy(1_000)
        assertEquals(listOf("One", "Three"), writes)
    }

    @Test
    fun anUntouchedPageIsStillSaved() = runBlocking {
        assertEquals(2L, save(null))
        assertEquals(listOf("Old" to 1L), sent)
    }
}
