package org.kysecurity.notes.core

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** Back, reopen, edit and Back again while the first save is still on its way. */
class SaveInTurnTest {
    private val coordinator = WorkspaceCoordinator()
    private val epoch = coordinator.currentEpoch()
    private val store = DraftStore(coordinator, save = { _, _, _ -> }, launch = {})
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
    fun anUntouchedPageIsStillSaved() = runBlocking {
        assertEquals(2L, save(null))
        assertEquals(listOf("Old" to 1L), sent)
    }
}
