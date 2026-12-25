package org.kysecurity.notes.core

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Unsent drafts in memory, one set per account, each saved to its own account's file.
 *
 * A callback from a screen that is going away may arrive late. After a pause or an account switch
 * it still counts: it changes and saves only its own account's drafts. After that account's wipe
 * it is dropped, in memory as on disk.
 */
class DraftStore(
    private val coordinator: WorkspaceCoordinator,
    private val save: (origin: String, userId: String, drafts: Map<DraftKey, PageDraft>) -> Unit,
    private val launch: (suspend () -> Unit) -> Job,
) {
    private val memory = Any()

    /** The accounts whose typing is not on disk yet, each with the epoch of its newest edit. Guarded by [memory]. */
    private val unsaved = HashMap<Pair<String, String>, Long>()

    /** Who waits to save an account's typing. One that was cancelled no longer counts. Guarded by [memory]. */
    private val timers = HashMap<Pair<String, String>, Job>()
    private val _drafts = MutableStateFlow<Map<Pair<String, String>, Map<DraftKey, PageDraft>>>(emptyMap())
    val drafts: StateFlow<Map<Pair<String, String>, Map<DraftKey, PageDraft>>> = _drafts.asStateFlow()

    private val _persistenceError = MutableStateFlow<String?>(null)
    val persistenceError: StateFlow<String?> = _persistenceError.asStateFlow()

    fun current(origin: String, userId: String, key: DraftKey): PageDraft? = _drafts.value[origin to userId]?.get(key)

    fun restore(origin: String, userId: String, epoch: Long, persisted: Map<DraftKey, PageDraft>) {
        if (persisted.isEmpty()) return
        change(origin to userId, epoch) { PageDrafts.mergePreservingExisting(it.orEmpty(), persisted) }
    }

    /** Typing: whatever comes within [SAVE_EVERY_MS] is saved in one write. [saveNow] doesn't wait for it. */
    fun edited(origin: String, userId: String, epoch: Long, key: DraftKey, draft: PageDraft) {
        val scope = origin to userId
        change(scope, epoch) { it.orEmpty() + (key to draft) }
        if (origin == DemoNotes.DEMO_ORIGIN) return
        synchronized(memory) {
            markUnsaved(scope, epoch)
            if (timers[scope]?.isActive == true) return
            timers[scope] = launch {
                delay(SAVE_EVERY_MS)
                synchronized(memory) { timers.remove(scope) } // whatever is typed from here on needs the next one
                saveTyped(scope)
            }
        }
    }

    /** Call with [memory] held. */
    private fun markUnsaved(scope: Pair<String, String>, epoch: Long) {
        unsaved[scope] = maxOf(epoch, unsaved[scope] ?: epoch)
    }

    /** Saves what was typed last without waiting. Call when the app leaves the screen: it may not come back. */
    fun saveNow() = synchronized(memory) { unsaved.keys.toList() }.forEach { launch { saveTyped(it) } }

    private fun saveTyped(scope: Pair<String, String>) {
        val epoch = synchronized(memory) { unsaved.remove(scope) } ?: return
        write(scope, epoch)
    }

    fun saved(origin: String, userId: String, epoch: Long, key: DraftKey, submitted: PageDraft?, savedVersion: Long?) =
        changeAndSave(origin to userId, epoch) { cur -> cur?.let { PageDrafts.afterSave(it, key, submitted, savedVersion) } }

    fun deleted(origin: String, userId: String, epoch: Long, key: DraftKey) =
        changeAndSave(origin to userId, epoch) { cur -> cur?.let { PageDrafts.afterDelete(it, key) } }

    fun flushed(origin: String, userId: String, epoch: Long, versions: Map<DraftKey, Long>) {
        if (versions.isEmpty()) return
        changeAndSave(origin to userId, epoch) { cur -> cur?.let { PageDrafts.afterFlushed(it, versions) } }
    }

    /** Drops one account's drafts from memory. For a wipe, call [WorkspaceCoordinator.invalidateForWipe] first. */
    fun forget(origin: String, userId: String): Unit = synchronized(memory) {
        val scope = origin to userId
        _drafts.value -= scope
        unsaved.remove(scope)
        timers.remove(scope)?.cancel()
        _persistenceError.value = null
    }

    private fun changeAndSave(
        scope: Pair<String, String>,
        epoch: Long,
        next: (Map<DraftKey, PageDraft>?) -> Map<DraftKey, PageDraft>?,
    ) {
        change(scope, epoch, next)
        if (scope.first == DemoNotes.DEMO_ORIGIN) return
        launch { write(scope, epoch) }
    }

    private fun write(scope: Pair<String, String>, epoch: Long) {
        try {
            coordinator.writeDrafts(epoch, scope) {
                val now = _drafts.value[scope] ?: return@writeDrafts
                save(scope.first, scope.second, now)
                _persistenceError.value = null
            }
        } catch (e: Exception) {
            // Still only in memory: leaving the app or the next typing tries again.
            synchronized(memory) { if (coordinator.keepsDrafts(epoch, scope)) markUnsaved(scope, epoch) }
            if (e is CancellationException) throw e
            if (coordinator.isCurrent(epoch)) _persistenceError.value = "Draft kept in memory; could not save locally"
        }
    }

    /**
     * Runs on the main thread on every keystroke, so it never waits for a store write. [memory] makes
     * the check and the change one step, so a wipe's [forget] cannot fall between them.
     */
    private fun change(
        scope: Pair<String, String>,
        epoch: Long,
        next: (Map<DraftKey, PageDraft>?) -> Map<DraftKey, PageDraft>?,
    ) {
        synchronized(memory) {
            if (coordinator.keepsDrafts(epoch, scope)) next(_drafts.value[scope])?.let { _drafts.value += scope to it }
        }
    }

    companion object {
        const val SAVE_EVERY_MS = 250L
    }
}
