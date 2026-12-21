package org.kysecurity.notes.core

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.concurrent.atomic.AtomicLong

/**
 * Serializes workspace cache/engine transactions and fences them against sign-out.
 *
 * When [invalidateAndClear] runs on sign-out, the session epoch advances immediately so any
 * already-running blocking operation skips persisting back to the disposable cache, and the
 * pending clear executes under the same mutex after any in-flight critical section finishes
 * and before any subsequent session reads or writes the cache.
 */
class WorkspaceCoordinator(
    private val clearCache: () -> Unit,
    private val clearDrafts: () -> Unit = clearCache,
    private val cleanupScope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
) {
    private val mutex = Mutex()
    private val draftMutex = Mutex()
    private val epoch = AtomicLong(0L)
    private val pendingClearEpoch = AtomicLong(0L)
    private var clearedEpoch: Long = 0L
    private var clearedDraftEpoch: Long = 0L

    fun currentEpoch(): Long = epoch.get()

    fun isCurrent(expectedEpoch: Long): Boolean = epoch.get() == expectedEpoch

    /**
     * Runs [block] serialized against other workspace operations and sign-out clears.
     * Returns `null` without executing [block] (or discards its result after clearing the cache)
     * when [expectedEpoch] no longer matches [currentEpoch].
     */
    suspend fun <T> run(
        expectedEpoch: Long,
        block: suspend (isStillCurrent: () -> Boolean) -> T,
    ): T? = mutex.withLock {
        drainClearLocked()
        if (epoch.get() != expectedEpoch) return@withLock null
        try {
            val result = block { epoch.get() == expectedEpoch }
            if (epoch.get() != expectedEpoch) null else result
        } finally {
            drainClearLocked()
        }
    }

    /**
     * Runs local draft persistence on an independent mutex so slow network sync/save operations
     * never delay draft durability, while still fencing against sign-out clears.
     */
    suspend fun <T> runDraft(
        expectedEpoch: Long,
        block: suspend (isStillCurrent: () -> Boolean) -> T,
    ): T? = draftMutex.withLock {
        drainDraftClearLocked()
        if (epoch.get() != expectedEpoch) return@withLock null
        try {
            val result = block { epoch.get() == expectedEpoch }
            if (epoch.get() != expectedEpoch) null else result
        } finally {
            drainDraftClearLocked()
        }
    }

    /**
     * Invalidates all outstanding workspace operations immediately without wiping local caches
     * or offline drafts (used when a hosted session leaves Ready on Tier 2/3 or D1 policy change).
     */
    fun invalidate(): Long = epoch.incrementAndGet()

    /**
     * Invalidates all outstanding workspace operations immediately and schedules serialized
     * cache and draft clearing after any currently executing critical sections complete.
     */
    fun invalidateAndClear(): Long {
        val next = epoch.incrementAndGet()
        pendingClearEpoch.accumulateAndGet(next, ::maxOf)
        cleanupScope.launch {
            drainPendingDraftClear()
        }
        cleanupScope.launch {
            drainPendingClear()
        }
        return next
    }

    /**
     * Suspends until any scheduled sign-out clear has completed under both mutexes.
     */
    suspend fun drainPendingClear() {
        draftMutex.withLock {
            drainDraftClearLocked()
        }
        mutex.withLock {
            drainClearLocked()
        }
    }

    private suspend fun drainPendingDraftClear() {
        draftMutex.withLock {
            drainDraftClearLocked()
        }
    }

    private fun drainClearLocked() {
        val target = pendingClearEpoch.get()
        if (clearedEpoch < target) {
            clearCache()
            clearedEpoch = target
        }
    }

    private fun drainDraftClearLocked() {
        val target = pendingClearEpoch.get()
        if (clearedDraftEpoch < target) {
            clearDrafts()
            clearedDraftEpoch = target
        }
    }
}
