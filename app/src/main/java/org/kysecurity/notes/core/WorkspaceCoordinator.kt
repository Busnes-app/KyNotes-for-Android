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
    private val cleanupScope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
) {
    private val mutex = Mutex()
    private val epoch = AtomicLong(0L)
    private val pendingClearEpoch = AtomicLong(0L)
    private var clearedEpoch: Long = 0L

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
     * Invalidates all outstanding workspace operations immediately and schedules serialized
     * cache clearing after any currently executing critical section completes.
     */
    fun invalidateAndClear(): Long {
        val next = epoch.incrementAndGet()
        pendingClearEpoch.accumulateAndGet(next, ::maxOf)
        cleanupScope.launch {
            drainPendingClear()
        }
        return next
    }

    /**
     * Suspends until any scheduled sign-out clear has completed under the workspace mutex.
     */
    suspend fun drainPendingClear() {
        mutex.withLock {
            drainClearLocked()
        }
    }

    private fun drainClearLocked() {
        val target = pendingClearEpoch.get()
        if (clearedEpoch < target) {
            clearCache()
            clearedEpoch = target
        }
    }
}
