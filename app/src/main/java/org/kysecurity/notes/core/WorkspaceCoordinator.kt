package org.kysecurity.notes.core

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.concurrent.ConcurrentHashMap

/**
 * Serializes workspace cache/engine transactions and fences them against pauses and wipes.
 *
 * Writes to the local stores go through [writeIfCurrent] and [writeDrafts], which share one lock
 * with [invalidate] and [invalidateForWipe]. Once either returns, no write it fences off can land,
 * so a wipe may delete the files at once, even while a slow sync is still in flight.
 */
class WorkspaceCoordinator {
    private val mutex = Mutex()
    private val draftMutex = Mutex()
    private val writes = Any()

    @Volatile
    private var epoch = 0L

    /** The epoch each account's last wipe began in. */
    private val wiped = ConcurrentHashMap<Pair<String, String>, Long>()

    fun currentEpoch(): Long = epoch

    fun isCurrent(expectedEpoch: Long): Boolean = epoch == expectedEpoch

    /**
     * Runs [block] serialized against other workspace operations. Returns `null` without executing
     * [block] (or discards its result) when [expectedEpoch] no longer matches [currentEpoch].
     */
    suspend fun <T> run(
        expectedEpoch: Long,
        block: suspend (isStillCurrent: () -> Boolean) -> T,
    ): T? = mutex.withLock { runCurrent(expectedEpoch, block) }

    /** [run] on an independent mutex, so a slow network sync never delays draft loading. */
    suspend fun <T> runDraft(
        expectedEpoch: Long,
        block: suspend (isStillCurrent: () -> Boolean) -> T,
    ): T? = draftMutex.withLock { runCurrent(expectedEpoch, block) }

    private suspend fun <T> runCurrent(expectedEpoch: Long, block: suspend (() -> Boolean) -> T): T? {
        if (!isCurrent(expectedEpoch)) return null
        val result = block { isCurrent(expectedEpoch) }
        return if (isCurrent(expectedEpoch)) result else null
    }

    /** Writes the workspace cache or trust pins unless the session ended or paused since [expectedEpoch]. */
    fun writeIfCurrent(expectedEpoch: Long, write: () -> Unit): Boolean = synchronized(writes) {
        isCurrent(expectedEpoch).also { if (it) write() }
    }

    /** False once a wipe of [account], an `(origin, userId)`, began after [expectedEpoch]. */
    fun keepsDrafts(expectedEpoch: Long, account: Pair<String, String>): Boolean = expectedEpoch >= (wiped[account] ?: 0L)

    /** Writes [account]'s unsent drafts while [keepsDrafts]: a pause or an account switch must not lose the last edit. */
    fun writeDrafts(expectedEpoch: Long, account: Pair<String, String>, write: () -> Unit): Boolean = synchronized(writes) {
        keepsDrafts(expectedEpoch, account).also { if (it) write() }
    }

    /** Ends all outstanding workspace operations; local caches and drafts stay. */
    fun invalidate(): Long = synchronized(writes) { ++epoch }

    /** [invalidate], and drops [account]'s draft writes still on their way too. Call before deleting the files. */
    fun invalidateForWipe(account: Pair<String, String>): Long =
        synchronized(writes) { (++epoch).also { wiped[account] = it } }
}
