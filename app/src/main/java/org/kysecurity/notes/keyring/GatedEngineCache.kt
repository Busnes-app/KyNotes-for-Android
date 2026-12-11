package org.kysecurity.notes.keyring

import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Gated cache for ordinary (non-keyring) handles. Every build and lookup checks [allowed] under
 * the cache's own lock, the same lock [clear] and [closeForKeyring] take, so a session that flips
 * to keyring while a build is waiting can never publish a fresh ordinary handle.
 */
class GatedEngineCache<E : Any>(private val close: (E) -> Unit) {
    private val lock = ReentrantLock()

    @Volatile
    private var entry: Pair<String, E>? = null

    fun current(): E? = entry?.second

    fun peek(key: String): E? = entry?.takeIf { it.first == key }?.second

    fun getOrBuild(key: String, allowed: () -> Boolean, build: () -> E): E = lock.withLock {
        check(allowed()) { "This session may not open an ordinary engine." }
        entry?.let { (k, e) ->
            if (k == key) return e
            entry = null
            close(e)
        }
        build().also { entry = key to it }
    }

    fun <R> withLive(key: String, allowed: () -> Boolean, block: (E) -> R): R? = lock.withLock {
        if (!allowed()) return null
        entry?.takeIf { it.first == key }?.second?.let(block)
    }

    fun clear() = lock.withLock {
        val old = entry?.second
        entry = null
        old?.let(close)
    }

    fun closeForKeyring(markKeyring: () -> Unit, wipe: () -> Unit) = lock.withLock {
        val old = entry?.second
        entry = null
        markKeyring()
        old?.let(close)
        wipe()
    }
}
