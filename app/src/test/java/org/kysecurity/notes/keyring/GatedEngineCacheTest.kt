package org.kysecurity.notes.keyring

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

class GatedEngineCacheTest {
    private class Engine(val id: Int) {
        var attached: String? = null
    }

    @Test
    fun aBuildWaitingOnTheLockFailsWhenTheOriginFlipsToKeyring() {
        val ordinaryAllowed = AtomicBoolean(true)
        val builds = AtomicInteger(0)
        val cache = GatedEngineCache<Engine> {}
        cache.getOrBuild("k-other", { true }) { Engine(builds.incrementAndGet()) }

        val holding = CountDownLatch(1)
        val release = CountDownLatch(1)
        val holder = thread {
            cache.withLive("k-other", { true }) {
                holding.countDown()
                release.await(5, TimeUnit.SECONDS)
            }
        }
        assertTrue(holding.await(5, TimeUnit.SECONDS))

        val result = AtomicReference<Result<Engine>>()
        val builder = thread {
            result.set(runCatching { cache.getOrBuild("k-session", { ordinaryAllowed.get() }) { Engine(builds.incrementAndGet()) } })
        }
        Thread.sleep(100)
        assertTrue(builder.isAlive)

        ordinaryAllowed.set(false)
        val clearer = thread { cache.clear() }
        release.countDown()
        holder.join(5_000)
        builder.join(5_000)
        clearer.join(5_000)

        assertTrue(result.get().isFailure)
        assertEquals(1, builds.get())
        assertNull(cache.peek("k-session"))
    }

    @Test
    fun aFlipDuringABuildWaitsForItThenClosesAndWipesWhatItPersisted() {
        val keyring = AtomicBoolean(false)
        val persisted = java.util.Collections.synchronizedList(mutableListOf<String>())
        val closed = java.util.Collections.synchronizedList(mutableListOf<Int>())
        val events = java.util.Collections.synchronizedList(mutableListOf<String>())
        val cache = GatedEngineCache<Engine> { closed += it.id }

        val midBuild = CountDownLatch(1)
        val finishBuild = CountDownLatch(1)
        val builder = thread {
            runCatching {
                cache.getOrBuild("k", { !keyring.get() }) {
                    persisted += "identity-vault"
                    midBuild.countDown()
                    finishBuild.await(5, TimeUnit.SECONDS)
                    persisted += "note-cache"
                    Engine(1)
                }
            }
        }
        assertTrue(midBuild.await(5, TimeUnit.SECONDS))

        val flipper = thread {
            cache.closeForKeyring({ keyring.set(true) }) {
                persisted.clear()
                events += "wiped"
            }
            events += "keyring-session-started"
        }
        Thread.sleep(100)
        assertTrue(flipper.isAlive)
        assertTrue(events.isEmpty())

        finishBuild.countDown()
        builder.join(5_000)
        flipper.join(5_000)

        assertEquals(listOf(1), closed)
        assertNull(cache.current())
        assertTrue(persisted.isEmpty())
        assertEquals(listOf("wiped", "keyring-session-started"), events)
        assertTrue(runCatching { cache.getOrBuild("k", { !keyring.get() }) { Engine(2) } }.isFailure)
    }

    @Test
    fun aFailedReplacementBuildLeavesNoClosedEngineBehind() {
        val closed = mutableListOf<Int>()
        val cache = GatedEngineCache<Engine> { closed += it.id }
        cache.getOrBuild("a", { true }) { Engine(1) }

        assertTrue(runCatching { cache.getOrBuild("b", { true }) { error("keystore unavailable") } }.isFailure)

        assertEquals(listOf(1), closed)
        assertNull(cache.current())
        assertNull(cache.peek("a"))
        assertEquals(3, cache.getOrBuild("a", { true }) { Engine(3) }.id)
    }
}
