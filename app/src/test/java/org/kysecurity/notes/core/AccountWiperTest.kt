package org.kysecurity.notes.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException

class AccountWiperTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val hosted = WipeTarget("https://a.example.test", "usr-a", "dev-a", hosted = true)
    private val ordinary = WipeTarget("https://b.example.test", "usr-b", "dev-b", hosted = false)
    private val journal by lazy { File(tmp.root, "wipes.json") }

    @Test
    fun failedWipeSurvivesARestartAndIsForgottenOnlyOnceItSucceeds() {
        val first = AccountWiper(journal) { false }
        first.record(hosted)
        assertFalse(first.finish { true })

        val erased = mutableListOf<WipeTarget>()
        val restarted = AccountWiper(journal) { erased += it; true }
        assertTrue(restarted.covers("https://a.example.test", "usr-a", "dev-a"))
        assertFalse("a newer sign-in of the same account is not covered", restarted.covers("https://a.example.test", "usr-a", "dev-new"))
        assertFalse("the cached subkey is part of the wipe", restarted.finish { false })
        assertTrue(restarted.finish { true })
        assertEquals(listOf(hosted, hosted), erased)
        assertFalse(restarted.covers("https://a.example.test", "usr-a", "dev-a"))
        assertTrue(restarted.finish { error("nothing left to erase") })
    }

    @Test
    fun oneFinishedWipeDoesNotForgetAnotherAndOrdinaryOnesLeaveTheSubkeyAlone() {
        val stuck = mutableSetOf(hosted)
        val wiper = AccountWiper(journal) { it !in stuck }
        wiper.record(ordinary)
        assertTrue(wiper.finish { error("an ordinary account has no subkey") })
        wiper.record(ordinary)
        wiper.record(hosted)
        assertFalse(wiper.finish { true })
        assertFalse(wiper.covers(ordinary.origin, ordinary.userId, ordinary.deviceId))
        assertTrue(wiper.covers(hosted.origin, hosted.userId, hosted.deviceId))
    }

    @Test
    fun aWipeThatCannotBeRecordedThrows() {
        val blocked = File(tmp.newFile("not-a-directory"), "wipes.json")
        assertThrows(IOException::class.java) { AccountWiper(blocked) { true }.record(hosted) }
    }

    @Test
    fun anUnreadableListIsNeverTreatedAsEmpty() {
        journal.writeText("not json")
        val wiper = AccountWiper(journal) { true }
        assertFalse(wiper.finish { true })
        assertTrue(wiper.covers("https://a.example.test", "usr-a", "dev-a"))
    }

    @Test
    fun onlyADamagedListCountsAsUnreadable() {
        val wiper = AccountWiper(journal) { true }
        assertFalse(wiper.unreadable)
        journal.mkdir()
        assertFalse("a read error may pass", wiper.unreadable)
        journal.delete()
        journal.writeText("not json")
        assertTrue(wiper.unreadable)
    }

    @Test
    fun aDirectorySyncErrorMeansNotRecordedAndTheWipeNeverRunsLater() {
        AccountWiper(journal) { true }.record(ordinary)
        var faults = 1
        val failing = AccountWiper(journal, syncDir = { if (faults-- > 0) throw IOException("Input/output error") }) { true }
        assertThrows(IOException::class.java) { failing.record(hosted) }

        val erased = mutableListOf<WipeTarget>()
        assertTrue(AccountWiper(journal) { erased += it; true }.finish { true })
        assertEquals("only the wipe that was recorded", listOf(ordinary), erased)
    }

    @Test
    fun aWipeThatCannotBeTakenBackStandsButDeletesNothingUntilItIsOnDisk() {
        var broken = true
        val erased = mutableListOf<WipeTarget>()
        val wiper = AccountWiper(journal, syncDir = { if (broken) throw IOException("Input/output error") }) { erased += it; true }
        wiper.record(ordinary)
        assertTrue(wiper.covers(ordinary.origin, ordinary.userId, ordinary.deviceId))
        assertFalse("reported as unfinished", wiper.finish { true })
        assertTrue(erased.isEmpty())

        broken = false
        assertTrue(wiper.finish { true })
        assertEquals(listOf(ordinary), erased)
    }

    @Test
    fun aWipeIsForgottenOnlyAfterTheDirectoriesItTouchedAreSynced() {
        val dirs = listOf(tmp.newFolder("sessions"), tmp.newFolder("cache"))
        val synced = mutableListOf<File>()
        var broken: File? = null
        val wiper = AccountWiper(
            journal,
            touched = dirs + File(tmp.root, "never-made"),
            syncDir = { if (it == broken) throw IOException("Input/output error") else synced += it },
        ) { synced.clear(); true }
        for (dir in dirs) {
            broken = null
            wiper.record(ordinary)
            broken = dir
            assertFalse(wiper.finish { true })
            assertTrue(wiper.covers(ordinary.origin, ordinary.userId, ordinary.deviceId))
        }
        broken = null
        assertTrue(wiper.finish { true })
        assertEquals("the list changes last", dirs + tmp.root, synced)
    }

    @Test
    fun aFileSystemWithoutDirectorySyncStillRecords() {
        for (message in listOf("Invalid argument", "Operation not supported")) {
            val wiper = AccountWiper(journal, syncDir = { throw IOException(message) }) { true }
            wiper.record(hosted)
            assertTrue(wiper.covers(hosted.origin, hosted.userId, hosted.deviceId))
        }
    }
}
