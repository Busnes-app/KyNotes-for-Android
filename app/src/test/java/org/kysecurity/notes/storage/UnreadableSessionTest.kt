package org.kysecurity.notes.storage

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.test.StandardTestDispatcher
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.kysecurity.notes.SignInController
import org.kysecurity.notes.core.AccountWiper
import org.kysecurity.notes.core.AuthApi
import org.kysecurity.notes.core.PairUri
import org.kysecurity.notes.core.TrustState
import org.kysecurity.notes.core.WipeTarget
import org.kysecurity.notes.core.deleteFully
import org.kysecurity.notes.core.keyring.lifecycle.Fx
import org.kysecurity.notes.core.keyring.lifecycle.KeyringLifecycle
import org.kysecurity.notes.keyring.toStoredAccount
import java.io.File
import java.security.ProviderException

/** A saved session the phone can't open, for a moment or for good: nothing may take its place or delete its data unasked. */
class UnreadableSessionTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val seal = TestSeal()
    private var keyFails: Exception? = null
    private var stuck = false
    private var reopened = 0
    private val file by lazy { File(tmp.root, "kynotes_session.sealed") }
    private val drafts by lazy { File(tmp.root, "drafts") }
    private val lists by lazy { tmp.newFolder("lists") }
    private val sessions by lazy {
        SessionStore(file, seal::seal, { b, aad -> keyFails?.let { throw it } ?: seal.open(b, aad) }, File(tmp.root, "shut"))
    }
    private val alice = Fx.session("tok-a", userId = "alice")
    private val api = AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true)

    private fun wiper() = AccountWiper(File(lists, "pending_wipes.json")) {
        assertEquals(WipeTarget.EVERYTHING, it)
        !stuck && sessions.clear() && deleteFully(drafts)
    }

    private fun removesEverything(wiper: AccountWiper) = wiper.recorded?.contains(WipeTarget.EVERYTHING) == true

    /** One start of the app; [loaded] is what its only read of the session gave. */
    private fun controller(
        wiper: AccountWiper = wiper(),
        io: CoroutineDispatcher = Dispatchers.Unconfined,
        loaded: StoredAccount? = sessions.load(),
        usable: (StoredAccount) -> StoredAccount? = { it },
    ) = SignInController(
        authApi = api,
        loadSession = { loaded?.takeUnless { wiper.covers(it.origin, it.userId, it.deviceId) }?.let(usable) },
        saveSession = sessions::save,
        clearSession = { sessions.clear() },
        finishWipes = { wiper.finish { true } },
        wipesUnreadable = { wiper.unreadable },
        startedUnreadable = loaded == null && sessions.exists && !removesEverything(wiper),
        savedUnreadable = { sessions.unreadable && !removesEverything(wiper) },
        savedLostForGood = { sessions.lostForGood },
        recordRemoveAll = { wiper.record(WipeTarget.EVERYTHING) },
        reopen = { reopened++ },
        scope = CoroutineScope(SupervisorJob() + io),
        ioDispatcher = io,
    )

    private fun saveAlice() {
        sessions.save(alice.toStoredAccount())
        drafts.writeText("not sent yet")
    }

    private fun assertKept() {
        assertTrue(file.exists())
        assertEquals("not sent yet", drafts.readText())
    }

    @Test
    fun nobodyCanSignInOverASessionThatCannotBeOpened() {
        saveAlice()
        for (failure in listOf(ProviderException("Keystore is busy"), KeystoreKeyMissingException())) {
            keyFails = failure
            val c = controller()
            assertTrue(c.unreadable.value)
            assertEquals("$failure", failure is KeystoreKeyMissingException, c.savedKeyLost.value)
            c.pairDevice(PairUri(origin = "http://127.0.0.1:1", token = "tok", pin = null))
            assertEquals(SignInController.SAVED_UNREADABLE, c.error.value)
            c.signInWithPassword("http://127.0.0.1:1", "bob", "correct horse".toCharArray())
            assertEquals(SignInController.SAVED_UNREADABLE, c.error.value)
            val refused = assertThrows(IllegalStateException::class.java) { c.saveHostedSignIn(alice) { error("saved") } }
            assertEquals(SignInController.SAVED_UNREADABLE, refused.message)
            c.retryUnreadable()
            assertEquals(SignInController.STILL_UNREADABLE, c.error.value)
            assertTrue(c.unreadable.value)
            assertKept()
        }
        assertEquals(0, reopened)
    }

    @Test
    fun aKeyThatWorksAgainLetsNobodyElseInBeforeTheSessionIsOpened() {
        saveAlice()
        val before = file.readBytes()
        val bob = alice.copy(token = "tok-b", profile = alice.profile.copy(id = "bob"), account = alice.account!!.copy(subject = "bob"))

        // It works again after the start, or already right after the first read.
        keyFails = ProviderException("Keystore is busy")
        val later = controller()
        val firstRead = sessions.load()
        keyFails = null
        for (c in listOf(later, controller(loaded = firstRead))) {
            assertTrue(c.unreadable.value)
            assertFalse(c.savedKeyLost.value)
            for (next in listOf(bob, alice)) {
                val refused = assertThrows(IllegalStateException::class.java) {
                    c.saveHostedSignIn(next) { sessions.save(next.toStoredAccount()) }
                }
                assertEquals(SignInController.SAVED_UNREADABLE, refused.message)
            }
            c.pairDevice(PairUri(origin = "http://127.0.0.1:1", token = "tok", pin = null))
            assertEquals(SignInController.SAVED_UNREADABLE, c.error.value)
            c.signInWithPassword("http://127.0.0.1:1", "bob", "correct horse".toCharArray())
            assertEquals(SignInController.SAVED_UNREADABLE, c.error.value)
            assertTrue(c.unreadable.value)
            assertArrayEquals(before, file.readBytes())
            assertKept()
        }
        assertEquals(0, reopened)
        later.retryUnreadable()
        assertEquals(1, reopened)
        assertEquals("alice", controller().account.value?.userId)
    }

    @Test
    fun aSessionThatWasReadButIsNotForThisBuildIsNotCalledUnreadable() {
        saveAlice()
        val c = controller(usable = { null })
        assertNull(c.account.value)
        assertFalse(c.unreadable.value)
    }

    @Test
    fun whetherTheKeyIsLostIsLookedUpInTheBackgroundAndAgainOnEachTry() {
        saveAlice()
        keyFails = KeystoreKeyMissingException()
        val io = StandardTestDispatcher()
        val c = controller(io = io)
        assertTrue(c.unreadable.value)
        assertFalse("not looked up by whoever made the controller", c.savedKeyLost.value)
        io.scheduler.runCurrent()
        assertTrue(c.savedKeyLost.value)

        keyFails = ProviderException("Keystore is busy")
        c.retryUnreadable()
        assertTrue(c.savedKeyLost.value)
        io.scheduler.runCurrent()
        assertFalse(c.savedKeyLost.value)
        assertTrue(c.unreadable.value)
    }

    @Test
    fun aSessionThatOpensAgainIsUsedAndNeverRemoved() {
        saveAlice()
        for (press in listOf(SignInController::retryUnreadable, SignInController::removeUnreadable)) {
            keyFails = ProviderException("Keystore is busy")
            val c = controller()
            keyFails = null
            press(c)
            assertFalse(c.unreadable.value)
            assertNull(c.error.value)
            assertEquals(emptyList<WipeTarget>(), wiper().recorded)
            assertKept()
        }
        assertEquals(2, reopened)
        assertEquals("alice", controller().account.value?.userId)
        assertFalse(controller().unreadable.value)
    }

    @Test
    fun aRemovalIsRecordedFirstAndASignInWaitsForIt() {
        saveAlice()
        keyFails = ProviderException("Keystore is busy")
        val c = controller()
        assertTrue(File(lists, "pending_wipes.json.tmp").mkdirs() && File(lists, "pending_wipes.json.tmp/x").createNewFile())
        c.removeUnreadable()
        assertEquals("what can't be recorded deletes nothing", SignInController.REMOVE_NOT_SAVED, c.error.value)
        assertTrue(c.unreadable.value)
        assertKept()
        File(lists, "pending_wipes.json.tmp").deleteRecursively()

        stuck = true
        c.removeUnreadable()
        assertFalse("it was asked for, so there is nothing to choose any more", c.unreadable.value)
        val waits = assertThrows(IllegalStateException::class.java) { c.saveHostedSignIn(alice) { error("saved") } }
        assertEquals(KeyringLifecycle.WIPE_UNFINISHED, waits.message)

        // After a restart it goes on, even if the session opens again by then.
        keyFails = null
        val next = controller()
        assertNull("its session never comes back", next.account.value)
        assertFalse(next.unreadable.value)
        stuck = false
        var saved = false
        next.saveHostedSignIn(alice) { saved = true }
        assertTrue(saved)
        assertFalse(file.exists())
        assertFalse(drafts.exists())
        assertEquals(emptyList<WipeTarget>(), wiper().recorded)
    }

    @Test
    fun onlyTheHostedAccountItselfRenewsItsSession() {
        saveAlice()
        val c = controller()
        fun refusal(next: org.kysecurity.notes.core.keyring.lifecycle.HostedSession, by: SignInController = c) =
            assertThrows(IllegalStateException::class.java) { by.saveHostedSignIn(next) { error("saved") } }.message
        val bob = alice.copy(token = "tok-b", profile = alice.profile.copy(id = "bob"), account = alice.account!!.copy(subject = "bob"))
        assertEquals(KeyringLifecycle.ANOTHER_ACCOUNT, refusal(bob))
        assertEquals(KeyringLifecycle.ANOTHER_ACCOUNT, refusal(alice.copy(origin = "https://other.example.test")))
        assertEquals(KeyringLifecycle.ANOTHER_ACCOUNT, refusal(alice.copy(account = alice.account.copy(orgId = "other"))))
        var saved = false
        c.saveHostedSignIn(alice.copy(token = "tok-2")) { saved = true }
        assertTrue(saved)

        // Only adopted, not signed in: its user is all that is known.
        sessions.save(alice.copy(account = null).toStoredAccount())
        val adopted = controller()
        assertEquals(KeyringLifecycle.ANOTHER_ACCOUNT, refusal(bob, adopted))
        saved = false
        adopted.saveHostedSignIn(alice) { saved = true }
        assertTrue(saved)

        // Without any name it is nobody's to renew, not even when the other side has none either.
        for (account in listOf(null, alice.account.copy(subject = ""))) {
            sessions.save(alice.copy(profile = alice.profile.copy(id = ""), account = account).toStoredAccount())
            val before = file.readBytes()
            val unnamed = controller()
            for (next in listOf(alice, bob, alice.copy(profile = alice.profile.copy(id = "")), alice.copy(account = account))) {
                assertEquals(KeyringLifecycle.ANOTHER_ACCOUNT, refusal(next, unnamed))
            }
            assertArrayEquals(before, file.readBytes())
        }
    }

    @Test
    fun aRemovalLeavesNothingOfAnyAccount() {
        val dir = tmp.newFolder("cache")
        val cache = EncryptedNoteCache(dir, File(tmp.root, "legacy").apply { writeText("x") }, seal::seal, seal::open)
        for (user in listOf("alice", "bob")) cache.save("https://notes.example.test", user, CachedWorkspace(emptyList(), TrustState(), emptyList()))
        File(dir, "cache_x.sealed.tmp").writeText("x")
        assertTrue(cache.clearAll())
        assertEquals(0, dir.list()!!.size)
        assertFalse(File(tmp.root, "legacy").exists())
        val identity = File(tmp.root, "identity").apply { writeText("damaged") }
        assertTrue(IdentityVault(identity, seal::seal, seal::open).clearAll())
        assertFalse(identity.exists())
    }
}
