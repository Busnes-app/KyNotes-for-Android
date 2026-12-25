package org.kysecurity.notes

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.SupervisorJob
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.kysecurity.notes.core.AuthApi
import org.kysecurity.notes.core.AuthenticatedRejection
import org.kysecurity.notes.core.PairUri
import org.kysecurity.notes.core.keyring.lifecycle.KeyringLifecycle
import org.kysecurity.notes.core.keyring.lifecycle.SignOutNotSavedException
import org.kysecurity.notes.keyring.ServerMode
import org.kysecurity.notes.storage.AuthMode
import org.kysecurity.notes.storage.StoredAccount
import org.kysecurity.notes.ui.browserSignInPossible
import java.net.InetSocketAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.coroutines.CoroutineContext

class SignInControllerTest {
    private lateinit var server: HttpServer
    private lateinit var origin: String

    @Before
    fun start() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        origin = "http://127.0.0.1:${server.address.port}"
    }

    @After
    fun stop() {
        server.stop(0)
    }

    @Test
    fun pairingPersistsBeforeUpdatingUiAndSurvivesIndependentScope() {
        val persisted = AtomicReference<StoredAccount?>(null)
        val savedLatch = CountDownLatch(1)
        val responseStarted = CountDownLatch(1)
        val allowFinish = CountDownLatch(1)

        server.createContext("/api/v1/devices/register") { ex ->
            responseStarted.countDown()
            allowFinish.await(5, TimeUnit.SECONDS)
            val body = """{"deviceId":"dev_0123456789abcdefghjkmnpqrs","deviceSecret":"sec_xyz","fingerprint":"fp-1"}""".toByteArray()
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()

        val api = AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true)
        val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val controller = SignInController(
            authApi = api,
            loadSession = { persisted.get() },
            saveSession = { acct ->
                // UI state must still be null while saveSession runs (persist-before-publish invariant).
                persisted.set(acct)
                savedLatch.countDown()
            },
            clearSession = { persisted.set(null) },
            ioDispatcher = Dispatchers.IO,
            scope = appScope,
        )

        val tok = "eyJzdWIiOiJ1c3JfMDEyMyIsImV4cCI6MTkwMDAwMDAwMH0.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        controller.markBrowserSsoOpened()
        assertTrue(controller.awaitingSsoPair.value)
        controller.pairDevice(PairUri(origin = origin, token = tok, pin = null))
        assertTrue(responseStarted.await(5, TimeUnit.SECONDS))
        allowFinish.countDown()
        assertTrue(savedLatch.await(5, TimeUnit.SECONDS))

        // Wait briefly for account StateFlow update after saveSession completes.
        val deadline = System.currentTimeMillis() + 3000
        while (controller.account.value == null && System.currentTimeMillis() < deadline) {
            Thread.sleep(10)
        }
        val stored = persisted.get()
        assertNotNull(stored)
        assertEquals("dev_0123456789abcdefghjkmnpqrs", stored!!.deviceId)
        assertTrue(stored.devicePrivateKeyB64.isNotEmpty())
        assertEquals(stored, controller.account.value)
        assertTrue(!controller.awaitingSsoPair.value)
    }

    @Test
    fun restoredOrdinarySessionStaysUnclassifiedUntilServerCheckAndAdoptsKeyringOnFlip() {
        val restored = StoredAccount(
            origin = "https://notes.example.test",
            pin = null,
            authMode = AuthMode.SESSION,
            userId = "usr-1",
            username = "alice",
            role = "user",
            sessionCookie = "sess",
            csrfToken = "csrf",
            deviceId = "dev-1",
            deviceSecret = "",
            deviceFingerprint = "",
            devicePrivateKeyB64 = "",
            hostedKeyring = false,
            keyringClassified = true, // stale persisted flag must not bypass startup check
        )
        val checkStarted = CountDownLatch(1)
        val allowCheck = CountDownLatch(1)
        val adopted = AtomicReference<StoredAccount?>(null)
        val adoptedLatch = CountDownLatch(1)
        val api = AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true)
        val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

        val controller = SignInController(
            authApi = api,
            loadSession = { restored },
            saveSession = {},
            clearSession = {},
            hosted = object : HostedSessionOwner {
                override fun onRejection(rejection: AuthenticatedRejection) = Unit
                override fun signOut() = Unit
                override fun adopt(account: StoredAccount) {
                    adopted.set(account)
                    adoptedLatch.countDown()
                }
            },
            advertisesKeyring = { _, _ ->
                checkStarted.countDown()
                allowCheck.await(5, TimeUnit.SECONDS)
                ServerMode.KEYRING
            },
            ioDispatcher = Dispatchers.IO,
            scope = appScope,
        )

        assertTrue(checkStarted.await(5, TimeUnit.SECONDS))
        assertFalse("restored ordinary session must start unclassified", controller.account.value!!.keyringClassified)
        allowCheck.countDown()
        assertTrue(adoptedLatch.await(5, TimeUnit.SECONDS))
        assertTrue("server flip to keyring hands off to HostedSessionOwner", adopted.get()!!.hostedKeyring)
    }

    @Test
    fun deniedStagingOriginClosesRestoredSessionWithoutDeletingItAndBlocksPairingBeforeNetwork() {
        val hits = AtomicInteger(0)
        server.createContext("/api/v1/devices/register") { ex ->
            hits.incrementAndGet()
            val body = """{"deviceId":"d","deviceSecret":"s","fingerprint":"f"}""".toByteArray()
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()

        val cleared = AtomicInteger(0)
        val api = AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true)
        val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val controller = SignInController(
            authApi = api,
            loadSession = {
                StoredAccount(
                    origin = "https://notes.krotri.app",
                    pin = null,
                    authMode = AuthMode.SESSION,
                    userId = "usr-1",
                    username = "alice",
                    role = "user",
                    sessionCookie = "s",
                    csrfToken = "c",
                    deviceId = "",
                    deviceSecret = "",
                    deviceFingerprint = "",
                    devicePrivateKeyB64 = "",
                )
            },
            saveSession = {},
            clearSession = { cleared.incrementAndGet() },
            clearIdentity = { cleared.incrementAndGet() },
            advertisesKeyring = { _, _ -> ServerMode.DENIED },
            ioDispatcher = Dispatchers.IO,
            scope = appScope,
        )
        val deadline = System.currentTimeMillis() + 3000
        while (controller.account.value != null && System.currentTimeMillis() < deadline) {
            Thread.sleep(10)
        }
        assertNull(controller.account.value)
        assertEquals("a server answer never deletes the saved session or keys", 0, cleared.get())
        controller.clearError()

        val tok = "eyJzdWIiOiJ1c3JfMDEyMyIsImV4cCI6MTkwMDAwMDAwMH0.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        controller.pairDevice(PairUri(origin = origin, token = tok, pin = null))
        val errDeadline = System.currentTimeMillis() + 3000
        while (controller.error.value == null && System.currentTimeMillis() < errDeadline) {
            Thread.sleep(10)
        }
        assertNotNull(controller.error.value)
        assertEquals("denied origin must never be contacted", 0, hits.get())
    }

    @Test
    fun signOutDuringRestoredSessionCheckPreventsRestoringClearedSession() {
        val restored = StoredAccount(
            origin = "https://notes.selfhosted.test",
            pin = null,
            authMode = AuthMode.PAIRED_DEVICE,
            userId = "usr-1",
            username = "alice",
            role = "paired device",
            sessionCookie = "",
            csrfToken = "",
            deviceId = "dev-1",
            deviceSecret = "sec-1",
            deviceFingerprint = "fp-1",
            devicePrivateKeyB64 = "priv-1",
            hostedKeyring = false,
            keyringClassified = false,
        )
        val persisted = AtomicReference<StoredAccount?>(restored)
        val checkEntered = CountDownLatch(1)
        val allowCheckReturn = CountDownLatch(1)
        val saveCalls = AtomicInteger(0)
        val api = AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true)
        val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

        val controller = SignInController(
            authApi = api,
            loadSession = { persisted.get() },
            saveSession = { acct ->
                saveCalls.incrementAndGet()
                persisted.set(acct)
            },
            clearSession = { persisted.set(null) },
            advertisesKeyring = { _, _ ->
                checkEntered.countDown()
                allowCheckReturn.await(5, TimeUnit.SECONDS)
                ServerMode.ORDINARY
            },
            ioDispatcher = Dispatchers.IO,
            scope = appScope,
        )

        assertTrue(checkEntered.await(5, TimeUnit.SECONDS))
        // Sign out while the startup classification check is in flight.
        controller.signOut()
        await { controller.account.value == null }
        assertNull(persisted.get())

        // Let the background classification return ORDINARY; it must NOT re-save or re-publish.
        allowCheckReturn.countDown()
        Thread.sleep(200)
        assertEquals("stale classification must not write session store after signOut", 0, saveCalls.get())
        assertNull("session store must remain cleared after signOut", persisted.get())
        assertNull("published account must remain null after signOut", controller.account.value)
    }

    @Test
    fun signOutAfterKeyringClassificationPreventsAdoptingRestoredSession() {
        val restored = StoredAccount(
            origin = "https://notes.hosted.test",
            pin = null,
            authMode = AuthMode.PAIRED_DEVICE,
            userId = "usr-1",
            username = "alice",
            role = "paired device",
            sessionCookie = "",
            csrfToken = "",
            deviceId = "dev-1",
            deviceSecret = "sec-1",
            deviceFingerprint = "fp-1",
            devicePrivateKeyB64 = "priv-1",
            hostedKeyring = false,
            keyringClassified = false,
        )
        val persisted = AtomicReference<StoredAccount?>(restored)
        val beforeAdoptReached = CountDownLatch(1)
        val allowAdoptResume = CountDownLatch(1)
        val adoptCalls = AtomicInteger(0)
        val api = AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true)
        val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

        val controller = SignInController(
            authApi = api,
            loadSession = { persisted.get() },
            saveSession = { acct -> persisted.set(acct) },
            clearSession = { persisted.set(null) },
            hosted = object : HostedSessionOwner {
                override fun onRejection(rejection: AuthenticatedRejection) = Unit
                override fun signOut() = Unit
                override fun adopt(account: StoredAccount) {
                    adoptCalls.incrementAndGet()
                    persisted.set(account)
                }
            },
            advertisesKeyring = { _, _ -> ServerMode.KEYRING },
            ioDispatcher = Dispatchers.IO,
            scope = appScope,
            beforeRestoredKeyringAdopt = {
                beforeAdoptReached.countDown()
                allowAdoptResume.await(5, TimeUnit.SECONDS)
            },
        )

        assertTrue(beforeAdoptReached.await(5, TimeUnit.SECONDS))
        // User signs out after classification chose KEYRING but before adoption runs.
        controller.signOut()
        await { controller.account.value == null }
        assertNull(persisted.get())

        // Resume adoption; generation advanced so adopt must be cancelled and nothing restored.
        allowAdoptResume.countDown()
        Thread.sleep(200)
        assertEquals("stale keyring adoption must not run after signOut", 0, adoptCalls.get())
        assertNull("session credential must not be restored after signOut", persisted.get())
        assertNull("account must remain null after signOut", controller.account.value)
    }

    @Test
    fun passwordSignInRefusesKeyringServerInsteadOfAdoptingEmptyToken() {
        val adoptCalls = AtomicInteger(0)
        val api = AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true)
        val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val controller = SignInController(
            authApi = api,
            loadSession = { null },
            saveSession = {},
            clearSession = {},
            hosted = object : HostedSessionOwner {
                override fun onRejection(rejection: AuthenticatedRejection) = Unit
                override fun signOut() = Unit
                override fun adopt(account: StoredAccount) {
                    adoptCalls.incrementAndGet()
                }
            },
            advertisesKeyring = { _, _ -> ServerMode.KEYRING },
            ioDispatcher = Dispatchers.IO,
            scope = appScope,
        )

        controller.signInWithPassword("https://notes.hosted.test", "alice", "secret".toCharArray())
        val deadline = System.currentTimeMillis() + 3000
        while (controller.error.value == null && System.currentTimeMillis() < deadline) {
            Thread.sleep(10)
        }
        assertNotNull("password sign-in against a keyring server must surface an error", controller.error.value)
        assertEquals("password cookie session must never be adopted as a hosted keyring session", 0, adoptCalls.get())
        assertNull(controller.account.value)
    }

    @Test
    fun pairingWithUnknownClassificationSurfacesRetryInsteadOfInfiniteSpinner() {
        server.createContext("/api/v1/devices/register") { ex ->
            val body = """{"deviceId":"dev_0123456789abcdefghjkmnpqrs","deviceSecret":"sec_xyz","fingerprint":"fp-1"}""".toByteArray()
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()

        val persisted = AtomicReference<StoredAccount?>(null)
        val api = AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true)
        val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val controller = SignInController(
            authApi = api,
            loadSession = { persisted.get() },
            saveSession = { acct -> persisted.set(acct) },
            clearSession = { persisted.set(null) },
            advertisesKeyring = { _, _ -> ServerMode.UNKNOWN },
            ioDispatcher = Dispatchers.IO,
            scope = appScope,
        )

        val tok = "eyJzdWIiOiJ1c3JfMDEyMyIsImV4cCI6MTkwMDAwMDAwMH0.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        controller.pairDevice(PairUri(origin = origin, token = tok, pin = null))
        val deadline = System.currentTimeMillis() + 3000
        while (controller.account.value == null && System.currentTimeMillis() < deadline) {
            Thread.sleep(10)
        }
        assertNotNull(controller.account.value)
        assertFalse(controller.account.value!!.keyringClassified)
        assertTrue(
            "unclassified account must surface retry/sign-out UI instead of spinning forever",
            controller.restoredCheckFailed.value,
        )
    }

    private fun await(done: () -> Boolean) {
        val deadline = System.currentTimeMillis() + 5000
        while (!done()) {
            check(System.currentTimeMillis() < deadline) { "timed out" }
            Thread.sleep(5)
        }
    }

    private fun ordinaryController(
        saved: AtomicReference<StoredAccount?>,
        recordSignOut: (StoredAccount) -> Unit,
        finishWipes: () -> Boolean = { true },
        wipesUnreadable: Boolean = false,
        ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    ) = SignInController(
        authApi = AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true),
        loadSession = { saved.get() },
        saveSession = { saved.set(it) },
        clearSession = { saved.set(null) },
        recordSignOut = recordSignOut,
        finishWipes = finishWipes,
        wipesUnreadable = { wipesUnreadable },
        advertisesKeyring = { _, _ -> ServerMode.UNKNOWN },
        ioDispatcher = ioDispatcher,
        scope = CoroutineScope(SupervisorJob() + ioDispatcher),
    )

    private val ordinaryAccount = StoredAccount(
        origin = "https://notes.selfhosted.test", pin = null, authMode = AuthMode.PAIRED_DEVICE, userId = "usr-1",
        username = "alice", role = "paired device", sessionCookie = "", csrfToken = "", deviceId = "dev-1",
        deviceSecret = "sec-1", deviceFingerprint = "fp-1", devicePrivateKeyB64 = "priv-1",
    )

    @Test
    fun ordinarySignOutStopsIfItsWipeCannotBeRecordedAndReportsAnUnfinishedOne() {
        val saved = AtomicReference<StoredAccount?>(ordinaryAccount)
        var recordable = false
        val controller = ordinaryController(
            saved,
            recordSignOut = { if (!recordable) throw java.io.IOException("disk full") },
            finishWipes = { false },
        )
        controller.signOut()
        await { controller.error.value != null }
        assertEquals("dev-1", controller.account.value?.deviceId)
        assertEquals(KeyringLifecycle.SIGN_OUT_FAILED, controller.error.value)

        recordable = true
        await { // the first one may still be ending
            controller.signOut()
            controller.account.value == null
        }
        await { controller.error.value == KeyringLifecycle.WIPE_UNFINISHED }
    }

    @Test
    fun aSecondTapOnSignOutDoesNotHideWhatTheFirstHasToSay() {
        val atOnce = object : CoroutineDispatcher() {
            override fun dispatch(context: CoroutineContext, block: Runnable) = block.run()
        }
        lateinit var controller: SignInController
        controller = ordinaryController(
            AtomicReference(ordinaryAccount),
            recordSignOut = {},
            finishWipes = {
                controller.signOut()
                false
            },
            ioDispatcher = atOnce,
        )
        controller.signOut()
        assertNull(controller.account.value)
        assertEquals(KeyringLifecycle.WIPE_UNFINISHED, controller.error.value)
    }

    @Test
    fun ordinarySignOutHasNotStartedIfTheServersPartCannotBeSaved() {
        val saved = AtomicReference<StoredAccount?>(ordinaryAccount)
        val finished = AtomicInteger()
        val controller = ordinaryController(
            saved,
            recordSignOut = { throw SignOutNotSavedException() },
            finishWipes = { finished.incrementAndGet(); true },
        )
        controller.signOut()
        await { controller.error.value == KeyringLifecycle.SIGN_OUT_NOT_SAVED }
        assertEquals("dev-1", controller.account.value?.deviceId)
        assertEquals("nothing was deleted", 0, finished.get())
    }

    @Test
    fun signOutLeavesTheCallersThreadRunsOnceAndKeepsTheAccountUntilItsWipeIsRecorded() {
        val saved = AtomicReference<StoredAccount?>(ordinaryAccount)
        val threads = java.util.concurrent.ConcurrentLinkedQueue<Thread>()
        val recording = CountDownLatch(1)
        val record = CountDownLatch(1)
        val finishing = CountDownLatch(1)
        val finish = CountDownLatch(1)
        val records = AtomicInteger()
        val finishes = AtomicInteger()
        val controller = ordinaryController(
            saved,
            recordSignOut = {
                threads += Thread.currentThread()
                records.incrementAndGet()
                recording.countDown()
                record.await(5, TimeUnit.SECONDS)
            },
            finishWipes = {
                threads += Thread.currentThread()
                finishes.incrementAndGet()
                finishing.countDown()
                finish.await(5, TimeUnit.SECONDS)
            },
        )
        controller.signOut()
        assertTrue(recording.await(5, TimeUnit.SECONDS))
        val start = System.nanoTime()
        controller.signOut() // a second tap
        controller.validateRestoredSession() // what a new screen may ask for
        assertTrue("the caller waited for the wipe", System.nanoTime() - start < 1_000_000_000L)
        assertEquals("nothing is recorded yet", "dev-1", controller.account.value?.deviceId)

        record.countDown()
        assertTrue(finishing.await(5, TimeUnit.SECONDS))
        assertNull("signed out once the wipe is recorded", controller.account.value)
        controller.signOut()
        finish.countDown()
        Thread.sleep(200)
        assertEquals(1, records.get())
        assertEquals(1, finishes.get())
        assertFalse(Thread.currentThread() in threads)
    }

    @Test
    fun signInWaitsForAnUnfinishedWipe() {
        val saved = AtomicReference<StoredAccount?>(null)
        val controller = ordinaryController(saved, recordSignOut = {}, finishWipes = { false })
        controller.signInWithPassword("https://notes.selfhosted.test", "alice", "pw".toCharArray())
        val deadline = System.currentTimeMillis() + 3000
        while (controller.busy.value && System.currentTimeMillis() < deadline) Thread.sleep(10)
        assertEquals(KeyringLifecycle.WIPE_UNFINISHED, controller.error.value)
        assertNull(saved.get())
    }

    @Test
    fun aDamagedWipeListIsExplainedAtSignOutAndSignIn() {
        val saved = AtomicReference<StoredAccount?>(ordinaryAccount)
        val controller = ordinaryController(
            saved,
            recordSignOut = { throw java.io.IOException("damaged") },
            finishWipes = { false },
            wipesUnreadable = true,
        )
        controller.signOut()
        await { controller.error.value == KeyringLifecycle.WIPES_UNREADABLE }
        assertEquals("nothing was deleted", ordinaryAccount, saved.get())

        controller.signInWithPassword("https://notes.selfhosted.test", "alice", "pw".toCharArray())
        val deadline = System.currentTimeMillis() + 3000
        while (controller.busy.value && System.currentTimeMillis() < deadline) Thread.sleep(10)
        assertEquals(KeyringLifecycle.WIPES_UNREADABLE, controller.error.value)
    }

    @Test
    fun aCodeOrLinkIsRefusedWhilePairingIsNotOffered() {
        val asked = AtomicInteger()
        server.createContext("/") { ex ->
            asked.incrementAndGet()
            ex.sendResponseHeaders(404, -1)
            ex.close()
        }
        server.start()
        assertFalse("pairing is not offered yet", BuildConfig.PAIRING_OFFERED)
        for (offered in listOf(false, true)) {
            val controller = SignInController(
                authApi = AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true),
                loadSession = { null },
                saveSession = { error("nothing is saved") },
                clearSession = {},
                pairingOffered = offered,
                reviewPairUrl = "$origin/review/pair",
                reviewAppOrigin = origin,
                allowLoopbackReviewHttp = true,
                ioDispatcher = Dispatchers.Unconfined,
                scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
            )
            controller.submitManualPairing("KR-01234-56789-ABCDE-FGHJK")
            controller.submitManualPairing("")
            assertEquals("a code is sent only when pairing is offered", if (offered) 1 else 0, asked.get())
            assertEquals(offered, controller.error.value != null)
            assertNull(controller.account.value)
        }
    }

    @Test
    fun onlyTheHostedServerCanFinishASignInInTheBrowser() {
        val hosted = AuthApi.HOSTED_ORIGIN
        assertTrue(browserSignInPossible(hosted))
        assertTrue(browserSignInPossible("$hosted/"))
        for (other in listOf("https://notes.example.test", "https://notes.krotri.app.example.test", "http://notes.krotri.app", "", "x")) {
            assertFalse(other, browserSignInPossible(other))
        }
    }
}
