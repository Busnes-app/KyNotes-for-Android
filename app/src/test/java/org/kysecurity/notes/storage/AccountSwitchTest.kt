package org.kysecurity.notes.storage

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.kysecurity.notes.core.AccountWiper
import org.kysecurity.notes.core.AuthApi
import org.kysecurity.notes.core.ContentKind
import org.kysecurity.notes.core.DraftKey
import org.kysecurity.notes.core.EnvelopeCrypto
import org.kysecurity.notes.core.IdentityCrypto
import org.kysecurity.notes.core.IdentityKeyPair
import org.kysecurity.notes.core.Ids
import org.kysecurity.notes.core.NoteCrypto
import org.kysecurity.notes.core.NoteDocument
import org.kysecurity.notes.core.NotesClient
import org.kysecurity.notes.core.NotesSyncEngine
import org.kysecurity.notes.core.ObjectPayload
import org.kysecurity.notes.core.PageDraft
import org.kysecurity.notes.core.PayloadCodec
import org.kysecurity.notes.core.PendingEdit
import org.kysecurity.notes.core.DeviceCredentialToken
import org.kysecurity.notes.core.SessionCredentials
import org.kysecurity.notes.core.TrustState
import org.kysecurity.notes.core.WipeTarget
import org.kysecurity.notes.core.WorkspaceCoordinator
import org.kysecurity.notes.core.keyring.AppLinkPreflightResult
import org.kysecurity.notes.core.keyring.BrowserSelection
import org.kysecurity.notes.core.keyring.KeyringUiState
import org.kysecurity.notes.core.keyring.lifecycle.FakeApp
import org.kysecurity.notes.core.keyring.lifecycle.FakeServer
import org.kysecurity.notes.core.keyring.lifecycle.FakeVault
import org.kysecurity.notes.core.keyring.lifecycle.Fx
import org.kysecurity.notes.core.keyring.lifecycle.HostedAppPort
import org.kysecurity.notes.core.keyring.lifecycle.HostedSession
import org.kysecurity.notes.core.keyring.lifecycle.KeyringLifecycle
import org.kysecurity.notes.core.keyring.lifecycle.RequestOrder
import org.kysecurity.notes.core.keyring.lifecycle.SessionCheck
import org.kysecurity.notes.core.keyring.lifecycle.SignInRequest
import org.kysecurity.notes.keyring.toHostedSession
import org.kysecurity.notes.keyring.toStoredAccount
import org.kysecurity.notes.core.persistSignIn
import org.kysecurity.notes.ui.LiveColleagueKeys
import java.io.File
import java.net.InetSocketAddress
import java.security.ProviderException
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.AEADBadTagException

/** Another account signing in, run against the real stores: what it replaces and what must stay. */
@OptIn(ExperimentalCoroutinesApi::class)
class AccountSwitchTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private lateinit var server: HttpServer
    private val origin get() = "http://127.0.0.1:${server.address.port}"
    private val seal = TestSeal()
    private val alice = Ids.mint("usr", SecureRandom())
    private val bob = Ids.mint("usr", SecureRandom())
    private val identityFile by lazy { File(tmp.root, "kynotes_identity.sealed") }
    private val vault by lazy { IdentityVault(identityFile, seal::seal, seal::open) }

    @Before
    fun start() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.start()
    }

    @After
    fun stop() = server.stop(0)

    private fun held(userId: String) = HeldIdentity(userId, "dev-1", "org-1", IdentityCrypto.generatePqIdentity())

    private fun signIn(identity: HeldIdentity) = persistSignIn(
        account = identity.userId,
        identity = identity,
        clearSession = {},
        saveIdentity = vault::save,
        clearIdentity = vault::clear,
        saveSession = {},
    )

    @Test
    fun anotherPasswordSignInReplacesTheKeyAndTheNextOneBringsItAndTheDraftsBack() {
        val cache = EncryptedNoteCache(File(tmp.root, "cache").apply { mkdirs() }, null, seal::seal, seal::open)
        val key = DraftKey("cnt_01h0000000000000000000001", "obj_01h0000000000000000000001")
        val kek = ByteArray(32) { 7 }
        // The server keeps Alice's key, wrapped under her password.
        val first = held(alice)
        val wrapped = IdentityCrypto.wrapIdentity(kek, first.keyPair.privateKey, alice)
        val publicKey = first.keyPair.publicKey.copyOf()
        signIn(first)
        cache.saveDrafts(origin, alice, mapOf(key to PageDraft("Not sent yet", NoteDocument.fromPlainText("Mine"), 1L, 1L)))

        signIn(held(bob))
        assertNull("this phone holds one key at a time", vault.load(alice))
        assertNotNull(vault.load(bob)?.also { it.close() })
        assertTrue("Bob never sees her drafts", cache.loadDrafts(origin, bob).isEmpty())

        signIn(HeldIdentity(alice, "dev-1", "org-1", IdentityCrypto.unwrapIdentity(kek, wrapped, alice)))
        vault.load(alice)!!.use { assertArrayEquals(publicKey, it.keyPair.publicKey) }
        assertEquals("Mine", cache.loadDrafts(origin, alice)[key]?.document?.toPlainText())
    }

    @Test
    fun aWipeDeletesOnlyItsOwnKeyAndWaitsWhileTheKeystoreCannotAnswer() {
        vault.save(held(bob))
        assertTrue("another account's key is not part of the wipe", vault.clearFor(alice))
        assertTrue(identityFile.exists())

        fun failing(e: Exception) = IdentityVault(identityFile, seal::seal) { _, _ -> throw e }
        for (passing in listOf(ProviderException("Keystore is busy"), java.security.UnrecoverableKeyException("Keystore is starting"))) {
            assertFalse("$passing", failing(passing).clearFor(bob))
            assertTrue("$passing", identityFile.exists())
        }
        assertTrue(vault.clearFor(bob))
        assertFalse(identityFile.exists())

        vault.save(held(bob))
        assertTrue("no key can ever open it again", failing(KeystoreKeyMissingException()).clearFor(bob))
        assertFalse(identityFile.exists())
    }

    @Test
    fun aWipeDeletesOnlyItsOwnSessionAndWaitsWhileTheKeystoreCannotAnswer() {
        val file = File(tmp.root, "kynotes_session.sealed")
        val leftover = File(tmp.root, "kynotes_session.sealed.tmp")
        val shutNote = File(tmp.root, "kynotes_session.shut")
        val sessions = SessionStore(file, seal::seal, seal::open, shutNote)
        fun failing(e: Exception) = SessionStore(file, seal::seal, { _, _ -> throw e }, shutNote)
        fun wipeOf(user: String, device: String = "dev-1") = WipeTarget(origin, user, device, hosted = false)
        sessions.save(account(bob))
        assertTrue("another account's session is not part of the wipe", sessions.clearFor(wipeOf(alice)))
        assertTrue("nor is a newer sign-in", sessions.clearFor(wipeOf(bob, "dev-old")))
        assertEquals(bob, sessions.load()?.userId)

        for (passing in listOf(ProviderException("Keystore is busy"), java.security.UnrecoverableKeyException("Keystore is starting"))) {
            assertFalse("$passing", failing(passing).clearFor(wipeOf(bob)))
            assertTrue("$passing", file.exists())
        }
        leftover.writeText("cut short")
        assertTrue(sessions.clearFor(wipeOf(bob)))
        assertFalse(file.exists())
        assertFalse(leftover.exists())
        assertTrue("nothing left to delete", sessions.clearFor(wipeOf(bob)))

        for (final in listOf(KeystoreKeyMissingException(), AEADBadTagException())) {
            sessions.save(account(bob))
            assertTrue("$final", failing(final).clearFor(wipeOf(bob)))
            assertFalse("$final", file.exists())
        }
    }

    @Test
    fun aRefusalThatCannotReplaceOrDeleteTheSessionStaysLockedAcrossRestarts() = runTest {
        val files = tmp.newFolder("files")
        val notes = tmp.newFolder("no_backup")
        val file = File(files, "kynotes_session.sealed")
        fun store() = SessionStore(file, seal::seal, seal::open, File(notes, "kynotes_session.shut"))
        val sessions = store()
        val fake = FakeApp()
        val app = object : HostedAppPort by fake {
            override fun persistSession(session: HostedSession) = sessions.save(session.toStoredAccount())
            override fun dropSavedSession(session: HostedSession) = sessions.shut()
        }
        val keyringServer = FakeServer()
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        var now = 1_700_000_000_000L
        fun start() = KeyringLifecycle(
            server = keyringServer, vault = FakeVault().apply { seed() }, app = app, restored = store().load()?.toHostedSession(),
            scope = scope, actorDispatcher = dispatcher, workDispatcher = dispatcher,
            callbackHosts = setOf("notes.example.test"), stagingEnabled = false, clock = { Fx.at(now) },
        ).also { it.start(); it.unlock() }

        for (noteToo in listOf(false, true)) {
            sessions.save(Fx.session(DeviceCredentialToken.encode("dev-1", "secret"), userId = alice).copy(verified = Fx.at(now)).toStoredAccount())
            keyringServer.check = SessionCheck.TRANSIENT_ERROR
            fake.published = null
            val offline = start()
            advanceUntilIdle()
            assertTrue("ordinary offline use opens", offline.state.value is KeyringUiState.Ready)

            assumeTrue(files.setWritable(false) && !files.canWrite())
            if (noteToo) assumeTrue(notes.setWritable(false))
            try {
                val used = store().load()!!.toHostedSession()
                offline.onRejection(used.origin, used.token, "session_expired", RequestOrder.next())
                advanceUntilIdle()
                assertEquals(KeyringLifecycle.PAUSED_REFUSED, (offline.state.value as KeyringUiState.Locked).reason)
                assertTrue("the test needs a session that won't go", file.exists())
                if (noteToo) {
                    // Nothing could be written: the running app goes on trying.
                    assertFalse(store().load()!!.keyringPaused)
                    notes.setWritable(true)
                    offline.checkAccess()
                    advanceUntilIdle()
                }
                now += 60_000
                fake.published = null
                val restarted = start()
                advanceUntilIdle()
                assertEquals(KeyringLifecycle.PAUSED_REFUSED, (restarted.state.value as KeyringUiState.Locked).reason)
                files.setWritable(true)
                keyringServer.check = SessionCheck.VALID
                restarted.checkAccess()
                advanceUntilIdle()
                assertTrue("a valid answer opens it", restarted.state.value is KeyringUiState.Ready)
                assertFalse("and it stays open", store().load()!!.keyringPaused)
            } finally {
                files.setWritable(true)
                notes.setWritable(true)
            }
        }
    }

    @Test
    fun aSessionThatIsShutAlwaysStaysForTheNextStartToSee() {
        val notes = tmp.newFolder("no_backup")
        val file = File(tmp.newFolder("files"), "kynotes_session.sealed")
        var key: TestSeal? = TestSeal()
        fun store() = SessionStore(
            file, { plain, aad -> key!!.seal(plain, aad) }, { sealed, aad -> (key ?: throw KeystoreKeyMissingException()).open(sealed, aad) },
            File(notes, "kynotes_session.shut"), dropKey = { key = null; true },
        )
        store().save(account(alice))
        assertTrue(store().shut())
        assertNotNull("the note was enough", key)
        assertTrue(store().load()!!.keyringPaused)

        // Deleting still works on a full disk, writing doesn't.
        store().save(account(alice))
        assumeTrue(notes.setWritable(false) && !notes.canWrite())
        try {
            assertTrue(store().shut())
            assertTrue("the session is never what goes", file.exists())
            assertTrue("nobody opens it, and the next start says so", store().load() == null && store().unreadable)
        } finally {
            notes.setWritable(true)
        }
    }

    @Test
    fun aRefusalTheDiskTakesNowhereNeedsASignInAfterARestart() = runTest {
        val files = tmp.newFolder("files")
        val notes = tmp.newFolder("no_backup")
        val file = File(files, "kynotes_session.sealed")
        var key: TestSeal? = TestSeal()
        var keyStays = true
        fun store() = SessionStore(
            file,
            { plain, aad -> (key ?: TestSeal().also { key = it }).seal(plain, aad) },
            { sealed, aad -> (key ?: throw KeystoreKeyMissingException()).open(sealed, aad) },
            File(notes, "kynotes_session.shut"),
            dropKey = { if (!keyStays) key = null; key == null },
        )
        val sessions = store()
        val fake = FakeApp().apply { store += "drafts" }
        val app = object : HostedAppPort by fake {
            override fun persistSession(session: HostedSession) = sessions.save(session.toStoredAccount())
            override fun dropSavedSession(session: HostedSession) = sessions.shut()
        }
        val keyringServer = FakeServer().apply { check = SessionCheck.TRANSIENT_ERROR }
        val vault = FakeVault().apply { seed() }
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        fun start() = KeyringLifecycle(
            server = keyringServer, vault = vault, app = app, restored = store().load()?.toHostedSession(),
            scope = scope, actorDispatcher = dispatcher, workDispatcher = dispatcher,
            callbackHosts = setOf("notes.example.test"), stagingEnabled = false, clock = { Fx.at(Fx.START_MS) },
        ).also { it.start(); it.unlock() }

        sessions.save(Fx.session(DeviceCredentialToken.encode("dev-1", "secret"), userId = alice).copy(verified = Fx.at(Fx.START_MS)).toStoredAccount())
        val offline = start()
        advanceUntilIdle()
        assertTrue("ordinary offline use opens", offline.state.value is KeyringUiState.Ready)
        assumeTrue(files.setWritable(false) && !files.canWrite() && notes.setWritable(false))
        try {
            assertFalse("a key that stays is reported", sessions.shut())
            keyStays = false
            val used = store().load()!!.toHostedSession()
            offline.onRejection(used.origin, used.token, "session_expired", RequestOrder.next())
            advanceUntilIdle()
            assertEquals(KeyringLifecycle.PAUSED_REFUSED, (offline.state.value as KeyringUiState.Locked).reason)
            assertTrue("the test needs a session that won't go", file.exists())
            assertNull("no one can open it again", store().load())

            fake.published = null
            val restarted = start()
            advanceUntilIdle()
            assertFalse(restarted.state.value is KeyringUiState.Ready)
            assertNull(fake.published)
            assertTrue("notes and drafts stay", "drafts" in fake.store)
            assertTrue(fake.wipedStores.isEmpty())
            assertEquals(0, vault.wipes)
        } finally {
            files.setWritable(true)
            notes.setWritable(true)
        }
        // The next sign-in is saved under a new key.
        sessions.save(account(alice))
        assertEquals(alice, store().load()?.userId)
        scope.cancel()
    }

    @Test
    fun aSessionSavedByAnOlderVersionOpensAfterOneCheckAndLosesNothing() = runTest {
        val file = File(tmp.root, "kynotes_session.sealed")
        val note = File(tmp.root, "kynotes_session.shut")
        val older = SessionStore(file, { plain, aad ->
            val json = JSONObject(String(plain))
            assertTrue(json.remove("keyringVerifiedElapsedMs") != null && json.remove("keyringVerifiedBoot") != null)
            seal.seal(json.toString().toByteArray(), aad)
        }, seal::open, note)
        older.save(Fx.session(DeviceCredentialToken.encode("dev-1", "secret"), userId = alice).toStoredAccount())

        val sessions = SessionStore(file, seal::seal, seal::open, note)
        val fake = FakeApp().apply { store += "drafts" }
        val app = object : HostedAppPort by fake {
            override fun persistSession(session: HostedSession) = sessions.save(session.toStoredAccount())
        }
        val vault = FakeVault().apply { seed() }
        val keyringServer = FakeServer().apply { check = SessionCheck.TRANSIENT_ERROR }
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        val lifecycle = KeyringLifecycle(
            server = keyringServer, vault = vault, app = app, restored = sessions.load()!!.toHostedSession(),
            scope = scope, actorDispatcher = dispatcher, workDispatcher = dispatcher,
            callbackHosts = setOf("notes.example.test"), stagingEnabled = false, clock = { Fx.at(Fx.START_MS) },
        )
        lifecycle.start()
        lifecycle.unlock()
        advanceUntilIdle()
        assertEquals(KeyringLifecycle.PAUSED_OUTAGE, (lifecycle.state.value as KeyringUiState.Locked).reason)
        assertEquals(0, fake.publishCount)

        keyringServer.check = SessionCheck.VALID
        keyringServer.checkCalls = 0
        lifecycle.checkAccess()
        advanceUntilIdle()
        assertTrue(lifecycle.state.value is KeyringUiState.Ready)
        assertEquals("one check is enough", 1, keyringServer.checkCalls)
        assertEquals(Fx.at(Fx.START_MS), sessions.load()!!.keyringVerified)
        assertTrue("drafts" in fake.store)
        assertTrue(fake.wipedStores.isEmpty())
        assertEquals(0, vault.wipes)
        scope.cancel()
    }

    @Test
    fun anUnsentEditOfAPausedAccountIsSentAfterAnotherAccountWasRefused() = runTest {
        val cache = EncryptedNoteCache(File(tmp.root, "cache").apply { mkdirs() }, null, seal::seal, seal::open)
        val container = Ids.mint("cnt", SecureRandom())
        val page = Ids.mint("obj", SecureRandom())
        val edit = PendingEdit(
            container, page,
            ObjectPayload.Page("Not sent yet", NoteDocument.fromPlainText("Mine").toWireJson(), null, null, 0, emptyMap()), 1L, "idem-1",
        )
        cache.save(origin, alice, CachedWorkspace(emptyList(), TrustState(), pendingEdits = listOf(edit)))

        val fake = FakeApp()
        val wiper = AccountWiper(File(tmp.root, "wipes.json")) { cache.clear(it.origin, it.userId) }
        val app = object : HostedAppPort by fake {
            override fun recordWipe(session: HostedSession) = wiper.record(WipeTarget(origin, session.profile.id, "dev-1", hosted = true))
            override fun finishWipes(eraseSubkey: () -> Boolean) = wiper.finish(eraseSubkey)
        }
        val keyringServer = FakeServer()
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        val lifecycle = KeyringLifecycle(
            server = keyringServer, vault = FakeVault().apply { seed() }, app = app, restored = Fx.session("tok-0", userId = alice),
            scope = scope, actorDispatcher = dispatcher, workDispatcher = dispatcher,
            callbackHosts = setOf("notes.example.test"), stagingEnabled = false, clock = { Fx.at(Fx.START_MS) },
        )
        lifecycle.start()
        keyringServer.check = SessionCheck.EXPIRED
        lifecycle.onRejection(Fx.ORIGIN, "tok-0", "session_expired", RequestOrder.next())
        advanceUntilIdle()
        assertEquals(KeyringLifecycle.PAUSED_REFUSED, (lifecycle.state.value as KeyringUiState.Locked).reason)

        for (user in listOf(bob, alice)) {
            keyringServer.profileResult = Fx.profile.copy(id = user)
            keyringServer.subject = if (user == alice) Fx.SUB else "bob"
            val request = SignInRequest(
                Fx.ORIGIN, Fx.advert, AppLinkPreflightResult.Verified, BrowserSelection.Direct(Fx.chrome),
                fresh = false, isRetry = false, launcher = { _, _ -> true },
            )
            assertTrue(lifecycle.beginSignIn(request))
            advanceUntilIdle()
            lifecycle.deliverCallback(keyringServer.callback())
            advanceUntilIdle()
            assertEquals("only Alice may sign in again", user == alice, lifecycle.state.value is KeyringUiState.Ready)
            assertEquals(alice, fake.persisted?.profile?.id)
        }
        scope.cancel()

        val identity = IdentityCrypto.generatePqIdentity()
        val contentKey = ByteArray(32) { 5 }
        val sent = serveNotebook(container, page, identity, contentKey)
        val client = NotesClient(AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true))
        NotesSyncEngine(client, alice, DEVICE, "org-1", identity, TrustState(), SecureRandom()).use { engine ->
            engine.loadPendingEdits(cache.load(origin, alice)!!.pendingEdits)
            assertEquals(1, engine.flushPendingEdits(SessionCredentials(origin, null, "sess", "csrf")))
            assertTrue(engine.pendingEditsSnapshot().isEmpty())
        }
        val opened = NoteCrypto.openContent(contentKey, container, page, ContentKind.OBJECT, sent.single(), allowV1 = false)
        assertEquals(edit.payload, PayloadCodec.parse(String(opened.plaintext)))
    }

    /** One notebook of Alice's on the test server. Returns what is uploaded to [page]. */
    private fun serveNotebook(container: String, page: String, identity: IdentityKeyPair, contentKey: ByteArray): List<ByteArray> {
        val envelope = EnvelopeCrypto.sealPqEnvelope(
            contentKey = contentKey, recipientPublicKey = identity.publicKey, orgId = "org-1", containerId = container, generation = 1L,
            recipientDeviceId = DEVICE, senderPrivateKey = identity.privateKey, senderDeviceId = DEVICE,
        )
        val uploads = mutableListOf<ByteArray>()
        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val body = when {
                ex.requestMethod == "PUT" && path == "/api/v1/objects/$page" -> {
                    uploads += ex.requestBody.readBytes()
                    """{"version":2,"commitReceipt":"r"}"""
                }
                path == "/api/v1/containers" ->
                    """[{"id":"$container","kind":"workbook","metaVersion":1,"changeSeq":1,"keyGeneration":1,"sharedGeneration":1}]"""
                path.endsWith("/members") -> """[{"userId":"$alice","username":"alice","role":"owner","approved":true}]"""
                path.endsWith("/envelopes") -> JSONArray().put(
                    JSONObject().put("id", "env_1").put("deviceId", DEVICE).put("keyGeneration", 1L)
                        .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG).put("envelope", Base64.getEncoder().encodeToString(envelope)),
                ).toString()
                else -> "[]"
            }.toByteArray()
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        return uploads
    }

    private fun account(userId: String) = StoredAccount(
        origin = origin, pin = null, authMode = AuthMode.SESSION, userId = userId, username = "name", role = "user",
        sessionCookie = "s", csrfToken = "c", deviceId = "dev-1", deviceSecret = "", deviceFingerprint = "", devicePrivateKeyB64 = "",
    )

    /** Alice marks Bob's key as verified. [during] runs while the server is answering. */
    private fun markVerifiedWhile(during: (WorkspaceCoordinator, TrustStore) -> Unit): Pair<Boolean, TrustState> {
        val coordinator = WorkspaceCoordinator()
        val store = TrustStore(tmp.newFolder(), seal::seal, seal::open)
        val bobKey = Base64.getEncoder().encodeToString(IdentityCrypto.generatePqIdentity().use { it.publicKey.copyOf() })
        store.save(origin, alice, TrustState().apply { pinnedStewards[bob] = bobKey })
        val path = "/api/v1/users/$bob/identity"
        runCatching { server.removeContext(path) }
        server.createContext(path) { ex ->
            during(coordinator, store)
            val body = JSONObject().put("deviceId", "dev-2").put("orgId", "org-1").put("publicKey", bobKey)
                .put("wrapAlg", "aes-256-gcm").toString().toByteArray()
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        val client = NotesClient(AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true))
        val keys = LiveColleagueKeys(account(alice), client, { held(alice) }, store, coordinator)
        val done = runBlocking { keys.markVerified(keys.rows().single { it.userId == bob }) }
        return done to store.load(origin, alice)
    }

    @Test
    fun aTrustChangeStillUnderWayNeverOverwritesPinsWrittenAfterASignOutOrSwitch() {
        val (done, trust) = markVerifiedWhile { _, _ -> }
        assertTrue(done)
        assertEquals(setOf(bob), trust.verifiedStewards.keys)

        val endings = mapOf<String, (WorkspaceCoordinator) -> Unit>(
            "sign-out" to { it.invalidateForWipe(origin to alice) },
            "account switch" to { it.invalidate() },
        )
        for ((name, end) in endings) {
            val (late, kept) = markVerifiedWhile { coordinator, store ->
                end(coordinator)
                store.save(origin, alice, TrustState().apply { pinnedStewards[bob] = "newer pin" })
            }
            assertFalse(name, late)
            assertEquals(name, "newer pin", kept.pinnedStewards[bob])
            assertTrue(name, kept.verifiedStewards.isEmpty())
        }
    }

    private companion object {
        val DEVICE: String = Ids.mint("dev", SecureRandom())
    }
}
