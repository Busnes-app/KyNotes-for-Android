package org.kysecurity.notes.storage

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.kysecurity.notes.core.AuthApi
import org.kysecurity.notes.core.DraftKey
import org.kysecurity.notes.core.IdentityCrypto
import org.kysecurity.notes.core.Ids
import org.kysecurity.notes.core.NoteDocument
import org.kysecurity.notes.core.NotesClient
import org.kysecurity.notes.core.PageDraft
import org.kysecurity.notes.core.TrustState
import org.kysecurity.notes.core.WorkspaceCoordinator
import org.kysecurity.notes.core.persistSignIn
import org.kysecurity.notes.ui.LiveColleagueKeys
import java.io.File
import java.net.InetSocketAddress
import java.security.ProviderException
import java.security.SecureRandom
import java.util.Base64

/** Another account signing in, run against the real stores: what it replaces and what must stay. */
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
        val account = StoredAccount(
            origin = origin, pin = null, authMode = AuthMode.SESSION, userId = alice, username = "alice", role = "user",
            sessionCookie = "s", csrfToken = "c", deviceId = "dev-1", deviceSecret = "", deviceFingerprint = "", devicePrivateKeyB64 = "",
        )
        val client = NotesClient(AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true))
        val keys = LiveColleagueKeys(account, client, { held(alice) }, store, coordinator)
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
}
