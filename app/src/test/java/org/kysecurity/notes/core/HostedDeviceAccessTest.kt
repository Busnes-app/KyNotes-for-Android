package org.kysecurity.notes.core

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.kysecurity.notes.SignInController
import org.kysecurity.notes.keyring.AuthApiKeyringServer
import org.kysecurity.notes.keyring.ServerMode
import org.kysecurity.notes.storage.AuthMode
import org.kysecurity.notes.storage.StoredAccount
import java.net.InetSocketAddress
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/** What a phone sends with its own credential, and what it does with the server's answers. */
class HostedDeviceAccessTest {
    private data class Asked(val line: String, val device: String?, val secret: String?, val scheme: String?, val cookie: String?)
    private data class Answer(val status: Int, val body: String = "{}")

    private lateinit var server: HttpServer
    private val asked = LinkedBlockingQueue<Asked>()
    private val answers = HashMap<String, Answer>()

    /** Answers given once each, before [answers]. */
    private val once = LinkedBlockingQueue<Pair<String, Answer>>()
    private val api = AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true)
    private val client = NotesClient(api)
    private val rng = SecureRandom()
    private val user = Ids.mint("usr", rng)
    private val dev = Ids.mint("dev", rng)
    private val notebook = Ids.mint("cnt", rng)
    private val origin get() = "http://127.0.0.1:${server.address.port}"
    private val creds get() = SessionCredentials(origin, null, "", "", "dev-1", "sec-1")
    private val signOut = "POST /api/v1/devices/self/revoke"

    @Before
    fun setUp() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { ex ->
            val line = "${ex.requestMethod} ${ex.requestURI.path}"
            fun header(name: String) = ex.requestHeaders.getFirst(name)
            ex.requestBody.readBytes()
            asked += Asked(line, header("X-Kynotes-Device-Id"), header("X-Kynotes-Device-Secret"), header("X-Kynotes-Key-Scheme"), header("Cookie"))
            val a = once.firstOrNull { it.first == line }?.also(once::remove)?.second ?: answers[line] ?: Answer(500)
            val bytes = a.body.toByteArray()
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(a.status, if (a.status == 204) -1 else bytes.size.toLong())
            ex.responseBody.use { if (a.status != 204) it.write(bytes) }
        }
        server.start()
    }

    @After
    fun tearDown() = server.stop(0)

    private fun refusal(status: Int, code: String) = Answer(status, """{"error":{"code":"$code","message":"$code"}}""")
    private fun lines() = asked.map { it.line }

    @Test
    fun everyDeviceRequestNamesTheKeyScheme() {
        answers["GET /api/v1/containers"] = Answer(200, "[]")
        client.listContainers(creds)
        assertEquals(Asked("GET /api/v1/containers", "dev-1", "sec-1", "shared-v2", null), asked.single())
    }

    @Test
    fun aHostedSignOutEndsTheDeviceOnTheServer() = runBlocking {
        answers[signOut] = Answer(204)
        var refusals = 0
        api.onAuthenticatedRejection = { refusals++ }
        val hosted = AuthApiKeyringServer({ api })
        hosted.logout(origin, DeviceCredentialToken.encode("dev-1", "sec-1"), null)
        assertEquals(Asked(signOut, "dev-1", "sec-1", "shared-v2", null), asked.single())
        // Already ended there, or a server without the route: the sign-out here has happened anyway.
        for (a in listOf(refusal(401, "device_revoked"), refusal(404, "not_found"), Answer(503))) {
            answers[signOut] = a
            hosted.logout(origin, DeviceCredentialToken.encode("dev-1", "sec-1"), null)
        }
        assertEquals("not a refusal of a live session", 0, refusals)
    }

    private fun signOutPaired(at: String): StoredAccount? {
        val saved = AtomicReference<StoredAccount?>(
            StoredAccount(
                origin = at, pin = null, authMode = AuthMode.PAIRED_DEVICE, userId = "usr-1",
                username = "alice", role = "paired device", sessionCookie = "", csrfToken = "", deviceId = "dev-1",
                deviceSecret = "sec-1", deviceFingerprint = "fp-1", devicePrivateKeyB64 = "priv-1",
            ),
        )
        val controller = SignInController(
            authApi = api,
            loadSession = { saved.get() },
            saveSession = { saved.set(it) },
            clearSession = { saved.set(null) },
            recordWipe = {},
            finishWipes = { true },
            wipesUnreadable = { false },
            advertisesKeyring = { _, _ -> ServerMode.UNKNOWN },
            scope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
        )
        controller.signOut()
        val deadline = System.currentTimeMillis() + 5000
        while (controller.account.value != null && System.currentTimeMillis() < deadline) Thread.sleep(5)
        return controller.account.value
    }

    @Test
    fun aPairedPhoneSignsOutHereWhateverTheServerSays() {
        for (a in listOf(Answer(204), refusal(404, "not_found"), Answer(503))) {
            answers[signOut] = a
            assertNull(signOutPaired(origin))
            assertEquals(Asked(signOut, "dev-1", "sec-1", "shared-v2", null), asked.poll(5, TimeUnit.SECONDS))
        }
        assertNull("offline", signOutPaired("http://127.0.0.1:1"))
    }

    private fun engine(identity: IdentityKeyPair = IdentityCrypto.generatePqIdentity(random = rng)) =
        NotesSyncEngine(client, user, dev, "org-1", identity, TrustState(), rng)

    @Test
    fun aNotebookWhoseKeyStepFailsIsRemovedAgain() {
        answers["POST /api/v1/containers"] = Answer(201, """{"id":"$notebook","kind":"workbook","keyGeneration":0,"metaVersion":0,"changeSeq":1}""")
        answers["POST /api/v1/containers/$notebook/key-rotations"] = refusal(403, "forbidden")
        engine().use { e ->
            // Its own refusal is reported, not that of the clean-up.
            answers["DELETE /api/v1/containers/$notebook"] = refusal(500, "internal")
            assertEquals(403, assertThrows(ApiException::class.java) { e.createNotebook(creds, "Plans") }.status)
        }
        assertEquals("DELETE /api/v1/containers/$notebook", lines().last())
    }

    @Test
    fun aNotebooksNameIsSentOnceMoreWhenTheAnswerIsUnclear() {
        val name = "PATCH /api/v1/containers/$notebook"
        answers["POST /api/v1/containers"] = Answer(201, """{"id":"$notebook","kind":"workbook","keyGeneration":0,"metaVersion":0,"changeSeq":1}""")
        answers["POST /api/v1/containers/$notebook/key-rotations"] = Answer(200, """{"keyGeneration":1}""")
        fun create(vararg replies: Answer): Result<NotebookSnapshot> {
            asked.clear()
            replies.forEach { once += name to it }
            return engine().use { e -> runCatching { e.createNotebook(creds, "Plans") } }
        }
        fun sends() = lines().count { it == name }

        // It didn't arrive the first time, or it did and only its answer was lost.
        for (second in listOf(Answer(200), refusal(409, "version_conflict"))) {
            assertEquals("Plans", create(Answer(502), second).getOrThrow().notebook.name)
            assertEquals(2, sends())
        }
        assertEquals(503, (create(Answer(502), Answer(503)).exceptionOrNull() as ApiException).status)
        assertEquals(2, sends())
        // A clear refusal is final, also a conflict nobody here caused.
        for (clear in listOf(refusal(403, "forbidden"), refusal(409, "version_conflict"))) {
            assertEquals(clear.status, (create(clear).exceptionOrNull() as ApiException).status)
            assertEquals(1, sends())
        }
    }

    @Test
    fun aPausedOrganizationIsAnOutage() {
        answers["GET /api/v1/containers"] = refusal(403, "org_not_active")
        val paused = assertThrows(ApiException::class.java) { client.listContainers(creds) }
        assertEquals(403 to 503, paused.status to paused.verdict)
        answers["GET /api/v1/containers"] = refusal(403, "forbidden")
        assertEquals(403, assertThrows(ApiException::class.java) { client.listContainers(creds) }.verdict)
    }

    /** A notebook this phone can write to, with [ids] queued as edits of its pages. */
    private fun queued(e: NotesSyncEngine, identity: IdentityKeyPair, vararg ids: String) {
        val key = ByteArray(32).also { rng.nextBytes(it) }
        val env = EnvelopeCrypto.sealPqEnvelope(
            contentKey = key, recipientPublicKey = identity.publicKey, orgId = "org-1", containerId = notebook,
            generation = 1L, recipientDeviceId = dev, senderPrivateKey = identity.privateKey, senderDeviceId = dev,
        )
        val b64 = Base64.getEncoder()
        answers["GET /api/v1/containers"] =
            Answer(200, """[{"id":"$notebook","kind":"personal","metaVersion":0,"changeSeq":1,"keyGeneration":1,"sharedGeneration":1}]""")
        answers["GET /api/v1/containers/$notebook/members"] =
            Answer(200, """[{"userId":"$user","username":"alice","role":"owner","approved":true}]""")
        answers["GET /api/v1/containers/$notebook/envelopes"] = Answer(
            200,
            """[{"id":"env_1","deviceId":"$dev","keyGeneration":1,"alg":"${EnvelopeCrypto.PQ_ENVELOPE_ALG}","envelope":"${b64.encodeToString(env)}"}]""",
        )
        e.loadPendingEdits(
            ids.map {
                PendingEdit(
                    containerId = notebook, objectId = it, baseVersion = 1L, idempotencyKey = "idem-$it",
                    payload = ObjectPayload.Page("T", NoteDocument.fromPlainText("x").toWireJson(), null, "a0", 0, null),
                )
            },
        )
    }

    @Test
    fun anEditTheServerCannotTakeNowStaysQueued() {
        val identity = IdentityCrypto.generatePqIdentity(random = rng)
        val (first, second) = List(2) { Ids.mint("obj", rng) }
        engine(identity).use { e ->
            // Storage full: this one waits, the next one is saved.
            for (full in listOf(refusal(413, "quota_exceeded"), refusal(409, "key_generation_stale"))) {
                queued(e, identity, first, second)
                answers["PUT /api/v1/objects/$first"] = full
                answers["PUT /api/v1/objects/$second"] = Answer(200, """{"version":2,"commitReceipt":"r"}""")
                val flush = e.flushPendingEditsDetailed(creds)
                assertEquals(listOf(first), e.pendingEditsSnapshot().map { it.objectId })
                assertEquals(1, flush.flushedCount)
                assertTrue(flush.rejectedEdits.isEmpty())
                assertTrue("${flush.keptBack}", !flush.keptBack.isNullOrBlank())
            }
            // Paused: nothing is moved out of the queue, and the rest isn't tried.
            queued(e, identity, first, second)
            answers["PUT /api/v1/objects/$first"] = refusal(403, "org_not_active")
            asked.clear()
            assertEquals(0, e.flushPendingEditsDetailed(creds).flushedCount)
            assertEquals(setOf(first, second), e.pendingEditsSnapshot().map { it.objectId }.toSet())
            assertTrue(e.rejectedEditsSnapshot().isEmpty())
            assertTrue("PUT /api/v1/objects/$second" !in lines())
        }
    }
}
