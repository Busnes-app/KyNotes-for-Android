package org.kysecurity.notes.core

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.kysecurity.notes.SignInController
import org.kysecurity.notes.keyring.ServerMode
import org.kysecurity.notes.storage.AuthMode
import org.kysecurity.notes.storage.StoredAccount
import java.io.IOException
import java.net.InetSocketAddress
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.math.abs

/** What a phone sends with its own credential, and what it does with the server's answers. */
class HostedDeviceAccessTest {
    private data class Asked(val line: String, val device: String?, val secret: String?, val scheme: String?, val cookie: String?)
    private data class Answer(val status: Int, val body: String = "{}")

    private lateinit var server: HttpServer
    private val asked = LinkedBlockingQueue<Asked>()
    private val answers = HashMap<String, Answer>()

    private val bodies = ConcurrentHashMap<String, String>()

    /** Answers made when asked for, before [answers]. */
    private val live = HashMap<String, () -> Answer>()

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
            bodies[line] = String(ex.requestBody.readBytes())
            asked += Asked(line, header("X-Kynotes-Device-Id"), header("X-Kynotes-Device-Secret"), header("X-Kynotes-Key-Scheme"), header("Cookie"))
            val a = once.firstOrNull { it.first == line }?.also(once::remove)?.second ?: live[line]?.invoke() ?: answers[line] ?: Answer(500)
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
    fun aSignOutEndsTheDeviceOnTheServerAndTellsWhatItAnswered() {
        var refusals = 0
        api.onAuthenticatedRejection = { refusals++ }
        fun answerTo(a: Answer): SignOutAnswer {
            answers[signOut] = a
            return api.revokeOwnDevice(origin, "dev-1", "sec-1")
        }
        assertEquals(SignOutAnswer.Ended, answerTo(Answer(204)))
        assertEquals(Asked(signOut, "dev-1", "sec-1", "shared-v2", null), asked.single())
        for (code in listOf("device_revoked", "device_expired", "session_revoked", "session_expired")) {
            assertEquals(code, SignOutAnswer.Ended, answerTo(refusal(401, code)))
        }
        fun isNow(serverMs: Long?) = assertTrue("the server's own clock", abs(serverMs!! - System.currentTimeMillis()) < 60_000)
        isNow((answerTo(refusal(401, "unauthenticated")) as SignOutAnswer.Unknown).serverMs)
        for (a in listOf(refusal(404, "not_found"), Answer(404, "404 page not found"), Answer(405))) {
            isNow((answerTo(a) as SignOutAnswer.NoRoute).serverMs)
        }
        // An outage or a proxy's page confirms nothing.
        val unclear = listOf(
            Answer(503), Answer(200, "<html>"), Answer(401, "<html>"), Answer(401, """{"code":"device_revoked"}"""),
            refusal(401, "something_new"), refusal(403, "device_revoked"), refusal(429, "busy"),
        )
        for (a in unclear) assertEquals("$a", SignOutAnswer.Retry, answerTo(a))
        assertEquals("not a refusal of a live session", 0, refusals)
    }

    @Test
    fun aPairedPhoneRecordsItsSignOutBeforeAnythingIsDeleted() {
        val steps = LinkedBlockingQueue<String>()
        val saved = StoredAccount(
            origin = origin, pin = null, authMode = AuthMode.PAIRED_DEVICE, userId = "usr-1",
            username = "alice", role = "paired device", sessionCookie = "", csrfToken = "", deviceId = "dev-1",
            deviceSecret = "sec-1", deviceFingerprint = "fp-1", devicePrivateKeyB64 = "priv-1",
        )
        val controller = SignInController(
            authApi = api,
            loadSession = { saved },
            saveSession = {},
            clearSession = {},
            recordSignOut = { steps += "record ${it.deviceId}" },
            finishWipes = { steps += "delete"; true },
            wipesUnreadable = { false },
            advertisesKeyring = { _, _ -> ServerMode.UNKNOWN },
            scope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
        )
        controller.signOut()
        assertEquals(listOf("record dev-1", "delete"), List(2) { steps.poll(5, TimeUnit.SECONDS) })
        assertNull(controller.account.value)
    }

    @Test
    fun aPairedPhoneIsErasedOnlyOnceTwoEndpointsSayThatItWasRemoved() {
        val saved = StoredAccount(
            origin = origin, pin = null, authMode = AuthMode.PAIRED_DEVICE, userId = "usr-1",
            username = "alice", role = "paired device", sessionCookie = "", csrfToken = "", deviceId = "dev-1",
            deviceSecret = "sec-1", deviceFingerprint = "fp-1", devicePrivateKeyB64 = "priv-1",
        )
        val steps = LinkedBlockingQueue<String>()
        var recordable = true
        fun controller(account: StoredAccount = saved) = SignInController(
            authApi = api,
            loadSession = { account },
            saveSession = {},
            clearSession = {},
            recordSignOut = { steps += "sign-out" },
            recordRemoval = { if (recordable) steps += "record ${it.deviceId}" else throw IOException("full") },
            finishWipes = { steps += "delete"; true },
            wipesUnreadable = { false },
            advertisesKeyring = { _, _ -> ServerMode.UNKNOWN },
            scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
            ioDispatcher = Dispatchers.Unconfined, // everything has happened when the request returns
        )
        val list = "GET /api/v1/containers"
        val pending = "GET /api/v1/sync/pending"
        val identity = "GET /api/v1/me/identity"
        val removed = refusal(401, "device_revoked")
        fun refuse(a: Answer, b: Answer, c: Answer) {
            answers[list] = a
            answers[pending] = b
            answers[identity] = c
            assertThrows(IOException::class.java) { client.listContainers(creds) }
        }

        val controller = controller()
        val others = listOf(
            Answer(200, "[]"), Answer(503), Answer(401, "<html>"), Answer(404), refusal(403, "device_revoked"), refusal(403, "org_not_active"),
            refusal(401, "unauthenticated"), refusal(401, "session_revoked"), refusal(401, "session_expired"), refusal(401, "device_expired"),
        )
        for (other in others) {
            if (other.status != 200) refuse(other, removed, removed)
            refuse(removed, other, removed)
            refuse(removed, removed, other)
        }
        recordable = false
        refuse(removed, removed, removed)
        assertEquals("nothing is deleted", emptyList<String>(), steps.toList())
        assertEquals("dev-1", controller.account.value?.deviceId)

        // Another sign-in than the one the server refused stays. (Each asks for itself at its start.)
        recordable = true
        answers[pending] = Answer(503)
        controller(saved.copy(deviceSecret = "sec-2"))
        refuse(removed, removed, removed)
        answers[pending] = Answer(503)
        controller(saved.copy(origin = "http://localhost:${server.address.port}"))
        refuse(removed, removed, removed)
        assertEquals(emptyList<String>(), steps.toList())

        answers[pending] = Answer(503)
        val last = controller()
        refuse(removed, removed, removed)
        assertEquals("the server needs no word of it", listOf("record dev-1", "delete"), steps.toList())
        assertNull(last.account.value)
        assertNull(last.error.value)
        refuse(removed, removed, removed)
        assertEquals("once", 2, steps.size)
    }

    private fun engine(identity: IdentityKeyPair = IdentityCrypto.generatePqIdentity(random = rng)) =
        NotesSyncEngine(client, user, dev, "org-1", identity, TrustState(), rng)

    private val created = """{"id":"$notebook","kind":"workbook","keyGeneration":0,"metaVersion":0,"changeSeq":1}"""

    @Test
    fun aNotebookWhoseKeyStepFailsIsRemovedOnlyWhileItIsBlank() {
        val delete = "DELETE /api/v1/containers/$notebook"
        answers["POST /api/v1/containers"] = Answer(201, created)
        answers[delete] = Answer(204)
        fun create(step: Answer, list: Answer): Throwable {
            asked.clear()
            answers["POST /api/v1/containers/$notebook/key-rotations"] = step
            answers["GET /api/v1/containers"] = list
            return engine().use { e -> assertThrows(IOException::class.java) { e.createNotebook(creds, "Plans") } }
        }
        for (step in listOf(refusal(403, "forbidden"), Answer(502, "<html>"))) {
            assertEquals(step.status, (create(step, Answer(200, "[$created]")) as ApiException).status)
            assertEquals(delete, lines().last())
            // Gone already: nothing to delete, and nothing left behind.
            assertEquals(step.status, (create(step, Answer(200, "[]")) as ApiException).status)
            assertTrue(delete !in lines())
        }
        // The key did arrive, somebody filled or named it, or nobody can tell: it stays, and the person hears of it.
        for (list in listOf(
            Answer(200, "[${created.replace("\"keyGeneration\":0", "\"keyGeneration\":1")}]"),
            Answer(200, "[${created.replace("\"changeSeq\":1", "\"changeSeq\":2")}]"),
            Answer(200, "[${created.replace("\"metaVersion\":0", "\"metaVersion\":1")}]"),
            Answer(503),
        )) {
            val told = create(Answer(502, "<html>"), list)
            assertTrue("$told", told.message.orEmpty().contains("may be left"))
            assertTrue(delete !in lines())
        }
        // The server names another number than the key was sealed for: no such key exists.
        val other = create(Answer(200, """{"keyGeneration":7}"""), Answer(200, "[${created.replace("\"keyGeneration\":0", "\"keyGeneration\":7")}]"))
        assertTrue("$other", other.message.orEmpty().contains("may be left"))
        // It could not be deleted.
        answers[delete] = refusal(403, "reauthentication_required")
        assertTrue(create(Answer(502, "<html>"), Answer(200, "[$created]")).message.orEmpty().contains("may be left"))
    }

    @Test
    fun aNewNotebookNeverTakesThePlaceOfOneThePhoneKnows() {
        val rotation = "POST /api/v1/containers/$notebook/key-rotations"
        val known = ContainerTrustFloor(
            keyGeneration = 3L, sharedGeneration = 1L, migratedV2 = true, stewardsEstablished = true,
            authorizedStewards = setOf("usr_other"), retired = 2L, digests = mapOf(3L to "ab"),
        )
        answers["GET /api/v1/containers"] = Answer(200, "[$created]")
        for (step in listOf(Answer(200, """{"keyGeneration":1}"""), Answer(502, "<html>"))) {
            for (id in listOf(notebook, "../$notebook")) {
                asked.clear()
                answers["POST /api/v1/containers"] = Answer(201, created.replace(notebook, id))
                answers[rotation] = step
                val trust = TrustState()
                trust.containers[notebook] = known
                var saved = 0
                NotesSyncEngine(client, user, dev, "org-1", IdentityCrypto.generatePqIdentity(random = rng), trust, rng, saveTrust = { saved++ })
                    .use { e -> assertThrows(IOException::class.java) { e.createNotebook(creds, "Plans") } }
                assertEquals(mapOf(notebook to known), trust.containers.toMap())
                assertEquals(0, saved)
                assertEquals("neither keyed nor deleted", listOf("POST /api/v1/containers"), lines())
            }
        }
    }

    @Test
    fun theAppMayEndAtAnyStepOfANewNotebook() {
        val identity = IdentityCrypto.generatePqIdentity(random = rng)
        val rotation = "POST /api/v1/containers/$notebook/key-rotations"
        val name = "PATCH /api/v1/containers/$notebook"
        var disk = TrustStateCodec.serialize(TrustState())
        fun engine(save: (TrustState) -> Unit = { disk = TrustStateCodec.serialize(it) }) =
            NotesSyncEngine(client, user, dev, "org-1", identity, TrustStateCodec.parse(disk, user), rng, saveTrust = save)
        fun list(gen: Int) =
            """[{"id":"$notebook","kind":"workbook","keyGeneration":$gen,"sharedGeneration":$gen,"metaVersion":0,"changeSeq":1,"metaCiphertext":""}]"""
        answers["POST /api/v1/containers"] = Answer(201, created)
        answers["GET /api/v1/containers/$notebook/members"] =
            Answer(200, """[{"userId":"$user","username":"alice","role":"owner","approved":true}]""")
        answers["GET /api/v1/containers/$notebook/changes"] = Answer(200, """{"changes":[],"nextCursor":"0","hasMore":false}""")
        answers["GET /api/v1/containers/$notebook/envelopes"] = Answer(200, "[]")
        var atRotation = ""
        var atName = ""
        live[rotation] = { atRotation = disk; Answer(200, """{"keyGeneration":1}""") }
        live[name] = { atName = disk; Answer(200) }
        engine().use { it.createNotebook(creds, "Plans") }
        fun floor() = TrustStateCodec.parse(disk, user).containers[notebook]

        // Before the server had the key: its blank notebook is no step back.
        disk = atRotation
        assertNull(floor())
        answers["GET /api/v1/containers"] = Answer(200, list(0))
        assertEquals(notebook, engine().use { it.syncAll(creds) }.single().notebook.id)

        // The server has the key, and the phone could not store that: its own envelope opens the notebook.
        disk = atRotation
        asked.clear()
        answers["GET /api/v1/containers"] = Answer(200, list(1))
        engine(save = { throw IOException("The app ended") }).use { e -> assertThrows(IOException::class.java) { e.createNotebook(creds, "Plans") } }
        assertTrue("nothing is written with it", name !in lines())
        live["GET /api/v1/containers/$notebook/envelopes"] = { Answer(200, "[${sentEnvelope().put("id", "env_1")}]") }
        assertFalse(engine().use { it.syncAll(creds) }.single().waitsForKey)
        assertEquals(1L, floor()?.keyGeneration)

        // Stored: before the name was sent.
        disk = atName
        assertEquals(1L to setOf(1L), floor()?.let { it.keyGeneration to it.digests.keys })
    }

    @Test
    fun aNotebooksNameIsSentOnceMoreWhenTheAnswerIsUnclear() {
        val name = "PATCH /api/v1/containers/$notebook"
        val identity = IdentityCrypto.generatePqIdentity(random = rng)
        answers["POST /api/v1/containers"] = Answer(201, created)
        answers["POST /api/v1/containers/$notebook/key-rotations"] = Answer(200, """{"keyGeneration":1}""")
        answers["GET /api/v1/containers/$notebook/members"] =
            Answer(200, """[{"userId":"$user","username":"alice","role":"owner","approved":true}]""")
        answers["GET /api/v1/containers/$notebook/changes"] = Answer(200, """{"changes":[],"nextCursor":"0","hasMore":false}""")
        fun list(meta: String) =
            Answer(200, """[{"id":"$notebook","kind":"workbook","keyGeneration":1,"sharedGeneration":1,"metaVersion":1,"changeSeq":2,"metaCiphertext":"$meta"}]""")
        fun create(vararg replies: Answer): Result<NotebookSnapshot> {
            asked.clear()
            replies.forEach { once += name to it }
            return engine(identity).use { e -> runCatching { e.createNotebook(creds, "Plans") } }
        }
        fun sends() = lines().count { it == name }

        // It didn't arrive the first time.
        assertEquals("Plans", create(Answer(502), Answer(200)).getOrThrow().notebook.name)
        assertEquals(2, sends())
        // It did, and only its answer was lost: the server has the very name this app sent.
        live["GET /api/v1/containers"] = { list(JSONObject(bodies.getValue(name)).getString("metaCiphertext")) }
        assertEquals("Plans", create(Answer(502), refusal(409, "version_conflict")).getOrThrow().notebook.name)
        assertEquals(2, sends())
        // Another device was faster: its name is shown, not ours.
        live["GET /api/v1/containers/$notebook/envelopes"] = {
            Answer(200, "[${sentEnvelope().put("id", "env_1")}]")
        }
        live["GET /api/v1/containers"] = {
            val opened = EnvelopeCrypto.openPqEnvelope(
                envelope = Base64.getDecoder().decode(sentEnvelope().getString("envelope")), recipientPrivateKey = identity.privateKey,
                senderPublicKey = identity.publicKey, orgId = "org-1", containerId = notebook, generation = 1L,
                recipientDeviceId = dev,
            )
            val meta = JSONObject().put("name", "Trips").put("objects", 2).toString().toByteArray()
            list(Base64.getEncoder().encodeToString(NoteCrypto.sealContent(opened, notebook, notebook, ContentKind.CONTAINER_META, meta, random = rng)))
        }
        assertEquals("Trips", create(Answer(502), refusal(409, "version_conflict")).getOrThrow().notebook.name)
        // Nobody can tell whose name it has.
        live["GET /api/v1/containers"] = { Answer(503) }
        assertEquals(503, (create(Answer(502), refusal(409, "version_conflict")).exceptionOrNull() as ApiException).status)

        assertEquals(503, (create(Answer(502), Answer(503)).exceptionOrNull() as ApiException).status)
        assertEquals(2, sends())
        // A clear refusal is final, also a conflict nobody here caused.
        for (clear in listOf(refusal(403, "forbidden"), refusal(409, "version_conflict"))) {
            assertEquals(clear.status, (create(clear).exceptionOrNull() as ApiException).status)
            assertEquals(1, sends())
        }
    }

    private fun sentEnvelope() =
        JSONObject(bodies.getValue("POST /api/v1/containers/$notebook/key-rotations")).getJSONArray("envelopes").getJSONObject(0)

    @Test
    fun aPageTheServerCannotTakeNowIsQueuedWithItsReason() {
        val identity = IdentityCrypto.generatePqIdentity(random = rng)
        val id = Ids.mint("obj", rng)
        val page = NotePage(id, "T", NoteDocument.fromPlainText("x").toWireJson(), null, "a0", 0, 1L, "", null)
        engine(identity).use { e ->
            queued(e, identity)
            // Too large, storage full, or a conflict that a fresh key doesn't end.
            for (full in listOf(refusal(413, "quota_exceeded"), refusal(409, "already_exists"))) {
                answers["PUT /api/v1/objects/$id"] = full
                val kept = e.savePage(creds, notebook, page) as PageSaveOutcome.QueuedOffline
                assertTrue("${kept.reason}", !kept.reason.isNullOrBlank())
                assertEquals(listOf(id), e.pendingEditsSnapshot().map { it.objectId })
                // It is tried again, and leaves the queue once the server takes it.
                assertTrue(!e.flushPendingEditsDetailed(creds).keptBack.isNullOrBlank())
                answers["PUT /api/v1/objects/$id"] = Answer(200, """{"version":2,"commitReceipt":"r"}""")
                assertEquals(1, e.flushPendingEdits(creds))
                assertTrue(e.pendingEditsSnapshot().isEmpty())
            }
            // No answer has no reason, and a refusal for good is reported as before.
            answers["PUT /api/v1/objects/$id"] = Answer(503)
            assertNull((e.savePage(creds, notebook, page) as PageSaveOutcome.QueuedOffline).reason)
            answers["PUT /api/v1/objects/$id"] = refusal(403, "forbidden")
            assertThrows(ApiException::class.java) { e.savePage(creds, notebook, page) }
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
            // Paused, or the network was too slow for the server: nothing is moved out of the queue, and the rest isn't tried.
            for (wait in listOf(refusal(403, "org_not_active"), refusal(408, "request_timeout"))) {
                queued(e, identity, first, second)
                answers["PUT /api/v1/objects/$first"] = wait
                asked.clear()
                assertEquals(0, e.flushPendingEditsDetailed(creds).flushedCount)
                assertEquals(setOf(first, second), e.pendingEditsSnapshot().map { it.objectId }.toSet())
                assertTrue(e.rejectedEditsSnapshot().isEmpty())
                assertTrue("PUT /api/v1/objects/$second" !in lines())
            }
        }
    }
}
