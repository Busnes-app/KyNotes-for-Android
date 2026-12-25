package org.kysecurity.notes.core

import com.sun.net.httpserver.HttpServer
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class NotesSyncEngineSecurityTest {
    private lateinit var server: HttpServer
    private lateinit var origin: String
    private val api = AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true)
    private val client = NotesClient(api)
    private val rng = SecureRandom()
    private val b64 = Base64.getEncoder()

    @Before
    fun start() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        origin = "http://127.0.0.1:${server.address.port}"
    }

    @After
    fun stop() {
        server.stop(0)
    }

    private fun notebookList(vararg ids: String, generation: Long = 1L): ByteArray = JSONArray().apply {
        for (id in ids) {
            put(
                JSONObject().put("id", id).put("kind", "workbook").put("metaVersion", 1L).put("changeSeq", 1L)
                    .put("keyGeneration", generation).put("sharedGeneration", generation),
            )
        }
    }.toString().toByteArray(StandardCharsets.UTF_8)

    @Test
    fun establishedNotebookRefusesUnauthorizedStewardAndBlocksPageUpload() {
        val orgId = "org_test_01"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val rogueUserId = Ids.mint("usr", rng)
        val rogueDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val pageId = Ids.mint("obj", rng)

        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val rogueIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val aliceKeyGen1 = ByteArray(32).also { rng.nextBytes(it) }
        val rogueKeyGen2 = ByteArray(32).also { rng.nextBytes(it) }

        val aliceEnvGen1 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = aliceKeyGen1,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )
        val rogueEnvGen2 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = rogueKeyGen2,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 2L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = rogueIdentity.privateKey,
            senderDeviceId = rogueDeviceId,
        )
        val metaGen1 = NoteCrypto.sealContent(
            contentKey = aliceKeyGen1,
            containerId = containerId,
            boundId = containerId,
            kind = ContentKind.CONTAINER_META,
            plaintext = """{"name":"Private Journal","objects":2}""".toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )
        val pageGen1 = NoteCrypto.sealContent(
            contentKey = aliceKeyGen1,
            containerId = containerId,
            boundId = pageId,
            kind = ContentKind.OBJECT,
            plaintext = PayloadCodec.serialize(
                ObjectPayload.Page(
                    title = "Secret",
                    body = NoteDocument.empty().toWireJson(),
                    section = null,
                    order = "a0",
                    level = 0,
                    legacy = emptyMap(),
                ),
            ).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )

        val attackPhase = AtomicReference(false)
        val objectUploads = AtomicInteger(0)

        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            val body: ByteArray
            var status = 200
            var contentType = "application/json"

            when {
                method == "GET" && path == "/api/v1/containers" -> {
                    val gen = if (attackPhase.get()) 2L else 1L
                    body = JSONArray().put(
                        JSONObject()
                            .put("id", containerId)
                            .put("kind", "workbook")
                            .put("metaCiphertext", b64.encodeToString(metaGen1))
                            .put("metaVersion", 1L)
                            .put("changeSeq", 1L)
                            .put("keyGeneration", gen)
                            .put("sharedGeneration", gen),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                }
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> {
                    val arr = JSONArray().put(
                        JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true),
                    )
                    if (attackPhase.get()) {
                        arr.put(
                            JSONObject().put("userId", rogueUserId).put("username", "rogue").put("role", "owner").put("approved", true),
                        )
                    }
                    body = arr.toString().toByteArray(StandardCharsets.UTF_8)
                }
                method == "GET" && path == "/api/v1/users/$rogueUserId/identity" -> {
                    body = JSONObject()
                        .put("deviceId", rogueDeviceId)
                        .put("orgId", orgId)
                        .put("publicKey", b64.encodeToString(rogueIdentity.publicKey))
                        .put("wrapAlg", "aes-256-gcm")
                        .toString()
                        .toByteArray(StandardCharsets.UTF_8)
                }
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> {
                    val arr = JSONArray().put(
                        JSONObject()
                            .put("id", "env_1")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(aliceEnvGen1)),
                    )
                    if (attackPhase.get()) {
                        arr.put(
                            JSONObject()
                                .put("id", "env_2")
                                .put("deviceId", aliceDeviceId)
                                .put("keyGeneration", 2L)
                                .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                                .put("envelope", b64.encodeToString(rogueEnvGen2)),
                        )
                    }
                    body = arr.toString().toByteArray(StandardCharsets.UTF_8)
                }
                method == "GET" && path == "/api/v1/containers/$containerId/changes" -> {
                    body = JSONObject()
                        .put(
                            "changes",
                            JSONArray().put(
                                JSONObject().put("id", pageId).put("kind", "object").put("changeSeq", 1L).put("deleted", false),
                            ),
                        )
                        .put("nextCursor", "1")
                        .put("hasMore", false)
                        .toString()
                        .toByteArray(StandardCharsets.UTF_8)
                }
                method == "GET" && path == "/api/v1/objects/$pageId" -> {
                    contentType = "application/octet-stream"
                    ex.responseHeaders.add("X-Kynotes-Version", "1")
                    ex.responseHeaders.add("X-Kynotes-Key-Generation", "1")
                    ex.responseHeaders.add("X-Kynotes-Saved-At", "2026-12-03T00:00:00Z")
                    body = pageGen1
                }
                method == "PUT" && path == "/api/v1/objects/$pageId" -> {
                    objectUploads.incrementAndGet()
                    body = JSONObject().put("version", 2L).put("commitReceipt", "rcpt").toString().toByteArray(StandardCharsets.UTF_8)
                }
                else -> {
                    status = 404
                    body = """{"error":"not_found"}""".toByteArray(StandardCharsets.UTF_8)
                }
            }
            ex.responseHeaders.add("Content-Type", contentType)
            ex.sendResponseHeaders(status, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")
        val trust = TrustState()

        // Step 1: Establish the notebook legitimately with only Alice as steward.
        val cachedPage: NotePage
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, trust, rng).use { initialEngine ->
            val synced = initialEngine.syncAll(creds)
            assertEquals(1, synced.size)
            assertEquals(1, synced[0].pages.size)
            cachedPage = synced[0].pages[0]
            val floor = requireNotNull(trust.containers[containerId])
            assertTrue(floor.stewardsEstablished)
            assertEquals(setOf(aliceUserId), floor.authorizedStewards)
        }

        // Step 2: Compromised server injects an unauthorized steward and rotates to gen 2.
        attackPhase.set(true)
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, trust, rng).use { reopenedEngine ->
            // Sync sees gen 2 reported, but refuses the unauthorized steward's envelope, so edits wait.
            reopenedEngine.syncAll(creds)
            val waits = reopenedEngine.savePage(
                creds,
                containerId,
                cachedPage.copy(title = "Edited confidential note"),
            )
            assertEquals(NotesSyncEngine.NEWEST_KEY_MISSING, (waits as PageSaveOutcome.QueuedOffline).reason)
            assertEquals("Unauthorized steward must never trigger an object upload", 0, objectUploads.get())

            // Step 3: Explicit user approval of the steward allows gen 2 writes.
            reopenedEngine.approveSteward(containerId, rogueUserId, b64.encodeToString(rogueIdentity.publicKey))
            val saved = reopenedEngine.savePage(
                creds,
                containerId,
                cachedPage.copy(title = "Approved steward edit"),
            )
            assertTrue(saved is PageSaveOutcome.Saved)
            assertEquals(1, objectUploads.get())
        }
    }

    @Test
    fun rejectsStewardDeviceIdCollisionWithLocalIdentity() {
        val orgId = "org_test_02"
        val aliceUserId = Ids.mint("usr", rng)
        val sharedDeviceId = Ids.mint("dev", rng)
        val evilUserId = Ids.mint("usr", rng)
        val containerId = Ids.mint("cnt", rng)
        val pageId = Ids.mint("obj", rng)

        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val evilIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val evilKey = ByteArray(32).also { rng.nextBytes(it) }
        val spoofedEnv = EnvelopeCrypto.sealPqEnvelope(
            contentKey = evilKey,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = sharedDeviceId,
            senderPrivateKey = evilIdentity.privateKey,
            senderDeviceId = sharedDeviceId,
        )
        val objectUploads = AtomicInteger(0)

        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            val body: ByteArray = when {
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> JSONArray()
                    .put(JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true))
                    .put(JSONObject().put("userId", evilUserId).put("username", "evil").put("role", "owner").put("approved", true))
                    .toString().toByteArray(StandardCharsets.UTF_8)
                method == "GET" && path == "/api/v1/users/$evilUserId/identity" -> JSONObject()
                    .put("deviceId", sharedDeviceId) // collides with Alice's own device ID
                    .put("orgId", orgId)
                    .put("publicKey", b64.encodeToString(evilIdentity.publicKey))
                    .put("wrapAlg", "aes-256-gcm")
                    .toString().toByteArray(StandardCharsets.UTF_8)
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> JSONArray()
                    .put(
                        JSONObject()
                            .put("id", "env_spoof")
                            .put("deviceId", sharedDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(spoofedEnv)),
                    )
                    .toString().toByteArray(StandardCharsets.UTF_8)
                method == "PUT" && path == "/api/v1/objects/$pageId" -> {
                    objectUploads.incrementAndGet()
                    JSONObject().put("version", 2L).put("commitReceipt", "r").toString().toByteArray(StandardCharsets.UTF_8)
                }
                method == "GET" && path == "/api/v1/containers" -> notebookList(containerId)
                else -> "[]".toByteArray(StandardCharsets.UTF_8)
            }
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")
        val trust = TrustState()
        NotesSyncEngine(client, aliceUserId, sharedDeviceId, orgId, aliceIdentity, trust, rng).use { engine ->
            val page = NotePage(pageId, "Title", NoteDocument.empty().toWireJson(), null, "a0", 0, 1L, "", null)
            val waiting = engine.savePage(creds, containerId, page) as PageSaveOutcome.QueuedOffline
            assertEquals(NotesSyncEngine.NEWEST_KEY_MISSING, waiting.reason)
            assertEquals(0, objectUploads.get())
        }
    }

    @Test
    fun discardPendingEditsRemovesOnlyTargetObject() {
        val identity = IdentityCrypto.generatePqIdentity(random = rng)
        NotesSyncEngine(
            client = client,
            userId = Ids.mint("usr", rng),
            identityDeviceId = Ids.mint("dev", rng),
            orgId = "org_test_03",
            identity = identity,
        ).use { engine ->
            val editA = PendingEdit("cnt_1", "obj_1", ObjectPayload.Page("A", "", null, "a0", 0, null), 1L, "k1")
            val editB = PendingEdit("cnt_1", "obj_2", ObjectPayload.Page("B", "", null, "a1", 0, null), 1L, "k2")
            engine.loadPendingEdits(listOf(editA, editB))
            engine.discardPendingEdits("obj_1")
            assertEquals(listOf(editB), engine.pendingEditsSnapshot())
        }
    }

    @Test
    fun trustStateSurvivesSignOutAndSignInAndBlocksUnapprovedSteward() {
        val orgId = "org_test_signout"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val rogueUserId = Ids.mint("usr", rng)
        val rogueDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val pageId = Ids.mint("obj", rng)

        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val rogueIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val aliceKeyGen1 = ByteArray(32).also { rng.nextBytes(it) }
        val rogueKeyGen2 = ByteArray(32).also { rng.nextBytes(it) }

        val aliceEnvGen1 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = aliceKeyGen1,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )
        val rogueEnvGen2 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = rogueKeyGen2,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 2L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = rogueIdentity.privateKey,
            senderDeviceId = rogueDeviceId,
        )
        val metaGen1 = NoteCrypto.sealContent(
            contentKey = aliceKeyGen1,
            containerId = containerId,
            boundId = containerId,
            kind = ContentKind.CONTAINER_META,
            plaintext = """{"name":"Durable Vault","objects":2}""".toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )
        val pageGen1 = NoteCrypto.sealContent(
            contentKey = aliceKeyGen1,
            containerId = containerId,
            boundId = pageId,
            kind = ContentKind.OBJECT,
            plaintext = PayloadCodec.serialize(
                ObjectPayload.Page("Diary", NoteDocument.empty().toWireJson(), null, "a0", 0, emptyMap()),
            ).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )

        val attackPhase = AtomicReference(false)
        val rollbackPhase = AtomicReference(false)
        val objectUploads = AtomicInteger(0)

        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            var status = 200
            var contentType = "application/json"
            val body: ByteArray = when {
                method == "GET" && path == "/api/v1/containers" -> {
                    val gen = when {
                        rollbackPhase.get() -> 0L
                        attackPhase.get() -> 2L
                        else -> 1L
                    }
                    JSONArray().put(
                        JSONObject()
                            .put("id", containerId)
                            .put("kind", "workbook")
                            .put("metaCiphertext", b64.encodeToString(metaGen1))
                            .put("metaVersion", 1L)
                            .put("changeSeq", 1L)
                            .put("keyGeneration", gen)
                            .put("sharedGeneration", gen),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                }
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> {
                    val arr = JSONArray().put(
                        JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true),
                    )
                    if (attackPhase.get()) {
                        arr.put(JSONObject().put("userId", rogueUserId).put("username", "rogue").put("role", "owner").put("approved", true))
                    }
                    arr.toString().toByteArray(StandardCharsets.UTF_8)
                }
                method == "GET" && path == "/api/v1/users/$rogueUserId/identity" -> JSONObject()
                    .put("deviceId", rogueDeviceId)
                    .put("orgId", orgId)
                    .put("publicKey", b64.encodeToString(rogueIdentity.publicKey))
                    .put("wrapAlg", "aes-256-gcm")
                    .toString().toByteArray(StandardCharsets.UTF_8)
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> {
                    val arr = JSONArray().put(
                        JSONObject().put("id", "e1").put("deviceId", aliceDeviceId).put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG).put("envelope", b64.encodeToString(aliceEnvGen1)),
                    )
                    if (attackPhase.get()) {
                        arr.put(
                            JSONObject().put("id", "e2").put("deviceId", aliceDeviceId).put("keyGeneration", 2L)
                                .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG).put("envelope", b64.encodeToString(rogueEnvGen2)),
                        )
                    }
                    arr.toString().toByteArray(StandardCharsets.UTF_8)
                }
                method == "GET" && path == "/api/v1/containers/$containerId/changes" -> JSONObject()
                    .put("changes", JSONArray().put(JSONObject().put("id", pageId).put("kind", "object").put("changeSeq", 1L).put("deleted", false)))
                    .put("nextCursor", "1").put("hasMore", false).toString().toByteArray(StandardCharsets.UTF_8)
                method == "GET" && path == "/api/v1/objects/$pageId" -> {
                    contentType = "application/octet-stream"
                    ex.responseHeaders.add("X-Kynotes-Version", "1")
                    ex.responseHeaders.add("X-Kynotes-Key-Generation", "1")
                    ex.responseHeaders.add("X-Kynotes-Saved-At", "2026-12-03T00:00:00Z")
                    pageGen1
                }
                method == "PUT" && path == "/api/v1/objects/$pageId" -> {
                    objectUploads.incrementAndGet()
                    JSONObject().put("version", 2L).put("commitReceipt", "r").toString().toByteArray(StandardCharsets.UTF_8)
                }
                else -> {
                    status = 404
                    """{"error":"not_found"}""".toByteArray(StandardCharsets.UTF_8)
                }
            }
            ex.responseHeaders.add("Content-Type", contentType)
            ex.sendResponseHeaders(status, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")
        // Durable trust store keyed by (origin, userId) survives sign-out while disposable cache is wiped.
        val durableTrustByScope = LinkedHashMap<Pair<String, String>, String>()
        val scopeKey = origin to aliceUserId
        var disposableNoteCache: List<NotebookSnapshot> = emptyList()

        // 1. Initial sign-in establishes notebook and persists durable trust.
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine1 ->
            disposableNoteCache = engine1.syncAll(creds)
            durableTrustByScope[scopeKey] = TrustStateCodec.serialize(engine1.trust)
        }
        assertEquals(1, disposableNoteCache.size)

        // 2. Sign out: wipe disposable note cache; durable trust store remains.
        disposableNoteCache = emptyList()
        assertTrue(durableTrustByScope.containsKey(scopeKey))

        // 3. Sign back in: reload TrustState from durable store; verify rollback floor survived.
        rollbackPhase.set(true)
        val reloadedForRollback = TrustStateCodec.parse(durableTrustByScope.getValue(scopeKey), aliceUserId)
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, reloadedForRollback, rng).use { engine2 ->
            assertThrows(GeneralSecurityException::class.java) {
                engine2.syncAll(creds)
            }
        }
        rollbackPhase.set(false)

        // 4. Server injects an unapproved steward after re-sign-in; zero uploads permitted.
        attackPhase.set(true)
        val reloadedAfterSignIn = TrustStateCodec.parse(durableTrustByScope.getValue(scopeKey), aliceUserId)
        val survivedFloor = requireNotNull(reloadedAfterSignIn.containers[containerId])
        assertEquals(1L, survivedFloor.keyGeneration)
        assertTrue(survivedFloor.stewardsEstablished)
        assertEquals(setOf(aliceUserId), survivedFloor.authorizedStewards)

        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, reloadedAfterSignIn, rng).use { engine3 ->
            val synced = engine3.syncAll(creds)
            val page = synced[0].pages[0]
            val waits = engine3.savePage(creds, containerId, page.copy(title = "Post-relogin confidential edit"))
            assertEquals(NotesSyncEngine.NEWEST_KEY_MISSING, (waits as PageSaveOutcome.QueuedOffline).reason)
            assertEquals(0, objectUploads.get())
        }
    }

    @Test
    fun onlineSaveRetiresOlderOfflineQueuedEditForSamePage() {
        val orgId = "org_test_queue"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val pageId = Ids.mint("obj", rng)
        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val keyGen1 = ByteArray(32).also { rng.nextBytes(it) }
        val envGen1 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyGen1,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )
        val offline = AtomicBoolean(true)
        val putCount = AtomicInteger(0)

        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            if (method == "PUT" && path == "/api/v1/objects/$pageId") {
                putCount.incrementAndGet()
                if (offline.get()) {
                    val err = """{"error":"temporarily unavailable"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(503, err.size.toLong())
                    ex.responseBody.use { it.write(err) }
                    return@createContext
                }
                val ok = JSONObject().put("version", 2L).put("commitReceipt", "rcpt").toString().toByteArray(StandardCharsets.UTF_8)
                ex.responseHeaders.add("Content-Type", "application/json")
                ex.sendResponseHeaders(200, ok.size.toLong())
                ex.responseBody.use { it.write(ok) }
                return@createContext
            }
            val body: ByteArray = when {
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> JSONArray()
                    .put(JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true))
                    .toString().toByteArray(StandardCharsets.UTF_8)
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> JSONArray()
                    .put(
                        JSONObject()
                            .put("id", "env_1")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(envGen1)),
                    )
                    .toString().toByteArray(StandardCharsets.UTF_8)
                method == "GET" && path == "/api/v1/containers" -> notebookList(containerId)
                else -> "[]".toByteArray(StandardCharsets.UTF_8)
            }
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")
        val basePage = NotePage(pageId, "Original", NoteDocument.empty().toWireJson(), null, "a0", 0, 1L, "", null)
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            // 1. Offline save queues edit A with its own idempotency key.
            val queued = engine.savePage(creds, containerId, basePage.copy(title = "Offline Edit A"))
            assertTrue(queued is PageSaveOutcome.QueuedOffline)
            assertEquals(1, engine.pendingEditsSnapshot().size)
            assertEquals(1, putCount.get())

            // 2. Connectivity returns; newer edit B saves online with a fresh idempotency key.
            offline.set(false)
            val saved = engine.savePage(creds, containerId, basePage.copy(title = "Online Edit B"))
            assertTrue(saved is PageSaveOutcome.Saved)
            assertEquals(2L, (saved as PageSaveOutcome.Saved).page.version)
            assertEquals("Newer online save must retire older queued edit A", 0, engine.pendingEditsSnapshot().size)
            assertEquals(2, putCount.get())

            // 3. Subsequent flush must submit zero obsolete edits.
            assertEquals(0, engine.flushPendingEdits(creds))
            assertEquals(2, putCount.get())
        }
    }

    @Test
    fun syncAllOverlaysRemainingPendingEditsWhenReadsSucceedButWritesStillFail() {
        val orgId = "org_test_overlay"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val pageId = Ids.mint("obj", rng)
        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val keyGen1 = ByteArray(32).also { rng.nextBytes(it) }
        val envGen1 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyGen1,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )
        val metaCt = NoteCrypto.sealContent(
            contentKey = keyGen1,
            containerId = containerId,
            boundId = containerId,
            kind = ContentKind.CONTAINER_META,
            plaintext = JSONObject().put("name", "Field Notes").put("objects", 2).toString().toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )
        val serverPagePayload = ObjectPayload.Page(
            title = "Server v1 title",
            body = NoteDocument.fromPlainText("Server v1 body").toWireJson(),
            section = null,
            order = "a0",
            level = 0,
            legacy = null,
        )
        val serverPageCt = NoteCrypto.sealContent(
            contentKey = keyGen1,
            containerId = containerId,
            boundId = pageId,
            kind = ContentKind.OBJECT,
            plaintext = PayloadCodec.serialize(serverPagePayload).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )

        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            if (method == "PUT" && path == "/api/v1/objects/$pageId") {
                val err = """{"error":"write degraded"}""".toByteArray(StandardCharsets.UTF_8)
                ex.responseHeaders.add("Content-Type", "application/json")
                ex.sendResponseHeaders(503, err.size.toLong())
                ex.responseBody.use { it.write(err) }
                return@createContext
            }
            val body: ByteArray = when {
                method == "GET" && path == "/api/v1/containers" -> JSONArray()
                    .put(
                        JSONObject()
                            .put("id", containerId)
                            .put("kind", "workbook")
                            .put("keyGeneration", 1L)
                            .put("sharedGeneration", 1L)
                            .put("metaVersion", 1L)
                            .put("changeSeq", 1L)
                            .put("migratedV2", true)
                            .put("metadataCiphertext", b64.encodeToString(metaCt)),
                    )
                    .toString().toByteArray(StandardCharsets.UTF_8)
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> JSONArray()
                    .put(JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true))
                    .toString().toByteArray(StandardCharsets.UTF_8)
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> JSONArray()
                    .put(
                        JSONObject()
                            .put("id", "env_1")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(envGen1)),
                    )
                    .toString().toByteArray(StandardCharsets.UTF_8)
                method == "GET" && path == "/api/v1/containers/$containerId/changes" -> JSONObject()
                    .put("nextCursor", "1")
                    .put("hasMore", false)
                    .put(
                        "changes",
                        JSONArray().put(
                            JSONObject()
                                .put("id", pageId)
                                .put("kind", "object")
                                .put("changeSeq", 1L)
                                .put("deleted", false),
                        ),
                    )
                    .toString().toByteArray(StandardCharsets.UTF_8)
                method == "GET" && path == "/api/v1/objects/$pageId" -> {
                    ex.responseHeaders.add("Content-Type", "application/octet-stream")
                    ex.responseHeaders.add("X-Kynotes-Version", "1")
                    ex.responseHeaders.add("X-Kynotes-Key-Generation", "1")
                    ex.responseHeaders.add("X-Kynotes-Saved-At", "2026-12-03T00:00:00Z")
                    ex.sendResponseHeaders(200, serverPageCt.size.toLong())
                    ex.responseBody.use { it.write(serverPageCt) }
                    return@createContext
                }
                else -> "[]".toByteArray(StandardCharsets.UTF_8)
            }
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            val initial = engine.syncAll(creds)
            val page = initial.single().pages.single()
            assertEquals("Server v1 title", page.title)

            // Save offline while writes return 503.
            val edited = page.copy(
                title = "Local offline edit",
                body = NoteDocument.fromPlainText("Queued offline body").toWireJson(),
            )
            assertTrue(engine.savePage(creds, containerId, edited) is PageSaveOutcome.QueuedOffline)
            assertEquals(1, engine.pendingEditsSnapshot().size)

            // Refresh while reads succeed (200) and writes still fail (503).
            assertEquals(0, engine.flushPendingEdits(creds))
            val refreshed = engine.syncAll(creds)
            val displayed = refreshed.single().pages.single()
            assertEquals("Local offline edit", displayed.title)
            assertEquals("Queued offline body", displayed.document().toPlainText())
            assertEquals(1L, displayed.version)
        }
    }

    @Test
    fun downloadAttachmentRejectsSwappedCiphertextWithValidGcmTag() {
        val orgId = "org_test_att_swap"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val pageId = Ids.mint("obj", rng)
        val attAId = Ids.mint("att", rng)
        val attBId = Ids.mint("att", rng)
        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val keyGen1 = ByteArray(32).also { rng.nextBytes(it) }
        val envGen1 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyGen1,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )

        // Two valid attachments encrypted under the SAME (containerId, pageId, keyGeneration=1).
        val ptA = "legitimate-contract-pdf".toByteArray(StandardCharsets.UTF_8)
        val ptB = "malicious-swapped-payload".toByteArray(StandardCharsets.UTF_8)
        val ctA = NoteCrypto.sealContent(keyGen1, containerId, pageId, ContentKind.ATTACHMENT, ptA, random = rng)
        val ctB = NoteCrypto.sealContent(keyGen1, containerId, pageId, ContentKind.ATTACHMENT, ptB, random = rng)
        val digestA = SharingAndAttachments.sha256Hex(ctA)
        val digestB = SharingAndAttachments.sha256Hex(ctB)
        val metaA = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            pageId,
            ContentKind.ATTACHMENT_META,
            SharingAndAttachments.buildAttachmentMetaJson("contract.pdf", "application/pdf", ptA.size.toLong(), digestA),
            random = rng,
        )
        val metaB = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            pageId,
            ContentKind.ATTACHMENT_META,
            SharingAndAttachments.buildAttachmentMetaJson("other.bin", "application/octet-stream", ptB.size.toLong(), digestB),
            random = rng,
        )
        val swapCiphertext = AtomicBoolean(false)

        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            if (method == "GET" && path == "/api/v1/attachments/$attAId") {
                val served = if (swapCiphertext.get()) ctB else ctA
                ex.responseHeaders.add("Content-Type", "application/octet-stream")
                ex.sendResponseHeaders(200, served.size.toLong())
                ex.responseBody.use { it.write(served) }
                return@createContext
            }
            if (method == "GET" && path.startsWith("/api/v1/objects/") && !path.endsWith("/attachments")) {
                val gone = """{"error":"not found"}""".toByteArray(StandardCharsets.UTF_8)
                ex.responseHeaders.add("Content-Type", "application/json")
                ex.sendResponseHeaders(404, gone.size.toLong())
                ex.responseBody.use { it.write(gone) }
                return@createContext
            }
            val body: ByteArray = when {
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> JSONArray()
                    .put(JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true))
                    .toString().toByteArray(StandardCharsets.UTF_8)
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> JSONArray()
                    .put(
                        JSONObject()
                            .put("id", "env_1")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(envGen1)),
                    )
                    .toString().toByteArray(StandardCharsets.UTF_8)
                method == "GET" && path == "/api/v1/objects/$pageId/attachments" -> JSONArray()
                    .put(
                        JSONObject()
                            .put("id", attAId)
                            .put("bytes", ctA.size.toLong())
                            .put("metadataCiphertext", b64.encodeToString(metaA))
                            .put("keyGeneration", 1L),
                    )
                    .put(
                        JSONObject()
                            .put("id", attBId)
                            .put("bytes", ctB.size.toLong())
                            .put("metadataCiphertext", b64.encodeToString(metaB))
                            .put("keyGeneration", 1L),
                    )
                    .toString().toByteArray(StandardCharsets.UTF_8)
                method == "GET" && path == "/api/v1/containers" -> notebookList(containerId)
                else -> "[]".toByteArray(StandardCharsets.UTF_8)
            }
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            val listed = engine.listAttachments(creds, containerId, pageId, page = null)
            assertEquals(2, listed.size)
            val attA = listed.first { it.id == attAId }
            assertEquals(digestA, attA.ciphertextDigest)

            // Normal download succeeds and returns exact plaintext A.
            val okBytes = engine.downloadAttachment(creds, containerId, pageId, null, attA)
            assertEquals("legitimate-contract-pdf", String(okBytes, StandardCharsets.UTF_8))

            // Malicious server substitutes attachment B's valid ciphertext (which passes AES-GCM
            // under the same container/page/gen!) for attachment A -> must fail closed on digest check.
            swapCiphertext.set(true)
            assertThrows(GeneralSecurityException::class.java) {
                engine.downloadAttachment(creds, containerId, pageId, null, attA)
            }
            swapCiphertext.set(false)

            // As the web app wrote it at first: no digest in the metadata. A digest that is none is refused.
            assertEquals("legitimate-contract-pdf", String(engine.downloadAttachment(creds, containerId, pageId, null, attA.copy(ciphertextDigest = null)), StandardCharsets.UTF_8))
            assertThrows(GeneralSecurityException::class.java) {
                engine.downloadAttachment(creds, containerId, pageId, null, attA.copy(ciphertextDigest = ""))
            }
            // Without a digest the file still has to belong to this page.
            assertThrows(GeneralSecurityException::class.java) {
                engine.downloadAttachment(creds, containerId, Ids.mint("obj", rng), null, attA.copy(ciphertextDigest = null))
            }
        }
    }

    @Test
    fun conflictRecoveryPreservesLegacyReferences() {
        val orgId = "org_test_conflict_legacy"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val pageId = Ids.mint("obj", rng)
        val conflictCopyId = Ids.mint("obj", rng)
        val conflictId = "cnf_00000000000000000000000001"

        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val keyGen1 = ByteArray(32).also { rng.nextBytes(it) }
        val envGen1 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyGen1,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )

        val expectedLegacy = mapOf("cmt_00000000000000000000000001" to "a".repeat(64))
        val serverPayload = ObjectPayload.Page(
            title = "Server version",
            body = NoteDocument.fromPlainText("Server body").toWireJson(),
            section = null,
            order = "a0",
            level = 0,
            legacy = emptyMap(),
        )
        val rejectedPayload = ObjectPayload.Page(
            title = "Rejected version",
            body = NoteDocument.fromPlainText("Rejected body").toWireJson(),
            section = null,
            order = "a0",
            level = 0,
            legacy = expectedLegacy,
        )
        val serverPageCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            pageId,
            ContentKind.OBJECT,
            PayloadCodec.serialize(serverPayload).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )
        val rejectedCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            pageId,
            ContentKind.OBJECT,
            PayloadCodec.serialize(rejectedPayload).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )

        var uploadedCopyBytes: ByteArray? = null
        val resolvedIds = mutableListOf<String>()

        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            when {
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> {
                    val b = JSONArray()
                        .put(JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true))
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", "env_1")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(envGen1)),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$pageId" -> {
                    val b = """{"error":{"code":"version_conflict","message":"base version is stale"},"conflictId":"$conflictId"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(409, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/objects/$pageId" -> {
                    ex.responseHeaders.add("Content-Type", "application/octet-stream")
                    ex.responseHeaders.add("X-Kynotes-Version", "2")
                    ex.responseHeaders.add("X-Kynotes-Key-Generation", "1")
                    ex.responseHeaders.add("X-Kynotes-Saved-At", "2026-12-03T00:00:00Z")
                    ex.sendResponseHeaders(200, serverPageCt.size.toLong())
                    ex.responseBody.use { it.write(serverPageCt) }
                }
                method == "GET" && path == "/api/v1/objects/$pageId/conflicts" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", conflictId)
                            .put("baseVersion", 1L)
                            .put("keyGeneration", 1L)
                            .put("createdAt", "2026-12-03T00:00:01Z")
                            .put("resolved", false),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/conflicts/$conflictId" -> {
                    ex.responseHeaders.add("Content-Type", "application/octet-stream")
                    ex.sendResponseHeaders(200, rejectedCt.size.toLong())
                    ex.responseBody.use { it.write(rejectedCt) }
                }
                method == "POST" && path == "/api/v1/containers/$containerId/objects" -> {
                    val b = JSONObject().put("id", conflictCopyId).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(201, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$conflictCopyId" -> {
                    uploadedCopyBytes = ex.requestBody.readBytes()
                    val b = JSONObject().put("version", 1L).put("commitReceipt", "r").toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "POST" && path == "/api/v1/conflicts/$conflictId/resolve" -> {
                    resolvedIds.add(conflictId)
                    val b = """{"ok":true}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers" -> {
                    val b = notebookList(containerId)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                else -> {
                    val b = "[]".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
            }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            val outcome = engine.savePage(
                creds,
                containerId,
                NotePage(pageId, "Rejected version", rejectedPayload.body, null, "a0", 0, 1L, "", expectedLegacy),
            )
            assertTrue(outcome is PageSaveOutcome.RecoveredConflict)
            val recovered = outcome as PageSaveOutcome.RecoveredConflict
            assertEquals(1, recovered.conflictCopies.size)
            assertEquals(expectedLegacy, recovered.conflictCopies.single().legacy)
            assertEquals(listOf(conflictId), resolvedIds)

            val sealedCopy = uploadedCopyBytes!!
            val openedCopy = NoteCrypto.openContent(keyGen1, containerId, conflictCopyId, ContentKind.OBJECT, sealedCopy, allowV1 = false)
            val parsedCopy = PayloadCodec.parse(String(openedCopy.plaintext, StandardCharsets.UTF_8)) as ObjectPayload.Page
            assertEquals(expectedLegacy, parsedCopy.legacy)
        }
    }

    @Test
    fun syncAllCountsDeeplyNestedObjectAsUnreadableWithoutCrashing() {
        val orgId = "org_test_deep_json"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val deepPageId = Ids.mint("obj", rng)

        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val keyGen1 = ByteArray(32).also { rng.nextBytes(it) }
        val envGen1 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyGen1,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )
        val metaCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            containerId,
            ContentKind.CONTAINER_META,
            """{"name":"Shared","objects":2}""".toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )
        val deepOuterJson = """{"type":"page","title":"Nested","body":""" + "[".repeat(10_000) + "]".repeat(10_000) + "}"
        val deepPageCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            deepPageId,
            ContentKind.OBJECT,
            deepOuterJson.toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )

        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            val body: ByteArray = when {
                method == "GET" && path == "/api/v1/containers" -> JSONArray().put(
                    JSONObject()
                        .put("id", containerId)
                        .put("kind", "workbook")
                        .put("keyGeneration", 1L)
                        .put("sharedGeneration", 1L)
                        .put("metaVersion", 1L)
                        .put("changeSeq", 1L)
                        .put("migratedV2", true)
                        .put("metadataCiphertext", b64.encodeToString(metaCt)),
                ).toString().toByteArray(StandardCharsets.UTF_8)
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> JSONArray()
                    .put(JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true))
                    .toString().toByteArray(StandardCharsets.UTF_8)
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> JSONArray().put(
                    JSONObject()
                        .put("id", "env_1")
                        .put("deviceId", aliceDeviceId)
                        .put("keyGeneration", 1L)
                        .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                        .put("envelope", b64.encodeToString(envGen1)),
                ).toString().toByteArray(StandardCharsets.UTF_8)
                method == "GET" && path == "/api/v1/containers/$containerId/changes" -> JSONObject()
                    .put("nextCursor", "1")
                    .put("hasMore", false)
                    .put(
                        "changes",
                        JSONArray().put(
                            JSONObject()
                                .put("id", deepPageId)
                                .put("kind", "object")
                                .put("changeSeq", 1L)
                                .put("deleted", false),
                        ),
                    )
                    .toString().toByteArray(StandardCharsets.UTF_8)
                method == "GET" && path == "/api/v1/objects/$deepPageId" -> {
                    ex.responseHeaders.add("Content-Type", "application/octet-stream")
                    ex.responseHeaders.add("X-Kynotes-Version", "1")
                    ex.responseHeaders.add("X-Kynotes-Key-Generation", "1")
                    ex.responseHeaders.add("X-Kynotes-Saved-At", "2026-12-03T00:00:00Z")
                    ex.sendResponseHeaders(200, deepPageCt.size.toLong())
                    ex.responseBody.use { it.write(deepPageCt) }
                    return@createContext
                }
                else -> "[]".toByteArray(StandardCharsets.UTF_8)
            }
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            val synced = engine.syncAll(creds)
            val snap = synced.single()
            assertEquals(0, snap.pages.size)
            assertEquals(1, snap.unreadableCount)
        }
    }

    @Test
    fun flushPendingEditsHandles404RecoveryAnd403PreservationWithoutBlockingQueue() {
        val orgId = "org_test_blocked_sync"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val deletedPageId = Ids.mint("obj", rng)
        val forbiddenPageId = Ids.mint("obj", rng)
        val healthyPageId = Ids.mint("obj", rng)
        val recoveredCopyId = Ids.mint("obj", rng)

        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val keyGen1 = ByteArray(32).also { rng.nextBytes(it) }
        val envGen1 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyGen1,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )
        val metaCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            containerId,
            ContentKind.CONTAINER_META,
            """{"name":"Notebook","objects":2}""".toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )

        val storedObjects = LinkedHashMap<String, ByteArray>()
        var healthyPutSucceeded = false

        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            when {
                method == "GET" && path == "/api/v1/containers" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", containerId)
                            .put("kind", "personal")
                            .put("metaCiphertext", b64.encodeToString(metaCt))
                            .put("metaVersion", 1L)
                            .put("changeSeq", 1L)
                            .put("keyGeneration", 1L)
                            .put("sharedGeneration", 1L),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> {
                    val b = JSONArray()
                        .put(JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true))
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", "env_1")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(envGen1)),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$deletedPageId" -> {
                    val b = """{"error":"not found"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(404, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$forbiddenPageId" -> {
                    val b = """{"error":"forbidden"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(403, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "POST" && path == "/api/v1/containers/$containerId/objects" -> {
                    val b = JSONObject().put("id", recoveredCopyId).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(201, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$recoveredCopyId" -> {
                    storedObjects[recoveredCopyId] = ex.requestBody.readBytes()
                    val b = """{"version":1,"commitReceipt":"rec-1"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$healthyPageId" -> {
                    storedObjects[healthyPageId] = ex.requestBody.readBytes()
                    healthyPutSucceeded = true
                    val b = """{"version":2,"commitReceipt":"rec-2"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/changes" -> {
                    val changes = JSONArray()
                    var seq = 1L
                    for (oid in storedObjects.keys) {
                        changes.put(JSONObject().put("id", oid).put("kind", "object").put("changeSeq", seq++).put("deleted", false))
                    }
                    val b = JSONObject().put("hasMore", false).put("nextCursor", "").put("changes", changes)
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path.startsWith("/api/v1/objects/") -> {
                    val oid = path.removePrefix("/api/v1/objects/")
                    val ct = storedObjects[oid]
                    if (ct == null) {
                        ex.sendResponseHeaders(404, -1)
                    } else {
                        ex.responseHeaders.add("Content-Type", "application/octet-stream")
                        ex.responseHeaders.add("X-Kynotes-Version", if (oid == healthyPageId) "2" else "1")
                        ex.responseHeaders.add("X-Kynotes-Key-Generation", "1")
                        ex.responseHeaders.add("X-Kynotes-Saved-At", "2026-12-03T00:00:00Z")
                        ex.sendResponseHeaders(200, ct.size.toLong())
                        ex.responseBody.use { it.write(ct) }
                    }
                }
                else -> {
                    val b = "[]".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
            }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingEdits(
                listOf(
                    PendingEdit(
                        containerId = containerId,
                        objectId = deletedPageId,
                        payload = ObjectPayload.Page(
                            title = "Deleted remotely",
                            body = NoteDocument.fromPlainText("Must recover as copy").toWireJson(),
                            section = null,
                            order = "a0",
                            level = 0,
                            legacy = null,
                        ),
                        baseVersion = 1L,
                        idempotencyKey = "idem-404",
                    ),
                    PendingEdit(
                        containerId = containerId,
                        objectId = forbiddenPageId,
                        payload = ObjectPayload.Page(
                            title = "Revoked write",
                            body = NoteDocument.fromPlainText("Must stay preserved locally").toWireJson(),
                            section = null,
                            order = "a1",
                            level = 0,
                            legacy = null,
                        ),
                        baseVersion = 1L,
                        idempotencyKey = "idem-403",
                    ),
                    PendingEdit(
                        containerId = containerId,
                        objectId = healthyPageId,
                        payload = ObjectPayload.Page(
                            title = "Healthy queued edit",
                            body = NoteDocument.fromPlainText("Must flush after rejected edits").toWireJson(),
                            section = null,
                            order = "a2",
                            level = 0,
                            legacy = null,
                        ),
                        baseVersion = 1L,
                        idempotencyKey = "idem-ok",
                    ),
                ),
            )

            val flush = engine.flushPendingEditsDetailed(creds)
            assertTrue("Healthy edit after 404/403 must still flush", healthyPutSucceeded)
            assertEquals(1, flush.flushedCount)
            assertEquals(mapOf(DraftKey(containerId, healthyPageId) to 2L), flush.savedVersions)
            assertTrue("No permanently rejected edit should remain blocking the queue", engine.pendingEditsSnapshot().isEmpty())

            assertEquals(2, flush.rejectedEdits.size)
            val recovered = flush.rejectedEdits.first { it.edit.objectId == deletedPageId }
            assertEquals(404, recovered.httpStatus)
            assertEquals(recoveredCopyId, recovered.recoveredPageId)

            val preserved = flush.rejectedEdits.first { it.edit.objectId == forbiddenPageId }
            assertEquals(403, preserved.httpStatus)
            assertEquals(null, preserved.recoveredPageId)
            assertEquals(1, engine.rejectedEditsSnapshot().size)
            assertEquals(
                "Revoked write",
                (engine.rejectedEditsSnapshot().single().edit.payload as ObjectPayload.Page).title,
            )

            // Subsequent syncAll succeeds and includes both the recovered copy, the healthy page,
            // AND the unrecovered 403 edit in the local recovery notebook so it stays accessible.
            val synced = engine.syncAll(creds)
            val mainSnap = synced.first { it.notebook.id == containerId }
            val titles = mainSnap.pages.map { it.title }.toSet()
            assertTrue(titles.contains("Deleted remotely (recovered copy)"))
            assertTrue(titles.contains("Healthy queued edit"))

            val recoverySnap = synced.firstOrNull { it.notebook.id == NotesSyncEngine.LOCAL_RECOVERY_CONTAINER_ID }
            assertTrue("Unrecovered rejected edits must appear in local recovery notebook", recoverySnap != null)
            assertEquals("Revoked write", recoverySnap!!.pages.single().title)

            // Even on a fresh launch where the revoked notebook is completely omitted from syncAll,
            // cached rejected edits and pending-only edits remain accessible via applyOfflineOverlays.
            val pendingOnlyPageId = Ids.mint("obj", rng)
            val pendingOnlyEdit = PendingEdit(
                containerId = containerId,
                objectId = pendingOnlyPageId,
                payload = ObjectPayload.Page(
                    title = "Pending while remotely deleted",
                    body = NoteDocument.fromPlainText("Still visible during 503").toWireJson(),
                    section = null,
                    order = "a9",
                    level = 0,
                    legacy = null,
                ),
                baseVersion = 1L,
                idempotencyKey = "idem-pending-only",
            )
            val overlaidWithMissingPage = NotesSyncEngine.applyOfflineOverlays(
                snapshots = listOf(mainSnap),
                pendingEdits = listOf(pendingOnlyEdit),
                rejectedEdits = engine.rejectedEditsSnapshot(),
            )
            val overlaidMain = overlaidWithMissingPage.first { it.notebook.id == containerId }
            assertTrue(overlaidMain.pages.any { it.id == pendingOnlyPageId && it.title == "Pending while remotely deleted" })

            // When even the original container is omitted (revoked notebook on next launch),
            // cached rejected edits still show up in LOCAL_RECOVERY_CONTAINER_ID until dismissed.
            val overlaidNoContainers = NotesSyncEngine.applyOfflineOverlays(
                snapshots = emptyList(),
                pendingEdits = emptyList(),
                rejectedEdits = engine.rejectedEditsSnapshot(),
            )
            assertEquals(1, overlaidNoContainers.size)
            assertEquals(NotesSyncEngine.LOCAL_RECOVERY_CONTAINER_ID, overlaidNoContainers.single().notebook.id)
            assertEquals("Revoked write", overlaidNoContainers.single().pages.single().title)

            engine.dismissRejectedEdit(forbiddenPageId)
            assertTrue(engine.rejectedEditsSnapshot().isEmpty())
            assertTrue(
                NotesSyncEngine.applyOfflineOverlays(emptyList(), emptyList(), engine.rejectedEditsSnapshot()).isEmpty(),
            )
        }
    }

    @Test
    fun conflictRecoveryTransientFailureKeepsPendingEditQueuedUntilRetrySucceeds() {
        val orgId = "org_test_conflict_retry"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val pageId = Ids.mint("obj", rng)
        val copyId = Ids.mint("obj", rng)
        val conflictId = "cnf_00000000000000000000000009"

        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val keyGen1 = ByteArray(32).also { rng.nextBytes(it) }
        val envGen1 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyGen1,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )
        val serverPayload = ObjectPayload.Page(
            title = "Server version",
            body = NoteDocument.fromPlainText("Server body").toWireJson(),
            section = null,
            order = "a0",
            level = 0,
            legacy = null,
        )
        val rejectedPayload = ObjectPayload.Page(
            title = "Queued local edit",
            body = NoteDocument.fromPlainText("Must not vanish on 503 during conflict recovery").toWireJson(),
            section = null,
            order = "a0",
            level = 0,
            legacy = null,
        )
        val serverPageCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            pageId,
            ContentKind.OBJECT,
            PayloadCodec.serialize(serverPayload).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )
        val rejectedCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            pageId,
            ContentKind.OBJECT,
            PayloadCodec.serialize(rejectedPayload).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )

        var failConflictRead = true
        var resolved = false

        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            when {
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> {
                    val b = JSONArray()
                        .put(JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true))
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", "env_1")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(envGen1)),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$pageId" -> {
                    val b = """{"error":{"code":"version_conflict","message":"base version is stale"},"conflictId":"$conflictId"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(409, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/objects/$pageId" -> {
                    if (failConflictRead) {
                        val b = """{"error":"temporary outage"}""".toByteArray(StandardCharsets.UTF_8)
                        ex.responseHeaders.add("Content-Type", "application/json")
                        ex.sendResponseHeaders(503, b.size.toLong())
                        ex.responseBody.use { it.write(b) }
                    } else {
                        ex.responseHeaders.add("Content-Type", "application/octet-stream")
                        ex.responseHeaders.add("X-Kynotes-Version", "2")
                        ex.responseHeaders.add("X-Kynotes-Key-Generation", "1")
                        ex.responseHeaders.add("X-Kynotes-Saved-At", "2026-12-03T00:00:00Z")
                        ex.sendResponseHeaders(200, serverPageCt.size.toLong())
                        ex.responseBody.use { it.write(serverPageCt) }
                    }
                }
                method == "GET" && path == "/api/v1/objects/$pageId/conflicts" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", conflictId)
                            .put("baseVersion", 1L)
                            .put("currentVersion", 2L)
                            .put("keyGeneration", 1L)
                            .put("createdAt", "2026-12-03T00:00:01Z")
                            .put("resolved", resolved),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/conflicts/$conflictId" -> {
                    ex.responseHeaders.add("Content-Type", "application/octet-stream")
                    ex.sendResponseHeaders(200, rejectedCt.size.toLong())
                    ex.responseBody.use { it.write(rejectedCt) }
                }
                method == "POST" && path == "/api/v1/containers/$containerId/objects" -> {
                    val b = JSONObject().put("id", copyId).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(201, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$copyId" -> {
                    ex.requestBody.readBytes()
                    val b = """{"version":1,"commitReceipt":"rec-copy"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "POST" && path == "/api/v1/conflicts/$conflictId/resolve" -> {
                    resolved = true
                    val b = """{"ok":true}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers" -> {
                    val b = notebookList(containerId)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                else -> {
                    val b = "[]".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
            }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingEdits(
                listOf(
                    PendingEdit(
                        containerId = containerId,
                        objectId = pageId,
                        payload = rejectedPayload,
                        baseVersion = 1L,
                        idempotencyKey = "idem-conflict-retry",
                    ),
                ),
            )

            var threw = false
            try {
                engine.flushPendingEditsDetailed(creds)
            } catch (_: ApiException) {
                threw = true
            }
            assertTrue("Transient 503 during conflict recovery should propagate", threw)
            assertEquals("Pending edit must stay queued when conflict recovery fails", 1, engine.pendingEditsSnapshot().size)

            // Retry after transient failure resolves succeeds and removes the pending edit.
            failConflictRead = false
            val flush = engine.flushPendingEditsDetailed(creds)
            assertEquals(1, flush.flushedCount)
            assertTrue(resolved)
            assertTrue("Pending edit should be cleared once conflict recovery completes", engine.pendingEditsSnapshot().isEmpty())
        }
    }

    @Test
    fun transientMembersFailureOnFirstSyncDoesNotLockOutSharedOwnerSteward() =
        membersFailureChangesNoStewards(503, "application/json", """{"error":"service unavailable"}""")

    @Test
    fun aProxysNotFoundPageForMembersFailsTheSyncAndChangesNoStewards() {
        membersFailureChangesNoStewards(404, "text/plain", "404 page not found")
    }

    @Test
    fun methodNotAllowedForMembersFailsTheSyncAndChangesNoStewards() {
        membersFailureChangesNoStewards(405, "application/json", """{"error":"method not allowed"}""")
    }

    @Test
    fun theServersOwnNotFoundForMembersIsAnEmptyList() {
        val userId = Ids.mint("usr", rng)
        val containerId = Ids.mint("cnt", rng)
        val envelopesRead = java.util.concurrent.atomic.AtomicInteger()
        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val (status, body) = when (path) {
                "/api/v1/containers" -> 200 to JSONArray().put(
                    JSONObject().put("id", containerId).put("kind", "team").put("metaCiphertext", "")
                        .put("metaVersion", 1L).put("changeSeq", 1L).put("keyGeneration", 1L).put("sharedGeneration", 1L),
                ).toString()
                "/api/v1/containers/$containerId/members" -> 404 to """{"error":"not found"}"""
                "/api/v1/containers/$containerId/envelopes" -> {
                    envelopesRead.incrementAndGet()
                    200 to "[]"
                }
                "/api/v1/containers/$containerId/changes" ->
                    200 to """{"hasMore":false,"nextCursor":"","changes":[]}"""
                else -> 200 to "[]"
            }
            val b = body.toByteArray(StandardCharsets.UTF_8)
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(status, b.size.toLong())
            ex.responseBody.use { it.write(b) }
        }
        server.start()

        val trust = TrustState()
        val identity = IdentityCrypto.generatePqIdentity(random = rng)
        NotesSyncEngine(client, userId, Ids.mint("dev", rng), "org_test_members_404", identity, trust, rng).use { engine ->
            engine.syncAll(SessionCredentials(origin, null, "sess", "csrf"))
        }
        assertTrue("The sync must go on past the empty member list", envelopesRead.get() > 0)
        assertEquals("Nobody was found, so nothing is settled", false, trust.containers[containerId]?.stewardsEstablished)
    }

    private fun membersFailureChangesNoStewards(failStatus: Int, failType: String, failBody: String) {
        val orgId = "org_test_members_retry"
        val ownerUserId = Ids.mint("usr", rng)
        val ownerDeviceId = Ids.mint("dev", rng)
        val memberUserId = Ids.mint("usr", rng)
        val memberDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val pageId = Ids.mint("obj", rng)

        val ownerIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val memberIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val keyGen1 = ByteArray(32).also { rng.nextBytes(it) }
        val ownerToMemberEnv = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyGen1,
            recipientPublicKey = memberIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = memberDeviceId,
            senderPrivateKey = ownerIdentity.privateKey,
            senderDeviceId = ownerDeviceId,
        )
        val metaCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            containerId,
            ContentKind.CONTAINER_META,
            """{"name":"Shared Team Notebook","objects":2}""".toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )
        val pagePayload = ObjectPayload.Page(
            title = "Team Roadmap",
            body = NoteDocument.fromPlainText("Shared content").toWireJson(),
            section = null,
            order = "a0",
            level = 0,
            legacy = null,
        )
        val pageCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            pageId,
            ContentKind.OBJECT,
            PayloadCodec.serialize(pagePayload).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )

        var failMembersOnce = true
        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            when {
                method == "GET" && path == "/api/v1/containers" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", containerId)
                            .put("kind", "team")
                            .put("metaCiphertext", b64.encodeToString(metaCt))
                            .put("metaVersion", 1L)
                            .put("changeSeq", 1L)
                            .put("keyGeneration", 1L)
                            .put("sharedGeneration", 1L),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> {
                    if (failMembersOnce) {
                        failMembersOnce = false
                        val b = failBody.toByteArray(StandardCharsets.UTF_8)
                        ex.responseHeaders.add("Content-Type", failType)
                        ex.sendResponseHeaders(failStatus, b.size.toLong())
                        ex.responseBody.use { it.write(b) }
                    } else {
                        val b = JSONArray()
                            .put(JSONObject().put("userId", ownerUserId).put("username", "owner").put("role", "owner").put("approved", true))
                            .put(JSONObject().put("userId", memberUserId).put("username", "member").put("role", "member").put("approved", true))
                            .toString().toByteArray(StandardCharsets.UTF_8)
                        ex.responseHeaders.add("Content-Type", "application/json")
                        ex.sendResponseHeaders(200, b.size.toLong())
                        ex.responseBody.use { it.write(b) }
                    }
                }
                method == "GET" && path == "/api/v1/users/$ownerUserId/identity" -> {
                    val b = JSONObject()
                        .put("deviceId", ownerDeviceId)
                        .put("orgId", orgId)
                        .put("publicKey", b64.encodeToString(ownerIdentity.publicKey))
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", "env_owner_1")
                            .put("deviceId", memberDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(ownerToMemberEnv)),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/changes" -> {
                    val b = JSONObject()
                        .put("hasMore", false)
                        .put("nextCursor", "")
                        .put("changes", JSONArray().put(JSONObject().put("id", pageId).put("kind", "object").put("changeSeq", 1L).put("deleted", false)))
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/objects/$pageId" -> {
                    ex.responseHeaders.add("Content-Type", "application/octet-stream")
                    ex.responseHeaders.add("X-Kynotes-Version", "1")
                    ex.responseHeaders.add("X-Kynotes-Key-Generation", "1")
                    ex.responseHeaders.add("X-Kynotes-Saved-At", "2026-12-03T00:00:00Z")
                    ex.sendResponseHeaders(200, pageCt.size.toLong())
                    ex.responseBody.use { it.write(pageCt) }
                }
                else -> {
                    val b = "[]".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
            }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")
        val trust = TrustState()
        NotesSyncEngine(client, memberUserId, memberDeviceId, orgId, memberIdentity, trust, rng).use { engine ->
            var failedFirst = false
            try {
                engine.syncAll(creds)
            } catch (e: ApiException) {
                failedFirst = e.status == failStatus
            }
            assertTrue("A failed listMembers ($failStatus) must propagate", failedFirst)
            assertTrue(
                "Stewards must not be locked to local user alone after transient members failure",
                trust.containers[containerId]?.stewardsEstablished != true,
            )

            // Retry with the same persisted TrustState succeeds and decrypts the owner's notebook.
            val synced = engine.syncAll(creds)
            val snap = synced.single()
            assertEquals("Shared Team Notebook", snap.notebook.name)
            assertEquals("Team Roadmap", snap.pages.single().title)
            assertTrue(trust.containers[containerId]?.stewardsEstablished == true)
            assertTrue(ownerUserId in trust.containers[containerId]!!.authorizedStewards)

            // The same answer on an established notebook fails the sync too and moves nothing.
            val floor = trust.containers[containerId]
            val pins = trust.pinnedStewards.toMap()
            failMembersOnce = true
            assertEquals(failStatus, runCatching { engine.syncAll(creds) }.exceptionOrNull().let { (it as? ApiException)?.status })
            assertEquals(floor, trust.containers[containerId])
            assertEquals(pins, trust.pinnedStewards.toMap())
            assertEquals("Team Roadmap", engine.syncAll(creds).single().pages.single().title)
        }
    }

    @Test
    fun conflictRecoveryFallsBackToSubmittedPayloadWhenServerConflictIsUnreadable() {
        val orgId = "org_test_unreadable_conflict"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val pageId = Ids.mint("obj", rng)
        val copyId = Ids.mint("obj", rng)
        val conflictId = "cnf_00000000000000000000000011"

        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val keyGen1 = ByteArray(32).also { rng.nextBytes(it) }
        val envGen1 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyGen1,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )
        val serverPayload = ObjectPayload.Page(
            title = "Server version",
            body = NoteDocument.fromPlainText("Server body").toWireJson(),
            section = null,
            order = "a0",
            level = 0,
            legacy = null,
        )
        val serverPageCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            pageId,
            ContentKind.OBJECT,
            PayloadCodec.serialize(serverPayload).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )

        var uploadedCopyCt: ByteArray? = null
        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            when {
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> {
                    val b = JSONArray()
                        .put(JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true))
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", "env_1")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(envGen1)),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$pageId" -> {
                    val b = """{"error":{"code":"version_conflict","message":"base version is stale"},"conflictId":"$conflictId"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(409, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/objects/$pageId" -> {
                    ex.responseHeaders.add("Content-Type", "application/octet-stream")
                    ex.responseHeaders.add("X-Kynotes-Version", "2")
                    ex.responseHeaders.add("X-Kynotes-Key-Generation", "1")
                    ex.responseHeaders.add("X-Kynotes-Saved-At", "2026-12-03T00:00:00Z")
                    ex.sendResponseHeaders(200, serverPageCt.size.toLong())
                    ex.responseBody.use { it.write(serverPageCt) }
                }
                method == "GET" && path == "/api/v1/objects/$pageId/conflicts" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", conflictId)
                            .put("baseVersion", 1L)
                            .put("currentVersion", 2L)
                            .put("keyGeneration", 1L)
                            .put("createdAt", "2026-12-03T00:00:01Z")
                            .put("resolved", false),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/conflicts/$conflictId" -> {
                    // Corrupted conflict ciphertext that fails decryption.
                    val corrupted = "not-valid-ciphertext".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/octet-stream")
                    ex.sendResponseHeaders(200, corrupted.size.toLong())
                    ex.responseBody.use { it.write(corrupted) }
                }
                method == "POST" && path == "/api/v1/containers/$containerId/objects" -> {
                    val b = JSONObject().put("id", copyId).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(201, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$copyId" -> {
                    uploadedCopyCt = ex.requestBody.readBytes()
                    val b = """{"version":1,"commitReceipt":"rec-copy"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers" -> {
                    val b = notebookList(containerId)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                else -> {
                    val b = "[]".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
            }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            val edited = NotePage(
                id = pageId,
                title = "Local submitted edit",
                body = NoteDocument.fromPlainText("Must survive unreadable server conflict").toWireJson(),
                section = null,
                order = "a0",
                level = 0,
                version = 1L,
                savedAt = "",
                legacy = null,
            )
            val outcome = engine.savePage(creds, containerId, edited) as PageSaveOutcome.RecoveredConflict
            assertEquals(1, outcome.conflictCopies.size)
            assertEquals("Local submitted edit (conflict copy)", outcome.conflictCopies.single().title)
            val openedCopy = NoteCrypto.openContent(keyGen1, containerId, copyId, ContentKind.OBJECT, uploadedCopyCt!!, false)
            val parsedCopy = PayloadCodec.parse(String(openedCopy.plaintext, StandardCharsets.UTF_8)) as ObjectPayload.Page
            assertEquals("Local submitted edit (conflict copy)", parsedCopy.title)
            assertTrue(parsedCopy.body.contains("Must survive unreadable server conflict"))
        }
    }

    @Test
    fun flushPendingEditsCheckpointsEarlier404RecoveryBeforeLaterConflictFailure() {
        val orgId = "org_test_partial_checkpoint"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val deletedPageId = Ids.mint("obj", rng)
        val conflictPageId = Ids.mint("obj", rng)
        val conflictId = "cnf_00000000000000000000000012"

        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val keyGen1 = ByteArray(32).also { rng.nextBytes(it) }
        val envGen1 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyGen1,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )
        val serverConflictPageCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            conflictPageId,
            ContentKind.OBJECT,
            PayloadCodec.serialize(
                ObjectPayload.Page(
                    title = "Server v2",
                    body = NoteDocument.fromPlainText("Server body").toWireJson(),
                    section = null,
                    order = "a1",
                    level = 0,
                    legacy = null,
                ),
            ).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )
        val localConflictPayload = ObjectPayload.Page(
            title = "Local conflicting edit",
            body = NoteDocument.fromPlainText("Local conflict body").toWireJson(),
            section = null,
            order = "a1",
            level = 0,
            legacy = null,
        )
        val localConflictCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            conflictPageId,
            ContentKind.OBJECT,
            PayloadCodec.serialize(localConflictPayload).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )

        var failConflictRead = true
        val createdTitles = mutableListOf<String>()
        var nextCreatedIndex = 1

        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            when {
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> {
                    val b = JSONArray()
                        .put(JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true))
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", "env_1")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(envGen1)),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$deletedPageId" -> {
                    val b = """{"error":"deleted"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(404, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$conflictPageId" -> {
                    val b = """{"error":{"code":"version_conflict","message":"base version is stale"},"conflictId":"$conflictId"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(409, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/objects/$conflictPageId" -> {
                    if (failConflictRead) {
                        val b = """{"error":"temporary 503"}""".toByteArray(StandardCharsets.UTF_8)
                        ex.responseHeaders.add("Content-Type", "application/json")
                        ex.sendResponseHeaders(503, b.size.toLong())
                        ex.responseBody.use { it.write(b) }
                    } else {
                        ex.responseHeaders.add("Content-Type", "application/octet-stream")
                        ex.responseHeaders.add("X-Kynotes-Version", "2")
                        ex.responseHeaders.add("X-Kynotes-Key-Generation", "1")
                        ex.responseHeaders.add("X-Kynotes-Saved-At", "2026-12-03T00:00:00Z")
                        ex.sendResponseHeaders(200, serverConflictPageCt.size.toLong())
                        ex.responseBody.use { it.write(serverConflictPageCt) }
                    }
                }
                method == "GET" && path == "/api/v1/objects/$conflictPageId/conflicts" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", conflictId)
                            .put("baseVersion", 1L)
                            .put("currentVersion", 2L)
                            .put("keyGeneration", 1L)
                            .put("createdAt", "2026-12-03T00:00:01Z")
                            .put("resolved", false),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/conflicts/$conflictId" -> {
                    ex.responseHeaders.add("Content-Type", "application/octet-stream")
                    ex.sendResponseHeaders(200, localConflictCt.size.toLong())
                    ex.responseBody.use { it.write(localConflictCt) }
                }
                method == "POST" && path == "/api/v1/conflicts/$conflictId/resolve" -> {
                    val b = """{"ok":true}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "POST" && path == "/api/v1/containers/$containerId/objects" -> {
                    val newId = "obj_${"%026d".format(nextCreatedIndex++)}"
                    val b = JSONObject().put("id", newId).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(201, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path.startsWith("/api/v1/objects/obj_") -> {
                    val oid = path.removePrefix("/api/v1/objects/")
                    val ct = ex.requestBody.readBytes()
                    val opened = NoteCrypto.openContent(keyGen1, containerId, oid, ContentKind.OBJECT, ct, false)
                    val parsed = PayloadCodec.parse(String(opened.plaintext, StandardCharsets.UTF_8)) as ObjectPayload.Page
                    createdTitles.add(parsed.title)
                    val b = """{"version":1,"commitReceipt":"rec-$oid"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers" -> {
                    val b = notebookList(containerId)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                else -> {
                    val b = "[]".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
            }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")
        val initialQueue = listOf(
            PendingEdit(
                containerId = containerId,
                objectId = deletedPageId,
                payload = ObjectPayload.Page(
                    title = "Deleted once",
                    body = NoteDocument.fromPlainText("Should recover exactly once").toWireJson(),
                    section = null,
                    order = "a0",
                    level = 0,
                    legacy = null,
                ),
                baseVersion = 1L,
                idempotencyKey = "idem-del-once",
            ),
            PendingEdit(
                containerId = containerId,
                objectId = conflictPageId,
                payload = localConflictPayload,
                baseVersion = 1L,
                idempotencyKey = "idem-cnf-second",
            ),
        )
        var persistedQueue: List<PendingEdit> = initialQueue

        // First flush: edit #1 recovers from 404 (and checkpoints), edit #2 throws 503 during conflict recovery.
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingEdits(persistedQueue)
            var threw = false
            try {
                engine.flushPendingEditsDetailed(creds) {
                    persistedQueue = engine.pendingEditsSnapshot()
                }
            } catch (e: ApiException) {
                threw = e.status == 503
            }
            assertTrue("Second edit's 503 during conflict recovery should propagate", threw)
        }
        assertEquals(
            "Checkpointed queue must already have removed the recovered 404 edit",
            listOf(conflictPageId),
            persistedQueue.map { it.objectId },
        )

        // Second flush on a fresh engine loaded from persistedQueue: recovers only edit #2, never duplicates edit #1.
        failConflictRead = false
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingEdits(persistedQueue)
            val flush = engine.flushPendingEditsDetailed(creds) {
                persistedQueue = engine.pendingEditsSnapshot()
            }
            assertEquals(1, flush.flushedCount)
            assertTrue(persistedQueue.isEmpty())
        }
        assertEquals(
            listOf("Deleted once (recovered copy)", "Local conflicting edit (conflict copy)"),
            createdTitles,
        )
    }

    @Test
    fun conflictRecoveryCheckpointsCreatedCopyBeforeResolveFailureAndResumesWithoutDuplicates() {
        val orgId = "org_test_dup_recovery"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val pageId = Ids.mint("obj", rng)
        val conflictId = "cnf_00000000000000000000000019"

        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val keyGen1 = ByteArray(32).also { rng.nextBytes(it) }
        val envGen1 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyGen1,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )
        val serverPageCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            pageId,
            ContentKind.OBJECT,
            PayloadCodec.serialize(
                ObjectPayload.Page(
                    title = "Server version",
                    body = NoteDocument.fromPlainText("Server body").toWireJson(),
                    section = null,
                    order = "a0",
                    level = 0,
                    legacy = null,
                ),
            ).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )
        val localPayload = ObjectPayload.Page(
            title = "Local conflict edit",
            body = NoteDocument.fromPlainText("Should create exactly one copy").toWireJson(),
            section = null,
            order = "a0",
            level = 0,
            legacy = null,
        )
        val localConflictCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            pageId,
            ContentKind.OBJECT,
            PayloadCodec.serialize(localPayload).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )

        var failResolve = true
        var resolved = false
        var createObjectCalls = 0

        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            when {
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> {
                    val b = JSONArray()
                        .put(JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true))
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", "env_1")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(envGen1)),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$pageId" -> {
                    val b = """{"error":{"code":"version_conflict","message":"base version is stale"},"conflictId":"$conflictId"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(409, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/objects/$pageId" -> {
                    ex.responseHeaders.add("Content-Type", "application/octet-stream")
                    ex.responseHeaders.add("X-Kynotes-Version", "2")
                    ex.responseHeaders.add("X-Kynotes-Key-Generation", "1")
                    ex.responseHeaders.add("X-Kynotes-Saved-At", "2026-12-03T00:00:00Z")
                    ex.sendResponseHeaders(200, serverPageCt.size.toLong())
                    ex.responseBody.use { it.write(serverPageCt) }
                }
                method == "GET" && path == "/api/v1/objects/$pageId/conflicts" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", conflictId)
                            .put("baseVersion", 1L)
                            .put("currentVersion", 2L)
                            .put("keyGeneration", 1L)
                            .put("createdAt", "2026-12-03T00:00:01Z")
                            .put("resolved", resolved),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/conflicts/$conflictId" -> {
                    ex.responseHeaders.add("Content-Type", "application/octet-stream")
                    ex.sendResponseHeaders(200, localConflictCt.size.toLong())
                    ex.responseBody.use { it.write(localConflictCt) }
                }
                method == "POST" && path == "/api/v1/containers/$containerId/objects" -> {
                    createObjectCalls++
                    val newId = "obj_${"%026d".format(100 + createObjectCalls)}"
                    val b = JSONObject().put("id", newId).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(201, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path.startsWith("/api/v1/objects/obj_") -> {
                    ex.requestBody.readBytes()
                    val b = """{"version":1,"commitReceipt":"rec-copy"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "POST" && path == "/api/v1/conflicts/$conflictId/resolve" -> {
                    if (failResolve) {
                        val b = """{"error":"503 during resolve"}""".toByteArray(StandardCharsets.UTF_8)
                        ex.responseHeaders.add("Content-Type", "application/json")
                        ex.sendResponseHeaders(503, b.size.toLong())
                        ex.responseBody.use { it.write(b) }
                    } else {
                        resolved = true
                        val b = """{"ok":true}""".toByteArray(StandardCharsets.UTF_8)
                        ex.responseHeaders.add("Content-Type", "application/json")
                        ex.sendResponseHeaders(200, b.size.toLong())
                        ex.responseBody.use { it.write(b) }
                    }
                }
                method == "GET" && path == "/api/v1/containers" -> {
                    val b = notebookList(containerId)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                else -> {
                    val b = "[]".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
            }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")
        var persistedQueue = listOf(
            PendingEdit(
                containerId = containerId,
                objectId = pageId,
                payload = localPayload,
                baseVersion = 1L,
                idempotencyKey = "idem-dup-check",
            ),
        )
        var persistedResolutions = emptyList<String>()

        // Pass 1: copy uploads cleanly, resolve returns 503. Copy creation is checkpointed in
        // pendingConflictResolutions and the pending edit is retired so retries never duplicate it.
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingEdits(persistedQueue)
            engine.loadPendingConflictResolutions(persistedResolutions)
            val flush = engine.flushPendingEditsDetailed(creds) {
                persistedQueue = engine.pendingEditsSnapshot()
                persistedResolutions = engine.pendingConflictResolutionsSnapshot()
            }
            assertEquals(1, flush.flushedCount)
            assertEquals(1, createObjectCalls)
            assertTrue(persistedQueue.isEmpty())
            assertEquals(listOf(conflictId), persistedResolutions)
            assertTrue(!resolved)
        }

        // Pass 2 on a fresh engine loaded from persisted state: resumes resolution directly
        // without creating any duplicate copy.
        failResolve = false
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingEdits(persistedQueue)
            engine.loadPendingConflictResolutions(persistedResolutions)
            engine.flushPendingEditsDetailed(creds) {
                persistedQueue = engine.pendingEditsSnapshot()
                persistedResolutions = engine.pendingConflictResolutionsSnapshot()
            }
            assertTrue(resolved)
            assertTrue(persistedResolutions.isEmpty())
            assertEquals("Retry must resume resolution without creating a duplicate copy", 1, createObjectCalls)
        }
    }

    @Test
    fun multiGroupConflictRecoverySecondCopyFailureDoesNotDuplicateFirstCopyAfterRestart() {
        val orgId = "org_test_multigroup_retry"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val pageId = Ids.mint("obj", rng)
        val submittedConflictId = "cnf_00000000000000000000000021"
        val secondConflictId = "cnf_00000000000000000000000022"

        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val keyGen1 = ByteArray(32).also { rng.nextBytes(it) }
        val envGen1 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyGen1,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )
        val serverPageCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            pageId,
            ContentKind.OBJECT,
            PayloadCodec.serialize(
                ObjectPayload.Page(
                    title = "Server version",
                    body = NoteDocument.fromPlainText("Server body").toWireJson(),
                    section = null,
                    order = "a0",
                    level = 0,
                    legacy = null,
                ),
            ).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )
        val submittedPayload = ObjectPayload.Page(
            title = "Submitted conflict",
            body = NoteDocument.fromPlainText("First group body").toWireJson(),
            section = null,
            order = "a0",
            level = 0,
            legacy = null,
        )
        val secondPayload = ObjectPayload.Page(
            title = "Second conflict",
            body = NoteDocument.fromPlainText("Second group body").toWireJson(),
            section = null,
            order = "a0",
            level = 0,
            legacy = null,
        )
        val submittedCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            pageId,
            ContentKind.OBJECT,
            PayloadCodec.serialize(submittedPayload).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )
        val secondCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            pageId,
            ContentKind.OBJECT,
            PayloadCodec.serialize(secondPayload).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )

        val resolvedIds = LinkedHashSet<String>()
        val createdTitles = mutableListOf<String>()
        var failSecondCopyUpload = true
        var createSeq = 0
        var pagePutCount = 0

        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            when {
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> {
                    val b = JSONArray()
                        .put(JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true))
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", "env_1")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(envGen1)),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$pageId" -> {
                    pagePutCount++
                    val b = """{"error":{"code":"version_conflict","message":"base version is stale"},"conflictId":"$submittedConflictId"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(409, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/objects/$pageId" -> {
                    ex.responseHeaders.add("Content-Type", "application/octet-stream")
                    ex.responseHeaders.add("X-Kynotes-Version", "2")
                    ex.responseHeaders.add("X-Kynotes-Key-Generation", "1")
                    ex.responseHeaders.add("X-Kynotes-Saved-At", "2026-12-03T00:00:00Z")
                    ex.sendResponseHeaders(200, serverPageCt.size.toLong())
                    ex.responseBody.use { it.write(serverPageCt) }
                }
                method == "GET" && path == "/api/v1/objects/$pageId/conflicts" -> {
                    val b = JSONArray()
                        .put(
                            JSONObject()
                                .put("id", submittedConflictId)
                                .put("baseVersion", 1L)
                                .put("currentVersion", 2L)
                                .put("keyGeneration", 1L)
                                .put("createdAt", "2026-12-03T00:00:01Z")
                                .put("resolved", submittedConflictId in resolvedIds),
                        )
                        .put(
                            JSONObject()
                                .put("id", secondConflictId)
                                .put("baseVersion", 1L)
                                .put("currentVersion", 2L)
                                .put("keyGeneration", 1L)
                                .put("createdAt", "2026-12-03T00:00:02Z")
                                .put("resolved", secondConflictId in resolvedIds),
                        )
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/conflicts/$submittedConflictId" -> {
                    ex.responseHeaders.add("Content-Type", "application/octet-stream")
                    ex.sendResponseHeaders(200, submittedCt.size.toLong())
                    ex.responseBody.use { it.write(submittedCt) }
                }
                method == "GET" && path == "/api/v1/conflicts/$secondConflictId" -> {
                    ex.responseHeaders.add("Content-Type", "application/octet-stream")
                    ex.sendResponseHeaders(200, secondCt.size.toLong())
                    ex.responseBody.use { it.write(secondCt) }
                }
                method == "POST" && path == "/api/v1/containers/$containerId/objects" -> {
                    createSeq++
                    if (failSecondCopyUpload && createSeq == 2) {
                        val b = """{"error":"503 on second copy"}""".toByteArray(StandardCharsets.UTF_8)
                        ex.responseHeaders.add("Content-Type", "application/json")
                        ex.sendResponseHeaders(503, b.size.toLong())
                        ex.responseBody.use { it.write(b) }
                    } else {
                        val newId = "obj_${"%026d".format(200 + createSeq)}"
                        val b = JSONObject().put("id", newId).toString().toByteArray(StandardCharsets.UTF_8)
                        ex.responseHeaders.add("Content-Type", "application/json")
                        ex.sendResponseHeaders(201, b.size.toLong())
                        ex.responseBody.use { it.write(b) }
                    }
                }
                method == "PUT" && path.startsWith("/api/v1/objects/obj_") -> {
                    val oid = path.removePrefix("/api/v1/objects/")
                    val ct = ex.requestBody.readBytes()
                    val opened = NoteCrypto.openContent(keyGen1, containerId, oid, ContentKind.OBJECT, ct, false)
                    val parsed = PayloadCodec.parse(String(opened.plaintext, StandardCharsets.UTF_8)) as ObjectPayload.Page
                    createdTitles.add(parsed.title)
                    val b = """{"version":1,"commitReceipt":"rec-$oid"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "POST" && path.endsWith("/resolve") -> {
                    val cid = path.removePrefix("/api/v1/conflicts/").removeSuffix("/resolve")
                    resolvedIds.add(cid)
                    val b = """{"ok":true}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers" -> {
                    val b = notebookList(containerId)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                else -> {
                    val b = "[]".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
            }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")
        var persistedQueue = listOf(
            PendingEdit(
                containerId = containerId,
                objectId = pageId,
                payload = submittedPayload,
                baseVersion = 1L,
                idempotencyKey = "idem-multigroup",
            ),
        )
        var persistedResolutions = emptyList<String>()
        var persistedSnapshots = listOf(
            NotebookSnapshot(
                notebook = NotebookSummary(
                    id = containerId,
                    kind = "personal",
                    name = "Test",
                    keyGeneration = 1L,
                    sharedGeneration = 1L,
                    metaVersion = 1L,
                    changeSeq = 1L,
                    migratedV2 = true,
                ),
                groups = emptyList(),
                sections = emptyList(),
                pages = emptyList(),
            ),
        )

        // Pass 1: group 1 (submitted) uploads & resolves cleanly; group 2 copy creation fails with 503.
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingEdits(persistedQueue)
            engine.loadPendingConflictResolutions(persistedResolutions)
            var threw = false
            try {
                engine.flushPendingEditsDetailed(creds) { partial ->
                    persistedQueue = engine.pendingEditsSnapshot()
                    persistedResolutions = engine.pendingConflictResolutionsSnapshot()
                    persistedSnapshots = NotesSyncEngine.mergeRecoveredPages(
                        snapshots = persistedSnapshots,
                        containerId = containerId,
                        pages = partial.createdCopies[containerId].orEmpty(),
                    )
                }
            } catch (e: ApiException) {
                threw = e.status == 503
            }
            assertTrue("503 on second copy upload must propagate", threw)
        }
        assertEquals(1, persistedQueue.size)
        assertTrue("submittedCopyCreated must be checkpointed before group 2 fails", persistedQueue.single().submittedCopyCreated)
        assertTrue(submittedConflictId in resolvedIds)
        assertEquals(listOf("Submitted conflict (conflict copy)"), createdTitles)
        assertEquals(
            "Group 1 recovery copy must already be checkpointed into offline snapshots before group 2 fails",
            listOf("Submitted conflict (conflict copy)"),
            persistedSnapshots.single().pages.map { it.title },
        )

        // Pass 2 on a fresh engine (simulated restart): resumes group 2 without re-uploading or duplicating group 1.
        failSecondCopyUpload = false
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingEdits(persistedQueue)
            engine.loadPendingConflictResolutions(persistedResolutions)
            val flush = engine.flushPendingEditsDetailed(creds) { partial ->
                persistedQueue = engine.pendingEditsSnapshot()
                persistedResolutions = engine.pendingConflictResolutionsSnapshot()
                persistedSnapshots = NotesSyncEngine.mergeRecoveredPages(
                    snapshots = persistedSnapshots,
                    containerId = containerId,
                    pages = partial.createdCopies[containerId].orEmpty(),
                )
            }
            assertEquals(1, flush.flushedCount)
        }
        assertEquals(
            "Workspace snapshots must include both group 1 (checkpointed before restart) and group 2 copies",
            setOf("Submitted conflict (conflict copy)", "Second conflict (conflict copy)"),
            persistedSnapshots.single().pages.map { it.title }.toSet(),
        )
        assertTrue(persistedQueue.isEmpty())
        assertEquals("Original page PUT should not be repeated once submittedCopyCreated is true", 1, pagePutCount)
        assertEquals(
            listOf("Submitted conflict (conflict copy)", "Second conflict (conflict copy)"),
            createdTitles,
        )
    }

    @Test
    fun failedPendingConflictResolutionDoesNotBlockIndependentPendingEdits() {
        val orgId = "org_test_nonblocking_resolve"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val healthyPageId = Ids.mint("obj", rng)
        val stuckConflictId = "cnf_00000000000000000000000033"

        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val keyGen1 = ByteArray(32).also { rng.nextBytes(it) }
        val envGen1 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyGen1,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )

        var healthySaved = false
        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            when {
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> {
                    val b = JSONArray()
                        .put(JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true))
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", "env_1")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(envGen1)),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "POST" && path == "/api/v1/conflicts/$stuckConflictId/resolve" -> {
                    val b = """{"error":"resolve endpoint 503"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(503, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$healthyPageId" -> {
                    ex.requestBody.readBytes()
                    healthySaved = true
                    val b = """{"version":3,"commitReceipt":"rec-healthy"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers" -> {
                    val b = notebookList(containerId)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                else -> {
                    val b = "[]".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
            }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingConflictResolutions(listOf(stuckConflictId))
            engine.loadPendingEdits(
                listOf(
                    PendingEdit(
                        containerId = containerId,
                        objectId = healthyPageId,
                        payload = ObjectPayload.Page(
                            title = "Independent healthy edit",
                            body = NoteDocument.fromPlainText("Must upload despite 503 on conflict resolve").toWireJson(),
                            section = null,
                            order = "a0",
                            level = 0,
                            legacy = null,
                        ),
                        baseVersion = 2L,
                        idempotencyKey = "idem-healthy",
                    ),
                ),
            )

            val flush = engine.flushPendingEditsDetailed(creds)
            assertTrue("Independent pending edit must flush even when conflict resolve returns 503", healthySaved)
            assertEquals(1, flush.flushedCount)
            assertTrue(engine.pendingEditsSnapshot().isEmpty())
            assertEquals(listOf(stuckConflictId), engine.pendingConflictResolutionsSnapshot())
        }
    }

    @Test
    fun forbiddenPendingConflictResolutionIsRetiredWithoutBlockingIndependentEdits() {
        val orgId = "org_test_forbidden_resolve"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val healthyPageId = Ids.mint("obj", rng)
        val forbiddenConflictId = "cnf_00000000000000000000000044"

        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val keyGen1 = ByteArray(32).also { rng.nextBytes(it) }
        val envGen1 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyGen1,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )

        var healthySaved = false
        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            when {
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> {
                    val b = JSONArray()
                        .put(JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true))
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", "env_1")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(envGen1)),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "POST" && path == "/api/v1/conflicts/$forbiddenConflictId/resolve" -> {
                    val b = """{"error":"access revoked"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(403, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$healthyPageId" -> {
                    ex.requestBody.readBytes()
                    healthySaved = true
                    val b = """{"version":4,"commitReceipt":"rec-healthy-403"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers" -> {
                    val b = notebookList(containerId)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                else -> {
                    val b = "[]".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
            }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingConflictResolutions(listOf(forbiddenConflictId))
            engine.loadPendingEdits(
                listOf(
                    PendingEdit(
                        containerId = containerId,
                        objectId = healthyPageId,
                        payload = ObjectPayload.Page(
                            title = "Healthy after 403 resolve",
                            body = NoteDocument.fromPlainText("Must upload after retiring 403 conflict").toWireJson(),
                            section = null,
                            order = "a0",
                            level = 0,
                            legacy = null,
                        ),
                        baseVersion = 3L,
                        idempotencyKey = "idem-healthy-403",
                    ),
                ),
            )

            val flush = engine.flushPendingEditsDetailed(creds)
            assertTrue(healthySaved)
            assertEquals(1, flush.flushedCount)
            assertTrue(engine.pendingEditsSnapshot().isEmpty())
            assertTrue("Permanently forbidden 403 conflict resolution must be retired", engine.pendingConflictResolutionsSnapshot().isEmpty())
        }
    }

    @Test
    fun freshEngineSelectsNewestTrustedGenerationAfterRotationBetweenSyncs() {
        val orgId = "org_test_rotation_between_syncs"
        val ownerUserId = Ids.mint("usr", rng)
        val ownerDeviceId = Ids.mint("dev", rng)
        val memberUserId = Ids.mint("usr", rng)
        val memberDeviceId = Ids.mint("dev", rng)
        val attackerDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val page1Id = Ids.mint("obj", rng)
        val page2Id = Ids.mint("obj", rng)

        val ownerIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val memberIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val attackerIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val keyGen1 = ByteArray(32).also { rng.nextBytes(it) }
        val keyGen2 = ByteArray(32).also { rng.nextBytes(it) }
        val attackerGen3 = ByteArray(32).also { rng.nextBytes(it) }

        val envGen1 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyGen1,
            recipientPublicKey = memberIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = memberDeviceId,
            senderPrivateKey = ownerIdentity.privateKey,
            senderDeviceId = ownerDeviceId,
        )
        val envGen2 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyGen2,
            recipientPublicKey = memberIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 2L,
            recipientDeviceId = memberDeviceId,
            senderPrivateKey = ownerIdentity.privateKey,
            senderDeviceId = ownerDeviceId,
        )
        val forgedGen3 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = attackerGen3,
            recipientPublicKey = memberIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 3L,
            recipientDeviceId = memberDeviceId,
            senderPrivateKey = attackerIdentity.privateKey,
            senderDeviceId = attackerDeviceId,
        )

        val submittedGens = mutableListOf<Long>()
        val uploadedBytes = LinkedHashMap<String, ByteArray>()

        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            when {
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> {
                    val b = JSONArray()
                        .put(JSONObject().put("userId", ownerUserId).put("username", "owner").put("role", "owner").put("approved", true))
                        .put(JSONObject().put("userId", memberUserId).put("username", "member").put("role", "editor").put("approved", true))
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/users/$ownerUserId/identity" -> {
                    val b = JSONObject()
                        .put("deviceId", ownerDeviceId)
                        .put("orgId", orgId)
                        .put("publicKey", b64.encodeToString(ownerIdentity.publicKey))
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> {
                    val b = JSONArray()
                        .put(
                            JSONObject()
                                .put("id", "env_1")
                                .put("deviceId", memberDeviceId)
                                .put("keyGeneration", 1L)
                                .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                                .put("envelope", b64.encodeToString(envGen1)),
                        )
                        .put(
                            JSONObject()
                                .put("id", "env_2")
                                .put("deviceId", memberDeviceId)
                                .put("keyGeneration", 2L)
                                .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                                .put("envelope", b64.encodeToString(envGen2)),
                        )
                        .put(
                            JSONObject()
                                .put("id", "env_3_forged")
                                .put("deviceId", memberDeviceId)
                                .put("keyGeneration", 3L)
                                .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                                .put("envelope", b64.encodeToString(forgedGen3)),
                        )
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path.startsWith("/api/v1/objects/") -> {
                    val oid = path.removePrefix("/api/v1/objects/")
                    val gen = ex.requestHeaders.getFirst("X-Kynotes-Key-Generation")?.toLongOrNull() ?: -1L
                    submittedGens.add(gen)
                    val bytes = ex.requestBody.readBytes()
                    if (gen != 2L) {
                        val b = """{"error":"already_exists","message":"key generation changed"}""".toByteArray(StandardCharsets.UTF_8)
                        ex.responseHeaders.add("Content-Type", "application/json")
                        ex.sendResponseHeaders(409, b.size.toLong())
                        ex.responseBody.use { it.write(b) }
                    } else {
                        uploadedBytes[oid] = bytes
                        val b = """{"version":2,"commitReceipt":"rec-$oid"}""".toByteArray(StandardCharsets.UTF_8)
                        ex.responseHeaders.add("Content-Type", "application/json")
                        ex.sendResponseHeaders(200, b.size.toLong())
                        ex.responseBody.use { it.write(b) }
                    }
                }
                method == "GET" && path == "/api/v1/containers" -> {
                    val b = notebookList(containerId, generation = 2L)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                else -> {
                    val b = "[]".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
            }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")

        fun persistedGen1Trust(): TrustState = TrustState(
            containers = linkedMapOf(
                containerId to ContainerTrustFloor(
                    keyGeneration = 1L,
                    sharedGeneration = 1L,
                    migratedV2 = true,
                    stewardsEstablished = true,
                    authorizedStewards = setOf(memberUserId, ownerUserId),
                ),
            ),
            pinnedStewards = linkedMapOf(ownerUserId to b64.encodeToString(ownerIdentity.publicKey)),
        )

        // 1) Interactive save on a fresh engine with persisted floor gen=1 selects trusted gen=2 directly.
        val trustForSave = persistedGen1Trust()
        NotesSyncEngine(client, memberUserId, memberDeviceId, orgId, memberIdentity, trustForSave, rng).use { engine ->
            val outcome = engine.savePage(
                creds = creds,
                containerId = containerId,
                page = NotePage(
                    id = page1Id,
                    title = "Saved after rotation",
                    body = NoteDocument.fromPlainText("Encrypted under gen 2").toWireJson(),
                    section = null,
                    order = "a0",
                    level = 0,
                    version = 1L,
                    savedAt = "",
                    legacy = null,
                ),
            )
            assertTrue(outcome is PageSaveOutcome.Saved)
            assertEquals(2L, trustForSave.containers[containerId]?.keyGeneration)
        }

        // 2) Queued-edit flush on a fresh engine with persisted floor gen=1 also selects trusted gen=2 directly.
        val trustForFlush = persistedGen1Trust()
        NotesSyncEngine(client, memberUserId, memberDeviceId, orgId, memberIdentity, trustForFlush, rng).use { engine ->
            engine.loadPendingEdits(
                listOf(
                    PendingEdit(
                        containerId = containerId,
                        objectId = page2Id,
                        payload = ObjectPayload.Page(
                            title = "Flushed after rotation",
                            body = NoteDocument.fromPlainText("Queued edit encrypted under gen 2").toWireJson(),
                            section = null,
                            order = "a1",
                            level = 0,
                            legacy = null,
                        ),
                        baseVersion = 1L,
                        idempotencyKey = "idem-flush-rot",
                    ),
                ),
            )
            val flush = engine.flushPendingEditsDetailed(creds)
            assertEquals(1, flush.flushedCount)
            assertEquals(2L, trustForFlush.containers[containerId]?.keyGeneration)
        }

        assertEquals("Neither save nor flush may ever submit under superseded gen 1", listOf(2L, 2L), submittedGens)
        val opened1 = NoteCrypto.openContent(keyGen2, containerId, page1Id, ContentKind.OBJECT, uploadedBytes[page1Id]!!, false)
        val opened2 = NoteCrypto.openContent(keyGen2, containerId, page2Id, ContentKind.OBJECT, uploadedBytes[page2Id]!!, false)
        assertTrue(String(opened1.plaintext, StandardCharsets.UTF_8).contains("Saved after rotation"))
        assertTrue(String(opened2.plaintext, StandardCharsets.UTF_8).contains("Flushed after rotation"))
    }

    @Test
    fun recoveryCopyUploadReusesPersistedObjectIdAndIdempotencyKeyAfterLostResponse() {
        val orgId = "org_test_lost_response_copy"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val deletedPageId = Ids.mint("obj", rng)
        val conflictPageId = Ids.mint("obj", rng)
        val conflictId = "cnf_00000000000000000000000055"

        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val keyGen1 = ByteArray(32).also { rng.nextBytes(it) }
        val envGen1 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyGen1,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )
        val serverConflictPageCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            conflictPageId,
            ContentKind.OBJECT,
            PayloadCodec.serialize(
                ObjectPayload.Page(
                    title = "Server version",
                    body = NoteDocument.fromPlainText("Server body").toWireJson(),
                    section = null,
                    order = "a1",
                    level = 0,
                    legacy = null,
                ),
            ).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )
        val conflictPayload = ObjectPayload.Page(
            title = "Local conflict copy",
            body = NoteDocument.fromPlainText("Must not duplicate on lost response").toWireJson(),
            section = null,
            order = "a1",
            level = 0,
            legacy = null,
        )
        val conflictCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            conflictPageId,
            ContentKind.OBJECT,
            PayloadCodec.serialize(conflictPayload).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )

        var createObjectCalls = 0
        val committedByIdem = LinkedHashMap<String, Pair<String, Long>>() // idemKey -> (oid, version)
        val copyPutAttempts = mutableListOf<Pair<String, String>>() // (oid, idemKey)
        val droppedOnce = HashSet<String>()
        var conflictResolved = false

        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            when {
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> {
                    val b = JSONArray()
                        .put(JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true))
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", "env_1")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(envGen1)),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$deletedPageId" -> {
                    val b = """{"error":"not found"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(404, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$conflictPageId" -> {
                    val b = """{"error":{"code":"version_conflict","message":"base version is stale"},"conflictId":"$conflictId"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(409, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/objects/$conflictPageId" -> {
                    ex.responseHeaders.add("Content-Type", "application/octet-stream")
                    ex.responseHeaders.add("X-Kynotes-Version", "2")
                    ex.responseHeaders.add("X-Kynotes-Key-Generation", "1")
                    ex.responseHeaders.add("X-Kynotes-Saved-At", "2026-12-03T00:00:00Z")
                    ex.sendResponseHeaders(200, serverConflictPageCt.size.toLong())
                    ex.responseBody.use { it.write(serverConflictPageCt) }
                }
                method == "GET" && path == "/api/v1/objects/$conflictPageId/conflicts" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", conflictId)
                            .put("baseVersion", 1L)
                            .put("currentVersion", 2L)
                            .put("keyGeneration", 1L)
                            .put("createdAt", "2026-12-03T00:00:01Z")
                            .put("resolved", conflictResolved),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/conflicts/$conflictId" -> {
                    ex.responseHeaders.add("Content-Type", "application/octet-stream")
                    ex.sendResponseHeaders(200, conflictCt.size.toLong())
                    ex.responseBody.use { it.write(conflictCt) }
                }
                method == "POST" && path == "/api/v1/conflicts/$conflictId/resolve" -> {
                    conflictResolved = true
                    val b = """{"ok":true}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "POST" && path == "/api/v1/containers/$containerId/objects" -> {
                    createObjectCalls++
                    val newId = "obj_${"%026d".format(500 + createObjectCalls)}"
                    val b = JSONObject().put("id", newId).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(201, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path.startsWith("/api/v1/objects/obj_") -> {
                    val oid = path.removePrefix("/api/v1/objects/")
                    val idemKey = ex.requestHeaders.getFirst("Idempotency-Key") ?: ""
                    ex.requestBody.readBytes()
                    copyPutAttempts.add(oid to idemKey)
                    val replay = committedByIdem[idemKey]
                    if (replay != null && replay.first == oid) {
                        val b = """{"version":${replay.second},"commitReceipt":"replay-$oid"}""".toByteArray(StandardCharsets.UTF_8)
                        ex.responseHeaders.add("Content-Type", "application/json")
                        ex.sendResponseHeaders(200, b.size.toLong())
                        ex.responseBody.use { it.write(b) }
                    } else {
                        // Server commits v1, then gateway loses the upstream 200 response (502) on first attempt.
                        committedByIdem[idemKey] = oid to 1L
                        if (droppedOnce.add(oid)) {
                            val b = """{"error":"upstream response lost"}""".toByteArray(StandardCharsets.UTF_8)
                            ex.responseHeaders.add("Content-Type", "application/json")
                            ex.sendResponseHeaders(502, b.size.toLong())
                            ex.responseBody.use { it.write(b) }
                        } else {
                            val b = """{"version":1,"commitReceipt":"rec-$oid"}""".toByteArray(StandardCharsets.UTF_8)
                            ex.responseHeaders.add("Content-Type", "application/json")
                            ex.sendResponseHeaders(200, b.size.toLong())
                            ex.responseBody.use { it.write(b) }
                        }
                    }
                }
                method == "GET" && path == "/api/v1/containers" -> {
                    val b = notebookList(containerId)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                else -> {
                    val b = "[]".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
            }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")

        // Part A: 404 deleted-page recovery loses response after server commit -> fresh engine retries idempotently.
        var persistedQueue = listOf(
            PendingEdit(
                containerId = containerId,
                objectId = deletedPageId,
                payload = ObjectPayload.Page(
                    title = "Deleted page recovery",
                    body = NoteDocument.fromPlainText("Should not duplicate on lost response").toWireJson(),
                    section = null,
                    order = "a0",
                    level = 0,
                    legacy = null,
                ),
                baseVersion = 1L,
                idempotencyKey = "idem-deleted-lost-resp",
            ),
        )
        var persistedCopyUploads = emptyList<PendingCopyUpload>()

        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingEdits(persistedQueue)
            engine.loadPendingCopyUploads(persistedCopyUploads)
            engine.flushPendingEditsDetailed(creds) {
                persistedQueue = engine.pendingEditsSnapshot()
                persistedCopyUploads = engine.pendingCopyUploadsSnapshot()
            }
        }
        assertEquals("Edit must stay queued after lost response", 1, persistedQueue.size)
        assertEquals("Allocated copy objectId + idempotencyKey must be persisted before upload", 1, persistedCopyUploads.size)
        assertEquals(1, createObjectCalls)

        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingEdits(persistedQueue)
            engine.loadPendingCopyUploads(persistedCopyUploads)
            val flush = engine.flushPendingEditsDetailed(creds) {
                persistedQueue = engine.pendingEditsSnapshot()
                persistedCopyUploads = engine.pendingCopyUploadsSnapshot()
            }
            assertEquals(1, flush.rejectedEdits.size)
            assertEquals(copyPutAttempts[0].first, flush.rejectedEdits.single().recoveredPageId)
        }
        assertEquals("Retry after lost response must NOT allocate a second object", 1, createObjectCalls)
        assertEquals(2, copyPutAttempts.size)
        assertEquals("Retry must reuse exact objectId and Idempotency-Key", copyPutAttempts[0], copyPutAttempts[1])
        assertTrue(persistedQueue.isEmpty())
        assertTrue(persistedCopyUploads.isEmpty())

        // Part B: conflict-copy recovery loses response after server commit -> fresh engine retries idempotently.
        persistedQueue = listOf(
            PendingEdit(
                containerId = containerId,
                objectId = conflictPageId,
                payload = conflictPayload,
                baseVersion = 1L,
                idempotencyKey = "idem-conflict-lost-resp",
            ),
        )
        var threwLostResponse = false
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingEdits(persistedQueue)
            engine.loadPendingCopyUploads(persistedCopyUploads)
            try {
                engine.flushPendingEditsDetailed(creds) {
                    persistedQueue = engine.pendingEditsSnapshot()
                    persistedCopyUploads = engine.pendingCopyUploadsSnapshot()
                }
            } catch (e: ApiException) {
                threwLostResponse = e.status == 502
            }
        }
        assertTrue("Lost response (502) during conflict copy upload should propagate", threwLostResponse)
        assertEquals(2, createObjectCalls)
        assertEquals(1, persistedCopyUploads.size)

        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingEdits(persistedQueue)
            engine.loadPendingCopyUploads(persistedCopyUploads)
            val flush = engine.flushPendingEditsDetailed(creds) {
                persistedQueue = engine.pendingEditsSnapshot()
                persistedCopyUploads = engine.pendingCopyUploadsSnapshot()
            }
            assertEquals(1, flush.flushedCount)
        }
        assertEquals("Conflict-copy retry after lost response must NOT allocate another object", 2, createObjectCalls)
        assertEquals(4, copyPutAttempts.size)
        assertEquals("Conflict-copy retry must reuse exact objectId and Idempotency-Key", copyPutAttempts[2], copyPutAttempts[3])
        assertTrue(conflictResolved)
        assertTrue(persistedQueue.isEmpty())
        assertTrue(persistedCopyUploads.isEmpty())
    }

    @Test
    fun recoveryCopyCheckpointFailurePreservesRetryRecordAtomically() {
        val orgId = "org_test_atomic_ckpt"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val deletedPageId = Ids.mint("obj", rng)
        val conflictPageId = Ids.mint("obj", rng)
        val conflictId = "cnf_00000000000000000000000091"

        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val keyGen1 = ByteArray(32).also { rng.nextBytes(it) }
        val envGen1 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyGen1,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )
        val serverPageCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            conflictPageId,
            ContentKind.OBJECT,
            PayloadCodec.serialize(
                ObjectPayload.Page(
                    title = "Server v2",
                    body = NoteDocument.fromPlainText("Server body").toWireJson(),
                    section = null,
                    order = "a1",
                    level = 0,
                    legacy = null,
                ),
            ).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )
        val conflictPayload = ObjectPayload.Page(
            title = "Local edit atomic",
            body = NoteDocument.fromPlainText("Atomic conflict body").toWireJson(),
            section = null,
            order = "a1",
            level = 0,
            legacy = null,
        )
        val conflictCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            conflictPageId,
            ContentKind.OBJECT,
            PayloadCodec.serialize(conflictPayload).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )

        var createObjectCalls = 0
        val copyPutAttempts = mutableListOf<Pair<String, String>>()
        val committedByIdem = LinkedHashMap<String, Pair<String, Long>>()
        var conflictResolved = false

        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            when {
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> {
                    val b = JSONArray()
                        .put(JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true))
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", "env_1")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(envGen1)),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$deletedPageId" -> {
                    val b = """{"error":"deleted"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(404, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$conflictPageId" -> {
                    val b = """{"error":{"code":"version_conflict","message":"base version is stale"},"conflictId":"$conflictId"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(409, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/objects/$conflictPageId" -> {
                    ex.responseHeaders.add("Content-Type", "application/octet-stream")
                    ex.responseHeaders.add("X-Kynotes-Version", "2")
                    ex.responseHeaders.add("X-Kynotes-Key-Generation", "1")
                    ex.responseHeaders.add("X-Kynotes-Saved-At", "2026-12-03T00:00:00Z")
                    ex.sendResponseHeaders(200, serverPageCt.size.toLong())
                    ex.responseBody.use { it.write(serverPageCt) }
                }
                method == "GET" && path == "/api/v1/objects/$conflictPageId/conflicts" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", conflictId)
                            .put("baseVersion", 1L)
                            .put("currentVersion", 2L)
                            .put("keyGeneration", 1L)
                            .put("createdAt", "2026-12-03T00:00:01Z")
                            .put("resolved", conflictResolved),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/conflicts/$conflictId" -> {
                    ex.responseHeaders.add("Content-Type", "application/octet-stream")
                    ex.sendResponseHeaders(200, conflictCt.size.toLong())
                    ex.responseBody.use { it.write(conflictCt) }
                }
                method == "POST" && path == "/api/v1/conflicts/$conflictId/resolve" -> {
                    conflictResolved = true
                    val b = """{"ok":true}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "POST" && path == "/api/v1/containers/$containerId/objects" -> {
                    createObjectCalls++
                    val newId = "obj_${"%026d".format(600 + createObjectCalls)}"
                    val b = JSONObject().put("id", newId).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(201, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path.startsWith("/api/v1/objects/obj_") -> {
                    val oid = path.removePrefix("/api/v1/objects/")
                    val idemKey = ex.requestHeaders.getFirst("Idempotency-Key") ?: ""
                    ex.requestBody.readBytes()
                    copyPutAttempts.add(oid to idemKey)
                    committedByIdem.putIfAbsent(idemKey, oid to 1L)
                    val b = """{"version":1,"commitReceipt":"rec-$oid"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers" -> {
                    val b = notebookList(containerId)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                else -> {
                    val b = "[]".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
            }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")

        // Part A: Deleted-page recovery fails on the 2nd checkpoint (completion); retry record must stay persisted.
        var persistedQueue = listOf(
            PendingEdit(
                containerId = containerId,
                objectId = deletedPageId,
                payload = ObjectPayload.Page(
                    title = "Atomic deleted recovery",
                    body = NoteDocument.fromPlainText("Should not duplicate on checkpoint failure").toWireJson(),
                    section = null,
                    order = "a0",
                    level = 0,
                    legacy = null,
                ),
                baseVersion = 1L,
                idempotencyKey = "idem-atomic-del",
            ),
        )
        var persistedUploads = emptyList<PendingCopyUpload>()
        var checkpoints = 0

        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingEdits(persistedQueue)
            engine.loadPendingCopyUploads(persistedUploads)
            var failedCheckpoint = false
            try {
                engine.flushPendingEditsDetailed(creds) {
                    checkpoints++
                    if (checkpoints == 2) {
                        throw java.io.IOException("simulated cache write failure")
                    }
                    persistedQueue = engine.pendingEditsSnapshot()
                    persistedUploads = engine.pendingCopyUploadsSnapshot()
                }
            } catch (_: java.io.IOException) {
                failedCheckpoint = true
            }
            assertTrue("Completion checkpoint failure should propagate", failedCheckpoint)
            assertEquals("In-memory engine must restore retry record on checkpoint failure", 1, engine.pendingCopyUploadsSnapshot().size)
            assertEquals("In-memory engine must restore pending edit on checkpoint failure", 1, engine.pendingEditsSnapshot().size)
        }
        assertEquals("Exactly 1 pre-upload checkpoint before completion checkpoint failed", 2, checkpoints)
        assertEquals("Disk must still hold the retryable edit", 1, persistedQueue.size)
        assertEquals("Disk must still hold the allocated copy retry record", 1, persistedUploads.size)

        // Fresh engine restarts from disk -> reuses exact objectId & idempotencyKey without allocating a duplicate.
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingEdits(persistedQueue)
            engine.loadPendingCopyUploads(persistedUploads)
            val flush = engine.flushPendingEditsDetailed(creds) {
                persistedQueue = engine.pendingEditsSnapshot()
                persistedUploads = engine.pendingCopyUploadsSnapshot()
            }
            assertEquals(1, flush.rejectedEdits.size)
        }
        assertEquals(1, createObjectCalls)
        assertEquals(copyPutAttempts[0], copyPutAttempts[1])
        assertTrue(persistedQueue.isEmpty())
        assertTrue(persistedUploads.isEmpty())

        // Part B: Conflict-copy recovery fails on the 3rd checkpoint (1=savePage pre-recovery, 2=pre-upload alloc, 3=completion);
        // retry record must stay persisted atomically alongside the unresolved conflict.
        persistedQueue = listOf(
            PendingEdit(
                containerId = containerId,
                objectId = conflictPageId,
                payload = conflictPayload,
                baseVersion = 1L,
                idempotencyKey = "idem-atomic-cnf",
            ),
        )
        var persistedResolutions = emptyList<String>()
        checkpoints = 0
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingEdits(persistedQueue)
            engine.loadPendingCopyUploads(persistedUploads)
            engine.loadPendingConflictResolutions(persistedResolutions)
            var failedCheckpoint = false
            try {
                engine.flushPendingEditsDetailed(creds) {
                    checkpoints++
                    if (checkpoints == 3) {
                        throw java.io.IOException("simulated cache write failure")
                    }
                    persistedQueue = engine.pendingEditsSnapshot()
                    persistedUploads = engine.pendingCopyUploadsSnapshot()
                    persistedResolutions = engine.pendingConflictResolutionsSnapshot()
                }
            } catch (_: java.io.IOException) {
                failedCheckpoint = true
            }
            assertTrue(failedCheckpoint)
            assertEquals(1, engine.pendingCopyUploadsSnapshot().size)
            assertTrue(engine.pendingConflictResolutionsSnapshot().isEmpty())
        }
        assertEquals(3, checkpoints)
        assertEquals(1, persistedUploads.size)
        assertTrue(persistedResolutions.isEmpty())
        assertTrue(!conflictResolved)

        // Restart from disk -> reuses exact objectId & idempotencyKey and resolves conflict cleanly.
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingEdits(persistedQueue)
            engine.loadPendingCopyUploads(persistedUploads)
            engine.loadPendingConflictResolutions(persistedResolutions)
            val flush = engine.flushPendingEditsDetailed(creds) {
                persistedQueue = engine.pendingEditsSnapshot()
                persistedUploads = engine.pendingCopyUploadsSnapshot()
                persistedResolutions = engine.pendingConflictResolutionsSnapshot()
            }
            assertEquals(1, flush.flushedCount)
        }
        assertEquals(2, createObjectCalls)
        assertEquals(copyPutAttempts[2], copyPutAttempts[3])
        assertTrue(conflictResolved)
        assertTrue(persistedQueue.isEmpty())
        assertTrue(persistedUploads.isEmpty())
        assertTrue(persistedResolutions.isEmpty())
    }

    @Test
    fun recoveryCopyConflictVerifiesRemoteContentOrAllocatesFreshCopy() {
        val orgId = "org_test_copy_conflict"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val deletedPageMatchId = Ids.mint("obj", rng)
        val deletedPageOverwrittenId = Ids.mint("obj", rng)

        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val keyGen1 = ByteArray(32).also { rng.nextBytes(it) }
        val envGen1 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyGen1,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )

        val existingMatchObjId = "obj_00000000000000000000000701"
        val existingOverwrittenObjId = "obj_00000000000000000000000702"
        val freshAllocatedObjId = "obj_00000000000000000000000703"

        val matchPayload = ObjectPayload.Page(
            title = "Matched page",
            body = NoteDocument.fromPlainText("Exact recovered content").toWireJson(),
            section = null,
            order = "a0",
            level = 0,
            legacy = null,
        )
        val matchRecoveredPayload = matchPayload.copy(title = "Matched page (recovered copy)")
        val matchRemoteCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            existingMatchObjId,
            ContentKind.OBJECT,
            PayloadCodec.serialize(matchRecoveredPayload).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )

        val overwrittenPayload = ObjectPayload.Page(
            title = "User local content",
            body = NoteDocument.fromPlainText("Must not be silently dropped").toWireJson(),
            section = null,
            order = "a1",
            level = 0,
            legacy = null,
        )
        val differentRemoteCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            existingOverwrittenObjId,
            ContentKind.OBJECT,
            PayloadCodec.serialize(
                ObjectPayload.Page(
                    title = "Another client overwrote this copy",
                    body = NoteDocument.fromPlainText("Completely different text").toWireJson(),
                    section = null,
                    order = "a1",
                    level = 0,
                    legacy = null,
                ),
            ).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )

        var createObjectCalls = 0
        val storedObjects = LinkedHashMap<String, ByteArray>()
        storedObjects[existingMatchObjId] = matchRemoteCt
        storedObjects[existingOverwrittenObjId] = differentRemoteCt

        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            when {
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> {
                    val b = JSONArray()
                        .put(JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true))
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", "env_1")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(envGen1)),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && (path == "/api/v1/objects/$deletedPageMatchId" || path == "/api/v1/objects/$deletedPageOverwrittenId") -> {
                    val b = """{"error":"deleted"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(404, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "POST" && path == "/api/v1/containers/$containerId/objects" -> {
                    createObjectCalls++
                    val b = JSONObject().put("id", freshAllocatedObjId).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(201, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && (path == "/api/v1/objects/$existingMatchObjId" || path == "/api/v1/objects/$existingOverwrittenObjId") -> {
                    // Simulate expired server idempotency record -> 409 Conflict on baseVersion=0.
                    ex.requestBody.readBytes()
                    val b = """{"error":{"code":"version_conflict","message":"base version is stale"},"conflictId":"cnf_00000000000000000000000777","currentVersion":2}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(409, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$freshAllocatedObjId" -> {
                    storedObjects[freshAllocatedObjId] = ex.requestBody.readBytes()
                    val b = """{"version":1,"commitReceipt":"rec-fresh"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path.startsWith("/api/v1/objects/") -> {
                    val oid = path.removePrefix("/api/v1/objects/")
                    val ct = storedObjects[oid]
                    if (ct != null) {
                        ex.responseHeaders.add("Content-Type", "application/octet-stream")
                        ex.responseHeaders.add("X-Kynotes-Version", "2")
                        ex.responseHeaders.add("X-Kynotes-Key-Generation", "1")
                        ex.responseHeaders.add("X-Kynotes-Saved-At", "2026-12-03T00:00:00Z")
                        ex.sendResponseHeaders(200, ct.size.toLong())
                        ex.responseBody.use { it.write(ct) }
                    } else {
                        val b = """{"error":"not found"}""".toByteArray(StandardCharsets.UTF_8)
                        ex.responseHeaders.add("Content-Type", "application/json")
                        ex.sendResponseHeaders(404, b.size.toLong())
                        ex.responseBody.use { it.write(b) }
                    }
                }
                method == "GET" && path == "/api/v1/containers" -> {
                    val b = notebookList(containerId)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                else -> {
                    val b = "[]".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
            }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")

        // Case A: Conflict on pre-allocated copy whose remote content matches -> verified, no duplicate allocated.
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingEdits(
                listOf(
                    PendingEdit(
                        containerId = containerId,
                        objectId = deletedPageMatchId,
                        payload = matchPayload,
                        baseVersion = 1L,
                        idempotencyKey = "idem-match",
                    ),
                ),
            )
            engine.loadPendingCopyUploads(
                listOf(
                    PendingCopyUpload(
                        recoveryKey = "deleted:$containerId:$deletedPageMatchId:idem-match",
                        containerId = containerId,
                        objectId = existingMatchObjId,
                        idempotencyKey = "copy-idem-expired-1",
                    ),
                ),
            )
            val flush = engine.flushPendingEditsDetailed(creds)
            assertEquals(1, flush.rejectedEdits.size)
            assertEquals(existingMatchObjId, flush.rejectedEdits.single().recoveredPageId)
            assertEquals("Verified matching copy must not allocate a duplicate", 0, createObjectCalls)
            assertTrue(engine.pendingEditsSnapshot().isEmpty())
            assertTrue(engine.pendingCopyUploadsSnapshot().isEmpty())
        }

        // Case B: Conflict on pre-allocated copy overwritten by another client -> allocates fresh copy & saves user's content.
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingEdits(
                listOf(
                    PendingEdit(
                        containerId = containerId,
                        objectId = deletedPageOverwrittenId,
                        payload = overwrittenPayload,
                        baseVersion = 1L,
                        idempotencyKey = "idem-overwritten",
                    ),
                ),
            )
            engine.loadPendingCopyUploads(
                listOf(
                    PendingCopyUpload(
                        recoveryKey = "deleted:$containerId:$deletedPageOverwrittenId:idem-overwritten",
                        containerId = containerId,
                        objectId = existingOverwrittenObjId,
                        idempotencyKey = "copy-idem-expired-2",
                    ),
                ),
            )
            val flush = engine.flushPendingEditsDetailed(creds)
            assertEquals(1, flush.rejectedEdits.size)
            assertEquals(
                "Overwritten copy must NOT be treated as success; fresh copy must be allocated",
                freshAllocatedObjId,
                flush.rejectedEdits.single().recoveredPageId,
            )
            assertEquals(1, createObjectCalls)
            assertTrue(engine.pendingEditsSnapshot().isEmpty())
            assertTrue(engine.pendingCopyUploadsSnapshot().isEmpty())
        }

        val freshCt = storedObjects[freshAllocatedObjId]
        assertTrue("Fresh recovery copy must be uploaded to server", freshCt != null)
        val opened = NoteCrypto.openContent(keyGen1, containerId, freshAllocatedObjId, ContentKind.OBJECT, freshCt!!, false)
        val parsed = PayloadCodec.parse(String(opened.plaintext, StandardCharsets.UTF_8)) as ObjectPayload.Page
        assertEquals("User local content (recovered copy)", parsed.title)
        assertEquals(overwrittenPayload.body, parsed.body)
    }

    @Test
    fun orphanedUnsavedDraftsSurviveRemoteDeletionAndRevokedNotebookInLocalRecovery() {
        val orgId = "org_test_orphaned_drafts"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val containerA = Ids.mint("cnt", rng)
        val containerB = Ids.mint("cnt", rng)
        val keptPageId = Ids.mint("obj", rng)
        val deletedPageId = Ids.mint("obj", rng)
        val revokedPageId = Ids.mint("obj", rng)

        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val keyA = ByteArray(32).also { rng.nextBytes(it) }
        val keyB = ByteArray(32).also { rng.nextBytes(it) }
        val envA = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyA,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerA,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )
        val envB = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyB,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerB,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )
        fun sealMeta(key: ByteArray, cid: String, name: String): String =
            b64.encodeToString(
                NoteCrypto.sealContent(
                    contentKey = key,
                    containerId = cid,
                    boundId = cid,
                    kind = ContentKind.CONTAINER_META,
                    plaintext = JSONObject().put("name", name).toString().toByteArray(StandardCharsets.UTF_8),
                    random = rng,
                ),
            )
        fun sealPage(key: ByteArray, cid: String, oid: String, title: String, order: String): ByteArray =
            NoteCrypto.sealContent(
                contentKey = key,
                containerId = cid,
                boundId = oid,
                kind = ContentKind.OBJECT,
                plaintext = PayloadCodec.serialize(
                    ObjectPayload.Page(
                        title = title,
                        body = NoteDocument.fromPlainText("Remote $title").toWireJson(),
                        section = null,
                        order = order,
                        level = 0,
                        legacy = null,
                    ),
                ).toByteArray(StandardCharsets.UTF_8),
                random = rng,
            )

        val metaA = sealMeta(keyA, containerA, "Notebook A")
        val metaB = sealMeta(keyB, containerB, "Notebook B")
        val remotePages = mapOf(
            keptPageId to sealPage(keyA, containerA, keptPageId, "Kept Page", "a0"),
            deletedPageId to sealPage(keyA, containerA, deletedPageId, "To Be Deleted", "a1"),
            revokedPageId to sealPage(keyB, containerB, revokedPageId, "In Revoked Notebook", "a0"),
        )

        var remoteDeleted = false
        var remoteRevoked = false

        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            when {
                method == "GET" && path == "/api/v1/containers" -> {
                    val arr = JSONArray().put(
                        JSONObject()
                            .put("id", containerA)
                            .put("kind", "personal")
                            .put("metaCiphertext", metaA)
                            .put("metaVersion", 1L)
                            .put("keyGeneration", 1L)
                            .put("sharedGeneration", 1L)
                            .put("changeSeq", 1L)
                            .put("migratedV2", true),
                    )
                    if (!remoteRevoked) {
                        arr.put(
                            JSONObject()
                                .put("id", containerB)
                                .put("kind", "shared")
                                .put("metaCiphertext", metaB)
                                .put("metaVersion", 1L)
                                .put("keyGeneration", 1L)
                                .put("sharedGeneration", 1L)
                                .put("changeSeq", 1L)
                                .put("migratedV2", true),
                        )
                    }
                    val b = arr.toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && (path == "/api/v1/containers/$containerA/members" || path == "/api/v1/containers/$containerB/members") -> {
                    val b = JSONArray()
                        .put(JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true))
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerA/envelopes" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", "env_a")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(envA)),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerB/envelopes" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", "env_b")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(envB)),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerA/changes" -> {
                    val arr = JSONArray()
                        .put(
                            JSONObject()
                                .put("id", keptPageId)
                                .put("kind", "object")
                                .put("changeSeq", 1L)
                                .put("deleted", false),
                        )
                        .put(
                            JSONObject()
                                .put("id", deletedPageId)
                                .put("kind", "object")
                                .put("changeSeq", 2L)
                                .put("deleted", remoteDeleted),
                        )
                    val b = JSONObject()
                        .put("changes", arr)
                        .put("nextCursor", "2")
                        .put("hasMore", false)
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerB/changes" -> {
                    val arr = JSONArray().put(
                        JSONObject()
                            .put("id", revokedPageId)
                            .put("kind", "object")
                            .put("changeSeq", 1L)
                            .put("deleted", false),
                    )
                    val b = JSONObject()
                        .put("changes", arr)
                        .put("nextCursor", "1")
                        .put("hasMore", false)
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path.startsWith("/api/v1/objects/") -> {
                    val oid = path.removePrefix("/api/v1/objects/")
                    val ct = remotePages[oid]
                    if (ct != null) {
                        ex.responseHeaders.add("Content-Type", "application/octet-stream")
                        ex.responseHeaders.add("X-Kynotes-Version", "1")
                        ex.responseHeaders.add("X-Kynotes-Key-Generation", "1")
                        ex.responseHeaders.add("X-Kynotes-Saved-At", "2026-12-04T00:00:00Z")
                        ex.sendResponseHeaders(200, ct.size.toLong())
                        ex.responseBody.use { it.write(ct) }
                    } else {
                        val b = """{"error":"not found"}""".toByteArray(StandardCharsets.UTF_8)
                        ex.responseHeaders.add("Content-Type", "application/json")
                        ex.sendResponseHeaders(404, b.size.toLong())
                        ex.responseBody.use { it.write(b) }
                    }
                }
                else -> {
                    val b = "[]".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
            }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")
        val keptDraft = PageDraft(
            title = "Kept Page Unsaved",
            document = NoteDocument.fromPlainText("Still attached to Notebook A"),
            baseVersion = 1L,
        )
        val deletedDraft = PageDraft(
            title = "Deleted Page Unsaved",
            document = NoteDocument.fromPlainText("Important text typed before remote deletion"),
            baseVersion = 1L,
        )
        val revokedDraft = PageDraft(
            title = "Revoked Notebook Unsaved",
            document = NoteDocument.fromPlainText("Important text typed before access revocation"),
            baseVersion = 1L,
        )
        val drafts = mapOf(
            DraftKey(containerA, keptPageId) to keptDraft,
            DraftKey(containerA, deletedPageId) to deletedDraft,
            DraftKey(containerB, revokedPageId) to revokedDraft,
        )

        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            // Sync 1: all pages exist -> no local recovery notebook created.
            val sync1 = NotesSyncEngine.applyOfflineOverlays(
                snapshots = engine.syncAll(creds),
                pendingEdits = engine.pendingEditsSnapshot(),
                rejectedEdits = engine.rejectedEditsSnapshot(),
                drafts = drafts,
            )
            assertTrue(
                "No recovery notebook should appear while all drafted pages exist remotely",
                sync1.none { it.notebook.id == NotesSyncEngine.LOCAL_RECOVERY_CONTAINER_ID },
            )

            // Another client deletes deletedPageId and revokes Notebook B.
            remoteDeleted = true
            remoteRevoked = true

            // Sync 2: refresh must preserve BOTH orphaned drafts inside LOCAL_RECOVERY_CONTAINER_ID.
            val rawSync2 = engine.syncAll(creds)
            val sync2 = NotesSyncEngine.applyOfflineOverlays(
                snapshots = rawSync2,
                pendingEdits = engine.pendingEditsSnapshot(),
                rejectedEdits = engine.rejectedEditsSnapshot(),
                drafts = drafts,
            )
            val expectedDeletedRecId = NotesSyncEngine.recoveryPageId(containerA, deletedPageId)
            val expectedRevokedRecId = NotesSyncEngine.recoveryPageId(containerB, revokedPageId)
            val recovery = sync2.firstOrNull { it.notebook.id == NotesSyncEngine.LOCAL_RECOVERY_CONTAINER_ID }
            assertTrue("Orphaned unsaved drafts must appear in local recovery notebook", recovery != null)
            assertEquals(setOf(expectedDeletedRecId, expectedRevokedRecId), recovery!!.pages.map { it.id }.toSet())
            val recoveredDeleted = recovery.pages.first { it.id == expectedDeletedRecId }
            assertEquals("Deleted Page Unsaved", recoveredDeleted.title)
            assertEquals(
                "Important text typed before remote deletion",
                NoteDocument.parse(recoveredDeleted.body).toPlainText(),
            )
            val recoveredRevoked = recovery.pages.first { it.id == expectedRevokedRecId }
            assertEquals("Revoked Notebook Unsaved", recoveredRevoked.title)
            assertEquals(
                "Important text typed before access revocation",
                NoteDocument.parse(recoveredRevoked.body).toPlainText(),
            )
            assertTrue(
                "Still-synced page draft must remain in Notebook A, not duplicated into local recovery",
                recovery.pages.none { it.id == NotesSyncEngine.recoveryPageId(containerA, keptPageId) },
            )

            // Simulated restart hydration from persisted snapshots + persisted drafts still surfaces both.
            val afterRestart = NotesSyncEngine.applyOfflineOverlays(
                snapshots = rawSync2,
                pendingEdits = emptyList(),
                rejectedEdits = emptyList(),
                drafts = drafts,
            )
            val recoveryAfterRestart = afterRestart.first { it.notebook.id == NotesSyncEngine.LOCAL_RECOVERY_CONTAINER_ID }
            assertEquals(
                setOf(expectedDeletedRecId, expectedRevokedRecId),
                recoveryAfterRestart.pages.map { it.id }.toSet(),
            )

            // Dismissing both orphaned drafts removes the local recovery notebook completely.
            val afterDismiss = NotesSyncEngine.applyOfflineOverlays(
                snapshots = afterRestart,
                pendingEdits = emptyList(),
                rejectedEdits = emptyList(),
                drafts = drafts - DraftKey(containerA, deletedPageId) - DraftKey(containerB, revokedPageId),
            )
            assertTrue(afterDismiss.none { it.notebook.id == NotesSyncEngine.LOCAL_RECOVERY_CONTAINER_ID })
        }
    }

    @Test
    fun rejectedOfflineEditDoesNotOverwriteNewerUnsavedDraftAndInFlightDraftSurvivesRemoteDeletion() {
        val orgId = "org_test_live_draft_reconcile"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val rejectedPageId = Ids.mint("obj", rng)
        val inFlightDeletedPageId = Ids.mint("obj", rng)

        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val keyA = ByteArray(32).also { rng.nextBytes(it) }
        val envA = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyA,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )
        val metaA = b64.encodeToString(
            NoteCrypto.sealContent(
                contentKey = keyA,
                containerId = containerId,
                boundId = containerId,
                kind = ContentKind.CONTAINER_META,
                plaintext = JSONObject().put("name", "Work Notebook").toString().toByteArray(StandardCharsets.UTF_8),
                random = rng,
            ),
        )
        val remoteRejectedCt = NoteCrypto.sealContent(
            contentKey = keyA,
            containerId = containerId,
            boundId = rejectedPageId,
            kind = ContentKind.OBJECT,
            plaintext = PayloadCodec.serialize(
                ObjectPayload.Page(
                    title = "Server version",
                    body = NoteDocument.fromPlainText("Read-only server text").toWireJson(),
                    section = null,
                    order = "a0",
                    level = 0,
                    legacy = null,
                ),
            ).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )

        // Simulate a live state holder (equivalent to rememberUpdatedState(drafts) in AppShell)
        // that receives a newer draft while syncAll is in flight on the network.
        var liveDrafts: Map<DraftKey, PageDraft> = mapOf(
            DraftKey(containerId, rejectedPageId) to PageDraft(
                title = "Edit B (newer unsaved draft)",
                document = NoteDocument.fromPlainText("Newer unsaved typing B"),
                baseVersion = 1L,
                revision = 2L,
            ),
        )

        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            when {
                method == "GET" && path == "/api/v1/containers" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", containerId)
                            .put("kind", "shared")
                            .put("metaCiphertext", metaA)
                            .put("metaVersion", 1L)
                            .put("keyGeneration", 1L)
                            .put("sharedGeneration", 1L)
                            .put("changeSeq", 2L)
                            .put("migratedV2", true),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> {
                    val b = JSONArray()
                        .put(JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true))
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", "env_1")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(envA)),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$rejectedPageId" -> {
                    val b = """{"error":"forbidden"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(403, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/changes" -> {
                    // User types a new draft while syncAll is in flight, AND the remote page is deleted.
                    liveDrafts = liveDrafts + (
                        DraftKey(containerId, inFlightDeletedPageId) to PageDraft(
                            title = "In-flight draft C",
                            document = NoteDocument.fromPlainText("Typed while sync was running"),
                            baseVersion = 1L,
                            revision = 1L,
                        )
                    )
                    val arr = JSONArray()
                        .put(
                            JSONObject()
                                .put("id", rejectedPageId)
                                .put("kind", "object")
                                .put("changeSeq", 1L)
                                .put("deleted", false),
                        )
                        .put(
                            JSONObject()
                                .put("id", inFlightDeletedPageId)
                                .put("kind", "object")
                                .put("changeSeq", 2L)
                                .put("deleted", true),
                        )
                    val b = JSONObject()
                        .put("changes", arr)
                        .put("nextCursor", "2")
                        .put("hasMore", false)
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/objects/$rejectedPageId" -> {
                    ex.responseHeaders.add("Content-Type", "application/octet-stream")
                    ex.responseHeaders.add("X-Kynotes-Version", "1")
                    ex.responseHeaders.add("X-Kynotes-Key-Generation", "1")
                    ex.responseHeaders.add("X-Kynotes-Saved-At", "2026-12-04T00:00:00Z")
                    ex.sendResponseHeaders(200, remoteRejectedCt.size.toLong())
                    ex.responseBody.use { it.write(remoteRejectedCt) }
                }
                else -> {
                    val b = "[]".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
            }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")
        val olderQueuedEditA = PendingEdit(
            containerId = containerId,
            objectId = rejectedPageId,
            payload = ObjectPayload.Page(
                title = "Edit A (older queued save)",
                body = NoteDocument.fromPlainText("Older queued text A").toWireJson(),
                section = null,
                order = "a0",
                level = 0,
                legacy = null,
            ),
            baseVersion = 1L,
            idempotencyKey = "idem-edit-a-403",
        )

        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingEdits(listOf(olderQueuedEditA))
            val flush = engine.flushPendingEditsDetailed(creds)
            assertEquals(1, flush.rejectedEdits.size)
            assertEquals(403, flush.rejectedEdits.single().httpStatus)

            val fresh = engine.syncAll(creds)
            // Reconcile using the LIVE drafts snapshot (not the pre-sync snapshot).
            val reconciled = PageDrafts.reconcileAfterSync(
                liveDrafts = liveDrafts,
                savedVersions = flush.savedVersions,
                rejectedEdits = flush.rejectedEdits,
            )
            // 1. Older 403 edit A must NOT overwrite newer unsaved draft B.
            assertTrue(
                "Existing newer draft B must prevent restoring older 403 edit A over it",
                reconciled.newlyPreserved.isEmpty(),
            )
            assertEquals(
                "Edit B (newer unsaved draft)",
                reconciled.mergedDrafts[DraftKey(containerId, rejectedPageId)]?.title,
            )
            assertEquals(
                "Newer unsaved typing B",
                reconciled.mergedDrafts[DraftKey(containerId, rejectedPageId)]?.document?.toPlainText(),
            )

            // 2. Draft C typed while syncAll was in flight and its remote page disappeared must be
            //    surfaced in LOCAL_RECOVERY_CONTAINER_ID by the final overlay.
            val finalSnapshots = NotesSyncEngine.applyOfflineOverlays(
                snapshots = fresh,
                pendingEdits = engine.pendingEditsSnapshot(),
                rejectedEdits = engine.rejectedEditsSnapshot(),
                drafts = reconciled.mergedDrafts,
            )
            val recovery = finalSnapshots.firstOrNull { it.notebook.id == NotesSyncEngine.LOCAL_RECOVERY_CONTAINER_ID }
            assertTrue("In-flight draft C must be preserved in local recovery notebook", recovery != null)
            val expectedRecId = NotesSyncEngine.recoveryPageId(containerId, inFlightDeletedPageId)
            val recoveredC = recovery!!.pages.firstOrNull { it.id == expectedRecId }
            assertTrue("In-flight draft C must appear as a recovery page", recoveredC != null)
            assertEquals("In-flight draft C", recoveredC!!.title)
            assertEquals(
                "Typed while sync was running",
                NoteDocument.parse(recoveredC.body).toPlainText(),
            )
        }
    }

    @Test
    fun recoveryQueueNonBlockingAllocationRollbackAndStableConflictGroupKey() {
        val orgId = "org_test_recovery_resilience"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val deletedPageId = Ids.mint("obj", rng)
        val healthyPageId = Ids.mint("obj", rng)
        val conflictPageId = Ids.mint("obj", rng)
        val cnf1 = "cnf_00000000000000000000000801"
        val cnf2 = "cnf_00000000000000000000000802"

        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val keyGen1 = ByteArray(32).also { rng.nextBytes(it) }
        val envGen1 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyGen1,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )
        val serverConflictPageCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            conflictPageId,
            ContentKind.OBJECT,
            PayloadCodec.serialize(
                ObjectPayload.Page(
                    title = "Server v2",
                    body = NoteDocument.fromPlainText("Server body").toWireJson(),
                    section = null,
                    order = "a2",
                    level = 0,
                    legacy = null,
                ),
            ).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )
        val sharedConflictPayload = ObjectPayload.Page(
            title = "Shared conflict edit",
            body = NoteDocument.fromPlainText("Same body across two conflict records").toWireJson(),
            section = null,
            order = "a2",
            level = 0,
            legacy = null,
        )
        val conflictCt = NoteCrypto.sealContent(
            keyGen1,
            containerId,
            conflictPageId,
            ContentKind.OBJECT,
            PayloadCodec.serialize(sharedConflictPayload).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )

        var failCreateObjectWith503 = true
        var createObjectCalls = 0
        val copyPutAttempts = mutableListOf<Pair<String, String>>()
        val committedByIdem = LinkedHashMap<String, Pair<String, Long>>()
        val droppedOnce = HashSet<String>()
        var cnf1Resolved = false
        var cnf2Resolved = false
        var healthySaved = false

        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            when {
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> {
                    val b = JSONArray()
                        .put(JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true))
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", "env_1")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(envGen1)),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$deletedPageId" -> {
                    val b = """{"error":"not found"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(404, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$healthyPageId" -> {
                    ex.requestBody.readBytes()
                    healthySaved = true
                    val b = """{"version":2,"commitReceipt":"rec-healthy"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$conflictPageId" -> {
                    ex.requestBody.readBytes()
                    val b = """{"error":{"code":"version_conflict","message":"base version is stale"},"conflictId":"$cnf2"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(409, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/objects/$conflictPageId" -> {
                    ex.responseHeaders.add("Content-Type", "application/octet-stream")
                    ex.responseHeaders.add("X-Kynotes-Version", "2")
                    ex.responseHeaders.add("X-Kynotes-Key-Generation", "1")
                    ex.responseHeaders.add("X-Kynotes-Saved-At", "2026-12-04T00:00:00Z")
                    ex.sendResponseHeaders(200, serverConflictPageCt.size.toLong())
                    ex.responseBody.use { it.write(serverConflictPageCt) }
                }
                method == "GET" && path == "/api/v1/objects/$conflictPageId/conflicts" -> {
                    val arr = JSONArray()
                        .put(
                            JSONObject()
                                .put("id", cnf1)
                                .put("baseVersion", 1L)
                                .put("currentVersion", 2L)
                                .put("keyGeneration", 1L)
                                .put("createdAt", "2026-12-04T00:00:01Z")
                                .put("resolved", cnf1Resolved),
                        )
                        .put(
                            JSONObject()
                                .put("id", cnf2)
                                .put("baseVersion", 1L)
                                .put("currentVersion", 2L)
                                .put("keyGeneration", 1L)
                                .put("createdAt", "2026-12-04T00:00:02Z")
                                .put("resolved", cnf2Resolved),
                        )
                    val b = arr.toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && (path == "/api/v1/conflicts/$cnf1" || path == "/api/v1/conflicts/$cnf2") -> {
                    ex.responseHeaders.add("Content-Type", "application/octet-stream")
                    ex.sendResponseHeaders(200, conflictCt.size.toLong())
                    ex.responseBody.use { it.write(conflictCt) }
                }
                method == "POST" && path == "/api/v1/conflicts/$cnf1/resolve" -> {
                    cnf1Resolved = true
                    val b = """{"ok":true}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "POST" && path == "/api/v1/conflicts/$cnf2/resolve" -> {
                    cnf2Resolved = true
                    val b = """{"ok":true}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "POST" && path == "/api/v1/containers/$containerId/objects" -> {
                    if (failCreateObjectWith503) {
                        val b = """{"error":"temporary 503"}""".toByteArray(StandardCharsets.UTF_8)
                        ex.responseHeaders.add("Content-Type", "application/json")
                        ex.sendResponseHeaders(503, b.size.toLong())
                        ex.responseBody.use { it.write(b) }
                    } else {
                        createObjectCalls++
                        val newId = "obj_${"%026d".format(800 + createObjectCalls)}"
                        val b = JSONObject().put("id", newId).toString().toByteArray(StandardCharsets.UTF_8)
                        ex.responseHeaders.add("Content-Type", "application/json")
                        ex.sendResponseHeaders(201, b.size.toLong())
                        ex.responseBody.use { it.write(b) }
                    }
                }
                method == "PUT" && path.startsWith("/api/v1/objects/obj_") -> {
                    val oid = path.removePrefix("/api/v1/objects/")
                    val idemKey = ex.requestHeaders.getFirst("Idempotency-Key") ?: ""
                    ex.requestBody.readBytes()
                    copyPutAttempts.add(oid to idemKey)
                    val replay = committedByIdem[idemKey]
                    if (replay != null && replay.first == oid) {
                        val b = """{"version":${replay.second},"commitReceipt":"replay-$oid"}""".toByteArray(StandardCharsets.UTF_8)
                        ex.responseHeaders.add("Content-Type", "application/json")
                        ex.sendResponseHeaders(200, b.size.toLong())
                        ex.responseBody.use { it.write(b) }
                    } else {
                        committedByIdem[idemKey] = oid to 1L
                        if (droppedOnce.add(oid)) {
                            val b = """{"error":"lost response"}""".toByteArray(StandardCharsets.UTF_8)
                            ex.responseHeaders.add("Content-Type", "application/json")
                            ex.sendResponseHeaders(502, b.size.toLong())
                            ex.responseBody.use { it.write(b) }
                        } else {
                            val b = """{"version":1,"commitReceipt":"rec-$oid"}""".toByteArray(StandardCharsets.UTF_8)
                            ex.responseHeaders.add("Content-Type", "application/json")
                            ex.sendResponseHeaders(200, b.size.toLong())
                            ex.responseBody.use { it.write(b) }
                        }
                    }
                }
                method == "GET" && path == "/api/v1/containers" -> {
                    val b = notebookList(containerId)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                else -> {
                    val b = "[]".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
            }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")

        // 1. Queue blocking: deletedPageId hits 404 -> recovery copy gets 503 (RetryLater),
        //    yet healthyPageId later in the queue MUST still flush without being blocked!
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingEdits(
                listOf(
                    PendingEdit(
                        containerId = containerId,
                        objectId = deletedPageId,
                        payload = ObjectPayload.Page(
                            title = "Deleted transient",
                            body = NoteDocument.fromPlainText("Retry later").toWireJson(),
                            section = null,
                            order = "a0",
                            level = 0,
                            legacy = null,
                        ),
                        baseVersion = 1L,
                        idempotencyKey = "idem-del-503",
                    ),
                    PendingEdit(
                        containerId = containerId,
                        objectId = healthyPageId,
                        payload = ObjectPayload.Page(
                            title = "Healthy later edit",
                            body = NoteDocument.fromPlainText("Must still flush").toWireJson(),
                            section = null,
                            order = "a1",
                            level = 0,
                            legacy = null,
                        ),
                        baseVersion = 1L,
                        idempotencyKey = "idem-healthy",
                    ),
                ),
            )
            val flush = engine.flushPendingEditsDetailed(creds)
            assertTrue("Healthy later edit must still flush despite earlier recovery 503", healthySaved)
            assertEquals(1, flush.flushedCount)
            assertEquals(2L, flush.savedVersions[DraftKey(containerId, healthyPageId)])
            assertEquals(listOf(deletedPageId), engine.pendingEditsSnapshot().map { it.objectId })

            // 2. Missing checkpoint rollback: when allocateFreshUpload checkpoint throws IOException,
            //    pendingCopyUploads MUST be rolled back so no uncheckpointed record lingers in memory.
            failCreateObjectWith503 = false
            engine.flushPendingEditsDetailed(creds) {
                throw java.io.IOException("simulated allocation checkpoint failure")
            }
            assertTrue(
                "Uncheckpointed allocation record must not linger in memory after checkpoint failure",
                engine.pendingCopyUploadsSnapshot().isEmpty(),
            )
            assertEquals(listOf(deletedPageId), engine.pendingEditsSnapshot().map { it.objectId })
        }

        // 3. Unstable conflict-group key: [cnf1, cnf2] share identical content; upload commits then
        //    loses response (502); another client resolves cnf1 before retry so only [cnf2] remains.
        //    Retry MUST still match the persisted upload record and NOT allocate a duplicate copy!
        var persistedQueue = listOf(
            PendingEdit(
                containerId = containerId,
                objectId = conflictPageId,
                payload = sharedConflictPayload,
                baseVersion = 1L,
                idempotencyKey = "idem-stable-group",
            ),
        )
        var persistedUploads = emptyList<PendingCopyUpload>()
        val createsBeforeConflict = createObjectCalls
        val putsBeforeConflict = copyPutAttempts.size

        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingEdits(persistedQueue)
            engine.loadPendingCopyUploads(persistedUploads)
            var threw502 = false
            try {
                engine.flushPendingEditsDetailed(creds) {
                    persistedQueue = engine.pendingEditsSnapshot()
                    persistedUploads = engine.pendingCopyUploadsSnapshot()
                }
            } catch (e: ApiException) {
                threw502 = e.status == 502
            }
            assertTrue("Lost response 502 should propagate", threw502)
        }
        assertEquals(createsBeforeConflict + 1, createObjectCalls)
        assertEquals(1, persistedUploads.size)

        // Another client resolves cnf1 before our retry!
        cnf1Resolved = true

        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingEdits(persistedQueue)
            engine.loadPendingCopyUploads(persistedUploads)
            val flush = engine.flushPendingEditsDetailed(creds) {
                persistedQueue = engine.pendingEditsSnapshot()
                persistedUploads = engine.pendingCopyUploadsSnapshot()
            }
            assertEquals(1, flush.flushedCount)
        }
        assertEquals(
            "Resolving a subset of conflicts in a group must NOT allocate a second recovery copy",
            createsBeforeConflict + 1,
            createObjectCalls,
        )
        assertEquals(putsBeforeConflict + 2, copyPutAttempts.size)
        assertEquals(copyPutAttempts[putsBeforeConflict], copyPutAttempts[putsBeforeConflict + 1])
        assertTrue(cnf2Resolved)
        assertTrue(persistedQueue.isEmpty())
        assertTrue(persistedUploads.isEmpty())
    }

    @Test
    fun orphanedDraftsWithSamePageIdAcrossTwoNotebooksDoNotCollideAndDismissIndependently() {
        val containerA = Ids.mint("cnt", rng)
        val containerB = Ids.mint("cnt", rng)
        val sharedPageId = Ids.mint("obj", rng)
        val keyA = DraftKey(containerA, sharedPageId)
        val keyB = DraftKey(containerB, sharedPageId)
        val draftA = PageDraft(
            title = "Draft from Notebook A",
            document = NoteDocument.fromPlainText("Notebook A unsaved content"),
            baseVersion = 1L,
        )
        val draftB = PageDraft(
            title = "Draft from Notebook B",
            document = NoteDocument.fromPlainText("Notebook B unsaved content"),
            baseVersion = 3L,
        )
        val drafts = mapOf(keyA to draftA, keyB to draftB)

        val overlaid = NotesSyncEngine.applyOfflineOverlays(
            snapshots = emptyList(),
            pendingEdits = emptyList(),
            rejectedEdits = emptyList(),
            drafts = drafts,
        )
        val recovery = overlaid.single { it.notebook.id == NotesSyncEngine.LOCAL_RECOVERY_CONTAINER_ID }
        val recIdA = NotesSyncEngine.recoveryPageId(containerA, sharedPageId)
        val recIdB = NotesSyncEngine.recoveryPageId(containerB, sharedPageId)
        assertEquals(setOf(recIdA, recIdB), recovery.pages.map { it.id }.toSet())
        assertEquals(keyA, NotesSyncEngine.parseRecoveryPageId(recIdA))
        assertEquals(keyB, NotesSyncEngine.parseRecoveryPageId(recIdB))

        val pageA = recovery.pages.first { it.id == recIdA }
        val pageB = recovery.pages.first { it.id == recIdB }
        assertEquals("Draft from Notebook A", pageA.title)
        assertEquals("Notebook A unsaved content", NoteDocument.parse(pageA.body).toPlainText())
        assertEquals("Draft from Notebook B", pageB.title)
        assertEquals("Notebook B unsaved content", NoteDocument.parse(pageB.body).toPlainText())

        // Dismiss ONLY Notebook A's recovered entry -> Notebook B's entry must remain untouched.
        val sourceA = NotesSyncEngine.parseRecoveryPageId(recIdA)!!
        val afterDismissA = NotesSyncEngine.applyOfflineOverlays(
            snapshots = overlaid,
            pendingEdits = emptyList(),
            rejectedEdits = emptyList(),
            drafts = drafts - sourceA,
        )
        val remainingRecovery = afterDismissA.single { it.notebook.id == NotesSyncEngine.LOCAL_RECOVERY_CONTAINER_ID }
        assertEquals(listOf(recIdB), remainingRecovery.pages.map { it.id })
        assertEquals("Draft from Notebook B", remainingRecovery.pages.single().title)

        // Dismiss Notebook B's entry -> local recovery notebook disappears completely.
        val sourceB = NotesSyncEngine.parseRecoveryPageId(recIdB)!!
        val afterDismissBoth = NotesSyncEngine.applyOfflineOverlays(
            snapshots = afterDismissA,
            pendingEdits = emptyList(),
            rejectedEdits = emptyList(),
            drafts = drafts - sourceA - sourceB,
        )
        assertTrue(afterDismissBoth.isEmpty())
    }

    @Test
    fun pendingQueueAndCreateOperationsScopeByContainerAndRejectCreationConflicts() {
        val orgId = "org_test_queue_and_create"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val containerA = Ids.mint("cnt", rng)
        val containerB = Ids.mint("cnt", rng)
        val sharedPageId = Ids.mint("obj", rng)

        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val keyA = ByteArray(32).also { rng.nextBytes(it) }
        val keyB = ByteArray(32).also { rng.nextBytes(it) }
        val envA = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyA,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerA,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )
        val envB = EnvelopeCrypto.sealPqEnvelope(
            contentKey = keyB,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerB,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )

        var failSavesWith503 = true
        var createSeq = 0
        val createdIds = HashSet<String>()

        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            when {
                method == "GET" && (path == "/api/v1/containers/$containerA/members" || path == "/api/v1/containers/$containerB/members") -> {
                    val b = JSONArray()
                        .put(JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true))
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerA/envelopes" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", "env_a")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(envA)),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerB/envelopes" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", "env_b")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(envB)),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$sharedPageId" -> {
                    ex.requestBody.readBytes()
                    if (failSavesWith503) {
                        val b = """{"error":"offline"}""".toByteArray(StandardCharsets.UTF_8)
                        ex.responseHeaders.add("Content-Type", "application/json")
                        ex.sendResponseHeaders(503, b.size.toLong())
                        ex.responseBody.use { it.write(b) }
                    } else {
                        val b = """{"version":2,"commitReceipt":"rec-ok"}""".toByteArray(StandardCharsets.UTF_8)
                        ex.responseHeaders.add("Content-Type", "application/json")
                        ex.sendResponseHeaders(200, b.size.toLong())
                        ex.responseBody.use { it.write(b) }
                    }
                }
                method == "POST" && path == "/api/v1/containers/$containerA/objects" -> {
                    createSeq++
                    val newId = "obj_${"%026d".format(900 + createSeq)}"
                    createdIds.add(newId)
                    val b = JSONObject().put("id", newId).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(201, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path.startsWith("/api/v1/objects/") -> {
                    val oid = path.removePrefix("/api/v1/objects/")
                    ex.requestBody.readBytes()
                    if (oid in createdIds) {
                        // Simulate another client racing to write the newly allocated object -> 409 Conflict.
                        val b = """{"error":{"code":"version_conflict","message":"base version is stale"},"conflictId":"cnf_00000000000000000000000999","currentVersion":1}""".toByteArray(StandardCharsets.UTF_8)
                        ex.responseHeaders.add("Content-Type", "application/json")
                        ex.sendResponseHeaders(409, b.size.toLong())
                        ex.responseBody.use { it.write(b) }
                    } else {
                        val b = """{"version":1,"commitReceipt":"rec"}""".toByteArray(StandardCharsets.UTF_8)
                        ex.responseHeaders.add("Content-Type", "application/json")
                        ex.sendResponseHeaders(200, b.size.toLong())
                        ex.responseBody.use { it.write(b) }
                    }
                }
                method == "GET" && path == "/api/v1/containers" -> {
                    val b = notebookList(containerA, containerB)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                else -> {
                    val b = "[]".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
            }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")
        val pageA = NotePage(
            id = sharedPageId,
            title = "Notebook A edit",
            body = NoteDocument.fromPlainText("A body").toWireJson(),
            section = null,
            order = "a0",
            level = 0,
            version = 1L,
            savedAt = "",
            legacy = null,
        )
        val pageB = NotePage(
            id = sharedPageId,
            title = "Notebook B edit",
            body = NoteDocument.fromPlainText("B body").toWireJson(),
            section = null,
            order = "a0",
            level = 0,
            version = 1L,
            savedAt = "",
            legacy = null,
        )

        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            // 1. Offline queue must scope by (containerId, objectId) so Notebook B does not delete Notebook A's edit.
            assertTrue(engine.savePage(creds, containerA, pageA) is PageSaveOutcome.QueuedOffline)
            assertTrue(engine.savePage(creds, containerB, pageB) is PageSaveOutcome.QueuedOffline)
            assertEquals(
                setOf(containerA to sharedPageId, containerB to sharedPageId),
                engine.pendingEditsSnapshot().map { it.containerId to it.objectId }.toSet(),
            )

            // Saving Notebook B removes ONLY Notebook B's queued entry, leaving Notebook A intact.
            failSavesWith503 = false
            assertTrue(engine.savePage(creds, containerB, pageB) is PageSaveOutcome.Saved)
            assertEquals(
                listOf(containerA to sharedPageId),
                engine.pendingEditsSnapshot().map { it.containerId to it.objectId },
            )

            // 2. createPage, createSection, and createSectionGroup must throw ApiException(409) on Conflict.
            var pageConflict = false
            try {
                engine.createPage(creds, containerA, null, "Conflicting page")
            } catch (e: ApiException) {
                pageConflict = e.status == 409
            }
            assertTrue("createPage must reject initial Conflict instead of returning false success", pageConflict)

            var sectionConflict = false
            try {
                engine.createSection(creds, containerA, "Conflicting section")
            } catch (e: ApiException) {
                sectionConflict = e.status == 409
            }
            assertTrue("createSection must reject initial Conflict instead of returning false success", sectionConflict)

            var groupConflict = false
            try {
                engine.createSectionGroup(creds, containerA, "Conflicting group")
            } catch (e: ApiException) {
                groupConflict = e.status == 409
            }
            assertTrue("createSectionGroup must reject initial Conflict instead of returning false success", groupConflict)
        }
    }

    @Test
    fun flushCheckpointAppliesFlushedPayloadAndDoesNotStarveLaterConflictResolutions() {
        val orgId = "org_test_flush_checkpoint_and_resolve"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val pageId = Ids.mint("obj", rng)
        val missingPageId = Ids.mint("obj", rng)
        val failingConflictId = "cnf_00000000000000000000000101"
        val healthyConflictId = "cnf_00000000000000000000000102"

        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val key1 = ByteArray(32).also { rng.nextBytes(it) }
        val env1 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = key1,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )

        val resolvedIds = mutableListOf<String>()
        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            when {
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> {
                    val b = JSONArray()
                        .put(JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true))
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", "env_1")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(env1)),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "POST" && path == "/api/v1/conflicts/$failingConflictId/resolve" -> {
                    val b = """{"error":"temporary outage"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(503, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "POST" && path == "/api/v1/conflicts/$healthyConflictId/resolve" -> {
                    resolvedIds.add(healthyConflictId)
                    val b = """{"ok":true}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$pageId" -> {
                    ex.requestBody.readBytes()
                    val b = """{"version":2,"commitReceipt":"rec-page-2"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$missingPageId" -> {
                    ex.requestBody.readBytes()
                    val b = """{"version":3,"commitReceipt":"rec-missing-3"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers" -> {
                    val b = notebookList(containerId)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                else -> {
                    val b = "[]".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
            }
        }
        server.start()

        val staleSnapshots = listOf(
            NotebookSnapshot(
                notebook = NotebookSummary(
                    id = containerId,
                    kind = "personal",
                    name = "Personal",
                    keyGeneration = 1L,
                    sharedGeneration = 0L,
                    metaVersion = 1L,
                    changeSeq = 1L,
                    migratedV2 = true,
                ),
                groups = emptyList(),
                sections = emptyList(),
                pages = listOf(
                    NotePage(
                        id = pageId,
                        title = "Stale Cached Title",
                        body = NoteDocument.fromPlainText("Stale cached body").toWireJson(),
                        section = null,
                        order = "a0",
                        level = 0,
                        version = 1L,
                        savedAt = "2026-12-03T00:00:00Z",
                        legacy = null,
                    ),
                ),
            ),
        )
        val flushedBody = NoteDocument.fromPlainText("Flushed offline body").toWireJson()
        val missingBody = NoteDocument.fromPlainText("Missing snapshot page body").toWireJson()
        val creds = SessionCredentials(origin, null, "sess", "csrf")

        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            engine.loadPendingConflictResolutions(listOf(failingConflictId, healthyConflictId))
            engine.loadPendingEdits(
                listOf(
                    PendingEdit(
                        containerId = containerId,
                        objectId = pageId,
                        payload = ObjectPayload.Page(
                            title = "Flushed Title",
                            body = flushedBody,
                            section = null,
                            order = "a0",
                            level = 0,
                            legacy = null,
                        ),
                        baseVersion = 1L,
                        idempotencyKey = "idem-flush-payload",
                    ),
                    PendingEdit(
                        containerId = containerId,
                        objectId = missingPageId,
                        payload = ObjectPayload.Page(
                            title = "Appended Page",
                            body = missingBody,
                            section = null,
                            order = "a1",
                            level = 0,
                            legacy = null,
                        ),
                        baseVersion = 2L,
                        idempotencyKey = "idem-flush-missing",
                    ),
                ),
            )

            var checkpointedSnapshots = staleSnapshots
            val flush = engine.flushPendingEditsDetailed(creds) { partial ->
                val baseWithFlushed = NotesSyncEngine.applyFlushedPages(
                    snapshots = staleSnapshots,
                    savedPages = partial.savedPages,
                    createdCopies = partial.createdCopies,
                )
                checkpointedSnapshots = NotesSyncEngine.applyOfflineOverlays(
                    snapshots = baseWithFlushed,
                    pendingEdits = engine.pendingEditsSnapshot(),
                    rejectedEdits = engine.rejectedEditsSnapshot(),
                )
            }

            // 1. Failing conflict resolution (503) must stay queued without starving healthyConflictId.
            assertEquals(listOf(healthyConflictId), resolvedIds)
            assertEquals(listOf(failingConflictId), engine.pendingConflictResolutionsSnapshot())

            // 2. Progress checkpoint must persist BOTH the flushed payload and the advanced version,
            //    even before syncAll runs (or if syncAll subsequently fails).
            assertEquals(2, flush.flushedCount)
            assertTrue(engine.pendingEditsSnapshot().isEmpty())
            val pagesById = checkpointedSnapshots.single().pages.associateBy { it.id }
            val updatedPage = pagesById[pageId]!!
            assertEquals("Flushed Title", updatedPage.title)
            assertEquals(flushedBody, updatedPage.body)
            assertEquals(2L, updatedPage.version)
            assertEquals("2026-12-03T00:00:00Z", updatedPage.savedAt)

            val appendedPage = pagesById[missingPageId]!!
            assertEquals("Appended Page", appendedPage.title)
            assertEquals(missingBody, appendedPage.body)
            assertEquals(3L, appendedPage.version)
        }
    }

    @Test
    fun malformedConflictPayloadFallsBackToSubmittedEditDuringRecovery() {
        val orgId = "org_test_malformed_conflict_json"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val pageId = Ids.mint("obj", rng)
        val copyId = Ids.mint("obj", rng)
        val conflictId = "cnf_00000000000000000000000777"

        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val key1 = ByteArray(32).also { rng.nextBytes(it) }
        val env1 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = key1,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )
        val serverPayload = ObjectPayload.Page(
            title = "Server Page",
            body = NoteDocument.fromPlainText("Remote text").toWireJson(),
            section = null,
            order = "a0",
            level = 0,
            legacy = null,
        )
        val serverCt = NoteCrypto.sealContent(
            key1,
            containerId,
            pageId,
            ContentKind.OBJECT,
            PayloadCodec.serialize(serverPayload).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )
        // Valid authenticated ciphertext, but malformed JSON inside so PayloadCodec.parse throws.
        val malformedConflictCt = NoteCrypto.sealContent(
            key1,
            containerId,
            pageId,
            ContentKind.OBJECT,
            "{not valid json".toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )

        var uploadedCopyPlain: String? = null
        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            when {
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> {
                    val b = JSONArray()
                        .put(JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true))
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", "env_1")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(env1)),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$pageId" -> {
                    ex.requestBody.readBytes()
                    val b = """{"error":{"code":"version_conflict","message":"base version is stale"},"conflictId":"$conflictId","currentVersion":2}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(409, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/objects/$pageId" -> {
                    ex.responseHeaders.add("Content-Type", "application/octet-stream")
                    ex.responseHeaders.add("X-Kynotes-Version", "2")
                    ex.responseHeaders.add("X-Kynotes-Key-Generation", "1")
                    ex.responseHeaders.add("X-Kynotes-Saved-At", "2026-12-04T00:00:00Z")
                    ex.sendResponseHeaders(200, serverCt.size.toLong())
                    ex.responseBody.use { it.write(serverCt) }
                }
                method == "GET" && path == "/api/v1/objects/$pageId/conflicts" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", conflictId)
                            .put("keyGeneration", 1L)
                            .put("createdAt", "2026-12-04T00:00:01Z")
                            .put("resolved", false),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/conflicts/$conflictId" -> {
                    ex.responseHeaders.add("Content-Type", "application/octet-stream")
                    ex.sendResponseHeaders(200, malformedConflictCt.size.toLong())
                    ex.responseBody.use { it.write(malformedConflictCt) }
                }
                method == "POST" && path == "/api/v1/containers/$containerId/objects" -> {
                    val b = JSONObject().put("id", copyId).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(201, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PUT" && path == "/api/v1/objects/$copyId" -> {
                    val bodyBytes = ex.requestBody.readBytes()
                    uploadedCopyPlain = String(
                        NoteCrypto.openContent(key1, containerId, copyId, ContentKind.OBJECT, bodyBytes, allowV1 = false).plaintext,
                        StandardCharsets.UTF_8,
                    )
                    val b = """{"version":1,"commitReceipt":"rec-copy"}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers" -> {
                    val b = notebookList(containerId)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                else -> {
                    val b = "[]".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
            }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")
        val submittedBody = NoteDocument.fromPlainText("Local fallback text").toWireJson()
        val localPage = NotePage(
            id = pageId,
            title = "Local Edited Title",
            body = submittedBody,
            section = null,
            order = "a0",
            level = 0,
            version = 1L,
            savedAt = "",
            legacy = null,
        )

        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            val outcome = engine.savePage(creds, containerId, localPage)
            assertTrue("Malformed conflict JSON must fall back to submitted edit instead of aborting recovery", outcome is PageSaveOutcome.RecoveredConflict)
            val recovered = outcome as PageSaveOutcome.RecoveredConflict
            assertEquals(1, recovered.conflictCopies.size)
            assertEquals(copyId, recovered.conflictCopies.single().id)
            assertEquals(submittedBody, recovered.conflictCopies.single().body)
            assertTrue(engine.pendingEditsSnapshot().isEmpty())
            val parsedCopy = PayloadCodec.parse(uploadedCopyPlain!!) as ObjectPayload.Page
            assertEquals(submittedBody, parsedCopy.body)
        }
    }

    @Test
    fun applyFlushedPagesPreservesOrphanedContainerPagesAndRecoveryCopiesAcrossOfflineOverlays() {
        val missingContainerId = Ids.mint("cnt", rng)
        val missingCopyContainerId = Ids.mint("cnt", rng)
        val orphanedPageId = Ids.mint("obj", rng)
        val recoveredCopyId = Ids.mint("obj", rng)

        val flushedPage = NotePage(
            id = orphanedPageId,
            title = "Orphaned Pending Flushed",
            body = NoteDocument.fromPlainText("Must stay readable offline if syncAll fails").toWireJson(),
            section = null,
            order = "a0",
            level = 0,
            version = 4L,
            savedAt = "",
            legacy = null,
        )
        val recoveredCopy = NotePage(
            id = recoveredCopyId,
            title = "Recovered Copy (Missing Container)",
            body = NoteDocument.fromPlainText("Copy body").toWireJson(),
            section = null,
            order = "a0",
            level = 0,
            version = 1L,
            savedAt = "",
            legacy = null,
        )

        // Start from a snapshot list that only contained the local recovery notebook (no source container).
        val initialRecoveryOnly = NotesSyncEngine.applyOfflineOverlays(
            snapshots = emptyList(),
            pendingEdits = listOf(
                PendingEdit(
                    containerId = missingContainerId,
                    objectId = orphanedPageId,
                    payload = ObjectPayload.Page(
                        title = flushedPage.title,
                        body = flushedPage.body,
                        section = null,
                        order = "a0",
                        level = 0,
                        legacy = null,
                    ),
                    baseVersion = 3L,
                    idempotencyKey = "idem-orphan",
                ),
            ),
        )
        assertEquals(listOf(NotesSyncEngine.LOCAL_RECOVERY_CONTAINER_ID), initialRecoveryOnly.map { it.notebook.id })

        // Once the orphaned edit flushes and pendingEdits becomes empty, checkpointing via
        // applyFlushedPages + applyOfflineOverlays must keep both the flushed page and any
        // recovery copies for missing containers available offline.
        val withFlushed = NotesSyncEngine.applyFlushedPages(
            snapshots = initialRecoveryOnly,
            savedPages = mapOf(DraftKey(missingContainerId, orphanedPageId) to flushedPage),
            createdCopies = mapOf(missingCopyContainerId to listOf(recoveredCopy)),
        )
        val checkpointed = NotesSyncEngine.applyOfflineOverlays(
            snapshots = withFlushed,
            pendingEdits = emptyList(),
            rejectedEdits = emptyList(),
        )

        val restoredContainer = checkpointed.firstOrNull { it.notebook.id == missingContainerId }
        assertTrue("Flushed page from missing container must be preserved in checkpoint", restoredContainer != null)
        assertEquals(flushedPage, restoredContainer!!.pages.single())

        val copyContainer = checkpointed.firstOrNull { it.notebook.id == missingCopyContainerId }
        assertTrue("Recovery copy from missing container must be preserved in checkpoint", copyContainer != null)
        assertEquals(recoveredCopy, copyContainer!!.pages.single())

        // Re-running applyOfflineOverlays after an offline restart still preserves both snapshots.
        val afterRestart = NotesSyncEngine.applyOfflineOverlays(
            snapshots = checkpointed,
            pendingEdits = emptyList(),
            rejectedEdits = emptyList(),
        )
        assertEquals(flushedPage, afterRestart.first { it.notebook.id == missingContainerId }.pages.single())
        assertEquals(recoveredCopy, afterRestart.first { it.notebook.id == missingCopyContainerId }.pages.single())

        // Reapplying overlays with a newer in-flight orphaned draft typed while flush/sync was running
        // must surface that draft in LOCAL_RECOVERY_CONTAINER_ID even if syncAll fails after checkpoint.
        val inFlightMissingContainerId = Ids.mint("cnt", rng)
        val inFlightOrphanPageId = Ids.mint("obj", rng)
        val inFlightDraftKey = DraftKey(inFlightMissingContainerId, inFlightOrphanPageId)
        val inFlightDraft = PageDraft(
            title = "Typed While Syncing",
            document = NoteDocument.fromPlainText("In-flight orphaned draft body"),
            baseVersion = 1L,
        )
        val reconciled = PageDrafts.reconcileAfterSync(
            liveDrafts = mapOf(inFlightDraftKey to inFlightDraft),
            savedVersions = mapOf(DraftKey(missingContainerId, orphanedPageId) to flushedPage.version),
            rejectedEdits = emptyList(),
        )
        val publishedAfterFailure = NotesSyncEngine.applyOfflineOverlays(
            snapshots = checkpointed,
            pendingEdits = emptyList(),
            rejectedEdits = emptyList(),
            drafts = reconciled.mergedDrafts,
        )
        val recoverySnap = publishedAfterFailure.firstOrNull {
            it.notebook.id == NotesSyncEngine.LOCAL_RECOVERY_CONTAINER_ID
        }
        assertTrue("In-flight orphaned draft must remain visible in recovery notebook after sync failure", recoverySnap != null)
        assertEquals(
            NotesSyncEngine.recoveryPageId(inFlightMissingContainerId, inFlightOrphanPageId),
            recoverySnap!!.pages.single().id,
        )
        assertEquals("Typed While Syncing", recoverySnap.pages.single().title)
    }

    @Test
    fun uploadAttachmentRetriesAttachOnVersionConflictWithoutReuploading() {
        val orgId = "org_test_attachment_attach_retry"
        val aliceUserId = Ids.mint("usr", rng)
        val aliceDeviceId = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val pageId = Ids.mint("obj", rng)
        val uploadId = "ups_00000000000000000000000001"
        val attachmentId = Ids.mint("att", rng)

        val aliceIdentity = IdentityCrypto.generatePqIdentity(random = rng)
        val key1 = ByteArray(32).also { rng.nextBytes(it) }
        val env1 = EnvelopeCrypto.sealPqEnvelope(
            contentKey = key1,
            recipientPublicKey = aliceIdentity.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = 1L,
            recipientDeviceId = aliceDeviceId,
            senderPrivateKey = aliceIdentity.privateKey,
            senderDeviceId = aliceDeviceId,
        )
        val serverPageCt = NoteCrypto.sealContent(
            key1,
            containerId,
            pageId,
            ContentKind.OBJECT,
            PayloadCodec.serialize(
                ObjectPayload.Page(
                    title = "Updated Server Page",
                    body = NoteDocument.fromPlainText("Latest").toWireJson(),
                    section = null,
                    order = "a0",
                    level = 0,
                    legacy = null,
                ),
            ).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )

        var createUploads = 0
        var chunkUploads = 0
        var finalizeUploads = 0
        var expectedDigestFromCreate = ""
        var uploadedBytes = 0L
        val attachVersions = mutableListOf<Long>()

        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val method = ex.requestMethod
            when {
                method == "GET" && path == "/api/v1/containers/$containerId/members" -> {
                    val b = JSONArray()
                        .put(JSONObject().put("userId", aliceUserId).put("username", "alice").put("role", "owner").put("approved", true))
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "GET" && path == "/api/v1/containers/$containerId/envelopes" -> {
                    val b = JSONArray().put(
                        JSONObject()
                            .put("id", "env_1")
                            .put("deviceId", aliceDeviceId)
                            .put("keyGeneration", 1L)
                            .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG)
                            .put("envelope", b64.encodeToString(env1)),
                    ).toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "POST" && path == "/api/v1/containers/$containerId/uploads" -> {
                    createUploads++
                    val body = JSONObject(String(ex.requestBody.readBytes(), StandardCharsets.UTF_8))
                    expectedDigestFromCreate = body.getString("expectedDigest")
                    val b = JSONObject()
                        .put("uploadId", uploadId)
                        .put("chunkBytes", 65536)
                        .put("nextChunk", 0L)
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(201, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "PATCH" && path == "/api/v1/uploads/$uploadId" -> {
                    chunkUploads++
                    uploadedBytes += ex.requestBody.readBytes().size.toLong()
                    val b = """{"ok":true}""".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "POST" && path == "/api/v1/uploads/$uploadId/finalize" -> {
                    finalizeUploads++
                    ex.requestBody.readBytes()
                    val b = JSONObject()
                        .put("attachmentId", attachmentId)
                        .put("digest", expectedDigestFromCreate)
                        .put("bytes", uploadedBytes)
                        .toString().toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                method == "POST" && path == "/api/v1/objects/$pageId/attachments" -> {
                    val body = JSONObject(String(ex.requestBody.readBytes(), StandardCharsets.UTF_8))
                    val version = body.getLong("objectVersion")
                    attachVersions.add(version)
                    if (version < 3L) {
                        val b = """{"error":"version_conflict","currentVersion":3}""".toByteArray(StandardCharsets.UTF_8)
                        ex.responseHeaders.add("Content-Type", "application/json")
                        ex.sendResponseHeaders(409, b.size.toLong())
                        ex.responseBody.use { it.write(b) }
                    } else {
                        val b = """{"ok":true}""".toByteArray(StandardCharsets.UTF_8)
                        ex.responseHeaders.add("Content-Type", "application/json")
                        ex.sendResponseHeaders(200, b.size.toLong())
                        ex.responseBody.use { it.write(b) }
                    }
                }
                method == "GET" && path == "/api/v1/objects/$pageId" -> {
                    ex.responseHeaders.add("Content-Type", "application/octet-stream")
                    ex.responseHeaders.add("X-Kynotes-Version", "3")
                    ex.responseHeaders.add("X-Kynotes-Key-Generation", "1")
                    ex.responseHeaders.add("X-Kynotes-Saved-At", "2026-12-04T00:00:00Z")
                    ex.sendResponseHeaders(200, serverPageCt.size.toLong())
                    ex.responseBody.use { it.write(serverPageCt) }
                }
                method == "GET" && path == "/api/v1/containers" -> {
                    val b = notebookList(containerId)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
                else -> {
                    val b = "[]".toByteArray(StandardCharsets.UTF_8)
                    ex.responseHeaders.add("Content-Type", "application/json")
                    ex.sendResponseHeaders(200, b.size.toLong())
                    ex.responseBody.use { it.write(b) }
                }
            }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")
        NotesSyncEngine(client, aliceUserId, aliceDeviceId, orgId, aliceIdentity, TrustState(), rng).use { engine ->
            val attached = engine.uploadAttachment(
                creds = creds,
                containerId = containerId,
                pageId = pageId,
                pageVersion = 1L,
                name = "report.pdf",
                mimeType = "application/pdf",
                plaintextBytes = "attachment payload".toByteArray(StandardCharsets.UTF_8),
            )
            assertEquals(attachmentId, attached.id)
            assertEquals("report.pdf", attached.name)
            assertEquals("Must create upload session once without re-uploading", 1, createUploads)
            assertEquals("Must upload chunk once without re-uploading", 1, chunkUploads)
            assertEquals("Must finalize once without re-uploading", 1, finalizeUploads)
            assertEquals(listOf(1L, 3L), attachVersions)
        }
    }
}
