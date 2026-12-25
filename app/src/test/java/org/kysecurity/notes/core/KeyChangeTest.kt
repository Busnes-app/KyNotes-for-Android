package org.kysecurity.notes.core

import com.sun.net.httpserver.HttpServer
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/** A colleague's key change is shown, voids the verified mark, and blocks sealing until the user trusts it. */
class KeyChangeTest {
    private lateinit var server: HttpServer
    private lateinit var origin: String
    private val client = NotesClient(AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true))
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

    @Test
    fun changedKeyIsPromptedClearsTheMarkAndBlocksSealingUntilTrusted() {
        val orgId = "org_test_kc"
        val alice = Ids.mint("usr", rng)
        val aliceDevice = Ids.mint("dev", rng)
        val bob = Ids.mint("usr", rng)
        val bobDevice = Ids.mint("dev", rng)
        val bobNewDevice = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val pageId = Ids.mint("obj", rng)
        val aliceId = IdentityCrypto.generatePqIdentity(random = rng)
        val bobId = IdentityCrypto.generatePqIdentity(random = rng)
        val bobNewId = IdentityCrypto.generatePqIdentity(random = rng)
        val bobKey = b64.encodeToString(bobId.publicKey)
        val bobNewKey = b64.encodeToString(bobNewId.publicKey)
        val gen1 = ByteArray(32).also { rng.nextBytes(it) }
        val gen2 = ByteArray(32).also { rng.nextBytes(it) }

        fun envelope(key: ByteArray, gen: Long, sender: IdentityKeyPair, senderDevice: String) = EnvelopeCrypto.sealPqEnvelope(
            contentKey = key,
            recipientPublicKey = aliceId.publicKey,
            orgId = orgId,
            containerId = containerId,
            generation = gen,
            recipientDeviceId = aliceDevice,
            senderPrivateKey = sender.privateKey,
            senderDeviceId = senderDevice,
        )
        val env1 = envelope(gen1, 1L, bobId, bobDevice)
        val env2 = envelope(gen2, 2L, bobNewId, bobNewDevice)
        fun meta(key: ByteArray) = NoteCrypto.sealContent(
            contentKey = key,
            containerId = containerId,
            boundId = containerId,
            kind = ContentKind.CONTAINER_META,
            plaintext = """{"name":"Team","objects":2}""".toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )
        val meta1 = meta(gen1)
        val meta2 = meta(gen2)
        val page = NoteCrypto.sealContent(
            contentKey = gen1,
            containerId = containerId,
            boundId = pageId,
            kind = ContentKind.OBJECT,
            plaintext = PayloadCodec.serialize(
                ObjectPayload.Page("Plan", NoteDocument.empty().toWireJson(), null, "a0", 0, emptyMap()),
            ).toByteArray(StandardCharsets.UTF_8),
            random = rng,
        )

        val changed = AtomicBoolean(false)
        val uploads = AtomicInteger(0)
        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val get = ex.requestMethod == "GET"
            val gen = if (changed.get()) 2L else 1L
            var status = 200
            var type = "application/json"
            val body: ByteArray = when {
                get && path == "/api/v1/containers" -> JSONArray().put(
                    JSONObject().put("id", containerId).put("kind", "workbook").put("metaCiphertext", b64.encodeToString(if (changed.get()) meta2 else meta1))
                        .put("metaVersion", 1L).put("changeSeq", 1L).put("keyGeneration", gen).put("sharedGeneration", gen),
                ).toString().toByteArray()
                get && path == "/api/v1/containers/$containerId/members" -> JSONArray()
                    .put(JSONObject().put("userId", alice).put("username", "alice").put("role", "admin").put("approved", true))
                    .put(JSONObject().put("userId", bob).put("username", "bob").put("role", "owner").put("approved", true))
                    .toString().toByteArray()
                get && path == "/api/v1/users/$bob/identity" -> JSONObject()
                    .put("deviceId", if (changed.get()) bobNewDevice else bobDevice)
                    .put("orgId", orgId)
                    .put("publicKey", if (changed.get()) bobNewKey else bobKey)
                    .put("wrapAlg", "aes-256-gcm")
                    .toString().toByteArray()
                get && path == "/api/v1/containers/$containerId/envelopes" -> JSONArray().apply {
                    put(JSONObject().put("id", "e1").put("deviceId", aliceDevice).put("keyGeneration", 1L).put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG).put("envelope", b64.encodeToString(env1)))
                    if (changed.get()) {
                        put(JSONObject().put("id", "e2").put("deviceId", aliceDevice).put("keyGeneration", 2L).put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG).put("envelope", b64.encodeToString(env2)))
                    }
                }.toString().toByteArray()
                get && path == "/api/v1/containers/$containerId/changes" -> JSONObject()
                    .put("changes", JSONArray().put(JSONObject().put("id", pageId).put("kind", "object").put("changeSeq", 1L).put("deleted", false)))
                    .put("nextCursor", "1").put("hasMore", false).toString().toByteArray()
                get && path == "/api/v1/objects/$pageId" -> {
                    type = "application/octet-stream"
                    ex.responseHeaders.add("X-Kynotes-Version", "1")
                    ex.responseHeaders.add("X-Kynotes-Key-Generation", "1")
                    ex.responseHeaders.add("X-Kynotes-Saved-At", "2026-12-05T00:00:00Z")
                    page
                }
                ex.requestMethod == "PUT" && path == "/api/v1/objects/$pageId" -> {
                    uploads.incrementAndGet()
                    JSONObject().put("version", 2L).put("commitReceipt", "rcpt").toString().toByteArray()
                }
                else -> {
                    status = 404
                    """{"error":"not_found"}""".toByteArray()
                }
            }
            ex.responseHeaders.add("Content-Type", type)
            ex.sendResponseHeaders(status, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()

        val creds = SessionCredentials(origin, null, "sess", "csrf")
        val trust = TrustState()
        val cached: NotePage
        NotesSyncEngine(client, alice, aliceDevice, orgId, aliceId, trust, rng).use { engine ->
            cached = engine.syncAll(creds).single().pages.single()
            assertEquals(bobKey, trust.pinnedStewards[bob])
            assertTrue(engine.markVerified(creds, bob, bobKey))
            assertTrue(engine.colleagueKeys().single().verified)
        }

        // The server now shows another key for Bob and rotates the notebook to a key it sealed.
        changed.set(true)
        NotesSyncEngine(client, alice, aliceDevice, orgId, aliceId, trust, rng).use { engine ->
            engine.syncAll(creds)
            val waits = engine.savePage(creds, containerId, cached.copy(title = "Sealed to a key nobody confirmed"))
            assertEquals(NotesSyncEngine.NEWEST_KEY_MISSING, (waits as PageSaveOutcome.QueuedOffline).reason)
            assertEquals("Nothing is sealed under an unconfirmed changed key", 0, uploads.get())
            assertEquals(bobNewKey, trust.keyChanges[bob])
            assertNull("A key change clears the verified mark", trust.verifiedStewards[bob])
            val row = engine.colleagueKeys().single()
            assertFalse(row.verified)
            assertEquals(bobNewKey, row.changedTo)
            assertEquals(SafetyNumber.fingerprint(bobNewId.publicKey), row.changedPrint)
            assertFalse("No mark while a change is pending", engine.markVerified(creds, bob, bobKey))

            assertFalse("Only the key the user was shown", engine.trustNewKey(creds, bob, bobKey))
            assertEquals(bobKey, trust.pinnedStewards[bob])

            assertTrue(engine.trustNewKey(creds, bob, bobNewKey))
            assertEquals(bobNewKey, trust.pinnedStewards[bob])
            assertNull(trust.keyChanges[bob])
            assertFalse("The new key starts unverified", engine.colleagueKeys().single().verified)
            val saved = engine.savePage(creds, containerId, cached.copy(title = "After trusting the new key"))
            assertTrue(saved is PageSaveOutcome.Saved)
            assertEquals(1, uploads.get())
        }
    }

    /** The server may name no organization; a key wrapped for another one never opens (WebNotebookTest). */
    @Test
    fun aColleagueOfAnotherOrganizationNeverCounts() {
        val alice = Ids.mint("usr", rng)
        val aliceDevice = Ids.mint("dev", rng)
        val bob = Ids.mint("usr", rng)
        val bobDevice = Ids.mint("dev", rng)
        val containerId = Ids.mint("cnt", rng)
        val aliceId = IdentityCrypto.generatePqIdentity(random = rng)
        val bobId = IdentityCrypto.generatePqIdentity(random = rng)
        val bobKey = b64.encodeToString(bobId.publicKey)
        val envelope = EnvelopeCrypto.sealPqEnvelope(
            contentKey = ByteArray(32).also { rng.nextBytes(it) }, recipientPublicKey = aliceId.publicKey, orgId = "org_a", containerId = containerId,
            generation = 1L, recipientDeviceId = aliceDevice, senderPrivateKey = bobId.privateKey, senderDeviceId = bobDevice,
        )
        val shownOrg = java.util.concurrent.atomic.AtomicReference("")
        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            val body = when {
                path.endsWith("/containers") -> JSONArray().put(
                    JSONObject().put("id", containerId).put("kind", "workbook")
                        .put("changeSeq", 1L).put("keyGeneration", 1L).put("sharedGeneration", 1L),
                ).toString()
                path.endsWith("/members") -> JSONArray()
                    .put(JSONObject().put("userId", bob).put("username", "bob").put("role", "owner").put("approved", true)).toString()
                path.endsWith("/identity") -> JSONObject().put("deviceId", bobDevice).put("orgId", shownOrg.get())
                    .put("publicKey", bobKey).put("wrapAlg", "aes-256-gcm").toString()
                path.endsWith("/envelopes") -> JSONArray().put(
                    JSONObject().put("id", "e1").put("deviceId", aliceDevice).put("keyGeneration", 1L)
                        .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG).put("envelope", b64.encodeToString(envelope)),
                ).toString()
                else -> """{"changes":[],"nextCursor":"1","hasMore":false}"""
            }.toByteArray()
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()
        val creds = SessionCredentials(origin, null, "sess", "csrf")
        fun engine(trust: TrustState) =
            NotesSyncEngine(client, alice, aliceDevice, "org_a", aliceId, trust, rng)
        fun pinned(org: String): Boolean {
            shownOrg.set(org)
            val trust = TrustState()
            engine(trust).use { it.syncAll(creds) }
            return bob in trust.pinnedStewards
        }
        assertTrue(pinned("org_a"))
        assertTrue(pinned(""))
        assertFalse(pinned("org_b"))

        // The same rule when the user confirms a changed key.
        fun trusted(org: String): Boolean {
            shownOrg.set(org)
            val trust = TrustState().apply { keyChanges[bob] = bobKey }
            return engine(trust).use { it.trustNewKey(creds, bob, bobKey) }
        }
        assertTrue(trusted(""))
        assertFalse(trusted("org_b"))
    }

    @Test
    fun codecKeepsMarksOnlyForThePinnedKey() {
        val trust = TrustState()
        trust.pinnedStewards["usr_a"] = "AAAA"
        trust.verifiedStewards["usr_a"] = "AAAA"
        trust.pinnedStewards["usr_b"] = "BBBB"
        trust.verifiedStewards["usr_b"] = "CCCC"
        trust.keyChanges["usr_b"] = "DDDD"
        val back = TrustStateCodec.parse(TrustStateCodec.serialize(trust), "usr_me")
        assertEquals(mapOf("usr_a" to "AAAA"), back.verifiedStewards.toMap())
        assertEquals(mapOf("usr_b" to "DDDD"), back.keyChanges.toMap())
        assertEquals(trust.pinnedStewards.toMap(), back.pinnedStewards.toMap())
    }
}
