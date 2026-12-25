package org.kysecurity.notes.core

import com.sun.net.httpserver.HttpServer
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.InetSocketAddress
import java.security.GeneralSecurityException
import java.security.SecureRandom
import java.util.Base64

/** Notebooks as the web app and other people make them: whose key opens them, and files from before the present format. */
class WebNotebookTest {
    private lateinit var server: HttpServer
    private lateinit var origin: String
    private val client = NotesClient(AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true))
    private val rng = SecureRandom()
    private val b64 = Base64.getEncoder()

    private val org = "org_test_web"
    private val alice = Ids.mint("usr", rng)
    private val aliceDevice = Ids.mint("dev", rng)
    private val aliceId = IdentityCrypto.generatePqIdentity(random = rng)
    private val bob = Ids.mint("usr", rng)
    private val bobDevice = Ids.mint("dev", rng)
    private val bobId = IdentityCrypto.generatePqIdentity(random = rng)
    private val notebook = Ids.mint("cnt", rng)
    private val page = Ids.mint("obj", rng)
    private val key = ByteArray(32).also { rng.nextBytes(it) }
    private val creds get() = SessionCredentials(origin, null, "sess", "csrf")

    // What the server says; the tests change it.
    @Volatile private var bobIsMember = true
    @Volatile private var bobsIdentity: JSONObject? = null
    @Volatile private var envelopes = listOf<Pair<Long, ByteArray>>()
    @Volatile private var generation = 1L
    @Volatile private var marker = 2
    @Volatile private var attachmentsFail = false
    @Volatile private var pageBytes = ByteArray(0)
    @Volatile private var attachmentRow: JSONObject? = null
    @Volatile private var attachmentBytes = ByteArray(0)

    @Before
    fun start() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        origin = "http://127.0.0.1:${server.address.port}"
        pageBytes = seal(page, ContentKind.OBJECT, pagePayload(emptyMap()))
        bobsIdentity = identity(orgId = org)
        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path
            var status = 200
            var type = "application/json"
            val body: ByteArray = when {
                path == "/api/v1/containers" -> JSONArray().put(
                    JSONObject().put("id", notebook).put("kind", "workbook")
                        .put("metaCiphertext", b64.encodeToString(seal(notebook, ContentKind.CONTAINER_META, """{"name":"Team","objects":$marker}""")))
                        .put("metaVersion", 1L).put("changeSeq", 1L).put("keyGeneration", generation).put("sharedGeneration", generation),
                ).toString().toByteArray()
                path.endsWith("/members") -> JSONArray()
                    .put(JSONObject().put("userId", alice).put("username", "alice").put("role", if (bobIsMember) "member" else "owner").put("approved", true))
                    .apply { if (bobIsMember) put(JSONObject().put("userId", bob).put("username", "bob").put("role", "owner").put("approved", true)) }
                    .toString().toByteArray()
                path == "/api/v1/users/$bob/identity" && bobsIdentity != null -> bobsIdentity.toString().toByteArray()
                path.endsWith("/envelopes") -> JSONArray().apply {
                    envelopes.forEach { (gen, envelope) ->
                        put(JSONObject().put("id", "e$gen").put("deviceId", aliceDevice).put("keyGeneration", gen).put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG).put("envelope", b64.encodeToString(envelope)))
                    }
                }.toString().toByteArray()
                path.endsWith("/changes") -> JSONObject()
                    .put("changes", JSONArray().put(JSONObject().put("id", page).put("kind", "object").put("changeSeq", 1L).put("deleted", false)))
                    .put("nextCursor", "1").put("hasMore", false).toString().toByteArray()
                path == "/api/v1/objects/$page/attachments" && attachmentsFail -> {
                    status = 503
                    """{"error":"unavailable"}""".toByteArray()
                }
                path == "/api/v1/objects/$page/attachments" -> JSONArray().apply { attachmentRow?.let { put(it) } }.toString().toByteArray()
                path == "/api/v1/objects/$page" -> {
                    type = "application/octet-stream"
                    ex.responseHeaders.add("X-Kynotes-Version", "1")
                    ex.responseHeaders.add("X-Kynotes-Key-Generation", "1")
                    ex.responseHeaders.add("X-Kynotes-Saved-At", "2026-12-05T00:00:00Z")
                    pageBytes
                }
                path == "/api/v1/attachments/$FILE" -> {
                    type = "application/octet-stream"
                    attachmentBytes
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
    }

    @After
    fun stop() = server.stop(0)

    @Test
    fun aColleaguesNotebookOpensWhenTheServerNamesNoOrganization() {
        bobsIdentity = identity(orgId = null)
        envelopes = listOf(1L to wrapped(key, 1L, bobId, bobDevice))
        val trust = TrustState()
        engine(trust).use { engine ->
            assertEquals("Plan", engine.syncAll(creds).single().pages.single().title)
            val bobKey = b64.encodeToString(bobId.publicKey)
            assertTrue(engine.markVerified(creds, bob, bobKey))
        }
        assertEquals(setOf(alice, bob), trust.containers.getValue(notebook).authorizedStewards)
    }

    @Test
    fun aKeyWrappedForAnotherOrganizationNeverOpens() {
        bobsIdentity = identity(orgId = null)
        envelopes = listOf(1L to wrapped(key, 1L, bobId, bobDevice, orgId = "org_other"))
        val trust = TrustState()
        engine(trust).use { assertTrue(it.syncAll(creds).single().pages.isEmpty()) }
        assertNobodyIsTrusted(trust)
        assertTrue(trust.containers.getValue(notebook).newStewards.isEmpty())
    }

    @Test
    fun beingNamedByTheServerMakesNobodyASteward() {
        // Bob is an owner according to the server, and no key was sealed for this phone yet.
        val trust = TrustState()
        engine(trust).use { assertTrue(it.syncAll(creds).single().pages.isEmpty()) }
        assertNobodyIsTrusted(trust)

        // The key then comes from this person's own browser. Bob sealed nothing, so he still isn't one.
        envelopes = listOf(1L to wrapped(key, 1L, aliceId, aliceDevice))
        val reloaded = reload(trust)
        engine(reloaded).use { assertEquals("Plan", it.syncAll(creds).single().pages.single().title) }
        assertEquals(setOf(alice), reloaded.containers.getValue(notebook).authorizedStewards)
        assertTrue(bob !in reloaded.pinnedStewards)
    }

    @Test
    fun aRecordOfNamedStewardsWithoutAnOpenedKeyStartsAgain() {
        envelopes = listOf(1L to wrapped(key, 1L, bobId, bobDevice))
        val planted = Ids.mint("usr", rng)
        val trust = reload(TrustState().apply { containers[notebook] = ContainerTrustFloor(stewardsEstablished = true, authorizedStewards = setOf(alice, planted)) })
        engine(trust).use { assertEquals("Plan", it.syncAll(creds).single().pages.single().title) }
        assertEquals(setOf(alice, bob), trust.containers.getValue(notebook).authorizedStewards)
    }

    /** As in the web app: after the first contact nobody is trusted silently, but the user is asked. */
    @Test
    fun aSecondStewardWhoseKeyComesLaterIsAskedAboutAndThenOpens() {
        val own = 1L to wrapped(key, 1L, aliceId, aliceDevice)
        envelopes = listOf(own)
        val trust = TrustState()
        engine(trust).use { it.syncAll(creds) }
        assertEquals(setOf(alice), trust.containers.getValue(notebook).authorizedStewards)

        envelopes = listOf(own, 2L to wrapped(ByteArray(32).also { rng.nextBytes(it) }, 2L, bobId, bobDevice))
        generation = 2L
        val bobKey = b64.encodeToString(bobId.publicKey)
        val later = reload(trust)
        engine(later).use { engine ->
            val shown = engine.syncAll(creds).single()
            assertEquals("Plan", shown.pages.single().title)
            assertTrue(shown.waitsForKey)
            assertEquals(1L, later.containers.getValue(notebook).keyGeneration)
            assertTrue(bob !in later.pinnedStewards)
            val row = engine.colleagueKeys().single()
            assertTrue(row.isNew)
            assertFalse(row.verified)
            assertEquals(bobKey, row.changedTo)
            assertEquals(SafetyNumber.fingerprint(bobId.publicKey), row.changedPrint)
        }

        // The question outlives a restart. Only the key that was shown is accepted, and only while the server still shows it.
        val asked = reload(later)
        engine(asked).use { engine ->
            assertFalse(engine.trustNewSteward(creds, bob, b64.encodeToString(aliceId.publicKey)))
            bobsIdentity = identity(orgId = org).put("publicKey", b64.encodeToString(IdentityCrypto.generatePqIdentity(random = rng).publicKey))
            assertFalse(engine.trustNewSteward(creds, bob, bobKey))
            assertTrue(bob !in asked.pinnedStewards)
            bobsIdentity = identity(orgId = org)
            assertTrue(engine.trustNewSteward(creds, bob, bobKey))
            assertFalse(engine.syncAll(creds).single().waitsForKey)
            assertFalse(engine.colleagueKeys().single().isNew)
        }
        assertEquals(2L, asked.containers.getValue(notebook).keyGeneration)
        assertEquals(setOf(alice, bob), asked.containers.getValue(notebook).authorizedStewards)
    }

    @Test
    fun theUserIsNotAskedAboutSomebodyWhoSealedNothing() {
        val own = 1L to wrapped(key, 1L, aliceId, aliceDevice)
        val stranger = IdentityCrypto.generatePqIdentity(random = rng)
        // It says it is from Bob's device, but Bob's key doesn't open it.
        envelopes = listOf(own, 2L to wrapped(ByteArray(32).also { rng.nextBytes(it) }, 2L, stranger, bobDevice))
        generation = 2L
        val trust = TrustState()
        repeat(2) { engine(trust).use { it.syncAll(creds) } }
        assertTrue(trust.containers.getValue(notebook).newStewards.isEmpty())
        assertTrue(bob !in trust.pinnedStewards)
    }

    @Test
    fun aStewardWhoseIdentityWasMissingAtFirstIsAskedAboutLater() {
        val own = 1L to wrapped(key, 1L, aliceId, aliceDevice)
        envelopes = listOf(own, 2L to wrapped(ByteArray(32).also { rng.nextBytes(it) }, 2L, bobId, bobDevice))
        generation = 2L
        bobsIdentity = null
        val trust = TrustState()
        engine(trust).use { it.syncAll(creds) }
        assertTrue(trust.containers.getValue(notebook).newStewards.isEmpty())
        bobsIdentity = identity(orgId = org)
        engine(trust).use { it.syncAll(creds) }
        assertEquals(setOf(bob), trust.containers.getValue(notebook).newStewards.keys)
    }

    /** A record of an earlier version that names only this person and has no checksums of its keys. */
    @Test
    fun anOlderRecordStaysClosedToOwnersTheServerNamesLater() {
        val stored = """{"containers":{"$notebook":{"keyGeneration":1,"sharedGeneration":1,"migratedV2":true,"stewardsEstablished":true,"authorizedStewards":["$alice"]}}}"""
        val own = 1L to wrapped(key, 1L, aliceId, aliceDevice)
        envelopes = listOf(own, 2L to wrapped(ByteArray(32).also { rng.nextBytes(it) }, 2L, bobId, bobDevice))
        generation = 2L
        val trust = TrustStateCodec.parse(stored, alice)
        engine(trust).use { assertTrue(it.syncAll(creds).single().waitsForKey) }
        val floor = trust.containers.getValue(notebook)
        assertEquals(1L, floor.keyGeneration)
        assertEquals(setOf(alice), floor.authorizedStewards)
        assertEquals("Asked about, not trusted", setOf(bob), floor.newStewards.keys)
        assertTrue(bob !in trust.pinnedStewards)
    }

    @Test
    fun aColleagueFoundOnlyLaterStillCounts() {
        bobsIdentity = null
        envelopes = listOf(1L to wrapped(key, 1L, bobId, bobDevice))
        val trust = TrustState()
        engine(trust).use { runCatching { it.syncAll(creds) } }
        assertFalse(trust.containers[notebook]?.stewardsEstablished == true)

        bobsIdentity = identity(orgId = org)
        val reloaded = TrustStateCodec.parse(TrustStateCodec.serialize(trust), alice)
        engine(reloaded).use { assertEquals("Plan", it.syncAll(creds).single().pages.single().title) }
        assertEquals(setOf(alice, bob), reloaded.containers.getValue(notebook).authorizedStewards)
    }

    @Test
    fun aStoredRecordWithNobodyInItIsRepaired() {
        envelopes = listOf(1L to wrapped(key, 1L, bobId, bobDevice))
        val stored = TrustStateCodec.serialize(
            TrustState().apply { containers[notebook] = ContainerTrustFloor(stewardsEstablished = true, authorizedStewards = setOf(alice)) },
        )
        val trust = TrustStateCodec.parse(stored, alice)
        engine(trust).use { assertEquals("Plan", it.syncAll(creds).single().pages.single().title) }
        assertEquals(setOf(alice, bob), trust.containers.getValue(notebook).authorizedStewards)
    }

    @Test
    fun anOwnNotebookStaysClosedToOwnersTheServerNamesLater() {
        bobIsMember = false
        val own = 1L to wrapped(key, 1L, aliceId, aliceDevice)
        envelopes = listOf(own)
        val trust = TrustState()
        engine(trust).use { assertEquals("Plan", it.syncAll(creds).single().pages.single().title) }
        assertTrue(trust.containers.getValue(notebook).stewardsEstablished)
        assertEquals(setOf(alice), trust.containers.getValue(notebook).authorizedStewards)

        bobIsMember = true
        val other = ByteArray(32).also { rng.nextBytes(it) }
        envelopes = listOf(own, 2L to wrapped(other, 2L, bobId, bobDevice))
        val reloaded = TrustStateCodec.parse(TrustStateCodec.serialize(trust), alice)
        engine(reloaded).use { runCatching { it.syncAll(creds) } }
        assertEquals(1L, reloaded.containers.getValue(notebook).keyGeneration)
        assertTrue(bob !in reloaded.pinnedStewards)
    }

    @Test
    fun filesFromBeforeThePresentFormatOpenAsInTheWebApp() {
        bobIsMember = false
        envelopes = listOf(1L to wrapped(key, 1L, aliceId, aliceDevice))
        val content = "older file".toByteArray()
        val meta = """{"name":"plan.txt","type":"text/plain","size":10}""".toByteArray()
        attachmentBytes = sealOld("kynotes/object/v1", content)
        val sealedMeta = sealOld("kynotes/attachment-meta/v1", meta)
        attachmentRow = JSONObject().put("id", FILE).put("bytes", attachmentBytes.size).put("keyGeneration", 1L).put("metadataCiphertext", b64.encodeToString(sealedMeta))

        fun opened(objects: Int, legacy: Map<String, String>?): List<ByteArray> {
            marker = objects
            pageBytes = seal(page, ContentKind.OBJECT, pagePayload(legacy))
            return engine(TrustState()).use { engine ->
                val shown = engine.syncAll(creds).single().pages.single()
                engine.listAttachments(creds, notebook, page, shown).map { engine.downloadAttachment(creds, notebook, page, shown, it) }
            }
        }
        val both = mapOf(FILE to sha(attachmentBytes), "$FILE/meta" to sha(sealedMeta))

        assertArrayEquals("Page and notebook not moved yet", content, opened(objects = 0, legacy = null).single())
        assertArrayEquals("Listed on the page", content, opened(objects = 2, legacy = both).single())
        assertTrue("The notebook was moved, the page lists nothing", opened(objects = 2, legacy = null).isEmpty())
        assertTrue("The page was moved and lists no file", opened(objects = 0, legacy = emptyMap()).isEmpty())
        assertTrue("Listed with another checksum", opened(objects = 2, legacy = both + ("$FILE/meta" to sha(content))).isEmpty())
        assertThrows("Only the name is listed", GeneralSecurityException::class.java) { opened(objects = 2, legacy = both - FILE) }

        // The page the phone opened decides, whatever copy of it the server sends afterwards.
        marker = 0
        pageBytes = seal(page, ContentKind.OBJECT, pagePayload(emptyMap()))
        engine(TrustState()).use { engine ->
            val first = engine.syncAll(creds)
            val shown = first.single().pages.single()
            pageBytes = sealOld("kynotes/object/v1", pagePayload(null).toByteArray())
            assertTrue(engine.listAttachments(creds, notebook, page, shown).isEmpty())
            assertThrows(GeneralSecurityException::class.java) { engine.downloadAttachment(creds, notebook, page, shown, FILE, 1L, null) }
            assertTrue("A page the phone doesn't know opens none", engine.listAttachments(creds, notebook, page, null).isEmpty())
            val again = engine.syncAll(creds, first).single().pages.single()
            assertEquals("The list is kept through the next sync", emptyMap<String, String>(), again.legacy)
            assertNull("Without it the older copy would count", engine.syncAll(creds).single().pages.single().legacy)
        }
    }

    @Test
    fun aPageInTheOlderFormatIsRefusedOnceTheNotebookWasMoved() {
        bobIsMember = false
        envelopes = listOf(1L to wrapped(key, 1L, aliceId, aliceDevice))
        pageBytes = sealOld("kynotes/object/v1", pagePayload(null).toByteArray())
        marker = 0
        engine(TrustState()).use { assertEquals("Plan", it.syncAll(creds).single().pages.single().title) }
        marker = 2
        engine(TrustState()).use { engine ->
            val shown = engine.syncAll(creds).single()
            assertTrue(shown.pages.isEmpty())
            assertEquals(1, shown.unreadableCount)
        }
    }

    @Test
    fun aFailedAttachmentListIsAnErrorAndNotAnEmptyList() {
        bobIsMember = false
        envelopes = listOf(1L to wrapped(key, 1L, aliceId, aliceDevice))
        engine(TrustState()).use { engine ->
            val shown = engine.syncAll(creds).single().pages.single()
            attachmentsFail = true
            assertEquals(503, assertThrows(ApiException::class.java) { engine.listAttachments(creds, notebook, page, shown) }.status)
            server.stop(0)
            assertThrows(java.io.IOException::class.java) { engine.listAttachments(creds, notebook, page, shown) }
        }
    }

    private fun assertNobodyIsTrusted(trust: TrustState) {
        assertTrue(trust.pinnedStewards.isEmpty())
        val floor = trust.containers.getValue(notebook)
        assertFalse(floor.stewardsEstablished)
        assertTrue(floor.authorizedStewards.isEmpty())
    }

    private fun reload(trust: TrustState) = TrustStateCodec.parse(TrustStateCodec.serialize(trust), alice)

    private fun engine(trust: TrustState) = NotesSyncEngine(client, alice, aliceDevice, org, aliceId, trust, rng)

    private fun identity(orgId: String?) = JSONObject().put("deviceId", bobDevice).put("publicKey", b64.encodeToString(bobId.publicKey))
        .put("wrapAlg", "aes-256-gcm").apply { if (orgId != null) put("orgId", orgId) }

    private fun wrapped(contentKey: ByteArray, gen: Long, sender: IdentityKeyPair, senderDevice: String, orgId: String = org) =
        EnvelopeCrypto.sealPqEnvelope(
            contentKey = contentKey, recipientPublicKey = aliceId.publicKey, orgId = orgId, containerId = notebook, generation = gen,
            recipientDeviceId = aliceDevice, senderPrivateKey = sender.privateKey, senderDeviceId = senderDevice,
        )

    private fun seal(boundId: String, kind: ContentKind, text: String) =
        NoteCrypto.sealContent(contentKey = key, containerId = notebook, boundId = boundId, kind = kind, plaintext = text.toByteArray(), random = rng)

    private fun pagePayload(legacy: Map<String, String>?) =
        PayloadCodec.serialize(ObjectPayload.Page("Plan", NoteDocument.empty().toWireJson(), null, "a0", 0, legacy))

    private fun sealOld(label: String, plaintext: ByteArray): ByteArray {
        val subkey = LoginDerivation.hkdfSha256(ikm = key, info = label.toByteArray(), length = 32, salt = Ids.requireBytes("cnt", notebook))
        // A first byte of 2 would look like the present format.
        val nonce = ByteArray(12).also { rng.nextBytes(it); it[0] = 7 }
        return nonce + IdentityCrypto.aesGcmEncrypt(subkey, nonce, plaintext, null)
    }

    private fun sha(bytes: ByteArray) = SharingAndAttachments.sha256Hex(bytes)

    private companion object {
        const val FILE = "att_01j00000000000000000000001"
    }
}
