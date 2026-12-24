package org.kysecurity.notes.core

import com.sun.net.httpserver.HttpServer
import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import org.bouncycastle.crypto.hpke.HPKE
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.InetSocketAddress
import java.security.GeneralSecurityException
import java.security.SecureRandom
import java.util.Base64

/** Only a key this phone opened raises a notebook's floor; while the server reports a newer one, edits wait. */
class KeyGenerationTest {
    private lateinit var server: HttpServer
    private lateinit var creds: SessionCredentials
    private val client = NotesClient(AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true))
    private val rng = SecureRandom()
    private val b64 = Base64.getEncoder()

    private val org = "org_test_gen"
    private val user = Ids.mint("usr", rng)
    private val device = Ids.mint("dev", rng)
    private val notebook = Ids.mint("cnt", rng)
    private val other = Ids.mint("cnt", rng)
    private val pageId = Ids.mint("obj", rng)
    private val otherPageId = Ids.mint("obj", rng)
    private val identity = IdentityCrypto.generatePqIdentity(random = rng)
    private val keys = (1L..3L).associateWith { ByteArray(32).also(rng::nextBytes) }

    /** What the server says about [notebook]; [other] always stays at its first key. */
    @Volatile private var reported = 1L
    @Volatile private var shared = 1L
    @Volatile private var held = listOf(1L)
    @Volatile private var metaUnder = 1L
    @Volatile private var pageUnder = 1L
    /** Key numbers the server only has in an older kind of envelope. */
    @Volatile private var classical = emptyList<Long>()

    /** Object ID to the key number each accepted save named. */
    private val saves = mutableListOf<Pair<String, Long>>()

    @Before
    fun start() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        creds = SessionCredentials("http://127.0.0.1:${server.address.port}", null, "sess", "csrf")
        server.createContext("/api/v1/") { ex ->
            val path = ex.requestURI.path.removePrefix("/api/v1/")
            val cid = if (other in path) other else notebook
            var status = 200
            val body: ByteArray = when {
                ex.requestMethod == "PUT" && path.startsWith("objects/") -> {
                    ex.requestBody.readBytes()
                    val gen = ex.requestHeaders.entries.first { it.key.equals("X-Kynotes-Key-Generation", true) }.value.first().toLong()
                    synchronized(saves) { saves += path.removePrefix("objects/") to gen }
                    """{"version":2,"commitReceipt":"r"}""".toByteArray()
                }
                path == "containers" -> JSONArray()
                    .put(container(notebook, "Plans", reported, shared, metaUnder))
                    .put(container(other, "Other", 1L, 1L, 1L)).toString().toByteArray()
                path.endsWith("/members") -> "[]".toByteArray()
                path.endsWith("/envelopes") -> JSONArray().apply {
                    for (gen in if (cid == other) listOf(1L) else held) {
                        put(
                            JSONObject().put("id", "e$gen").put("deviceId", device).put("keyGeneration", gen)
                                .put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG).put("envelope", b64.encodeToString(envelope(cid, gen))),
                        )
                    }
                    for (gen in if (cid == other) emptyList() else classical) {
                        put(
                            JSONObject().put("id", "c$gen").put("deviceId", device).put("keyGeneration", gen)
                                .put("alg", EnvelopeCrypto.AUTH_ENVELOPE_ALG).put("envelope", b64.encodeToString(classicalEnvelope(cid, gen))),
                        )
                    }
                }.toString().toByteArray()
                path.endsWith("/changes") -> JSONObject()
                    .put("changes", JSONArray().put(JSONObject().put("id", if (cid == other) otherPageId else pageId).put("kind", "object").put("changeSeq", 1L).put("deleted", false)))
                    .put("nextCursor", "1").put("hasMore", false).toString().toByteArray()
                path == "objects/$pageId" || path == "objects/$otherPageId" -> {
                    val mine = path.endsWith(pageId)
                    val gen = if (mine) pageUnder else 1L
                    ex.responseHeaders.add("X-Kynotes-Version", "1")
                    ex.responseHeaders.add("X-Kynotes-Key-Generation", "$gen")
                    ex.responseHeaders.add("X-Kynotes-Saved-At", "2026-12-05T00:00:00Z")
                    seal(
                        keys.getValue(gen), if (mine) notebook else other, if (mine) pageId else otherPageId, ContentKind.OBJECT,
                        PayloadCodec.serialize(ObjectPayload.Page("Page", NoteDocument.empty().toWireJson(), null, "a0", 0, emptyMap())),
                    )
                }
                else -> {
                    status = 404
                    """{"error":"not_found"}""".toByteArray()
                }
            }
            ex.sendResponseHeaders(status, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()
    }

    @After
    fun stop() = server.stop(0)

    private fun seal(key: ByteArray, cid: String, id: String, kind: ContentKind, text: String) = NoteCrypto.sealContent(
        contentKey = key, containerId = cid, boundId = id, kind = kind, plaintext = text.toByteArray(), random = rng,
    )

    private fun envelope(cid: String, gen: Long) = EnvelopeCrypto.sealPqEnvelope(
        contentKey = keys.getValue(gen),
        recipientPublicKey = identity.publicKey,
        orgId = org,
        containerId = cid,
        generation = gen,
        recipientDeviceId = device,
        senderPrivateKey = identity.privateKey,
        senderDeviceId = device,
    )

    /** The kind before post-quantum envelopes; the app only opens it. */
    private fun classicalEnvelope(cid: String, gen: Long): ByteArray {
        val own = X25519PrivateKeyParameters(identity.privateKey, 1)
        val hpke = HPKE(HPKE.mode_auth, HPKE.kem_X25519_SHA256, HPKE.kdf_HKDF_SHA256, HPKE.aead_CHACHA20_POLY1305)
        val info = EnvelopeCrypto.classicalContext("kynotes/envelope/v3".toByteArray(), cid, gen, device, device)
        val sender = hpke.setupAuthS(own.generatePublicKey(), info, AsymmetricCipherKeyPair(own.generatePublicKey(), own))
        return byteArrayOf(3) + device.toByteArray() + sender.encapsulation + sender.seal(ByteArray(0), keys.getValue(gen))
    }

    private fun container(id: String, name: String, gen: Long, shared: Long, metaKey: Long) = JSONObject()
        .put("id", id).put("kind", "workbook").put("metaVersion", 1L).put("changeSeq", 1L)
        .put("metaCiphertext", b64.encodeToString(seal(keys.getValue(metaKey), id, id, ContentKind.CONTAINER_META, """{"name":"$name","objects":2}""")))
        .put("keyGeneration", gen).put("sharedGeneration", shared)

    /** The app makes an engine for each action and keeps only the trust state and the queue. */
    private var trust = TrustState()
    private var queue = emptyList<PendingEdit>()

    private fun <T> engine(block: (NotesSyncEngine) -> T): T =
        NotesSyncEngine(client, user, device, org, identity, TrustStateCodec.parse(TrustStateCodec.serialize(trust), user), rng).use { engine ->
            engine.loadPendingEdits(queue)
            try {
                block(engine)
            } finally {
                trust = engine.trust
                queue = engine.pendingEditsSnapshot()
            }
        }

    private fun sync() = engine { it.syncAll(creds) }.first { it.notebook.id == notebook }
    private fun floor() = trust.containers.getValue(notebook).let { it.keyGeneration to it.retired }
    private fun edit(page: NotePage, cid: String = notebook) = engine { it.savePage(creds, cid, page.copy(title = "Edited")) }

    private fun report(gen: Long) {
        reported = gen
        shared = gen
    }

    @Test
    fun aReportedNumberWithoutItsKeyIsNotStoredAndLetsNothingBeWrittenUntilTheKeyCame() {
        val page = sync().pages.single()
        assertEquals(1L to 0L, floor())

        report(2L)
        val waiting = sync()
        assertTrue(waiting.waitsForKey)
        assertEquals("Plans", waiting.notebook.name)
        assertEquals("Reading stays possible", page.id, waiting.pages.single().id)
        assertEquals(1L to 1L, floor())
        // The save has an engine of its own, as after a restart, and no sync before it.
        assertEquals(NotesSyncEngine.NEWEST_KEY_MISSING, (edit(page) as PageSaveOutcome.QueuedOffline).reason)
        assertThrows(ApiException::class.java) { engine { it.createSection(creds, notebook, "New") } }
        assertTrue(saves.isEmpty())

        // The wait holds nothing else up, and ends with the key although the reported number stays.
        engine { it.loadPendingEdits(queue + PendingEdit(other, otherPageId, ObjectPayload.Page("Other", page.body, null, "a0", 0, emptyMap()), 1L, "k2")) }
        assertEquals(NotesSyncEngine.NEWEST_KEY_MISSING, engine { it.flushPendingEditsDetailed(creds) }.keptBack)
        assertEquals(listOf(otherPageId to 1L), saves)
        assertEquals(pageId, queue.single().objectId)
        assertTrue(sync().waitsForKey)

        held = listOf(1L, 2L)
        assertEquals(1, engine { it.flushPendingEditsDetailed(creds) }.flushedCount)
        assertEquals(pageId to 2L, saves.last())
        assertTrue(queue.isEmpty())
        assertFalse(sync().waitsForKey)
        assertEquals(2L to 1L, floor())
    }

    @Test
    fun aKeyTheServerOnceNamedOutdatedIsNeverWrittenWithAgainAndTheNextKeyEndsTheWait() {
        val page = sync().pages.single()
        // One wrong number, seen only by the question a save asks: it is kept with the trust state, not with a sync.
        report(1_000L)
        assertTrue(edit(page) is PageSaveOutcome.QueuedOffline)
        assertEquals("the reported number itself is not stored", 1L to 1L, floor())

        report(1L)
        assertTrue(sync().waitsForKey)
        assertTrue(edit(page) is PageSaveOutcome.QueuedOffline)
        assertEquals(NotesSyncEngine.NEWEST_KEY_MISSING, engine { it.flushPendingEditsDetailed(creds) }.keptBack)
        assertTrue(saves.isEmpty())

        // An owner's or administrator's browser makes the next key.
        held = listOf(1L, 2L)
        report(2L)
        assertFalse(sync().waitsForKey)
        assertEquals(1, engine { it.flushPendingEditsDetailed(creds) }.flushedCount)
        assertEquals(listOf(pageId to 2L), saves)
        assertEquals(2L to 1L, floor())
    }

    @Test
    fun theFirstKeyIsRetiredTooIfItIsOlderThanTheReportItCameWith() {
        report(2L)
        assertTrue(sync().waitsForKey)
        assertEquals(1L to 1L, floor())
    }

    @Test
    fun aNumberBelowAnOpenedKeyIsRefused() {
        held = listOf(1L, 2L)
        report(2L)
        val page = sync().pages.single()
        report(1L)
        held = listOf(1L)
        assertThrows(GeneralSecurityException::class.java) { sync() }
        assertThrows(GeneralSecurityException::class.java) { edit(page) }
        assertTrue(saves.isEmpty())
        assertEquals(2L to 0L, floor())
    }

    @Test
    fun theSharedNumberIsNotStoredAsReported() {
        sync()
        shared = 9L
        sync()
        shared = 1L
        assertFalse(sync().waitsForKey)
        assertEquals(1L, trust.containers.getValue(notebook).sharedGeneration)
    }

    @Test
    fun anOlderKindOfEnvelopeOpensOnlyKeysFromBeforeTheNewestAcceptedOne() {
        // For the newest key, or as the only one, it is not enough: nothing is written under it.
        classical = listOf(2L)
        report(2L)
        assertTrue(sync().waitsForKey)
        assertEquals(1L to 1L, floor())

        // Below the newest accepted key it still opens history, whatever order the server lists them in.
        held = listOf(3L)
        report(3L)
        pageUnder = 2L
        metaUnder = 2L
        val snapshot = sync()
        assertEquals("Plans", snapshot.notebook.name)
        assertEquals(1, snapshot.pages.size)
        assertFalse(snapshot.waitsForKey)
        assertEquals(3L to 1L, floor())
    }

    @Test
    fun whatIsAlreadyUnderTheMissingKeyDoesNotStopTheSync() {
        sync()
        report(2L)
        metaUnder = 2L
        pageUnder = 2L
        val waiting = sync()
        assertTrue(waiting.waitsForKey)
        assertEquals(1, waiting.unreadableCount)
        held = listOf(1L, 2L)
        assertEquals("Plans", sync().notebook.name)
    }

    @Test
    fun aFloorAnEarlierVersionStoredTooHighStaysAndHoldsBackOnlyItsOwnNotebook() {
        val page = sync().pages.single()
        trust.containers[notebook] = trust.containers.getValue(notebook).copy(keyGeneration = 2L, sharedGeneration = 2L)
        report(2L)
        assertTrue(sync().waitsForKey)
        assertTrue(edit(page) is PageSaveOutcome.QueuedOffline)
        assertEquals(NotesSyncEngine.NEWEST_KEY_MISSING, engine { it.flushPendingEditsDetailed(creds) }.keptBack)
        assertEquals(2L, trust.containers.getValue(notebook).keyGeneration)
        report(1L)
        assertThrows(GeneralSecurityException::class.java) { sync() }
    }
}
