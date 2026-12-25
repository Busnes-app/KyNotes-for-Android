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
import java.io.IOException
import java.net.InetSocketAddress
import java.security.GeneralSecurityException
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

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
    private val other = Ids.mint("obj", rng)
    private val key = ByteArray(32).also { rng.nextBytes(it) }
    private val creds get() = SessionCredentials(origin, null, "sess", "csrf")

    // What the server says; the tests change it.
    @Volatile private var bobIsMember = true
    @Volatile private var bobsRole = "owner"

    /** Another notebook, listed first, with the key envelopes for it. */
    @Volatile private var another: Pair<String, List<Pair<Long, ByteArray>>>? = null
    @Volatile private var resolveStatus = 200
    @Volatile private var bobsIdentity: JSONObject? = null
    @Volatile private var envelopes = listOf<Pair<Long, ByteArray>>()
    @Volatile private var generation = 1L
    @Volatile private var marker = 2
    @Volatile private var attachmentsFail = false
    @Volatile private var pageBytes = ByteArray(0)
    @Volatile private var nameKey = key
    @Volatile private var listSeq = 1L
    @Volatile private var pageSeq = 1L
    @Volatile private var pageDeleted = false
    @Volatile private var copyStatus = 200
    private val pageReads = AtomicInteger()
    private val saved = CopyOnWriteArrayList<String>()
    @Volatile private var attachmentRow: JSONObject? = null
    @Volatile private var attachmentBytes = ByteArray(0)
    @Volatile private var pageVersion = 1L
    @Volatile private var removalConflict = false
    private val removals = CopyOnWriteArrayList<String?>()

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
                path == "/api/v1/containers" -> JSONArray().apply {
                    another?.let { (id, _) ->
                        put(
                            JSONObject().put("id", id).put("kind", "workbook")
                                .put("metaCiphertext", b64.encodeToString(seal(id, ContentKind.CONTAINER_META, """{"name":"Other","objects":2}""", container = id)))
                                .put("metaVersion", 1L).put("changeSeq", 1L).put("keyGeneration", 1L).put("sharedGeneration", 1L),
                        )
                    }
                }.put(
                    JSONObject().put("id", notebook).put("kind", "workbook")
                        .put("metaCiphertext", b64.encodeToString(seal(notebook, ContentKind.CONTAINER_META, """{"name":"Team","objects":$marker}""", nameKey)))
                        .put("metaVersion", 1L).put("changeSeq", listSeq).put("keyGeneration", generation).put("sharedGeneration", generation),
                ).toString().toByteArray()
                path.endsWith("/members") -> JSONArray()
                    .put(JSONObject().put("userId", alice).put("username", "alice").put("role", if (bobIsMember) "member" else "owner").put("approved", true))
                    .apply { if (bobIsMember) put(JSONObject().put("userId", bob).put("username", "bob").put("role", if (another?.first?.let(path::contains) == true) "owner" else bobsRole).put("approved", true)) }
                    .toString().toByteArray()
                path == "/api/v1/users/$bob/identity" && bobsIdentity != null -> bobsIdentity.toString().toByteArray()
                path.endsWith("/envelopes") -> JSONArray().apply {
                    (another?.takeIf { it.first in path }?.second ?: envelopes).forEach { (gen, envelope) ->
                        put(JSONObject().put("id", "e$gen").put("deviceId", aliceDevice).put("keyGeneration", gen).put("alg", EnvelopeCrypto.PQ_ENVELOPE_ALG).put("envelope", b64.encodeToString(envelope)))
                    }
                }.toString().toByteArray()
                path.endsWith("/changes") -> JSONObject()
                    .put("changes", JSONArray().put(JSONObject().put("id", if (another?.first?.let(path::contains) == true) other else page).put("kind", "object").put("changeSeq", pageSeq).put("deleted", pageDeleted)))
                    .put("nextCursor", "1").put("hasMore", false).toString().toByteArray()
                ex.requestMethod == "DELETE" && path == "/api/v1/objects/$page/attachments/$FILE" -> {
                    removals += ex.requestURI.query
                    if (removalConflict) status = 409
                    if (removalConflict) """{"error":{"code":"version_conflict","message":"version conflict"}}""".toByteArray() else "{}".toByteArray()
                }
                path == "/api/v1/objects/$page/attachments" && attachmentsFail -> {
                    status = 503
                    """{"error":"unavailable"}""".toByteArray()
                }
                path == "/api/v1/objects/$page/attachments" -> JSONArray().apply { attachmentRow?.let { put(it) } }.toString().toByteArray()
                ex.requestMethod == "POST" && path.endsWith("/objects") -> JSONObject().put("id", Ids.mint("obj", rng)).toString().toByteArray()
                ex.requestMethod == "PUT" && path == "/api/v1/objects/$page" -> {
                    status = 404
                    """{"error":"not_found"}""".toByteArray()
                }
                ex.requestMethod == "PUT" && path != "/api/v1/objects/$other" && copyStatus != 200 -> {
                    status = copyStatus
                    """{"error":"refused","message":"No room"}""".toByteArray()
                }
                ex.requestMethod == "PUT" -> {
                    saved += path.substringAfterLast('/')
                    """{"version":2,"commitReceipt":"r"}""".toByteArray()
                }
                ex.requestMethod == "POST" && path.endsWith("/resolve") -> {
                    status = resolveStatus
                    """{"error":"not_now"}""".toByteArray()
                }
                path == "/api/v1/objects/$other" && another != null -> {
                    type = "application/octet-stream"
                    ex.responseHeaders.add("X-Kynotes-Version", "1")
                    ex.responseHeaders.add("X-Kynotes-Key-Generation", "1")
                    seal(other, ContentKind.OBJECT, pagePayload(emptyMap()), container = another!!.first)
                }
                path == "/api/v1/objects/$page" -> {
                    pageReads.incrementAndGet()
                    type = "application/octet-stream"
                    ex.responseHeaders.add("X-Kynotes-Version", "$pageVersion")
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
            listSeq = 2L
            pageSeq = 2L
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

    @Test
    fun aSyncLoadsOnlyWhatChangedSinceTheLastOne() {
        bobIsMember = false
        envelopes = listOf(1L to wrapped(key, 1L, aliceId, aliceDevice))
        engine(TrustState()).use { engine ->
            var known = engine.syncAll(creds)
            fun sync(message: String, reads: Int, title: String = "Plan") {
                val before = pageReads.get()
                known = engine.syncAll(creds, known)
                assertEquals(message, reads, pageReads.get() - before)
                assertEquals(message, title, known.single().pages.single().title)
            }
            assertEquals(1, pageReads.get())
            sync("Nothing changed", 0)

            pageBytes = seal(page, ContentKind.OBJECT, pagePayload(emptyMap(), "Plan B"))
            listSeq = 5L
            pageSeq = 5L
            sync("The page changed", 1, "Plan B")
            sync("And is known now", 0, "Plan B")

            known = listOf(known.single().run { withWaiting(pages.single().copy(title = "Typed here")) })
            sync("Text the server hasn't confirmed never stands in for the server's", 1, "Plan B")
            known = listOf(known.single().copy(changedHere = null))
            sync("A copy from an older version", 1, "Plan B")
            known = listOf(known.single().copy(unreadableCount = 1))
            sync("The last sync couldn't read everything", 1, "Plan B")
            known = listOf(known.single().run { copy(notebook = notebook.copy(migratedV2 = false)) })
            sync("The notebook was moved to the present format", 1, "Plan B")
            listSeq = 4L
            pageSeq = 4L
            sync("The server went back", 1, "Plan B")

            listSeq = 6L
            pageSeq = 6L
            pageDeleted = true
            assertTrue(engine.syncAll(creds, known).single().pages.isEmpty())
        }
    }

    @Test
    fun pagesFromBeforeAStewardLeftStayReadable() {
        val old = 1L to wrapped(key, 1L, bobId, bobDevice)
        envelopes = listOf(old)
        val first = TrustState()
        engine(first).use { assertEquals("Plan", it.syncAll(creds).single().pages.single().title) }

        // Bob leaves, and Alice's own browser hands out the next key.
        bobIsMember = false
        generation = 2L
        val nextKey = ByteArray(32).also { rng.nextBytes(it) }
        val next = 2L to wrapped(nextKey, 2L, aliceId, aliceDevice)
        envelopes = listOf(old, next)
        val left = reload(first)
        engine(left).use { engine ->
            val shown = engine.syncAll(creds).single()
            assertEquals("Plan", shown.pages.single().title)
            assertFalse(shown.waitsForKey)
        }
        assertEquals(2L, left.containers.getValue(notebook).keyGeneration)
        assertEquals("nobody new is pinned", first.pinnedStewards, left.pinnedStewards)

        // His key opens history only: a newer one from him counts as little as before.
        generation = 3L
        envelopes = listOf(old, next, 3L to wrapped(ByteArray(32).also { rng.nextBytes(it) }, 3L, bobId, bobDevice))
        val later = reload(left)
        engine(later).use { assertTrue(it.syncAll(creds).single().waitsForKey) }
        assertEquals(2L, later.containers.getValue(notebook).keyGeneration)
        assertEquals(left.containers.getValue(notebook).authorizedStewards, later.containers.getValue(notebook).authorizedStewards)
        // Remembered, it would later refuse the real key of that generation.
        assertEquals(left.containers.getValue(notebook).digests, later.containers.getValue(notebook).digests)

        // Neither does a key from somebody never pinned open history, nor another one than was opened before.
        generation = 2L
        nameKey = nextKey
        val stranger = IdentityCrypto.generatePqIdentity(random = rng)
        for (forged in listOf(wrapped(key, 1L, stranger, bobDevice), wrapped(ByteArray(32).also { rng.nextBytes(it) }, 1L, bobId, bobDevice))) {
            envelopes = listOf(1L to forged, next)
            val trust = reload(left)
            engine(trust).use { assertTrue(it.syncAll(creds).single().pages.isEmpty()) }
            assertEquals(left.containers.getValue(notebook).digests, trust.containers.getValue(notebook).digests)
        }
    }

    /** A notebook of Alice's own at key 2, on a phone that never opened key 1. */
    private fun atKeyTwo(nextKey: ByteArray, stewards: Set<String> = setOf(alice)) = ContainerTrustFloor(
        keyGeneration = 2L, sharedGeneration = 2L, migratedV2 = true, stewardsEstablished = true,
        authorizedStewards = stewards, digests = mapOf(2L to sha(nextKey)),
    )

    @Test
    fun aStewardOfAnotherNotebookOpensNoHistoryHere() {
        val nextKey = ByteArray(32).also { rng.nextBytes(it) }
        generation = 2L
        nameKey = nextKey
        envelopes = listOf(1L to wrapped(key, 1L, bobId, bobDevice), 2L to wrapped(nextKey, 2L, aliceId, aliceDevice))
        val elsewhere = Ids.mint("cnt", rng)
        another = elsewhere to listOf(1L to wrapped(key, 1L, bobId, bobDevice, container = elsewhere))
        val floor = atKeyTwo(nextKey)

        val metInThisSync = reload(TrustState().apply { containers[notebook] = floor })
        engine(metInThisSync).use { engine ->
            val shown = engine.syncAll(creds)
            assertEquals("he does open the notebook he shares", listOf(1, 0), shown.map { it.pages.size })
        }
        assertEquals(setOf(alice, bob), metInThisSync.containers.getValue(elsewhere).authorizedStewards)
        assertEquals(floor.digests, metInThisSync.containers.getValue(notebook).digests)
        assertEquals("the person is asked instead", setOf(bob), metInThisSync.containers.getValue(notebook).newStewards.keys)

        val knownBefore = reload(metInThisSync)
        engine(knownBefore).use { assertEquals(listOf(1, 0), it.syncAll(creds).map { n -> n.pages.size }) }
        assertEquals(floor.digests, knownBefore.containers.getValue(notebook).digests)
    }

    @Test
    fun atTheFirstContactOnlySomebodyKnownBeforeOpensHistory() {
        // Bob hands out no keys here any more; Alice's own browser made the newest one.
        bobsRole = "member"
        val nextKey = ByteArray(32).also { rng.nextBytes(it) }
        generation = 2L
        nameKey = nextKey
        envelopes = listOf(1L to wrapped(key, 1L, bobId, bobDevice), 2L to wrapped(nextKey, 2L, aliceId, aliceDevice))
        val elsewhere = Ids.mint("cnt", rng)
        another = elsewhere to listOf(1L to wrapped(key, 1L, bobId, bobDevice, container = elsewhere))
        val metInThisSync = TrustState()
        engine(metInThisSync).use { assertEquals(listOf(1, 0), it.syncAll(creds).map { n -> n.pages.size }) }
        assertTrue(bob in metInThisSync.pinnedStewards)

        another = null
        val known = TrustState().apply { pinnedStewards[bob] = b64.encodeToString(bobId.publicKey) }
        engine(known).use { assertEquals("Plan", it.syncAll(creds).single().pages.single().title) }
        assertEquals(setOf(alice), known.containers.getValue(notebook).authorizedStewards)
    }

    @Test
    fun aDemotedStewardOpensHisHistoryAndNeverTheNewestKey() {
        bobsRole = "member"
        val nextKey = ByteArray(32).also { rng.nextBytes(it) }
        generation = 2L
        nameKey = nextKey
        val old = 1L to wrapped(key, 1L, bobId, bobDevice)
        fun trust(floor: ContainerTrustFloor) = reload(
            TrustState().apply {
                containers[notebook] = floor
                pinnedStewards[bob] = b64.encodeToString(bobId.publicKey)
            },
        )
        val his = trust(atKeyTwo(nextKey, setOf(alice, bob)))
        envelopes = listOf(old, 2L to wrapped(nextKey, 2L, aliceId, aliceDevice))
        engine(his).use { assertEquals("Plan", it.syncAll(creds).single().pages.single().title) }

        // Nothing is stored for key 2 yet, so only its number stands against him.
        val unopened = atKeyTwo(nextKey, setOf(alice, bob)).copy(digests = mapOf(1L to sha(key)))
        val newest = trust(unopened)
        envelopes = listOf(old, 2L to wrapped(ByteArray(32).also { rng.nextBytes(it) }, 2L, bobId, bobDevice))
        nameKey = key
        engine(newest).use { assertTrue(it.syncAll(creds).single().waitsForKey) }
        assertEquals(unopened.digests, newest.containers.getValue(notebook).digests)
    }

    @Test
    fun sectionsAndGroupsThatDidNotChangeAreNotLoadedAgainEither() {
        bobIsMember = false
        envelopes = listOf(1L to wrapped(key, 1L, aliceId, aliceDevice))
        engine(TrustState()).use { engine ->
            for (item in listOf(ObjectPayload.SectionItem("Work", "", "a0", null), ObjectPayload.GroupItem("Work", "", "a0", null))) {
                pageBytes = seal(page, ContentKind.OBJECT, PayloadCodec.serialize(item))
                pageReads.set(0)
                val first = engine.syncAll(creds)
                val again = engine.syncAll(creds, first)
                assertEquals("$item", 1, pageReads.get())
                assertEquals(listOf("Work"), again.single().sections.map { it.title } + again.single().groups.map { it.title })
            }
        }
    }

    @Test
    fun textThatWaitsHereIsMarkedAsChangedHere() {
        bobIsMember = false
        envelopes = listOf(1L to wrapped(key, 1L, aliceId, aliceDevice))
        engine(TrustState()).use { engine ->
            val synced = engine.syncAll(creds)
            assertEquals(emptySet<String>(), synced.single().changedHere)
            val text = ObjectPayload.Page("Mine", NoteDocument.empty().toWireJson(), null, "a0", 0, emptyMap())
            val waiting = NotesSyncEngine.applyOfflineOverlays(synced, listOf(PendingEdit(notebook, page, text, 1L, "idem")))
            assertEquals("Mine", waiting.single().pages.single().title)
            assertEquals(setOf(page), waiting.single().changedHere)
            assertEquals(setOf(page), synced.single().withWaiting(synced.single().pages.single()).changedHere)
        }
    }

    @Test
    fun aDeletedPageWhoseCopyIsRefusedHoldsUpNothingElse() {
        bobIsMember = false
        envelopes = listOf(1L to wrapped(key, 1L, aliceId, aliceDevice))
        for (refusal in listOf(413, 409)) {
            saved.clear()
            copyStatus = refusal
            engine(TrustState()).use { engine ->
                val text = ObjectPayload.Page("Mine", NoteDocument.empty().toWireJson(), null, "a0", 0, emptyMap())
                engine.loadPendingEdits(listOf(page, other).map { PendingEdit(notebook, it, text, 1L, "idem-$it") })
                val flush = engine.flushPendingEditsDetailed(creds)
                assertEquals("$refusal", listOf(other), saved.toList())
                assertTrue("$refusal", !flush.keptBack.isNullOrBlank())
                assertTrue("$refusal", flush.rejectedEdits.isEmpty())
                assertEquals("$refusal: the sync goes on", 1, engine.syncAll(creds).size)

                copyStatus = 200
                assertEquals("$refusal: tried again and kept as a copy", page, engine.flushPendingEditsDetailed(creds).rejectedEdits.single().edit.objectId)
                assertEquals(2, saved.size)
            }
        }
    }

    @Test
    fun aConflictTheServerCannotResolveNowIsTriedAgain() {
        bobIsMember = false
        envelopes = listOf(1L to wrapped(key, 1L, aliceId, aliceDevice))
        val conflict = "conflict-1"
        engine(TrustState()).use { engine ->
            engine.loadPendingConflictResolutions(listOf(conflict))
            for (later in listOf(409, 413)) {
                resolveStatus = later
                engine.flushPendingEditsDetailed(creds)
                assertEquals("$later", listOf(conflict), engine.pendingConflictResolutionsSnapshot())
            }
            resolveStatus = 200
            engine.flushPendingEditsDetailed(creds)
            assertTrue(engine.pendingConflictResolutionsSnapshot().isEmpty())
        }
    }

    private fun assertNobodyIsTrusted(trust: TrustState) {
        assertTrue(trust.pinnedStewards.isEmpty())
        val floor = trust.containers.getValue(notebook)
        assertFalse(floor.stewardsEstablished)
        assertTrue(floor.authorizedStewards.isEmpty())
    }

    @Test
    fun removingAFileNamesTheVersionThatNoLongerShowsIt() {
        envelopes = listOf(1L to wrapped(key, 1L, bobId, bobDevice))
        // The list of files from before the present format names it, which doesn't show it.
        pageBytes = seal(page, ContentKind.OBJECT, pagePayload(mapOf(FILE to sha(ByteArray(1)))))
        engine(TrustState()).use { engine ->
            engine.syncAll(creds)
            pageVersion = 7L // changed since the sync
            engine.deleteAttachment(creds, notebook, page, FILE)
        }
        assertEquals(listOf("objectVersion=7"), removals)
    }

    @Test
    fun aFileThePageShowsIsNotRemoved() {
        envelopes = listOf(1L to wrapped(key, 1L, bobId, bobDevice))
        val showing = """{"blocks":[{"type":"image","props":{"url":"attachment://$FILE"}}]}"""
        fun payload(body: String) = ObjectPayload.Page("Plan", body, null, "a0", 0, null)
        engine(TrustState()).use { engine ->
            engine.syncAll(creds)
            fun refused() = assertThrows(IOException::class.java) { engine.deleteAttachment(creds, notebook, page, FILE) }.message
            // Another device put it in after this phone's last sync.
            pageBytes = seal(page, ContentKind.OBJECT, PayloadCodec.serialize(payload(showing)))
            assertEquals(NotesSyncEngine.ATTACHMENT_STILL_SHOWN, refused())
            // Gone on the server, and still in an edit that waits on this phone.
            pageBytes = seal(page, ContentKind.OBJECT, pagePayload(null))
            engine.loadPendingEdits(listOf(PendingEdit(notebook, page, payload(showing), 1L, "waiting")))
            assertEquals(NotesSyncEngine.ATTACHMENT_STILL_SHOWN, refused())
            engine.loadPendingEdits(emptyList())
            // A page nobody can read here may show it.
            pageBytes = seal(page, ContentKind.OBJECT, pagePayload(null), under = ByteArray(32))
            assertEquals(NotesSyncEngine.PAGE_NOT_READABLE, refused())
        }
        assertTrue(removals.isEmpty())
    }

    @Test
    fun aFileStaysIfThePageChangesMeanwhile() {
        envelopes = listOf(1L to wrapped(key, 1L, bobId, bobDevice))
        removalConflict = true
        engine(TrustState()).use { engine ->
            engine.syncAll(creds)
            val e = assertThrows(IOException::class.java) { engine.deleteAttachment(creds, notebook, page, FILE) }
            assertEquals(NotesSyncEngine.PAGE_CHANGED_MEANWHILE, e.message)
        }
        assertEquals(1, removals.size)
    }

    private fun reload(trust: TrustState) = TrustStateCodec.parse(TrustStateCodec.serialize(trust), alice)

    private fun engine(trust: TrustState) = NotesSyncEngine(client, alice, aliceDevice, org, aliceId, trust, rng)

    private fun identity(orgId: String?) = JSONObject().put("deviceId", bobDevice).put("publicKey", b64.encodeToString(bobId.publicKey))
        .put("wrapAlg", "aes-256-gcm").apply { if (orgId != null) put("orgId", orgId) }

    private fun wrapped(contentKey: ByteArray, gen: Long, sender: IdentityKeyPair, senderDevice: String, orgId: String = org, container: String = notebook) =
        EnvelopeCrypto.sealPqEnvelope(
            contentKey = contentKey, recipientPublicKey = aliceId.publicKey, orgId = orgId, containerId = container, generation = gen,
            recipientDeviceId = aliceDevice, senderPrivateKey = sender.privateKey, senderDeviceId = senderDevice,
        )

    private fun seal(boundId: String, kind: ContentKind, text: String, under: ByteArray = key, container: String = notebook) =
        NoteCrypto.sealContent(contentKey = under, containerId = container, boundId = boundId, kind = kind, plaintext = text.toByteArray(), random = rng)

    private fun pagePayload(legacy: Map<String, String>?, title: String = "Plan") =
        PayloadCodec.serialize(ObjectPayload.Page(title, NoteDocument.empty().toWireJson(), null, "a0", 0, legacy))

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
