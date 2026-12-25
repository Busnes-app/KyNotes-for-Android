package org.kysecurity.notes.storage

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.notes.core.DraftKey
import org.kysecurity.notes.core.DraftStore
import org.kysecurity.notes.core.NoteDocument
import org.kysecurity.notes.core.NotePage
import org.kysecurity.notes.core.NotebookSnapshot
import org.kysecurity.notes.core.NotebookSummary
import org.kysecurity.notes.core.ObjectPayload
import org.kysecurity.notes.core.PageDraft
import org.kysecurity.notes.core.PendingEdit
import org.kysecurity.notes.core.TrustState
import org.kysecurity.notes.core.WorkspaceCoordinator
import java.io.File
import java.nio.file.Files
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class WorkspaceCacheSecurityTest {
    private fun testCache(dir: File): EncryptedNoteCache {
        val key = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val secretKey = SecretKeySpec(key, "AES")
        val rng = SecureRandom()
        return EncryptedNoteCache(
            dir = dir,
            legacyFile = File(dir.parentFile, "kynotes_cache.sealed"),
            sealBytes = { plaintext, aad ->
                val iv = ByteArray(12).also { rng.nextBytes(it) }
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.ENCRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
                cipher.updateAAD(aad)
                iv + cipher.doFinal(plaintext)
            },
            openBytes = { sealed, aad ->
                val iv = sealed.copyOfRange(0, 12)
                val ct = sealed.copyOfRange(12, sealed.size)
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
                cipher.updateAAD(aad)
                cipher.doFinal(ct)
            },
        )
    }

    private fun sampleWorkspace(title: String): CachedWorkspace {
        val page = NotePage(
            id = "obj_01h0000000000000000000001",
            title = title,
            body = "secret body",
            section = null,
            order = "a0",
            level = 0,
            version = 2L,
            savedAt = "2026-12-03T00:00:00Z",
            legacy = mapOf(
                "att_01h00000000000000000000001" to "a".repeat(64),
                "cmt_01h00000000000000000000002" to "b".repeat(64),
            ),
        )
        val snap = NotebookSnapshot(
            notebook = NotebookSummary(
                id = "cnt_01h0000000000000000000001",
                kind = "workbook",
                name = "Private",
                keyGeneration = 1L,
                sharedGeneration = 0L,
                metaVersion = 1L,
                changeSeq = 1L,
                migratedV2 = true,
            ),
            groups = emptyList(),
            sections = emptyList(),
            pages = listOf(page),
            unreadableCount = 0,
        )
        val pending = PendingEdit(
            containerId = snap.notebook.id,
            objectId = page.id,
            payload = ObjectPayload.Page(
                title = "$title (unsynced)",
                body = "pending secret body",
                section = null,
                order = "a0",
                level = 0,
                legacy = null,
            ),
            baseVersion = 2L,
            idempotencyKey = "idem-1",
        )
        return CachedWorkspace(
            snapshots = listOf(snap),
            trust = TrustState(),
            pendingEdits = listOf(pending),
        )
    }

    @Test
    fun whichPagesWaitForTheServerIsKnownAfterARestart() {
        val cache = testCache(tmpCacheDir())
        val sample = sampleWorkspace("Plan")
        for (changedHere in listOf(null, emptySet(), setOf(sample.pendingEdits.single().objectId))) {
            cache.save("https://a.example.com", "usr_1", sample.copy(snapshots = sample.snapshots.map { it.copy(changedHere = changedHere) }))
            assertEquals(changedHere, cache.load("https://a.example.com", "usr_1")!!.snapshots.single().changedHere)
        }
    }

    private fun tmpCacheDir() = Files.createTempDirectory("kynotes-changed-here").toFile().apply { deleteOnExit() }

    @Test
    fun inFlightSaveAfterSignOutCannotRestoreCacheAndCrossOriginSameUserIdStaysIsolated() = runBlocking {
        val root = Files.createTempDirectory("kynotes-cache-test").toFile()
        val cacheDir = File(root, "kynotes_cache").apply { mkdirs() }
        try {
            val cache = testCache(cacheDir)
            val coordinator = WorkspaceCoordinator()
            val originA = "https://notes-a.example.com"
            val originB = "https://notes-b.example.com"
            val sharedUserId = "usr_01h0000000000000000000042"
            val workspaceA = sampleWorkspace("Origin A secret")

            // Seed initial cache at origin A.
            val epochA = coordinator.currentEpoch()
            cache.save(originA, sharedUserId, workspaceA)
            assertNotNull(cache.load(originA, sharedUserId))

            // Start an in-flight blocking save for origin A that completes only after sign-out.
            val saveEntered = CompletableDeferred<Unit>()
            val allowSaveToFinish = CompletableDeferred<Unit>()
            val inFlightSave = async(Dispatchers.IO) {
                coordinator.run(epochA) {
                    saveEntered.complete(Unit)
                    allowSaveToFinish.await()
                    assertFalse(coordinator.writeIfCurrent(epochA) { cache.save(originA, sharedUserId, workspaceA) })
                    "saved"
                }
            }

            saveEntered.await()

            // Sign out while the save is in flight.
            val epochB = coordinator.invalidateForWipe(originA to sharedUserId)
            assertTrue(cache.clear(originA, sharedUserId))
            allowSaveToFinish.complete(Unit)

            // In-flight save must be invalidated (returns null) and leave no cache behind.
            assertNull(inFlightSave.await())

            assertNull("Origin A cache must remain cleared after in-flight save completes", cache.load(originA, sharedUserId))
            assertNull("Origin B same-userId login must not see Origin A snapshots/pending edits", cache.load(originB, sharedUserId))

            // Even if a subsequent session at Origin B starts immediately under epochB, it sees nothing.
            val loadedForB = coordinator.run(epochB) {
                cache.load(originB, sharedUserId)
            }
            assertNull(loadedForB)
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun anEmptyListOfOlderFilesStaysAList() {
        val root = java.nio.file.Files.createTempDirectory("lists").toFile()
        val cache = testCache(File(root, "cache"))
        val workspace = sampleWorkspace("Lists")
        fun back(legacy: Map<String, String>?): Map<String, String>? {
            val snapshots = workspace.snapshots.map { s -> s.copy(pages = s.pages.map { it.copy(legacy = legacy) }) }
            cache.save("https://notes.example", "usr_a", workspace.copy(snapshots = snapshots))
            return cache.load("https://notes.example", "usr_a")!!.snapshots.first().pages.first().legacy
        }
        assertEquals(emptyMap<String, String>(), back(emptyMap()))
        assertEquals(null, back(null))
        root.deleteRecursively()
    }

    @Test
    fun cacheIsBoundToBothOriginAndUserIdInPathAndAad() {
        val root = Files.createTempDirectory("kynotes-cache-origin-test").toFile()
        val cacheDir = File(root, "kynotes_cache").apply { mkdirs() }
        try {
            val cache = testCache(cacheDir)
            val originA = "https://alpha.example.com"
            val originB = "https://beta.example.com"
            val userId = "usr_01h0000000000000000000099"
            val workspace = sampleWorkspace("Alpha-only note")

            cache.save(originA, userId, workspace)

            // Canonical origin (trailing slash / uppercase host) matches Origin A.
            val loadedA = cache.load("HTTPS://ALPHA.EXAMPLE.COM/", userId)
            assertNotNull(loadedA)
            assertEquals("Alpha-only note", loadedA!!.snapshots.single().pages.single().title)
            assertEquals(
                mapOf(
                    "att_01h00000000000000000000001" to "a".repeat(64),
                    "cmt_01h00000000000000000000002" to "b".repeat(64),
                ),
                loadedA.snapshots.single().pages.single().legacy,
            )
            assertEquals(1, loadedA.pendingEdits.size)

            // Same userId at another origin cannot load Origin A's cache.
            assertNull(cache.load(originB, userId))

            // Even if the ciphertext file is copied to Origin B's slot, GCM AAD rejects it.
            val files = cacheDir.listFiles()?.filter { it.name.endsWith(".sealed") }.orEmpty()
            assertEquals(1, files.size)
            val originASealed = files.single().readBytes()
            cache.save(originB, userId, sampleWorkspace("Beta placeholder"))
            val betaFile = cacheDir.listFiles()!!.first { it.name != files.single().name && it.name.endsWith(".sealed") }
            betaFile.writeBytes(originASealed)
            assertNull("Swapped ciphertext must fail origin-bound AAD check", cache.load(originB, userId))
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun persistedDraftsSurviveProcessRestartAreOriginBoundAndClearedOnSignOut() {
        val root = Files.createTempDirectory("kynotes-drafts-test").toFile()
        val cacheDir = File(root, "kynotes_cache").apply { mkdirs() }
        val key = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val secretKey = SecretKeySpec(key, "AES")
        val rng = SecureRandom()
        fun openCache() = EncryptedNoteCache(
            dir = cacheDir,
            legacyFile = File(root, "kynotes_cache.sealed"),
            sealBytes = { plaintext, aad ->
                val iv = ByteArray(12).also { rng.nextBytes(it) }
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.ENCRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
                cipher.updateAAD(aad)
                iv + cipher.doFinal(plaintext)
            },
            openBytes = { sealed, aad ->
                val iv = sealed.copyOfRange(0, 12)
                val ct = sealed.copyOfRange(12, sealed.size)
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
                cipher.updateAAD(aad)
                cipher.doFinal(ct)
            },
        )
        try {
            val originA = "https://notes-a.example.com"
            val originB = "https://notes-b.example.com"
            val userId = "usr_01h0000000000000000000077"
            val key1 = DraftKey("cnt_01h0000000000000000000001", "obj_01h0000000000000000000001")
            val draft1 = PageDraft(
                title = "Recovered draft",
                document = NoteDocument.fromPlainText("Unsaved paragraph"),
                baseVersion = 4L,
                revision = 3L,
            )

            val process1Cache = openCache()
            process1Cache.saveDrafts(originA, userId, mapOf(key1 to draft1))

            // Simulate Android process death + restart with a fresh cache instance.
            val process2Cache = openCache()
            val recovered = process2Cache.loadDrafts(originA, userId)
            assertEquals(1, recovered.size)
            assertEquals("Recovered draft", recovered[key1]?.title)
            assertEquals("Unsaved paragraph", recovered[key1]?.document?.toPlainText())
            assertEquals(4L, recovered[key1]?.baseVersion)
            assertEquals(3L, recovered[key1]?.revision)

            // Different origin with same userId must not recover Origin A's drafts.
            assertTrue(process2Cache.loadDrafts(originB, userId).isEmpty())

            // Sign-out clear removes persisted drafts as well.
            process2Cache.saveDrafts(originB, userId, mapOf(key1 to draft1))
            assertTrue(process2Cache.clear(originA, userId))
            assertEquals("another account's drafts stay", 1, process2Cache.loadDrafts(originB, userId).size)
            assertTrue(process2Cache.loadDrafts(originA, userId).isEmpty())
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun draftPersistenceIsNotBlockedByInFlightSyncAndStillFencesSignOut() = runBlocking {
        val root = Files.createTempDirectory("kynotes-draft-mutex-test").toFile()
        val cacheDir = File(root, "kynotes_cache").apply { mkdirs() }
        try {
            val cache = testCache(cacheDir)
            val coordinator = WorkspaceCoordinator()
            val origin = "https://notes.example.com"
            val userId = "usr_01h0000000000000000000088"
            val key = DraftKey("cnt_01h0000000000000000000001", "obj_01h0000000000000000000001")
            val draft = PageDraft("Typed during sync", NoteDocument.fromPlainText("Live edit"), 1L, 1L)
            val epoch = coordinator.currentEpoch()

            val syncEntered = CompletableDeferred<Unit>()
            val allowSyncFinish = CompletableDeferred<Unit>()
            val syncJob = async(Dispatchers.IO) {
                coordinator.run(epoch) {
                    syncEntered.complete(Unit)
                    allowSyncFinish.await()
                    "synced"
                }
            }
            syncEntered.await()

            // Draft write MUST complete immediately while syncJob still holds the workspace mutex.
            assertTrue(coordinator.writeDrafts(epoch, origin to userId) { cache.saveDrafts(origin, userId, mapOf(key to draft)) })
            assertEquals("Typed during sync", cache.loadDrafts(origin, userId)[key]?.title)

            // A pause ends the sync but must not lose the last edit still on its way to disk.
            coordinator.invalidate()
            val lastEdit = draft.copy(title = "Typed just before the pause")
            assertTrue(coordinator.writeDrafts(epoch, origin to userId) { cache.saveDrafts(origin, userId, mapOf(key to lastEdit)) })
            assertEquals(lastEdit.title, cache.loadDrafts(origin, userId)[key]?.title)

            // Sign-out deletes at once, while the old sync is still in flight, and only that account.
            val epochB = coordinator.invalidateForWipe(origin to userId)
            assertTrue(cache.clear(origin, userId))
            assertFalse(coordinator.writeDrafts(epoch, origin to userId) { cache.saveDrafts(origin, userId, mapOf(key to draft)) })
            val userB = "usr_01h0000000000000000000089"
            val draftB = PageDraft("Session B draft", NoteDocument.fromPlainText("Must survive"), 1L, 1L)
            assertTrue(coordinator.writeDrafts(epochB, origin to userB) { cache.saveDrafts(origin, userB, mapOf(key to draftB)) })

            allowSyncFinish.complete(Unit)
            assertNull(syncJob.await())
            assertTrue(cache.loadDrafts(origin, userId).isEmpty())
            assertEquals("Session B draft", cache.loadDrafts(origin, userB)[key]?.title)
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun aLateDraftCallbackKeepsItsOwnAccountsLastEditAndNeverUndoesASignOut() {
        val root = Files.createTempDirectory("kynotes-late-draft-test").toFile()
        val cache = testCache(File(root, "kynotes_cache").apply { mkdirs() })
        try {
            val coordinator = WorkspaceCoordinator()
            val late = mutableListOf<suspend () -> Unit>()
            val store = DraftStore(coordinator, cache::saveDrafts) { late += it; Job() }
            fun writeToDisk() = runBlocking { late.toList().forEach { it() } }.also { late.clear() }
            val origin = "https://notes.example.com"
            val alice = "usr_01h0000000000000000000001"
            val bob = "usr_01h0000000000000000000002"
            val key = DraftKey("cnt_01h0000000000000000000001", "obj_01h0000000000000000000001")
            fun draft(title: String) = PageDraft(title, NoteDocument.fromPlainText(title), 1L, 1L)
            fun onDisk(user: String) = cache.loadDrafts(origin, user)[key]?.title

            // The pause and the switch to Bob both come before Alice's last keystroke is on disk.
            val aliceEpoch = coordinator.currentEpoch()
            store.edited(origin, alice, aliceEpoch, key, draft("Alice, last words"))
            val bobEpoch = coordinator.invalidate()
            store.edited(origin, bob, bobEpoch, key, draft("Bob"))
            store.edited(origin, alice, aliceEpoch, key, draft("Alice, even later"))
            writeToDisk()
            assertEquals("Alice, even later", onDisk(alice))
            assertEquals("Bob", onDisk(bob))
            assertEquals("Bob", store.drafts.value[origin to bob]?.get(key)?.title)

            // Alice signs out with one write on its way, and her screen still reports two more changes.
            store.edited(origin, alice, aliceEpoch, key, draft("On its way"))
            store.edited(origin, bob, bobEpoch, key, draft("Bob, on its way too"))
            val afterWipe = coordinator.invalidateForWipe(origin to alice)
            store.forget(origin, alice)
            assertTrue(cache.clear(origin, alice))
            store.edited(origin, alice, aliceEpoch, key, draft("Too late"))
            store.restore(origin, alice, aliceEpoch, mapOf(key to draft("Too late")))
            writeToDisk()
            assertNull(onDisk(alice))
            assertNull(store.drafts.value[origin to alice])
            assertEquals("Bob, on its way too", onDisk(bob))

            // A new sign-in of the same account starts clean, and an old callback can't touch it.
            store.edited(origin, alice, afterWipe, key, draft("New sign-in"))
            store.deleted(origin, alice, aliceEpoch, key)
            writeToDisk()
            assertEquals("New sign-in", onDisk(alice))
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun rejectedEditsRoundTripEncryptedInWorkspaceCache() {
        val root = Files.createTempDirectory("kynotes-rejected-cache-test").toFile()
        val cacheDir = File(root, "kynotes_cache").apply { mkdirs() }
        try {
            val cache = testCache(cacheDir)
            val origin = "https://notes.example.com"
            val userId = "usr_01h0000000000000000000055"
            val rejected = org.kysecurity.notes.core.RejectedEdit(
                edit = PendingEdit(
                    containerId = "cnt_01h0000000000000000000001",
                    objectId = "obj_01h0000000000000000000009",
                    payload = ObjectPayload.Page(
                        title = "Preserved forbidden edit",
                        body = NoteDocument.fromPlainText("Sensitive draft body").toWireJson(),
                        section = null,
                        order = "a0",
                        level = 0,
                        legacy = null,
                    ),
                    baseVersion = 3L,
                    idempotencyKey = "idem-rejected-1",
                ),
                httpStatus = 403,
                reason = "HTTP 403",
                recoveredPageId = null,
            )
            cache.save(
                origin,
                userId,
                sampleWorkspace("Note").copy(
                    rejectedEdits = listOf(rejected),
                    pendingCopyUploads = listOf(
                        org.kysecurity.notes.core.PendingCopyUpload(
                            recoveryKey = "deleted:cnt_01h0000000000000000000001:obj_01h0000000000000000000009:idem-1",
                            containerId = "cnt_01h0000000000000000000001",
                            objectId = "obj_01h0000000000000000000010",
                            idempotencyKey = "idem-copy-upload-1",
                        ),
                    ),
                ),
            )
            val loaded = cache.load(origin, userId)
            assertNotNull(loaded)
            assertEquals(1, loaded!!.rejectedEdits.size)
            assertEquals(403, loaded.rejectedEdits.single().httpStatus)
            assertEquals(
                "Preserved forbidden edit",
                (loaded.rejectedEdits.single().edit.payload as ObjectPayload.Page).title,
            )
            assertNull(loaded.rejectedEdits.single().recoveredPageId)
            assertEquals(1, loaded.pendingCopyUploads.size)
            assertEquals("obj_01h0000000000000000000010", loaded.pendingCopyUploads.single().objectId)
            assertEquals("idem-copy-upload-1", loaded.pendingCopyUploads.single().idempotencyKey)
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun failedReplacementPreservesPreviousCacheAndDraftFilesWithoutTruncation() {
        val root = Files.createTempDirectory("kynotes-atomic-replace-test").toFile()
        val cacheDir = File(root, "kynotes_cache").apply { mkdirs() }
        val keyBytes = ByteArray(32) { (it * 13 + 7).toByte() }
        val secretKey = SecretKeySpec(keyBytes, "AES")
        val rng = SecureRandom()
        var failReplace = false
        val cache = EncryptedNoteCache(
            dir = cacheDir,
            legacyFile = null,
            sealBytes = { pt, aad ->
                val iv = ByteArray(12).also { rng.nextBytes(it) }
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.ENCRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
                cipher.updateAAD(aad)
                iv + cipher.doFinal(pt)
            },
            openBytes = { sealed, aad ->
                val iv = sealed.copyOfRange(0, 12)
                val ct = sealed.copyOfRange(12, sealed.size)
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
                cipher.updateAAD(aad)
                cipher.doFinal(ct)
            },
            replaceFile = { src, dst ->
                if (failReplace) throw java.io.IOException("simulated rename failure")
                EncryptedNoteCache.atomicReplaceFile(src, dst)
            },
        )
        try {
            val origin = "https://notes.example.com"
            val userId = "usr_01h0000000000000000000098"
            val draftKey = DraftKey("cnt_01h0000000000000000000001", "obj_01h0000000000000000000001")
            val initialDraft = PageDraft("Original draft", NoteDocument.fromPlainText("Keep intact"), 2L, 1L)

            cache.save(origin, userId, sampleWorkspace("Original cache"))
            cache.saveDrafts(origin, userId, mapOf(draftKey to initialDraft))

            failReplace = true
            var cacheSaveThrew = false
            try {
                cache.save(origin, userId, sampleWorkspace("Replacement cache"))
            } catch (_: java.io.IOException) {
                cacheSaveThrew = true
            }
            assertTrue("Cache replacement failure must propagate", cacheSaveThrew)

            var draftSaveThrew = false
            try {
                cache.saveDrafts(
                    origin,
                    userId,
                    mapOf(draftKey to PageDraft("Replacement draft", NoteDocument.fromPlainText("New"), 2L, 2L)),
                )
            } catch (_: java.io.IOException) {
                draftSaveThrew = true
            }
            assertTrue("Draft replacement failure must propagate", draftSaveThrew)

            // Previous valid files must remain completely intact and no .tmp files left behind.
            assertEquals("Original cache", cache.load(origin, userId)?.snapshots?.single()?.pages?.single()?.title)
            assertEquals("Original draft", cache.loadDrafts(origin, userId)[draftKey]?.title)
            assertTrue(
                "Temporary files must be cleaned up after failed replacement",
                cacheDir.listFiles().orEmpty().none { it.name.endsWith(".tmp") },
            )
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun malformedSnapshotPreservesPendingEditsAndCorruptCacheReturnsUnreadable() {
        val root = Files.createTempDirectory("kynotes-cache-strict-test").toFile()
        val cacheDir = File(root, "kynotes_cache").apply { mkdirs() }
        val keyBytes = ByteArray(32) { (it * 17 + 3).toByte() }
        val secretKey = SecretKeySpec(keyBytes, "AES")
        val rng = SecureRandom()
        var lastAad = ByteArray(0)
        fun seal(pt: ByteArray, aad: ByteArray): ByteArray {
            lastAad = aad.copyOf()
            val iv = ByteArray(12).also { rng.nextBytes(it) }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
            cipher.updateAAD(aad)
            return iv + cipher.doFinal(pt)
        }
        fun open(sealed: ByteArray, aad: ByteArray): ByteArray {
            val iv = sealed.copyOfRange(0, 12)
            val ct = sealed.copyOfRange(12, sealed.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
            cipher.updateAAD(aad)
            return cipher.doFinal(ct)
        }
        val cache = EncryptedNoteCache(
            dir = cacheDir,
            legacyFile = null,
            sealBytes = ::seal,
            openBytes = ::open,
        )
        try {
            val origin = "https://notes.example.com"
            val userId = "usr_01h0000000000000000000097"

            // 1. Missing file -> CacheLoadResult.Absent
            assertTrue(cache.loadStrict(origin, userId) is CacheLoadResult.Absent)

            // 2. Snapshot missing required `notebook` field alongside valid pendingEdits ->
            //    must skip the malformed snapshot and recover the pending edit instead of returning null.
            cache.save(origin, userId, sampleWorkspace("Valid first"))
            val sealedFile = cacheDir.listFiles()!!.single { it.name.endsWith(".sealed") }
            val json = org.json.JSONObject(String(open(sealedFile.readBytes(), lastAad), java.nio.charset.StandardCharsets.UTF_8))
            json.getJSONArray("snapshots").put(org.json.JSONObject().put("groups", org.json.JSONArray()))
            sealedFile.writeBytes(seal(json.toString().toByteArray(java.nio.charset.StandardCharsets.UTF_8), lastAad))

            val partial = cache.loadStrict(origin, userId)
            assertTrue("Malformed snapshot entry must not drop valid pending edits", partial is CacheLoadResult.Loaded)
            val loaded = (partial as CacheLoadResult.Loaded).workspace
            assertEquals(1, loaded.snapshots.size)
            assertEquals(1, loaded.pendingEdits.size)

            // 3. Tampered/corrupt ciphertext on disk -> CacheLoadResult.Unreadable (distinct from Absent)
            sealedFile.writeBytes(ByteArray(32) { 0x5A })
            assertTrue(
                "Corrupt existing cache must return Unreadable so callers never overwrite queued edits",
                cache.loadStrict(origin, userId) is CacheLoadResult.Unreadable,
            )
            assertNull(cache.load(origin, userId))

            // 4. Unreadable draft file returns DraftsLoadResult.Unreadable and blocks saveDrafts
            //    from overwriting the existing file until recovered or explicitly cleared.
            assertTrue(cache.loadDraftsStrict(origin, userId) is DraftsLoadResult.Absent)
            val draftKey = DraftKey("cnt_01h0000000000000000000001", "obj_01h0000000000000000000001")
            val originalDraft = PageDraft("Persisted draft", NoteDocument.fromPlainText("Must not be lost"), 1L, 1L)
            cache.saveDrafts(origin, userId, mapOf(draftKey to originalDraft))
            val draftFile = cacheDir.listFiles()!!.single { it.name.startsWith("drafts_") }
            val validDraftBytes = draftFile.readBytes()

            // Simulate transient read/decrypt failure by replacing bytes temporarily.
            val unreadableBytes = ByteArray(32) { 0x3C }
            draftFile.writeBytes(unreadableBytes)
            assertTrue(cache.loadDraftsStrict(origin, userId) is DraftsLoadResult.Unreadable)

            var overwriteBlocked = false
            try {
                cache.saveDrafts(
                    origin,
                    userId,
                    mapOf(draftKey to PageDraft("New draft", NoteDocument.fromPlainText("Should not overwrite"), 1L, 2L)),
                )
            } catch (_: IllegalStateException) {
                overwriteBlocked = true
            }
            assertTrue("saveDrafts must refuse to overwrite an unreadable draft file", overwriteBlocked)
            assertTrue(
                "Existing unreadable draft file bytes must remain untouched on disk",
                draftFile.readBytes().contentEquals(unreadableBytes),
            )

            // Once the transient failure clears and loadDraftsStrict succeeds, original drafts load
            // and subsequent saves work again.
            draftFile.writeBytes(validDraftBytes)
            val recoveredDrafts = cache.loadDraftsStrict(origin, userId)
            assertTrue(recoveredDrafts is DraftsLoadResult.Loaded)
            assertEquals("Persisted draft", (recoveredDrafts as DraftsLoadResult.Loaded).drafts[draftKey]?.title)
            cache.saveDrafts(
                origin,
                userId,
                mapOf(draftKey to PageDraft("Updated after recovery", NoteDocument.fromPlainText("OK"), 1L, 3L)),
            )
            assertEquals("Updated after recovery", cache.loadDrafts(origin, userId)[draftKey]?.title)
        } finally {
            root.deleteRecursively()
        }
    }
}
