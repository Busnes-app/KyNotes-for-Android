package org.kysecurity.notes.storage

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import org.kysecurity.notes.core.DraftKey
import org.kysecurity.notes.core.NoteDocument
import org.kysecurity.notes.core.NotePage
import org.kysecurity.notes.core.NotebookSnapshot
import org.kysecurity.notes.core.NotebookSummary
import org.kysecurity.notes.core.ObjectPayload
import org.kysecurity.notes.core.PageDraft
import org.kysecurity.notes.core.PayloadCodec
import org.kysecurity.notes.core.PendingCopyUpload
import org.kysecurity.notes.core.PendingEdit
import org.kysecurity.notes.core.RejectedEdit
import org.kysecurity.notes.core.Section
import org.kysecurity.notes.core.SectionGroup
import org.kysecurity.notes.core.TrustState
import org.kysecurity.notes.core.TrustStateCodec
import org.kysecurity.notes.core.deleteFully
import java.io.File
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest

data class CachedWorkspace(
    val snapshots: List<NotebookSnapshot>,
    val trust: TrustState,
    val pendingEdits: List<PendingEdit>,
    val rejectedEdits: List<RejectedEdit> = emptyList(),
    val pendingConflictResolutions: List<String> = emptyList(),
    val pendingCopyUploads: List<PendingCopyUpload> = emptyList(),
)

sealed interface CacheLoadResult {
    data object Absent : CacheLoadResult
    data class Loaded(val workspace: CachedWorkspace) : CacheLoadResult
    data class Unreadable(val cause: Exception) : CacheLoadResult
}

sealed interface DraftsLoadResult {
    data object Absent : DraftsLoadResult
    data class Loaded(val drafts: Map<DraftKey, PageDraft>) : DraftsLoadResult
    data class Unreadable(val cause: Exception) : DraftsLoadResult
}

/**
 * Offline notebook cache sealed at rest under a dedicated Android Keystore AES-256-GCM key
 * (StrongBox when available), AAD- and path-bound to `(origin, userId)`. Plaintext notes never
 * touch disk.
 */
class EncryptedNoteCache internal constructor(
    internal val dir: File,
    private val legacyFile: File?,
    private val sealBytes: (ByteArray, ByteArray) -> ByteArray,
    private val openBytes: (ByteArray, ByteArray) -> ByteArray,
    private val replaceFile: (File, File) -> Unit = ::atomicReplaceFile,
) {
    private val unreadableDraftScopes = HashSet<Pair<String, String>>()

    private constructor(dir: File, legacyFile: File?, cipher: KeystoreCipher) : this(
        dir = dir,
        legacyFile = legacyFile,
        sealBytes = cipher::seal,
        openBytes = cipher::open,
    )

    constructor(context: Context) : this(
        dir = File(context.filesDir, "kynotes_cache").apply { mkdirs() },
        legacyFile = File(context.filesDir, "kynotes_cache.sealed"),
        cipher = KeystoreCipher(KEY_ALIAS),
    )

    @Synchronized
    fun load(origin: String, userId: String): CachedWorkspace? =
        (loadStrict(origin, userId) as? CacheLoadResult.Loaded)?.workspace

    /**
     * Loads the sealed workspace cache while distinguishing an absent cache file from an existing
     * file that failed decryption, authentication, or outer JSON decoding. Individual malformed
     * snapshot entries are skipped so valid queued offline edits and recovery records remain
     * recoverable instead of being lost.
     */
    @Synchronized
    fun loadStrict(origin: String, userId: String): CacheLoadResult {
        val normOrigin = normalizeOrigin(origin)
        if (normOrigin.isEmpty() || userId.isBlank()) return CacheLoadResult.Absent
        val file = fileFor(normOrigin, userId)
        if (!file.exists()) return CacheLoadResult.Absent
        return try {
            val raw = openBytes(file.readBytes(), aadFor(normOrigin, userId))
            val json = try {
                JSONObject(String(raw, StandardCharsets.UTF_8))
            } finally {
                raw.fill(0)
            }
            if (json.optString("origin") != normOrigin || json.optString("userId") != userId) {
                return CacheLoadResult.Unreadable(
                    IllegalStateException("Cached workspace origin/user scope mismatch"),
                )
            }
            val snapshots = parseSnapshots(json.optJSONArray("snapshots") ?: JSONArray())
            val trust = runCatching {
                parseTrust(json.optJSONObject("trust") ?: JSONObject(), userId)
            }.getOrDefault(TrustState())
            val pending = parsePending(json.optJSONArray("pendingEdits") ?: JSONArray())
            val rejected = parseRejected(json.optJSONArray("rejectedEdits") ?: JSONArray())
            val pendingResolutionsArr = json.optJSONArray("pendingConflictResolutions") ?: JSONArray()
            val pendingResolutions = (0 until pendingResolutionsArr.length())
                .mapNotNull { i -> pendingResolutionsArr.optString(i, "").ifBlank { null } }
            val pendingCopyUploads = parsePendingCopyUploads(json.optJSONArray("pendingCopyUploads") ?: JSONArray())
            CacheLoadResult.Loaded(
                CachedWorkspace(
                    snapshots = snapshots,
                    trust = trust,
                    pendingEdits = pending,
                    rejectedEdits = rejected,
                    pendingConflictResolutions = pendingResolutions,
                    pendingCopyUploads = pendingCopyUploads,
                ),
            )
        } catch (e: Exception) {
            CacheLoadResult.Unreadable(e)
        }
    }

    @Synchronized
    fun save(origin: String, userId: String, workspace: CachedWorkspace) {
        val normOrigin = normalizeOrigin(origin)
        if (normOrigin.isEmpty() || userId.isBlank()) return
        if (!dir.exists()) dir.mkdirs()
        val json = JSONObject()
            .put("origin", normOrigin)
            .put("userId", userId)
            .put("snapshots", serializeSnapshots(workspace.snapshots))
            .put("trust", serializeTrust(workspace.trust))
            .put("pendingEdits", serializePending(workspace.pendingEdits))
            .put("rejectedEdits", serializeRejected(workspace.rejectedEdits))
            .put("pendingConflictResolutions", JSONArray().apply { workspace.pendingConflictResolutions.forEach { put(it) } })
            .put("pendingCopyUploads", serializePendingCopyUploads(workspace.pendingCopyUploads))
            .toString()
        val plaintext = json.toByteArray(StandardCharsets.UTF_8)
        try {
            val sealed = sealBytes(plaintext, aadFor(normOrigin, userId))
            writeAtomically(fileFor(normOrigin, userId), sealed)
        } finally {
            plaintext.fill(0)
        }
    }

    @Synchronized
    fun loadDrafts(origin: String, userId: String): Map<DraftKey, PageDraft> =
        (loadDraftsStrict(origin, userId) as? DraftsLoadResult.Loaded)?.drafts.orEmpty()

    /**
     * Loads persisted unsaved drafts while distinguishing an absent draft file from an existing
     * file that failed decryption, authentication, or JSON decoding. When unreadable, the scope
     * is marked so subsequent [saveDrafts] calls refuse to overwrite the existing file until
     * drafts are successfully read or explicitly cleared.
     */
    @Synchronized
    fun loadDraftsStrict(origin: String, userId: String): DraftsLoadResult {
        val normOrigin = normalizeOrigin(origin)
        if (normOrigin.isEmpty() || userId.isBlank()) return DraftsLoadResult.Absent
        val scope = normOrigin to userId
        val file = draftsFileFor(normOrigin, userId)
        if (!file.exists()) {
            unreadableDraftScopes.remove(scope)
            return DraftsLoadResult.Absent
        }
        return try {
            val raw = openBytes(file.readBytes(), draftsAadFor(normOrigin, userId))
            val json = try {
                JSONObject(String(raw, StandardCharsets.UTF_8))
            } finally {
                raw.fill(0)
            }
            if (json.optString("origin") != normOrigin || json.optString("userId") != userId) {
                unreadableDraftScopes.add(scope)
                return DraftsLoadResult.Unreadable(
                    IllegalStateException("Stored drafts origin/user scope mismatch"),
                )
            }
            val arr = json.optJSONArray("drafts") ?: JSONArray()
            val out = LinkedHashMap<DraftKey, PageDraft>()
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                val containerId = obj.optString("containerId", "")
                val pageId = obj.optString("pageId", "")
                if (containerId.isBlank() || pageId.isBlank()) continue
                out[DraftKey(containerId, pageId)] = PageDraft(
                    title = obj.optString("title", ""),
                    document = NoteDocument.parse(obj.optString("body", "")),
                    baseVersion = obj.optLong("baseVersion", 0L),
                    revision = obj.optLong("revision", 0L),
                )
            }
            unreadableDraftScopes.remove(scope)
            DraftsLoadResult.Loaded(out)
        } catch (e: Exception) {
            unreadableDraftScopes.add(scope)
            DraftsLoadResult.Unreadable(e)
        }
    }

    @Synchronized
    fun saveDrafts(origin: String, userId: String, drafts: Map<DraftKey, PageDraft>) {
        val normOrigin = normalizeOrigin(origin)
        if (normOrigin.isEmpty() || userId.isBlank()) return
        val scope = normOrigin to userId
        if (scope in unreadableDraftScopes) {
            throw IllegalStateException(
                "Existing draft file could not be read; refusing to overwrite saved drafts",
            )
        }
        val target = draftsFileFor(normOrigin, userId)
        if (drafts.isEmpty()) {
            if (target.exists()) target.delete()
            return
        }
        if (!dir.exists()) dir.mkdirs()
        val arr = JSONArray().apply {
            for ((key, draft) in drafts) {
                put(
                    JSONObject()
                        .put("containerId", key.containerId)
                        .put("pageId", key.pageId)
                        .put("title", draft.title)
                        .put("body", draft.document.toWireJson())
                        .put("baseVersion", draft.baseVersion)
                        .put("revision", draft.revision),
                )
            }
        }
        val json = JSONObject()
            .put("origin", normOrigin)
            .put("userId", userId)
            .put("drafts", arr)
            .toString()
        val plaintext = json.toByteArray(StandardCharsets.UTF_8)
        try {
            val sealed = sealBytes(plaintext, draftsAadFor(normOrigin, userId))
            writeAtomically(target, sealed)
        } finally {
            plaintext.fill(0)
        }
    }

    private fun writeAtomically(target: File, bytes: ByteArray) {
        val tmp = File(dir, "${target.name}.tmp")
        var replaced = false
        try {
            FileOutputStream(tmp).use { out ->
                out.write(bytes)
                out.flush()
                out.fd.sync()
            }
            replaceFile(tmp, target)
            replaced = true
        } finally {
            if (!replaced && tmp.exists()) {
                tmp.delete()
            }
        }
    }

    /** Deletes one account's cache and drafts, and the pre-account legacy file. False if any is left. */
    @Synchronized
    fun clear(origin: String, userId: String): Boolean {
        val normOrigin = normalizeOrigin(origin)
        val files = listOf(fileFor(normOrigin, userId), draftsFileFor(normOrigin, userId))
            .flatMap { listOf(it, File(dir, "${it.name}.tmp")) } + listOfNotNull(legacyFile)
        unreadableDraftScopes.remove(normOrigin to userId)
        return files.map(::deleteFully).all { it }
    }

    /** Deletes every account's cache and drafts. False if any is left. */
    @Synchronized
    fun clearAll(): Boolean {
        unreadableDraftScopes.clear()
        return (dir.listFiles().orEmpty().toList() + listOfNotNull(legacyFile)).map(::deleteFully).all { it }
    }

    private fun normalizeOrigin(origin: String): String = origin.trim().trimEnd('/').lowercase()

    private fun scopeHash(normOrigin: String, userId: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("$normOrigin\u0000$userId".toByteArray(StandardCharsets.UTF_8))
        val hex = StringBuilder(digest.size * 2)
        for (b in digest) {
            hex.append(Character.forDigit((b.toInt() ushr 4) and 0xF, 16))
            hex.append(Character.forDigit(b.toInt() and 0xF, 16))
        }
        return hex.toString()
    }

    private fun fileFor(normOrigin: String, userId: String): File =
        File(dir, "cache_${scopeHash(normOrigin, userId)}.sealed")

    private fun draftsFileFor(normOrigin: String, userId: String): File =
        File(dir, "${DRAFTS_FILE_PREFIX}${scopeHash(normOrigin, userId)}.sealed")

    private fun aadFor(normOrigin: String, userId: String): ByteArray =
        "org.kysecurity.notes/cache/v2/$normOrigin\u0000$userId".toByteArray(StandardCharsets.UTF_8)

    private fun draftsAadFor(normOrigin: String, userId: String): ByteArray =
        "org.kysecurity.notes/drafts/v2/$normOrigin\u0000$userId".toByteArray(StandardCharsets.UTF_8)

    private fun serializeSnapshots(list: List<NotebookSnapshot>): JSONArray = JSONArray().apply {
        for (snap in list) {
            put(
                JSONObject()
                    .put(
                        "notebook",
                        JSONObject()
                            .put("id", snap.notebook.id)
                            .put("kind", snap.notebook.kind)
                            .put("name", snap.notebook.name)
                            .put("keyGeneration", snap.notebook.keyGeneration)
                            .put("sharedGeneration", snap.notebook.sharedGeneration)
                            .put("metaVersion", snap.notebook.metaVersion)
                            .put("changeSeq", snap.notebook.changeSeq)
                            .put("migratedV2", snap.notebook.migratedV2),
                    )
                    .put(
                        "groups",
                        JSONArray().apply {
                            for (g in snap.groups) {
                                put(
                                    JSONObject()
                                        .put("id", g.id)
                                        .put("title", g.title)
                                        .put("color", g.color)
                                        .put("order", g.order ?: "")
                                        .put("group", g.group ?: "")
                                        .put("version", g.version),
                                )
                            }
                        },
                    )
                    .put(
                        "sections",
                        JSONArray().apply {
                            for (s in snap.sections) {
                                put(
                                    JSONObject()
                                        .put("id", s.id)
                                        .put("title", s.title)
                                        .put("color", s.color)
                                        .put("order", s.order ?: "")
                                        .put("group", s.group ?: "")
                                        .put("version", s.version),
                                )
                            }
                        },
                    )
                    .put(
                        "pages",
                        JSONArray().apply {
                            for (p in snap.pages) {
                                val pageObj = JSONObject()
                                    .put("id", p.id)
                                    .put("title", p.title)
                                    .put("body", p.body)
                                    .put("section", p.section ?: "")
                                    .put("order", p.order ?: "")
                                    .put("level", p.level)
                                    .put("version", p.version)
                                    .put("savedAt", p.savedAt)
                                if (!p.legacy.isNullOrEmpty()) {
                                    val legacyObj = JSONObject()
                                    for ((k, v) in p.legacy) legacyObj.put(k, v)
                                    pageObj.put("legacy", legacyObj)
                                }
                                put(pageObj)
                            }
                        },
                    )
                    .put("unreadableCount", snap.unreadableCount),
            )
        }
    }

    private fun parseSnapshots(arr: JSONArray): List<NotebookSnapshot> = (0 until arr.length()).mapNotNull { i ->
        runCatching {
            val obj = arr.optJSONObject(i) ?: return@mapNotNull null
            val nb = obj.optJSONObject("notebook") ?: return@mapNotNull null
            val nbId = nb.optString("id", "").ifBlank { return@mapNotNull null }
            val groupsArr = obj.optJSONArray("groups") ?: JSONArray()
            val sectionsArr = obj.optJSONArray("sections") ?: JSONArray()
            val pagesArr = obj.optJSONArray("pages") ?: JSONArray()
            NotebookSnapshot(
                notebook = NotebookSummary(
                    id = nbId,
                    kind = nb.optString("kind", "workbook"),
                    name = nb.optString("name", "Untitled notebook"),
                    keyGeneration = nb.optLong("keyGeneration", 1),
                    sharedGeneration = nb.optLong("sharedGeneration", 0),
                    metaVersion = nb.optLong("metaVersion", 0),
                    changeSeq = nb.optLong("changeSeq", 0),
                    migratedV2 = nb.optBoolean("migratedV2", false),
                ),
                groups = (0 until groupsArr.length()).mapNotNull { gi ->
                    val g = groupsArr.optJSONObject(gi) ?: return@mapNotNull null
                    val gId = g.optString("id", "").ifBlank { return@mapNotNull null }
                    SectionGroup(
                        id = gId,
                        title = g.optString("title", "Untitled group"),
                        color = g.optString("color", "blue"),
                        order = g.optString("order", "").ifBlank { null },
                        group = g.optString("group", "").ifBlank { null },
                        version = g.optLong("version", 1),
                    )
                },
                sections = (0 until sectionsArr.length()).mapNotNull { si ->
                    val s = sectionsArr.optJSONObject(si) ?: return@mapNotNull null
                    val sId = s.optString("id", "").ifBlank { return@mapNotNull null }
                    Section(
                        id = sId,
                        title = s.optString("title", "Untitled section"),
                        color = s.optString("color", "blue"),
                        order = s.optString("order", "").ifBlank { null },
                        group = s.optString("group", "").ifBlank { null },
                        version = s.optLong("version", 1),
                    )
                },
                pages = (0 until pagesArr.length()).mapNotNull { pi ->
                    val p = pagesArr.optJSONObject(pi) ?: return@mapNotNull null
                    val pId = p.optString("id", "").ifBlank { return@mapNotNull null }
                    val legacyObj = p.optJSONObject("legacy")
                    val legacyMap = if (legacyObj != null && legacyObj.length() > 0) {
                        LinkedHashMap<String, String>().apply {
                            val keys = legacyObj.keys()
                            while (keys.hasNext()) {
                                val k = keys.next()
                                val v = legacyObj.optString(k, "")
                                if (v.isNotEmpty()) put(k, v)
                            }
                        }.takeIf { it.isNotEmpty() }
                    } else {
                        null
                    }
                    NotePage(
                        id = pId,
                        title = p.optString("title", ""),
                        body = p.optString("body", ""),
                        section = p.optString("section", "").ifBlank { null },
                        order = p.optString("order", "").ifBlank { null },
                        level = p.optInt("level", 0),
                        version = p.optLong("version", 1),
                        savedAt = p.optString("savedAt", ""),
                        legacy = legacyMap,
                    )
                },
                unreadableCount = obj.optInt("unreadableCount", 0),
            )
        }.getOrNull()
    }

    private fun serializeTrust(trust: TrustState): JSONObject = JSONObject(TrustStateCodec.serialize(trust))

    private fun parseTrust(obj: JSONObject, userId: String): TrustState = TrustStateCodec.parse(obj.toString(), userId)

    private fun serializePending(edits: List<PendingEdit>): JSONArray = JSONArray().apply {
        for (e in edits) {
            put(
                JSONObject()
                    .put("containerId", e.containerId)
                    .put("objectId", e.objectId)
                    .put("payload", PayloadCodec.serialize(e.payload))
                    .put("baseVersion", e.baseVersion)
                    .put("idempotencyKey", e.idempotencyKey)
                    .put("submittedCopyCreated", e.submittedCopyCreated),
            )
        }
    }

    private fun parsePending(arr: JSONArray): List<PendingEdit> = (0 until arr.length()).mapNotNull { i ->
        val obj = arr.getJSONObject(i)
        val payload = PayloadCodec.parse(obj.optString("payload", "")) as? ObjectPayload.Page ?: return@mapNotNull null
        PendingEdit(
            containerId = obj.getString("containerId"),
            objectId = obj.getString("objectId"),
            payload = payload,
            baseVersion = obj.optLong("baseVersion", 0),
            idempotencyKey = obj.getString("idempotencyKey"),
            submittedCopyCreated = obj.optBoolean("submittedCopyCreated", false),
        )
    }

    private fun serializeRejected(edits: List<RejectedEdit>): JSONArray = JSONArray().apply {
        for (r in edits) {
            put(
                JSONObject()
                    .put("containerId", r.edit.containerId)
                    .put("objectId", r.edit.objectId)
                    .put("payload", PayloadCodec.serialize(r.edit.payload))
                    .put("baseVersion", r.edit.baseVersion)
                    .put("idempotencyKey", r.edit.idempotencyKey)
                    .put("httpStatus", r.httpStatus)
                    .put("reason", r.reason)
                    .put("recoveredPageId", r.recoveredPageId ?: JSONObject.NULL),
            )
        }
    }

    private fun parseRejected(arr: JSONArray): List<RejectedEdit> = (0 until arr.length()).mapNotNull { i ->
        val obj = arr.getJSONObject(i)
        val payload = PayloadCodec.parse(obj.optString("payload", "")) as? ObjectPayload.Page ?: return@mapNotNull null
        RejectedEdit(
            edit = PendingEdit(
                containerId = obj.getString("containerId"),
                objectId = obj.getString("objectId"),
                payload = payload,
                baseVersion = obj.optLong("baseVersion", 0),
                idempotencyKey = obj.getString("idempotencyKey"),
            ),
            httpStatus = obj.optInt("httpStatus", 0),
            reason = obj.optString("reason", ""),
            recoveredPageId = if (obj.isNull("recoveredPageId")) null else obj.optString("recoveredPageId", "").ifBlank { null },
        )
    }

    private fun serializePendingCopyUploads(uploads: List<PendingCopyUpload>): JSONArray = JSONArray().apply {
        for (u in uploads) {
            put(
                JSONObject()
                    .put("recoveryKey", u.recoveryKey)
                    .put("containerId", u.containerId)
                    .put("objectId", u.objectId)
                    .put("idempotencyKey", u.idempotencyKey),
            )
        }
    }

    private fun parsePendingCopyUploads(arr: JSONArray): List<PendingCopyUpload> = (0 until arr.length()).mapNotNull { i ->
        val obj = arr.optJSONObject(i) ?: return@mapNotNull null
        val recoveryKey = obj.optString("recoveryKey", "")
        val containerId = obj.optString("containerId", "")
        val objectId = obj.optString("objectId", "")
        val idempotencyKey = obj.optString("idempotencyKey", "")
        if (recoveryKey.isBlank() || containerId.isBlank() || objectId.isBlank() || idempotencyKey.isBlank()) {
            return@mapNotNull null
        }
        PendingCopyUpload(
            recoveryKey = recoveryKey,
            containerId = containerId,
            objectId = objectId,
            idempotencyKey = idempotencyKey,
        )
    }

    companion object {
        private const val KEY_ALIAS = "org.kysecurity.notes.cache.v1"
        private const val DRAFTS_FILE_PREFIX = "drafts_"

        internal fun atomicReplaceFile(source: File, target: File) {
            try {
                Files.move(
                    source.toPath(),
                    target.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE,
                )
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(
                    source.toPath(),
                    target.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                )
            }
        }
    }
}
