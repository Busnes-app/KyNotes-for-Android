package org.kysecurity.notes.storage

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import org.kysecurity.notes.core.ContainerTrustFloor
import org.kysecurity.notes.core.NotePage
import org.kysecurity.notes.core.NotebookSnapshot
import org.kysecurity.notes.core.NotebookSummary
import org.kysecurity.notes.core.ObjectPayload
import org.kysecurity.notes.core.PayloadCodec
import org.kysecurity.notes.core.PendingEdit
import org.kysecurity.notes.core.Section
import org.kysecurity.notes.core.SectionGroup
import org.kysecurity.notes.core.TrustState
import java.io.File
import java.nio.charset.StandardCharsets

data class CachedWorkspace(
    val snapshots: List<NotebookSnapshot>,
    val trust: TrustState,
    val pendingEdits: List<PendingEdit>,
)

/**
 * Offline notebook cache sealed at rest under a dedicated Android Keystore AES-256-GCM key
 * (StrongBox when available), AAD-bound to [userId]. Plaintext notes never touch disk.
 */
class EncryptedNoteCache(context: Context) {
    private val file = File(context.filesDir, "kynotes_cache.sealed")
    private val cipher = KeystoreCipher(KEY_ALIAS)

    @Synchronized
    fun load(userId: String): CachedWorkspace? {
        if (!file.exists()) return null
        return try {
            val raw = cipher.open(file.readBytes(), aadFor(userId))
            val json = try {
                JSONObject(String(raw, StandardCharsets.UTF_8))
            } finally {
                raw.fill(0)
            }
            if (json.optString("userId") != userId) return null
            val snapshots = parseSnapshots(json.optJSONArray("snapshots") ?: JSONArray())
            val trust = parseTrust(json.optJSONObject("trust") ?: JSONObject(), userId)
            val pending = parsePending(json.optJSONArray("pendingEdits") ?: JSONArray())
            CachedWorkspace(snapshots = snapshots, trust = trust, pendingEdits = pending)
        } catch (_: Exception) {
            null
        }
    }

    @Synchronized
    fun save(userId: String, workspace: CachedWorkspace) {
        val json = JSONObject()
            .put("userId", userId)
            .put("snapshots", serializeSnapshots(workspace.snapshots))
            .put("trust", serializeTrust(workspace.trust))
            .put("pendingEdits", serializePending(workspace.pendingEdits))
            .toString()
        val plaintext = json.toByteArray(StandardCharsets.UTF_8)
        try {
            val sealed = cipher.seal(plaintext, aadFor(userId))
            val tmp = File(file.parentFile, "${file.name}.tmp")
            tmp.writeBytes(sealed)
            if (!tmp.renameTo(file)) {
                file.writeBytes(sealed)
                tmp.delete()
            }
        } finally {
            plaintext.fill(0)
        }
    }

    @Synchronized
    fun clear() {
        if (file.exists()) file.delete()
    }

    private fun aadFor(userId: String): ByteArray =
        "org.kysecurity.notes/cache/v1/$userId".toByteArray(StandardCharsets.UTF_8)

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
                                put(
                                    JSONObject()
                                        .put("id", p.id)
                                        .put("title", p.title)
                                        .put("body", p.body)
                                        .put("section", p.section ?: "")
                                        .put("order", p.order ?: "")
                                        .put("level", p.level)
                                        .put("version", p.version)
                                        .put("savedAt", p.savedAt),
                                )
                            }
                        },
                    )
                    .put("unreadableCount", snap.unreadableCount),
            )
        }
    }

    private fun parseSnapshots(arr: JSONArray): List<NotebookSnapshot> = (0 until arr.length()).map { i ->
        val obj = arr.getJSONObject(i)
        val nb = obj.getJSONObject("notebook")
        val groupsArr = obj.optJSONArray("groups") ?: JSONArray()
        val sectionsArr = obj.optJSONArray("sections") ?: JSONArray()
        val pagesArr = obj.optJSONArray("pages") ?: JSONArray()
        NotebookSnapshot(
            notebook = NotebookSummary(
                id = nb.getString("id"),
                kind = nb.optString("kind", "workbook"),
                name = nb.optString("name", "Untitled notebook"),
                keyGeneration = nb.optLong("keyGeneration", 1),
                sharedGeneration = nb.optLong("sharedGeneration", 0),
                metaVersion = nb.optLong("metaVersion", 0),
                changeSeq = nb.optLong("changeSeq", 0),
                migratedV2 = nb.optBoolean("migratedV2", false),
            ),
            groups = (0 until groupsArr.length()).map { gi ->
                val g = groupsArr.getJSONObject(gi)
                SectionGroup(
                    id = g.getString("id"),
                    title = g.optString("title", "Untitled group"),
                    color = g.optString("color", "blue"),
                    order = g.optString("order", "").ifBlank { null },
                    group = g.optString("group", "").ifBlank { null },
                    version = g.optLong("version", 1),
                )
            },
            sections = (0 until sectionsArr.length()).map { si ->
                val s = sectionsArr.getJSONObject(si)
                Section(
                    id = s.getString("id"),
                    title = s.optString("title", "Untitled section"),
                    color = s.optString("color", "blue"),
                    order = s.optString("order", "").ifBlank { null },
                    group = s.optString("group", "").ifBlank { null },
                    version = s.optLong("version", 1),
                )
            },
            pages = (0 until pagesArr.length()).map { pi ->
                val p = pagesArr.getJSONObject(pi)
                NotePage(
                    id = p.getString("id"),
                    title = p.optString("title", ""),
                    body = p.optString("body", ""),
                    section = p.optString("section", "").ifBlank { null },
                    order = p.optString("order", "").ifBlank { null },
                    level = p.optInt("level", 0),
                    version = p.optLong("version", 1),
                    savedAt = p.optString("savedAt", ""),
                    legacy = null,
                )
            },
            unreadableCount = obj.optInt("unreadableCount", 0),
        )
    }

    private fun serializeTrust(trust: TrustState): JSONObject = JSONObject().apply {
        val containers = JSONObject()
        for ((cid, f) in trust.containers) {
            val stewardsArr = JSONArray()
            for (uid in f.authorizedStewards) stewardsArr.put(uid)
            containers.put(
                cid,
                JSONObject()
                    .put("keyGeneration", f.keyGeneration)
                    .put("sharedGeneration", f.sharedGeneration)
                    .put("migratedV2", f.migratedV2)
                    .put("stewardsEstablished", f.stewardsEstablished)
                    .put("authorizedStewards", stewardsArr),
            )
        }
        val pins = JSONObject()
        for ((uid, pub) in trust.pinnedStewards) pins.put(uid, pub)
        put("containers", containers)
        put("pinnedStewards", pins)
    }

    private fun parseTrust(obj: JSONObject, userId: String): TrustState {
        val containers = LinkedHashMap<String, ContainerTrustFloor>()
        val cObj = obj.optJSONObject("containers")
        if (cObj != null) {
            val keys = cObj.keys()
            while (keys.hasNext()) {
                val cid = keys.next()
                val f = cObj.getJSONObject(cid)
                val keyGen = f.optLong("keyGeneration", 0)
                val established = if (f.has("stewardsEstablished")) {
                    f.optBoolean("stewardsEstablished", true)
                } else {
                    // Fail closed when upgrading cached containers created before steward tracking.
                    keyGen > 0L
                }
                val stewards = LinkedHashSet<String>()
                val arr = f.optJSONArray("authorizedStewards")
                if (arr != null) {
                    for (i in 0 until arr.length()) {
                        val s = arr.optString(i, "")
                        if (s.isNotBlank()) stewards.add(s)
                    }
                }
                if (established && stewards.isEmpty() && userId.isNotBlank()) {
                    stewards.add(userId)
                }
                containers[cid] = ContainerTrustFloor(
                    keyGeneration = keyGen,
                    sharedGeneration = f.optLong("sharedGeneration", 0),
                    migratedV2 = f.optBoolean("migratedV2", false),
                    stewardsEstablished = established,
                    authorizedStewards = stewards.toSet(),
                )
            }
        }
        val pins = LinkedHashMap<String, String>()
        val pObj = obj.optJSONObject("pinnedStewards")
        if (pObj != null) {
            val keys = pObj.keys()
            while (keys.hasNext()) {
                val uid = keys.next()
                pins[uid] = pObj.optString(uid, "")
            }
        }
        return TrustState(containers = containers, pinnedStewards = pins)
    }

    private fun serializePending(edits: List<PendingEdit>): JSONArray = JSONArray().apply {
        for (e in edits) {
            put(
                JSONObject()
                    .put("containerId", e.containerId)
                    .put("objectId", e.objectId)
                    .put("payload", PayloadCodec.serialize(e.payload))
                    .put("baseVersion", e.baseVersion)
                    .put("idempotencyKey", e.idempotencyKey),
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
        )
    }

    companion object {
        private const val KEY_ALIAS = "org.kysecurity.notes.cache.v1"
    }
}
