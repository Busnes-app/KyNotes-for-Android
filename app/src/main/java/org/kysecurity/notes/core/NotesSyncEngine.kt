package org.kysecurity.notes.core

import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.SecureRandom
import java.util.Base64
import java.util.UUID

data class ContainerTrustFloor(
    val keyGeneration: Long = 0,
    val sharedGeneration: Long = 0,
    val migratedV2: Boolean = false,
    val stewardsEstablished: Boolean = false,
    val authorizedStewards: Set<String> = emptySet(),
    /** The newest key this phone had opened when the server first named a higher one. Nothing is written with it or an older one again. */
    val retired: Long = 0,
    /** Key number to the SHA-256 of the key accepted for it. Never replaced: another key for the same number is refused, also after a restart. */
    val digests: Map<Long, String> = emptyMap(),
    /**
     * False for a record of an app version that stored the number the server named, opened or not. It counts
     * only up to the newest key this phone opens at the next chance, and nothing is written before that. If that
     * key is older than the number, it only reads.
     */
    val proven: Boolean = true,
    /** userId → key of an owner or administrator who sealed a key for this phone but isn't one of [authorizedStewards]. Trusted only once the user says so. */
    val newStewards: Map<String, String> = emptyMap(),
)

data class TrustState(
    val containers: MutableMap<String, ContainerTrustFloor> = LinkedHashMap(),
    val pinnedStewards: MutableMap<String, String> = LinkedHashMap(),
    /** userId → the pinned key the user marked verified after comparing safety numbers. */
    val verifiedStewards: MutableMap<String, String> = LinkedHashMap(),
    /** userId → a valid key the server showed that differs from the pin; never trusted until confirmed. */
    val keyChanges: MutableMap<String, String> = LinkedHashMap(),
)

/**
 * Pure-Kotlin JSON codec for [TrustState], persisted independently of disposable note caches
 * so generation floors, steward identity pins, and container steward approvals survive sign-out.
 */
object TrustStateCodec {
    fun serialize(trust: TrustState): String {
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
                    .put("authorizedStewards", stewardsArr)
                    .put("retired", f.retired)
                    .put("newStewards", JSONObject(f.newStewards))
                    // Its absence marks a record from before (see proven).
                    .apply { if (f.proven) put("digests", JSONObject(f.digests.mapKeys { it.key.toString() })) },
            )
        }
        val pins = JSONObject()
        for ((uid, pub) in trust.pinnedStewards) pins.put(uid, pub)
        return JSONObject()
            .put("containers", containers)
            .put("pinnedStewards", pins)
            .put("verifiedStewards", JSONObject(trust.verifiedStewards.toMap()))
            .put("keyChanges", JSONObject(trust.keyChanges.toMap()))
            .toString()
    }

    fun parse(rawJson: String, userId: String): TrustState {
        val obj = JSONObject(rawJson)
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
                    // Fail closed when upgrading records created before steward tracking.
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
                    retired = f.optLong("retired", 0),
                    digests = f.optJSONObject("digests")?.let { d -> d.keys().asSequence().associate { it.toLong() to d.getString(it) } }.orEmpty(),
                    proven = f.has("digests") || keyGen == 0L,
                    newStewards = f.optJSONObject("newStewards")?.let { n -> n.keys().asSequence().associateWith { n.optString(it, "") } }.orEmpty(),
                )
            }
        }
        fun stringMap(name: String): LinkedHashMap<String, String> {
            val out = LinkedHashMap<String, String>()
            val o = obj.optJSONObject(name) ?: return out
            for (uid in o.keys()) out[uid] = o.optString(uid, "")
            return out
        }
        val pins = stringMap("pinnedStewards")
        // A verified mark counts only for the exact key still pinned.
        val verified = stringMap("verifiedStewards").filter { (uid, key) -> pins[uid] == key }
        return TrustState(
            containers = containers,
            pinnedStewards = pins,
            verifiedStewards = LinkedHashMap(verified),
            keyChanges = stringMap("keyChanges"),
        )
    }
}

data class PendingEdit(
    val containerId: String,
    val objectId: String,
    val payload: ObjectPayload,
    val baseVersion: Long,
    val idempotencyKey: String,
    val submittedCopyCreated: Boolean = false,
)

data class RejectedEdit(
    val edit: PendingEdit,
    val httpStatus: Int,
    val reason: String,
    val recoveredPageId: String? = null,
)

data class PendingCopyUpload(
    val recoveryKey: String,
    val containerId: String,
    val objectId: String,
    val idempotencyKey: String,
)

sealed interface PageSaveOutcome {
    data class Saved(val page: NotePage) : PageSaveOutcome
    data class RecoveredConflict(val serverPage: NotePage, val conflictCopies: List<NotePage>) : PageSaveOutcome
    /** Queued to be tried again. [reason] is set if the server answered and can't take it now. */
    data class QueuedOffline(val edit: PendingEdit, val reason: String? = null) : PageSaveOutcome
}

/**
 * Pure-JVM end-to-end encrypted notebook sync engine matching `kynotes-server`'s web client
 * and `cmd/kynotes-mcp/notebook.go`.
 *
 * Manages keyrings (with steward/self HybridSig verification and rollback floors), notebook
 * creation, incremental change sync, v2 content sealing, conflict copy recovery, and offline
 * edit queueing.
 */
class NotesSyncEngine(
    private val client: NotesClient,
    private val userId: String,
    private val identityDeviceId: String,
    private val orgId: String,
    private val identity: IdentityKeyPair,
    val trust: TrustState = TrustState(),
    private val random: SecureRandom = SecureRandom(),
    /** Puts [trust] on the disk, or throws. Nothing is written with a key before what decided about it is stored. */
    private val saveTrust: (TrustState) -> Unit = {},
    private val clockMs: () -> Long = { System.nanoTime() / 1_000_000 },
) : AutoCloseable {
    private val keyrings = LinkedHashMap<String, Map<Long, ByteArray>>()

    /** What was trusted before this action: nobody met during it opens history. An engine lives for one action. */
    private val floorsBefore = trust.containers.toMap()
    private val pinsBefore = trust.pinnedStewards.toMap()
    private class Reported(val generation: Long, val shared: Long)
    /** What the server last said about each notebook's key. Only makes writing wait; never stored, never a floor. */
    private val reported = LinkedHashMap<String, Reported>()
    private var listedAtMs: Long? = null
    private var storedTrust = TrustStateCodec.serialize(trust)
    private val pendingEdits = mutableListOf<PendingEdit>()
    private val rejectedEdits = mutableListOf<RejectedEdit>()
    private val pendingConflictResolutions = LinkedHashSet<String>()
    private val pendingCopyUploads = LinkedHashMap<String, PendingCopyUpload>()

    override fun close() {
        for (ring in keyrings.values) {
            for (key in ring.values) {
                key.fill(0)
            }
        }
        keyrings.clear()
    }

    fun pendingEditsSnapshot(): List<PendingEdit> = pendingEdits.toList()

    fun loadPendingEdits(edits: List<PendingEdit>) {
        pendingEdits.clear()
        pendingEdits.addAll(edits)
    }

    fun rejectedEditsSnapshot(): List<RejectedEdit> = rejectedEdits.toList()

    fun loadRejectedEdits(edits: List<RejectedEdit>) {
        rejectedEdits.clear()
        rejectedEdits.addAll(edits)
    }

    fun pendingConflictResolutionsSnapshot(): List<String> = pendingConflictResolutions.toList()

    fun loadPendingConflictResolutions(conflictIds: List<String>) {
        pendingConflictResolutions.clear()
        pendingConflictResolutions.addAll(conflictIds.filter { it.isNotBlank() })
    }

    fun pendingCopyUploadsSnapshot(): List<PendingCopyUpload> = pendingCopyUploads.values.toList()

    fun loadPendingCopyUploads(uploads: List<PendingCopyUpload>) {
        pendingCopyUploads.clear()
        for (u in uploads) {
            if (u.recoveryKey.isNotBlank() && Ids.isValid("obj", u.objectId) && u.idempotencyKey.isNotBlank()) {
                pendingCopyUploads[u.recoveryKey] = u
            }
        }
    }

    fun dismissRejectedEdit(objectId: String) {
        rejectedEdits.removeAll { it.edit.objectId == objectId }
    }

    fun dismissRejectedEdit(containerId: String, objectId: String) {
        rejectedEdits.removeAll { it.edit.containerId == containerId && it.edit.objectId == objectId }
    }

    fun discardPendingEdits(objectId: String) {
        pendingEdits.removeAll { it.objectId == objectId }
    }

    fun discardPendingEdits(containerId: String, objectId: String) {
        pendingEdits.removeAll { it.containerId == containerId && it.objectId == objectId }
    }

    /**
     * [onRefused] decides what to show of a notebook whose answer can't be accepted, so the others still sync.
     * Without it the first such notebook ends the sync. A failed request always does. [known] is what the phone
     * already shows.
     */
    fun syncAll(
        creds: SessionCredentials,
        known: List<NotebookSnapshot> = emptyList(),
        onRefused: ((containerId: String, cause: Exception) -> NotebookSnapshot?)? = null,
    ): List<NotebookSnapshot> {
        val containers = listed(creds)
        val synced = containers.mapNotNull { c ->
            try {
                syncContainer(creds, c, known.firstOrNull { it.notebook.id == c.id })
            } catch (e: Exception) {
                if (onRefused == null || e is IOException) throw e
                onRefused(c.id, e)
            }
        }
        return overlayPendingEdits(synced)
    }

    fun overlayPendingEdits(snapshots: List<NotebookSnapshot>): List<NotebookSnapshot> =
        applyOfflineOverlays(snapshots, pendingEdits, rejectedEdits)

    fun createNotebook(creds: SessionCredentials, name: String): NotebookSnapshot {
        val cleanName = name.trim().ifBlank { "Untitled notebook" }
        val created = client.createContainer(creds, "workbook")
        // Must be new to this phone: nothing known about another notebook is replaced or removed below.
        if (!Ids.isValid("cnt", created.id) || created.id in trust.containers || created.id in reported) {
            throw IOException("The server did not give the new notebook an ID of its own")
        }
        val targetGen = created.keyGeneration + 1L
        val contentKey = ByteArray(32).also { random.nextBytes(it) }
        val env = EnvelopeCrypto.sealPqEnvelope(
            contentKey = contentKey,
            recipientPublicKey = identity.publicKey,
            orgId = orgId,
            containerId = created.id,
            generation = targetGen,
            recipientDeviceId = identityDeviceId,
            senderPrivateKey = identity.privateKey,
            senderDeviceId = identityDeviceId,
        )
        val b64 = Base64.getEncoder()
        val b64Decoder = Base64.getDecoder()
        val actualGen = try {
            client.rotateKeys(
                creds = creds,
                containerId = created.id,
                expectedGeneration = created.keyGeneration,
                envelopes = listOf(
                    EnvelopeUpload(
                        deviceId = identityDeviceId,
                        keyGeneration = targetGen,
                        alg = EnvelopeCrypto.PQ_ENVELOPE_ALG,
                        envelopeB64 = b64.encodeToString(env),
                    ),
                ),
            ).also {
                // The key was sealed for this number and opens under no other.
                if (it != targetGen) throw IOException("The server gave the new notebook another key number")
                // Stored once the server has the key, and before anything is written with it.
                trust.containers[created.id] = ContainerTrustFloor(
                    keyGeneration = targetGen,
                    sharedGeneration = 1L,
                    migratedV2 = true,
                    stewardsEstablished = true,
                    authorizedStewards = setOf(userId),
                    digests = mapOf(targetGen to SharingAndAttachments.sha256Hex(contentKey)),
                )
                storeTrust()
            }
        } catch (e: Exception) {
            trust.containers.remove(created.id)
            // Without a key it would stay an unusable "Untitled notebook".
            if (!removedIfBlank(creds, created)) {
                throw IOException("The notebook could not be set up. An \"Untitled notebook\" may be left; delete it in the browser if it is empty.", e)
            }
            throw e
        }
        keyrings[created.id] = mapOf(actualGen to contentKey)
        reported[created.id] = Reported(actualGen, actualGen)
        val metaJson = JSONObject().put("name", cleanName).put("objects", 2).toString()
        val sealedMeta = NoteCrypto.sealContent(
            contentKey = contentKey,
            containerId = created.id,
            boundId = created.id,
            kind = ContentKind.CONTAINER_META,
            plaintext = metaJson.toByteArray(StandardCharsets.UTF_8),
            random = random,
        )
        val sendName = {
            requireWritable(created.id, actualGen)
            client.patchContainerMeta(
                creds = creds,
                containerId = created.id,
                metaCiphertextB64 = b64.encodeToString(sealedMeta),
                baseVersion = created.metaVersion,
                keyGeneration = actualGen,
            )
        }
        try {
            sendName()
        } catch (e: IOException) {
            // No answer, or none that says what happened: once more, so the notebook isn't left without a name.
            if (e is ApiException && e.fromServer && e.status < 500) throw e
            try {
                sendName()
            } catch (again: ApiException) {
                if (again.code != "version_conflict") throw again
                // Somebody named it: this app with the first try, or another device. The list tells.
                val stored = listed(creds).firstOrNull { it.id == created.id } ?: throw again
                val ours = runCatching { b64Decoder.decode(stored.metaCiphertextB64) }.getOrNull()
                if (ours == null || !ours.contentEquals(sealedMeta)) return syncContainer(creds, stored)
            }
        }
        return NotebookSnapshot(
            notebook = NotebookSummary(
                id = created.id,
                kind = created.kind,
                name = cleanName,
                keyGeneration = actualGen,
                sharedGeneration = actualGen,
                metaVersion = created.metaVersion + 1,
                changeSeq = created.changeSeq,
                migratedV2 = true,
            ),
            groups = emptyList(),
            sections = emptyList(),
            pages = emptyList(),
        )
    }

    /**
     * Deletes the notebook just [created], but only while the server still shows it without a key,
     * a name or content: another device may have filled it since. False if it may be left behind.
     */
    private fun removedIfBlank(creds: SessionCredentials, created: RemoteContainer): Boolean = runCatching {
        val now = listed(creds).firstOrNull { it.id == created.id } ?: return true
        val blank = now.keyGeneration == created.keyGeneration && now.sharedGeneration == created.sharedGeneration &&
            now.metaVersion == created.metaVersion && now.changeSeq == created.changeSeq && now.metaCiphertextB64.isEmpty()
        if (blank) client.deleteContainer(creds, created.id)
        blank
    }.getOrDefault(false)

    private fun requireCreatedVersion(oid: String, saved: SaveObjectResult): Long =
        when (saved) {
            is SaveObjectResult.Saved -> saved.version
            is SaveObjectResult.Conflict -> throw ApiException(
                status = 409,
                code = "conflict",
                message = "Initial upload conflicted on newly created object $oid",
            )
        }

    fun createSection(
        creds: SessionCredentials,
        containerId: String,
        title: String,
        color: String = NoteColors.DEFAULT,
        group: String? = null,
        afterOrder: String? = null,
    ): Section {
        val (key, gen) = writeKey(creds, containerId)
        val oid = client.createObject(creds, containerId, "note")
        val order = OrderKey.between(afterOrder, null)
        val payload = ObjectPayload.SectionItem(
            title = title.trim().ifBlank { "Untitled section" },
            color = color.takeIf { it in NoteColors.VALID } ?: NoteColors.DEFAULT,
            order = order,
            group = group,
        )
        val sealed = NoteCrypto.sealContent(
            contentKey = key,
            containerId = containerId,
            boundId = oid,
            kind = ContentKind.OBJECT,
            plaintext = PayloadCodec.serialize(payload).toByteArray(StandardCharsets.UTF_8),
            random = random,
        )
        requireWritable(containerId, gen)
        val saved = client.saveObject(creds, oid, sealed, 0L, gen, UUID.randomUUID().toString())
        val ver = requireCreatedVersion(oid, saved)
        return Section(id = oid, title = payload.title, color = payload.color, order = order, group = group, version = ver)
    }

    fun createSectionGroup(
        creds: SessionCredentials,
        containerId: String,
        title: String,
        color: String = NoteColors.DEFAULT,
        parentGroup: String? = null,
        afterOrder: String? = null,
    ): SectionGroup {
        val (key, gen) = writeKey(creds, containerId)
        val oid = client.createObject(creds, containerId, "note")
        val order = OrderKey.between(afterOrder, null)
        val payload = ObjectPayload.GroupItem(
            title = title.trim().ifBlank { "Untitled group" },
            color = color.takeIf { it in NoteColors.VALID } ?: NoteColors.DEFAULT,
            order = order,
            group = parentGroup,
        )
        val sealed = NoteCrypto.sealContent(
            contentKey = key,
            containerId = containerId,
            boundId = oid,
            kind = ContentKind.OBJECT,
            plaintext = PayloadCodec.serialize(payload).toByteArray(StandardCharsets.UTF_8),
            random = random,
        )
        requireWritable(containerId, gen)
        val saved = client.saveObject(creds, oid, sealed, 0L, gen, UUID.randomUUID().toString())
        val ver = requireCreatedVersion(oid, saved)
        return SectionGroup(id = oid, title = payload.title, color = payload.color, order = order, group = parentGroup, version = ver)
    }

    fun createPage(
        creds: SessionCredentials,
        containerId: String,
        sectionId: String?,
        title: String,
        document: NoteDocument = NoteDocument.empty(),
        afterOrder: String? = null,
        explicitOrder: String? = null,
        level: Int = 0,
        legacy: Map<String, String>? = emptyMap(),
    ): NotePage {
        val (key, gen) = writeKey(creds, containerId)
        val oid = client.createObject(creds, containerId, "note")
        val order = explicitOrder?.takeIf { OrderKey.isValid(it) } ?: OrderKey.between(afterOrder, null)
        val bodyJson = document.toWireJson()
        val payload = ObjectPayload.Page(
            title = title,
            body = bodyJson,
            section = sectionId?.takeIf { it != NotebookHierarchy.QUICK_NOTES && Ids.isValid("obj", it) },
            order = order,
            level = level.coerceIn(0, 2),
            legacy = legacy ?: emptyMap(),
        )
        val sealed = NoteCrypto.sealContent(
            contentKey = key,
            containerId = containerId,
            boundId = oid,
            kind = ContentKind.OBJECT,
            plaintext = PayloadCodec.serialize(payload).toByteArray(StandardCharsets.UTF_8),
            random = random,
        )
        requireWritable(containerId, gen)
        val saved = client.saveObject(creds, oid, sealed, 0L, gen, UUID.randomUUID().toString())
        val ver = requireCreatedVersion(oid, saved)
        return NotePage(
            id = oid,
            title = payload.title,
            body = payload.body,
            section = payload.section,
            order = payload.order,
            level = payload.level ?: 0,
            version = ver,
            savedAt = "",
            legacy = payload.legacy,
        )
    }

    fun approveSteward(containerId: String, stewardUserId: String, publicKeyBase64: String) {
        require(Ids.isValid("cnt", containerId)) { "Invalid container ID" }
        require(Ids.isValid("usr", stewardUserId)) { "Invalid steward user ID" }
        val pubBytes = Base64.getDecoder().decode(publicKeyBase64)
        IdentityCrypto.validatePublicIdentity(pubBytes)
        val existingPin = trust.pinnedStewards[stewardUserId]
        if (existingPin != null && existingPin != publicKeyBase64) {
            throw GeneralSecurityException("Steward key mismatch for $stewardUserId")
        }
        trust.pinnedStewards[stewardUserId] = publicKeyBase64
        val prev = trust.containers[containerId] ?: ContainerTrustFloor()
        trust.containers[containerId] = prev.copy(
            stewardsEstablished = true,
            authorizedStewards = prev.authorizedStewards + userId + stewardUserId,
            newStewards = prev.newStewards - stewardUserId,
        )
        keyrings.remove(containerId)
    }

    /** Colleague keys for Settings: the safety number and verified mark are for the pinned key only. */
    fun colleagueKeys(): List<ColleagueKey> = ColleagueKey.rows(trust, identity.publicKey)

    /** Marks the pinned key verified, only while the server still shows exactly that key. */
    fun markVerified(creds: SessionCredentials, stewardUserId: String, shownKey: String): Boolean {
        val pinned = trust.pinnedStewards[stewardUserId] ?: return false
        if (pinned != shownKey || stewardUserId in trust.keyChanges) return false
        if (!serverShows(creds, stewardUserId, shownKey)) return false
        trust.verifiedStewards[stewardUserId] = pinned
        return true
    }

    /**
     * Pins the changed key the user confirmed, only while the server still shows exactly that key.
     * The new pin starts unverified: the user compares safety numbers again.
     */
    fun trustNewKey(creds: SessionCredentials, stewardUserId: String, shownKey: String): Boolean {
        if (trust.keyChanges[stewardUserId] != shownKey) return false
        if (!serverShows(creds, stewardUserId, shownKey)) return false
        trust.pinnedStewards[stewardUserId] = shownKey
        trust.keyChanges.remove(stewardUserId)
        trust.verifiedStewards.remove(stewardUserId)
        keyrings.clear()
        return true
    }

    /**
     * Accepts an owner or administrator this phone didn't know when it first opened the notebook, once the user
     * confirmed the key shown and only while the server still shows exactly that key. Counts for every notebook that
     * waits for this person's key.
     */
    fun trustNewSteward(creds: SessionCredentials, stewardUserId: String, shownKey: String): Boolean {
        val waiting = trust.containers.filterValues { it.newStewards[stewardUserId] == shownKey }.keys.toList()
        if (waiting.isEmpty() || stewardUserId in trust.keyChanges) return false
        val pinned = trust.pinnedStewards[stewardUserId]
        if (pinned != null && !validKey(shownKey).contentEquals(validKey(pinned))) return false
        if (!serverShows(creds, stewardUserId, shownKey)) return false
        for (containerId in waiting) approveSteward(containerId, stewardUserId, pinned ?: shownKey)
        return true
    }

    private fun serverShows(creds: SessionCredentials, stewardUserId: String, key: String): Boolean {
        if (stewardUserId == userId) return false
        val fresh = client.userPublicIdentity(creds, stewardUserId) ?: return false
        if (!isOwnOrg(fresh.orgId)) return false
        if (fresh.deviceId.isBlank() || fresh.deviceId == identityDeviceId) return false
        val freshBytes = validKey(fresh.publicKeyBase64) ?: return false
        return freshBytes.contentEquals(validKey(key))
    }

    /** Another organization is refused. An answer may name none: a key envelope opens only for [orgId] anyway. */
    private fun isOwnOrg(shown: String): Boolean = shown.isEmpty() || shown == orgId

    private fun validKey(b64: String): ByteArray? {
        val bytes = runCatching { Base64.getDecoder().decode(b64) }.getOrNull() ?: return null
        return bytes.takeIf { runCatching { IdentityCrypto.validatePublicIdentity(it) }.isSuccess }
    }

    fun savePage(
        creds: SessionCredentials,
        containerId: String,
        page: NotePage,
        nextOrderAfterPage: String? = null,
        idempotencyKey: String = UUID.randomUUID().toString(),
        onConflictCheckpoint: ((List<NotePage>) -> Unit)? = null,
    ): PageSaveOutcome {
        val payload = ObjectPayload.Page(
            title = page.title,
            body = page.body,
            section = page.section?.takeIf { it != NotebookHierarchy.QUICK_NOTES && Ids.isValid("obj", it) },
            order = page.order,
            level = page.level.coerceIn(0, 2),
            legacy = page.legacy,
        )
        val matchingPending = pendingEdits.firstOrNull {
            it.containerId == containerId && it.objectId == page.id && it.payload == payload && it.baseVersion == page.version
        }
        val effectiveIdempotencyKey = matchingPending?.idempotencyKey ?: idempotencyKey
        if (matchingPending?.submittedCopyCreated == true) {
            val recovered = recoverConflicts(
                creds = creds,
                containerId = containerId,
                objectId = page.id,
                nextOrderAfterPage = nextOrderAfterPage,
                submittedConflictId = "",
                submittedPayload = payload,
                skipSubmittedFallback = true,
                onCheckpoint = onConflictCheckpoint,
            )
            pendingEdits.removeAll { it.containerId == containerId && it.objectId == page.id }
            return recovered
        }
        val (key, gen) = try {
            writeKey(creds, containerId)
        } catch (e: ApiException) {
            val refusedForNow = e.verdict == 409 || e.verdict == 413
            if (e.verdict in 500..599 || e.verdict == 429 || refusedForNow) {
                val edit = PendingEdit(containerId, page.id, payload, page.version, effectiveIdempotencyKey)
                queuePending(edit)
                return PageSaveOutcome.QueuedOffline(edit, reason = e.message.takeIf { refusedForNow })
            }
            throw e
        } catch (_: java.io.IOException) {
            val edit = PendingEdit(containerId, page.id, payload, page.version, effectiveIdempotencyKey)
            queuePending(edit)
            return PageSaveOutcome.QueuedOffline(edit)
        }
        val payloadBytes = PayloadCodec.serialize(payload).toByteArray(StandardCharsets.UTF_8)
        fun sendSave(contentKey: ByteArray, keyGen: Long): SaveObjectResult {
            val sealed = NoteCrypto.sealContent(
                contentKey = contentKey,
                containerId = containerId,
                boundId = page.id,
                kind = ContentKind.OBJECT,
                plaintext = payloadBytes,
                random = random,
            )
            requireWritable(containerId, keyGen)
            return client.saveObject(creds, page.id, sealed, page.version, keyGen, effectiveIdempotencyKey)
        }
        val result = try {
            try {
                sendSave(key, gen)
            } catch (e: ApiException) {
                if (e.verdict == 409 && e.code == "already_exists") {
                    val (freshKey, freshGen) = writeKey(creds, containerId, forceRefresh = true)
                    if (freshGen > gen) {
                        sendSave(freshKey, freshGen)
                    } else {
                        throw e
                    }
                } else {
                    throw e
                }
            }
        } catch (e: ApiException) {
            val refusedForNow = e.verdict == 409 || e.verdict == 413
            if (e.verdict in 500..599 || e.verdict == 429 || refusedForNow) {
                val edit = PendingEdit(containerId, page.id, payload, page.version, effectiveIdempotencyKey)
                queuePending(edit)
                return PageSaveOutcome.QueuedOffline(edit, reason = e.message.takeIf { refusedForNow })
            }
            throw e
        } catch (_: java.io.IOException) {
            val edit = PendingEdit(containerId, page.id, payload, page.version, effectiveIdempotencyKey)
            queuePending(edit)
            return PageSaveOutcome.QueuedOffline(edit)
        }

        return when (result) {
            is SaveObjectResult.Saved -> {
                pendingEdits.removeAll { it.containerId == containerId && it.objectId == page.id }
                PageSaveOutcome.Saved(page.copy(version = result.version))
            }
            is SaveObjectResult.Conflict -> {
                queuePending(PendingEdit(containerId, page.id, payload, page.version, effectiveIdempotencyKey))
                onConflictCheckpoint?.invoke(emptyList())
                val recovered = recoverConflicts(
                    creds = creds,
                    containerId = containerId,
                    objectId = page.id,
                    nextOrderAfterPage = nextOrderAfterPage,
                    submittedConflictId = result.conflictId,
                    submittedPayload = payload,
                    skipSubmittedFallback = false,
                    onCheckpoint = onConflictCheckpoint,
                )
                pendingEdits.removeAll { it.containerId == containerId && it.objectId == page.id }
                recovered
            }
        }
    }

    fun deleteObject(creds: SessionCredentials, objectId: String) {
        client.deleteObject(creds, objectId)
    }

    data class FlushResult(
        val flushedCount: Int,
        val savedVersions: Map<DraftKey, Long>,
        val savedPages: Map<DraftKey, NotePage> = emptyMap(),
        val rejectedEdits: List<RejectedEdit> = emptyList(),
        val createdCopies: Map<String, List<NotePage>> = emptyMap(),
        /** Why an edit is still queued although the server answered, for example because storage is full. */
        val keptBack: String? = null,
    )

    private sealed interface RecoveryAttempt {
        data class Recovered(val page: NotePage) : RecoveryAttempt
        data object PreservedLocally : RecoveryAttempt
        data object RetryLater : RecoveryAttempt

        /** The server takes no copy now: too large, storage full, or the notebook's key isn't here yet. */
        data class KeptBack(val reason: String) : RecoveryAttempt
    }

    fun flushPendingEdits(creds: SessionCredentials): Int = flushPendingEditsDetailed(creds).flushedCount

    /**
     * Flushes queued offline edits. Returns both total flushed count (clean saves + recovered
     * conflicts) and [FlushResult.savedVersions] containing ONLY clean saves so newer drafts
     * are never silently rebased onto remote conflict edits.
     *
     * Permanently rejected edits (HTTP 403/404/410, e.g., remotely deleted page or revoked write
     * access) are handled individually so they never block subsequent queued edits or `syncAll`:
     * deleted pages in writable notebooks are recovered as a new copy, and otherwise the edit is
     * moved to [rejectedEdits] so its content remains preserved for recovery.
     */
    fun flushPendingEditsDetailed(
        creds: SessionCredentials,
        onProgress: ((FlushResult) -> Unit)? = null,
    ): FlushResult {
        var flushedCount = 0
        val savedVersions = LinkedHashMap<DraftKey, Long>()
        val savedPages = LinkedHashMap<DraftKey, NotePage>()
        val newlyRejected = mutableListOf<RejectedEdit>()
        var keptBack: String? = null
        val createdCopiesByContainer = LinkedHashMap<String, LinkedHashMap<String, NotePage>>()
        fun recordCreatedCopies(containerId: String, copies: List<NotePage>) {
            if (copies.isEmpty()) return
            val bucket = createdCopiesByContainer.getOrPut(containerId) { LinkedHashMap() }
            for (copy in copies) {
                bucket[copy.id] = copy
            }
        }
        fun snapshotCreatedCopies(): Map<String, List<NotePage>> =
            createdCopiesByContainer.mapValues { (_, pages) -> pages.values.toList() }
        fun notifyProgress() {
            onProgress?.invoke(
                FlushResult(
                    flushedCount = flushedCount,
                    savedVersions = LinkedHashMap(savedVersions),
                    savedPages = LinkedHashMap(savedPages),
                    rejectedEdits = newlyRejected.toList(),
                    createdCopies = snapshotCreatedCopies(),
                ),
            )
        }
        // Resume any conflict resolutions whose recovery copy was already persisted on an earlier attempt.
        // Retain failed resolution IDs for retry without starving subsequent independent resolutions
        // or pending edits.
        for (cid in pendingConflictResolutions.toList()) {
            val resolved = tryResolveConflict(creds, cid)
            if (resolved) {
                pendingConflictResolutions.remove(cid)
                notifyProgress()
            }
        }
        val snapshot = pendingEdits.toList()
        for (edit in snapshot) {
            val pagePayload = edit.payload as? ObjectPayload.Page ?: continue
            val tempPage = NotePage(
                id = edit.objectId,
                title = pagePayload.title,
                body = pagePayload.body,
                section = pagePayload.section,
                order = pagePayload.order,
                level = pagePayload.level ?: 0,
                version = edit.baseVersion,
                savedAt = "",
                legacy = pagePayload.legacy,
            )
            val outcome = try {
                savePage(
                    creds = creds,
                    containerId = edit.containerId,
                    page = tempPage,
                    idempotencyKey = edit.idempotencyKey,
                    onConflictCheckpoint = { copies ->
                        recordCreatedCopies(edit.containerId, copies)
                        notifyProgress()
                    },
                )
            } catch (e: ApiException) {
                if (e.verdict == 403 || e.verdict == 404 || e.verdict == 410) {
                    val alreadySubmitted = edit.submittedCopyCreated ||
                        pendingEdits.any {
                            it.containerId == edit.containerId && it.objectId == edit.objectId && it.submittedCopyCreated
                        }
                    if (alreadySubmitted) {
                        pendingEdits.removeAll {
                            it.containerId == edit.containerId && it.objectId == edit.objectId && it.idempotencyKey == edit.idempotencyKey
                        }
                        notifyProgress()
                        continue
                    }
                    val recoveryKey = "deleted:${edit.containerId}:${edit.objectId}:${edit.idempotencyKey}"
                    val attempt = if (e.verdict == 404 || e.verdict == 410) {
                        tryRecoverDeletedPage(
                            creds = creds,
                            containerId = edit.containerId,
                            recoveryKey = recoveryKey,
                            pagePayload = pagePayload,
                            onCheckpoint = { notifyProgress() },
                        )
                    } else {
                        RecoveryAttempt.PreservedLocally
                    }
                    when (attempt) {
                        is RecoveryAttempt.RetryLater -> continue
                        is RecoveryAttempt.KeptBack -> {
                            keptBack = keptBack ?: attempt.reason
                            continue
                        }
                        is RecoveryAttempt.Recovered -> {
                            val removedEdits = pendingEdits.filter {
                                it.containerId == edit.containerId && it.objectId == edit.objectId && it.idempotencyKey == edit.idempotencyKey
                            }
                            val removedUpload = pendingCopyUploads.remove(recoveryKey)
                            pendingEdits.removeAll {
                                it.containerId == edit.containerId && it.objectId == edit.objectId && it.idempotencyKey == edit.idempotencyKey
                            }
                            recordCreatedCopies(edit.containerId, listOf(attempt.page))
                            val rejectedRecord = RejectedEdit(
                                edit = edit,
                                httpStatus = e.status,
                                reason = e.message.ifBlank { "HTTP ${e.status}" },
                                recoveredPageId = attempt.page.id,
                            )
                            newlyRejected.add(rejectedRecord)
                            try {
                                notifyProgress()
                            } catch (t: Throwable) {
                                pendingEdits.addAll(0, removedEdits)
                                if (removedUpload != null) pendingCopyUploads[recoveryKey] = removedUpload
                                createdCopiesByContainer[edit.containerId]?.remove(attempt.page.id)
                                newlyRejected.remove(rejectedRecord)
                                throw t
                            }
                        }
                        is RecoveryAttempt.PreservedLocally -> {
                            val removedEdits = pendingEdits.filter {
                                it.containerId == edit.containerId && it.objectId == edit.objectId && it.idempotencyKey == edit.idempotencyKey
                            }
                            val removedUpload = pendingCopyUploads.remove(recoveryKey)
                            val prevRejected = rejectedEdits.toList()
                            pendingEdits.removeAll {
                                it.containerId == edit.containerId && it.objectId == edit.objectId && it.idempotencyKey == edit.idempotencyKey
                            }
                            val rejected = RejectedEdit(
                                edit = edit,
                                httpStatus = e.status,
                                reason = e.message.ifBlank { "HTTP ${e.status}" },
                                recoveredPageId = null,
                            )
                            newlyRejected.add(rejected)
                            rejectedEdits.removeAll {
                                it.edit.containerId == edit.containerId && it.edit.objectId == edit.objectId
                            }
                            rejectedEdits.add(rejected)
                            try {
                                notifyProgress()
                            } catch (t: Throwable) {
                                pendingEdits.addAll(0, removedEdits)
                                if (removedUpload != null) pendingCopyUploads[recoveryKey] = removedUpload
                                rejectedEdits.clear()
                                rejectedEdits.addAll(prevRejected)
                                newlyRejected.remove(rejected)
                                throw t
                            }
                        }
                    }
                    continue
                }
                if (e.verdict == 409 || e.verdict == 413) {
                    // Too large, storage full, or the notebook's key isn't here yet: this edit stays
                    // queued, and the others and the sync after them go on.
                    keptBack = keptBack ?: e.message
                    continue
                }
                throw e
            }
            when (outcome) {
                is PageSaveOutcome.Saved -> {
                    flushedCount++
                    val key = DraftKey(edit.containerId, edit.objectId)
                    savedVersions[key] = outcome.page.version
                    savedPages[key] = outcome.page
                    notifyProgress()
                }
                is PageSaveOutcome.RecoveredConflict -> {
                    flushedCount++
                    val key = DraftKey(edit.containerId, edit.objectId)
                    savedPages[key] = outcome.serverPage
                    recordCreatedCopies(edit.containerId, outcome.conflictCopies)
                    // Preserve conflict boundary: do not rebase newer drafts onto remote content.
                    notifyProgress()
                }
                // Too large, storage full, or the notebook's key isn't here yet: this edit stays
                // queued, and the others and the sync after them go on. Without an answer they wait.
                is PageSaveOutcome.QueuedOffline -> {
                    if (outcome.reason == null) break
                    keptBack = keptBack ?: outcome.reason
                }
            }
        }
        return FlushResult(
            flushedCount = flushedCount,
            savedVersions = savedVersions,
            savedPages = savedPages,
            rejectedEdits = newlyRejected,
            createdCopies = snapshotCreatedCopies(),
            keptBack = keptBack,
        )
    }

    private fun verifyExistingRecoveryCopy(
        creds: SessionCredentials,
        containerId: String,
        objectId: String,
        expected: ObjectPayload.Page,
    ): NotePage? {
        val remote = try {
            client.readObject(creds, objectId)
        } catch (e: ApiException) {
            if (e.verdict == 404 || e.verdict == 410) return null
            throw e
        }
        val floor = trust.containers[containerId] ?: ContainerTrustFloor()
        var ring = keyrings[containerId] ?: openContainerRing(creds, containerId)
        var key = ring[remote.keyGeneration]
        if (key == null) {
            ring = openContainerRing(creds, containerId)
            keyrings[containerId] = ring
            key = ring[remote.keyGeneration] ?: return null
        }
        val remotePayload = runCatching {
            val plain = String(
                NoteCrypto.openContent(key, containerId, objectId, ContentKind.OBJECT, remote.bytes, !floor.migratedV2).plaintext,
                StandardCharsets.UTF_8,
            )
            PayloadCodec.parse(plain) as? ObjectPayload.Page
        }.getOrNull() ?: return null
        val matches = remotePayload.title == expected.title &&
            remotePayload.body == expected.body &&
            remotePayload.section == expected.section &&
            (remotePayload.level ?: 0) == (expected.level ?: 0) &&
            remotePayload.legacy.orEmpty() == expected.legacy.orEmpty()
        if (!matches) return null
        return NotePage(
            id = objectId,
            title = remotePayload.title,
            body = remotePayload.body,
            section = remotePayload.section,
            order = remotePayload.order,
            level = remotePayload.level ?: 0,
            version = remote.version,
            savedAt = remote.savedAt,
            legacy = remotePayload.legacy,
        )
    }

    /**
     * Uploads a recovery copy idempotently using [PendingCopyUpload] keyed by [recoveryKey].
     *
     * Intentionally leaves [pendingCopyUploads][recoveryKey] in place on return so the caller
     * retires the retry record in the same atomic checkpoint as the pending-edit / conflict state.
     */
    private fun createRecoveryCopy(
        creds: SessionCredentials,
        containerId: String,
        recoveryKey: String,
        sectionId: String?,
        title: String,
        document: NoteDocument,
        explicitOrder: String?,
        level: Int,
        legacy: Map<String, String>?,
        onCheckpoint: (() -> Unit)?,
    ): NotePage {
        val (initialKey, initialGen) = writeKey(creds, containerId)
        fun allocateFreshUpload(): PendingCopyUpload {
            val allocatedId = client.createObject(creds, containerId, "note")
            val created = PendingCopyUpload(
                recoveryKey = recoveryKey,
                containerId = containerId,
                objectId = allocatedId,
                idempotencyKey = UUID.randomUUID().toString(),
            )
            val previous = pendingCopyUploads.put(recoveryKey, created)
            try {
                onCheckpoint?.invoke()
            } catch (t: Throwable) {
                if (previous != null) pendingCopyUploads[recoveryKey] = previous
                else pendingCopyUploads.remove(recoveryKey)
                throw t
            }
            return created
        }
        val existing = pendingCopyUploads[recoveryKey]
        var upload = if (existing != null && existing.containerId == containerId && Ids.isValid("obj", existing.objectId)) {
            existing
        } else {
            allocateFreshUpload()
        }
        val order = explicitOrder?.takeIf { OrderKey.isValid(it) } ?: OrderKey.between(null, null)
        val bodyJson = document.toWireJson()
        val payload = ObjectPayload.Page(
            title = title,
            body = bodyJson,
            section = sectionId?.takeIf { it != NotebookHierarchy.QUICK_NOTES && Ids.isValid("obj", it) },
            order = order,
            level = level.coerceIn(0, 2),
            legacy = legacy ?: emptyMap(),
        )
        val payloadBytes = PayloadCodec.serialize(payload).toByteArray(StandardCharsets.UTF_8)
        fun sendCopyWithRetry(target: PendingCopyUpload, contentKey: ByteArray, keyGen: Long): SaveObjectResult {
            fun sendOnce(ck: ByteArray, kg: Long): SaveObjectResult {
                val sealed = NoteCrypto.sealContent(
                    contentKey = ck,
                    containerId = containerId,
                    boundId = target.objectId,
                    kind = ContentKind.OBJECT,
                    plaintext = payloadBytes,
                    random = random,
                )
                requireWritable(containerId, kg)
                return client.saveObject(creds, target.objectId, sealed, 0L, kg, target.idempotencyKey)
            }
            return try {
                sendOnce(contentKey, keyGen)
            } catch (e: ApiException) {
                if (e.verdict == 409 && e.code == "already_exists") {
                    val (freshKey, freshGen) = writeKey(creds, containerId, forceRefresh = true)
                    if (freshGen > keyGen) {
                        sendOnce(freshKey, freshGen)
                    } else {
                        throw e
                    }
                } else {
                    throw e
                }
            }
        }
        val saved = try {
            sendCopyWithRetry(upload, initialKey, initialGen)
        } catch (e: ApiException) {
            if (e.verdict == 403 || e.verdict == 404 || e.verdict == 410) {
                pendingCopyUploads.remove(recoveryKey)
                onCheckpoint?.invoke()
            }
            throw e
        }
        return when (saved) {
            is SaveObjectResult.Saved -> NotePage(
                id = upload.objectId,
                title = payload.title,
                body = payload.body,
                section = payload.section,
                order = payload.order,
                level = payload.level ?: 0,
                version = saved.version,
                savedAt = "",
                legacy = payload.legacy,
            )
            is SaveObjectResult.Conflict -> {
                // Only treat a 409 on baseVersion=0 as completed if the remote object is verified
                // to contain our exact recovery payload (e.g. lost response after idempotency expiry).
                val verified = verifyExistingRecoveryCopy(creds, containerId, upload.objectId, payload)
                if (verified != null) {
                    tryResolveConflict(creds, saved.conflictId)
                    return verified
                }
                // Another client modified or replaced the allocated object; allocate a fresh copy
                // rather than silently retiring the user's pending edit or original conflicts.
                val previousConflictId = saved.conflictId
                upload = allocateFreshUpload()
                val (retryKey, retryGen) = writeKey(creds, containerId)
                val retried = sendCopyWithRetry(upload, retryKey, retryGen)
                when (retried) {
                    is SaveObjectResult.Saved -> {
                        tryResolveConflict(creds, previousConflictId)
                        NotePage(
                            id = upload.objectId,
                            title = payload.title,
                            body = payload.body,
                            section = payload.section,
                            order = payload.order,
                            level = payload.level ?: 0,
                            version = retried.version,
                            savedAt = "",
                            legacy = payload.legacy,
                        )
                    }
                    is SaveObjectResult.Conflict -> throw ApiException(
                        status = 409,
                        code = "conflict",
                        message = "Recovery copy upload conflicted on ${upload.objectId}",
                    )
                }
            }
        }
    }

    private fun tryRecoverDeletedPage(
        creds: SessionCredentials,
        containerId: String,
        recoveryKey: String,
        pagePayload: ObjectPayload.Page,
        onCheckpoint: (() -> Unit)? = null,
    ): RecoveryAttempt {
        return try {
            val recoveredTitle = (pagePayload.title.ifBlank { "Untitled" }) + " (recovered copy)"
            val copy = createRecoveryCopy(
                creds = creds,
                containerId = containerId,
                recoveryKey = recoveryKey,
                sectionId = pagePayload.section,
                title = recoveredTitle,
                document = NoteDocument.parse(pagePayload.body),
                explicitOrder = pagePayload.order,
                level = pagePayload.level ?: 0,
                legacy = pagePayload.legacy,
                onCheckpoint = onCheckpoint,
            )
            RecoveryAttempt.Recovered(copy)
        } catch (e: ApiException) {
            when {
                e.verdict == 403 || e.verdict == 404 || e.verdict == 410 -> RecoveryAttempt.PreservedLocally
                e.verdict in 500..599 || e.verdict == 429 -> RecoveryAttempt.RetryLater
                e.verdict == 409 || e.verdict == 413 -> RecoveryAttempt.KeptBack(e.message)
                else -> throw e
            }
        } catch (_: java.io.IOException) {
            RecoveryAttempt.RetryLater
        } catch (_: GeneralSecurityException) {
            RecoveryAttempt.PreservedLocally
        }
    }

    private fun tryResolveConflict(creds: SessionCredentials, conflictId: String): Boolean {
        if (conflictId.isBlank()) return true
        return try {
            client.resolveConflict(creds, conflictId)
            true
        } catch (e: ApiException) {
            when {
                e.verdict == 403 || e.verdict == 404 || e.verdict == 410 -> true
                e.verdict in 500..599 || e.verdict == 429 || e.verdict == 409 || e.verdict == 413 -> false
                else -> throw e
            }
        } catch (_: java.io.IOException) {
            false
        }
    }

    private fun conflictGroupRecoveryKey(
        containerId: String,
        objectId: String,
        payload: ObjectPayload.Page,
    ): String {
        val md = java.security.MessageDigest.getInstance("SHA-256")
        fun feed(field: String) {
            val bytes = field.toByteArray(StandardCharsets.UTF_8)
            md.update((bytes.size.toString() + ":").toByteArray(StandardCharsets.US_ASCII))
            md.update(bytes)
        }
        feed(containerId)
        feed(objectId)
        feed(payload.title)
        feed(payload.body)
        val sortedLegacy = payload.legacy.orEmpty().entries.sortedBy { it.key }
        feed(sortedLegacy.size.toString())
        for ((k, v) in sortedLegacy) {
            feed(k)
            feed(v)
        }
        val hex = md.digest().joinToString("") { "%02x".format(it) }
        return "conflict:$containerId:$objectId:$hex"
    }

    private fun markSubmittedCopyCreated(containerId: String, objectId: String) {
        for (i in pendingEdits.indices) {
            if (pendingEdits[i].containerId == containerId &&
                pendingEdits[i].objectId == objectId &&
                !pendingEdits[i].submittedCopyCreated
            ) {
                pendingEdits[i] = pendingEdits[i].copy(submittedCopyCreated = true)
            }
        }
    }

    private fun recoverConflicts(
        creds: SessionCredentials,
        containerId: String,
        objectId: String,
        nextOrderAfterPage: String?,
        submittedConflictId: String,
        submittedPayload: ObjectPayload.Page,
        skipSubmittedFallback: Boolean = false,
        onCheckpoint: ((List<NotePage>) -> Unit)? = null,
    ): PageSaveOutcome.RecoveredConflict {
        val createdCopies = mutableListOf<NotePage>()
        fun checkpoint() {
            onCheckpoint?.invoke(createdCopies.toList())
        }
        val floor = trust.containers[containerId] ?: ContainerTrustFloor()
        val ring = keyrings[containerId] ?: openContainerRing(creds, containerId)
        val serverRaw = client.readObject(creds, objectId)
        val serverKey = ring[serverRaw.keyGeneration]
            ?: throw newestKeyMissing()
        val serverPlain = String(
            NoteCrypto.openContent(serverKey, containerId, objectId, ContentKind.OBJECT, serverRaw.bytes, !floor.migratedV2).plaintext,
            StandardCharsets.UTF_8,
        )
        val serverPayload = PayloadCodec.parse(serverPlain) as? ObjectPayload.Page
            ?: throw GeneralSecurityException("Invalid server page payload during conflict recovery")
        val serverPage = NotePage(
            id = objectId,
            title = serverPayload.title,
            body = serverPayload.body,
            section = serverPayload.section,
            order = serverPayload.order,
            level = serverPayload.level ?: 0,
            version = serverRaw.version,
            savedAt = serverRaw.savedAt,
            legacy = serverPayload.legacy ?: submittedPayload.legacy,
        )

        val unresolved = client.listConflicts(creds, objectId).filter { !it.resolved }
        val rejected = mutableListOf<NotebookHierarchy.RejectedConflict>()
        val recoveredServerConflictIds = HashSet<String>()
        for (conflict in unresolved) {
            if (conflict.id in pendingConflictResolutions) {
                // Copy was already created and checkpointed on a prior attempt; resume resolution only.
                recoveredServerConflictIds.add(conflict.id)
                if (tryResolveConflict(creds, conflict.id)) {
                    pendingConflictResolutions.remove(conflict.id)
                    checkpoint()
                }
                continue
            }
            val cKey = ring[conflict.keyGeneration] ?: continue
            val cBytes = client.readConflict(creds, conflict.id)
            val parsed = runCatching {
                val opened = NoteCrypto.openContent(cKey, containerId, objectId, ContentKind.OBJECT, cBytes, !floor.migratedV2)
                PayloadCodec.parse(String(opened.plaintext, StandardCharsets.UTF_8)) as? ObjectPayload.Page
            }.getOrNull() ?: continue
            recoveredServerConflictIds.add(conflict.id)
            rejected.add(NotebookHierarchy.RejectedConflict(conflict.id, conflict.createdAt, parsed))
        }
        // If the server conflict record for our just-submitted edit could not be read/decrypted/parsed,
        // fall back to the locally readable submittedPayload so the user's edit is never silently lost.
        val usedSubmittedFallback = !skipSubmittedFallback &&
            (submittedConflictId.isBlank() || submittedConflictId !in recoveredServerConflictIds)
        if (usedSubmittedFallback) {
            rejected.add(NotebookHierarchy.RejectedConflict(id = "", createdAt = "", payload = submittedPayload))
        }

        val grouped = NotebookHierarchy.groupConflicts(
            serverTitle = serverPage.title,
            serverBody = serverPage.body,
            rejected = rejected,
            serverLegacy = serverPage.legacy,
        )
        for (id in grouped.resolveOnlyIds) {
            if (id.isBlank()) {
                if (usedSubmittedFallback) {
                    markSubmittedCopyCreated(containerId, objectId)
                    checkpoint()
                }
                continue
            }
            if (submittedConflictId.isNotBlank() && id == submittedConflictId) {
                markSubmittedCopyCreated(containerId, objectId)
            }
            pendingConflictResolutions.add(id)
            checkpoint()
            if (tryResolveConflict(creds, id)) {
                pendingConflictResolutions.remove(id)
                checkpoint()
            }
        }
        var cursorOrder = serverPage.order
        for (group in grouped.copies) {
            val copyOrder = try {
                OrderKey.between(cursorOrder, nextOrderAfterPage)
            } catch (_: IllegalArgumentException) {
                OrderKey.between(cursorOrder, null)
            }
            val copyTitle = (group.payload.title.ifBlank { "Untitled" }) + " (conflict copy)"
            val nonBlankIds = group.conflictIds.filter { it.isNotBlank() }
            // Key by canonical content hash rather than the mutable list of currently unresolved
            // conflict IDs so retries reuse the same copy even if another client resolves a subset.
            val recoveryKey = conflictGroupRecoveryKey(containerId, objectId, group.payload)
            val copy = createRecoveryCopy(
                creds = creds,
                containerId = containerId,
                recoveryKey = recoveryKey,
                sectionId = serverPage.section,
                title = copyTitle,
                document = NoteDocument.parse(group.payload.body),
                explicitOrder = copyOrder,
                level = serverPage.level,
                legacy = group.payload.legacy,
                onCheckpoint = { checkpoint() },
            )
            cursorOrder = copy.order
            createdCopies.add(copy)
            // Persist completed copy creation AND retire its upload retry record atomically in
            // one checkpoint BEFORE resolving conflicts so a crash or failed cache write never
            // drops the retry record while the conflict/edit remains retryable.
            val prevPendingEdits = pendingEdits.toList()
            val prevPendingResolutions = pendingConflictResolutions.toSet()
            val removedUpload = pendingCopyUploads.remove(recoveryKey)
            val includesSubmitted = (submittedConflictId.isNotBlank() && submittedConflictId in group.conflictIds) ||
                (usedSubmittedFallback && group.conflictIds.any { it.isBlank() })
            if (includesSubmitted) {
                markSubmittedCopyCreated(containerId, objectId)
            }
            if (nonBlankIds.isNotEmpty()) {
                pendingConflictResolutions.addAll(nonBlankIds)
            }
            try {
                checkpoint()
            } catch (t: Throwable) {
                createdCopies.removeAt(createdCopies.lastIndex)
                pendingEdits.clear()
                pendingEdits.addAll(prevPendingEdits)
                pendingConflictResolutions.clear()
                pendingConflictResolutions.addAll(prevPendingResolutions)
                if (removedUpload != null) pendingCopyUploads[recoveryKey] = removedUpload
                throw t
            }
            for (cid in nonBlankIds) {
                if (tryResolveConflict(creds, cid)) {
                    pendingConflictResolutions.remove(cid)
                    checkpoint()
                }
            }
        }
        return PageSaveOutcome.RecoveredConflict(serverPage = serverPage, conflictCopies = createdCopies)
    }

    private fun syncContainer(
        creds: SessionCredentials,
        remote: RemoteContainer,
        known: NotebookSnapshot? = null,
    ): NotebookSnapshot {
        val before = trust.containers[remote.id]
        if (before?.proven == true && (remote.keyGeneration < before.keyGeneration || remote.sharedGeneration < before.sharedGeneration)) {
            throw GeneralSecurityException("Server rolled back key generation for ${remote.id}")
        }
        val ring = openContainerRing(creds, remote.id)
        keyrings[remote.id] = ring
        var floor = trust.containers.getValue(remote.id)

        var notebookName = "Untitled notebook"
        fun openMeta(key: ByteArray) = NoteCrypto.openContent(
            contentKey = key,
            containerId = remote.id,
            boundId = remote.id,
            kind = ContentKind.CONTAINER_META,
            sealed = Base64.getDecoder().decode(remote.metaCiphertextB64),
            allowV1 = !floor.migratedV2,
        )
        // Newest key first. After a key change the name stays under the older key until somebody seals it again.
        val opened = if (remote.metaCiphertextB64.isEmpty()) {
            null
        } else {
            ring.keys.sortedDescending().firstNotNullOfOrNull { gen -> runCatching { openMeta(ring.getValue(gen)) }.getOrNull() }
                // Without the reported key it may simply be under that one.
                ?: ring[remote.keyGeneration]?.let(::openMeta)
        }
        if (opened != null) {
            val metaText = String(opened.plaintext, StandardCharsets.UTF_8)
            if (!JsonDepthGuard.withinLimit(metaText)) {
                throw GeneralSecurityException("Container metadata exceeds maximum JSON nesting depth for ${remote.id}")
            }
            val metaJson = JSONObject(metaText)
            notebookName = metaJson.optString("name", "").ifBlank { "Untitled notebook" }
            val hasMarker = !opened.legacyV1 && metaJson.optInt("objects", 0) == 2
            if (hasMarker) {
                floor = floor.copy(migratedV2 = true)
            } else if (floor.migratedV2) {
                throw GeneralSecurityException("Server rolled back v2 migration marker for ${remote.id}")
            }
        }
        trust.containers[remote.id] = floor

        val liveIds = LinkedHashMap<String, Long>()
        var cursor = "0"
        while (true) {
            val page = client.listChanges(creds, remote.id, since = cursor)
            for (ch in page.changes) {
                if (ch.kind != "object") continue
                if (ch.deleted) liveIds.remove(ch.id) else liveIds[ch.id] = ch.changeSeq
            }
            if (!page.hasMore || page.nextCursor == cursor) break
            cursor = page.nextCursor
        }

        val groups = mutableListOf<SectionGroup>()
        val sections = mutableListOf<Section>()
        val pages = mutableListOf<NotePage>()
        var unreadable = 0
        val kept = Kept(known, remote, floor.migratedV2)
        for ((oid, changeSeq) in liveIds) {
            if (kept.stillHolds(oid, changeSeq)) {
                kept.groups[oid]?.let(groups::add)
                kept.sections[oid]?.let(sections::add)
                kept.pages[oid]?.let(pages::add)
                continue
            }
            val raw = try {
                client.readObject(creds, oid)
            } catch (e: ApiException) {
                if (e.verdict == 404) {
                    unreadable++
                    continue
                }
                throw e
            }
            val key = ring[raw.keyGeneration]
            if (key == null) {
                unreadable++
                continue
            }
            val parsed = runCatching {
                val opened = NoteCrypto.openContent(key, remote.id, oid, ContentKind.OBJECT, raw.bytes, !floor.migratedV2)
                PayloadCodec.parse(String(opened.plaintext, StandardCharsets.UTF_8))
            }.getOrNull()
            when (parsed) {
                is ObjectPayload.GroupItem -> groups.add(
                    SectionGroup(oid, parsed.title, parsed.color, parsed.order, parsed.group, raw.version),
                )
                is ObjectPayload.SectionItem -> sections.add(
                    Section(oid, parsed.title, parsed.color, parsed.order, parsed.group, raw.version),
                )
                is ObjectPayload.Page -> pages.add(
                    NotePage(
                        id = oid,
                        title = parsed.title,
                        body = parsed.body,
                        section = parsed.section,
                        order = parsed.order,
                        level = parsed.level ?: 0,
                        version = raw.version,
                        savedAt = raw.savedAt,
                        // A page never loses its list again, whichever copy the server sends.
                        legacy = parsed.legacy ?: kept.pages[oid]?.legacy,
                    ),
                )
                null -> unreadable++
            }
        }

        return NotebookSnapshot(
            notebook = NotebookSummary(
                id = remote.id,
                kind = remote.kind,
                name = notebookName,
                keyGeneration = remote.keyGeneration,
                sharedGeneration = remote.sharedGeneration,
                metaVersion = remote.metaVersion,
                changeSeq = remote.changeSeq,
                migratedV2 = floor.migratedV2,
            ),
            groups = NotebookHierarchy.sortedGroups(groups),
            sections = NotebookHierarchy.sortedSections(sections),
            pages = pages,
            unreadableCount = unreadable,
            waitsForKey = writableGeneration(remote.id) == null,
            changedHere = emptySet(),
        )
    }

    /**
     * What the last sync left on this phone. An object whose change number the server hasn't raised since then is
     * taken from here instead of being loaded again. Everything is loaded if that sync couldn't read all of it, if
     * the server's count went back, or if it isn't known which pages hold text the server doesn't have.
     */
    private class Kept(known: NotebookSnapshot?, remote: RemoteContainer, migratedV2: Boolean) {
        val groups = known?.groups.orEmpty().associateBy { it.id }
        val sections = known?.sections.orEmpty().associateBy { it.id }
        val pages = known?.pages.orEmpty().associateBy { it.id }
        private val changedHere = known?.changedHere
        private val upTo = known?.notebook?.changeSeq?.takeIf { known.unreadableCount == 0 && known.notebook.migratedV2 == migratedV2 && it <= remote.changeSeq } ?: 0L

        fun stillHolds(id: String, changeSeq: Long) = changedHere != null && id !in changedHere && changeSeq in 1L..upTo &&
            (id in pages || id in sections || id in groups)
    }

    private fun openContainerRing(creds: SessionCredentials, containerId: String): Map<Long, ByteArray> {
        val trustedSenders = LinkedHashMap<String, ByteArray>()
        trustedSenders[identityDeviceId] = identity.publicKey

        val floor = trust.containers[containerId]
        val stewardsEstablished = floor?.knowsItsStewards() == true
        // First contact: who may turn out to be a steward, by device ID. Being named by the server isn't enough.
        val candidates = LinkedHashMap<String, Pair<String, String>>()
        val unlisted = LinkedHashSet<String>()

        val members = try {
            client.listMembers(creds, containerId)
        } catch (e: ApiException) {
            // Every tagged server since the first (v0.4.2) has this route, so only its own 404 means "no members".
            // An answer from a proxy must not: the trusted stewards depend on this list.
            if (e.verdict == 404) {
                emptyList()
            } else {
                throw e
            }
        }
        for (m in members) {
            if (m.userId == userId || !m.approved || m.role !in setOf("owner", "admin")) continue
            if (!Ids.isValid("usr", m.userId)) continue
            if (stewardsEstablished && m.userId !in floor.authorizedStewards) {
                unlisted.add(m.userId) // refuse server-introduced stewards on an established container until approved
                continue
            }
            val pubRecord = try {
                client.userPublicIdentity(creds, m.userId)
            } catch (e: ApiException) {
                if (!stewardsEstablished && (e.verdict in 500..599 || e.verdict == 429)) {
                    throw e
                }
                continue
            } catch (e: java.io.IOException) {
                if (!stewardsEstablished) throw e
                continue
            } ?: continue
            // Reject device-ID collisions with our local identity or another trusted sender.
            if (pubRecord.deviceId.isBlank() ||
                pubRecord.deviceId == identityDeviceId ||
                trustedSenders.containsKey(pubRecord.deviceId)
            ) {
                continue
            }
            if (!isOwnOrg(pubRecord.orgId)) continue
            val pubBytes = validKey(pubRecord.publicKeyBase64) ?: continue
            val pinned = trust.pinnedStewards[m.userId]
            if (pinned != null && !pubBytes.contentEquals(validKey(pinned))) {
                // Key change: shown to the user and never trusted until they confirm it (trustNewKey).
                trust.keyChanges[m.userId] = Base64.getEncoder().encodeToString(pubBytes)
                trust.verifiedStewards.remove(m.userId)
                continue
            }
            if (pinned != null) trust.keyChanges.remove(m.userId)
            if (stewardsEstablished && pinned == null) continue
            if (!stewardsEstablished) candidates[pubRecord.deviceId] = m.userId to pubRecord.publicKeyBase64
            trustedSenders[pubRecord.deviceId] = pubBytes
        }

        val envelopes = client.listEnvelopes(creds, containerId)
        val ring = LinkedHashMap<Long, ByteArray>()
        // Post-quantum envelopes first. The older kinds only open keys from before the newest accepted one, as history.
        val (current, older) = envelopes.partition { it.alg == EnvelopeCrypto.PQ_ENVELOPE_ALG }
        // A number from before (not proven) may only let history open, and only if no post-quantum key says more.
        var newest = floor?.keyGeneration?.takeIf { floor.proven } ?: 0L
        var accepted = 0L
        val digests = LinkedHashMap(floor?.digests.orEmpty())
        val opened = LinkedHashMap<String, String>()
        for (env in current + older) {
            if (env.deviceId != identityDeviceId || env.keyGeneration <= 0L || env.keyGeneration in ring) continue
            val postQuantum = env.alg == EnvelopeCrypto.PQ_ENVELOPE_ALG
            if (!postQuantum && env.keyGeneration >= (newest.takeIf { it > 0L } ?: floor?.keyGeneration ?: 0L)) continue
            val raw = runCatching { Base64.getDecoder().decode(env.envelopeB64) }.getOrNull() ?: continue
            val senderDeviceId = runCatching { EnvelopeCrypto.envelopeSender(env.alg, raw) }.getOrNull() ?: continue
            val senderPub = trustedSenders[senderDeviceId] ?: continue
            val candidate = candidates[senderDeviceId]
            // An older kind of envelope makes nobody a steward. The user is asked about its sender instead.
            if (!postQuantum && candidate != null && candidate.first !in opened) continue
            val ck = openEnvelope(containerId, env, raw, senderPub) ?: continue
            val digest = SharingAndAttachments.sha256Hex(ck)
            if (digests[env.keyGeneration].let { it != null && it != digest }) {
                ck.fill(0)
                continue
            }
            // Only a post-quantum envelope decides which key a number stands for.
            if (postQuantum) digests[env.keyGeneration] = digest
            ring[env.keyGeneration] = ck
            if (postQuantum) {
                newest = maxOf(newest, env.keyGeneration)
                accepted = maxOf(accepted, env.keyGeneration)
                candidate?.let { (uid, pubB64) -> opened[uid] = pubB64 }
            }
        }
        // History from somebody who left or no longer hands out keys: they may still open keys from before the newest
        // accepted one. It raises nothing and makes nobody a steward.
        val senders = historySenders(containerId)
        for (env in current + older) {
            if (env.deviceId != identityDeviceId || env.keyGeneration !in 1L until newest || env.keyGeneration in ring) continue
            val raw = runCatching { Base64.getDecoder().decode(env.envelopeB64) }.getOrNull() ?: continue
            val ck = senders.firstNotNullOfOrNull { openEnvelope(containerId, env, raw, it) } ?: continue
            val digest = SharingAndAttachments.sha256Hex(ck)
            if (digests[env.keyGeneration].let { it != null && it != digest }) {
                ck.fill(0)
                continue
            }
            if (env.alg == EnvelopeCrypto.PQ_ENVELOPE_ALG) digests[env.keyGeneration] = digest
            ring[env.keyGeneration] = ck
        }
        if (!stewardsEstablished && accepted > 0L) {
            // Only whoever sealed a key that opened. Before one did it stays open who the stewards are, so that the
            // next sync can still find them.
            for ((uid, pubB64) in opened) trust.pinnedStewards.putIfAbsent(uid, pubB64)
            trust.containers[containerId] = (floor ?: ContainerTrustFloor()).copy(
                stewardsEstablished = true,
                authorizedStewards = opened.keys + userId,
            )
            unlisted.addAll(candidates.values.map { it.first } - opened.keys)
        }
        accept(containerId, accepted, digests)
        val waiting = envelopes.filter {
            it.deviceId == identityDeviceId && it.keyGeneration > 0L && it.keyGeneration !in ring &&
                (it.alg == EnvelopeCrypto.PQ_ENVELOPE_ALG || it.keyGeneration < newest)
        }
        val asked = newStewards(creds, containerId, unlisted, waiting, digests)
        trust.containers.computeIfPresent(containerId) { _, now -> now.copy(newStewards = asked) }
        storeTrustForReading()
        return ring
    }

    /**
     * Whoever was a steward of this notebook on this phone, also if they left since: nobody is ever taken off
     * [ContainerTrustFloor.authorizedStewards]. A steward of another notebook only counts at the first contact.
     */
    private fun historySenders(containerId: String): List<ByteArray> {
        val before = floorsBefore[containerId]?.takeIf { it.knowsItsStewards() }
        return pinsBefore
            .filter { (uid, pin) -> (before == null || uid in before.authorizedStewards) && trust.pinnedStewards[uid] == pin }
            .values.mapNotNull(::validKey)
    }

    private fun openEnvelope(containerId: String, env: RemoteEnvelope, raw: ByteArray, senderPub: ByteArray): ByteArray? = runCatching {
        EnvelopeCrypto.openEnvelope(
            alg = env.alg,
            envelope = raw,
            recipientPrivateKey = identity.privateKey,
            orgId = orgId,
            containerId = containerId,
            generation = env.keyGeneration,
            recipientDeviceId = identityDeviceId,
            senderPublicKey = senderPub,
        )
    }.getOrNull()?.takeIf { it.size == 32 }

    /**
     * Who of [unlisted] really sealed one of the [waiting] envelopes, with the key the server shows for them. The
     * content key is dropped again: it counts only once the user trusted the person ([trustNewSteward]).
     */
    private fun newStewards(
        creds: SessionCredentials,
        containerId: String,
        unlisted: Set<String>,
        waiting: List<RemoteEnvelope>,
        digests: Map<Long, String>,
    ): Map<String, String> {
        if (waiting.isEmpty()) return emptyMap()
        val before = trust.containers[containerId]?.newStewards.orEmpty()
        val found = LinkedHashMap<String, String>()
        for (uid in unlisted) {
            val shown = try {
                client.userPublicIdentity(creds, uid)
            } catch (_: ApiException) {
                before[uid]?.let { found[uid] = it }
                continue
            } catch (_: IOException) {
                before[uid]?.let { found[uid] = it }
                continue
            } ?: continue
            if (shown.deviceId.isBlank() || shown.deviceId == identityDeviceId || !isOwnOrg(shown.orgId)) continue
            val pub = validKey(shown.publicKeyBase64) ?: continue
            val sealedOne = waiting.any { env ->
                val raw = runCatching { Base64.getDecoder().decode(env.envelopeB64) }.getOrNull() ?: return@any false
                if (runCatching { EnvelopeCrypto.envelopeSender(env.alg, raw) }.getOrNull() != shown.deviceId) return@any false
                val contentKey = openEnvelope(containerId, env, raw, pub) ?: return@any false
                val digest = SharingAndAttachments.sha256Hex(contentKey)
                contentKey.fill(0)
                digests[env.keyGeneration].let { it == null || it == digest }
            }
            if (!sealedOne) continue
            val key = Base64.getEncoder().encodeToString(pub)
            val pinned = trust.pinnedStewards[uid]
            if (pinned != null && !pub.contentEquals(validKey(pinned))) {
                // First the changed key (trustNewKey), then this notebook.
                trust.keyChanges[uid] = key
                trust.verifiedStewards.remove(uid)
            } else {
                found[uid] = key
            }
        }
        return found
    }

    /**
     * Only a key this phone opened raises the floors. A number the server merely reports would lock the
     * notebook for good if it was wrong.
     */
    private fun accept(containerId: String, newestOpened: Long, digests: Map<Long, String>) {
        val before = trust.containers[containerId] ?: ContainerTrustFloor()
        val base = if (before.proven || newestOpened == 0L) {
            before
        } else {
            before.copy(
                keyGeneration = minOf(before.keyGeneration, newestOpened),
                sharedGeneration = minOf(before.sharedGeneration, 1L),
                // The higher number was named once, so only a key newer than the opened one is written with.
                retired = if (newestOpened < before.keyGeneration) maxOf(before.retired, newestOpened) else before.retired,
                proven = true,
            )
        }
        val floor = base.copy(
            keyGeneration = maxOf(base.keyGeneration, newestOpened),
            sharedGeneration = maxOf(base.sharedGeneration, if (newestOpened > 0L) 1L else 0L),
            digests = digests,
        )
        trust.containers[containerId] = reported[containerId]?.let { floor.retiredBy(it.generation) } ?: floor
        storeTrustForReading()
    }

    /** A record that names stewards although no key ever opened: an earlier version stored whomever the server named. */
    private fun ContainerTrustFloor.nothingOpened() = proven && digests.isEmpty()

    private fun ContainerTrustFloor.knowsItsStewards() = stewardsEstablished && !nothingOpened()

    private fun storeTrust() {
        val now = TrustStateCodec.serialize(trust)
        if (now == storedTrust) return
        saveTrust(trust)
        storedTrust = now
    }

    /** Reading goes on if this fails; [writeKey] tries again and lets nothing be written until it worked. */
    private fun storeTrustForReading() {
        runCatching { storeTrust() }
    }

    /** Handled like the server's own "not now": the edit stays queued with this reason, and the rest goes on. */
    private fun newestKeyMissing() = ApiException(status = 409, code = "newest_key_missing", message = NEWEST_KEY_MISSING)

    /** This floor once the server named [reported]: a number above the newest opened key retires that key. The number itself is never kept. */
    private fun ContainerTrustFloor.retiredBy(reported: Long) =
        if (proven && keyGeneration in 1L until reported) copy(retired = maxOf(retired, keyGeneration)) else this

    /** The server's notebook list. Every one is read through here, so no answer about a key is missed. */
    private fun listed(creds: SessionCredentials): List<RemoteContainer> {
        val askedAt = clockMs()
        val containers = client.listContainers(creds)
        reported.clear()
        for (c in containers) {
            reported[c.id] = Reported(c.keyGeneration, c.sharedGeneration)
            trust.containers.computeIfPresent(c.id) { _, floor -> floor.retiredBy(c.keyGeneration) }
        }
        listedAtMs = askedAt
        storeTrustForReading()
        return containers
    }

    /**
     * The number of the only key new content may be sealed with: the newest this phone opened, while the server
     * names exactly that one, and never a retired one. Null means edits wait, also for a notebook the server left
     * out of its list or named with a lower number. An owner's or administrator's browser makes the next key by itself.
     */
    private fun writableGeneration(containerId: String): Long? {
        val now = reported[containerId] ?: return null
        val floor = trust.containers[containerId] ?: return null
        val current = floor.proven && now.shared > 0L && now.generation == floor.keyGeneration && now.generation > floor.retired
        return now.generation.takeIf { current && keyrings[containerId]?.containsKey(it) == true }
    }

    /** Asked right before every request that carries something sealed with key [generation]. */
    private fun requireWritable(containerId: String, generation: Long) {
        if (writableGeneration(containerId) != generation) throw newestKeyMissing()
    }

    private fun lookAgainIfOld(creds: SessionCredentials) {
        if (listedAtMs.let { it == null || clockMs() - it > LIST_FRESH_MS }) listed(creds)
    }

    /** The key for writing, see [writableGeneration]. What decided about it is on the disk when this returns. */
    private fun writeKey(
        creds: SessionCredentials,
        containerId: String,
        forceRefresh: Boolean = false,
    ): Pair<ByteArray, Long> {
        if (forceRefresh || containerId !in keyrings) keyrings[containerId] = openContainerRing(creds, containerId)
        // An engine lives for one action, so a save after a restart has no sync before it: ask. Ask again after a
        // refusal, and in a long queue.
        if (forceRefresh) listed(creds) else lookAgainIfOld(creds)
        val generation = writableGeneration(containerId) ?: throw newestKeyMissing()
        try {
            storeTrust()
        } catch (_: Exception) {
            throw ApiException(status = 409, code = "trust_not_saved", message = TRUST_NOT_SAVED)
        }
        return keyrings.getValue(containerId).getValue(generation) to generation
    }

    fun uploadAttachment(
        creds: SessionCredentials,
        containerId: String,
        pageId: String,
        pageVersion: Long,
        name: String,
        mimeType: String,
        plaintextBytes: ByteArray,
    ): DecryptedAttachment {
        val (contentKey, gen) = writeKey(creds, containerId)
        val sealedBody = NoteCrypto.sealContent(
            contentKey = contentKey,
            containerId = containerId,
            boundId = pageId,
            kind = ContentKind.ATTACHMENT,
            plaintext = plaintextBytes,
            random = random,
        )
        val expectedDigest = SharingAndAttachments.sha256Hex(sealedBody)
        requireWritable(containerId, gen)
        val session = client.createUpload(
            creds = creds,
            containerId = containerId,
            declaredBytes = sealedBody.size.toLong(),
            expectedDigestHex = expectedDigest,
        )
        val chunkSize = session.chunkBytes.coerceAtLeast(1024)
        var offset = 0
        var chunkIndex = 0L
        while (offset < sealedBody.size) {
            val end = minOf(offset + chunkSize, sealedBody.size)
            val slice = sealedBody.copyOfRange(offset, end)
            requireWritable(containerId, gen)
            client.uploadChunk(creds, session.uploadId, chunkIndex, slice)
            offset = end
            chunkIndex++
        }
        val metaJson = SharingAndAttachments.buildAttachmentMetaJson(
            name = name,
            mimeType = mimeType,
            size = plaintextBytes.size.toLong(),
            ciphertextDigest = expectedDigest,
        )
        val sealedMeta = NoteCrypto.sealContent(
            contentKey = contentKey,
            containerId = containerId,
            boundId = pageId,
            kind = ContentKind.ATTACHMENT_META,
            plaintext = metaJson,
            random = random,
        )
        // The chunks may have taken minutes. Only this step makes them part of the notebook.
        lookAgainIfOld(creds)
        requireWritable(containerId, gen)
        val finalized = client.finalizeUpload(
            creds = creds,
            uploadId = session.uploadId,
            metadataCiphertextB64 = Base64.getEncoder().encodeToString(sealedMeta),
            keyGeneration = gen,
        )
        if (finalized.digest.isNotEmpty() && !finalized.digest.equals(expectedDigest, ignoreCase = true)) {
            throw GeneralSecurityException("Server finalized attachment digest does not match uploaded ciphertext")
        }
        var attachVersion = pageVersion
        var attachAttempts = 0
        while (true) {
            try {
                client.attachToObject(creds, pageId, finalized.attachmentId, attachVersion)
                break
            } catch (e: ApiException) {
                if (e.verdict != 409 || attachAttempts >= 2) throw e
                val latestVersion = client.readObject(creds, pageId).version
                if (latestVersion == attachVersion) throw e
                attachVersion = latestVersion
                attachAttempts++
            }
        }
        val meta = SharingAndAttachments.parseAttachmentMetaJson(metaJson)
        return DecryptedAttachment(
            id = finalized.attachmentId,
            name = meta.name,
            mimeType = meta.mimeType,
            plaintextSize = meta.size,
            ciphertextBytes = finalized.bytes,
            keyGeneration = gen,
            ciphertextDigest = expectedDigest,
        )
    }

    fun listAttachments(
        creds: SessionCredentials,
        containerId: String,
        pageId: String,
        page: NotePage?,
    ): List<DecryptedAttachment> {
        val ring = keyrings[containerId] ?: openContainerRing(creds, containerId).also { keyrings[containerId] = it }
        val remote = client.listObjectAttachments(creds, pageId)
        val pins = OlderAttachments(containerId, pageId, page)
        val out = mutableListOf<DecryptedAttachment>()
        for (att in remote) {
            val key = ring[att.keyGeneration] ?: continue
            val metaBytes = runCatching {
                val raw = Base64.getDecoder().decode(att.metadataCiphertextB64)
                pins.open(key, "${att.id}/meta", ContentKind.ATTACHMENT_META, raw)
            }.getOrNull() ?: continue
            val meta = runCatching {
                SharingAndAttachments.parseAttachmentMetaJson(metaBytes)
            }.getOrNull() ?: continue
            out.add(
                DecryptedAttachment(
                    id = att.id,
                    name = meta.name,
                    mimeType = meta.mimeType,
                    plaintextSize = meta.size,
                    ciphertextBytes = att.bytes,
                    keyGeneration = att.keyGeneration,
                    ciphertextDigest = meta.ciphertextDigest,
                ),
            )
        }
        return out
    }

    fun downloadAttachment(
        creds: SessionCredentials,
        containerId: String,
        pageId: String,
        page: NotePage?,
        attachment: DecryptedAttachment,
    ): ByteArray = downloadAttachment(
        creds = creds,
        containerId = containerId,
        pageId = pageId,
        page = page,
        attachmentId = attachment.id,
        keyGeneration = attachment.keyGeneration,
        expectedCiphertextDigest = attachment.ciphertextDigest,
    )

    /** [expectedCiphertextDigest] is the one in the attachment's sealed metadata, or null when it names none:
     *  the web app has not always written one. The content key and the page still have to match. */
    fun downloadAttachment(
        creds: SessionCredentials,
        containerId: String,
        pageId: String,
        page: NotePage?,
        attachmentId: String,
        keyGeneration: Long,
        expectedCiphertextDigest: String?,
    ): ByteArray {
        if (expectedCiphertextDigest != null && !SharingAndAttachments.isValidSha256Hex(expectedCiphertextDigest)) {
            throw GeneralSecurityException("Invalid expected ciphertext digest for attachment $attachmentId")
        }
        val ring = keyrings[containerId] ?: openContainerRing(creds, containerId).also { keyrings[containerId] = it }
        val key = ring[keyGeneration]
            ?: throw GeneralSecurityException("Missing key generation $keyGeneration for attachment $attachmentId")
        val ciphertext = client.downloadAttachment(creds, attachmentId)
        if (expectedCiphertextDigest != null && !java.security.MessageDigest.isEqual(
                SharingAndAttachments.sha256Hex(ciphertext).toByteArray(StandardCharsets.US_ASCII),
                expectedCiphertextDigest.lowercase().toByteArray(StandardCharsets.US_ASCII),
            )
        ) {
            throw GeneralSecurityException("Downloaded ciphertext digest does not match authenticated metadata for $attachmentId")
        }
        return OlderAttachments(containerId, pageId, page).open(key, attachmentId, ContentKind.ATTACHMENT, ciphertext)
    }

    /**
     * Files from before the format that names their page. Such a file opens only if the page lists its checksum, or
     * if neither the page nor the notebook has been moved to the new format yet: the same rule as in the web app.
     */
    private inner class OlderAttachments(
        private val containerId: String,
        private val pageId: String,
        /** The page as this phone opened it, never asked for again here. Without it no older file opens. */
        private val page: NotePage?,
    ) {
        private val migrated = trust.containers[containerId]?.migratedV2 == true

        fun open(key: ByteArray, childId: String, kind: ContentKind, sealed: ByteArray): ByteArray = try {
            NoteCrypto.openContent(key, containerId, pageId, kind, sealed, allowV1 = false).plaintext
        } catch (e: GeneralSecurityException) {
            if (!mayBeOlder(childId, sealed)) throw e
            NoteCrypto.openContent(key, containerId, pageId, kind, sealed, allowV1 = true).plaintext
        }

        private fun mayBeOlder(childId: String, sealed: ByteArray): Boolean {
            val listed = (page?.takeIf { it.id == pageId } ?: return false).legacy ?: return !migrated
            return listed[childId] == SharingAndAttachments.sha256Hex(sealed)
        }
    }

    /**
     * Pages made in the web app show files inside their text. The server deletes a removed file for good after a
     * while, so the page is read again first, and the removal names the version that no longer shows the file. If
     * that can't be told, nothing is removed.
     */
    fun deleteAttachment(creds: SessionCredentials, containerId: String, pageId: String, attachmentId: String) {
        val remote = try {
            client.readObject(creds, pageId)
        } catch (e: ApiException) {
            if (e.verdict == 404 || e.verdict == 410) return
            throw e
        }
        val key = keyrings[containerId]?.get(remote.keyGeneration)
            ?: openContainerRing(creds, containerId).also { keyrings[containerId] = it }[remote.keyGeneration]
            ?: throw IOException(PAGE_NOT_READABLE)
        val allowV1 = trust.containers[containerId]?.migratedV2 != true
        val page = runCatching {
            val opened = NoteCrypto.openContent(key, containerId, pageId, ContentKind.OBJECT, remote.bytes, allowV1)
            PayloadCodec.parse(String(opened.plaintext, StandardCharsets.UTF_8)) as? ObjectPayload.Page
        }.getOrNull() ?: throw IOException(PAGE_NOT_READABLE)
        val waiting = pendingEdits.filter { it.containerId == containerId && it.objectId == pageId }
            .mapNotNull { it.payload as? ObjectPayload.Page }
        if ((waiting + page).any { attachmentId in it.body }) throw IOException(ATTACHMENT_STILL_SHOWN)
        try {
            client.deleteObjectAttachment(creds, pageId, attachmentId, remote.version)
        } catch (e: ApiException) {
            if (e.fromServer && e.code == "version_conflict") throw IOException(PAGE_CHANGED_MEANWHILE, e)
            throw e
        }
    }

    fun createShareLink(
        creds: SessionCredentials,
        title: String,
        body: String,
        ttlDays: Long = 7L,
    ): CreatedShareLink = SharingAndAttachments.createShareLink(client, creds, title, body, ttlDays, random)

    fun listShareLinks(creds: SessionCredentials): List<RemoteShareLink> = client.listShareLinks(creds)

    fun revokeShareLink(creds: SessionCredentials, linkId: String) = client.revokeShareLink(creds, linkId)

    private fun queuePending(edit: PendingEdit) {
        pendingEdits.removeAll { it.containerId == edit.containerId && it.objectId == edit.objectId }
        pendingEdits.add(edit)
    }

    companion object {
        const val LOCAL_RECOVERY_CONTAINER_ID = "local_recovery"

        /** The notebook list is read again before an edit, and before an upload is finished, if the last look is older than this. */
        const val LIST_FRESH_MS = 5_000L

        const val ATTACHMENT_STILL_SHOWN =
            "The page still shows this file. Remove it from the page and sync, then remove it here."

        const val PAGE_CHANGED_MEANWHILE =
            "The page was changed on another device or has an open conflict. The file was not removed. Sync and try again."

        const val PAGE_NOT_READABLE =
            "This phone can't read the page right now. The file was not removed. Sync and try again."

        const val TRUST_NOT_SAVED =
            "This phone couldn't store what it knows about the notebook's keys. Edits wait here until it can."

        const val NEWEST_KEY_MISSING =
            "The newest key for this notebook isn't on this phone yet. You can read it, and edits wait here until a sync brings the key."

        /**
         * Encodes a container-scoped recovery page ID so orphaned drafts, pending edits, or
         * rejected edits from different notebooks that share a `pageId` never collide and can be
         * dismissed independently.
         */
        fun recoveryPageId(containerId: String, objectId: String): String = "$containerId/$objectId"

        /**
         * Decodes a recovery page ID created by [recoveryPageId] back into its source [DraftKey],
         * or returns `null` if [pageId] is not a container-scoped recovery ID.
         */
        fun parseRecoveryPageId(pageId: String): DraftKey? {
            val slash = pageId.indexOf('/')
            if (slash <= 0 || slash >= pageId.length - 1) return null
            return DraftKey(
                containerId = pageId.substring(0, slash),
                pageId = pageId.substring(slash + 1),
            )
        }

        private fun placeholderNotebookSnapshot(
            containerId: String,
            pages: List<NotePage>,
        ): NotebookSnapshot = NotebookSnapshot(
            notebook = NotebookSummary(
                id = containerId,
                kind = "personal",
                name = "Synced Notebook",
                keyGeneration = 0L,
                sharedGeneration = 0L,
                metaVersion = 0L,
                changeSeq = 0L,
                migratedV2 = true,
            ),
            groups = emptyList(),
            sections = emptyList(),
            pages = pages,
        )

        /**
         * Applies cleanly flushed pages (full payload + version) and newly created recovery copies
         * onto [snapshots] so progress checkpoints written before [syncAll] finishes never stamp
         * stale cached content with an advanced version and never drop flushed pages or recovery
         * copies whose source container is not yet present in [snapshots].
         */
        fun applyFlushedPages(
            snapshots: List<NotebookSnapshot>,
            savedPages: Map<DraftKey, NotePage>,
            createdCopies: Map<String, List<NotePage>> = emptyMap(),
        ): List<NotebookSnapshot> {
            var updated = if (savedPages.isEmpty()) {
                snapshots
            } else {
                val savedByContainer = LinkedHashMap<String, LinkedHashMap<String, NotePage>>()
                for ((key, page) in savedPages) {
                    if (key.containerId == LOCAL_RECOVERY_CONTAINER_ID) continue
                    savedByContainer.getOrPut(key.containerId) { LinkedHashMap() }[page.id] = page
                }
                val knownContainers = HashSet<String>(snapshots.size)
                val mapped = snapshots.map { snap ->
                    val cid = snap.notebook.id
                    knownContainers.add(cid)
                    val seenIds = HashSet<String>(snap.pages.size)
                    val replaced = snap.pages.map { page ->
                        seenIds.add(page.id)
                        val flushed = savedPages[DraftKey(cid, page.id)]
                        if (flushed != null && flushed.version >= page.version) {
                            flushed.copy(savedAt = flushed.savedAt.ifBlank { page.savedAt })
                        } else {
                            page
                        }
                    }
                    val appended = savedByContainer[cid]?.values.orEmpty().filterNot { it.id in seenIds }
                    if (appended.isEmpty()) snap.copy(pages = replaced) else snap.copy(pages = replaced + appended)
                }
                val extraSnapshots = savedByContainer.entries
                    .filter { (cid, pages) -> cid !in knownContainers && pages.isNotEmpty() }
                    .map { (cid, pages) -> placeholderNotebookSnapshot(cid, pages.values.toList()) }
                if (extraSnapshots.isEmpty()) mapped else mapped + extraSnapshots
            }
            for ((cid, copies) in createdCopies) {
                updated = mergeRecoveredPages(updated, cid, copies)
            }
            return updated
        }

        /**
         * Appends newly created recovery copies to [containerId]'s snapshot without duplicating
         * any page ID already present, creating a placeholder snapshot if [containerId] is absent
         * so checkpoints preserve uploaded copies before [syncAll] runs.
         */
        fun mergeRecoveredPages(
            snapshots: List<NotebookSnapshot>,
            containerId: String,
            pages: List<NotePage>,
        ): List<NotebookSnapshot> {
            if (pages.isEmpty() || containerId == LOCAL_RECOVERY_CONTAINER_ID) return snapshots
            if (snapshots.any { it.notebook.id == containerId }) {
                return snapshots.map { snap ->
                    if (snap.notebook.id != containerId) snap
                    else {
                        val existingIds = snap.pages.map { it.id }.toSet()
                        val added = pages.filterNot { it.id in existingIds }
                        if (added.isEmpty()) snap else snap.copy(pages = snap.pages + added)
                    }
                }
            }
            val uniquePages = LinkedHashMap<String, NotePage>()
            for (p in pages) uniquePages.putIfAbsent(p.id, p)
            return snapshots + placeholderNotebookSnapshot(containerId, uniquePages.values.toList())
        }

        /**
         * Overlays queued [pendingEdits] onto [snapshots] (including pending-only pages whose
         * remote copy was deleted or unreadable) and appends a local recovery notebook containing
         * any orphaned pending edits, unrecovered [rejectedEdits], and orphaned unsaved [drafts]
         * whose page or notebook disappeared remotely so users can always retrieve their content
         * across syncs and app restarts.
         */
        fun applyOfflineOverlays(
            snapshots: List<NotebookSnapshot>,
            pendingEdits: List<PendingEdit>,
            rejectedEdits: List<RejectedEdit> = emptyList(),
            drafts: Map<DraftKey, PageDraft> = emptyMap(),
        ): List<NotebookSnapshot> {
            val baseSnapshots = snapshots.filterNot { it.notebook.id == LOCAL_RECOVERY_CONTAINER_ID }
            val unrecovered = rejectedEdits.filter { it.recoveredPageId == null }
            val nonRecoveryDrafts = drafts.filterKeys { it.containerId != LOCAL_RECOVERY_CONTAINER_ID }
            if (pendingEdits.isEmpty() && unrecovered.isEmpty() && nonRecoveryDrafts.isEmpty()) return baseSnapshots

            val pendingByKey = LinkedHashMap<Pair<String, String>, PendingEdit>()
            val pendingByContainer = LinkedHashMap<String, MutableList<PendingEdit>>()
            for (edit in pendingEdits) {
                pendingByKey[edit.containerId to edit.objectId] = edit
            }
            for (edit in pendingByKey.values) {
                pendingByContainer.getOrPut(edit.containerId) { mutableListOf() }.add(edit)
            }

            val knownContainers = baseSnapshots.map { it.notebook.id }.toSet()
            val overlaid = baseSnapshots.map { snap ->
                val cid = snap.notebook.id
                val existingIds = HashSet<String>(snap.pages.size)
                val waiting = pendingByContainer[cid].orEmpty().map { it.objectId }
                val updatedPages = snap.pages.map { page ->
                    existingIds.add(page.id)
                    val pending = pendingByKey[cid to page.id] ?: return@map page
                    val payload = pending.payload as? ObjectPayload.Page ?: return@map page
                    page.copy(
                        title = payload.title,
                        body = payload.body,
                        section = payload.section,
                        order = payload.order,
                        level = payload.level ?: page.level,
                        version = pending.baseVersion,
                        legacy = payload.legacy ?: page.legacy,
                    )
                }.toMutableList()
                for (edit in pendingByContainer[cid].orEmpty()) {
                    if (edit.objectId in existingIds) continue
                    val payload = edit.payload as? ObjectPayload.Page ?: continue
                    updatedPages.add(
                        NotePage(
                            id = edit.objectId,
                            title = payload.title,
                            body = payload.body,
                            section = payload.section,
                            order = payload.order,
                            level = payload.level ?: 0,
                            version = edit.baseVersion,
                            savedAt = "",
                            legacy = payload.legacy,
                        ),
                    )
                }
                snap.copy(pages = updatedPages, changedHere = snap.changedHere?.plus(waiting))
            }

            val reachablePages = HashSet<DraftKey>()
            for (snap in overlaid) {
                for (page in snap.pages) {
                    reachablePages.add(DraftKey(snap.notebook.id, page.id))
                }
            }

            val recoveryPages = LinkedHashMap<DraftKey, NotePage>()
            for (edit in pendingByKey.values) {
                if (edit.containerId in knownContainers) continue
                val payload = edit.payload as? ObjectPayload.Page ?: continue
                val key = DraftKey(edit.containerId, edit.objectId)
                recoveryPages[key] = NotePage(
                    id = recoveryPageId(edit.containerId, edit.objectId),
                    title = payload.title.ifBlank { "Untitled" },
                    body = payload.body,
                    section = null,
                    order = payload.order,
                    level = payload.level ?: 0,
                    version = edit.baseVersion,
                    savedAt = "",
                    legacy = payload.legacy,
                )
            }
            for (rejected in unrecovered) {
                val payload = rejected.edit.payload as? ObjectPayload.Page ?: continue
                val key = DraftKey(rejected.edit.containerId, rejected.edit.objectId)
                recoveryPages[key] = NotePage(
                    id = recoveryPageId(rejected.edit.containerId, rejected.edit.objectId),
                    title = payload.title.ifBlank { "Untitled" },
                    body = payload.body,
                    section = null,
                    order = payload.order,
                    level = payload.level ?: 0,
                    version = rejected.edit.baseVersion,
                    savedAt = "",
                    legacy = payload.legacy,
                )
            }
            var draftOrderCursor: String? = recoveryPages.values.lastOrNull()?.order?.takeIf { OrderKey.isValid(it) }
            for ((draftKey, draft) in nonRecoveryDrafts) {
                if (draftKey in reachablePages) continue
                val existing = recoveryPages[draftKey]
                val order = existing?.order?.takeIf { OrderKey.isValid(it) }
                    ?: OrderKey.between(draftOrderCursor, null).also { draftOrderCursor = it }
                recoveryPages[draftKey] = NotePage(
                    id = recoveryPageId(draftKey.containerId, draftKey.pageId),
                    title = draft.title.ifBlank { "Untitled" },
                    body = draft.document.toWireJson(),
                    section = null,
                    order = order,
                    level = existing?.level ?: 0,
                    version = draft.baseVersion,
                    savedAt = "",
                    legacy = existing?.legacy,
                )
            }

            if (recoveryPages.isEmpty()) return overlaid
            val recoverySnapshot = NotebookSnapshot(
                notebook = NotebookSummary(
                    id = LOCAL_RECOVERY_CONTAINER_ID,
                    kind = "local",
                    name = "Recovered Offline Edits",
                    keyGeneration = 0L,
                    sharedGeneration = 0L,
                    metaVersion = 0L,
                    changeSeq = 0L,
                    migratedV2 = true,
                ),
                groups = emptyList(),
                sections = emptyList(),
                pages = recoveryPages.values.toList(),
            )
            return overlaid + recoverySnapshot
        }
    }
}
