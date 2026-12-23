package org.kysecurity.notes.core

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.net.URLEncoder
import java.nio.charset.StandardCharsets

data class SessionCredentials(
    val origin: String,
    val pin: String?,
    val sessionCookie: String,
    val csrfToken: String,
    val deviceId: String = "",
    val deviceSecret: String = "",
) {
    fun authHeaders(includeCsrf: Boolean): Map<String, String> = buildMap {
        if (sessionCookie.isNotEmpty()) {
            val cookie = if (csrfToken.isNotEmpty()) {
                "kynotes_session=$sessionCookie; csrf_token=$csrfToken"
            } else {
                "kynotes_session=$sessionCookie"
            }
            put("Cookie", cookie)
            if (includeCsrf && csrfToken.isNotEmpty()) {
                put("X-CSRF-Token", csrfToken)
            }
        } else if (deviceId.isNotEmpty() && deviceSecret.isNotEmpty()) {
            put("X-Kynotes-Device-Id", deviceId)
            put("X-Kynotes-Device-Secret", deviceSecret)
        }
    }
}

data class RemoteContainer(
    val id: String,
    val kind: String,
    val teamId: String?,
    val metaCiphertextB64: String,
    val metaVersion: Long,
    val changeSeq: Long,
    val keyGeneration: Long,
    val sharedGeneration: Long,
)

data class RemoteMember(
    val userId: String,
    val username: String,
    val role: String,
    val approved: Boolean,
)

data class RemoteEnvelope(
    val id: String,
    val deviceId: String,
    val keyGeneration: Long,
    val alg: String,
    val envelopeB64: String,
)

data class EnvelopeUpload(
    val deviceId: String,
    val keyGeneration: Long,
    val alg: String,
    val envelopeB64: String,
)

data class RemoteChange(
    val id: String,
    val kind: String,
    val changeSeq: Long,
    val deleted: Boolean,
)

data class RemoteChangesPage(
    val changes: List<RemoteChange>,
    val nextCursor: String,
    val hasMore: Boolean,
)

data class RemoteObjectRead(
    val bytes: ByteArray,
    val version: Long,
    val keyGeneration: Long,
    val savedAt: String,
)

sealed interface SaveObjectResult {
    data class Saved(val version: Long, val commitReceipt: String) : SaveObjectResult
    data class Conflict(val conflictId: String, val currentVersion: Long) : SaveObjectResult
}

data class RemoteConflict(
    val id: String,
    val baseVersion: Long,
    val currentVersion: Long,
    val keyGeneration: Long,
    val createdAt: String,
    val resolved: Boolean,
)

data class RemoteUploadSession(
    val uploadId: String,
    val chunkBytes: Int,
    val nextChunk: Long,
)

data class RemoteFinalizedUpload(
    val attachmentId: String,
    val digest: String,
    val bytes: Long,
)

data class RemoteAttachment(
    val id: String,
    val bytes: Long,
    val metadataCiphertextB64: String,
    val keyGeneration: Long,
)

data class RemoteShareLinkCreated(
    val id: String,
    val token: String,
    val expiresAt: String,
)

data class RemoteShareLink(
    val id: String,
    val createdAt: String,
    val expiresAt: String,
    val bytes: Long,
)

/**
 * Pure-JVM REST client for KyNotes containers, envelopes, changes, objects, and conflicts.
 * Routes all HTTP traffic through [AuthApi.sendRaw] so TLS floor, redirect refusal, and bounded
 * reads apply uniformly.
 */
class NotesClient(private val authApi: AuthApi) {
    fun listContainers(creds: SessionCredentials): List<RemoteContainer> {
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "GET",
            path = "/api/v1/containers",
            headers = creds.authHeaders(includeCsrf = false),
            pin = creds.pin,
        )
        requireOk(res)
        val arr = parseArray(res.body)
        val containers = (0 until arr.length()).map { i ->
            parseContainer(
                arr.optJSONObject(i)?.takeIf { it.optString("id", "").isNotBlank() }
                    ?: throw ApiException(502, "invalid_response", "Server returned an invalid notebook list"),
            )
        }
        res.accept()
        return containers
    }

    fun createContainer(creds: SessionCredentials, kind: String = "workbook"): RemoteContainer {
        val body = JSONObject().put("kind", kind).toString().toByteArray(StandardCharsets.UTF_8)
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "POST",
            path = "/api/v1/containers",
            bodyBytes = body,
            headers = creds.authHeaders(includeCsrf = true),
            pin = creds.pin,
        )
        requireOk(res)
        return parseContainer(parseObject(res.body))
    }

    fun patchContainerMeta(
        creds: SessionCredentials,
        containerId: String,
        metaCiphertextB64: String,
        baseVersion: Long,
        keyGeneration: Long,
    ) {
        val body = JSONObject()
            .put("metaCiphertext", metaCiphertextB64)
            .put("baseVersion", baseVersion)
            .put("keyGeneration", keyGeneration)
            .toString()
            .toByteArray(StandardCharsets.UTF_8)
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "PATCH",
            path = "/api/v1/containers/${enc(containerId)}",
            bodyBytes = body,
            headers = creds.authHeaders(includeCsrf = true),
            pin = creds.pin,
        )
        requireOk(res)
    }

    fun deleteContainer(creds: SessionCredentials, containerId: String) {
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "DELETE",
            path = "/api/v1/containers/${enc(containerId)}",
            headers = creds.authHeaders(includeCsrf = true),
            pin = creds.pin,
        )
        requireOk(res)
    }

    fun listMembers(creds: SessionCredentials, containerId: String): List<RemoteMember> {
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "GET",
            path = "/api/v1/containers/${enc(containerId)}/members",
            headers = creds.authHeaders(includeCsrf = false),
            pin = creds.pin,
        )
        requireOk(res)
        val arr = parseArray(res.body)
        return (0 until arr.length()).map { i ->
            val obj = arr.getJSONObject(i)
            RemoteMember(
                userId = obj.optString("userId", ""),
                username = obj.optString("username", ""),
                role = obj.optString("role", ""),
                approved = obj.optBoolean("approved", true),
            )
        }
    }

    fun userPublicIdentity(creds: SessionCredentials, userId: String): ServerIdentityRecord? {
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "GET",
            path = "/api/v1/users/${enc(userId)}/identity",
            headers = creds.authHeaders(includeCsrf = false),
            pin = creds.pin,
        )
        if (res.status == 404 && authApi.isServersOwn(res)) return null
        requireOk(res)
        val json = parseObject(res.body)
        return ServerIdentityRecord(
            deviceId = json.optString("deviceId", ""),
            orgId = json.optString("orgId", ""),
            publicKeyBase64 = json.optString("publicKey", ""),
            wrapAlg = json.optString("wrapAlg", ""),
            wrappedPrivateKeyBase64 = null,
            recoveryId = null,
        )
    }

    fun listEnvelopes(creds: SessionCredentials, containerId: String): List<RemoteEnvelope> {
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "GET",
            path = "/api/v1/containers/${enc(containerId)}/envelopes",
            headers = creds.authHeaders(includeCsrf = false),
            pin = creds.pin,
        )
        requireOk(res)
        val arr = parseArray(res.body)
        return (0 until arr.length()).map { i ->
            val obj = arr.getJSONObject(i)
            RemoteEnvelope(
                id = obj.optString("id", ""),
                deviceId = obj.optString("deviceId", ""),
                keyGeneration = obj.optLong("keyGeneration", 0),
                alg = obj.optString("alg", ""),
                envelopeB64 = obj.optString("envelope", ""),
            )
        }
    }

    fun putEnvelopes(creds: SessionCredentials, containerId: String, envelopes: List<EnvelopeUpload>) {
        val arr = JSONArray()
        for (env in envelopes) {
            arr.put(
                JSONObject()
                    .put("deviceId", env.deviceId)
                    .put("keyGeneration", env.keyGeneration)
                    .put("alg", env.alg)
                    .put("envelope", env.envelopeB64),
            )
        }
        val body = JSONObject().put("envelopes", arr).toString().toByteArray(StandardCharsets.UTF_8)
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "PUT",
            path = "/api/v1/containers/${enc(containerId)}/envelopes",
            bodyBytes = body,
            headers = creds.authHeaders(includeCsrf = true),
            pin = creds.pin,
        )
        requireOk(res)
    }

    fun rotateKeys(
        creds: SessionCredentials,
        containerId: String,
        expectedGeneration: Long,
        envelopes: List<EnvelopeUpload>,
    ): Long {
        val arr = JSONArray()
        for (env in envelopes) {
            arr.put(
                JSONObject()
                    .put("deviceId", env.deviceId)
                    .put("keyGeneration", env.keyGeneration)
                    .put("alg", env.alg)
                    .put("envelope", env.envelopeB64),
            )
        }
        val body = JSONObject()
            .put("expectedGeneration", expectedGeneration)
            .put("envelopes", arr)
            .toString()
            .toByteArray(StandardCharsets.UTF_8)
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "POST",
            path = "/api/v1/containers/${enc(containerId)}/key-rotations",
            bodyBytes = body,
            headers = creds.authHeaders(includeCsrf = true),
            pin = creds.pin,
        )
        requireOk(res)
        return parseObject(res.body).optLong("keyGeneration", expectedGeneration + 1L)
    }

    fun listChanges(
        creds: SessionCredentials,
        containerId: String,
        since: String = "0",
        limit: Int = 1000,
    ): RemoteChangesPage {
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "GET",
            path = "/api/v1/containers/${enc(containerId)}/changes?limit=$limit&since=${enc(since)}",
            headers = creds.authHeaders(includeCsrf = false),
            pin = creds.pin,
        )
        requireOk(res)
        val json = parseObject(res.body)
        val arr = json.optJSONArray("changes")
            ?: throw ApiException(502, "invalid_response", "Server returned no change list")
        val changes = (0 until arr.length()).map { i ->
            val obj = arr.getJSONObject(i)
            RemoteChange(
                id = obj.optString("id", ""),
                kind = obj.optString("kind", ""),
                changeSeq = obj.optLong("changeSeq", 0),
                deleted = obj.optBoolean("deleted", false),
            )
        }
        res.accept()
        return RemoteChangesPage(
            changes = changes,
            nextCursor = json.optString("nextCursor", since),
            hasMore = json.optBoolean("hasMore", false),
        )
    }

    fun createObject(creds: SessionCredentials, containerId: String, kind: String = "note"): String {
        val body = JSONObject().put("kind", kind).toString().toByteArray(StandardCharsets.UTF_8)
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "POST",
            path = "/api/v1/containers/${enc(containerId)}/objects",
            bodyBytes = body,
            headers = creds.authHeaders(includeCsrf = true),
            pin = creds.pin,
        )
        requireOk(res)
        val id = parseObject(res.body).optString("id", "")
        if (!Ids.isValid("obj", id)) {
            throw ApiException(res.status, "invalid_response", "Server returned invalid object ID")
        }
        return id
    }

    fun readObject(creds: SessionCredentials, objectId: String, version: Long? = null): RemoteObjectRead {
        val query = if (version != null) "?version=$version" else ""
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "GET",
            path = "/api/v1/objects/${enc(objectId)}$query",
            accept = "application/octet-stream",
            headers = creds.authHeaders(includeCsrf = false),
            pin = creds.pin,
            maxResponseBytes = MAX_OBJECT_BYTES,
        )
        requireOk(res)
        val ver = res.headers["x-kynotes-version"]?.toLongOrNull()
            ?: throw ApiException(502, "invalid_response", "Server returned no object version")
        val gen = res.headers["x-kynotes-key-generation"]?.toLongOrNull() ?: 0L
        val savedAt = res.headers["x-kynotes-saved-at"] ?: ""
        return RemoteObjectRead(bytes = res.bodyBytes, version = ver, keyGeneration = gen, savedAt = savedAt)
    }

    fun saveObject(
        creds: SessionCredentials,
        objectId: String,
        ciphertext: ByteArray,
        baseVersion: Long,
        keyGeneration: Long,
        idempotencyKey: String,
    ): SaveObjectResult {
        val headers = LinkedHashMap<String, String>(creds.authHeaders(includeCsrf = true))
        headers["X-Kynotes-Base-Version"] = baseVersion.toString()
        headers["X-Kynotes-Key-Generation"] = keyGeneration.toString()
        headers["Idempotency-Key"] = idempotencyKey
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "PUT",
            path = "/api/v1/objects/${enc(objectId)}",
            bodyBytes = ciphertext,
            contentType = "application/octet-stream",
            accept = "application/json",
            headers = headers,
            pin = creds.pin,
        )
        if (res.status == 409 && authApi.isServersOwn(res)) {
            val json = parseObject(res.body)
            val conflictId = json.optString("conflictId", "")
            val currentVer = json.optLong("currentVersion", baseVersion)
            if (conflictId.isNotEmpty()) {
                return SaveObjectResult.Conflict(conflictId = conflictId, currentVersion = currentVer)
            }
        }
        requireOk(res)
        val json = parseObject(res.body)
        // Without the new version nothing shows the edit was stored: keep it queued and retry.
        val version = json.optLong("version", 0L)
        if (version <= 0L) throw ApiException(502, "invalid_response", "Server did not confirm the save")
        res.accept()
        return SaveObjectResult.Saved(
            version = version,
            commitReceipt = json.optString("commitReceipt", ""),
        )
    }

    fun deleteObject(creds: SessionCredentials, objectId: String) {
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "DELETE",
            path = "/api/v1/objects/${enc(objectId)}",
            headers = creds.authHeaders(includeCsrf = true),
            pin = creds.pin,
        )
        if (res.status == 404 && authApi.isServersOwn(res)) return
        requireOk(res)
    }

    fun listConflicts(creds: SessionCredentials, objectId: String): List<RemoteConflict> {
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "GET",
            path = "/api/v1/objects/${enc(objectId)}/conflicts",
            headers = creds.authHeaders(includeCsrf = false),
            pin = creds.pin,
        )
        requireOk(res)
        val arr = parseArray(res.body)
        return (0 until arr.length()).map { i ->
            val obj = arr.getJSONObject(i)
            RemoteConflict(
                id = obj.optString("id", ""),
                baseVersion = obj.optLong("baseVersion", 0),
                currentVersion = obj.optLong("currentVersion", 0),
                keyGeneration = obj.optLong("keyGeneration", 0),
                createdAt = obj.optString("createdAt", ""),
                resolved = obj.optBoolean("resolved", false),
            )
        }
    }

    fun readConflict(creds: SessionCredentials, conflictId: String): ByteArray {
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "GET",
            path = "/api/v1/conflicts/${enc(conflictId)}",
            accept = "application/octet-stream",
            headers = creds.authHeaders(includeCsrf = false),
            pin = creds.pin,
            maxResponseBytes = MAX_OBJECT_BYTES,
        )
        requireOk(res)
        return res.bodyBytes
    }

    fun resolveConflict(creds: SessionCredentials, conflictId: String) {
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "POST",
            path = "/api/v1/conflicts/${enc(conflictId)}/resolve",
            headers = creds.authHeaders(includeCsrf = true),
            pin = creds.pin,
        )
        requireOk(res)
    }

    fun createUpload(
        creds: SessionCredentials,
        containerId: String,
        declaredBytes: Long,
        expectedDigestHex: String,
    ): RemoteUploadSession {
        val body = JSONObject()
            .put("declaredBytes", declaredBytes)
            .put("expectedDigest", expectedDigestHex)
            .put("kind", "attachment")
            .toString()
            .toByteArray(StandardCharsets.UTF_8)
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "POST",
            path = "/api/v1/containers/${enc(containerId)}/uploads",
            bodyBytes = body,
            headers = creds.authHeaders(includeCsrf = true),
            pin = creds.pin,
        )
        requireOk(res)
        val json = parseObject(res.body)
        val uploadId = json.optString("uploadId", "")
        if (!Ids.isValid("ups", uploadId)) {
            throw ApiException(res.status, "invalid_response", "Server returned invalid upload ID")
        }
        val chunkBytes = json.optInt("chunkBytes", 4 * 1024 * 1024).coerceIn(1024, MAX_OBJECT_BYTES)
        return RemoteUploadSession(
            uploadId = uploadId,
            chunkBytes = chunkBytes,
            nextChunk = json.optLong("nextChunk", 0L),
        )
    }

    fun uploadChunk(
        creds: SessionCredentials,
        uploadId: String,
        chunkIndex: Long,
        bytes: ByteArray,
    ) {
        val headers = LinkedHashMap<String, String>().apply {
            putAll(creds.authHeaders(includeCsrf = true))
            put("X-Kynotes-Chunk-Index", chunkIndex.toString())
        }
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "PATCH",
            path = "/api/v1/uploads/${enc(uploadId)}",
            bodyBytes = bytes,
            contentType = "application/octet-stream",
            headers = headers,
            pin = creds.pin,
        )
        requireOk(res)
    }

    fun finalizeUpload(
        creds: SessionCredentials,
        uploadId: String,
        metadataCiphertextB64: String,
        keyGeneration: Long,
    ): RemoteFinalizedUpload {
        val body = JSONObject()
            .put("metadataCiphertext", metadataCiphertextB64)
            .put("keyGeneration", keyGeneration)
            .toString()
            .toByteArray(StandardCharsets.UTF_8)
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "POST",
            path = "/api/v1/uploads/${enc(uploadId)}/finalize",
            bodyBytes = body,
            headers = creds.authHeaders(includeCsrf = true),
            pin = creds.pin,
        )
        requireOk(res)
        val json = parseObject(res.body)
        val attachmentId = json.optString("attachmentId", "")
        if (!Ids.isValid("att", attachmentId)) {
            throw ApiException(res.status, "invalid_response", "Server returned invalid attachment ID")
        }
        return RemoteFinalizedUpload(
            attachmentId = attachmentId,
            digest = json.optString("digest", ""),
            bytes = json.optLong("bytes", 0L),
        )
    }

    fun attachToObject(
        creds: SessionCredentials,
        objectId: String,
        attachmentId: String,
        objectVersion: Long,
    ) {
        val body = JSONObject()
            .put("attachmentId", attachmentId)
            .put("objectVersion", objectVersion)
            .toString()
            .toByteArray(StandardCharsets.UTF_8)
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "POST",
            path = "/api/v1/objects/${enc(objectId)}/attachments",
            bodyBytes = body,
            headers = creds.authHeaders(includeCsrf = true),
            pin = creds.pin,
        )
        requireOk(res)
    }

    fun listObjectAttachments(creds: SessionCredentials, objectId: String): List<RemoteAttachment> {
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "GET",
            path = "/api/v1/objects/${enc(objectId)}/attachments",
            headers = creds.authHeaders(includeCsrf = false),
            pin = creds.pin,
        )
        requireOk(res)
        val arr = parseArray(res.body)
        return (0 until arr.length()).map { i ->
            val obj = arr.getJSONObject(i)
            RemoteAttachment(
                id = obj.optString("id", ""),
                bytes = obj.optLong("bytes", 0L),
                metadataCiphertextB64 = obj.optString("metadataCiphertext", ""),
                keyGeneration = obj.optLong("keyGeneration", 1L).coerceAtLeast(1L),
            )
        }
    }

    fun downloadAttachment(creds: SessionCredentials, attachmentId: String): ByteArray {
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "GET",
            path = "/api/v1/attachments/${enc(attachmentId)}",
            accept = "application/octet-stream",
            headers = creds.authHeaders(includeCsrf = false),
            pin = creds.pin,
            maxResponseBytes = MAX_ATTACHMENT_BYTES,
        )
        requireOk(res)
        return res.bodyBytes
    }

    fun deleteObjectAttachment(creds: SessionCredentials, objectId: String, attachmentId: String) {
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "DELETE",
            path = "/api/v1/objects/${enc(objectId)}/attachments/${enc(attachmentId)}",
            headers = creds.authHeaders(includeCsrf = true),
            pin = creds.pin,
        )
        if (res.status == 404 && authApi.isServersOwn(res)) return
        requireOk(res)
    }

    fun createSealedShareLink(
        creds: SessionCredentials,
        ciphertextB64Url: String,
        expiresAtIso: String,
    ): RemoteShareLinkCreated {
        val body = JSONObject()
            .put("ciphertext", ciphertextB64Url)
            .put("expiresAt", expiresAtIso)
            .toString()
            .toByteArray(StandardCharsets.UTF_8)
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "POST",
            path = "/api/v1/share-links",
            bodyBytes = body,
            headers = creds.authHeaders(includeCsrf = true),
            pin = creds.pin,
        )
        requireOk(res)
        val json = parseObject(res.body)
        val id = json.optString("id", "")
        val token = json.optString("token", "")
        if (!Ids.isValid("shl", id) || !SharingAndAttachments.isValidShareToken(token)) {
            throw ApiException(res.status, "invalid_response", "Server returned incomplete share link")
        }
        return RemoteShareLinkCreated(
            id = id,
            token = token,
            expiresAt = json.optString("expiresAt", expiresAtIso),
        )
    }

    fun listShareLinks(creds: SessionCredentials): List<RemoteShareLink> {
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "GET",
            path = "/api/v1/share-links",
            headers = creds.authHeaders(includeCsrf = false),
            pin = creds.pin,
        )
        requireOk(res)
        val arr = parseArray(res.body)
        return (0 until arr.length()).map { i ->
            val obj = arr.getJSONObject(i)
            RemoteShareLink(
                id = obj.optString("id", ""),
                createdAt = obj.optString("createdAt", ""),
                expiresAt = obj.optString("expiresAt", ""),
                bytes = obj.optLong("bytes", 0L),
            )
        }
    }

    fun revokeShareLink(creds: SessionCredentials, linkId: String) {
        val res = authApi.sendRaw(
            rawOrigin = creds.origin,
            method = "DELETE",
            path = "/api/v1/share-links/${enc(linkId)}",
            headers = creds.authHeaders(includeCsrf = true),
            pin = creds.pin,
        )
        requireOk(res)
    }

    fun fetchSealedShareLink(origin: String, token: String, pin: String? = null): ByteArray {
        val res = authApi.sendRaw(
            rawOrigin = origin,
            method = "GET",
            path = "/api/v1/share-links/${enc(token)}",
            accept = "application/octet-stream",
            pin = pin,
            maxResponseBytes = MAX_SHARE_LINK_BYTES,
        )
        requireOk(res)
        return res.bodyBytes
    }

    private fun parseContainer(obj: JSONObject): RemoteContainer = RemoteContainer(
        id = obj.optString("id", ""),
        kind = obj.optString("kind", "workbook"),
        teamId = obj.optString("teamId", "").ifBlank { null },
        metaCiphertextB64 = obj.optString("metaCiphertext", ""),
        metaVersion = obj.optLong("metaVersion", 0),
        changeSeq = obj.optLong("changeSeq", 0),
        keyGeneration = obj.optLong("keyGeneration", 1),
        sharedGeneration = obj.optLong("sharedGeneration", 0),
    )

    private fun parseObject(text: String): JSONObject = try {
        JSONObject(text)
    } catch (_: JSONException) {
        throw ApiException(502, "invalid_json", "Server returned malformed JSON")
    }

    private fun parseArray(text: String): JSONArray = try {
        JSONArray(text)
    } catch (_: JSONException) {
        throw ApiException(502, "invalid_json", "Server returned malformed JSON array")
    }

    private fun requireOk(res: AuthApi.RawResponse) {
        if (res.status in 200..299) return
        if (!authApi.isServersOwn(res)) {
            throw ApiException(res.status, null, "Server returned HTTP ${res.status}", fromServer = false)
        }
        val err = JSONObject(res.body).optJSONObject("error")
        val code = err?.optString("code", "")?.ifBlank { null }
        val message = err?.optString("message", "")?.ifBlank { null } ?: "Server returned HTTP ${res.status}"
        throw ApiException(res.status, code, message)
    }

    private fun enc(value: String): String = URLEncoder.encode(value, StandardCharsets.UTF_8.name())

    companion object {
        private const val MAX_OBJECT_BYTES = 16 * 1024 * 1024
        private const val MAX_ATTACHMENT_BYTES = 32 * 1024 * 1024
        private const val MAX_SHARE_LINK_BYTES = 12 * 1024 * 1024
    }
}
