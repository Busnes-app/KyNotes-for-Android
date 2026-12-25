package org.kysecurity.notes.core

import org.json.JSONObject
import java.net.URI
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import java.time.temporal.ChronoUnit
import java.util.Base64

data class DecryptedAttachment(
    val id: String,
    val name: String,
    val mimeType: String,
    val plaintextSize: Long,
    val ciphertextBytes: Long,
    val keyGeneration: Long,
    val ciphertextDigest: String? = null,
)

data class AttachmentMeta(
    val name: String,
    val mimeType: String,
    val size: Long,
    val ciphertextDigest: String? = null,
)

data class CreatedShareLink(
    val id: String,
    val token: String,
    val expiresAt: String,
    val url: String,
)

data class OpenedShareNote(
    val title: String,
    val body: String,
)

/**
 * Pure-Kotlin helpers for encrypted attachments (`ContentKind.ATTACHMENT` + `ATTACHMENT_META`)
 * and sealed share links (`${origin}/share/${token}#${key}`) matching KyNotes-server web format.
 */
object SharingAndAttachments {
    const val MAX_SHARE_DAYS = 30L
    private const val SHARE_TOKEN_LEN = 43
    private val SHARE_TOKEN_RE = Regex("^[A-Za-z0-9_-]{16,128}$")
    private val SHA256_HEX_RE = Regex("^[0-9a-f]{64}$")

    fun isValidShareToken(token: String): Boolean = SHARE_TOKEN_RE.matches(token)

    fun isValidSha256Hex(digest: String?): Boolean = digest != null && SHA256_HEX_RE.matches(digest.lowercase())

    fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        val out = StringBuilder(digest.size * 2)
        for (b in digest) {
            out.append(Character.forDigit((b.toInt() ushr 4) and 0xF, 16))
            out.append(Character.forDigit(b.toInt() and 0xF, 16))
        }
        return out.toString()
    }

    fun sanitizeAttachmentName(raw: String): String {
        val base = raw
            .replace('\\', '/')
            .substringAfterLast('/')
            .filter { ch -> ch >= ' ' && ch != '\u007F' }
            .trim()
            .trimStart('.')
            .take(255)
        return base.ifBlank { "attachment" }
    }

    fun buildAttachmentMetaJson(
        name: String,
        mimeType: String,
        size: Long,
        ciphertextDigest: String? = null,
    ): ByteArray {
        val safeName = sanitizeAttachmentName(name)
        val safeMime = mimeType.filter { ch -> ch >= ' ' && ch != '\u007F' }.trim().ifBlank { "application/octet-stream" }.take(128)
        val json = JSONObject()
            .put("name", safeName)
            .put("type", safeMime)
            .put("size", size.coerceAtLeast(0L))
        if (isValidSha256Hex(ciphertextDigest)) {
            json.put("ciphertextDigest", ciphertextDigest!!.lowercase())
        }
        return json.toString().toByteArray(StandardCharsets.UTF_8)
    }

    fun parseAttachmentMetaJson(bytes: ByteArray): AttachmentMeta {
        val text = String(bytes, StandardCharsets.UTF_8)
        if (!JsonDepthGuard.withinLimit(text)) {
            throw GeneralSecurityException("Attachment metadata exceeds maximum JSON nesting depth")
        }
        val json = JSONObject(text)
        val name = sanitizeAttachmentName(json.optString("name", "attachment"))
        val mime = json.optString("type", "application/octet-stream")
            .filter { ch -> ch >= ' ' && ch != '\u007F' }
            .trim()
            .ifBlank { "application/octet-stream" }
            .take(128)
        val size = json.optLong("size", 0L).coerceAtLeast(0L)
        // Kept as it is, also when it is no digest at all: only a file that names none opens without the check.
        val digest = if (json.has("ciphertextDigest")) json.optString("ciphertextDigest").lowercase() else null
        return AttachmentMeta(name = name, mimeType = mime, size = size, ciphertextDigest = digest)
    }

    fun createShareLink(
        client: NotesClient,
        creds: SessionCredentials,
        title: String,
        body: String,
        ttlDays: Long = 7L,
        random: SecureRandom = SecureRandom(),
    ): CreatedShareLink {
        val clampedDays = ttlDays.coerceIn(1L, MAX_SHARE_DAYS)
        val payloadJson = JSONObject()
            .put("title", title)
            .put("body", body)
            .toString()
            .toByteArray(StandardCharsets.UTF_8)
        val (ciphertext, keyB64Url) = NoteCrypto.sealSharePayload(payloadJson, random)
        val ctB64Url = Base64.getUrlEncoder().withoutPadding().encodeToString(ciphertext)
        // Stay comfortably below server's 30-day hard ceiling even with clock skew.
        val expiresAt = Instant.now()
            .plus(clampedDays, ChronoUnit.DAYS)
            .minus(5, ChronoUnit.MINUTES)
            .truncatedTo(ChronoUnit.SECONDS)
            .toString()
        val created = client.createSealedShareLink(creds, ctB64Url, expiresAt)
        val url = "${creds.origin.trimEnd('/')}/share/${created.token}#$keyB64Url"
        return CreatedShareLink(
            id = created.id,
            token = created.token,
            expiresAt = created.expiresAt,
            url = url,
        )
    }

    fun openShareUrl(
        client: NotesClient,
        shareUrl: String,
        allowLoopbackHttp: Boolean = false,
        pin: String? = null,
    ): OpenedShareNote {
        val uri = URI(shareUrl.trim())
        val origin = PairUri.parseOrigin("${uri.scheme}://${uri.authority}", allowLoopbackHttp)
            ?: throw IllegalArgumentException("Share URL must use HTTPS")
        val path = uri.rawPath.orEmpty()
        if (!path.startsWith("/share/")) {
            throw IllegalArgumentException("Not a KyNotes share URL")
        }
        val token = path.removePrefix("/share/")
        if (token.length != SHARE_TOKEN_LEN || !isValidShareToken(token)) {
            throw IllegalArgumentException("Invalid share link token")
        }
        val keyFragment = uri.rawFragment?.takeIf { it.isNotBlank() }
            ?: throw IllegalArgumentException("Share link is missing its decryption key fragment")
        val ciphertext = client.fetchSealedShareLink(origin, token, pin)
        val plaintext = NoteCrypto.openSharePayload(ciphertext, keyFragment)
        val text = String(plaintext, StandardCharsets.UTF_8)
        if (!JsonDepthGuard.withinLimit(text)) {
            throw GeneralSecurityException("Share payload exceeds maximum JSON nesting depth")
        }
        val json = JSONObject(text)
        return OpenedShareNote(
            title = json.optString("title", ""),
            body = json.optString("body", ""),
        )
    }
}
