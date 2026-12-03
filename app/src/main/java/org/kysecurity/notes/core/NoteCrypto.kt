package org.kysecurity.notes.core

import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.SecureRandom
import java.util.Base64

enum class ContentKind(val wire: String, val v1Label: String) {
    OBJECT("object", "kynotes/object/v1"),
    COMMENT("comment", "kynotes/object/v1"),
    ATTACHMENT("attachment", "kynotes/object/v1"),
    ATTACHMENT_META("attachment-meta", "kynotes/attachment-meta/v1"),
    CONTAINER_META("container-meta", "kynotes/container-meta/v1"),
    SHARE_LABEL("share-label", "kynotes/container-meta/v1"),
}

data class OpenedContent(
    val plaintext: ByteArray,
    val legacyV1: Boolean,
)

/**
 * Notebook content sealing matching `kynotes-server/internal/notecrypto/notecrypto.go`
 * and `kynotes-server/web/src/crypto.ts`.
 *
 * Writes always use v2: `0x02 || nonce(12) || AES-256-GCM(subkey, nonce, plaintext, AAD)`
 * where `subkey = HKDF-SHA256(key32, salt = containerId, info = "kynotes/content/v2", 32)`
 * and `AAD` length-prefixes `[ "kynotes/content/v2", containerId, boundId, kind ]`.
 */
object NoteCrypto {
    const val VERSION_2: Byte = 2
    const val NONCE_BYTES = 12
    private const val CONTENT_V2_LABEL = "kynotes/content/v2"
    private val CONTENT_V2_BYTES = CONTENT_V2_LABEL.toByteArray(StandardCharsets.US_ASCII)

    fun sealContent(
        contentKey: ByteArray,
        containerId: String,
        boundId: String,
        kind: ContentKind,
        plaintext: ByteArray,
        nonce: ByteArray? = null,
        random: SecureRandom = SecureRandom(),
    ): ByteArray {
        require(contentKey.size == 32) { "Content key must be 32 bytes" }
        checkBound(containerId, boundId, kind)
        val iv = nonce?.copyOf() ?: ByteArray(NONCE_BYTES).also { random.nextBytes(it) }
        require(iv.size == NONCE_BYTES) { "Nonce must be $NONCE_BYTES bytes" }
        val subkey = deriveSubkey(contentKey, containerId, CONTENT_V2_BYTES)
        val aad = contentAad(containerId, boundId, kind)
        return try {
            val ct = IdentityCrypto.aesGcmEncrypt(subkey, iv, plaintext, aad)
            PqCrypto.concatBytes(byteArrayOf(VERSION_2), iv, ct)
        } finally {
            subkey.fill(0)
        }
    }

    fun openContent(
        contentKey: ByteArray,
        containerId: String,
        boundId: String,
        kind: ContentKind,
        sealed: ByteArray,
        allowV1: Boolean,
    ): OpenedContent {
        require(contentKey.size == 32) { "Content key must be 32 bytes" }
        checkBound(containerId, boundId, kind)
        if (sealed.isNotEmpty() && sealed[0] == VERSION_2) {
            if (sealed.size >= 1 + NONCE_BYTES + 16) {
                val subkey = deriveSubkey(contentKey, containerId, CONTENT_V2_BYTES)
                val aad = contentAad(containerId, boundId, kind)
                try {
                    val iv = sealed.copyOfRange(1, 1 + NONCE_BYTES)
                    val ct = sealed.copyOfRange(1 + NONCE_BYTES, sealed.size)
                    return OpenedContent(
                        plaintext = IdentityCrypto.aesGcmDecrypt(subkey, iv, ct, aad),
                        legacyV1 = false,
                    )
                } catch (e: GeneralSecurityException) {
                    if (!allowV1) throw e
                } finally {
                    subkey.fill(0)
                }
            } else if (!allowV1) {
                throw GeneralSecurityException("Ciphertext too short")
            }
        } else if (!allowV1) {
            throw GeneralSecurityException("Refusing unauthenticated v1 ciphertext for migrated notebook")
        }

        if (sealed.size < NONCE_BYTES + 16) {
            throw GeneralSecurityException("Ciphertext too short")
        }
        val v1Subkey = deriveSubkey(contentKey, containerId, kind.v1Label.toByteArray(StandardCharsets.US_ASCII))
        return try {
            val iv = sealed.copyOfRange(0, NONCE_BYTES)
            val ct = sealed.copyOfRange(NONCE_BYTES, sealed.size)
            OpenedContent(
                plaintext = IdentityCrypto.aesGcmDecrypt(v1Subkey, iv, ct, null),
                legacyV1 = true,
            )
        } finally {
            v1Subkey.fill(0)
        }
    }

    /** Share-link encryption: fresh 32-byte key in URL fragment (base64url), AES-256-GCM without AAD. */
    fun sealSharePayload(
        plaintext: ByteArray,
        random: SecureRandom = SecureRandom(),
    ): Pair<ByteArray, String> {
        val rawKey = ByteArray(32).also { random.nextBytes(it) }
        val iv = ByteArray(NONCE_BYTES).also { random.nextBytes(it) }
        return try {
            val ct = IdentityCrypto.aesGcmEncrypt(rawKey, iv, plaintext, null)
            val keyEncoded = Base64.getUrlEncoder().withoutPadding().encodeToString(rawKey)
            PqCrypto.concatBytes(iv, ct) to keyEncoded
        } finally {
            rawKey.fill(0)
        }
    }

    fun openSharePayload(sealed: ByteArray, encodedKeyBase64Url: String): ByteArray {
        val rawKey = try {
            Base64.getUrlDecoder().decode(encodedKeyBase64Url)
        } catch (e: IllegalArgumentException) {
            throw GeneralSecurityException("Invalid share key encoding", e)
        }
        try {
            if (rawKey.size != 32) {
                throw GeneralSecurityException("Refusing share key that is not 256 bits")
            }
            if (sealed.size < NONCE_BYTES + 16) {
                throw GeneralSecurityException("Share ciphertext too short")
            }
            val iv = sealed.copyOfRange(0, NONCE_BYTES)
            val ct = sealed.copyOfRange(NONCE_BYTES, sealed.size)
            return IdentityCrypto.aesGcmDecrypt(rawKey, iv, ct, null)
        } finally {
            rawKey.fill(0)
        }
    }

    internal fun contentAad(containerId: String, boundId: String, kind: ContentKind): ByteArray {
        val fields = listOf(CONTENT_V2_LABEL, containerId, boundId, kind.wire)
            .map { it.toByteArray(StandardCharsets.UTF_8) }
        val total = fields.sumOf { 2 + it.size }
        val buf = ByteBuffer.allocate(total)
        for (field in fields) {
            require(field.size <= 0xFFFF) { "AAD field too long" }
            buf.putShort(field.size.toShort())
            buf.put(field)
        }
        return buf.array()
    }

    private fun deriveSubkey(contentKey: ByteArray, containerId: String, info: ByteArray): ByteArray =
        LoginDerivation.hkdfSha256(
            ikm = contentKey,
            info = info,
            length = 32,
            salt = Ids.requireBytes("cnt", containerId),
        )

    private fun checkBound(containerId: String, boundId: String, kind: ContentKind) {
        require(Ids.isValid("cnt", containerId)) { "Invalid container ID" }
        val ok = when (kind) {
            ContentKind.CONTAINER_META, ContentKind.SHARE_LABEL -> boundId == containerId
            ContentKind.OBJECT, ContentKind.COMMENT, ContentKind.ATTACHMENT, ContentKind.ATTACHMENT_META ->
                Ids.isValid("obj", boundId)
        }
        require(ok) { "Invalid bound ID for $kind" }
    }
}
