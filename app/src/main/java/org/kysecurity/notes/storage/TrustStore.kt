package org.kysecurity.notes.storage

import android.content.Context
import org.json.JSONObject
import org.kysecurity.notes.core.TrustState
import org.kysecurity.notes.core.TrustStateCodec
import java.io.File
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.MessageDigest

/**
 * Durable Keystore-sealed store for per-(origin, userId) container trust floors, steward identity
 * pins, and authorized steward sets.
 *
 * Stored separately from [EncryptedNoteCache] so ordinary sign-out wipes disposable note plaintext
 * without discarding rollback floors or established steward approvals.
 */
class TrustStore internal constructor(
    private val dir: File,
    private val sealBytes: (ByteArray, ByteArray) -> ByteArray,
    private val openBytes: (ByteArray, ByteArray) -> ByteArray,
) {
    private constructor(dir: File, cipher: KeystoreCipher) : this(dir, cipher::seal, cipher::open)

    constructor(context: Context) : this(
        File(context.filesDir, "kynotes_trust").apply { mkdirs() },
        KeystoreCipher(KEY_ALIAS),
    )

    @Synchronized
    fun load(origin: String, userId: String): TrustState {
        val normOrigin = normalizeOrigin(origin)
        if (normOrigin.isEmpty() || userId.isBlank()) return TrustState()
        val file = fileFor(normOrigin, userId)
        if (!file.exists()) return TrustState()
        val raw = try {
            openBytes(file.readBytes(), aadFor(normOrigin, userId))
        } catch (e: Exception) {
            throw GeneralSecurityException("Stored trust pins could not be decrypted", e)
        }
        val wrapper = try {
            JSONObject(String(raw, StandardCharsets.UTF_8))
        } finally {
            raw.fill(0)
        }
        if (wrapper.optString("origin") != normOrigin || wrapper.optString("userId") != userId) {
            throw GeneralSecurityException("Stored trust pins do not match account scope")
        }
        val trustJson = wrapper.optJSONObject("trust")?.toString()
            ?: throw GeneralSecurityException("Stored trust pins are malformed")
        return TrustStateCodec.parse(trustJson, userId)
    }

    @Synchronized
    fun save(origin: String, userId: String, trust: TrustState) {
        val normOrigin = normalizeOrigin(origin)
        if (normOrigin.isEmpty() || userId.isBlank()) return
        val wrapper = JSONObject()
            .put("origin", normOrigin)
            .put("userId", userId)
            .put("trust", JSONObject(TrustStateCodec.serialize(trust)))
            .toString()
        val plaintext = wrapper.toByteArray(StandardCharsets.UTF_8)
        try {
            val sealed = sealBytes(plaintext, aadFor(normOrigin, userId))
            val target = fileFor(normOrigin, userId)
            val tmp = File(dir, "${target.name}.tmp")
            var replaced = false
            try {
                FileOutputStream(tmp).use { out ->
                    out.write(sealed)
                    out.flush()
                    out.fd.sync()
                }
                EncryptedNoteCache.atomicReplaceFile(tmp, target)
                replaced = true
            } finally {
                if (!replaced && tmp.exists()) {
                    tmp.delete()
                }
            }
        } finally {
            plaintext.fill(0)
        }
    }

    private fun normalizeOrigin(origin: String): String = origin.trim().trimEnd('/').lowercase()

    private fun fileFor(normOrigin: String, userId: String): File {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("$normOrigin\u0000$userId".toByteArray(StandardCharsets.UTF_8))
        val hex = StringBuilder(digest.size * 2)
        for (b in digest) {
            hex.append(Character.forDigit((b.toInt() ushr 4) and 0xF, 16))
            hex.append(Character.forDigit(b.toInt() and 0xF, 16))
        }
        return File(dir, "trust_$hex.sealed")
    }

    private fun aadFor(normOrigin: String, userId: String): ByteArray =
        "org.kysecurity.notes/trust/v1/$normOrigin/$userId".toByteArray(StandardCharsets.UTF_8)

    companion object {
        private const val KEY_ALIAS = "org.kysecurity.notes.trust.v1"
    }
}
