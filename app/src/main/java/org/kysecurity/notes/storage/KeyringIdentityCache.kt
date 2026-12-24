package org.kysecurity.notes.storage

import android.content.Context
import org.json.JSONObject
import org.kysecurity.notes.core.ServerIdentityRecord
import org.kysecurity.notes.core.deleteFully
import org.kysecurity.notes.core.deleteWithTemp
import org.kysecurity.notes.core.keyring.KeyringOriginPolicy
import org.kysecurity.notes.core.keyring.KeyringProtocol
import java.io.File
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/**
 * Caches ONLY the server's `keyring/1`-encrypted identity envelope (ciphertext + public key +
 * deviceId + orgId — NEVER the unwrapped PQ private key) in `noBackupFilesDir`, scoped to
 * `(origin, userId)`. Lets cold-start unlock succeed offline once [KeyringSubkeyStore] unwraps
 * the 32-byte subkey under `setUnlockedDeviceRequired(true)` (and D1 auth when enabled).
 */
class KeyringIdentityCache(internal val dir: File) {
    constructor(context: Context) : this(File(context.noBackupFilesDir, DIR_NAME))

    @Synchronized
    fun load(origin: String, userId: String): ServerIdentityRecord? {
        val norm = KeyringOriginPolicy.normalizeOrigin(origin)
        if (norm.isBlank() || userId.isBlank()) return null
        val file = fileFor(norm, userId)
        if (!file.exists()) return null
        return runCatching {
            val json = JSONObject(String(file.readBytes(), StandardCharsets.UTF_8))
            if (json.optString("origin") != norm || json.optString("userId") != userId) return null
            val wrapAlg = json.optString("wrapAlg", "")
            val wrapped = json.optString("wrappedPrivateKey", "")
            val pub = json.optString("publicKey", "")
            if (wrapAlg != KeyringProtocol.WRAP_ALG_KEYRING_V1 || wrapped.isBlank() || pub.isBlank()) return null
            ServerIdentityRecord(
                deviceId = json.optString("deviceId", ""),
                orgId = json.optString("orgId", ""),
                publicKeyBase64 = pub,
                wrapAlg = wrapAlg,
                wrappedPrivateKeyBase64 = wrapped,
                recoveryId = null,
            )
        }.getOrNull()
    }

    @Synchronized
    fun save(origin: String, userId: String, record: ServerIdentityRecord) {
        val norm = KeyringOriginPolicy.normalizeOrigin(origin)
        if (norm.isBlank() || userId.isBlank()) return
        require(record.wrapAlg == KeyringProtocol.WRAP_ALG_KEYRING_V1 && !record.wrappedPrivateKeyBase64.isNullOrBlank()) {
            "KeyringIdentityCache only persists keyring/1 envelopes."
        }
        dir.mkdirs()
        val payload = JSONObject()
            .put("origin", norm)
            .put("userId", userId)
            .put("deviceId", record.deviceId)
            .put("orgId", record.orgId)
            .put("publicKey", record.publicKeyBase64)
            .put("wrapAlg", record.wrapAlg)
            .put("wrappedPrivateKey", record.wrappedPrivateKeyBase64)
            .toString()
            .toByteArray(StandardCharsets.UTF_8)
        val target = fileFor(norm, userId)
        val tmp = File(dir, "${target.name}.tmp")
        FileOutputStream(tmp).use { out ->
            out.write(payload)
            out.fd.sync()
        }
        if (!tmp.renameTo(target)) {
            target.writeBytes(payload)
            tmp.delete()
        }
    }

    @Synchronized
    fun clear(origin: String, userId: String): Boolean {
        val norm = KeyringOriginPolicy.normalizeOrigin(origin)
        if (norm.isBlank() || userId.isBlank()) return true
        return deleteWithTemp(fileFor(norm, userId))
    }

    /** False if any is left. */
    @Synchronized
    fun clearAll(): Boolean = dir.listFiles().orEmpty().map(::deleteFully).all { it }

    private fun fileFor(normOrigin: String, userId: String): File {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("$normOrigin\u0000$userId".toByteArray(StandardCharsets.UTF_8))
        val hex = digest.joinToString("") { "%02x".format(it) }
        return File(dir, "id_$hex.json")
    }

    companion object {
        private const val DIR_NAME = "keyring_identity_cache"
    }
}
