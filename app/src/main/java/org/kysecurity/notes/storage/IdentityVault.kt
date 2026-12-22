package org.kysecurity.notes.storage

import android.content.Context
import org.json.JSONObject
import org.kysecurity.notes.core.IdentityCrypto
import org.kysecurity.notes.core.IdentityKeyPair
import org.kysecurity.notes.core.deleteFully
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.Base64
import javax.crypto.AEADBadTagException

class HeldIdentity(
    val userId: String,
    val deviceId: String,
    val orgId: String,
    val keyPair: IdentityKeyPair,
) : AutoCloseable {
    override fun close() {
        keyPair.close()
    }
}

/**
 * Seals the device's unwrapped KyNotes identity key under a hardware-backed Android Keystore
 * AES-256-GCM key (StrongBox when available), bound to [userId] via AAD.
 */
class IdentityVault(context: Context) {
    private val file = File(context.filesDir, "kynotes_identity.sealed")
    private val cipher = KeystoreCipher(KEY_ALIAS)

    @Synchronized
    fun load(expectedUserId: String): HeldIdentity? {
        if (!file.exists()) return null
        return try {
            val raw = cipher.open(file.readBytes(), aadFor(expectedUserId))
            val json = try {
                JSONObject(String(raw, StandardCharsets.UTF_8))
            } finally {
                raw.fill(0)
            }
            val userId = json.getString("userId")
            if (userId != expectedUserId) return null
            val privateKey = Base64.getDecoder().decode(json.getString("privateKey"))
            val publicKey = try {
                IdentityCrypto.identityPublic(privateKey)
            } catch (t: Throwable) {
                privateKey.fill(0)
                throw t
            }
            HeldIdentity(
                userId = userId,
                deviceId = json.optString("deviceId", ""),
                orgId = json.optString("orgId", ""),
                keyPair = IdentityKeyPair(privateKey = privateKey, publicKey = publicKey),
            )
        } catch (_: Exception) {
            null
        }
    }

    @Synchronized
    fun save(identity: HeldIdentity) {
        val json = JSONObject()
            .put("userId", identity.userId)
            .put("deviceId", identity.deviceId)
            .put("orgId", identity.orgId)
            .put("privateKey", Base64.getEncoder().encodeToString(identity.keyPair.privateKey))
            .toString()
        val plaintext = json.toByteArray(StandardCharsets.UTF_8)
        try {
            val sealed = cipher.seal(plaintext, aadFor(identity.userId))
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

    /** Deletes the identity unless it is sealed to another user. False if it is left behind. */
    @Synchronized
    fun clearFor(userId: String): Boolean {
        if (!file.exists()) return true
        try {
            cipher.open(file.readBytes(), aadFor(userId)).fill(0)
        } catch (_: AEADBadTagException) {
            return true
        } catch (_: Exception) {
            // No one can open it; it goes with the account signing out.
        }
        return deleteFully(file)
    }

    private fun aadFor(userId: String): ByteArray =
        "org.kysecurity.notes/identity/v1/$userId".toByteArray(StandardCharsets.UTF_8)

    companion object {
        private const val KEY_ALIAS = "org.kysecurity.notes.identity.v1"
    }
}
