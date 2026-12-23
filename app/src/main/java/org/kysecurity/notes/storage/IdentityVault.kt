package org.kysecurity.notes.storage

import android.content.Context
import android.security.keystore.KeyPermanentlyInvalidatedException
import org.json.JSONObject
import org.kysecurity.notes.core.IdentityCrypto
import org.kysecurity.notes.core.IdentityKeyPair
import org.kysecurity.notes.core.deleteFully
import org.kysecurity.notes.core.writeDurably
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
class IdentityVault internal constructor(
    private val file: File,
    private val sealBytes: (ByteArray, ByteArray) -> ByteArray,
    private val openBytes: (ByteArray, ByteArray) -> ByteArray,
) {
    private constructor(file: File, cipher: KeystoreCipher) : this(file, cipher::seal, cipher::open)

    constructor(context: Context) : this(File(context.filesDir, "kynotes_identity.sealed"), KeystoreCipher(KEY_ALIAS))

    @Synchronized
    fun load(expectedUserId: String): HeldIdentity? {
        if (!file.exists()) return null
        return try {
            val raw = openBytes(file.readBytes(), aadFor(expectedUserId))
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
            writeDurably(file, sealBytes(plaintext, aadFor(identity.userId)))
        } finally {
            plaintext.fill(0)
        }
    }

    @Synchronized
    fun clear() {
        if (file.exists()) file.delete()
    }

    /**
     * Deletes the identity unless it is sealed to another user. False if it is left behind, also
     * while the Keystore can't say whose it is: a passing fault must not cost another account's key.
     */
    @Synchronized
    fun clearFor(userId: String): Boolean {
        if (!file.exists()) return true
        try {
            openBytes(file.readBytes(), aadFor(userId)).fill(0)
        } catch (_: AEADBadTagException) {
            return true
        } catch (e: Exception) {
            if (!goneForGood(e)) return false
        }
        return deleteFully(file)
    }

    /** No one can ever open the file: its key is gone, or it was cut short ([KeystoreCipher] refuses its shape). */
    private fun goneForGood(e: Exception): Boolean =
        e is KeyPermanentlyInvalidatedException || e is KeystoreKeyMissingException || e is IllegalArgumentException

    private fun aadFor(userId: String): ByteArray =
        "org.kysecurity.notes/identity/v1/$userId".toByteArray(StandardCharsets.UTF_8)

    companion object {
        private const val KEY_ALIAS = "org.kysecurity.notes.identity.v1"
    }
}
