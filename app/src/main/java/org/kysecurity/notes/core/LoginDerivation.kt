package org.kysecurity.notes.core

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter
import java.nio.charset.StandardCharsets
import java.util.Base64

/**
 * Password-to-login-secret and user-KEK derivation matching `kynotes-server/web/src/crypto.ts`
 * and `kynotes-server/internal/auth/derive.go`.
 *
 * One PBKDF2-HMAC-SHA256 pass stretches the password to 32 bytes, then two domain-separated
 * HKDF-SHA256 outputs derive `authSecret` (sent to the server as 64 lowercase hex chars) and
 * `userKEK` (kept only on the device to unwrap the encrypted identity).
 */
class LoginKeys(
    val authSecret: String,
    val userKek: ByteArray,
) : AutoCloseable {
    override fun close() {
        userKek.fill(0)
    }
}

object LoginDerivation {
    const val DEFAULT_FLOOR_ITERATIONS = 600_000
    const val LEGACY_MIN_ITERATIONS = 100_000
    const val MAX_ITERATIONS = 5_000_000

    private val AUTH_INFO = "kynotes/auth/v1".toByteArray(StandardCharsets.UTF_8)
    private val USER_KEK_INFO = "kynotes/user-kek/v1".toByteArray(StandardCharsets.UTF_8)
    private val HEX = "0123456789abcdef".toCharArray()

    fun deriveLoginKeys(
        password: CharArray,
        loginSaltBase64: String,
        iterations: Int,
        floor: Int = DEFAULT_FLOOR_ITERATIONS,
    ): LoginKeys {
        require(iterations >= floor) {
            "Server asked for too few password iterations ($iterations < $floor); refusing to sign in."
        }
        require(iterations <= MAX_ITERATIONS) {
            "Server asked for excessive password iterations ($iterations); refusing to sign in."
        }
        val salt = try {
            Base64.getDecoder().decode(loginSaltBase64.trim())
        } catch (e: IllegalArgumentException) {
            throw IllegalArgumentException("Invalid login salt encoding", e)
        }
        require(salt.size in 16..64) {
            "Server returned an invalid login salt length (${salt.size})"
        }
        val passwordBytes = String(password).toByteArray(StandardCharsets.UTF_8)
        val stretched = ByteArray(32)
        return try {
            val generator = PKCS5S2ParametersGenerator(SHA256Digest())
            generator.init(passwordBytes, salt, iterations)
            val derived = (generator.generateDerivedMacParameters(256) as KeyParameter).key
            try {
                System.arraycopy(derived, 0, stretched, 0, 32)
            } finally {
                derived.fill(0)
            }
            val authBytes = hkdfSha256(stretched, AUTH_INFO, 32)
            val userKek = hkdfSha256(stretched, USER_KEK_INFO, 32)
            try {
                LoginKeys(authSecret = toHex(authBytes), userKek = userKek)
            } finally {
                authBytes.fill(0)
            }
        } finally {
            passwordBytes.fill(0)
            stretched.fill(0)
            salt.fill(0)
        }
    }

    internal fun hkdfSha256(ikm: ByteArray, info: ByteArray, length: Int, salt: ByteArray = ByteArray(0)): ByteArray {
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(HKDFParameters(ikm, salt, info))
        val out = ByteArray(length)
        hkdf.generateBytes(out, 0, length)
        return out
    }

    internal fun toHex(bytes: ByteArray): String {
        val chars = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            chars[i * 2] = HEX[v ushr 4]
            chars[i * 2 + 1] = HEX[v and 0x0F]
        }
        return String(chars)
    }
}
