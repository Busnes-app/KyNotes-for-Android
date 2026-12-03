package org.kysecurity.notes.core

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator
import org.bouncycastle.crypto.modes.GCMBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.SecureRandom
import java.text.Normalizer

class IdentityKeyPair(
    val privateKey: ByteArray,
    val publicKey: ByteArray,
) : AutoCloseable {
    val isPq: Boolean get() = publicKey.size == IdentityCrypto.PQ_PUBLIC_BYTES && publicKey[0] == 4.toByte()

    override fun close() {
        privateKey.fill(0)
    }
}

/**
 * KyNotes identity encoding, password wrap, and 128-bit Crockford base32 recovery-code wrap,
 * matching `kynotes-server/internal/teamkeys/pq.go`, `identity.go`, and `web/src/recovery.ts`.
 */
object IdentityCrypto {
    const val LEGACY_KEY_BYTES = 32
    const val PQ_PUBLIC_BYTES = 1 + 32 + PqCrypto.XWING_PUBLIC_BYTES + 2000 // 3249
    const val PQ_PRIVATE_BYTES = 129 + PQ_PUBLIC_BYTES // 3378
    const val IDENTITY_WRAP_ALG = "aes-256-gcm"
    const val LEGACY_WRAPPED_IDENTITY_BYTES = 12 + 32 + 16 // 60
    const val PQ_WRAPPED_IDENTITY_BYTES = 12 + PQ_PRIVATE_BYTES + 16 // 3406

    const val RECOVERY_ALG = "pbkdf2-sha256-600000/aes-256-gcm"
    const val RECOVERY_ITERATIONS = 600_000
    const val RECOVERY_SECRET_BYTES = 16
    const val RECOVERY_SALT_BYTES = 16
    const val RECOVERY_NONCE_BYTES = 12
    const val LEGACY_RECOVERY_BYTES = 16 + 12 + 32 + 16 // 76
    const val PQ_RECOVERY_BYTES = 16 + 12 + PQ_PRIVATE_BYTES + 16 // 3422

    private const val RECOVERY_SYMBOLS = 28
    private const val CROCKFORD_UPPER = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    private val IDENTITY_LABEL = "kynotes/identity/v1".toByteArray(StandardCharsets.US_ASCII)
    private val RECOVERY_CODE_LABEL = "kynotes/recovery-code/v1".toByteArray(StandardCharsets.US_ASCII)
    private val RECOVERY_KEK_LABEL = "kynotes/recovery-kek/v1".toByteArray(StandardCharsets.US_ASCII)
    private val RECOVERY_WRAP_LABEL = "kynotes/identity-recovery/v1".toByteArray(StandardCharsets.US_ASCII)

    fun isPqPublic(key: ByteArray): Boolean = key.size == PQ_PUBLIC_BYTES && key[0] == 4.toByte()

    fun validatePublicIdentity(publicKey: ByteArray) {
        if (publicKey.size == LEGACY_KEY_BYTES) {
            X25519PublicKeyParameters(publicKey, 0)
            return
        }
        require(isPqPublic(publicKey)) { "Invalid public identity encoding" }
        X25519PublicKeyParameters(publicKey, 1)
        PqCrypto.xwingValidatePublicKey(publicKey.copyOfRange(33, 33 + PqCrypto.XWING_PUBLIC_BYTES))
        PqCrypto.hybridsigValidatePublicKey(publicKey.copyOfRange(33 + PqCrypto.XWING_PUBLIC_BYTES, PQ_PUBLIC_BYTES))
    }

    fun generatePqIdentity(
        legacyX25519Seed: ByteArray? = null,
        random: SecureRandom = SecureRandom(),
    ): IdentityKeyPair {
        val legacy = legacyX25519Seed?.copyOf() ?: ByteArray(32).also { random.nextBytes(it) }
        require(legacy.size == 32) { "Legacy X25519 key must be 32 bytes" }
        val legacyPub = X25519PrivateKeyParameters(legacy, 0).generatePublicKey().encoded
        val xwing = PqCrypto.xwingGenerate(random)
        val hybrid = PqCrypto.hybridsigGenerate(random)
        val publicKey = PqCrypto.concatBytes(byteArrayOf(4), legacyPub, xwing.publicKey, hybrid.publicKey)
        val privateKey = PqCrypto.concatBytes(
            byteArrayOf(4),
            legacy,
            xwing.seed,
            hybrid.mldsaSeed,
            hybrid.ed25519Seed,
            publicKey,
        )
        legacy.fill(0)
        xwing.seed.fill(0)
        hybrid.mldsaSeed.fill(0)
        hybrid.ed25519Seed.fill(0)
        return IdentityKeyPair(privateKey = privateKey, publicKey = publicKey)
    }

    /** Validates every component of a legacy or PQ private identity against its public encoding. */
    fun identityPublic(privateKey: ByteArray): ByteArray {
        if (privateKey.size == LEGACY_KEY_BYTES) {
            return X25519PrivateKeyParameters(privateKey, 0).generatePublicKey().encoded
        }
        require(privateKey.size == PQ_PRIVATE_BYTES && privateKey[0] == 4.toByte()) {
            "Invalid identity private key"
        }
        val legacyPub = X25519PrivateKeyParameters(privateKey, 1).generatePublicKey().encoded
        val xwing = PqCrypto.xwingFromSeed(privateKey.copyOfRange(33, 65))
        val hybrid = PqCrypto.hybridsigFromSeeds(
            privateKey.copyOfRange(65, 97),
            privateKey.copyOfRange(97, 129),
        )
        val expectedPub = PqCrypto.concatBytes(byteArrayOf(4), legacyPub, xwing.publicKey, hybrid.publicKey)
        val embeddedPub = privateKey.copyOfRange(129, PQ_PRIVATE_BYTES)
        xwing.seed.fill(0)
        hybrid.mldsaSeed.fill(0)
        hybrid.ed25519Seed.fill(0)
        if (!MessageDigest.isEqual(expectedPub, embeddedPub)) {
            throw GeneralSecurityException("Identity private/public key mismatch")
        }
        return expectedPub
    }

    fun wrapIdentity(
        userKek: ByteArray,
        privateKey: ByteArray,
        userId: String,
        nonce: ByteArray? = null,
        random: SecureRandom = SecureRandom(),
    ): ByteArray {
        require(userKek.size == 32) { "userKEK must be 32 bytes" }
        require(privateKey.size == LEGACY_KEY_BYTES || privateKey.size == PQ_PRIVATE_BYTES) {
            "Invalid identity private key length"
        }
        val iv = nonce?.copyOf() ?: ByteArray(12).also { random.nextBytes(it) }
        require(iv.size == 12) { "Nonce must be 12 bytes" }
        val aad = PqCrypto.concatBytes(IDENTITY_LABEL, Ids.requireBytes("usr", userId))
        val ct = aesGcmEncrypt(userKek, iv, privateKey, aad)
        return PqCrypto.concatBytes(iv, ct)
    }

    fun unwrapIdentity(userKek: ByteArray, wrapped: ByteArray, userId: String): IdentityKeyPair {
        require(userKek.size == 32) { "userKEK must be 32 bytes" }
        require(wrapped.size == LEGACY_WRAPPED_IDENTITY_BYTES || wrapped.size == PQ_WRAPPED_IDENTITY_BYTES) {
            "Invalid wrapped identity length: ${wrapped.size}"
        }
        val aad = PqCrypto.concatBytes(IDENTITY_LABEL, Ids.requireBytes("usr", userId))
        val iv = wrapped.copyOfRange(0, 12)
        val ct = wrapped.copyOfRange(12, wrapped.size)
        val privateKey = aesGcmDecrypt(userKek, iv, ct, aad)
        val publicKey = try {
            identityPublic(privateKey)
        } catch (t: Throwable) {
            privateKey.fill(0)
            throw t
        }
        return IdentityKeyPair(privateKey = privateKey, publicKey = publicKey)
    }

    fun newRecoverySecret(random: SecureRandom = SecureRandom()): Pair<String, ByteArray> {
        val secret = ByteArray(RECOVERY_SECRET_BYTES)
        random.nextBytes(secret)
        return formatRecoveryCode(secret) to secret
    }

    fun formatRecoveryCode(secret: ByteArray): String {
        require(secret.size == RECOVERY_SECRET_BYTES) { "Recovery secret must be 16 bytes" }
        val checksum = recoveryChecksum(secret)
        var value = BigInteger(1, secret).shiftLeft(10).or(BigInteger.valueOf(checksum.toLong()))
        val mask = BigInteger.valueOf(31L)
        val chars = CharArray(RECOVERY_SYMBOLS)
        for (i in RECOVERY_SYMBOLS - 1 downTo 0) {
            chars[i] = CROCKFORD_UPPER[value.and(mask).toInt()]
            value = value.shiftRight(5)
        }
        return String(chars).chunked(4).joinToString("-")
    }

    fun parseRecoveryCode(input: String): ByteArray {
        val normalized = Normalizer.normalize(input, Normalizer.Form.NFKC)
            .uppercase()
            .replace(Regex("""[\s-]"""), "")
            .replace('I', '1')
            .replace('L', '1')
            .replace('O', '0')
        if (normalized.length != RECOVERY_SYMBOLS) {
            throw IllegalArgumentException("Check the recovery code: a character is wrong or missing.")
        }
        var value = BigInteger.ZERO
        for (c in normalized) {
            val idx = CROCKFORD_UPPER.indexOf(c)
            if (idx < 0) throw IllegalArgumentException("Check the recovery code: a character is wrong or missing.")
            value = value.shiftLeft(5).or(BigInteger.valueOf(idx.toLong()))
        }
        if (value.shiftRight(138) != BigInteger.ZERO) {
            throw IllegalArgumentException("Check the recovery code: a character is wrong or missing.")
        }
        val expectedCheck = value.and(BigInteger.valueOf(1023L)).toInt()
        var body = value.shiftRight(10)
        val secret = ByteArray(RECOVERY_SECRET_BYTES)
        val byteMask = BigInteger.valueOf(0xFFL)
        for (i in RECOVERY_SECRET_BYTES - 1 downTo 0) {
            secret[i] = body.and(byteMask).toByte()
            body = body.shiftRight(8)
        }
        if (recoveryChecksum(secret) != expectedCheck) {
            secret.fill(0)
            throw IllegalArgumentException("Check the recovery code: a character is wrong or missing.")
        }
        return secret
    }

    fun deriveRecoveryKek(secret: ByteArray, salt: ByteArray): ByteArray {
        require(secret.size == RECOVERY_SECRET_BYTES) { "Recovery secret must be 16 bytes" }
        require(salt.size == RECOVERY_SALT_BYTES) { "Recovery salt must be 16 bytes" }
        val labelledSalt = PqCrypto.concatBytes(RECOVERY_KEK_LABEL, salt)
        val gen = PKCS5S2ParametersGenerator(SHA256Digest())
        gen.init(secret, labelledSalt, RECOVERY_ITERATIONS)
        return (gen.generateDerivedMacParameters(256) as KeyParameter).key
    }

    fun sealRecovery(
        secret: ByteArray,
        privateKey: ByteArray,
        userId: String,
        salt: ByteArray? = null,
        nonce: ByteArray? = null,
        random: SecureRandom = SecureRandom(),
    ): ByteArray {
        require(secret.size == RECOVERY_SECRET_BYTES) { "Invalid recovery secret length" }
        require(privateKey.size == LEGACY_KEY_BYTES || privateKey.size == PQ_PRIVATE_BYTES) {
            "Invalid private key length"
        }
        val actualSalt = salt?.copyOf() ?: ByteArray(RECOVERY_SALT_BYTES).also { random.nextBytes(it) }
        val actualNonce = nonce?.copyOf() ?: ByteArray(RECOVERY_NONCE_BYTES).also { random.nextBytes(it) }
        require(actualSalt.size == RECOVERY_SALT_BYTES && actualNonce.size == RECOVERY_NONCE_BYTES) {
            "Invalid recovery salt or nonce length"
        }
        val pub = identityPublic(privateKey)
        val aad = PqCrypto.concatBytes(RECOVERY_WRAP_LABEL, Ids.requireBytes("usr", userId), pub)
        val kek = deriveRecoveryKek(secret, actualSalt)
        return try {
            val ct = aesGcmEncrypt(kek, actualNonce, privateKey, aad)
            PqCrypto.concatBytes(actualSalt, actualNonce, ct)
        } finally {
            kek.fill(0)
        }
    }

    fun openRecovery(
        secret: ByteArray,
        wrapped: ByteArray,
        userId: String,
        expectedPublicKey: ByteArray,
    ): IdentityKeyPair {
        require(secret.size == RECOVERY_SECRET_BYTES) { "Invalid recovery secret length" }
        require(wrapped.size == LEGACY_RECOVERY_BYTES || wrapped.size == PQ_RECOVERY_BYTES) {
            "Invalid recovery copy length: ${wrapped.size}"
        }
        validatePublicIdentity(expectedPublicKey)
        val salt = wrapped.copyOfRange(0, RECOVERY_SALT_BYTES)
        val nonce = wrapped.copyOfRange(RECOVERY_SALT_BYTES, RECOVERY_SALT_BYTES + RECOVERY_NONCE_BYTES)
        val ct = wrapped.copyOfRange(RECOVERY_SALT_BYTES + RECOVERY_NONCE_BYTES, wrapped.size)
        val aad = PqCrypto.concatBytes(RECOVERY_WRAP_LABEL, Ids.requireBytes("usr", userId), expectedPublicKey)
        val kek = deriveRecoveryKek(secret, salt)
        val privateKey = try {
            aesGcmDecrypt(kek, nonce, ct, aad)
        } finally {
            kek.fill(0)
        }
        val derivedPub = try {
            identityPublic(privateKey)
        } catch (t: Throwable) {
            privateKey.fill(0)
            throw t
        }
        if (!MessageDigest.isEqual(derivedPub, expectedPublicKey)) {
            privateKey.fill(0)
            throw GeneralSecurityException("Recovered identity does not match server public key")
        }
        return IdentityKeyPair(privateKey = privateKey, publicKey = derivedPub)
    }

    private fun recoveryChecksum(secret: ByteArray): Int {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(RECOVERY_CODE_LABEL)
        md.update(secret)
        val sum = md.digest()
        return ((sum[0].toInt() and 0xFF) shl 2) or ((sum[1].toInt() and 0xFF) ushr 6)
    }

    internal fun aesGcmEncrypt(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, aad: ByteArray?): ByteArray {
        require(key.size == 32) { "AES-256-GCM requires a 32-byte key" }
        require(nonce.size == 12) { "AES-GCM requires a 12-byte nonce" }
        val gcm = GCMBlockCipher.newInstance(AESEngine.newInstance())
        gcm.init(true, AEADParameters(KeyParameter(key), 128, nonce, aad))
        val out = ByteArray(gcm.getOutputSize(plaintext.size))
        var len = gcm.processBytes(plaintext, 0, plaintext.size, out, 0)
        len += gcm.doFinal(out, len)
        return if (len == out.size) out else out.copyOf(len)
    }

    internal fun aesGcmDecrypt(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, aad: ByteArray?): ByteArray {
        require(key.size == 32) { "AES-256-GCM requires a 32-byte key" }
        require(nonce.size == 12) { "AES-GCM requires a 12-byte nonce" }
        if (ciphertext.size < 16) throw GeneralSecurityException("Ciphertext too short")
        val gcm = GCMBlockCipher.newInstance(AESEngine.newInstance())
        gcm.init(false, AEADParameters(KeyParameter(key), 128, nonce, aad))
        val out = ByteArray(gcm.getOutputSize(ciphertext.size))
        return try {
            var len = gcm.processBytes(ciphertext, 0, ciphertext.size, out, 0)
            len += gcm.doFinal(out, len)
            if (len == out.size) out else out.copyOf(len)
        } catch (e: Exception) {
            out.fill(0)
            throw GeneralSecurityException("Unable to decrypt: invalid key or tampered ciphertext", e)
        }
    }
}
