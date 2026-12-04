package org.kysecurity.notes.core

import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.hpke.HPKE
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.params.ParametersWithRandom
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.MLDSASigner
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.SecureRandom

data class XWingKeyPair(
    val seed: ByteArray,
    val publicKey: ByteArray,
)

data class HybridSigKeyPair(
    val mldsaSeed: ByteArray,
    val ed25519Seed: ByteArray,
    val publicKey: ByteArray,
)

/**
 * Post-quantum primitives matching `ky-primitives/xwing` and `ky-primitives/hybridsig`:
 * - X-Wing: RFC 9180 HPKE Base mode, KEM ML-KEM-768 + X25519 (0x647A), HKDF-SHA256, AES-256-GCM.
 *   Wire format: `0x01 || enc(1120) || ct(len + 16)`.
 * - HybridSig: `mldsa65+ed25519\0` over `D = SHA-256(label || 0x00 || msg)` using ML-DSA-65
 *   (FIPS 204, empty context) and pure Ed25519 (RFC 8032). Both halves must verify.
 */
object PqCrypto {
    const val XWING_SEED_BYTES = 32
    const val XWING_PUBLIC_BYTES = 1216
    const val XWING_ENC_BYTES = 1120
    const val XWING_VERSION: Byte = 1
    const val XWING_OVERHEAD = 1 + XWING_ENC_BYTES + 16

    const val HYBRID_ALG = "mldsa65+ed25519"
    private val HYBRID_TAG = "$HYBRID_ALG\u0000".toByteArray(StandardCharsets.US_ASCII)
    const val MLDSA65_SEED_BYTES = 32
    const val MLDSA65_PUBLIC_BYTES = 1952
    const val MLDSA65_SIG_BYTES = 3309
    const val ED25519_SEED_BYTES = 32
    const val ED25519_PUBLIC_BYTES = 32
    const val ED25519_SIG_BYTES = 64
    val HYBRID_PUBLIC_BYTES = HYBRID_TAG.size + MLDSA65_PUBLIC_BYTES + ED25519_PUBLIC_BYTES // 2000
    val HYBRID_SIGNATURE_BYTES = HYBRID_TAG.size + MLDSA65_SIG_BYTES + ED25519_SIG_BYTES // 3389

    private fun newXWingHpke(): HPKE = HPKE(
        HPKE.mode_base,
        HPKE.kem_X_WING,
        HPKE.kdf_HKDF_SHA256,
        HPKE.aead_AES_GCM256,
    )

    fun xwingGenerate(random: SecureRandom = SecureRandom()): XWingKeyPair {
        val seed = ByteArray(XWING_SEED_BYTES)
        random.nextBytes(seed)
        return xwingFromSeed(seed)
    }

    fun xwingFromSeed(seed: ByteArray): XWingKeyPair {
        require(seed.size == XWING_SEED_BYTES) { "X-Wing seed must be $XWING_SEED_BYTES bytes" }
        val priv = XWingPrivateKeyParameters(seed)
        val pub = priv.publicKeyParameters.encoded
        check(pub.size == XWING_PUBLIC_BYTES) { "Unexpected X-Wing public key size: ${pub.size}" }
        return XWingKeyPair(seed = seed.copyOf(), publicKey = pub)
    }

    fun xwingValidatePublicKey(publicKey: ByteArray) {
        require(publicKey.size == XWING_PUBLIC_BYTES) { "X-Wing public key must be $XWING_PUBLIC_BYTES bytes" }
        newXWingHpke().deserializePublicKey(publicKey)
    }

    fun xwingSeal(
        recipientPublicKey: ByteArray,
        info: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
    ): ByteArray {
        require(recipientPublicKey.size == XWING_PUBLIC_BYTES) { "Invalid X-Wing public key length" }
        require(info.isNotEmpty()) { "X-Wing info must be non-empty" }
        val hpke = newXWingHpke()
        val pkR = hpke.deserializePublicKey(recipientPublicKey)
        val ctx = hpke.setupBaseS(pkR, info)
        val enc = ctx.encapsulation
        check(enc.size == XWING_ENC_BYTES) { "Unexpected X-Wing encapsulation size: ${enc.size}" }
        val ct = try {
            ctx.seal(aad, plaintext)
        } catch (e: InvalidCipherTextException) {
            throw GeneralSecurityException("X-Wing seal failed", e)
        }
        return ByteArray(1 + enc.size + ct.size).apply {
            this[0] = XWING_VERSION
            System.arraycopy(enc, 0, this, 1, enc.size)
            System.arraycopy(ct, 0, this, 1 + enc.size, ct.size)
        }
    }

    fun xwingOpen(
        recipientSeed: ByteArray,
        info: ByteArray,
        aad: ByteArray,
        sealed: ByteArray,
    ): ByteArray {
        require(recipientSeed.size == XWING_SEED_BYTES) { "Invalid X-Wing seed length" }
        require(info.isNotEmpty()) { "X-Wing info must be non-empty" }
        if (sealed.size < XWING_OVERHEAD || sealed[0] != XWING_VERSION) {
            throw GeneralSecurityException("X-Wing message does not open")
        }
        val enc = sealed.copyOfRange(1, 1 + XWING_ENC_BYTES)
        val ct = sealed.copyOfRange(1 + XWING_ENC_BYTES, sealed.size)
        val hpke = newXWingHpke()
        val priv = XWingPrivateKeyParameters(recipientSeed)
        val kp = AsymmetricCipherKeyPair(priv.publicKeyParameters, priv)
        val ctx = hpke.setupBaseR(enc, kp, info)
        return try {
            ctx.open(aad, ct)
        } catch (e: InvalidCipherTextException) {
            throw GeneralSecurityException("X-Wing message does not open", e)
        }
    }

    fun hybridsigGenerate(random: SecureRandom = SecureRandom()): HybridSigKeyPair {
        val mldsaSeed = ByteArray(MLDSA65_SEED_BYTES)
        val edSeed = ByteArray(ED25519_SEED_BYTES)
        random.nextBytes(mldsaSeed)
        random.nextBytes(edSeed)
        return hybridsigFromSeeds(mldsaSeed, edSeed)
    }

    fun hybridsigFromSeeds(mldsaSeed: ByteArray, ed25519Seed: ByteArray): HybridSigKeyPair {
        require(mldsaSeed.size == MLDSA65_SEED_BYTES) { "ML-DSA-65 seed must be $MLDSA65_SEED_BYTES bytes" }
        require(ed25519Seed.size == ED25519_SEED_BYTES) { "Ed25519 seed must be $ED25519_SEED_BYTES bytes" }
        val mldsaPriv = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, mldsaSeed)
        val mldsaPub = mldsaPriv.publicKey
        val edPriv = Ed25519PrivateKeyParameters(ed25519Seed, 0)
        val edPub = edPriv.generatePublicKey().encoded
        check(mldsaPub.size == MLDSA65_PUBLIC_BYTES) { "Unexpected ML-DSA-65 public key size: ${mldsaPub.size}" }
        check(edPub.size == ED25519_PUBLIC_BYTES) { "Unexpected Ed25519 public key size: ${edPub.size}" }
        val pub = concatBytes(HYBRID_TAG, mldsaPub, edPub)
        return HybridSigKeyPair(
            mldsaSeed = mldsaSeed.copyOf(),
            ed25519Seed = ed25519Seed.copyOf(),
            publicKey = pub,
        )
    }

    fun hybridsigValidatePublicKey(publicKey: ByteArray) {
        require(publicKey.size == HYBRID_PUBLIC_BYTES) { "HybridSig public key must be $HYBRID_PUBLIC_BYTES bytes" }
        require(hasHybridTag(publicKey)) { "Unsupported HybridSig algorithm tag" }
        val mldsaPubBytes = publicKey.copyOfRange(HYBRID_TAG.size, HYBRID_TAG.size + MLDSA65_PUBLIC_BYTES)
        val edPubBytes = publicKey.copyOfRange(HYBRID_TAG.size + MLDSA65_PUBLIC_BYTES, HYBRID_PUBLIC_BYTES)
        MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, mldsaPubBytes)
        Ed25519PublicKeyParameters(edPubBytes, 0)
    }

    fun hybridsigSign(
        mldsaSeed: ByteArray,
        ed25519Seed: ByteArray,
        label: String,
        message: ByteArray,
        random: SecureRandom = SecureRandom(),
    ): ByteArray {
        require(mldsaSeed.size == MLDSA65_SEED_BYTES) { "Invalid ML-DSA-65 seed length" }
        require(ed25519Seed.size == ED25519_SEED_BYTES) { "Invalid Ed25519 seed length" }
        val digest = hybridDigest(label, message)
        val mldsaPriv = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, mldsaSeed)
        val mldsaSigner = MLDSASigner()
        mldsaSigner.init(true, ParametersWithRandom(mldsaPriv, random))
        mldsaSigner.update(digest, 0, digest.size)
        val mldsaSig = mldsaSigner.generateSignature()
        check(mldsaSig.size == MLDSA65_SIG_BYTES) { "Unexpected ML-DSA-65 signature size: ${mldsaSig.size}" }

        val edPriv = Ed25519PrivateKeyParameters(ed25519Seed, 0)
        val edSigner = Ed25519Signer()
        edSigner.init(true, edPriv)
        edSigner.update(digest, 0, digest.size)
        val edSig = edSigner.generateSignature()
        check(edSig.size == ED25519_SIG_BYTES) { "Unexpected Ed25519 signature size: ${edSig.size}" }

        return concatBytes(HYBRID_TAG, mldsaSig, edSig)
    }

    fun hybridsigVerify(
        publicKey: ByteArray,
        label: String,
        message: ByteArray,
        signature: ByteArray,
    ): Boolean {
        if (publicKey.size != HYBRID_PUBLIC_BYTES || !hasHybridTag(publicKey)) return false
        if (signature.size != HYBRID_SIGNATURE_BYTES || !hasHybridTag(signature)) return false
        val digest = try {
            hybridDigest(label, message)
        } catch (_: IllegalArgumentException) {
            return false
        }
        val mldsaPubBytes = publicKey.copyOfRange(HYBRID_TAG.size, HYBRID_TAG.size + MLDSA65_PUBLIC_BYTES)
        val edPubBytes = publicKey.copyOfRange(HYBRID_TAG.size + MLDSA65_PUBLIC_BYTES, HYBRID_PUBLIC_BYTES)
        val mldsaSig = signature.copyOfRange(HYBRID_TAG.size, HYBRID_TAG.size + MLDSA65_SIG_BYTES)
        val edSig = signature.copyOfRange(HYBRID_TAG.size + MLDSA65_SIG_BYTES, HYBRID_SIGNATURE_BYTES)

        val mldsaOk = try {
            val mldsaPub = MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, mldsaPubBytes)
            val mldsaSigner = MLDSASigner()
            mldsaSigner.init(false, mldsaPub)
            mldsaSigner.update(digest, 0, digest.size)
            mldsaSigner.verifySignature(mldsaSig)
        } catch (_: Exception) {
            false
        }
        val edOk = try {
            val edPub = Ed25519PublicKeyParameters(edPubBytes, 0)
            val edSigner = Ed25519Signer()
            edSigner.init(false, edPub)
            edSigner.update(digest, 0, digest.size)
            edSigner.verifySignature(edSig)
        } catch (_: Exception) {
            false
        }
        return mldsaOk && edOk
    }

    private fun hybridDigest(label: String, message: ByteArray): ByteArray {
        require(label.isNotEmpty() && !label.contains('\u0000')) {
            "HybridSig label must be non-empty and contain no NUL byte"
        }
        val md = MessageDigest.getInstance("SHA-256")
        md.update(label.toByteArray(StandardCharsets.UTF_8))
        md.update(0)
        md.update(message)
        return md.digest()
    }

    private fun hasHybridTag(bytes: ByteArray): Boolean {
        if (bytes.size < HYBRID_TAG.size) return false
        var diff = 0
        for (i in HYBRID_TAG.indices) diff = diff or (bytes[i].toInt() xor HYBRID_TAG[i].toInt())
        return diff == 0
    }

    internal fun concatBytes(vararg parts: ByteArray): ByteArray {
        val total = parts.sumOf { it.size }
        val out = ByteArray(total)
        var pos = 0
        for (p in parts) {
            System.arraycopy(p, 0, out, pos, p.size)
            pos += p.size
        }
        return out
    }
}
