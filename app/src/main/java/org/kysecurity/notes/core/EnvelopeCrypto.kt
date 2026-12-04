package org.kysecurity.notes.core

import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.hpke.HPKE
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException

/**
 * Notebook container-key envelopes matching `kynotes-server/internal/teamkeys/pq.go`,
 * `envelope.go`, and `envelope_legacy.go`.
 *
 * Writes use v4 (`hpke-base-xwing-647a-hkdfsha256-aes256gcm-hybridsig`) exclusively.
 * Reads accept v4, plus stored v3 (HPKE Auth X25519) and v2 (legacy X25519) envelopes.
 */
object EnvelopeCrypto {
    const val PQ_ENVELOPE_ALG = "hpke-base-xwing-647a-hkdfsha256-aes256gcm-hybridsig"
    const val AUTH_ENVELOPE_ALG = "hpke-auth-x25519-hkdfsha256-chacha20poly1305"
    const val LEGACY_ENVELOPE_ALG = "x25519-hkdf-sha256-chacha20poly1305"

    val PQ_ENVELOPE_BYTES = 1 + Ids.LENGTH + PqCrypto.XWING_OVERHEAD + 32 + PqCrypto.HYBRID_SIGNATURE_BYTES // 4589
    const val AUTH_ENVELOPE_BYTES = 1 + Ids.LENGTH + 32 + 48 // 111
    const val LEGACY_ENVELOPE_BYTES = 1 + Ids.LENGTH + 32 + 12 + 48 // 123

    private val V4_LABEL = "kynotes/envelope/v4\u0000".toByteArray(StandardCharsets.US_ASCII)
    private const val V4_SIGN_LABEL = "kynotes/envelope/v4/sender"
    private val V3_LABEL = "kynotes/envelope/v3".toByteArray(StandardCharsets.US_ASCII)
    private val V2_LABEL = "kynotes/envelope/v2".toByteArray(StandardCharsets.US_ASCII)

    fun envelopeSender(alg: String, envelope: ByteArray): String {
        val (version, expectedSize) = when (alg) {
            PQ_ENVELOPE_ALG -> 4.toByte() to PQ_ENVELOPE_BYTES
            AUTH_ENVELOPE_ALG -> 3.toByte() to AUTH_ENVELOPE_BYTES
            LEGACY_ENVELOPE_ALG -> 2.toByte() to LEGACY_ENVELOPE_BYTES
            else -> throw IllegalArgumentException("Unsupported envelope algorithm: $alg")
        }
        require(envelope.size == expectedSize && envelope[0] == version) {
            "Malformed $alg envelope"
        }
        val senderId = String(envelope, 1, Ids.LENGTH, StandardCharsets.US_ASCII)
        require(Ids.isValid("dev", senderId)) { "Invalid sender device ID in envelope" }
        return senderId
    }

    fun pqContext(
        orgId: String,
        containerId: String,
        generation: Long,
        recipientDeviceId: String,
        senderDeviceId: String,
    ): ByteArray {
        val orgBytes = orgId.toByteArray(StandardCharsets.UTF_8)
        require(orgBytes.size <= 255 && !orgId.contains('\u0000')) { "Invalid org ID" }
        val base = classicalContext(V4_LABEL, containerId, generation, recipientDeviceId, senderDeviceId)
        val orgLen = ByteBuffer.allocate(2).putShort(orgBytes.size.toShort()).array()
        return PqCrypto.concatBytes(base, orgLen, orgBytes)
    }

    fun classicalContext(
        label: ByteArray,
        containerId: String,
        generation: Long,
        recipientDeviceId: String,
        senderDeviceId: String,
    ): ByteArray {
        require(generation in 1L..0xFFFFFFFFL) { "Key generation must be in 1..4294967295" }
        val genBytes = ByteBuffer.allocate(4).putInt(generation.toInt()).array()
        return PqCrypto.concatBytes(
            label,
            Ids.requireBytes("cnt", containerId),
            genBytes,
            Ids.requireBytes("dev", recipientDeviceId),
            Ids.requireBytes("dev", senderDeviceId),
        )
    }

    fun sealPqEnvelope(
        contentKey: ByteArray,
        recipientPublicKey: ByteArray,
        orgId: String,
        containerId: String,
        generation: Long,
        recipientDeviceId: String,
        senderPrivateKey: ByteArray,
        senderDeviceId: String,
    ): ByteArray {
        require(contentKey.size == 32) { "Content key must be 32 bytes" }
        require(IdentityCrypto.isPqPublic(recipientPublicKey)) { "Recipient must have a PQ public identity" }
        require(senderPrivateKey.size == IdentityCrypto.PQ_PRIVATE_BYTES && senderPrivateKey[0] == 4.toByte()) {
            "Sender must hold a PQ private identity"
        }
        val ctx = pqContext(orgId, containerId, generation, recipientDeviceId, senderDeviceId)
        val recipientXWingPub = recipientPublicKey.copyOfRange(33, 33 + PqCrypto.XWING_PUBLIC_BYTES)
        val sealed = PqCrypto.xwingSeal(recipientXWingPub, ctx, ctx, contentKey)
        val unsigned = PqCrypto.concatBytes(byteArrayOf(4), Ids.requireBytes("dev", senderDeviceId), sealed)
        val mldsaSeed = senderPrivateKey.copyOfRange(65, 97)
        val edSeed = senderPrivateKey.copyOfRange(97, 129)
        return try {
            val sig = PqCrypto.hybridsigSign(mldsaSeed, edSeed, V4_SIGN_LABEL, PqCrypto.concatBytes(ctx, unsigned))
            PqCrypto.concatBytes(unsigned, sig)
        } finally {
            mldsaSeed.fill(0)
            edSeed.fill(0)
        }
    }

    fun openPqEnvelope(
        envelope: ByteArray,
        recipientPrivateKey: ByteArray,
        orgId: String,
        containerId: String,
        generation: Long,
        recipientDeviceId: String,
        senderPublicKey: ByteArray,
    ): ByteArray {
        val senderDeviceId = envelopeSender(PQ_ENVELOPE_ALG, envelope)
        require(recipientPrivateKey.size == IdentityCrypto.PQ_PRIVATE_BYTES && recipientPrivateKey[0] == 4.toByte()) {
            "Recipient must hold a PQ private identity"
        }
        require(IdentityCrypto.isPqPublic(senderPublicKey)) { "Sender must have a PQ public identity" }
        val ctx = pqContext(orgId, containerId, generation, recipientDeviceId, senderDeviceId)
        val unsignedLen = envelope.size - PqCrypto.HYBRID_SIGNATURE_BYTES
        val unsigned = envelope.copyOfRange(0, unsignedLen)
        val sig = envelope.copyOfRange(unsignedLen, envelope.size)
        val senderHybridPub = senderPublicKey.copyOfRange(33 + PqCrypto.XWING_PUBLIC_BYTES, IdentityCrypto.PQ_PUBLIC_BYTES)
        if (!PqCrypto.hybridsigVerify(senderHybridPub, V4_SIGN_LABEL, PqCrypto.concatBytes(ctx, unsigned), sig)) {
            throw GeneralSecurityException("Envelope sender signature verification failed")
        }
        val xwingSeed = recipientPrivateKey.copyOfRange(33, 65)
        return try {
            val contentKey = PqCrypto.xwingOpen(xwingSeed, ctx, ctx, unsigned.copyOfRange(1 + Ids.LENGTH, unsigned.size))
            if (contentKey.size != 32) throw GeneralSecurityException("Invalid content key length")
            contentKey
        } finally {
            xwingSeed.fill(0)
        }
    }

    /** Opens v4, v3, or v2 envelopes based on [alg]. */
    fun openEnvelope(
        alg: String,
        envelope: ByteArray,
        recipientPrivateKey: ByteArray,
        orgId: String,
        containerId: String,
        generation: Long,
        recipientDeviceId: String,
        senderPublicKey: ByteArray,
    ): ByteArray = when (alg) {
        PQ_ENVELOPE_ALG -> openPqEnvelope(
            envelope, recipientPrivateKey, orgId, containerId, generation, recipientDeviceId, senderPublicKey,
        )
        AUTH_ENVELOPE_ALG -> openAuthV3Envelope(
            envelope, classicalPrivate(recipientPrivateKey), containerId, generation, recipientDeviceId, classicalPublic(senderPublicKey),
        )
        LEGACY_ENVELOPE_ALG -> openLegacyV2Envelope(
            envelope, classicalPrivate(recipientPrivateKey), containerId, generation, recipientDeviceId, classicalPublic(senderPublicKey),
        )
        else -> throw IllegalArgumentException("Unsupported envelope algorithm: $alg")
    }

    internal fun openAuthV3Envelope(
        envelope: ByteArray,
        recipientX25519Private: ByteArray,
        containerId: String,
        generation: Long,
        recipientDeviceId: String,
        senderX25519Public: ByteArray,
    ): ByteArray {
        val senderDeviceId = envelopeSender(AUTH_ENVELOPE_ALG, envelope)
        val info = classicalContext(V3_LABEL, containerId, generation, recipientDeviceId, senderDeviceId)
        val enc = envelope.copyOfRange(1 + Ids.LENGTH, 1 + Ids.LENGTH + 32)
        val ct = envelope.copyOfRange(1 + Ids.LENGTH + 32, envelope.size)
        return hpkeAuthOpen(recipientX25519Private, senderX25519Public, enc, info, ByteArray(0), ct)
    }

    internal fun hpkeAuthOpen(
        recipientX25519Private: ByteArray,
        senderX25519Public: ByteArray,
        enc: ByteArray,
        info: ByteArray,
        aad: ByteArray,
        ct: ByteArray,
    ): ByteArray {
        val hpke = HPKE(
            HPKE.mode_auth,
            HPKE.kem_X25519_SHA256,
            HPKE.kdf_HKDF_SHA256,
            HPKE.aead_CHACHA20_POLY1305,
        )
        val skR = X25519PrivateKeyParameters(recipientX25519Private, 0)
        val pkR = skR.generatePublicKey()
        val pkS = X25519PublicKeyParameters(senderX25519Public, 0)
        val ctx = hpke.setupAuthR(enc, AsymmetricCipherKeyPair(pkR, skR), info, pkS)
        return try {
            ctx.open(aad, ct)
        } catch (e: InvalidCipherTextException) {
            throw GeneralSecurityException("Unable to open HPKE Auth envelope", e)
        }
    }

    internal fun openLegacyV2Envelope(
        envelope: ByteArray,
        recipientX25519Private: ByteArray,
        containerId: String,
        generation: Long,
        recipientDeviceId: String,
        senderX25519Public: ByteArray,
    ): ByteArray {
        val senderDeviceId = envelopeSender(LEGACY_ENVELOPE_ALG, envelope)
        val aad = classicalContext(V2_LABEL, containerId, generation, recipientDeviceId, senderDeviceId)
        val ephPub = envelope.copyOfRange(1 + Ids.LENGTH, 1 + Ids.LENGTH + 32)
        val nonce = envelope.copyOfRange(1 + Ids.LENGTH + 32, 1 + Ids.LENGTH + 44)
        val ct = envelope.copyOfRange(1 + Ids.LENGTH + 44, envelope.size)

        val skR = X25519PrivateKeyParameters(recipientX25519Private, 0)
        val recipientPub = skR.generatePublicKey().encoded
        val ephShared = x25519Dh(skR, X25519PublicKeyParameters(ephPub, 0))
        val staticShared = x25519Dh(skR, X25519PublicKeyParameters(senderX25519Public, 0))
        val ikm = PqCrypto.concatBytes(ephShared, staticShared)
        val salt = PqCrypto.concatBytes(ephPub, recipientPub, senderX25519Public)
        val key = LoginDerivation.hkdfSha256(ikm, V2_LABEL, 32, salt)
        return try {
            chacha20Poly1305Decrypt(key, nonce, ct, aad)
        } finally {
            ephShared.fill(0)
            staticShared.fill(0)
            ikm.fill(0)
            key.fill(0)
        }
    }

    private fun classicalPrivate(privateKey: ByteArray): ByteArray = when {
        privateKey.size == 32 -> privateKey
        privateKey.size == IdentityCrypto.PQ_PRIVATE_BYTES && privateKey[0] == 4.toByte() ->
            privateKey.copyOfRange(1, 33)
        else -> throw IllegalArgumentException("Invalid private identity key")
    }

    private fun classicalPublic(publicKey: ByteArray): ByteArray = when {
        publicKey.size == 32 -> publicKey
        IdentityCrypto.isPqPublic(publicKey) -> publicKey.copyOfRange(1, 33)
        else -> throw IllegalArgumentException("Invalid public identity key")
    }

    private fun x25519Dh(priv: X25519PrivateKeyParameters, pub: X25519PublicKeyParameters): ByteArray {
        val agreement = X25519Agreement()
        agreement.init(priv)
        val out = ByteArray(32)
        agreement.calculateAgreement(pub, out, 0)
        return out
    }

    private fun chacha20Poly1305Decrypt(key: ByteArray, nonce: ByteArray, ct: ByteArray, aad: ByteArray): ByteArray {
        val cipher = ChaCha20Poly1305()
        cipher.init(false, AEADParameters(KeyParameter(key), 128, nonce, aad))
        val out = ByteArray(cipher.getOutputSize(ct.size))
        return try {
            var len = cipher.processBytes(ct, 0, ct.size, out, 0)
            len += cipher.doFinal(out, len)
            if (len == out.size) out else out.copyOf(len)
        } catch (e: Exception) {
            out.fill(0)
            throw GeneralSecurityException("Unable to decrypt legacy v2 envelope", e)
        }
    }
}
