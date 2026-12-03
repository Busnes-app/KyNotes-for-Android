package org.kysecurity.notes.core

import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.MessageDigest

data class LinkContext(
    val userId: String,
    val requestId: String,
    val identityDeviceId: String,
    val approverPublicKey: ByteArray,
    val newcomerPublicKey: ByteArray,
)

/**
 * Post-quantum device linking v3 (commitments, 6-digit SAS check code, and X-Wing + HybridSig
 * link bundles) matching `kynotes-server/web/src/linking.ts` and `docs/PQC.md`.
 */
object LinkCrypto {
    const val LINK_VERSION: Byte = 3
    val PQ_LINK_BUNDLE_BYTES = 1 + PqCrypto.XWING_OVERHEAD + IdentityCrypto.PQ_PRIVATE_BYTES + PqCrypto.HYBRID_SIGNATURE_BYTES // 7905
    val LEGACY_LINK_BUNDLE_BYTES = 1 + PqCrypto.XWING_OVERHEAD + 32 + PqCrypto.HYBRID_SIGNATURE_BYTES // 4559

    private val COMMIT_LABEL_V2 = "kynotes/link-commit/v2".toByteArray(StandardCharsets.US_ASCII)
    private val CHECK_LABEL_V2 = "kynotes/link-check/v2".toByteArray(StandardCharsets.US_ASCII)
    private val LINK_LABEL_V3 = "kynotes/link/v3".toByteArray(StandardCharsets.US_ASCII)
    private const val SIGN_LABEL_V3 = "kynotes/link/v3/sender"

    // Legacy v2 link vectors check labels (read-only verification of frozen vectors).
    private val COMMIT_LABEL_V1 = "kynotes/link-commit/v1".toByteArray(StandardCharsets.US_ASCII)
    private val CHECK_LABEL_V1 = "kynotes/link-check/v1".toByteArray(StandardCharsets.US_ASCII)
    private val LINK_LABEL_V2 = "kynotes/link/v2".toByteArray(StandardCharsets.US_ASCII)

    fun commitment(newcomerPublicKey: ByteArray): ByteArray {
        require(IdentityCrypto.isPqPublic(newcomerPublicKey)) { "Link v3 requires a PQ public key" }
        return sha256(COMMIT_LABEL_V2, newcomerPublicKey)
    }

    fun checkCode(
        userId: String,
        requestId: String,
        approverPublicKey: ByteArray,
        newcomerPublicKey: ByteArray,
    ): String {
        require(IdentityCrypto.isPqPublic(approverPublicKey) && IdentityCrypto.isPqPublic(newcomerPublicKey)) {
            "Link v3 check code requires PQ public keys"
        }
        val digest = sha256(
            CHECK_LABEL_V2,
            Ids.requireBytes("usr", userId),
            Ids.requireBytes("lnk", requestId),
            approverPublicKey,
            newcomerPublicKey,
        )
        return formatSas(digest)
    }

    fun sealLinkBundle(
        identityPrivateKey: ByteArray,
        approver: IdentityKeyPair,
        context: LinkContext,
    ): ByteArray {
        require(
            identityPrivateKey.size == IdentityCrypto.LEGACY_KEY_BYTES ||
                identityPrivateKey.size == IdentityCrypto.PQ_PRIVATE_BYTES,
        ) { "Invalid identity private key length" }
        require(approver.isPq && MessageDigest.isEqual(approver.publicKey, context.approverPublicKey)) {
            "Approver key mismatch"
        }
        require(IdentityCrypto.isPqPublic(context.newcomerPublicKey)) { "Newcomer must use a PQ key" }
        val ctx = linkInfoV3(context)
        val newcomerXWingPub = context.newcomerPublicKey.copyOfRange(33, 33 + PqCrypto.XWING_PUBLIC_BYTES)
        val sealed = PqCrypto.xwingSeal(newcomerXWingPub, ctx, ctx, identityPrivateKey)
        val unsigned = PqCrypto.concatBytes(byteArrayOf(LINK_VERSION), sealed)
        val mldsaSeed = approver.privateKey.copyOfRange(65, 97)
        val edSeed = approver.privateKey.copyOfRange(97, 129)
        return try {
            val sig = PqCrypto.hybridsigSign(mldsaSeed, edSeed, SIGN_LABEL_V3, PqCrypto.concatBytes(ctx, unsigned))
            PqCrypto.concatBytes(unsigned, sig)
        } finally {
            mldsaSeed.fill(0)
            edSeed.fill(0)
        }
    }

    fun openLinkBundle(
        bundle: ByteArray,
        newcomer: IdentityKeyPair,
        context: LinkContext,
    ): ByteArray {
        if ((bundle.size != PQ_LINK_BUNDLE_BYTES && bundle.size != LEGACY_LINK_BUNDLE_BYTES) ||
            bundle[0] != LINK_VERSION || !IdentityCrypto.isPqPublic(context.approverPublicKey)
        ) {
            throw GeneralSecurityException("Link bundle refused: format")
        }
        if (!newcomer.isPq || !MessageDigest.isEqual(newcomer.publicKey, context.newcomerPublicKey)) {
            throw GeneralSecurityException("Link bundle refused: newcomer-key")
        }
        val ctx = linkInfoV3(context)
        val unsignedLen = bundle.size - PqCrypto.HYBRID_SIGNATURE_BYTES
        val unsigned = bundle.copyOfRange(0, unsignedLen)
        val sig = bundle.copyOfRange(unsignedLen, bundle.size)
        val approverHybridPub = context.approverPublicKey.copyOfRange(
            33 + PqCrypto.XWING_PUBLIC_BYTES,
            IdentityCrypto.PQ_PUBLIC_BYTES,
        )
        if (!PqCrypto.hybridsigVerify(approverHybridPub, SIGN_LABEL_V3, PqCrypto.concatBytes(ctx, unsigned), sig)) {
            throw GeneralSecurityException("Link bundle refused: aead")
        }
        val xwingSeed = newcomer.privateKey.copyOfRange(33, 65)
        return try {
            PqCrypto.xwingOpen(xwingSeed, ctx, ctx, unsigned.copyOfRange(1, unsigned.size))
        } catch (e: Exception) {
            throw GeneralSecurityException("Link bundle refused: aead", e)
        } finally {
            xwingSeed.fill(0)
        }
    }

    internal fun linkInfoV3(context: LinkContext): ByteArray = PqCrypto.concatBytes(
        LINK_LABEL_V3,
        Ids.requireBytes("usr", context.userId),
        Ids.requireBytes("lnk", context.requestId),
        Ids.requireBytes("dev", context.identityDeviceId),
        context.approverPublicKey,
        context.newcomerPublicKey,
    )

    internal fun legacyCommitmentV1(newcomerPublic32: ByteArray): ByteArray =
        sha256(COMMIT_LABEL_V1, newcomerPublic32)

    internal fun legacyCheckCodeV1(
        userId: String,
        requestId: String,
        approverPub32: ByteArray,
        newcomerPub32: ByteArray,
    ): String = formatSas(
        sha256(
            CHECK_LABEL_V1,
            Ids.requireBytes("usr", userId),
            Ids.requireBytes("lnk", requestId),
            approverPub32,
            newcomerPub32,
        ),
    )

    internal fun openLegacyLinkBundleV2(
        bundle: ByteArray,
        newcomerPriv32: ByteArray,
        context: LinkContext,
    ): ByteArray {
        require(bundle.size == 1 + 32 + 48 && bundle[0] == 2.toByte()) { "Invalid legacy link v2 bundle" }
        val info = PqCrypto.concatBytes(
            LINK_LABEL_V2,
            Ids.requireBytes("usr", context.userId),
            Ids.requireBytes("lnk", context.requestId),
            Ids.requireBytes("dev", context.identityDeviceId),
            context.approverPublicKey,
            context.newcomerPublicKey,
        )
        val enc = bundle.copyOfRange(1, 33)
        val ct = bundle.copyOfRange(33, bundle.size)
        return EnvelopeCrypto.hpkeAuthOpen(newcomerPriv32, context.approverPublicKey, enc, info, ByteArray(0), ct)
    }

    private fun sha256(vararg parts: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        for (p in parts) md.update(p)
        return md.digest()
    }

    private fun formatSas(digest: ByteArray): String {
        val u32 = ByteBuffer.wrap(digest, 0, 4).int.toLong() and 0xFFFFFFFFL
        val digits = (u32 % 1_000_000L).toString().padStart(6, '0')
        return "${digits.substring(0, 3)} ${digits.substring(3)}"
    }
}
