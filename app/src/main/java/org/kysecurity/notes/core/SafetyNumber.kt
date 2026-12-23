package org.kysecurity.notes.core

import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/**
 * The suite's shared v1 safety number, ported from ky-primitives `kt/safetynumber.go` and checked
 * against its `kt/testdata/safety-number.json` vectors. Notes uses the `kynotes` label over the
 * SHA-256 fingerprints of both raw identity public keys, the same inputs as Notes web.
 */
class SafetyNumber private constructor(val app: String, private val digest: ByteArray) {
    fun digest(): ByteArray = digest.copyOf()

    /** Digest as a big-endian integer mod 10^60: twelve groups of five digits, leading zeros kept. */
    fun digits(): String = BigInteger(1, digest).mod(TEN_TO_60).toString().padStart(60, '0').chunked(5).joinToString(" ")

    /** Canonical offline QR text: domain:app:lowercase-hex digest. */
    fun qr(): String = "$DOMAIN:$app:${hex(digest)}"

    enum class QrResult { OK, MISMATCH, MALFORMED }

    /** Checks scanned text against this number; reads nothing else from the QR. */
    fun verifyQr(qr: String): QrResult {
        val parts = qr.split(":")
        if (parts.size != 3 || parts[0] != DOMAIN || parts[1] !in APPS || !HEX64.matches(parts[2])) return QrResult.MALFORMED
        val got = parts[2].chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        return if (parts[1] == app && MessageDigest.isEqual(got, digest)) QrResult.OK else QrResult.MISMATCH
    }

    companion object {
        const val DOMAIN = "ky-kt/safety-number/v1"
        const val NOTES_APP = "kynotes"
        private val APPS = setOf("kymessages", "kynotes", "kydrive", "kypost")
        private val TEN_TO_60 = BigInteger.TEN.pow(60)
        private val HEX64 = Regex("[0-9a-f]{64}")

        /** SHA-256(domain ‖ 0 ‖ app ‖ 0 ‖ min(a,b) ‖ max(a,b)); refuses unknown apps, non-32-byte or equal fingerprints. */
        fun of(app: String, a: ByteArray, b: ByteArray): SafetyNumber {
            require(app in APPS && a.size == 32 && b.size == 32 && !a.contentEquals(b)) {
                "safety number needs a known app and two distinct 32-byte fingerprints"
            }
            val (lo, hi) = if (compareUnsigned(a, b) > 0) b to a else a to b
            val h = MessageDigest.getInstance("SHA-256")
            h.update("$DOMAIN\u0000$app\u0000".toByteArray(StandardCharsets.UTF_8))
            h.update(lo)
            h.update(hi)
            return SafetyNumber(app, h.digest())
        }

        /** The Notes number for two raw identity public keys (fingerprint = SHA-256 of the key bytes). */
        fun forKeys(own: ByteArray, theirs: ByteArray): SafetyNumber = of(NOTES_APP, sha256(own), sha256(theirs))

        fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

        /** Fingerprint as Notes web shows it: SHA-256 hex in groups of four. */
        fun fingerprint(publicKey: ByteArray): String = hex(sha256(publicKey)).chunked(4).joinToString(" ")

        private fun compareUnsigned(a: ByteArray, b: ByteArray): Int {
            for (i in a.indices) {
                val c = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
                if (c != 0) return c
            }
            return 0
        }

        private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it.toInt() and 0xFF) }
    }
}
