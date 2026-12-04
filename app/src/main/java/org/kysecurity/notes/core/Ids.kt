package org.kysecurity.notes.core

import java.nio.charset.StandardCharsets
import java.security.SecureRandom

/** Fixed 30-byte UTF-8 IDs matching `kynotes-server/internal/ids`. */
object Ids {
    const val LENGTH = 30
    private const val CROCKFORD_LOWER = "0123456789abcdefghjkmnpqrstvwxyz"
    private val PATTERN = Regex("""^(cnt|dev|usr|lnk|obj|cmt|att|ups|shl|org)_[0-9a-hjkmnp-tv-z]{26}$""")

    fun isValid(prefix: String, value: String): Boolean =
        value.length == LENGTH && value.startsWith("${prefix}_") && PATTERN.matches(value)

    fun requireBytes(prefix: String, value: String): ByteArray {
        require(isValid(prefix, value)) { "Invalid $prefix ID" }
        return value.toByteArray(StandardCharsets.UTF_8)
    }

    fun mint(prefix: String, random: SecureRandom = SecureRandom()): String {
        require(prefix in setOf("cnt", "dev", "usr", "lnk", "obj", "cmt", "att")) { "Unsupported ID prefix: $prefix" }
        val chars = CharArray(26)
        val buf = ByteArray(26)
        random.nextBytes(buf)
        for (i in 0 until 26) {
            chars[i] = CROCKFORD_LOWER[buf[i].toInt() and 0x1F]
        }
        return "${prefix}_${String(chars)}"
    }
}
