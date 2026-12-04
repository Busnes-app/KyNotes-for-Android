package org.kysecurity.notes.core

/**
 * Fractional base-36 order keys matching `kynotes-server/web/src/order.ts`.
 * Keys never end in '0', so there is always a key strictly between any two distinct keys.
 */
object OrderKey {
    private const val DIGITS = "0123456789abcdefghijklmnopqrstuvwxyz"
    private val PATTERN = Regex("""^[0-9a-z]*[1-9a-z]$""")
    const val MAX_LENGTH = 512

    fun isValid(value: String?): Boolean =
        value != null && value.length <= MAX_LENGTH && PATTERN.matches(value)

    fun between(before: String?, after: String?): String {
        val a = before ?: ""
        var b = after
        if (b != null && a >= b) throw IllegalArgumentException("Order keys out of order: '$a' >= '$b'")
        val out = StringBuilder()
        var i = 0
        while (true) {
            val low = if (i < a.length) DIGITS.indexOf(a[i]) else 0
            val high = if (b == null) DIGITS.length else DIGITS.indexOf(b[i])
            if (low == high) {
                out.append(DIGITS[low])
                i++
                continue
            }
            val pick = when {
                before != null && after == null -> low + 1
                before == null && after != null -> high - 1
                else -> (low + high) / 2
            }
            if (pick > low && pick < high) {
                out.append(DIGITS[pick])
                val key = out.toString()
                if (key.length > MAX_LENGTH) throw IllegalStateException("Order key limit reached")
                return key
            }
            out.append(DIGITS[low])
            b = null
            i++
        }
    }
}
