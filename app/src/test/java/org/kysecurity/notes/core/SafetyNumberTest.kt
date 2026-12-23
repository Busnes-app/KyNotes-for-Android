package org.kysecurity.notes.core

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** ky-primitives kt/testdata/safety-number.json, copied verbatim; CI compares it with the commit pinned in ci.yml. */
class SafetyNumberTest {
    private val vectors = JSONObject(
        requireNotNull(javaClass.classLoader?.getResourceAsStream("kt/safety-number.json")).use { it.readBytes().decodeToString() },
    )

    private fun unhex(hex: String): ByteArray = hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    @Test
    fun everyNumberVector() {
        assertEquals(SafetyNumber.DOMAIN, vectors.getString("domain"))
        val numbers = vectors.getJSONArray("numbers")
        assertTrue(numbers.length() > 0)
        for (i in 0 until numbers.length()) {
            val v = numbers.getJSONObject(i)
            val a = unhex(v.getString("a"))
            val b = unhex(v.getString("b"))
            for ((x, y) in listOf(a to b, b to a)) {
                val s = SafetyNumber.of(v.getString("app"), x, y)
                assertEquals(v.getString("note"), v.getString("digest"), s.digest().joinToString("") { "%02x".format(it) })
                assertEquals(v.getString("note"), v.getString("digits"), s.digits())
                assertEquals(v.getString("note"), v.getString("qr"), s.qr())
            }
        }
    }

    @Test
    fun everyInvalidVectorIsRefused() {
        val invalid = vectors.getJSONArray("invalid")
        assertTrue(invalid.length() > 0)
        for (i in 0 until invalid.length()) {
            val v = invalid.getJSONObject(i)
            assertThrows(v.getString("note"), IllegalArgumentException::class.java) {
                SafetyNumber.of(v.getString("app"), unhex(v.getString("a")), unhex(v.getString("b")))
            }
        }
    }

    @Test
    fun everyQrVector() {
        val qr = vectors.getJSONObject("qr")
        val s = SafetyNumber.of(qr.getString("app"), unhex(qr.getString("a")), unhex(qr.getString("b")))
        val cases = qr.getJSONArray("cases")
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val want = when (c.getString("result")) {
                "ok" -> SafetyNumber.QrResult.OK
                "mismatch" -> SafetyNumber.QrResult.MISMATCH
                else -> SafetyNumber.QrResult.MALFORMED
            }
            assertEquals(c.getString("note"), want, s.verifyQr(c.getString("qr")))
        }
    }

    /**
     * Notes web computes ktSafetyNumber("kynotes", SHA-256(own key), SHA-256(pinned key)) over the raw
     * identity key bytes. The expected value was computed independently in Python with hashlib.
     */
    @Test
    fun notesNumberMatchesWebInputsAndIsSymmetric() {
        val own = ByteArray(32) { 1 }
        val theirs = ByteArray(32) { 2 }
        val expected = "49622 99354 88088 02627 32716 55401 05065 18484 12236 68042 07148 83237"
        assertEquals(expected, SafetyNumber.forKeys(own, theirs).digits())
        assertEquals(expected, SafetyNumber.forKeys(theirs, own).digits())
        assertThrows(IllegalArgumentException::class.java) { SafetyNumber.forKeys(own, own.copyOf()) }
    }
}
