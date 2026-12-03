package org.kysecurity.notes.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class PairUriTest {
    private val validToken = "eyJzdWIiOiJ1c3JfMDEyMyIsImV4cCI6MTkwMDAwMDAwMH0." +
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    private val validPin = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

    @Test
    fun parsesValidPairUriWithAndWithoutPin() {
        val raw = "kynotes://pair?host=https%3A%2F%2Fnotes.example.com&token=$validToken"
        val parsed = PairUri.parse(raw)
        assertNotNull(parsed)
        assertEquals("https://notes.example.com", parsed!!.origin)
        assertEquals("notes.example.com", parsed.host)
        assertEquals(validToken, parsed.token)
        assertNull(parsed.pin)

        val withPin = PairUri.parse("$raw&pin=${java.net.URLEncoder.encode(validPin, "UTF-8")}")
        assertNotNull(withPin)
        assertEquals(validPin, withPin!!.pin)
    }

    @Test
    fun refusesMalformedAndInsecurePairUris() {
        assertNull(PairUri.parse("http://notes.example.com"))
        assertNull(PairUri.parse("kynotes://pair?host=http%3A%2F%2Fnotes.example.com&token=$validToken"))
        assertNull(PairUri.parse("kynotes://pair?host=http%3A%2F%2F127.0.0.1%3A8080&token=$validToken"))
        assertNull(PairUri.parse("kynotes://pair?host=https%3A%2F%2Fuser%40notes.example.com&token=$validToken"))
        assertNull(PairUri.parse("kynotes://pair?host=https%3A%2F%2Fnotes.example.com%2Fpath&token=$validToken"))
        assertNull(PairUri.parse("kynotes://pair?host=https%3A%2F%2Fnotes.example.com&token=short"))
        assertNull(PairUri.parse("kynotes://pair?host=https%3A%2F%2Fnotes.example.com&token=$validToken&extra=1"))
        assertNull(PairUri.parse("kynotes://pair?host=https%3A%2F%2Fnotes.example.com&token=$validToken&pin=bad"))
        assertNull(PairUri.parse("kynotes://pair/extra?host=https%3A%2F%2Fnotes.example.com&token=$validToken"))
        assertNull(PairUri.parse("kynotes://pair?host=https%3A%2F%2Fnotes.example.com&token=$validToken#frag"))
    }

    @Test
    fun parsesOriginStrict() {
        assertEquals("https://notes.krotri.app", PairUri.parseOrigin("notes.krotri.app"))
        assertEquals("https://notes.example.com:8443", PairUri.parseOrigin("https://NOTES.EXAMPLE.COM:8443/"))
        assertNull(PairUri.parseOrigin("http://notes.example.com"))
        assertNull(PairUri.parseOrigin("http://127.0.0.1:8080"))
        assertEquals("http://127.0.0.1:8080", PairUri.parseOrigin("http://127.0.0.1:8080", allowLoopbackHttp = true))
        assertNull(PairUri.parseOrigin("http://example.com", allowLoopbackHttp = true))
        assertNull(PairUri.parseOrigin("https://notes.example.com/api"))
        assertNull(PairUri.parseOrigin("https://user:pass@notes.example.com"))
    }
}
