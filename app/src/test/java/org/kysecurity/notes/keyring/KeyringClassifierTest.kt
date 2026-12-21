package org.kysecurity.notes.keyring

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.notes.core.PairUri
import org.kysecurity.notes.core.SsoConfig
import org.kysecurity.notes.core.keyring.KeyringOriginPolicy

/** One canonical origin form for keyring memory, sso-config comparisons, and pins. */
class KeyringClassifierTest {
    private val memory = object : KeyringOriginMemory {
        val seen = mutableSetOf<String>()
        override fun isKeyring(origin: String) = KeyringOriginPolicy.normalizeOrigin(origin) in seen
        override fun remember(origin: String) {
            seen += KeyringOriginPolicy.normalizeOrigin(origin)
        }
    }
    private var answer = SsoConfig(enabled = false, issuerUrl = "", providerName = "", clientId = "", hosted = false)
    private val classifier = KeyringClassifier({ _, _ -> answer }, memory, stagingEnabled = false)

    @Test
    fun equivalentSpellingsShareOneOriginForm() {
        val forms = listOf(
            "https://notes.example.test",
            "https://notes.example.test:443",
            "HTTPS://Notes.Example.Test/",
            "https://notes.example.test:443/",
            " https://notes.example.test/some/path ",
            "https://notes.example.test.",
            "HTTPS://NOTES.EXAMPLE.TEST.:443/",
            "https://notes.example.test:/",
        )
        assertEquals(setOf("https://notes.example.test"), forms.map(KeyringOriginPolicy::normalizeOrigin).toSet())
        assertEquals("http://127.0.0.1:8080", KeyringOriginPolicy.normalizeOrigin("http://127.0.0.1:8080/"))
        assertEquals("http://127.0.0.1", KeyringOriginPolicy.normalizeOrigin("http://127.0.0.1:80"))
    }

    @Test
    fun aRememberedKeyringOriginCannotDodgeWithADefaultPortOrTrailingDotSpelling() {
        memory.remember("https://notes.example.test")
        assertEquals(ServerMode.KEYRING, classifier.classify("https://notes.example.test:443", null))
        assertEquals(ServerMode.KEYRING, classifier.classify("HTTPS://NOTES.EXAMPLE.TEST/", null))
        assertEquals(ServerMode.KEYRING, classifier.classify("https://notes.example.test.", null))
        memory.remember("https://other.example.test.:443")
        assertEquals(ServerMode.KEYRING, classifier.classify("https://other.example.test", null))
    }

    @Test
    fun theCompiledInOriginIsPinnedInEverySpelling() {
        assertTrue(KeyringOriginPolicy.isPinnedHostedOrigin("https://notes.krotri.app:443/"))
        assertEquals(ServerMode.KEYRING, classifier.classify("HTTPS://notes.krotri.app:443", null))
    }

    @Test
    fun aStagingBuildDeniesProductionWithoutAskingIt() {
        var fetches = 0
        val staging = KeyringClassifier({ _, _ -> fetches++; answer }, memory, stagingEnabled = true)
        assertEquals(ServerMode.DENIED, staging.classify("https://notes.krotri.app", null))
        assertEquals(ServerMode.DENIED, staging.classify("HTTPS://notes.krotri.app:443/", null))
        assertEquals(ServerMode.DENIED, staging.classify("https://notes.krotri.app.", null))
        assertEquals("production is never contacted", 0, fetches)
        assertTrue(memory.seen.isEmpty())
    }

    @Test
    fun aStagingBuildDeniesAServerNamingTheProductionIssuer() {
        val staging = KeyringClassifier({ _, _ -> answer }, memory, stagingEnabled = true)
        answer = SsoConfig(enabled = true, issuerUrl = "https://id.krotri.app", providerName = "Krotri", clientId = "kynotes", hosted = true)
        assertEquals(ServerMode.DENIED, staging.classify("https://notes.example.test", null))
        answer = SsoConfig(enabled = true, issuerUrl = "https://id.krotri.app.", providerName = "Krotri", clientId = "kynotes", hosted = true)
        assertEquals(ServerMode.DENIED, staging.classify("https://notes.example.test", null))
    }

    @Test
    fun ipv6LiteralsHaveOneSpellingAndAmbiguousSpellingsAreRejected() {
        assertEquals("https://[::1]:8443", KeyringOriginPolicy.normalizeOrigin("https://[0:0:0:0:0:0:0:1]:8443"))
        assertEquals("https://[::1]:8443", KeyringOriginPolicy.normalizeOrigin("https://[0000::0001]:8443/"))
        assertEquals("https://[2001:db8::1:0:0:1]", KeyringOriginPolicy.normalizeOrigin("https://[2001:DB8:0:0:1:0:0:1]"))
        assertEquals("https://[2001:db8::1:0:0:1]", PairUri.parseOrigin("https://[2001:db8:0000:0:1::1]"))
        assertEquals("https://notes.krotri.app", PairUri.parseOrigin("https://notes.krotri.app."))
        for (bad in listOf(
            "https://\uFF4E\uFF4F\uFF54\uFF45\uFF53.krotri.app",
            "https://notes.krotri.app..",
            "https://127.1",
            "https://0x7f.0.0.1",
            "https://2130706433",
            "https://[::ffff:1.2.3.4]",
            "https://[fe80::1%25eth0]",
        )) {
            assertEquals(bad, null, PairUri.parseOrigin(bad))
        }
    }
}
