package org.kysecurity.notes.core.keyring

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.notes.core.SsoConfig

class KeyringProtocolAndPolicyTest {
    private val creds = KeyringProtocol.generateEphemeralCredentials()
    private val validRedirect = "https://notes.krotri.app/auth/android/callback"
    private val validState = "st-abc123"

    private fun buildAuthorizeUrl(
        issuer: String = "https://id.krotri.app",
        pk: String = creds.keyringPk,
        challenge: String = creds.codeChallenge,
        method: String = "S256",
        redirect: String = validRedirect,
        state: String = validState,
        extra: String = "",
    ): String {
        val base = "$issuer/oauth/authorize?response_type=code&client_id=kynotes" +
            "&keyring_pk=$pk&code_challenge=$challenge&code_challenge_method=$method" +
            "&redirect_uri=${java.net.URLEncoder.encode(redirect, "UTF-8")}&state=$state"
        return if (extra.isEmpty()) base else "$base&$extra"
    }

    @Test
    fun assertNativeAuthorizeUrlAcceptsValidAndRejectsEveryTampering() {
        val ok = KeyringProtocol.assertNativeAuthorizeUrl(
            rawUrl = buildAuthorizeUrl(),
            expectedIssuerOrigin = "https://id.krotri.app",
            expectedRedirectUri = validRedirect,
            expectedKeyringPk = creds.keyringPk,
            expectedCodeChallenge = creds.codeChallenge,
            expectedState = validState,
        )
        assertTrue(ok.startsWith("https://id.krotri.app/oauth/authorize?"))

        val badCases = listOf(
            "wrong issuer" to buildAuthorizeUrl(issuer = "https://evil.example"),
            "http scheme" to buildAuthorizeUrl(issuer = "http://id.krotri.app"),
            "swapped keyring_pk" to buildAuthorizeUrl(pk = "A".repeat(KeyringProtocol.XWING_PK_B64_LEN)),
            "swapped code_challenge" to buildAuthorizeUrl(challenge = "wrong-challenge"),
            "plain PKCE" to buildAuthorizeUrl(method = "plain"),
            "wrong redirect_uri" to buildAuthorizeUrl(redirect = "https://evil.example/cb"),
            "wrong state" to buildAuthorizeUrl(state = "other-state"),
            "prompt=none" to buildAuthorizeUrl(extra = "prompt=none"),
            "prompt=login none" to buildAuthorizeUrl(extra = "prompt=login%20none"),
            "fragment present" to (buildAuthorizeUrl() + "#frag"),
            "duplicate state" to (buildAuthorizeUrl() + "&state=dup"),
        )
        for ((name, url) in badCases) {
            val ex = assertThrows("Expected rejection for $name", KeyringException::class.java) {
                KeyringProtocol.assertNativeAuthorizeUrl(
                    rawUrl = url,
                    expectedIssuerOrigin = "https://id.krotri.app",
                    expectedRedirectUri = validRedirect,
                    expectedKeyringPk = creds.keyringPk,
                    expectedCodeChallenge = creds.codeChallenge,
                    expectedState = validState,
                )
            }
            assertEquals("case[$name]", KeyringErrorCode.INVALID_AUTHORIZE_URL, ex.code)
        }
    }

    @Test
    fun parseCallbackUriIgnoresMismatchedStateAndCustomSchemes() {
        val validKh = KeyringProtocol.encodeBase64UrlNoPad(
            ByteArray(KeyringProtocol.XWING_PACKET_BYTES).apply { this[0] = 1 },
        )
        val rv = "26142ca4-a93c-4dc3-b314-dad35b7fb82f"
        val goodUri = "$validRedirect?code=code-1&state=$validState#kh=$validKh&kh_pk=xwing:1&kh_kv=1&kh_rv=$rv"

        val parsed = KeyringProtocol.parseCallbackUri(goodUri, "notes.krotri.app", expectedState = validState)
        assertTrue(parsed is CallbackParseResult.Success)
        val success = parsed as CallbackParseResult.Success
        assertEquals("code-1", success.code)
        assertEquals(1, success.fragment!!.keyVersion)
        assertEquals(rv, success.fragment.keyringVersion)
        success.fragment.wipe()

        // State mismatch MUST return Ignored (never an error that wipes a live seed).
        assertEquals(
            CallbackParseResult.Ignored,
            KeyringProtocol.parseCallbackUri(
                "$validRedirect?code=code-1&state=wrong-state#kh=$validKh&kh_pk=xwing:1&kh_kv=1&kh_rv=$rv",
                "notes.krotri.app",
                expectedState = validState,
            ),
        )
        // Custom scheme MUST be ignored.
        assertEquals(
            CallbackParseResult.Ignored,
            KeyringProtocol.parseCallbackUri(
                "kynotes://auth/android/callback?code=code-1&state=$validState#kh=$validKh&kh_pk=xwing:1&kh_kv=1&kh_rv=$rv",
                "notes.krotri.app",
                expectedState = validState,
            ),
        )
        // Wrong host or path MUST be ignored.
        assertEquals(
            CallbackParseResult.Ignored,
            KeyringProtocol.parseCallbackUri(
                "https://evil.example/auth/android/callback?code=code-1&state=$validState",
                "notes.krotri.app",
                expectedState = validState,
            ),
        )
        // Non-xwing downgrade marker MUST be refused when state matches.
        val downgrade = KeyringProtocol.parseCallbackUri(
            "$validRedirect?code=code-1&state=$validState#kh=$validKh&kh_pk=p256:1&kh_kv=1&kh_rv=$rv",
            "notes.krotri.app",
            expectedState = validState,
        )
        assertTrue(downgrade is CallbackParseResult.FragmentRejected)
        assertEquals(KeyringErrorCode.DOWNGRADE_REFUSED, (downgrade as CallbackParseResult.FragmentRejected).code)

        // Wrong packet version byte MUST be refused.
        val wrongVerKh = KeyringProtocol.encodeBase64UrlNoPad(
            ByteArray(KeyringProtocol.XWING_PACKET_BYTES).apply { this[0] = 2 },
        )
        val wrongVer = KeyringProtocol.parseCallbackUri(
            "$validRedirect?code=code-1&state=$validState#kh=$wrongVerKh&kh_pk=xwing:1&kh_kv=1&kh_rv=$rv",
            "notes.krotri.app",
            expectedState = validState,
        )
        assertTrue(wrongVer is CallbackParseResult.FragmentRejected)
        assertEquals(KeyringErrorCode.DOWNGRADE_REFUSED, (wrongVer as CallbackParseResult.FragmentRejected).code)

        // OAuth error with matching state returns OAuthError.
        val oauthErr = KeyringProtocol.parseCallbackUri(
            "$validRedirect?error=access_denied&error_description=User%20denied&state=$validState",
            "notes.krotri.app",
            expectedState = validState,
        )
        assertTrue(oauthErr is CallbackParseResult.OAuthError)
        assertEquals("access_denied", (oauthErr as CallbackParseResult.OAuthError).error)
    }

    @Test
    fun originPolicyPinsCompiledHostedOriginsAndExcludesDemo() {
        // Production hosted origin stays pinned ON even if unauthenticated sso-config omits hosted/issuer.
        val downgradedSso = SsoConfig(
            enabled = false,
            issuerUrl = "",
            providerName = "",
            clientId = "",
            hosted = false,
        )
        assertTrue(KeyringOriginPolicy.shouldUseKeyring(KeyringOriginPolicy.PROD_NOTES_ORIGIN, downgradedSso))
        assertEquals(
            KeyringOriginPolicy.PROD_ISSUER_ORIGIN,
            KeyringOriginPolicy.expectedIssuer(KeyringOriginPolicy.PROD_NOTES_ORIGIN, downgradedSso),
        )

        // Staging origin is pinned ONLY when stagingEnabled=true, and staging builds strictly
        // reject production Krotri origins and issuers (never cross environments).
        assertFalse(KeyringOriginPolicy.shouldUseKeyring(KeyringOriginPolicy.STAGING_NOTES_ORIGIN, null, stagingEnabled = false))
        assertTrue(KeyringOriginPolicy.shouldUseKeyring(KeyringOriginPolicy.STAGING_NOTES_ORIGIN, null, stagingEnabled = true))
        assertEquals(
            KeyringOriginPolicy.STAGING_ISSUER_ORIGIN,
            KeyringOriginPolicy.expectedIssuer(KeyringOriginPolicy.STAGING_NOTES_ORIGIN, null, stagingEnabled = true),
        )
        val prodHostedSso = SsoConfig(
            enabled = true,
            issuerUrl = KeyringOriginPolicy.PROD_ISSUER_ORIGIN,
            providerName = "Krotri",
            clientId = "kynotes",
            hosted = true,
        )
        assertTrue(KeyringOriginPolicy.isProductionOriginBlockedInStaging(KeyringOriginPolicy.PROD_NOTES_ORIGIN, stagingEnabled = true))
        assertFalse(KeyringOriginPolicy.isPinnedHostedOrigin(KeyringOriginPolicy.PROD_NOTES_ORIGIN, stagingEnabled = true))
        assertNull(KeyringOriginPolicy.pinnedIssuerForOrigin(KeyringOriginPolicy.PROD_NOTES_ORIGIN, stagingEnabled = true))
        assertFalse(KeyringOriginPolicy.shouldUseKeyring(KeyringOriginPolicy.PROD_NOTES_ORIGIN, prodHostedSso, stagingEnabled = true))
        assertNull(KeyringOriginPolicy.expectedIssuer(KeyringOriginPolicy.PROD_NOTES_ORIGIN, prodHostedSso, stagingEnabled = true))

        assertFalse(KeyringOriginPolicy.shouldUseKeyring("https://notes.custom.example", prodHostedSso, stagingEnabled = true))
        assertNull(KeyringOriginPolicy.expectedIssuer("https://notes.custom.example", prodHostedSso, stagingEnabled = true))

        // Store-reviewer demo origin is NEVER pinned to keyring.
        assertFalse(KeyringOriginPolicy.shouldUseKeyring(KeyringOriginPolicy.DEMO_NOTES_ORIGIN, null, stagingEnabled = false))
        assertFalse(KeyringOriginPolicy.shouldUseKeyring(KeyringOriginPolicy.DEMO_NOTES_ORIGIN, null, stagingEnabled = true))

        // Arbitrary server activates keyring iff hosted + enabled + valid issuerUrl.
        val hostedCustom = SsoConfig(
            enabled = true,
            issuerUrl = "https://id.custom.example",
            providerName = "Custom",
            clientId = "kynotes",
            hosted = true,
        )
        assertTrue(KeyringOriginPolicy.shouldUseKeyring("https://notes.custom.example", hostedCustom))
        assertNull(KeyringOriginPolicy.pinnedIssuerForOrigin("https://notes.custom.example"))
    }

    @Test
    fun appLinkPreflightRequiresBothVerifiedDomainStateAndLinkHandlingAllowed() {
        assertEquals(
            AppLinkPreflightResult.Verified,
            KeyringOriginPolicy.evaluateAppLinkPreflight(
                domainState = KeyringOriginPolicy.DOMAIN_STATE_VERIFIED,
                isLinkHandlingAllowed = true,
                host = "notes.krotri.app",
                packageName = "org.kysecurity.notes",
            ),
        )
        assertEquals(
            AppLinkPreflightResult.LinkHandlingDisabled("notes.krotri.app", "org.kysecurity.notes"),
            KeyringOriginPolicy.evaluateAppLinkPreflight(
                domainState = KeyringOriginPolicy.DOMAIN_STATE_VERIFIED,
                isLinkHandlingAllowed = false,
                host = "notes.krotri.app",
                packageName = "org.kysecurity.notes",
            ),
        )
        assertEquals(
            AppLinkPreflightResult.UnverifiedBuild("notes.krotri.app"),
            KeyringOriginPolicy.evaluateAppLinkPreflight(
                domainState = KeyringOriginPolicy.DOMAIN_STATE_NONE,
                isLinkHandlingAllowed = true,
                host = "notes.krotri.app",
                packageName = "org.kysecurity.notes",
            ),
        )
        assertEquals(
            AppLinkPreflightResult.UnverifiedBuild("notes.krotri.app"),
            KeyringOriginPolicy.evaluateAppLinkPreflight(
                domainState = KeyringOriginPolicy.DOMAIN_STATE_SELECTED,
                isLinkHandlingAllowed = true,
                host = "notes.krotri.app",
                packageName = "org.kysecurity.notes",
            ),
        )
    }

    @Test
    fun browserAllowListVerifiesCertsAndSelectsWithoutActionViewFallback() {
        val chrome = BrowserAllowList.findByPackage("com.android.chrome")!!
        val firefox = BrowserAllowList.findByPackage("org.mozilla.firefox")!!

        assertTrue(BrowserAllowList.verifySigners(listOf(BrowserAllowList.CHROME_CERT_SHA256.lowercase()), false, chrome))
        assertFalse(BrowserAllowList.verifySigners(listOf("00".repeat(32)), false, chrome))
        assertFalse(BrowserAllowList.verifySigners(emptyList(), false, chrome))
        assertFalse(
            BrowserAllowList.verifySigners(
                listOf(BrowserAllowList.CHROME_CERT_SHA256, "11".repeat(32)),
                hasMultipleSigners = true,
                entry = chrome,
            ),
        )

        val old = "AA".repeat(32)
        val current = BrowserAllowList.CHROME_CERT_SHA256
        val rotated = BrowserAllowList.currentSignerDigests(
            apkContentsSigners = listOf(current),
            signingCertificateHistory = listOf(old, current),
        )
        assertTrue(BrowserAllowList.verifySigners(rotated, false, chrome))
        val pinsOnlyTheOriginal = chrome.copy(certSha256s = setOf(old))
        assertFalse(BrowserAllowList.verifySigners(rotated, false, pinsOnlyTheOriginal))
        assertEquals(listOf(current), BrowserAllowList.currentSignerDigests(emptyList(), listOf(old, current)))

        val direct = BrowserAllowList.selectBrowser("org.mozilla.firefox", listOf(chrome, firefox), isPlayChannel = true)
        assertEquals(BrowserSelection.Direct(firefox), direct)

        val picker = BrowserAllowList.selectBrowser("com.unlisted.browser", listOf(chrome, firefox), isPlayChannel = true)
        assertEquals(BrowserSelection.Picker(listOf(chrome, firefox)), picker)

        val playInstall = BrowserAllowList.selectBrowser("com.unlisted.browser", emptyList(), isPlayChannel = true)
        assertTrue(playInstall is BrowserSelection.InstallRequired)
        assertTrue((playInstall as BrowserSelection.InstallRequired).candidates.all { it.installUrl.startsWith("https://play.google.com/") })

        val nonPlayInstall = BrowserAllowList.selectBrowser(null, emptyList(), isPlayChannel = false)
        assertTrue(nonPlayInstall is BrowserSelection.InstallRequired)
        assertTrue((nonPlayInstall as BrowserSelection.InstallRequired).candidates.none { it.installUrl.startsWith("https://play.google.com/") })
    }

    @Test
    fun parseCallbackUriHandlesMalformedPercentEncodingWithoutCrashing() {
        val badQuery = KeyringProtocol.parseCallbackUri(
            rawUri = "https://notes.krotri.app/auth/android/callback?code=c1&state=good&bad=%zz#kh=abc",
            expectedHost = "notes.krotri.app",
            expectedState = "good",
        )
        assertEquals(CallbackParseResult.Ignored, badQuery)

        val badFragWrongState = KeyringProtocol.parseCallbackUri(
            rawUri = "https://notes.krotri.app/auth/android/callback?code=c1&state=wrong#kh=%zz&kh_pk=xwing:1&kh_kv=1&kh_rv=26142ca4-a93c-4dc3-b314-dad35b7fb82f",
            expectedHost = "notes.krotri.app",
            expectedState = "good",
        )
        assertEquals(CallbackParseResult.Ignored, badFragWrongState)

        val badFrag = KeyringProtocol.parseCallbackUri(
            rawUri = "https://notes.krotri.app/auth/android/callback?code=c1&state=good#kh=%zz&kh_pk=xwing:1&kh_kv=1&kh_rv=26142ca4-a93c-4dc3-b314-dad35b7fb82f",
            expectedHost = "notes.krotri.app",
            expectedState = "good",
        )
        assertTrue("Expected FragmentRejected, got $badFrag", badFrag is CallbackParseResult.FragmentRejected)
        assertEquals(KeyringErrorCode.INVALID_FRAGMENT, (badFrag as CallbackParseResult.FragmentRejected).code)
    }

    @Test
    fun onlyAnAccountOnTheHostedServerLinksToItsAccountPage() {
        val hosted = "https://notes.krotri.app"
        fun page(origin: String) = KeyringOriginPolicy.accountPageFor(origin, stagingEnabled = false)
        val url = page(hosted)
        assertEquals("https://id.krotri.app/#/settings/account", url)
        assertEquals("the browser opens exactly that page", url, KeyringOriginPolicy.browserUrlFor(url!!, stagingEnabled = false))
        assertNull(page("https://example.test"))
        assertNull(page(""))
    }
}
