package org.kysecurity.notes

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.notes.core.AuthApi

class SignInBrandConfigTest {
    @Test
    fun flavorConfigMatchesHostedAndLegalContract() {
        assertEquals("https://notes.krotri.app", AuthApi.HOSTED_ORIGIN)
        assertTrue(BuildConfig.OPERATOR_LINE.isNotBlank())
        if (BuildConfig.BRAND_PROFILE == "krotri") {
            assertEquals(true, BuildConfig.DEFAULT_HOSTED)
            assertEquals("https://id.demo.krotri.app/review/pair", BuildConfig.REVIEW_PAIR_URL)
            assertEquals("https://notes.demo.krotri.app", BuildConfig.REVIEW_APP_ORIGIN)
            assertEquals("https://krotri.com/eula.html", BuildConfig.EULA_URL)
            assertEquals("https://krotri.com/privacy.html", BuildConfig.PRIVACY_URL)
            assertEquals("Krotri is operated by busnes.app\u00A0LLC. Built on Ky\u00A0Technologies.", BuildConfig.OPERATOR_LINE)
        } else {
            assertEquals(false, BuildConfig.DEFAULT_HOSTED)
            assertEquals("", BuildConfig.REVIEW_PAIR_URL)
            assertEquals("", BuildConfig.REVIEW_APP_ORIGIN)
            assertEquals("", BuildConfig.EULA_URL)
            assertEquals("", BuildConfig.PRIVACY_URL)
            assertEquals("Built on Ky\u00A0Technologies.", BuildConfig.OPERATOR_LINE)
        }
    }
}
