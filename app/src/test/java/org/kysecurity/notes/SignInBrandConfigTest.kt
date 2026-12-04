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
            assertEquals("https://krotri.com/eula.html", BuildConfig.EULA_URL)
            assertEquals("https://krotri.com/privacy.html", BuildConfig.PRIVACY_URL)
        } else {
            assertEquals(false, BuildConfig.DEFAULT_HOSTED)
            assertEquals("", BuildConfig.EULA_URL)
            assertEquals("", BuildConfig.PRIVACY_URL)
        }
    }
}
