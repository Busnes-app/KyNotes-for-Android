package org.kysecurity.notes.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class LoginDerivationTest {
    @Test
    fun matchesServerAuthAndEnvelopeVectors() {
        // Exact vector from kynotes-server testdata/protocol/auth_vectors.json and envelope_vectors.json.
        val password = "correct horse battery staple".toCharArray()
        val salt = "MDEyMzQ1Njc4OWFiY2RlZg=="
        val keys = LoginDerivation.deriveLoginKeys(
            password = password,
            loginSaltBase64 = salt,
            iterations = 100_000,
            floor = LoginDerivation.LEGACY_MIN_ITERATIONS,
        )
        keys.use {
            assertEquals(
                "b9eb85992f985b432a3feaf4f5ea0b7b7960a5da42c640a3b9d93a83fc5bef1d",
                it.authSecret,
            )
            assertEquals(
                "0fcfca2dc9608dc5a6b2d7609629ddf7cdee5b83aeda1306075880f777bc3978",
                LoginDerivation.toHex(it.userKek),
            )
        }
        assertArrayEquals(ByteArray(32), keys.userKek)
    }

    @Test
    fun refusesIterationsBelowDefaultFloor() {
        assertThrows(IllegalArgumentException::class.java) {
            LoginDerivation.deriveLoginKeys(
                password = "secret".toCharArray(),
                loginSaltBase64 = "MDEyMzQ1Njc4OWFiY2RlZg==",
                iterations = 100_000,
            )
        }
    }

    @Test
    fun refusesShortOrInvalidSalt() {
        assertThrows(IllegalArgumentException::class.java) {
            LoginDerivation.deriveLoginKeys(
                password = "secret".toCharArray(),
                loginSaltBase64 = "c2hvcnQ=",
                iterations = 600_000,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            LoginDerivation.deriveLoginKeys(
                password = "secret".toCharArray(),
                loginSaltBase64 = "!!!not-base64!!!",
                iterations = 600_000,
            )
        }
    }
}
