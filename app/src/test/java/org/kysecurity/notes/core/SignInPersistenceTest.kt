package org.kysecurity.notes.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

class SignInPersistenceTest {
    private class FakeIdentity : AutoCloseable {
        var closed = false
        override fun close() {
            closed = true
        }
    }

    @Test
    fun savesIdentityBeforeSessionAndClosesIdentity() {
        val order = mutableListOf<String>()
        val id = FakeIdentity()
        persistSignIn(
            account = "acct",
            identity = id,
            saveIdentity = { order += "identity" },
            clearIdentity = { order += "clear" },
            saveSession = { order += "session" },
        )
        assertEquals(listOf("identity", "session"), order)
        assertTrue(id.closed)
    }

    @Test
    fun identitySaveFailureNeverWritesSessionAndStillClosesIdentity() {
        val order = mutableListOf<String>()
        val id = FakeIdentity()
        assertThrows(IOException::class.java) {
            persistSignIn(
                account = "acct",
                identity = id,
                saveIdentity = {
                    order += "identity"
                    throw IOException("keystore unavailable")
                },
                clearIdentity = { order += "clear" },
                saveSession = { order += "session" },
            )
        }
        assertEquals(listOf("identity"), order)
        assertTrue(id.closed)
    }

    @Test
    fun sessionSaveFailureRollsBackSavedIdentity() {
        val order = mutableListOf<String>()
        val id = FakeIdentity()
        assertThrows(IOException::class.java) {
            persistSignIn(
                account = "acct",
                identity = id,
                saveIdentity = { order += "identity" },
                clearIdentity = { order += "clear" },
                saveSession = {
                    order += "session"
                    throw IOException("disk full")
                },
            )
        }
        assertEquals(listOf("identity", "session", "clear"), order)
        assertTrue(id.closed)
    }

    @Test
    fun signInWithoutIdentityClearsAnyStaleIdentityFirst() {
        val order = mutableListOf<String>()
        persistSignIn<String, FakeIdentity>(
            account = "acct",
            identity = null,
            saveIdentity = { order += "identity" },
            clearIdentity = { order += "clear" },
            saveSession = { order += "session" },
        )
        assertEquals(listOf("clear", "session"), order)
    }
}
