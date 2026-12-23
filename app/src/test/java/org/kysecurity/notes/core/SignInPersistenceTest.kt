package org.kysecurity.notes.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

class SignInPersistenceTest {
    private class FakeIdentity(val label: String = "new") : AutoCloseable {
        var closed = false
        override fun close() {
            closed = true
        }
    }

    @Test
    fun clearsPriorSessionThenSavesIdentityThenSessionAndClosesIdentity() {
        val order = mutableListOf<String>()
        var storedSession: String? = null
        var storedIdentity: String? = null
        val id = FakeIdentity("id-1")
        persistSignIn(
            account = "acct-1",
            identity = id,
            clearSession = { order += "clearSession"; storedSession = null },
            saveIdentity = { order += "saveIdentity"; storedIdentity = it.label },
            clearIdentity = { order += "clearIdentity"; storedIdentity = null },
            saveSession = { order += "saveSession"; storedSession = it },
        )
        assertEquals(listOf("clearSession", "saveIdentity", "saveSession"), order)
        assertEquals("acct-1", storedSession)
        assertEquals("id-1", storedIdentity)
        assertTrue(id.closed)
    }

    @Test
    fun replacingExistingAccountInvalidatesPriorSessionWhenIdentitySaveFails() {
        var storedSession: String? = "existing-acct"
        var storedIdentity: String? = "existing-id"
        val id = FakeIdentity("new-id")
        assertThrows(IOException::class.java) {
            persistSignIn(
                account = "new-acct",
                identity = id,
                clearSession = { storedSession = null },
                saveIdentity = { throw IOException("keystore unavailable") },
                clearIdentity = { storedIdentity = null },
                saveSession = { storedSession = it },
            )
        }
        assertNull("Old session must be cleared before mutating identity", storedSession)
        assertEquals("existing-id", storedIdentity)
        assertTrue(id.closed)
    }

    @Test
    fun replacingExistingAccountLeavesNoStaleSessionOrOrphanIdentityWhenSessionSaveFails() {
        val order = mutableListOf<String>()
        var storedSession: String? = "existing-acct"
        var storedIdentity: String? = "existing-id"
        val id = FakeIdentity("new-id")
        assertThrows(IOException::class.java) {
            persistSignIn(
                account = "new-acct",
                identity = id,
                clearSession = { order += "clearSession"; storedSession = null },
                saveIdentity = { order += "saveIdentity"; storedIdentity = it.label },
                clearIdentity = { order += "clearIdentity"; storedIdentity = null },
                saveSession = {
                    order += "saveSession"
                    throw IOException("disk full")
                },
            )
        }
        assertEquals(listOf("clearSession", "saveIdentity", "saveSession", "clearSession", "clearIdentity"), order)
        assertNull("Prior session must not remain after replacement failure", storedSession)
        assertNull("New identity must be rolled back after session save failure", storedIdentity)
        assertTrue(id.closed)
    }

    @Test
    fun signInWithoutIdentityClearsSessionAndStaleIdentityBeforeSavingSession() {
        val order = mutableListOf<String>()
        var storedSession: String? = "existing-acct"
        var storedIdentity: String? = "existing-id"
        persistSignIn<String, FakeIdentity>(
            account = "paired-acct",
            identity = null,
            clearSession = { order += "clearSession"; storedSession = null },
            saveIdentity = { order += "saveIdentity"; storedIdentity = it.label },
            clearIdentity = { order += "clearIdentity"; storedIdentity = null },
            saveSession = { order += "saveSession"; storedSession = it },
        )
        assertEquals(listOf("clearSession", "clearIdentity", "saveSession"), order)
        assertEquals("paired-acct", storedSession)
        assertNull(storedIdentity)
    }
}
