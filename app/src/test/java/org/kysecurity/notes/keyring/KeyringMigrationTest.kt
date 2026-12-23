package org.kysecurity.notes.keyring

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.notes.core.DeviceCredentialToken
import org.kysecurity.notes.core.keyring.KeyringOriginPolicy
import org.kysecurity.notes.core.keyring.KeyringUiState
import org.kysecurity.notes.core.keyring.lifecycle.FakeApp
import org.kysecurity.notes.core.keyring.lifecycle.FakeServer
import org.kysecurity.notes.core.keyring.lifecycle.FakeVault
import org.kysecurity.notes.core.keyring.lifecycle.Fx
import org.kysecurity.notes.core.keyring.lifecycle.KeyringLifecycle
import org.kysecurity.notes.core.keyring.lifecycle.PhoneTime
import org.kysecurity.notes.core.keyring.lifecycle.RequestOrder
import org.kysecurity.notes.core.keyring.lifecycle.SessionCheck
import org.kysecurity.notes.storage.AuthMode
import org.kysecurity.notes.storage.StoredAccount

/** A session saved before keyring support must not bypass the lifecycle after an upgrade. */
@OptIn(ExperimentalCoroutinesApi::class)
class KeyringMigrationTest {
    private fun saved(origin: String, mode: AuthMode = AuthMode.PAIRED_DEVICE) = StoredAccount(
        origin = origin,
        pin = null,
        authMode = mode,
        userId = "u-1",
        username = "alice",
        role = "user",
        sessionCookie = "",
        csrfToken = "",
        deviceId = "dev-old",
        deviceSecret = "sec-old",
        deviceFingerprint = "",
        devicePrivateKeyB64 = "",
        orgId = "org-1",
    )

    @Test
    fun preKeyringHostedSessionBecomesAHostedKeyringAccount() {
        assertTrue(saved(KeyringOriginPolicy.PROD_NOTES_ORIGIN).migratedToKeyring(stagingEnabled = false).hostedKeyring)
        assertTrue(saved(KeyringOriginPolicy.STAGING_NOTES_ORIGIN).migratedToKeyring(stagingEnabled = true).hostedKeyring)
        assertFalse("self-hosted is unchanged", saved("https://notes.example.org").migratedToKeyring(false).hostedKeyring)
        assertFalse("demo is unchanged", saved(KeyringOriginPolicy.PROD_NOTES_ORIGIN, AuthMode.DEMO).migratedToKeyring(false).hostedKeyring)
    }

    @Test
    fun stagingBuildNeverRestoresAProductionSession() {
        assertEquals(null, saved(KeyringOriginPolicy.PROD_NOTES_ORIGIN).restorableFor(stagingEnabled = true))
        assertEquals(null, saved(KeyringOriginPolicy.PROD_NOTES_ORIGIN, AuthMode.SESSION).restorableFor(stagingEnabled = true))
        assertTrue(saved(KeyringOriginPolicy.STAGING_NOTES_ORIGIN).restorableFor(stagingEnabled = true)!!.hostedKeyring)
        assertFalse(saved("https://notes.example.org").restorableFor(stagingEnabled = true)!!.hostedKeyring)
        assertTrue("production builds still restore it", saved(KeyringOriginPolicy.PROD_NOTES_ORIGIN).restorableFor(false)!!.hostedKeyring)
    }

    @Test
    fun migratedSessionStaysLockedAndARevocationWipesItsStores() = runTest {
        val app = FakeApp()
        val vault = FakeVault()
        val d = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(d + SupervisorJob())
        val restored = saved(KeyringOriginPolicy.PROD_NOTES_ORIGIN).migratedToKeyring(false).toHostedSession()
        val server = FakeServer()
        val lc = KeyringLifecycle(server, vault, app, restored, scope, d, d, callbackHosts = setOf("notes.krotri.app"), clock = { Fx.at(Fx.START_MS) })
        lc.start()
        lc.unlock()
        advanceUntilIdle()
        assertTrue("no cached subkey or scope: locked until a keyring sign-in", lc.state.value is KeyringUiState.Locked)
        assertEquals(0, app.publishCount)

        server.check = SessionCheck.REVOKED
        lc.onRejection(
            KeyringOriginPolicy.PROD_NOTES_ORIGIN,
            DeviceCredentialToken.encode("dev-old", "sec-old"),
            "device_revoked",
            RequestOrder.next(),
        )
        advanceUntilIdle()
        assertEquals("a pause must not overwrite the saved pairing", 0, app.persistCount)
        assertEquals(listOf("u-1"), app.wipedStores)
        scope.cancel()
    }

    @Test
    fun pauseAndLastSuccessSurviveTheSavedSession() {
        val session = saved(KeyringOriginPolicy.PROD_NOTES_ORIGIN).migratedToKeyring(false).toHostedSession()
            .copy(paused = true, verified = PhoneTime(42L, 41L, 3))
        assertEquals(session, session.toStoredAccount().toHostedSession())
    }
}
