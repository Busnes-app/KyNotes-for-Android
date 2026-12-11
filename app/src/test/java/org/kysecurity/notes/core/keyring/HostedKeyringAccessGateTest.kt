package org.kysecurity.notes.core.keyring

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.notes.core.keyring.lifecycle.KeyringLifecycle

class HostedKeyringAccessGateTest {
    @Test
    fun hostedAccountBlockedUntilKeyringReadyAcrossEveryLockedAndPendingState() {
        val unlockingStates = listOf(
            KeyringUiState.Idle,
            KeyringUiState.Starting,
            KeyringUiState.Exchanging,
            KeyringUiState.Unlocking,
            KeyringUiState.AwaitingBrowser("https://notes.krotri.app", "https://id.krotri.app/oauth/authorize", "com.android.chrome", false),
            KeyringUiState.StepUpRequired("https://notes.krotri.app"),
        )
        for (state in unlockingStates) {
            assertEquals(
                "Hosted account must stay gated in KEYRING_UNLOCKING for $state",
                SessionShellGate.KEYRING_UNLOCKING,
                HostedKeyringAccessGate.evaluate(hostedKeyring = true, unverifiedBuild = false, keyringState = state),
            )
            assertFalse(
                "Background sync must be blocked for hosted $state",
                HostedKeyringAccessGate.allowBackgroundSync(hostedKeyring = true, unverifiedBuild = false, keyringState = state),
            )
        }

        val lockedStates = listOf(
            KeyringUiState.Locked(reason = "Encryption keys are locked on this device."),
            KeyringUiState.Locked(reason = "Confirm your device lock.", requiresDeviceAuth = true),
            KeyringUiState.Locked(reason = "Legacy identity.", allowRetry = false, errorCode = KeyringLifecycle.LEGACY_KEY_ERROR_CODE),
            KeyringUiState.NoCallback("https://notes.krotri.app", fresh = false),
            KeyringUiState.UnverifiedBuild("https://notes.krotri.app", "notes.krotri.app"),
            KeyringUiState.LinkHandlingDisabled("https://notes.krotri.app", "notes.krotri.app", "org.kysecurity.notes"),
            KeyringUiState.BrowserPicker("https://notes.krotri.app", "https://id.krotri.app/oauth/authorize", emptyList()),
            KeyringUiState.BrowserInstallRequired(emptyList(), "https://notes.krotri.app"),
        )
        for (state in lockedStates) {
            assertEquals(
                "Hosted account must stay gated in KEYRING_LOCKED for $state",
                SessionShellGate.KEYRING_LOCKED,
                HostedKeyringAccessGate.evaluate(hostedKeyring = true, unverifiedBuild = false, keyringState = state),
            )
            assertFalse(
                "Background sync must be blocked for hosted $state",
                HostedKeyringAccessGate.allowBackgroundSync(hostedKeyring = true, unverifiedBuild = false, keyringState = state),
            )
        }

        assertEquals(
            SessionShellGate.KEYRING_LOCKED,
            HostedKeyringAccessGate.evaluate(hostedKeyring = true, unverifiedBuild = true, keyringState = KeyringUiState.Ready(0)),
        )
        assertFalse(
            HostedKeyringAccessGate.allowBackgroundSync(hostedKeyring = true, unverifiedBuild = true, keyringState = KeyringUiState.Ready(0)),
        )

        assertEquals(
            SessionShellGate.ALLOW_APP_SHELL,
            HostedKeyringAccessGate.evaluate(hostedKeyring = true, unverifiedBuild = false, keyringState = KeyringUiState.Ready(2)),
        )
        assertTrue(
            HostedKeyringAccessGate.allowBackgroundSync(hostedKeyring = true, unverifiedBuild = false, keyringState = KeyringUiState.Ready(2)),
        )
    }

    @Test
    fun selfHostedNonKeyringAccountAlwaysAllowsAppShellUnchanged() {
        val states = listOf(
            KeyringUiState.Idle,
            KeyringUiState.Locked("locked"),
            KeyringUiState.UnverifiedBuild("https://notes.example", "notes.example"),
            KeyringUiState.Ready(0),
        )
        for (state in states) {
            assertEquals(
                "Self-hosted account must bypass keyring gate for $state",
                SessionShellGate.ALLOW_APP_SHELL,
                HostedKeyringAccessGate.evaluate(hostedKeyring = false, unverifiedBuild = true, keyringState = state),
            )
            assertTrue(
                "Self-hosted account background sync must remain unchanged for $state",
                HostedKeyringAccessGate.allowBackgroundSync(hostedKeyring = false, unverifiedBuild = true, keyringState = state),
            )
        }
    }
}
