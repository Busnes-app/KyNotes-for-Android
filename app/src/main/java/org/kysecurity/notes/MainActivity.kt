package org.kysecurity.notes

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import org.kysecurity.notes.core.DemoColleagueKeys
import org.kysecurity.notes.storage.AuthMode
import org.kysecurity.notes.ui.AppShell
import org.kysecurity.notes.ui.KyNotesTheme
import org.kysecurity.notes.ui.LiveColleagueKeys
import org.kysecurity.notes.ui.SettingsScreen
import org.kysecurity.notes.ui.SignInScreen

class MainActivity : ComponentActivity() {
    private var scannedPairUri by mutableStateOf<String?>(null)

    private val qrLauncher = registerForActivityResult(ScanContract()) { result ->
        val contents = result.contents
        if (!contents.isNullOrBlank()) {
            scannedPairUri = contents
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        if (!BuildConfig.ALLOW_SCREENSHOTS) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        window.setHideOverlayWindows(true)
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)

        val app = application as KyNotesApp
        if (BuildConfig.ALLOW_SCREENSHOTS && savedInstanceState == null && intent.getBooleanExtra("demo_mode", false)) {
            app.signInController.enterDemo()
        }
        var themeSelection by mutableStateOf(app.preferencesStore.themeSelection())
        var railOnRight by mutableStateOf(app.preferencesStore.railOnRight())
        var showSettings by mutableStateOf(false)

        setContent {
            KyNotesTheme(selection = themeSelection) {
                val active = app.signInController.account.collectAsState().value
                val scopedDrafts by app.scopedDrafts.collectAsState()
                val draftPersistenceError by app.draftPersistenceError.collectAsState()
                val activeScope = active?.let { it.origin to it.userId }
                val pageDrafts = if (scopedDrafts.scope == activeScope) scopedDrafts.drafts else emptyMap()
                val signInBusy by app.signInController.busy.collectAsState()
                val signInError by app.signInController.error.collectAsState()
                val awaitingSsoPair by app.signInController.awaitingSsoPair.collectAsState()
                BackHandler(enabled = active != null && showSettings) {
                    showSettings = false
                }
                when {
                    active == null -> SignInScreen(
                        authApi = app.authApi,
                        signInBusy = signInBusy,
                        signInError = signInError,
                        awaitingSsoPair = awaitingSsoPair,
                        pendingScannedPairUri = scannedPairUri,
                        onClearScannedPairUri = { scannedPairUri = null },
                        onClearSignInError = { app.signInController.clearError() },
                        onRequestScanQr = { launchQrScanner() },
                        onOpenBrowserUrl = { url -> openExternalHttps(url) },
                        onBrowserSsoOpened = { app.signInController.markBrowserSsoOpened() },
                        onPasswordSignIn = { origin, username, pw ->
                            app.signInController.signInWithPassword(origin, username, pw)
                        },
                        onSubmitManualPairing = { raw ->
                            app.signInController.submitManualPairing(raw)
                        },
                        onEnterDemo = {
                            app.signInController.enterDemo()
                        },
                    )

                    showSettings -> SettingsScreen(
                        account = active,
                        colleagueKeys = remember(active) {
                            if (active.authMode == AuthMode.DEMO) {
                                DemoColleagueKeys()
                            } else {
                                LiveColleagueKeys(active, app.notesClient, app.identityVault, app.trustStore, app.workspaceCoordinator)
                            }
                        },
                        themeSelection = themeSelection,
                        railOnRight = railOnRight,
                        onSelectTheme = { next ->
                            app.preferencesStore.setThemeSelection(next)
                            themeSelection = next
                        },
                        onSelectRailOnRight = { onRight ->
                            app.preferencesStore.setRailOnRight(onRight)
                            railOnRight = onRight
                        },
                        onExitDemo = {
                            app.clearDraftsOnSignOut()
                            showSettings = false
                            app.signInController.signOut()
                        },
                        onBack = { showSettings = false },
                    )

                    else -> AppShell(
                        account = active,
                        notesClient = app.notesClient,
                        identityVault = app.identityVault,
                        noteCache = app.noteCache,
                        trustStore = app.trustStore,
                        workspaceCoordinator = app.workspaceCoordinator,
                        railOnRight = railOnRight,
                        drafts = pageDrafts,
                        draftPersistenceError = draftPersistenceError,
                        onRestoreDrafts = { restored ->
                            app.restorePersistedDrafts(active.origin, active.userId, restored)
                        },
                        onDraftChange = { epoch, key, draft ->
                            app.updateDraft(active.origin, active.userId, epoch, key, draft)
                        },
                        onDraftSaved = { epoch, key, submitted, savedVersion ->
                            app.afterDraftSaved(active.origin, active.userId, epoch, key, submitted, savedVersion)
                        },
                        onDraftDeleted = { epoch, key ->
                            app.afterDraftDeleted(active.origin, active.userId, epoch, key)
                        },
                        onDraftsFlushed = { epoch, flushedVersions ->
                            app.afterDraftsFlushed(active.origin, active.userId, epoch, flushedVersions)
                        },
                        onOpenSettings = { showSettings = true },
                        onSignOut = {
                            app.clearDraftsOnSignOut()
                            // Invalidate any in-flight workspace save/sync/draft write and serialize
                            // disposable cache clearing under the workspace lock; preserve durable
                            // TrustStore pins, steward approvals, and generation floors across sign-out.
                            app.workspaceCoordinator.invalidateAndClear()
                            showSettings = false
                            app.signInController.signOut()
                        },
                    )
                }
            }
        }
    }

    private fun launchQrScanner() {
        val options = ScanOptions().apply {
            setCaptureActivity(SecureCaptureActivity::class.java)
            setDesiredBarcodeFormats(ScanOptions.QR_CODE)
            setBeepEnabled(false)
            setOrientationLocked(false)
        }
        qrLauncher.launch(options)
    }

    private fun openExternalHttps(url: String): Boolean {
        val parsed = Uri.parse(url)
        if (!parsed.scheme.equals("https", ignoreCase = true)) return false
        return try {
            startActivity(Intent(Intent.ACTION_VIEW, parsed))
            true
        } catch (_: ActivityNotFoundException) {
            false
        }
    }
}
