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
import androidx.compose.runtime.setValue
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import org.kysecurity.notes.core.DraftKey
import org.kysecurity.notes.core.PageDraft
import org.kysecurity.notes.core.PageDrafts
import org.kysecurity.notes.ui.AppShell
import org.kysecurity.notes.ui.KyNotesTheme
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
        var themeSelection by mutableStateOf(app.preferencesStore.themeSelection())
        var railOnRight by mutableStateOf(app.preferencesStore.railOnRight())
        var showSettings by mutableStateOf(false)
        var pageDrafts by mutableStateOf<Map<DraftKey, PageDraft>>(emptyMap())
        var draftUserId by mutableStateOf<String?>(null)

        setContent {
            KyNotesTheme(selection = themeSelection) {
                val active = app.signInController.account.collectAsState().value
                if (active?.userId != draftUserId) {
                    pageDrafts = emptyMap()
                    draftUserId = active?.userId
                }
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
                        onPairDevice = { pairUri ->
                            app.signInController.pairDevice(pairUri)
                        },
                    )

                    showSettings -> SettingsScreen(
                        account = active,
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
                        onBack = { showSettings = false },
                    )

                    else -> AppShell(
                        account = active,
                        notesClient = app.notesClient,
                        identityVault = app.identityVault,
                        noteCache = app.noteCache,
                        trustStore = app.trustStore,
                        workspaceMutex = app.workspaceMutex,
                        railOnRight = railOnRight,
                        drafts = pageDrafts,
                        onDraftChange = { key, draft -> pageDrafts = pageDrafts + (key to draft) },
                        onDraftSaved = { key, submitted, savedVersion ->
                            pageDrafts = PageDrafts.afterSave(pageDrafts, key, submitted, savedVersion)
                        },
                        onDraftDeleted = { key ->
                            pageDrafts = PageDrafts.afterDelete(pageDrafts, key)
                        },
                        onOpenSettings = { showSettings = true },
                        onSignOut = {
                            pageDrafts = emptyMap()
                            // Clear disposable cached note plaintext only; preserve durable TrustStore
                            // pins, steward approvals, and generation floors across sign-out.
                            app.noteCache.clear()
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
