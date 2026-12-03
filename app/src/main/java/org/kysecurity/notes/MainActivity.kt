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
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.lifecycleScope
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.kysecurity.notes.storage.AuthMode
import org.kysecurity.notes.storage.StoredAccount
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
        var account by mutableStateOf(app.sessionStore.load())
        var themeSelection by mutableStateOf(app.preferencesStore.themeSelection())
        var railOnRight by mutableStateOf(app.preferencesStore.railOnRight())
        var showSettings by mutableStateOf(false)

        setContent {
            KyNotesTheme(selection = themeSelection) {
                val active = account
                BackHandler(enabled = active != null && showSettings) {
                    showSettings = false
                }
                when {
                    active == null -> SignInScreen(
                        authApi = app.authApi,
                        pendingScannedPairUri = scannedPairUri,
                        onClearScannedPairUri = { scannedPairUri = null },
                        onRequestScanQr = { launchQrScanner() },
                        onOpenBrowserUrl = { url -> openExternalHttps(url) },
                        onSignedIn = { saved ->
                            app.sessionStore.save(saved)
                            account = saved
                            showSettings = false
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
                        railOnRight = railOnRight,
                        onOpenSettings = { showSettings = true },
                        onSignOut = {
                            val previous = active
                            app.sessionStore.clear()
                            account = null
                            showSettings = false
                            if (previous.authMode == AuthMode.SESSION && previous.sessionCookie.isNotEmpty()) {
                                lifecycleScope.launch {
                                    withContext(Dispatchers.IO) {
                                        runCatching {
                                            app.authApi.logout(
                                                previous.origin,
                                                previous.sessionCookie,
                                                previous.csrfToken,
                                                previous.pin,
                                            )
                                        }
                                    }
                                }
                            }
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
