package org.kysecurity.notes

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeoutOrNull
import org.kysecurity.notes.core.DemoColleagueKeys
import org.kysecurity.notes.core.SsoConfig
import org.kysecurity.notes.core.keyring.BrowserAllowList
import org.kysecurity.notes.core.keyring.HostedKeyringAccessGate
import org.kysecurity.notes.core.keyring.KeyringOriginPolicy
import org.kysecurity.notes.core.keyring.KeyringUiState
import org.kysecurity.notes.core.keyring.SessionShellGate
import org.kysecurity.notes.core.keyring.lifecycle.SignInRequest
import org.kysecurity.notes.core.keyring.toAdvert
import org.kysecurity.notes.keyring.AndroidAppLinkPreflight
import org.kysecurity.notes.keyring.CustomTabsBrowserResolver
import org.kysecurity.notes.storage.AuthMode
import org.kysecurity.notes.ui.AppShell
import org.kysecurity.notes.ui.KeyringLockScreen
import org.kysecurity.notes.ui.KyNotesTheme
import org.kysecurity.notes.ui.LiveColleagueKeys
import org.kysecurity.notes.ui.LocalReturnCover
import org.kysecurity.notes.ui.ReturnCover
import org.kysecurity.notes.ui.SettingsScreen
import org.kysecurity.notes.ui.SignInScreen
import org.kysecurity.notes.ui.SignOutDialog

private const val ACCESS_CHECK_EVERY_MS = 15 * 60 * 1000L
private const val TIME_CHECK_EVERY_MS = 30 * 1000L

/** How long the notes stay covered on a return while the server doesn't answer. */
private const val COVER_LIMIT_MS = 3_000L

class MainActivity : ComponentActivity() {
    private val cover = ReturnCover(this)
    private var returns by mutableIntStateOf(0)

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
            app.enterDemo()
        }
        var themeSelection by mutableStateOf(app.preferencesStore.themeSelection())
        var railOnRight by mutableStateOf(app.preferencesStore.railOnRight())
        var requireDeviceLockForKeyring by mutableStateOf(app.preferencesStore.requireDeviceLockForKeyring())
        var showSettings by mutableStateOf(false)
        var syncRequest by mutableIntStateOf(0)

        setContent {
            CompositionLocalProvider(LocalReturnCover provides cover) { KyNotesTheme(selection = themeSelection) {
                app.starts.collectAsState().value // takes the controllers below anew once they are replaced
                val active = app.signInController.account.collectAsState().value
                val allDrafts by app.drafts.drafts.collectAsState()
                val draftPersistenceError by app.drafts.persistenceError.collectAsState()
                val pageDrafts = active?.let { allDrafts[it.origin to it.userId] }.orEmpty()
                val signOutNotice by app.owedSignOuts.notice.collectAsState()
                val removedNotice by app.preferencesStore.removedNotice.collectAsState()
                val signInBusy by app.signInController.busy.collectAsState()
                val signInError by app.signInController.error.collectAsState()
                val awaitingSsoPair by app.signInController.awaitingSsoPair.collectAsState()
                val savedUnreadable by app.signInController.unreadable.collectAsState()
                val savedKeyLost by app.signInController.savedKeyLost.collectAsState()
                val restoredCheckFailed by app.signInController.restoredCheckFailed.collectAsState()
                val keyringState by app.keyring.state.collectAsState()
                val hasCachedSubkey by app.keyring.hasCachedSubkey.collectAsState()

                LaunchedEffect(keyringState) {
                    val stepUp = keyringState as? KeyringUiState.StepUpRequired ?: return@LaunchedEffect
                    startKeyringSignIn(
                        origin = stepUp.origin,
                        ssoConfig = null,
                        fresh = true,
                        isRetry = true,
                        pin = active?.pin,
                    )
                }

                BackHandler(enabled = active != null && showSettings) {
                    showSettings = false
                }

                val toggleRequireDeviceLock: (Boolean) -> Unit = { required ->
                    if (app.setRequireDeviceLockForKeyring(required)) {
                        requireDeviceLockForKeyring = required
                    } else {
                        Toast.makeText(
                            this@MainActivity,
                            getString(R.string.keyring_device_lock_unavailable),
                            Toast.LENGTH_LONG,
                        ).show()
                    }
                }

                // Names the account it asks about, so it never outlives that one and never asks the next.
                val activeKey = active?.let { "${it.origin}\n${it.userId}\n${it.deviceId}" }
                var askSignOutOf by rememberSaveable { mutableStateOf<String?>(null) }
                LaunchedEffect(activeKey) { if (askSignOutOf != activeKey) askSignOutOf = null }
                val signOutNow: () -> Unit = {
                    askSignOutOf = null
                    showSettings = false
                    // Demo drafts live only in memory; every other account's go with its recorded wipe,
                    // which keeps TrustStore pins, steward approvals and generation floors.
                    if (active?.authMode == AuthMode.DEMO) app.clearDemoDrafts()
                    app.signInController.signOut()
                }
                // Also from the lock screen, whatever closed it: it is the only way for another account to use this phone.
                val performSignOut: () -> Unit = { if (active?.authMode == AuthMode.DEMO) signOutNow() else askSignOutOf = activeKey }
                if (activeKey != null && askSignOutOf == activeKey) SignOutDialog(onConfirm = signOutNow, onDismiss = { askSignOutOf = null })

                // The sign-in screen shows these itself; a signed-in one has nowhere else to.
                LaunchedEffect(signInError, active != null) {
                    if (active != null) {
                        signInError?.let { Toast.makeText(this@MainActivity, it, Toast.LENGTH_LONG).show() }
                    }
                }

                // Ends the grace period of a hosted session that stays open through an outage.
                LaunchedEffect(app.keyring) {
                    while (true) {
                        delay(TIME_CHECK_EVERY_MS)
                        app.keyring.checkTime()
                    }
                }

                // Notes shown on an old confirmation wait for a new one. Only an answer ends that early.
                LaunchedEffect(returns) {
                    if (app.isAccessCheckDue()) {
                        withTimeoutOrNull(COVER_LIMIT_MS) {
                            app.confirmAccess()
                            if (app.isAccessCheckDue()) awaitCancellation()
                        }
                    }
                    if (cover.isUp) {
                        // What the answer changed is drawn first, so the notes never show in between.
                        repeat(2) { withFrameNanos { } }
                        cover.lift()
                    }
                }

                // Asks again while the app stays open.
                LaunchedEffect(app.keyring) {
                    while (true) {
                        delay(ACCESS_CHECK_EVERY_MS)
                        app.keyring.checkAccess()
                        app.signInController.checkRemoval()
                    }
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
                            app.enterDemo()
                        },
                        keyringState = keyringState,
                        signOutNotice = signOutNotice,
                        onDismissSignOutNotice = { app.owedSignOuts.dismiss() },
                        removedNotice = removedNotice,
                        onDismissRemovedNotice = { app.preferencesStore.setRemovedNotice(false) },
                        savedUnreadable = savedUnreadable,
                        savedKeyLost = savedKeyLost,
                        onRetryUnreadable = { app.signInController.retryUnreadable() },
                        onRemoveUnreadable = { app.signInController.removeUnreadable() },
                        onStartKeyringSignIn = { origin, ssoCfg, fresh ->
                            startKeyringSignIn(origin, ssoCfg, fresh)
                        },
                        onRetryKeyringSignIn = { origin, fresh ->
                            startKeyringSignIn(origin, ssoConfig = null, fresh = fresh, isRetry = true)
                        },
                        onPickKeyringBrowser = { browser ->
                            app.keyring.launchPickedBrowser(browser) { _, url ->
                                CustomTabsBrowserResolver.launchCustomTab(this@MainActivity, url, browser)
                            }
                        },
                        onOpenAppLinkSettings = { pkg -> openAppLinkSettings(pkg) },
                        onDismissKeyringState = { app.keyring.resetToIdle() },
                    )

                    active.authMode == AuthMode.DEMO -> {
                        AppShell(
                            account = active,
                            notesClient = app.notesClient,
                            loadIdentity = { null },
                            noteCache = app.noteCache,
                            trustStore = app.trustStore,
                            workspaceCoordinator = app.workspaceCoordinator,
                            railOnRight = railOnRight,
                            drafts = pageDrafts,
                            liveDraft = { app.drafts.current(active.origin, active.userId, it) },
                            draftPersistenceError = draftPersistenceError,
                            onRestoreDrafts = { epoch, restored ->
                                app.drafts.restore(active.origin, active.userId, epoch, restored)
                            },
                            onDraftChange = { epoch, key, draft ->
                                app.drafts.edited(active.origin, active.userId, epoch, key, draft)
                            },
                            onDraftSaved = { epoch, key, submitted, savedVersion ->
                                app.drafts.saved(active.origin, active.userId, epoch, key, submitted, savedVersion)
                            },
                            onDraftDeleted = { epoch, key ->
                                app.drafts.deleted(active.origin, active.userId, epoch, key)
                            },
                            onDraftsFlushed = { epoch, flushedVersions ->
                                app.drafts.flushed(active.origin, active.userId, epoch, flushedVersions)
                            },
                            settings = if (showSettings) {
                                {
                                    SettingsScreen(
                                        account = active,
                                        colleagueKeys = remember { DemoColleagueKeys() },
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
                                            app.clearDemoDrafts()
                                            showSettings = false
                                            app.signInController.signOut()
                                        },
                                        onBack = { showSettings = false },
                                    )
                                }
                            } else {
                                null
                            },
                            onOpenSettings = { showSettings = true },
                            onSignOut = performSignOut,
                        )
                    }

                    else -> {
                        val shellGate = HostedKeyringAccessGate.evaluate(
                            hostedKeyring = active.hostedKeyring,
                            unverifiedBuild = active.keyringUnverifiedBuild,
                            keyringState = keyringState,
                        )
                        if (active.hostedKeyring) {
                            LaunchedEffect(
                                active.origin,
                                active.userId,
                                active.deviceId,
                                active.deviceSecret,
                                active.keyringUnverifiedBuild,
                            ) {
                                if (app.keyring.state.value is KeyringUiState.Idle) app.keyring.unlock()
                            }
                        }

                        if (shellGate != SessionShellGate.ALLOW_APP_SHELL) {
                            if (showSettings) {
                                SettingsScreen(
                                    account = active,
                                    colleagueKeys = null,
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
                                    keyringState = keyringState,
                                    requireDeviceLockForKeyring = requireDeviceLockForKeyring,
                                    onToggleRequireDeviceLockForKeyring = toggleRequireDeviceLock,
                                    onOpenUrl = { url -> openExternalHttps(url) },
                                    onUnlockKeyring = {
                                        showSettings = false
                                        val locked = keyringState as? KeyringUiState.Locked
                                        if (locked?.requiresDeviceAuth == true && hasCachedSubkey) {
                                            app.keyring.unlock()
                                        } else {
                                            startKeyringSignIn(
                                                origin = active.origin,
                                                ssoConfig = null,
                                                fresh = false,
                                                isRetry = true,
                                                pin = active.pin,
                                            )
                                        }
                                    },
                                    onBack = { showSettings = false },
                                )
                            } else {
                                KeyringLockScreen(
                                    account = active,
                                    gate = shellGate,
                                    keyringState = keyringState,
                                    hasCachedSubkey = hasCachedSubkey,
                                    onUnlockWithDeviceLock = {
                                        app.keyring.unlock()
                                    },
                                    onReauthenticate = { fresh ->
                                        startKeyringSignIn(
                                            origin = active.origin,
                                            ssoConfig = null,
                                            fresh = fresh,
                                            isRetry = true,
                                            pin = active.pin,
                                        )
                                    },
                                    onPickBrowser = { browser ->
                                        app.keyring.launchPickedBrowser(browser) { _, url ->
                                            CustomTabsBrowserResolver.launchCustomTab(this@MainActivity, url, browser)
                                        }
                                    },
                                    onOpenInstallUrl = { url -> openExternalHttps(url) },
                                    onOpenAppLinkSettings = { pkg -> openAppLinkSettings(pkg) },
                                    onOpenSettings = { showSettings = true },
                                    onSignOut = performSignOut,
                                )
                            }
                        } else if (!active.hostedKeyring && !active.keyringClassified) {
                            LaunchedEffect(active.origin, active.userId, active.deviceId) {
                                if (!app.signInController.restoredCheckFailed.value) {
                                    app.signInController.validateRestoredSession()
                                }
                            }
                            Surface(modifier = Modifier.fillMaxSize()) {
                                if (restoredCheckFailed) {
                                    Column(
                                        modifier = Modifier
                                            .fillMaxSize()
                                            .padding(24.dp),
                                        verticalArrangement = Arrangement.spacedBy(12.dp, Alignment.CenterVertically),
                                        horizontalAlignment = Alignment.CenterHorizontally,
                                    ) {
                                        Text(
                                            text = stringResource(R.string.keyring_checking_server_body),
                                            style = MaterialTheme.typography.bodyLarge,
                                            color = MaterialTheme.colorScheme.error,
                                            textAlign = TextAlign.Center,
                                        )
                                        Button(onClick = { app.signInController.validateRestoredSession() }) {
                                            Text(stringResource(R.string.keyring_try_again))
                                        }
                                        OutlinedButton(onClick = performSignOut) {
                                            Text(stringResource(R.string.action_sign_out))
                                        }
                                    }
                                } else {
                                    Box(
                                        modifier = Modifier.fillMaxSize(),
                                        contentAlignment = Alignment.Center,
                                    ) {
                                        CircularProgressIndicator()
                                    }
                                }
                            }
                        } else {
                            AppShell(
                                account = active,
                                notesClient = app.notesClient,
                                loadIdentity = { app.loadIdentityFor(active) },
                                noteCache = app.noteCache,
                                trustStore = app.trustStore,
                                workspaceCoordinator = app.workspaceCoordinator,
                                railOnRight = railOnRight,
                                drafts = pageDrafts,
                                liveDraft = { app.drafts.current(active.origin, active.userId, it) },
                                draftPersistenceError = draftPersistenceError,
                                onRestoreDrafts = { epoch, restored ->
                                    app.drafts.restore(active.origin, active.userId, epoch, restored)
                                },
                                onDraftChange = { epoch, key, draft ->
                                    app.drafts.edited(active.origin, active.userId, epoch, key, draft)
                                },
                                onDraftSaved = { epoch, key, submitted, savedVersion ->
                                    app.drafts.saved(active.origin, active.userId, epoch, key, submitted, savedVersion)
                                },
                                onDraftDeleted = { epoch, key ->
                                    app.drafts.deleted(active.origin, active.userId, epoch, key)
                                },
                                onDraftsFlushed = { epoch, flushedVersions ->
                                    app.drafts.flushed(active.origin, active.userId, epoch, flushedVersions)
                                },
                                syncRequest = syncRequest,
                                settings = if (showSettings) {
                                    {
                                        SettingsScreen(
                                            account = active,
                                            colleagueKeys = remember(active) {
                                                LiveColleagueKeys(
                                                    account = active,
                                                    notesClient = app.notesClient,
                                                    loadIdentity = { app.loadIdentityFor(active) },
                                                    trustStore = app.trustStore,
                                                    coordinator = app.workspaceCoordinator,
                                                    onTrusted = { syncRequest++ },
                                                )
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
                                            keyringState = keyringState,
                                            requireDeviceLockForKeyring = requireDeviceLockForKeyring,
                                            onToggleRequireDeviceLockForKeyring = toggleRequireDeviceLock,
                                            onOpenUrl = { url -> openExternalHttps(url) },
                                            onUnlockKeyring = {
                                                showSettings = false
                                                app.keyring.unlock()
                                            },
                                            onBack = { showSettings = false },
                                        )
                                    }
                                } else {
                                    null
                                },
                                onOpenSettings = { showSettings = true },
                                onSignOut = performSignOut,
                            )
                        }
                    }
                }
            } }
        }
    }

    override fun onStart() {
        super.onStart()
        (application as? KyNotesApp)?.let {
            if (it.isAccessCheckDue()) cover.put()
            returns++
            it.setActiveActivity(this)
            it.owedSignOuts.retry()
            it.signInController.checkRemoval()
        }
    }

    override fun onStop() {
        (application as? KyNotesApp)?.let {
            it.drafts.saveNow()
            it.clearActiveActivity(this)
        }
        super.onStop()
    }

    override fun onResume() {
        super.onResume()
        val app = application as? KyNotesApp ?: return
        app.keyring.onHostActivityResumed()
        // Back from installing a browser: try the same sign-in again.
        (app.keyring.state.value as? KeyringUiState.BrowserInstallRequired)?.let { waiting ->
            startKeyringSignIn(
                origin = waiting.origin,
                ssoConfig = null,
                fresh = waiting.fresh,
                isRetry = true,
                pin = app.signInController.account.value?.pin,
            )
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

    private fun deviceLabel(): String = listOf(Build.MANUFACTURER, Build.MODEL)
        .filter { it.isNotBlank() }
        .joinToString(" ")
        .ifBlank { "Android" }

    private fun startKeyringSignIn(
        origin: String,
        ssoConfig: SsoConfig?,
        fresh: Boolean,
        isRetry: Boolean = false,
        pin: String? = null,
    ): Boolean {
        val app = application as KyNotesApp
        val host = KeyringOriginPolicy.hostOf(origin) ?: return false
        val preflight = AndroidAppLinkPreflight.check(this, host)
        val selection = CustomTabsBrowserResolver.resolve(this)
        return app.keyring.beginSignIn(
            SignInRequest(
                origin = origin,
                advert = ssoConfig?.toAdvert(),
                preflight = preflight,
                browsers = selection,
                deviceName = deviceLabel(),
                pin = pin,
                fresh = fresh,
                isRetry = isRetry,
                launcher = { pkg, url ->
                    val allowed = BrowserAllowList.findByPackage(pkg)
                    allowed != null && CustomTabsBrowserResolver.launchCustomTab(this, url, allowed)
                },
            ),
        )
    }

    private fun openAppLinkSettings(targetPackageName: String) {
        val intent = AndroidAppLinkPreflight.openByDefaultSettingsIntent(targetPackageName)
        runCatching { startActivity(intent) }.onFailure {
            Toast.makeText(this, getString(R.string.keyring_link_handling_disabled_title), Toast.LENGTH_LONG).show()
        }
    }

    private fun openExternalHttps(url: String): Boolean {
        // Every browser launch: HTTPS, canonical host, never a denied origin.
        val uri = Uri.parse(KeyringOriginPolicy.browserUrlFor(url, BuildConfig.IS_STAGING) ?: return false)
        return try {
            startActivity(Intent(Intent.ACTION_VIEW, uri).addCategory(Intent.CATEGORY_BROWSABLE))
            true
        } catch (_: ActivityNotFoundException) {
            false
        }
    }
}
