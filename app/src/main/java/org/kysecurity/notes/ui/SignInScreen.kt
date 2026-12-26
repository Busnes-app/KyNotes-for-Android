package org.kysecurity.notes.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.kysecurity.notes.BuildConfig
import org.kysecurity.notes.R
import org.kysecurity.notes.core.AuthApi
import org.kysecurity.notes.core.PairUri
import org.kysecurity.notes.core.SignInRouteKind
import org.kysecurity.notes.core.SignOutNotice
import org.kysecurity.notes.core.SsoConfig
import org.kysecurity.notes.core.keyring.AllowedBrowser
import org.kysecurity.notes.core.keyring.KeyringOriginPolicy
import org.kysecurity.notes.core.keyring.KeyringUiState

@Composable
fun SignInScreen(
    authApi: AuthApi,
    signInBusy: Boolean,
    signInError: String?,
    awaitingSsoPair: Boolean,
    pendingScannedPairUri: String?,
    onClearScannedPairUri: () -> Unit,
    onClearSignInError: () -> Unit,
    onRequestScanQr: () -> Unit,
    onOpenBrowserUrl: (String) -> Boolean,
    onBrowserSsoOpened: () -> Unit,
    onPasswordSignIn: (origin: String, username: String, password: CharArray) -> Unit,
    onSubmitManualPairing: (String) -> Unit,
    onEnterDemo: () -> Unit,
    keyringState: KeyringUiState = KeyringUiState.Idle,
    onStartKeyringSignIn: (origin: String, ssoConfig: SsoConfig?, fresh: Boolean) -> Boolean = { _, _, _ -> false },
    onRetryKeyringSignIn: (origin: String, fresh: Boolean) -> Unit = { _, _ -> },
    onPickKeyringBrowser: (AllowedBrowser) -> Unit = {},
    onOpenAppLinkSettings: (packageName: String) -> Unit = {},
    onDismissKeyringState: () -> Unit = {},
    signOutNotice: SignOutNotice? = null,
    onDismissSignOutNotice: () -> Unit = {},
    removedNotice: Boolean = false,
    onDismissRemovedNotice: () -> Unit = {},
    savedUnreadable: Boolean = false,
    savedKeyLost: Boolean = false,
    onRetryUnreadable: () -> Unit = {},
    onRemoveUnreadable: () -> Unit = {},
    pairingOffered: Boolean = BuildConfig.PAIRING_OFFERED,
) {
    val isHostedKrotri = BuildConfig.DEFAULT_HOSTED
    var showPairStep by rememberSaveable { mutableStateOf(false) }
    var serverUrl by rememberSaveable { mutableStateOf("") }
    var email by rememberSaveable { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var detectedRoute by remember { mutableStateOf<SignInRouteKind?>(null) }
    var detectedSsoConfig by remember { mutableStateOf<SsoConfig?>(null) }
    var pairUriText by rememberSaveable { mutableStateOf("") }
    var localBusy by remember { mutableStateOf(false) }
    var localError by remember { mutableStateOf<String?>(null) }
    val keyringBusy = keyringState is KeyringUiState.Starting ||
        keyringState is KeyringUiState.AwaitingBrowser ||
        keyringState is KeyringUiState.Exchanging ||
        keyringState is KeyringUiState.Unlocking
    val busy = localBusy || signInBusy || keyringBusy
    val errorMessage = localError ?: signInError
    val noBrowserError = stringResource(R.string.signin_no_browser)
    val ssoUnavailable = stringResource(R.string.signin_sso_unavailable, BuildConfig.BRAND_NAME)
    val noBrowserForPage = stringResource(R.string.legal_no_browser)
    val scope = rememberCoroutineScope()

    fun clearErrors() {
        localError = null
        onClearSignInError()
    }

    if (!pairingOffered) {
        showPairStep = false // also one an earlier version saved
    } else if (pendingScannedPairUri != null) {
        pairUriText = pendingScannedPairUri
        showPairStep = true
        onClearScannedPairUri()
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        bottomBar = {
            LegalFooter { url ->
                if (!onOpenBrowserUrl(url)) {
                    localError = noBrowserForPage
                }
            }
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 20.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Column(
                modifier = Modifier.widthIn(max = 460.dp).fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                Text(
                    text = BuildConfig.BRAND_NAME,
                    style = MaterialTheme.typography.headlineMedium,
                    color = MaterialTheme.colorScheme.onBackground,
                )
                Text(
                    text = stringResource(R.string.signin_tagline),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (removedNotice) RemovedNoticeCard(onDismissRemovedNotice)
                signOutNotice?.let { SignOutNoticeCard(it, onDismissSignOutNotice) }
                if (savedUnreadable) {
                    UnreadableAccountCard(savedKeyLost, busy, errorMessage, onRetryUnreadable, onRemoveUnreadable)
                    return@Column
                }

                when (val ks = keyringState) {
                    is KeyringUiState.NoCallback -> {
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                        ) {
                            Column(
                                modifier = Modifier.fillMaxWidth().padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    text = stringResource(R.string.keyring_no_callback_title),
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Text(
                                    text = stringResource(R.string.keyring_no_callback_body),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Button(
                                    onClick = { onRetryKeyringSignIn(ks.origin, ks.fresh) },
                                    enabled = !busy,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.keyring_try_again))
                                }
                            }
                        }
                    }

                    is KeyringUiState.LinkHandlingDisabled -> {
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
                        ) {
                            Column(
                                modifier = Modifier.fillMaxWidth().padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    text = stringResource(R.string.keyring_link_handling_disabled_title),
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.onErrorContainer,
                                )
                                Text(
                                    text = stringResource(
                                        R.string.keyring_link_handling_disabled_body,
                                        ks.host,
                                        BuildConfig.BRAND_NAME,
                                    ),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onErrorContainer,
                                )
                                Button(
                                    onClick = { onOpenAppLinkSettings(ks.packageName) },
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.keyring_open_link_settings))
                                }
                                OutlinedButton(
                                    onClick = { onRetryKeyringSignIn(ks.origin, ks.fresh) },
                                    enabled = !busy,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.keyring_try_again))
                                }
                            }
                        }
                    }

                    is KeyringUiState.UnverifiedBuild -> {
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                        ) {
                            Column(
                                modifier = Modifier.fillMaxWidth().padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    text = stringResource(R.string.keyring_unverified_build_title),
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Text(
                                    text = stringResource(
                                        R.string.keyring_unverified_build_body,
                                        ks.host,
                                        BuildConfig.BRAND_NAME,
                                    ),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                if (pairingOffered) {
                                    OutlinedButton(
                                        onClick = {
                                            onDismissKeyringState()
                                            showPairStep = true
                                        },
                                        enabled = !busy,
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Text(stringResource(R.string.keyring_unverified_continue_qr))
                                    }
                                }
                            }
                        }
                    }

                    is KeyringUiState.BrowserPicker -> {
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                        ) {
                            Column(
                                modifier = Modifier.fillMaxWidth().padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    text = stringResource(R.string.keyring_browser_picker_title),
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Text(
                                    text = stringResource(R.string.keyring_browser_picker_body),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                ks.browsers.forEach { browser ->
                                    Button(
                                        onClick = { onPickKeyringBrowser(browser) },
                                        enabled = !busy,
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Text(browser.displayName)
                                    }
                                }
                            }
                        }
                    }

                    is KeyringUiState.BrowserInstallRequired -> {
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                        ) {
                            Column(
                                modifier = Modifier.fillMaxWidth().padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    text = stringResource(R.string.keyring_browser_install_title),
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Text(
                                    text = stringResource(R.string.keyring_browser_install_body),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                ks.candidates.forEach { candidate ->
                                    OutlinedButton(
                                        onClick = {
                                            if (!onOpenBrowserUrl(candidate.installUrl)) {
                                                localError = noBrowserForPage
                                            }
                                        },
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Text(stringResource(R.string.keyring_browser_install_action, candidate.displayName))
                                    }
                                }
                                Button(
                                    onClick = { onRetryKeyringSignIn(ks.origin, ks.fresh) },
                                    enabled = !busy,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.keyring_try_again))
                                }
                            }
                        }
                    }

                    is KeyringUiState.Locked -> {
                        Surface(
                            color = MaterialTheme.colorScheme.error.copy(alpha = 0.12f),
                            shape = MaterialTheme.shapes.medium,
                        ) {
                            Column(
                                modifier = Modifier.fillMaxWidth().padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    text = ks.reason,
                                    color = MaterialTheme.colorScheme.error,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                                val retryOrigin = ks.origin?.takeIf { it.isNotBlank() }
                                if (ks.allowRetry && retryOrigin != null) {
                                    OutlinedButton(
                                        onClick = { onRetryKeyringSignIn(retryOrigin, false) },
                                        enabled = !busy,
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Text(stringResource(R.string.keyring_try_again))
                                    }
                                }
                            }
                        }
                    }

                    else -> Unit
                }

                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                ) {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(18.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        when {
                            showPairStep -> {
                                if (awaitingSsoPair) {
                                    Surface(
                                        color = MaterialTheme.colorScheme.primaryContainer,
                                        shape = MaterialTheme.shapes.small,
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Text(
                                            text = stringResource(R.string.signin_sso_pair_step),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                                            modifier = Modifier.padding(12.dp),
                                        )
                                    }
                                }
                                OutlinedButton(
                                    onClick = onRequestScanQr,
                                    enabled = !busy,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Icon(Icons.Rounded.QrCodeScanner, contentDescription = null)
                                    Spacer(Modifier.padding(horizontal = 4.dp))
                                    Text(stringResource(R.string.signin_scan_qr))
                                }
                                OutlinedTextField(
                                    value = pairUriText,
                                    onValueChange = { pairUriText = it; clearErrors() },
                                    label = { Text(stringResource(if (isHostedKrotri) R.string.signin_enter_pair_link else R.string.signin_pair_uri_label)) },
                                    placeholder = { Text(stringResource(R.string.signin_pair_uri_placeholder)) },
                                    singleLine = false,
                                    maxLines = 3,
                                    enabled = !busy,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                                Button(
                                    onClick = {
                                        clearErrors()
                                        onSubmitManualPairing(pairUriText)
                                    },
                                    enabled = !busy,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.signin_pair_button))
                                }
                                TextButton(
                                    onClick = {
                                        showPairStep = false
                                        clearErrors()
                                    },
                                    enabled = !busy,
                                    modifier = Modifier.align(Alignment.CenterHorizontally),
                                ) {
                                    Text(stringResource(R.string.signin_back_to_signin))
                                }
                            }

                            isHostedKrotri -> {
                                // Krotri brand flavours build in HOSTED_ORIGIN (notes.krotri.app, or
                                // notes.staging.krotri.app on staging builds) and go straight to
                                // native keyring sign-in with no server address field.
                                Text(
                                    text = stringResource(
                                        R.string.signin_hosted_hint,
                                        BuildConfig.BRAND_NAME,
                                        BuildConfig.ACCOUNT_BRAND_NAME,
                                    ),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Button(
                                    onClick = {
                                        clearErrors()
                                        val hostedOrigin = BuildConfig.HOSTED_ORIGIN
                                        if (!onStartKeyringSignIn(hostedOrigin, null, false)) {
                                            if (!pairingOffered) {
                                                localError = ssoUnavailable
                                            } else if (onOpenBrowserUrl(authApi.oidcLoginUrl(hostedOrigin))) {
                                                onBrowserSsoOpened()
                                                showPairStep = true
                                            } else {
                                                localError = noBrowserError
                                            }
                                        }
                                    },
                                    enabled = !busy,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.signin_with_account, BuildConfig.ACCOUNT_BRAND_NAME))
                                }
                                if (pairingOffered) {
                                    OutlinedButton(
                                        onClick = {
                                            showPairStep = true
                                            clearErrors()
                                        },
                                        enabled = !busy,
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Text(stringResource(R.string.signin_enter_pair_link))
                                    }
                                    OutlinedButton(
                                        onClick = {
                                            showPairStep = true
                                            onRequestScanQr()
                                        },
                                        enabled = !busy,
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Icon(Icons.Rounded.QrCodeScanner, contentDescription = null)
                                        Spacer(Modifier.padding(horizontal = 4.dp))
                                        Text(stringResource(R.string.signin_scan_qr))
                                    }
                                }
                                OutlinedButton(
                                    onClick = {
                                        clearErrors()
                                        onEnterDemo()
                                    },
                                    enabled = !busy,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.signin_try_demo))
                                }
                            }

                            else -> {
                                // Ky (F-Droid) flavour keeps self-hosted server address entry.
                                OutlinedTextField(
                                    value = serverUrl,
                                    onValueChange = {
                                        serverUrl = it
                                        detectedRoute = null
                                        detectedSsoConfig = null
                                        clearErrors()
                                    },
                                    label = { Text(stringResource(R.string.signin_server_label)) },
                                    placeholder = { Text(stringResource(R.string.signin_server_placeholder)) },
                                    singleLine = true,
                                    enabled = !busy,
                                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                                    modifier = Modifier.fillMaxWidth(),
                                )
                                OutlinedTextField(
                                    value = email,
                                    onValueChange = {
                                        email = it
                                        detectedRoute = null
                                        clearErrors()
                                    },
                                    label = { Text(stringResource(R.string.signin_email_label)) },
                                    singleLine = true,
                                    enabled = !busy,
                                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
                                    modifier = Modifier.fillMaxWidth(),
                                )

                                when (detectedRoute) {
                                    null -> {
                                        Button(
                                            onClick = {
                                                clearErrors()
                                                val origin = PairUri.parseOrigin(serverUrl)
                                                if (origin == null) {
                                                    localError = "Enter a valid HTTPS server URL."
                                                    return@Button
                                                }
                                                if (email.isBlank()) {
                                                    localError = "Enter your email or username."
                                                    return@Button
                                                }
                                                val reqEmail = email
                                                localBusy = true
                                                scope.launch {
                                                    try {
                                                        val (route, ssoCfg) = withContext(Dispatchers.IO) {
                                                            val r = if ('@' in reqEmail) {
                                                                authApi.signInRoute(origin, reqEmail)
                                                            } else {
                                                                SignInRouteKind.PASSWORD
                                                            }
                                                            val cfg = if (r == SignInRouteKind.SSO) {
                                                                runCatching { authApi.ssoConfig(origin) }.getOrNull()
                                                            } else {
                                                                null
                                                            }
                                                            r to cfg
                                                        }
                                                        if (!showPairStep &&
                                                            PairUri.parseOrigin(serverUrl) == origin &&
                                                            email == reqEmail
                                                        ) {
                                                            detectedRoute = route
                                                            detectedSsoConfig = ssoCfg
                                                        }
                                                    } catch (e: Exception) {
                                                        if (!showPairStep &&
                                                            PairUri.parseOrigin(serverUrl) == origin &&
                                                            email == reqEmail
                                                        ) {
                                                            localError = e.message ?: "Could not reach server."
                                                        }
                                                    } finally {
                                                        localBusy = false
                                                    }
                                                }
                                            },
                                            enabled = !busy,
                                            modifier = Modifier.fillMaxWidth(),
                                        ) {
                                            Text(stringResource(R.string.signin_continue))
                                        }
                                    }

                                    SignInRouteKind.PASSWORD -> {
                                        OutlinedTextField(
                                            value = password,
                                            onValueChange = { password = it; clearErrors() },
                                            label = { Text(stringResource(R.string.signin_password_label)) },
                                            singleLine = true,
                                            enabled = !busy,
                                            visualTransformation = PasswordVisualTransformation(),
                                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                                            modifier = Modifier.fillMaxWidth(),
                                        )
                                        Button(
                                            onClick = {
                                                clearErrors()
                                                val origin = PairUri.parseOrigin(serverUrl)
                                                if (origin == null) {
                                                    localError = "Enter a valid HTTPS server URL."
                                                    return@Button
                                                }
                                                val pwChars = password.toCharArray()
                                                password = ""
                                                onPasswordSignIn(origin, email, pwChars)
                                            },
                                            enabled = !busy,
                                            modifier = Modifier.fillMaxWidth(),
                                        ) {
                                            Text(stringResource(R.string.signin_action))
                                        }
                                        TextButton(
                                            onClick = { detectedRoute = null; password = "" },
                                            enabled = !busy,
                                        ) {
                                            Text(stringResource(R.string.signin_back))
                                        }
                                    }

                                    SignInRouteKind.SSO -> if (!pairingOffered && !browserSignInPossible(serverUrl)) {
                                        Text(
                                            text = ssoUnavailable,
                                            style = MaterialTheme.typography.bodyMedium,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    } else {
                                        Button(
                                            onClick = {
                                                clearErrors()
                                                val origin = PairUri.parseOrigin(serverUrl) ?: return@Button
                                                if (!onStartKeyringSignIn(origin, detectedSsoConfig, false)) {
                                                    if (!pairingOffered) {
                                                        localError = ssoUnavailable
                                                    } else if (onOpenBrowserUrl(authApi.oidcLoginUrl(origin, email))) {
                                                        onBrowserSsoOpened()
                                                        showPairStep = true
                                                    } else {
                                                        localError = noBrowserError
                                                    }
                                                }
                                            },
                                            enabled = !busy,
                                            modifier = Modifier.fillMaxWidth(),
                                        ) {
                                            Text(stringResource(if (pairingOffered) R.string.signin_open_sso else R.string.signin_open_sso_only))
                                        }
                                        if (pairingOffered) {
                                            OutlinedButton(
                                                onClick = {
                                                    showPairStep = true
                                                    onRequestScanQr()
                                                },
                                                enabled = !busy,
                                                modifier = Modifier.fillMaxWidth(),
                                            ) {
                                                Text(stringResource(R.string.signin_scan_qr))
                                            }
                                        }
                                    }
                                }

                                if (pairingOffered) {
                                    TextButton(
                                        onClick = {
                                            showPairStep = true
                                            clearErrors()
                                        },
                                        enabled = !busy,
                                        modifier = Modifier.align(Alignment.CenterHorizontally),
                                    ) {
                                        Text(stringResource(R.string.signin_pair_instead))
                                    }
                                }
                            }
                        }

                        if (busy) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.Center,
                            ) {
                                CircularProgressIndicator()
                            }
                        }

                        if (errorMessage != null) {
                            Text(
                                text = errorMessage,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                    }
                }
            }
        }
    }
}

/** Whether this build can finish a sign-in in the browser by itself: only the host its verified link belongs to. */
internal fun browserSignInPossible(serverUrl: String): Boolean {
    val host = PairUri.parseOrigin(serverUrl)?.let(KeyringOriginPolicy::hostOf)
    return host != null && host == KeyringOriginPolicy.callbackHost(BuildConfig.IS_STAGING)
}

/** Everything on this phone is deleted already; this is only about the server. */
@Composable
internal fun SignOutNoticeCard(notice: SignOutNotice, onDismiss: () -> Unit) {
    val host = KeyringOriginPolicy.hostOf(notice.origin) ?: stringResource(R.string.signout_server)
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = stringResource(if (notice.gaveUp) R.string.signout_gave_up else R.string.signout_pending, host),
                style = MaterialTheme.typography.bodyMedium,
            )
            if (notice.gaveUp) {
                TextButton(onClick = onDismiss) { Text(stringResource(R.string.signout_ok)) }
            }
        }
    }
}

/** Why the account that was here is gone; the app may have erased it while nobody was looking. */
@Composable
internal fun RemovedNoticeCard(onDismiss: () -> Unit) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(stringResource(R.string.removed_notice), style = MaterialTheme.typography.bodyMedium)
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.signout_ok)) }
        }
    }
}

/** In place of every way to sign in: whose data this phone holds is not known, and nothing deletes it unasked. */
@Composable
internal fun UnreadableAccountCard(lost: Boolean, busy: Boolean, error: String?, onRetry: () -> Unit, onRemove: () -> Unit) {
    var asking by rememberSaveable { mutableStateOf(false) }
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(stringResource(R.string.unreadable_title), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(if (lost) R.string.unreadable_body_lost else R.string.unreadable_body), style = MaterialTheme.typography.bodyMedium)
            if (error != null) {
                Text(error, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
            }
            Button(onClick = onRetry, enabled = !busy, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.keyring_try_again))
            }
            TextButton(onClick = { asking = true }, enabled = !busy, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.unreadable_remove))
            }
        }
    }
    if (asking) {
        AlertDialog(
            onDismissRequest = { asking = false },
            title = { Text(stringResource(R.string.unreadable_confirm_title)) },
            text = { Text(stringResource(R.string.unreadable_confirm_body)) },
            confirmButton = {
                Button(onClick = { asking = false; onRemove() }) { Text(stringResource(R.string.unreadable_confirm)) }
            },
            dismissButton = {
                TextButton(onClick = { asking = false }) { Text(stringResource(R.string.keys_not_now)) }
            },
        )
    }
}

/** Asks before a sign-out deletes the account's data. */
@Composable
internal fun SignOutDialog(onConfirm: () -> Unit, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.signout_confirm_title)) },
        text = { Text(stringResource(R.string.signout_confirm_body)) },
        confirmButton = { Button(onClick = onConfirm) { Text(stringResource(R.string.action_sign_out)) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.keys_not_now)) } },
    )
}
