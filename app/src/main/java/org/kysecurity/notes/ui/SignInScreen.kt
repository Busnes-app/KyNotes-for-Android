package org.kysecurity.notes.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.TextAutoSize
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.QrCodeScanner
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
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.layout.boundsInWindow
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.kysecurity.notes.BuildConfig
import org.kysecurity.notes.R
import org.kysecurity.notes.core.AuthApi
import org.kysecurity.notes.core.PairUri
import org.kysecurity.notes.core.SignInRouteKind
import java.util.concurrent.atomic.AtomicReference

private const val KROTRI_EULA_URL = "https://krotri.com/eula.html"
private const val KROTRI_PRIVACY_URL = "https://krotri.com/privacy.html"

internal data class SignInLayoutSnapshot(
    val hasServerAddressField: Boolean = false,
    val operatorLineText: String? = null,
    val operatorLineCount: Int = 0,
    val operatorOverflowWidth: Boolean = false,
    val operatorOverflowHeight: Boolean = false,
    val operatorVisualOverflow: Boolean = false,
    val operatorBounds: Rect? = null,
    val eulaBounds: Rect? = null,
    val privacyBounds: Rect? = null,
    val headlineBounds: Rect? = null,
)

internal object SignInLayoutMetrics {
    private val ref = AtomicReference(SignInLayoutSnapshot())

    fun clear() = ref.set(SignInLayoutSnapshot())

    fun update(transform: (SignInLayoutSnapshot) -> SignInLayoutSnapshot) {
        ref.updateAndGet(transform)
    }

    fun snapshot(): SignInLayoutSnapshot = ref.get()
}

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
    onPairDevice: (PairUri) -> Unit,
) {
    val isHostedKrotri = BuildConfig.DEFAULT_HOSTED
    var showPairStep by rememberSaveable { mutableStateOf(false) }
    var serverUrl by rememberSaveable { mutableStateOf("") }
    var email by rememberSaveable { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var detectedRoute by remember { mutableStateOf<SignInRouteKind?>(null) }
    var pairUriText by rememberSaveable { mutableStateOf("") }
    var localBusy by remember { mutableStateOf(false) }
    var localError by remember { mutableStateOf<String?>(null) }
    val busy = localBusy || signInBusy
    val errorMessage = localError ?: signInError
    val noBrowserError = stringResource(R.string.signin_no_browser)
    val scope = rememberCoroutineScope()

    fun clearErrors() {
        localError = null
        onClearSignInError()
    }

    if (pendingScannedPairUri != null) {
        pairUriText = pendingScannedPairUri
        showPairStep = true
        onClearScannedPairUri()
    }

    SignInLayoutMetrics.update {
        it.copy(hasServerAddressField = !isHostedKrotri && !showPairStep)
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        bottomBar = {
            SignInFooter(
                showLegalLinks = isHostedKrotri,
                onOpenBrowserUrl = { url ->
                    if (!onOpenBrowserUrl(url)) {
                        localError = noBrowserError
                    }
                },
            )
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
                    modifier = Modifier.onGloballyPositioned { coords ->
                        SignInLayoutMetrics.update { it.copy(headlineBounds = coords.boundsInWindow()) }
                    },
                )
                Text(
                    text = stringResource(R.string.signin_tagline),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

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
                                    label = { Text(stringResource(R.string.signin_pair_uri_label)) },
                                    placeholder = { Text(stringResource(R.string.signin_pair_uri_placeholder)) },
                                    singleLine = false,
                                    maxLines = 3,
                                    enabled = !busy,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                                Button(
                                    onClick = {
                                        clearErrors()
                                        val parsed = PairUri.parse(pairUriText)
                                        if (parsed == null) {
                                            localError = "Enter or scan a valid HTTPS kynotes://pair link."
                                            return@Button
                                        }
                                        onPairDevice(parsed)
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
                                // Krotri (Play) flavour builds in https://notes.krotri.app and goes
                                // straight to Krotri Account sign-in (https://id.krotri.app) with
                                // no server address field and no decorative pills.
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
                                        if (onOpenBrowserUrl(authApi.oidcLoginUrl(AuthApi.HOSTED_ORIGIN))) {
                                            onBrowserSsoOpened()
                                            showPairStep = true
                                        } else {
                                            localError = noBrowserError
                                        }
                                    },
                                    enabled = !busy,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.signin_with_account, BuildConfig.ACCOUNT_BRAND_NAME))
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
                                TextButton(
                                    onClick = {
                                        showPairStep = true
                                        clearErrors()
                                    },
                                    enabled = !busy,
                                    modifier = Modifier.align(Alignment.CenterHorizontally),
                                ) {
                                    Text(stringResource(R.string.signin_enter_pair_link))
                                }
                            }

                            else -> {
                                // Ky (F-Droid / GitHub) flavour keeps self-hosted server address entry.
                                OutlinedTextField(
                                    value = serverUrl,
                                    onValueChange = {
                                        serverUrl = it
                                        detectedRoute = null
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
                                                        val route = withContext(Dispatchers.IO) {
                                                            if ('@' in reqEmail) {
                                                                authApi.signInRoute(origin, reqEmail)
                                                            } else {
                                                                SignInRouteKind.PASSWORD
                                                            }
                                                        }
                                                        if (!showPairStep &&
                                                            PairUri.parseOrigin(serverUrl) == origin &&
                                                            email == reqEmail
                                                        ) {
                                                            detectedRoute = route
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

                                    SignInRouteKind.SSO -> {
                                        Button(
                                            onClick = {
                                                clearErrors()
                                                val origin = PairUri.parseOrigin(serverUrl) ?: return@Button
                                                if (onOpenBrowserUrl(authApi.oidcLoginUrl(origin, email))) {
                                                    onBrowserSsoOpened()
                                                    showPairStep = true
                                                } else {
                                                    localError = noBrowserError
                                                }
                                            },
                                            enabled = !busy,
                                            modifier = Modifier.fillMaxWidth(),
                                        ) {
                                            Text(stringResource(R.string.signin_open_sso))
                                        }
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

@Composable
private fun SignInFooter(
    showLegalLinks: Boolean,
    onOpenBrowserUrl: (String) -> Unit,
) {
    val density = LocalDensity.current
    // Convert dp floor to sp so the single-line operator notice still scales down cleanly even at
    // 2.0x system font scale on narrow phones without ever wrapping or clipping.
    val minOperatorFontSize = with(density) { 6.dp.toSp() }
    val maxOperatorFontSize = with(density) { 12.dp.toSp() }
    val stepOperatorFontSize = with(density) { 0.25.dp.toSp() }
    val operatorText = BuildConfig.OPERATOR_LINE

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Bottom + WindowInsetsSides.Horizontal))
            .padding(horizontal = 16.dp, vertical = 10.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        if (showLegalLinks) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                TextButton(
                    onClick = { onOpenBrowserUrl(KROTRI_EULA_URL) },
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                    modifier = Modifier.onGloballyPositioned { coords ->
                        SignInLayoutMetrics.update { it.copy(eulaBounds = coords.boundsInWindow()) }
                    },
                ) {
                    Text(
                        text = stringResource(R.string.signin_eula),
                        style = MaterialTheme.typography.labelLarge,
                    )
                }
                Text(
                    text = "·",
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                TextButton(
                    onClick = { onOpenBrowserUrl(KROTRI_PRIVACY_URL) },
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                    modifier = Modifier.onGloballyPositioned { coords ->
                        SignInLayoutMetrics.update { it.copy(privacyBounds = coords.boundsInWindow()) }
                    },
                ) {
                    Text(
                        text = stringResource(R.string.signin_privacy_policy),
                        style = MaterialTheme.typography.labelLarge,
                    )
                }
            }
        }

        BasicText(
            text = operatorText,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Clip,
            autoSize = TextAutoSize.StepBased(
                minFontSize = minOperatorFontSize,
                maxFontSize = maxOperatorFontSize,
                stepSize = stepOperatorFontSize,
            ),
            style = MaterialTheme.typography.bodySmall.copy(
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            ),
            onTextLayout = { layout ->
                SignInLayoutMetrics.update {
                    it.copy(
                        operatorLineText = operatorText,
                        operatorLineCount = layout.lineCount,
                        operatorOverflowWidth = layout.didOverflowWidth,
                        operatorOverflowHeight = layout.didOverflowHeight,
                        operatorVisualOverflow = layout.hasVisualOverflow,
                    )
                }
            },
            modifier = Modifier
                .fillMaxWidth()
                .onGloballyPositioned { coords ->
                    SignInLayoutMetrics.update { it.copy(operatorBounds = coords.boundsInWindow()) }
                },
        )
    }
}
