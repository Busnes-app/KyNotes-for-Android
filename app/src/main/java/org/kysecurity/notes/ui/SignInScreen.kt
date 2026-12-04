package org.kysecurity.notes.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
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
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.kysecurity.notes.BuildConfig
import org.kysecurity.notes.R
import org.kysecurity.notes.core.AuthApi
import org.kysecurity.notes.core.PairUri
import org.kysecurity.notes.core.SignInRouteKind

private enum class SignInTab { HOSTED, SELF_HOSTED, PAIR }

internal data class SignInTabMetric(
    val didOverflowWidth: Boolean = false,
    val didOverflowHeight: Boolean = false,
    val hasVisualOverflow: Boolean = false,
    val boundsInWindow: Rect? = null,
)

internal object SignInTabLayoutMetrics {
    private val metrics = ConcurrentHashMap<String, SignInTabMetric>()

    fun clear() = metrics.clear()

    fun recordText(label: String, overflowWidth: Boolean, overflowHeight: Boolean, visualOverflow: Boolean) {
        metrics.compute(label) { _, prev ->
            (prev ?: SignInTabMetric()).copy(
                didOverflowWidth = overflowWidth,
                didOverflowHeight = overflowHeight,
                hasVisualOverflow = visualOverflow,
            )
        }
    }

    fun recordBounds(label: String, bounds: Rect) {
        metrics.compute(label) { _, prev ->
            (prev ?: SignInTabMetric()).copy(boundsInWindow = bounds)
        }
    }

    fun snapshot(): Map<String, SignInTabMetric> = HashMap(metrics)
}

@OptIn(ExperimentalLayoutApi::class)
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
    val defaultTab = if (BuildConfig.DEFAULT_HOSTED) SignInTab.HOSTED else SignInTab.SELF_HOSTED
    var selectedTab by rememberSaveable { mutableStateOf(defaultTab) }
    var serverUrl by rememberSaveable {
        mutableStateOf(if (BuildConfig.DEFAULT_HOSTED) AuthApi.HOSTED_ORIGIN else "")
    }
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
        selectedTab = SignInTab.PAIR
        onClearScannedPairUri()
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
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

                val tabs = listOf(
                    SignInTab.HOSTED to stringResource(R.string.signin_hosted_tab, BuildConfig.ACCOUNT_BRAND_NAME),
                    SignInTab.SELF_HOSTED to stringResource(R.string.signin_selfhosted_tab),
                    SignInTab.PAIR to stringResource(R.string.signin_pair_tab),
                )
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    tabs.forEach { (tab, label) ->
                        val isSelected = selectedTab == tab
                        FilterChip(
                            selected = isSelected,
                            enabled = !busy,
                            onClick = {
                                selectedTab = tab
                                clearErrors()
                                detectedRoute = null
                                if (tab == SignInTab.HOSTED && serverUrl.isBlank()) {
                                    serverUrl = AuthApi.HOSTED_ORIGIN
                                }
                            },
                            leadingIcon = if (isSelected) {
                                {
                                    Icon(
                                        imageVector = Icons.Rounded.Check,
                                        contentDescription = null,
                                        modifier = Modifier.size(FilterChipDefaults.IconSize),
                                    )
                                }
                            } else {
                                null
                            },
                            label = {
                                Text(
                                    text = label,
                                    softWrap = true,
                                    onTextLayout = { layout ->
                                        SignInTabLayoutMetrics.recordText(
                                            label = label,
                                            overflowWidth = layout.didOverflowWidth,
                                            overflowHeight = layout.didOverflowHeight,
                                            visualOverflow = layout.hasVisualOverflow,
                                        )
                                    },
                                )
                            },
                            modifier = Modifier
                                .defaultMinSize(minHeight = 40.dp)
                                .onGloballyPositioned { coords ->
                                    SignInTabLayoutMetrics.recordBounds(label, coords.boundsInWindow())
                                },
                        )
                    }
                }

                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                ) {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(18.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        when (selectedTab) {
                            SignInTab.HOSTED -> {
                                Text(
                                    text = stringResource(
                                        R.string.signin_hosted_hint,
                                        BuildConfig.BRAND_NAME,
                                        BuildConfig.ACCOUNT_BRAND_NAME,
                                    ),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                OutlinedTextField(
                                    value = serverUrl,
                                    onValueChange = { serverUrl = it; clearErrors() },
                                    label = { Text(stringResource(R.string.signin_server_label)) },
                                    singleLine = true,
                                    enabled = !busy,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                                OutlinedTextField(
                                    value = email,
                                    onValueChange = { email = it; clearErrors() },
                                    label = { Text(stringResource(R.string.signin_email_label)) },
                                    singleLine = true,
                                    enabled = !busy,
                                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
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
                                        if (onOpenBrowserUrl(authApi.oidcLoginUrl(origin, email))) {
                                            onBrowserSsoOpened()
                                            selectedTab = SignInTab.PAIR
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
                                        selectedTab = SignInTab.PAIR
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

                            SignInTab.SELF_HOSTED -> {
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
                                                        if (selectedTab == SignInTab.SELF_HOSTED &&
                                                            PairUri.parseOrigin(serverUrl) == origin &&
                                                            email == reqEmail
                                                        ) {
                                                            detectedRoute = route
                                                        }
                                                    } catch (e: Exception) {
                                                        if (selectedTab == SignInTab.SELF_HOSTED &&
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
                                                    selectedTab = SignInTab.PAIR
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
                                                selectedTab = SignInTab.PAIR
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

                            SignInTab.PAIR -> {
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

                Spacer(Modifier.height(8.dp))
                Text(
                    text = BuildConfig.OPERATOR_LINE,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}
