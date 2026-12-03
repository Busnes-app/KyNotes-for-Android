package org.kysecurity.notes.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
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
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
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
import org.kysecurity.notes.core.DeviceKeyGen
import org.kysecurity.notes.core.PairUri
import org.kysecurity.notes.core.SignInRouteKind
import org.kysecurity.notes.storage.AuthMode
import org.kysecurity.notes.storage.StoredAccount

private enum class SignInTab { HOSTED, SELF_HOSTED, PAIR }

@Composable
fun SignInScreen(
    authApi: AuthApi,
    pendingScannedPairUri: String?,
    onClearScannedPairUri: () -> Unit,
    onRequestScanQr: () -> Unit,
    onOpenBrowserUrl: (String) -> Boolean,
    onSignedIn: (StoredAccount) -> Unit,
) {
    val defaultTab = if (BuildConfig.DEFAULT_HOSTED) SignInTab.HOSTED else SignInTab.SELF_HOSTED
    var selectedTab by remember { mutableStateOf(defaultTab) }
    var serverUrl by remember {
        mutableStateOf(if (BuildConfig.DEFAULT_HOSTED) AuthApi.HOSTED_ORIGIN else "")
    }
    var email by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var detectedRoute by remember { mutableStateOf<SignInRouteKind?>(null) }
    var pairUriText by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    val noBrowserError = stringResource(R.string.signin_no_browser)
    val scope = rememberCoroutineScope()

    if (pendingScannedPairUri != null) {
        pairUriText = pendingScannedPairUri
        selectedTab = SignInTab.PAIR
        onClearScannedPairUri()
    }

    Scaffold(containerColor = MaterialTheme.colorScheme.background) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 28.dp),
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

                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    val tabs = listOf(
                        SignInTab.HOSTED to stringResource(R.string.signin_hosted_tab, BuildConfig.ACCOUNT_BRAND_NAME),
                        SignInTab.SELF_HOSTED to stringResource(R.string.signin_selfhosted_tab),
                        SignInTab.PAIR to stringResource(R.string.signin_pair_tab),
                    )
                    tabs.forEachIndexed { index, (tab, label) ->
                        SegmentedButton(
                            selected = selectedTab == tab,
                            onClick = {
                                selectedTab = tab
                                errorMessage = null
                                detectedRoute = null
                                if (tab == SignInTab.HOSTED && serverUrl.isBlank()) {
                                    serverUrl = AuthApi.HOSTED_ORIGIN
                                }
                            },
                            shape = SegmentedButtonDefaults.itemShape(index = index, count = tabs.size),
                        ) {
                            Text(text = label, maxLines = 1)
                        }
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
                                    onValueChange = { serverUrl = it; errorMessage = null },
                                    label = { Text(stringResource(R.string.signin_server_label)) },
                                    singleLine = true,
                                    enabled = !busy,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                                OutlinedTextField(
                                    value = email,
                                    onValueChange = { email = it; errorMessage = null },
                                    label = { Text(stringResource(R.string.signin_email_label)) },
                                    singleLine = true,
                                    enabled = !busy,
                                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
                                    modifier = Modifier.fillMaxWidth(),
                                )
                                Button(
                                    onClick = {
                                        errorMessage = null
                                        val origin = PairUri.parseOrigin(serverUrl)
                                        if (origin == null) {
                                            errorMessage = "Enter a valid HTTPS server URL."
                                            return@Button
                                        }
                                        if (!onOpenBrowserUrl(authApi.oidcLoginUrl(origin, email))) {
                                            errorMessage = noBrowserError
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
                                        errorMessage = null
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
                                        errorMessage = null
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
                                                errorMessage = null
                                                val origin = PairUri.parseOrigin(serverUrl)
                                                if (origin == null) {
                                                    errorMessage = "Enter a valid HTTPS server URL."
                                                    return@Button
                                                }
                                                if (email.isBlank()) {
                                                    errorMessage = "Enter your email or username."
                                                    return@Button
                                                }
                                                busy = true
                                                scope.launch {
                                                    try {
                                                        val route = withContext(Dispatchers.IO) {
                                                            if ('@' in email) {
                                                                authApi.signInRoute(origin, email)
                                                            } else {
                                                                SignInRouteKind.PASSWORD
                                                            }
                                                        }
                                                        detectedRoute = route
                                                    } catch (e: Exception) {
                                                        errorMessage = e.message ?: "Could not reach server."
                                                    } finally {
                                                        busy = false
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
                                            onValueChange = { password = it; errorMessage = null },
                                            label = { Text(stringResource(R.string.signin_password_label)) },
                                            singleLine = true,
                                            enabled = !busy,
                                            visualTransformation = PasswordVisualTransformation(),
                                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                                            modifier = Modifier.fillMaxWidth(),
                                        )
                                        Button(
                                            onClick = {
                                                errorMessage = null
                                                val origin = PairUri.parseOrigin(serverUrl)
                                                if (origin == null) {
                                                    errorMessage = "Enter a valid HTTPS server URL."
                                                    return@Button
                                                }
                                                val pwChars = password.toCharArray()
                                                password = ""
                                                busy = true
                                                scope.launch {
                                                    try {
                                                        val signedIn = withContext(Dispatchers.IO) {
                                                            authApi.loginWithPassword(origin, email, pwChars).use { res ->
                                                                StoredAccount(
                                                                    origin = res.origin,
                                                                    pin = null,
                                                                    authMode = AuthMode.SESSION,
                                                                    userId = res.user.id,
                                                                    username = res.user.username,
                                                                    role = res.user.role,
                                                                    sessionCookie = res.sessionCookie,
                                                                    csrfToken = res.csrfToken,
                                                                    deviceId = res.identityDeviceId ?: "",
                                                                    deviceSecret = "",
                                                                    deviceFingerprint = "",
                                                                    devicePrivateKeyB64 = "",
                                                                )
                                                            }
                                                        }
                                                        onSignedIn(signedIn)
                                                    } catch (e: Exception) {
                                                        errorMessage = e.message ?: "Sign-in failed."
                                                    } finally {
                                                        pwChars.fill('\u0000')
                                                        busy = false
                                                    }
                                                }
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
                                                val origin = PairUri.parseOrigin(serverUrl) ?: return@Button
                                                if (!onOpenBrowserUrl(authApi.oidcLoginUrl(origin, email))) {
                                            errorMessage = noBrowserError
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
                                    onValueChange = { pairUriText = it; errorMessage = null },
                                    label = { Text(stringResource(R.string.signin_pair_uri_label)) },
                                    placeholder = { Text(stringResource(R.string.signin_pair_uri_placeholder)) },
                                    singleLine = false,
                                    maxLines = 3,
                                    enabled = !busy,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                                Button(
                                    onClick = {
                                        errorMessage = null
                                        val parsed = PairUri.parse(pairUriText)
                                        if (parsed == null) {
                                            errorMessage = "Enter or scan a valid HTTPS kynotes://pair link."
                                            return@Button
                                        }
                                        busy = true
                                        scope.launch {
                                            try {
                                                val account = withContext(Dispatchers.IO) {
                                                    val keyPair = DeviceKeyGen.generateX25519()
                                                    val registered = authApi.registerPairedDevice(
                                                        pairUri = parsed,
                                                        publicKeyBase64 = keyPair.publicKeyBase64,
                                                    )
                                                    StoredAccount(
                                                        origin = registered.origin,
                                                        pin = registered.pin,
                                                        authMode = AuthMode.PAIRED_DEVICE,
                                                        userId = "",
                                                        username = parsed.host,
                                                        role = "paired device",
                                                        sessionCookie = "",
                                                        csrfToken = "",
                                                        deviceId = registered.deviceId,
                                                        deviceSecret = registered.deviceSecret,
                                                        deviceFingerprint = registered.fingerprint,
                                                        devicePrivateKeyB64 = keyPair.privateKeyBase64,
                                                    )
                                                }
                                                onSignedIn(account)
                                            } catch (e: Exception) {
                                                errorMessage = e.message ?: "Device pairing failed."
                                            } finally {
                                                busy = false
                                            }
                                        }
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
                                text = errorMessage!!,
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
