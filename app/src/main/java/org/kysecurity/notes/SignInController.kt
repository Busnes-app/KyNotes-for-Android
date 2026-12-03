package org.kysecurity.notes

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.kysecurity.notes.core.AuthApi
import org.kysecurity.notes.core.DeviceKeyGen
import org.kysecurity.notes.core.PairUri
import org.kysecurity.notes.storage.AuthMode
import org.kysecurity.notes.storage.StoredAccount

/**
 * Application-scoped sign-in and pairing coordinator so network registrations and Keystore
 * persistence survive Activity recreation (rotation, font-size changes, backgrounding).
 */
class SignInController(
    private val authApi: AuthApi,
    private val loadSession: () -> StoredAccount?,
    private val saveSession: (StoredAccount) -> Unit,
    private val clearSession: () -> Unit,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + ioDispatcher),
) {
    private val _account = MutableStateFlow(loadSession())
    val account: StateFlow<StoredAccount?> = _account.asStateFlow()

    private val _busy = MutableStateFlow(false)
    val busy: StateFlow<Boolean> = _busy.asStateFlow()

    private val _error = MutableStateFlow<String?>(null)
    val error: StateFlow<String?> = _error.asStateFlow()

    private val _awaitingSsoPair = MutableStateFlow(false)
    val awaitingSsoPair: StateFlow<Boolean> = _awaitingSsoPair.asStateFlow()

    fun clearError() {
        _error.value = null
    }

    fun markBrowserSsoOpened() {
        _error.value = null
        _awaitingSsoPair.value = true
    }

    fun signInWithPassword(origin: String, username: String, password: CharArray) {
        if (_busy.value) {
            password.fill('\u0000')
            return
        }
        _busy.value = true
        _error.value = null
        scope.launch(ioDispatcher) {
            try {
                val signedIn = authApi.loginWithPassword(origin, username, password).use { res ->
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
                // Persist before publishing to the UI so activity recreation never drops the session.
                saveSession(signedIn)
                _awaitingSsoPair.value = false
                _account.value = signedIn
            } catch (e: Exception) {
                _error.value = e.message ?: "Sign-in failed."
            } finally {
                password.fill('\u0000')
                _busy.value = false
            }
        }
    }

    fun pairDevice(pairUri: PairUri) {
        if (_busy.value) return
        _busy.value = true
        _error.value = null
        scope.launch(ioDispatcher) {
            try {
                val keyPair = DeviceKeyGen.generateX25519()
                val registered = authApi.registerPairedDevice(
                    pairUri = pairUri,
                    publicKeyBase64 = keyPair.publicKeyBase64,
                )
                val stored = StoredAccount(
                    origin = registered.origin,
                    pin = registered.pin,
                    authMode = AuthMode.PAIRED_DEVICE,
                    userId = "",
                    username = pairUri.host,
                    role = "paired device",
                    sessionCookie = "",
                    csrfToken = "",
                    deviceId = registered.deviceId,
                    deviceSecret = registered.deviceSecret,
                    deviceFingerprint = registered.fingerprint,
                    devicePrivateKeyB64 = keyPair.privateKeyBase64,
                )
                // Persist the newly generated device private key and credentials before delivering to UI.
                saveSession(stored)
                _awaitingSsoPair.value = false
                _account.value = stored
            } catch (e: Exception) {
                _error.value = e.message ?: "Device pairing failed."
            } finally {
                _busy.value = false
            }
        }
    }

    fun signOut() {
        val previous = _account.value
        clearSession()
        _account.value = null
        _awaitingSsoPair.value = false
        _error.value = null
        if (previous != null && previous.authMode == AuthMode.SESSION && previous.sessionCookie.isNotEmpty()) {
            scope.launch(ioDispatcher) {
                runCatching {
                    authApi.logout(
                        previous.origin,
                        previous.sessionCookie,
                        previous.csrfToken,
                        previous.pin,
                    )
                }
            }
        }
    }
}
