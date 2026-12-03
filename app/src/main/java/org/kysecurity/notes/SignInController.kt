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
import org.kysecurity.notes.core.IdentityCrypto
import org.kysecurity.notes.core.PairUri
import org.kysecurity.notes.storage.AuthMode
import org.kysecurity.notes.storage.HeldIdentity
import org.kysecurity.notes.storage.StoredAccount
import java.util.Base64

/**
 * Application-scoped sign-in and pairing coordinator so network registrations and Keystore
 * persistence survive Activity recreation (rotation, font-size changes, backgrounding).
 */
class SignInController(
    private val authApi: AuthApi,
    private val loadSession: () -> StoredAccount?,
    private val saveSession: (StoredAccount) -> Unit,
    private val clearSession: () -> Unit,
    private val saveIdentity: (HeldIdentity) -> Unit = {},
    private val clearIdentity: () -> Unit = {},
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
                val (signedIn, held) = authApi.loginWithPassword(origin, username, password).use { res ->
                    val unlocked = authApi.unlockOrCreatePasswordIdentity(res)
                    val stored = StoredAccount(
                        origin = res.origin,
                        pin = null,
                        authMode = AuthMode.SESSION,
                        userId = res.user.id,
                        username = res.user.username,
                        role = res.user.role,
                        sessionCookie = res.sessionCookie,
                        csrfToken = res.csrfToken,
                        deviceId = unlocked?.second ?: res.identityDeviceId ?: "",
                        deviceSecret = "",
                        deviceFingerprint = "",
                        devicePrivateKeyB64 = "",
                    )
                    val heldIdentity = unlocked?.let { (kp, devId, orgId) ->
                        HeldIdentity(
                            userId = res.user.id,
                            deviceId = devId,
                            orgId = orgId,
                            keyPair = kp,
                        )
                    }
                    stored to heldIdentity
                }
                if (held != null) {
                    var identitySaved = false
                    try {
                        saveIdentity(held)
                        identitySaved = true
                        try {
                            saveSession(signedIn)
                        } catch (t: Throwable) {
                            if (identitySaved) runCatching { clearIdentity() }
                            throw t
                        }
                    } finally {
                        held.close()
                    }
                } else {
                    clearIdentity()
                    saveSession(signedIn)
                }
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
                val stored = IdentityCrypto.generatePqIdentity().use { kp ->
                    val b64 = Base64.getEncoder()
                    val registered = authApi.registerPairedDevice(
                        pairUri = pairUri,
                        publicKeyBase64 = b64.encodeToString(kp.publicKey),
                    )
                    StoredAccount(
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
                        devicePrivateKeyB64 = b64.encodeToString(kp.privateKey),
                    )
                }
                clearIdentity()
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
        clearIdentity()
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
