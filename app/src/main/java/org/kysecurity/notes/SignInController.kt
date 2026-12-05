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
import org.kysecurity.notes.core.DemoNotes
import org.kysecurity.notes.core.IdentityCrypto
import org.kysecurity.notes.core.ManualPairRejection
import org.kysecurity.notes.core.ManualPairRoute
import org.kysecurity.notes.core.ManualPairRouter
import org.kysecurity.notes.core.PairUri
import org.kysecurity.notes.core.ReviewExchangeResult
import org.kysecurity.notes.core.ReviewFailure
import org.kysecurity.notes.core.ReviewPairing
import org.kysecurity.notes.core.persistSignIn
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
                persistSignIn(
                    account = signedIn,
                    identity = held,
                    clearSession = clearSession,
                    saveIdentity = saveIdentity,
                    clearIdentity = clearIdentity,
                    saveSession = saveSession,
                )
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

    fun enterDemo() {
        if (_busy.value) return
        val existing = _account.value
        if (existing != null && existing.authMode != AuthMode.DEMO) return
        _error.value = null
        _awaitingSsoPair.value = false
        _account.value = StoredAccount(
            origin = DemoNotes.DEMO_ORIGIN,
            pin = null,
            authMode = AuthMode.DEMO,
            userId = "",
            username = DemoNotes.DEMO_USERNAME,
            role = "demo",
            sessionCookie = "",
            csrfToken = "",
            deviceId = "",
            deviceSecret = "",
            deviceFingerprint = "",
            devicePrivateKeyB64 = "",
        )
    }

    fun submitManualPairing(
        raw: String,
        reviewPairUrl: String = BuildConfig.REVIEW_PAIR_URL,
        reviewAppOrigin: String = BuildConfig.REVIEW_APP_ORIGIN,
    ) {
        if (_busy.value) return
        when (val route = ManualPairRouter.route(raw, reviewPairUrl, reviewAppOrigin)) {
            is ManualPairRoute.Rejected -> {
                _error.value = when (route.reason) {
                    ManualPairRejection.EMPTY -> "Enter a pairing code or link."
                    ManualPairRejection.MALFORMED_REVIEW_CODE -> "That pairing code is not valid."
                    ManualPairRejection.REVIEW_UNAVAILABLE -> "Review pairing codes are not supported in this build."
                    ManualPairRejection.DEMO_ORIGIN_REQUIRES_REVIEW_CODE -> "Use a review pairing code for the demo server."
                    ManualPairRejection.INVALID_PAIR_URI -> "Enter or scan a valid HTTPS kynotes://pair link."
                }
            }
            is ManualPairRoute.Normal -> pairDevice(route.pairUri)
            is ManualPairRoute.Review -> pairWithReviewCode(route)
        }
    }

    private fun pairWithReviewCode(route: ManualPairRoute.Review) {
        if (_busy.value) return
        _busy.value = true
        _error.value = null
        scope.launch(ioDispatcher) {
            try {
                val exchanged = ReviewPairing.exchange(route, authApi)
                when (exchanged) {
                    is ReviewExchangeResult.Failed -> {
                        _error.value = when (exchanged.reason) {
                            ReviewFailure.INVALID_CODE -> "Pairing code was not recognized or has expired."
                            ReviewFailure.ORIGIN_MISMATCH -> "Pairing response did not match the demo server."
                            ReviewFailure.INVALID_RESPONSE -> "The pairing server returned an invalid response."
                            ReviewFailure.UNREACHABLE -> "Could not reach the pairing server. Check your connection and try again."
                        }
                    }
                    is ReviewExchangeResult.Ready -> {
                        completeDevicePairing(exchanged.pairUri)
                    }
                }
            } catch (e: Exception) {
                _error.value = e.message ?: "Device pairing failed."
            } finally {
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
                completeDevicePairing(pairUri)
            } catch (e: Exception) {
                _error.value = e.message ?: "Device pairing failed."
            } finally {
                _busy.value = false
            }
        }
    }

    private fun completeDevicePairing(pairUri: PairUri) {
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
        persistSignIn<StoredAccount, HeldIdentity>(
            account = stored,
            identity = null,
            clearSession = clearSession,
            saveIdentity = saveIdentity,
            clearIdentity = clearIdentity,
            saveSession = saveSession,
        )
        _awaitingSsoPair.value = false
        _account.value = stored
    }

    fun signOut() {
        val previous = _account.value
        if (previous?.authMode == AuthMode.DEMO) {
            _account.value = null
            _awaitingSsoPair.value = false
            _error.value = null
            return
        }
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
