package org.kysecurity.notes

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.kysecurity.notes.core.AuthApi
import org.kysecurity.notes.core.AuthenticatedRejection
import org.kysecurity.notes.core.DemoNotes
import org.kysecurity.notes.core.DeniedOriginException
import org.kysecurity.notes.core.DeviceCredentialToken
import org.kysecurity.notes.core.IdentityCrypto
import org.kysecurity.notes.core.ManualPairRejection
import org.kysecurity.notes.core.ManualPairRoute
import org.kysecurity.notes.core.ManualPairRouter
import org.kysecurity.notes.core.PairUri
import org.kysecurity.notes.core.ReviewExchangeResult
import org.kysecurity.notes.core.ReviewFailure
import org.kysecurity.notes.core.ReviewPairing
import org.kysecurity.notes.core.SessionCheckStatus
import org.kysecurity.notes.core.keyring.KeyringOriginPolicy
import org.kysecurity.notes.core.keyring.lifecycle.KeyringLifecycle
import org.kysecurity.notes.core.keyring.lifecycle.SignOutNotSavedException
import org.kysecurity.notes.core.persistSignIn
import org.kysecurity.notes.keyring.ServerMode
import org.kysecurity.notes.storage.AuthMode
import org.kysecurity.notes.storage.HeldIdentity
import org.kysecurity.notes.storage.StoredAccount
import java.util.Base64

/**
 * Owns hosted keyring sessions: the app's keyring lifecycle. Every hosted session write and
 * every authenticated 401/403 goes there; this controller never touches a hosted session itself.
 */
interface HostedSessionOwner {
    fun onRejection(rejection: AuthenticatedRejection)
    fun onSuccess(origin: String, credentialToken: String, order: Long) = Unit
    fun signOut()

    /** A hosted session obtained another way (QR pairing or restored server flip). */
    fun adopt(account: StoredAccount)
}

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
    /**
     * Durably notes what the server has to be told, then that an ordinary account's data must go;
     * [finishWipes] deletes it. Throws if either could not be saved: the person is then still signed in.
     */
    private val recordSignOut: (StoredAccount) -> Unit = {
        clearSession()
        clearIdentity()
    },
    /** As [recordSignOut], for a phone the server has removed: it needs to be told nothing. */
    private val recordRemoval: (StoredAccount) -> Unit = recordSignOut,
    /** Runs every recorded wipe; false while one is unfinished. A new sign-in waits for it, so it never shares storage with one. */
    private val finishWipes: () -> Boolean = { true },
    /** The list of wipes is damaged for good; the error then says how to get out of it. */
    private val wipesUnreadable: () -> Boolean = { false },
    private val hosted: HostedSessionOwner? = null,
    private val isHostedKeyringOrigin: (String) -> Boolean = { false },
    private val isAppLinkVerified: (String) -> Boolean = { false },
    /**
     * The server's mode from its public settings. A keyring server's session must never get an
     * ordinary identity/engine, and a denied one is never saved or published.
     */
    private val advertisesKeyring: (origin: String, pin: String?) -> ServerMode = { _, _ -> ServerMode.ORDINARY },
    private val reviewPairUrl: String = BuildConfig.REVIEW_PAIR_URL,
    private val reviewAppOrigin: String = BuildConfig.REVIEW_APP_ORIGIN,
    private val allowLoopbackReviewHttp: Boolean = false,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + ioDispatcher),
    private val beforeRestoredKeyringAdopt: () -> Unit = {},
) {
    // A restored ordinary session is unclassified until this start's check succeeds: a stored
    // "classified" flag is never trusted on its own, so no ordinary identity opens before the check.
    private val _account = MutableStateFlow(
        loadSession()?.let { if (!it.hostedKeyring && it.authMode != AuthMode.DEMO) it.copy(keyringClassified = false) else it },
    )
    val account: StateFlow<StoredAccount?> = _account.asStateFlow()

    private val _busy = MutableStateFlow(false)
    val busy: StateFlow<Boolean> = _busy.asStateFlow()

    private val _error = MutableStateFlow<String?>(null)
    val error: StateFlow<String?> = _error.asStateFlow()

    private val _awaitingSsoPair = MutableStateFlow(false)
    val awaitingSsoPair: StateFlow<Boolean> = _awaitingSsoPair.asStateFlow()

    private val _restoredCheckFailed = MutableStateFlow(false)
    val restoredCheckFailed: StateFlow<Boolean> = _restoredCheckFailed.asStateFlow()

    /** Restored-session checks run one at a time. */
    private val validation = Mutex()
    /** Serializes session store and `_account` mutations between `validateNow()` and `signOut()`/sign-in. */
    private val sessionMutationLock = Any()
    private var sessionGeneration = 0L

    private val removalCheck = Mutex()

    init {
        authApi.onAuthenticatedRejection = { rejection ->
            hosted?.onRejection(rejection)
            pairedPhoneRefused(rejection)
        }
        hosted?.let { owner -> authApi.onAuthenticatedSuccess = owner::onSuccess }
        if (_account.value != null) {
            validateRestoredSession()
        }
    }

    /** Called only by the keyring lifecycle, which owns hosted sessions. */
    fun publishHostedAccount(account: StoredAccount?) {
        synchronized(sessionMutationLock) {
            sessionGeneration++
            if (account != null) {
                _awaitingSsoPair.value = false
                _error.value = null
            }
            _restoredCheckFailed.value = false
            _account.value = account
        }
    }

    /**
     * Re-checks a restored ordinary session against its server's `/api/v1/auth/sso-config` on
     * every start: if the server now requires keyring, hands it to the lifecycle; if denied
     * (e.g. production origin on staging), closes it but leaves it on disk; if ordinary, marks it classified.
     */
    fun validateRestoredSession() {
        val restored = _account.value ?: return // no lock: this is called on the main thread
        if (restored.authMode == AuthMode.DEMO || restored.hostedKeyring) return
        scope.launch(ioDispatcher) { validation.withLock { validateNow() } }
    }

    private fun validateNow() {
        val (restored, gen) = synchronized(sessionMutationLock) {
            val cur = _account.value
            if (cur == null || cur.authMode == AuthMode.DEMO || cur.hostedKeyring) {
                _restoredCheckFailed.value = false
                return
            }
            _restoredCheckFailed.value = false
            cur to sessionGeneration
        }
        val mode = advertisesKeyring(restored.origin, restored.pin)
        if (mode == ServerMode.KEYRING) {
            beforeRestoredKeyringAdopt()
        }
        synchronized(sessionMutationLock) {
            if (sessionGeneration != gen || _account.value != restored) return
            when (mode) {
                ServerMode.KEYRING -> {
                    sessionGeneration++
                    val adopted = restored.copy(hostedKeyring = true)
                    _account.value = adopted
                    hosted?.adopt(adopted)
                }
                ServerMode.DENIED -> {
                    sessionGeneration++
                    _error.value = DeniedOriginException().message
                    _account.value = null
                }
                ServerMode.ORDINARY -> {
                    val classified = restored.copy(keyringClassified = true)
                    if (classified != restored) {
                        runCatching { saveSession(classified) }
                        _account.value = classified
                    }
                }
                ServerMode.UNKNOWN -> {
                    _restoredCheckFailed.value = true
                }
            }
        }
    }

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
                requireWipesFinished()
                val preMode = advertisesKeyring(origin, null)
                if (preMode == ServerMode.DENIED) {
                    throw DeniedOriginException()
                }
                if (preMode == ServerMode.KEYRING && hosted != null) {
                    throw IllegalStateException("This server requires browser SSO sign-in.")
                }
                val (signedIn, held) = authApi.loginWithPassword(origin, username, password).use { res ->
                    val mode = advertisesKeyring(res.origin, null)
                    if (mode == ServerMode.DENIED) {
                        runCatching { authApi.logout(res.origin, res.sessionCookie, res.csrfToken, null) }
                        throw DeniedOriginException()
                    }
                    if (mode == ServerMode.KEYRING && hosted != null) {
                        runCatching { authApi.logout(res.origin, res.sessionCookie, res.csrfToken, null) }
                        throw IllegalStateException("This server requires browser SSO sign-in.")
                    }
                    val hostedKeyring = mode == ServerMode.KEYRING
                    val unlocked = if (hostedKeyring) null else authApi.unlockOrCreatePasswordIdentity(res)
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
                        orgId = unlocked?.third ?: res.identityOrgId ?: "",
                        hostedKeyring = hostedKeyring,
                        keyringClassified = mode != ServerMode.UNKNOWN,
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
                synchronized(sessionMutationLock) {
                    sessionGeneration++
                    persistSignIn(
                        account = signedIn,
                        identity = held,
                        clearSession = clearSession,
                        saveIdentity = saveIdentity,
                        clearIdentity = clearIdentity,
                        saveSession = saveSession,
                    )
                    _awaitingSsoPair.value = false
                    _restoredCheckFailed.value = !signedIn.hostedKeyring && !signedIn.keyringClassified
                    _account.value = signedIn
                }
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
        reviewPairUrl: String = this.reviewPairUrl,
        reviewAppOrigin: String = this.reviewAppOrigin,
    ) {
        if (_busy.value) return
        when (val route = ManualPairRouter.route(raw, reviewPairUrl, reviewAppOrigin, allowLoopbackReviewHttp)) {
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
                val exchanged = ReviewPairing.exchange(route, authApi, allowLoopbackReviewHttp)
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

    private fun requireWipesFinished() = check(finishWipes()) { wipeProblem(KeyringLifecycle.WIPE_UNFINISHED) }

    private fun wipeProblem(otherwise: String) = if (wipesUnreadable()) KeyringLifecycle.WIPES_UNREADABLE else otherwise

    private fun completeDevicePairing(pairUri: PairUri) {
        requireWipesFinished()
        val startGen = synchronized(sessionMutationLock) { sessionGeneration }
        val preMode = if (isHostedKeyringOrigin(pairUri.origin)) {
            ServerMode.KEYRING
        } else {
            advertisesKeyring(pairUri.origin, pairUri.pin)
        }
        if (preMode == ServerMode.DENIED) {
            throw DeniedOriginException()
        }
        val stored = IdentityCrypto.generatePqIdentity().use { kp ->
            val b64 = Base64.getEncoder()
            val registered = authApi.registerPairedDevice(
                pairUri = pairUri,
                publicKeyBase64 = b64.encodeToString(kp.publicKey),
            )
            val pinned = isHostedKeyringOrigin(registered.origin)
            val mode = if (pinned) ServerMode.KEYRING else advertisesKeyring(registered.origin, registered.pin)
            if (mode == ServerMode.DENIED) {
                throw DeniedOriginException()
            }
            val hostedKeyring = mode == ServerMode.KEYRING
            val unverifiedBuild = pinned && !isAppLinkVerified(registered.origin)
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
                hostedKeyring = hostedKeyring,
                keyringUnverifiedBuild = unverifiedBuild,
                keyringState = if (unverifiedBuild) "locked" else "",
                keyringClassified = mode != ServerMode.UNKNOWN,
            )
        }
        synchronized(sessionMutationLock) {
            if (sessionGeneration != startGen) return
            if (stored.hostedKeyring && hosted != null) {
                saveSession(stored)
                sessionGeneration++
                _awaitingSsoPair.value = false
                _restoredCheckFailed.value = false
                _account.value = stored
                hosted.adopt(stored)
                return
            }
            sessionGeneration++
            persistSignIn<StoredAccount, HeldIdentity>(
                account = stored,
                identity = null,
                clearSession = clearSession,
                saveIdentity = saveIdentity,
                clearIdentity = clearIdentity,
                saveSession = saveSession,
            )
            _awaitingSsoPair.value = false
            _restoredCheckFailed.value = !stored.hostedKeyring && !stored.keyringClassified
            _account.value = stored
        }
    }

    /**
     * Ends the session off the main thread: recording and running a wipe syncs files and asks the
     * Keystore. The account stays published until its wipe is recorded, so nothing is lost if the
     * app stops before that; one stopped after it goes on at the next start. A second tap finds
     * the account gone and starts no second wipe, and a sign-in waits for the wipe ([requireWipesFinished]).
     */
    fun signOut() {
        if (_account.value?.authMode == AuthMode.DEMO) {
            synchronized(sessionMutationLock) { endedLocked() }
            return
        }
        scope.launch(ioDispatcher) { signOutNow() }
    }

    private fun signOutNow() {
        val previous = synchronized(sessionMutationLock) {
            sessionGeneration++ // a check or pairing under way can't bring the session back
            _awaitingSsoPair.value = false
            val current = _account.value
            if (current == null) {
                hosted?.signOut()
                return // the error stays: it may be about the sign-out that just ended
            }
            _error.value = null
            _restoredCheckFailed.value = false
            if (current.hostedKeyring && hosted != null) {
                hosted.signOut()
                return
            }
            try {
                recordSignOut(current)
            } catch (_: SignOutNotSavedException) {
                _error.value = KeyringLifecycle.SIGN_OUT_NOT_SAVED
                return
            } catch (_: Exception) {
                _error.value = wipeProblem(KeyringLifecycle.SIGN_OUT_FAILED)
                return
            }
            endedLocked()
            current
        }
        if (!finishWipes()) _error.value = wipeProblem(KeyringLifecycle.WIPE_UNFINISHED)
        if (previous.authMode == AuthMode.SESSION && previous.sessionCookie.isNotEmpty()) {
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

    /** The keyring lifecycle does this for hosted accounts. */
    private fun pairedPhoneRefused(rejection: AuthenticatedRejection) {
        if (rejection.statusCode != 401 || rejection.errorCode != "device_revoked") return
        val refused = _account.value?.takeIf { it.isPairedPhone(rejection) } ?: return
        scope.launch(ioDispatcher) {
            if (!removalCheck.tryLock()) return@launch // one is under way
            try {
                eraseIfRemoved(refused)
            } finally {
                removalCheck.unlock()
            }
        }
    }

    private fun StoredAccount.isPairedPhone(rejection: AuthenticatedRejection): Boolean =
        authMode == AuthMode.PAIRED_DEVICE && !hostedKeyring &&
            KeyringOriginPolicy.normalizeOrigin(origin) == KeyringOriginPolicy.normalizeOrigin(rejection.origin) &&
            DeviceCredentialToken.encode(deviceId, deviceSecret) == rejection.credentialToken

    /**
     * Deletes the account of a paired phone, but only once two endpoints say `401 device_revoked`.
     * If the wipe can't be recorded, nothing is deleted and the next refusal tries again.
     */
    private fun eraseIfRemoved(refused: StoredAccount) {
        val status = authApi.checkDeviceSessionStatus(refused.origin, refused.deviceId, refused.deviceSecret, refused.pin)
        if (status != SessionCheckStatus.REVOKED) return
        synchronized(sessionMutationLock) {
            val current = _account.value ?: return
            if (current.hostedKeyring || current.origin != refused.origin || current.deviceId != refused.deviceId ||
                current.deviceSecret != refused.deviceSecret
            ) {
                return
            }
            if (runCatching { recordRemoval(current) }.isFailure) return
            endedLocked()
        }
        _error.value = if (finishWipes()) PHONE_REMOVED else wipeProblem(KeyringLifecycle.WIPE_UNFINISHED)
    }

    private fun endedLocked() {
        sessionGeneration++
        _awaitingSsoPair.value = false
        _error.value = null
        _restoredCheckFailed.value = false
        _account.value = null
    }

    companion object {
        const val PHONE_REMOVED = "This phone was removed from your account, so its notes were deleted from this phone. Sign in again to use it."
    }
}
