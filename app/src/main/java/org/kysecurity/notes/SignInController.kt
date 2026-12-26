package org.kysecurity.notes

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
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
import org.kysecurity.notes.core.PasswordSignInResult
import org.kysecurity.notes.core.ReviewExchangeResult
import org.kysecurity.notes.core.ReviewFailure
import org.kysecurity.notes.core.ReviewPairing
import org.kysecurity.notes.core.SessionCheckStatus
import org.kysecurity.notes.core.keyring.KeyringOriginPolicy
import org.kysecurity.notes.core.keyring.lifecycle.HostedSession
import org.kysecurity.notes.core.keyring.lifecycle.KeyringLifecycle
import org.kysecurity.notes.core.keyring.lifecycle.SignOutNotSavedException
import org.kysecurity.notes.core.persistSignIn
import org.kysecurity.notes.keyring.ServerMode
import org.kysecurity.notes.keyring.toHostedSession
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
    /** Ends a paired phone's access on the server, now or once it can be reached: its sign-in was never saved. */
    private val oweSignOut: (StoredAccount) -> Unit = {},
    /** Runs every recorded wipe; false while one is unfinished. A new sign-in waits for it, so it never shares storage with one. */
    private val finishWipes: () -> Boolean = { true },
    /** The list of wipes is damaged for good; the error then says how to get out of it. */
    private val wipesUnreadable: () -> Boolean = { false },
    /**
     * The read that gave [loadSession] its answer found a saved session and couldn't open it, so nobody knows
     * whose data this phone holds. Taken from that read, never from another: the key storage may work again by then.
     */
    startedUnreadable: Boolean = false,
    /** Whether that is so now. */
    private val savedUnreadable: () -> Boolean = { false },
    /** [savedUnreadable], and trying again can't help. Reads the file and the key storage: never on the main thread. */
    private val savedLostForGood: () -> Boolean = { false },
    /** Durably notes that all accounts' data must go; [finishWipes] deletes it. Throws if that could not be saved. */
    private val recordRemoveAll: () -> Unit = {},
    /** The saved session opens again: starts over with it, in place of this controller. */
    private val reopen: () -> Unit = {},
    private val hosted: HostedSessionOwner? = null,
    private val isHostedKeyringOrigin: (String) -> Boolean = { false },
    private val isAppLinkVerified: (String) -> Boolean = { false },
    /**
     * The server's mode from its public settings. A keyring server's session must never get an
     * ordinary identity/engine, and a denied one is never saved or published.
     */
    private val advertisesKeyring: (origin: String, pin: String?) -> ServerMode = { _, _ -> ServerMode.ORDINARY },
    private val pairingOffered: Boolean = BuildConfig.PAIRING_OFFERED,
    private val reviewPairUrl: String = BuildConfig.REVIEW_PAIR_URL,
    private val reviewAppOrigin: String = BuildConfig.REVIEW_APP_ORIGIN,
    private val allowLoopbackReviewHttp: Boolean = false,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + ioDispatcher),
    private val beforeRestoredKeyringAdopt: () -> Unit = {},
    /** A clock nobody can set that goes on while the phone sleeps. */
    private val elapsedMs: () -> Long = { System.nanoTime() / 1_000_000 },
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

    private val _unreadable = MutableStateFlow(_account.value == null && startedUnreadable)
    /**
     * Nobody can sign in while this is true, even if the session would open by now: only [retryUnreadable]
     * and [removeUnreadable] end it.
     */
    val unreadable: StateFlow<Boolean> = _unreadable.asStateFlow()

    private val _savedKeyLost = MutableStateFlow(false)
    /** [unreadable], and trying again can't help. False until that was looked up. */
    val savedKeyLost: StateFlow<Boolean> = _savedKeyLost.asStateFlow()

    private val _awaitingSsoPair = MutableStateFlow(false)
    val awaitingSsoPair: StateFlow<Boolean> = _awaitingSsoPair.asStateFlow()

    private val _restoredCheckFailed = MutableStateFlow(false)
    val restoredCheckFailed: StateFlow<Boolean> = _restoredCheckFailed.asStateFlow()

    /** Restored-session checks run one at a time. */
    private val validation = Mutex()
    /** Serializes session store and `_account` mutations between `validateNow()` and `signOut()`/sign-in. */
    private val sessionMutationLock = Any()
    @Volatile
    private var sessionGeneration = 0L
    /** Counts how often an account ended here. Guarded by [sessionMutationLock]. */
    private var endings = 0L

    /** Guards the three below it. */
    private val removalLock = Any()
    private val removalCheckRuns = MutableStateFlow(false)
    private var askAgain = false
    /** When the server last accepted this phone, and in which generation: any change of the session forgets it. */
    private var accepted: Pair<Long, Long>? = null

    init {
        authApi.onAuthenticatedRejection = { rejection ->
            hosted?.onRejection(rejection)
            pairedPhoneRefused(rejection)
        }
        hosted?.let { owner -> authApi.onAuthenticatedSuccess = owner::onSuccess }
        if (_account.value != null) {
            validateRestoredSession()
            checkRemoval()
        }
        if (_unreadable.value) {
            scope.launch(ioDispatcher) {
                synchronized(sessionMutationLock) { if (_unreadable.value) _savedKeyLost.value = savedLostForGood() }
            }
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
                val startGen = readyToSignIn()
                val preMode = advertisesKeyring(origin, null)
                if (preMode == ServerMode.DENIED) {
                    throw DeniedOriginException()
                }
                if (preMode == ServerMode.KEYRING && hosted != null) {
                    throw IllegalStateException("This server requires browser SSO sign-in.")
                }
                authApi.loginWithPassword(origin, username, password).use { res ->
                    try {
                        savePasswordSignIn(res, startGen)
                    } catch (e: Exception) {
                        // One try: only the cookie can end this session, and the app doesn't keep it. Unused, it ends by itself.
                        scope.launch(ioDispatcher) {
                            runCatching { authApi.logout(res.origin, res.sessionCookie, res.csrfToken, null) }
                        }
                        throw e
                    }
                }
            } catch (e: Exception) {
                _error.value = e.message ?: "Sign-in failed."
            } finally {
                password.fill('\u0000')
                _busy.value = false
            }
        }
    }

    /** Throws if the sign-in could not be saved; nothing of it is then left on the phone. */
    private fun savePasswordSignIn(res: PasswordSignInResult, startGen: Long) {
        val mode = advertisesKeyring(res.origin, null)
        if (mode == ServerMode.DENIED) throw DeniedOriginException()
        check(mode != ServerMode.KEYRING || hosted == null) { "This server requires browser SSO sign-in." }
        val hostedKeyring = mode == ServerMode.KEYRING
        val unlocked = if (hostedKeyring) null else authApi.unlockOrCreatePasswordIdentity(res)
        val signedIn = StoredAccount(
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
        val held = unlocked?.let { (kp, devId, orgId) ->
            HeldIdentity(userId = res.user.id, deviceId = devId, orgId = orgId, keyPair = kp)
        }
        synchronized(sessionMutationLock) {
            try {
                check(readyToSignIn() == startGen) { SIGN_IN_INTERRUPTED }
            } catch (e: Exception) {
                held?.close()
                throw e
            }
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
        if (!pairingOffered || _busy.value) return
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

    /**
     * The generation a sign-in starts from. Throws while a recorded wipe is unfinished: it could later
     * take what the sign-in saves. Throws too while another account is signed in: that one must end first,
     * with everything it stored; only a hosted account itself may renew its session, as [renewing]. A saved
     * session that can't be opened, or couldn't at this start, counts as another account's. Asked at the start and again, under the same
     * lock, right before saving.
     */
    private fun readyToSignIn(renewing: HostedSession? = null): Long = synchronized(sessionMutationLock) {
        check(finishWipes()) { wipeProblem(KeyringLifecycle.WIPE_UNFINISHED) }
        val current = _account.value
        if (current == null || current.authMode == AuthMode.DEMO) {
            check(!_unreadable.value && !savedUnreadable()) { SAVED_UNREADABLE }
        } else {
            check(renewing != null && current.hostedKeyring) { SIGN_OUT_FIRST }
            check(current.toHostedSession().isRenewedBy(renewing)) { KeyringLifecycle.ANOTHER_ACCOUNT }
        }
        sessionGeneration
    }

    /** Runs [save] for a sign-in the keyring lifecycle completed. Throws, saving nothing, if [readyToSignIn] does. */
    fun saveHostedSignIn(session: HostedSession, save: () -> Unit) = synchronized(sessionMutationLock) {
        readyToSignIn(renewing = session)
        save()
    }

    /** Tries to open the saved session again: the phone's key storage may have been locked for a moment. */
    fun retryUnreadable() = whileUnreadable { _error.value = STILL_UNREADABLE }

    /**
     * Deletes all this app stored on this phone, because the person asked to. As with a sign-out, nothing is
     * deleted before that is recorded, and a sign-in waits for it. The session is kept if it opens after all.
     */
    fun removeUnreadable() = whileUnreadable {
        try {
            recordRemoveAll()
        } catch (_: Exception) {
            _error.value = wipeProblem(REMOVE_NOT_SAVED)
            return@whileUnreadable
        }
        sessionGeneration++
        _unreadable.value = false
        // The lifecycle also deletes the cached subkey, and says if anything is left.
        if (hosted != null) hosted.signOut() else finishWipes()
    }

    private fun whileUnreadable(stillIs: () -> Unit) {
        if (!_busy.compareAndSet(expect = false, update = true)) return
        scope.launch(ioDispatcher) {
            try {
                synchronized(sessionMutationLock) {
                    _error.value = null
                    when {
                        !_unreadable.value -> Unit
                        savedUnreadable() -> {
                            _savedKeyLost.value = savedLostForGood()
                            stillIs()
                        }
                        else -> {
                            _unreadable.value = false
                            reopen()
                        }
                    }
                }
            } finally {
                _busy.value = false
            }
        }
    }

    private fun wipeProblem(otherwise: String) = if (wipesUnreadable()) KeyringLifecycle.WIPES_UNREADABLE else otherwise

    private fun completeDevicePairing(pairUri: PairUri) {
        val startGen = readyToSignIn()
        val preMode = if (isHostedKeyringOrigin(pairUri.origin)) {
            ServerMode.KEYRING
        } else {
            advertisesKeyring(pairUri.origin, pairUri.pin)
        }
        if (preMode == ServerMode.DENIED) {
            throw DeniedOriginException()
        }
        val registered = IdentityCrypto.generatePqIdentity().use { kp ->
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
        try {
            savePairing(registered, startGen)
        } catch (e: Exception) {
            if (_account.value?.deviceId != registered.deviceId) oweSignOut(registered)
            throw e
        }
    }

    /** Throws if the sign-in could not be saved; nothing of it is then left on the phone. */
    private fun savePairing(registered: StoredAccount, startGen: Long) {
        val pinned = isHostedKeyringOrigin(registered.origin)
        val mode = if (pinned) ServerMode.KEYRING else advertisesKeyring(registered.origin, registered.pin)
        if (mode == ServerMode.DENIED) {
            throw DeniedOriginException()
        }
        val unverifiedBuild = pinned && !isAppLinkVerified(registered.origin)
        val stored = registered.copy(
            hostedKeyring = mode == ServerMode.KEYRING,
            keyringUnverifiedBuild = unverifiedBuild,
            keyringState = if (unverifiedBuild) "locked" else "",
            keyringClassified = mode != ServerMode.UNKNOWN,
        )
        synchronized(sessionMutationLock) {
            check(readyToSignIn() == startGen) { SIGN_IN_INTERRUPTED }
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
            if (stored.hostedKeyring) hosted?.adopt(stored)
        }
    }

    /**
     * Ends the session off the main thread: recording and running a wipe syncs files and asks the
     * Keystore. The account stays published until its wipe is recorded, so nothing is lost if the
     * app stops before that; one stopped after it goes on at the next start. A second tap finds
     * the account gone and starts no second wipe, and a sign-in waits for the wipe ([readyToSignIn]).
     */
    fun signOut() {
        if (_account.value?.authMode == AuthMode.DEMO) {
            synchronized(sessionMutationLock) { endedLocked() }
            return
        }
        scope.launch(ioDispatcher) { signOutNow() }
    }

    private fun signOutNow() {
        val (previous, ending) = synchronized(sessionMutationLock) {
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
            current to endings
        }
        if (!finishWipes()) tellIfStillEnded(ending, wipeProblem(KeyringLifecycle.WIPE_UNFINISHED))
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

    /**
     * Asks whether the server removed this paired phone: at every start, each time the app comes to the
     * front and every 15 minutes there, but not within 15 minutes of an answer that all is well. A phone
     * may send no other request that could be refused. The keyring lifecycle does this for hosted accounts.
     */
    fun checkRemoval() {
        if (isRemovalCheckDue()) startRemovalCheck(refused = false)
    }

    /** From any thread: this is a paired phone, and the server hasn't accepted it for 15 minutes. */
    fun isRemovalCheckDue(): Boolean = _account.value?.pairedPhoneToken() != null && synchronized(removalLock) {
        accepted?.let { (session, at) -> session != sessionGeneration || elapsedMs() - at !in 0 until REMOVAL_CHECK_EVERY_MS } ?: true
    }

    /** Until no check runs, and the answer of one that ran was acted on. */
    suspend fun awaitRemovalCheck() {
        removalCheckRuns.first { !it }
    }

    private fun pairedPhoneRefused(rejection: AuthenticatedRejection) {
        if (rejection.statusCode != 401 || rejection.errorCode != "device_revoked") return
        val current = _account.value ?: return
        if (current.pairedPhoneToken() != rejection.credentialToken ||
            KeyringOriginPolicy.normalizeOrigin(current.origin) != KeyringOriginPolicy.normalizeOrigin(rejection.origin)
        ) {
            return
        }
        startRemovalCheck(refused = true)
    }

    /** One check at a time. A refusal that arrives during one is followed by another, for the account of that moment. */
    private fun startRemovalCheck(refused: Boolean) {
        synchronized(removalLock) {
            if (removalCheckRuns.value) {
                askAgain = askAgain || refused
                return
            }
            removalCheckRuns.value = true
        }
        scope.launch(ioDispatcher) {
            do {
                runCatching { eraseIfRemoved() }
                val again = synchronized(removalLock) {
                    askAgain.also {
                        askAgain = false
                        removalCheckRuns.value = it
                    }
                }
            } while (again)
        }
    }

    private fun StoredAccount.pairedPhoneToken(): String? =
        if (authMode == AuthMode.PAIRED_DEVICE && !hostedKeyring) DeviceCredentialToken.encode(deviceId, deviceSecret) else null

    /**
     * Deletes the account of a paired phone, but only once two endpoints say `401 device_revoked`.
     * If the wipe can't be recorded, nothing is deleted and the next check tries again.
     */
    private fun eraseIfRemoved() {
        val session = sessionGeneration // before the account: a change in between only makes it ask again
        val asked = _account.value ?: return
        val token = asked.pairedPhoneToken() ?: return
        val status = authApi.checkDeviceSessionStatus(asked.origin, asked.deviceId, asked.deviceSecret, asked.pin)
        synchronized(removalLock) { accepted = if (status == SessionCheckStatus.VALID) session to elapsedMs() else null }
        if (status != SessionCheckStatus.REVOKED) return
        val ending = synchronized(sessionMutationLock) {
            val current = _account.value ?: return
            if (current.origin != asked.origin || current.pairedPhoneToken() != token) return
            if (runCatching { recordRemoval(current) }.isFailure) return
            endedLocked()
            endings
        }
        // Why the account is gone is told by the app: it must still be there after a restart (PreferencesStore.removedNotice).
        if (!finishWipes()) tellIfStillEnded(ending, wipeProblem(KeyringLifecycle.WIPE_UNFINISHED))
    }

    /** Says how the last account ended, unless somebody has signed in since. A second tap on "Sign out" doesn't matter. */
    private fun tellIfStillEnded(ending: Long, message: String) = synchronized(sessionMutationLock) {
        if (endings == ending && _account.value == null) _error.value = message
    }

    private fun endedLocked() {
        sessionGeneration++
        endings++
        _awaitingSsoPair.value = false
        _error.value = null
        _restoredCheckFailed.value = false
        _account.value = null
    }

    companion object {
        private const val REMOVAL_CHECK_EVERY_MS = 15 * 60 * 1000L
        const val SIGN_IN_INTERRUPTED = "This sign-in was interrupted. Try again."
        const val SIGN_OUT_FIRST = "Another account is signed in. Sign out first."
        const val SAVED_UNREADABLE = "This phone holds an account that can't be opened right now. Try again, or remove its data first."
        const val STILL_UNREADABLE = "The account still can't be opened. Nothing was deleted."
        const val REMOVE_NOT_SAVED = "The data could not be removed. Nothing was deleted. Try again."
    }
}
