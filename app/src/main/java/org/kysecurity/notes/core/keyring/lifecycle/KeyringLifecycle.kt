package org.kysecurity.notes.core.keyring.lifecycle

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.kysecurity.notes.core.keyring.AllowedBrowser
import org.kysecurity.notes.core.keyring.AppLinkPreflightResult
import org.kysecurity.notes.core.keyring.BrowserSelection
import org.kysecurity.notes.core.keyring.CallbackParseResult
import org.kysecurity.notes.core.keyring.HandoffFragment
import org.kysecurity.notes.core.keyring.KeyringOriginPolicy
import org.kysecurity.notes.core.keyring.KeyringProtocol
import org.kysecurity.notes.core.keyring.KeyringSubkeyScope
import org.kysecurity.notes.core.keyring.KeyringUiState
import org.kysecurity.notes.core.keyring.KeyringUserAuthRequiredException
import org.kysecurity.notes.core.keyring.PendingNativeFlow
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/** Opens a Custom Tab; returns false if it could not. */
typealias BrowserLauncher = (browserPackage: String, authorizeUrl: String) -> Boolean

class SignInRequest(
    val origin: String,
    val advert: KeyringAdvert?,
    val preflight: AppLinkPreflightResult,
    val browsers: BrowserSelection,
    val deviceName: String = "Android",
    val pin: String? = null,
    val fresh: Boolean = false,
    val isRetry: Boolean = false,
    val launcher: BrowserLauncher,
)

/**
 * The single owner of the hosted-keyring lifecycle (spec §2.3, §4, D1, D2).
 *
 * Every event runs in order on one serial dispatcher. Only this class reads or writes the
 * hosted session, the subkey vault and the published runtime state, and only it decides when the
 * app's local stores are wiped. Network calls, the device-lock prompt and E2EE verification
 * run elsewhere and report back as events tagged with the [epoch] they started in. Every
 * wipe, sign-out and new sign-in bumps the epoch and closes the verification [WriteFence], so
 * a result from an older epoch is dropped and its secrets zeroed, and its writes cannot land.
 *
 * Contract, each pinned by a test in `KeyringLifecycleTest`:
 * 1. Not [KeyringUiState.Ready] => nothing published: no identity handle, store or sync.
 * 2. A wipe is final: nothing started before it can persist a session, subkey or E2EE state.
 * 3. Only sign-out or a revocation two endpoints confirm deletes anything, and only once the wipe
 *    is recorded. A refusal, a restart of the phone or [ACCESS_GRACE_MS] without a success only pauses: the state locks,
 *    everything stays. A refusal outlasts outages; only a success requested after it lifts it.
 *    Every start asks the server once about a restored session.
 * 4. The vault commits a save only for the current epoch, and never deletes another save's files.
 */
class KeyringLifecycle(
    private val server: KeyringServer,
    private val vault: SubkeyVault,
    private val app: HostedAppPort,
    restored: HostedSession?,
    private val scope: CoroutineScope,
    private val actorDispatcher: CoroutineDispatcher,
    private val workDispatcher: CoroutineDispatcher,
    /** Hosts this build's manifest can receive the App Link callback on. Keyring works only there. */
    private val callbackHosts: Set<String>,
    private val stagingEnabled: Boolean = false,
    private val allowLoopbackHttp: Boolean = false,
    private val clock: () -> PhoneTime,
) {
    private val inbox = Channel<Event>(Channel.UNLIMITED)

    private val _state = MutableStateFlow<KeyringUiState>(KeyringUiState.Idle)
    val state: StateFlow<KeyringUiState> = _state.asStateFlow()

    private val _hasCachedSubkey = MutableStateFlow(false)
    val hasCachedSubkey: StateFlow<Boolean> = _hasCachedSubkey.asStateFlow()

    /** Public server settings only; safe to read from any thread. */
    private val adverts = ConcurrentHashMap<String, KeyringAdvert>()

    // ---- Actor-confined state: touched only inside step(). ----
    private var epoch = 0L
    @Volatile
    private var session: HostedSession? = restored
    private var published = false
    private var fence: WriteFence? = null
    private var pendingFlow: PendingNativeFlow? = null
    private var picker: Picker? = null
    private var deviceName = "Android"

    /** Origin of the latest sign-in, so an interrupted one can offer Try again. */
    private var signInOrigin: String? = null

    /** Pending sign-ins whose on-disk copy could not be deleted: never loaded again. */
    private val abandonedStates = HashSet<String>()

    /** The session the live verification runs for. */
    private var verifying: HostedSession? = null

    /** The lock on screen is a pause, so a newer success may open it again. */
    @Volatile
    private var held = false

    /** [RequestOrder] of the newest refusal and success of [session]. */
    private var refusedOrder = 0L
    private var successOrder = 0L
    private var storedSuccess = restored?.verified
    private var probing = false

    /** The pause of [session] is only in memory: the saved copy would still open after a restart. */
    private var unsavedPause = false
    private var probeJob: Job? = null

    /** Waiting in [confirmAccess] until nothing is being asked any more. */
    private val confirmations = mutableListOf<CompletableDeferred<Unit>>()

    /** Starts the actor. Call once, after everything [app] uses is assigned. */
    fun start() {
        scope.launch(actorDispatcher) {
            for (event in inbox) {
                try {
                    step(event)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    runCatching { dispose(event) }
                    runCatching { fail(e.message ?: "Unexpected keyring error.", lastOrigin()) }
                }
                if (!probing) {
                    confirmations.forEach { it.complete(Unit) }
                    confirmations.clear()
                }
            }
        }
    }

    init {
        post(Event.Init)
    }

    // ---- Public commands. Each only enqueues. ----

    fun rememberAdvert(origin: String, advert: KeyringAdvert) {
        val norm = KeyringOriginPolicy.normalizeOrigin(origin)
        if (norm.isNotBlank()) adverts[norm] = advert
    }

    /**
     * Starts hosted keyring sign-in. Returns false when [SignInRequest.origin] is not a keyring
     * server and the caller should use ordinary SSO; the decision uses only public settings.
     */
    fun beginSignIn(request: SignInRequest): Boolean {
        val norm = KeyringOriginPolicy.normalizeOrigin(request.origin)
        if (KeyringOriginPolicy.isProductionOriginBlockedInStaging(norm, stagingEnabled)) {
            post(Event.Begin(request, norm, null, refetch = false))
            return true
        }
        request.advert?.let { rememberAdvert(norm, it) }
        val advert = request.advert ?: adverts[norm]
        if (KeyringOriginPolicy.hostOf(norm) !in callbackHosts) {
            if (!KeyringOriginPolicy.shouldUseKeyringFor(norm, advert, stagingEnabled)) return false
            post(Event.Unsupported(norm))
            return true
        }
        val refetch = advert == null && !KeyringOriginPolicy.isPinnedHostedOrigin(norm, stagingEnabled)
        if (refetch && !request.isRetry) return false
        if (!refetch && !KeyringOriginPolicy.shouldUseKeyringFor(norm, advert, stagingEnabled)) return false
        post(Event.Begin(request, norm, advert, refetch))
        return true
    }

    fun launchPickedBrowser(browser: AllowedBrowser, launcher: BrowserLauncher) = post(Event.Pick(browser, launcher))

    /**
     * The caller must already have scrubbed the Intent. Completes true only if the callback
     * matched the pending sign-in; a mismatched one never touches the seed and completes false,
     * so the caller must not bring the app forward for it.
     */
    fun deliverCallback(rawUri: String?): Deferred<Boolean> {
        val accepted = CompletableDeferred<Boolean>()
        if (rawUri.isNullOrBlank()) accepted.complete(false) else post(Event.Callback(rawUri, accepted))
        return accepted
    }

    fun onHostActivityResumed() = post(Event.HostResumed)

    /** Opens the cached subkey for the restored session. */
    fun unlock() = post(Event.Unlock)

    /**
     * Every authenticated 401/403 the app sees, from any thread. [errorCode] is null when the
     * answer was not the server's own; [order] was taken when the request started.
     */
    fun onRejection(origin: String, token: String, errorCode: String?, order: Long) {
        if (token.isEmpty()) return
        post(Event.Rejected(SessionIdentity(KeyringOriginPolicy.normalizeOrigin(origin), token), errorCode, order))
    }

    /** Every authenticated success the app sees, from any thread. */
    fun onSuccess(origin: String, token: String, order: Long) {
        if (token.isEmpty()) return
        post(Event.Succeeded(SessionIdentity(KeyringOriginPolicy.normalizeOrigin(origin), token), order))
    }

    /** Asks the server again if access is paused or its last success is older than [CONFIRM_EVERY_MS], and retries unfinished wipes. */
    fun checkAccess() = post(Event.CheckAccess)

    /**
     * [checkAccess], but asks at once even between two tries, and returns only when the answer was acted
     * on: by then the account is confirmed, paused or erased. Takes minutes in an outage; the caller sets a limit.
     */
    suspend fun confirmAccess() {
        val done = CompletableDeferred<Unit>()
        post(Event.Confirm(done))
        done.await()
    }

    /** From any thread: a hosted account is open, or may open, on a confirmation older than [CONFIRM_EVERY_MS]. */
    fun isCheckDue(): Boolean {
        val s = session ?: return false
        return !held && !s.paused && _state.value !is KeyringUiState.AwaitingBrowser && !s.verified.within(CONFIRM_EVERY_MS)
    }

    /** For an open screen, often: closes it once the grace period is over. Until then, and while access is paused, nothing is asked. */
    fun checkTime() = post(Event.CheckTime)

    fun refreshProfile() = post(Event.Refresh)

    /** Explicit sign-out: records and runs the local wipe, then a best-effort server logout. */
    fun signOut() = post(Event.SignOut)

    /** A hosted session that arrived some other way (QR pairing): locked until re-auth. Never saved here, so the caller's record stays whole. */
    fun adoptSession(session: HostedSession) = post(Event.Adopt(session))

    /** D1 toggle: [apply] stores the new policy, then the old cache is wiped. */
    fun changeDeviceLockPolicy(apply: () -> Unit) = post(Event.Policy(apply))

    fun resetToIdle() = post(Event.Reset)

    private fun post(event: Event) {
        inbox.trySend(event)
    }

    // ---- The state machine. ----

    private fun step(event: Event) {
        when (event) {
            Event.Init -> {
                val wiped = finishWipes()
                vault.reconcile()
                refreshCached()
                if (!wiped) setState(KeyringUiState.Locked(reason = wipeProblem()))
                // Every start asks once, so a pause that could not be saved comes back at once.
                session?.let { probe(it) }
            }
            is Event.Begin -> begin(event)
            is Event.Unsupported -> {
                bump(settle = null)
                setState(locked(UNSUPPORTED_SERVER, event.origin, allowRetry = false))
            }
            is Event.Started -> started(event)
            is Event.Pick -> pick(event)
            Event.HostResumed -> {
                val awaiting = _state.value as? KeyringUiState.AwaitingBrowser ?: return checkAccessNow()
                clearFlow()
                setState(KeyringUiState.NoCallback(awaiting.origin, awaiting.fresh))
            }
            is Event.Callback -> event.accepted.complete(callback(event.rawUri))
            is Event.Handoff -> handoff(event)
            is Event.SignInVerified -> signInVerified(event)
            Event.Unlock -> unlock(session)
            is Event.Opened -> opened(event)
            is Event.UnlockVerified -> unlockVerified(event)
            is Event.Failed -> {
                event.cleanup()
                if (event.epoch == epoch) setState(event.locked)
            }
            is Event.Dropped -> {
                event.cleanup()
                if (event.epoch == epoch && _state.value.inProgress()) bump("Unlock was interrupted. Try again.")
            }
            is Event.Rejected -> rejected(event)
            is Event.Succeeded -> succeeded(event)
            is Event.Checked -> checked(event)
            Event.CheckAccess -> checkAccessNow()
            is Event.Confirm -> {
                confirmations += event.done
                checkAccessNow(restart = true)
            }
            Event.CheckTime -> if (closeIfOverdue()) probe(checkNotNull(session), restart = true)
            Event.Refresh -> refresh()
            is Event.Profile -> profileFetched(event)
            Event.SignOut -> signOutNow()
            is Event.Adopt -> {
                bump(settle = null)
                setState(KeyringUiState.Idle)
                adopt(event.session.copy(verified = clock()))
            }
            is Event.Policy -> {
                event.apply()
                bump("The device lock setting changed. Try again.")
                if (_state.value is KeyringUiState.Ready) {
                    setState(locked("The device lock setting changed. Sign in again to protect your encryption key with it.", session?.origin ?: ""))
                }
                vault.wipe()
                refreshCached()
            }
            Event.Reset -> {
                bump(settle = null)
                setState(KeyringUiState.Idle)
            }
        }
    }

    // -- Sign-in --

    private fun begin(e: Event.Begin) {
        val req = e.request
        val norm = e.origin
        signInOrigin = norm
        if (KeyringOriginPolicy.isProductionOriginBlockedInStaging(norm, stagingEnabled)) {
            bump(settle = null)
            setState(locked("Staging builds cannot sign in to production Krotri servers.", norm, allowRetry = false))
            return
        }
        if (!finishWipes()) {
            bump(settle = null)
            setState(locked(wipeProblem(), norm))
            return
        }
        val host = KeyringOriginPolicy.hostOf(norm)
        if (host.isNullOrBlank()) {
            setState(KeyringUiState.Locked(reason = "Invalid server origin.", origin = norm.ifBlank { null }))
            return
        }
        when (val p = req.preflight) {
            is AppLinkPreflightResult.LinkHandlingDisabled -> {
                bump(settle = null)
                setState(KeyringUiState.LinkHandlingDisabled(norm, p.host, p.packageName, req.fresh))
                return
            }
            is AppLinkPreflightResult.UnverifiedBuild -> {
                bump(settle = null)
                setState(KeyringUiState.UnverifiedBuild(norm, p.host))
                return
            }
            AppLinkPreflightResult.Verified -> Unit
        }
        if (req.browsers is BrowserSelection.InstallRequired) {
            bump(settle = null)
            setState(KeyringUiState.BrowserInstallRequired(req.browsers.candidates, norm, req.fresh))
            return
        }
        if (!e.refetch && KeyringOriginPolicy.expectedIssuerFor(norm, e.advert, stagingEnabled).isNullOrBlank()) {
            setState(locked("Server did not advertise a keyring issuer.", norm))
            return
        }
        bump(settle = null)
        deviceName = req.deviceName.ifBlank { "Android" }
        setState(KeyringUiState.Starting)
        val ep = epoch
        work(ep) {
            val advert = if (e.refetch) {
                val fetched = try {
                    server.advert(norm, req.pin)
                } catch (x: Exception) {
                    return@work Event.Failed(ep, locked(x.message ?: "Could not fetch server keyring settings.", norm))
                }
                fetched?.let { rememberAdvert(norm, it) }
                if (!KeyringOriginPolicy.shouldUseKeyringFor(norm, fetched, stagingEnabled)) {
                    return@work Event.Failed(ep, locked("Server does not advertise hosted keyring sign-in.", norm))
                }
                fetched
            } else {
                e.advert
            }
            val issuer = KeyringOriginPolicy.expectedIssuerFor(norm, advert, stagingEnabled)
                ?: return@work Event.Failed(ep, locked("Server did not advertise a keyring issuer.", norm))
            val redirectUri = "$norm${KeyringProtocol.CALLBACK_PATH}"
            val creds = KeyringProtocol.generateEphemeralCredentials()
            try {
                val start = server.start(norm, creds.keyringPk, creds.codeChallenge, req.fresh, req.pin)
                val url = KeyringProtocol.assertNativeAuthorizeUrl(
                    rawUrl = start.authorizeUrl,
                    expectedIssuerOrigin = issuer,
                    expectedRedirectUri = redirectUri,
                    expectedKeyringPk = creds.keyringPk,
                    expectedCodeChallenge = creds.codeChallenge,
                    expectedState = start.state,
                    allowLoopbackHttp = allowLoopbackHttp,
                )
                val flow = PendingNativeFlow(
                    origin = norm,
                    pin = req.pin,
                    expectedIssuer = issuer,
                    expectedClientId = KeyringOriginPolicy.expectedClientIdFor(advert),
                    redirectUri = redirectUri,
                    state = start.state,
                    keyringPk = creds.keyringPk,
                    seed = creds.seed,
                    codeVerifier = creds.codeVerifier,
                    codeChallenge = creds.codeChallenge,
                    expiresAtMs = clock().wallMs + KeyringProtocol.SEED_TTL_MS,
                    fresh = req.fresh,
                )
                Event.Started(ep, flow, url, req)
            } catch (x: Exception) {
                creds.wipe()
                if (x is CancellationException) throw x
                Event.Failed(ep, locked(x.message ?: "Could not start sign-in.", norm))
            }
        }
    }

    private fun started(e: Event.Started) {
        if (e.epoch != epoch) return dispose(e)
        clearFlow()
        pendingFlow = e.flow
        vault.savePendingFlow(e.flow)
        when (val sel = e.request.browsers) {
            is BrowserSelection.Direct -> launch(e.flow, e.url, sel.browser, e.request.launcher)
            is BrowserSelection.Picker -> {
                picker = Picker(e.url, e.request.launcher)
                setState(KeyringUiState.BrowserPicker(e.flow.origin, e.url, sel.browsers))
            }
            is BrowserSelection.InstallRequired -> {
                clearFlow()
                setState(KeyringUiState.BrowserInstallRequired(sel.candidates, e.flow.origin, e.flow.fresh))
            }
        }
    }

    private fun pick(e: Event.Pick) {
        val current = _state.value as? KeyringUiState.BrowserPicker ?: return
        val flow = activeFlow()
        if (flow == null) {
            setState(KeyringUiState.NoCallback(current.origin, fresh = false))
            return
        }
        launch(flow, current.authorizeUrl, e.browser, e.launcher)
    }

    private fun launch(flow: PendingNativeFlow, url: String, browser: AllowedBrowser, launcher: BrowserLauncher) {
        picker = null
        setState(KeyringUiState.AwaitingBrowser(flow.origin, url, browser.packageName, flow.fresh))
        if (!runCatching { launcher(browser.packageName, url) }.getOrDefault(false)) {
            clearFlow()
            setState(locked("Could not open ${browser.displayName}.", flow.origin))
        }
    }

    /** True if [rawUri] matched the pending sign-in and consumed it. */
    private fun callback(rawUri: String): Boolean {
        val flow = activeFlow() ?: return false
        val host = KeyringOriginPolicy.hostOf(flow.origin) ?: return false
        val parsed = KeyringProtocol.parseCallbackUri(
            rawUri = rawUri,
            expectedHost = host,
            expectedState = flow.state,
            allowLoopbackHttp = allowLoopbackHttp,
        )
        if (parsed is CallbackParseResult.Ignored) return false
        pendingFlow = null
        try {
            vault.clearPendingFlow()
        } catch (x: Exception) {
            abandonedStates += flow.state
            flow.wipe()
            (parsed as? CallbackParseResult.Success)?.fragment?.wipe()
            throw x
        }
        picker = null
        bump(settle = null)
        if (clock().wallMs > flow.expiresAtMs) {
            flow.wipe()
            (parsed as? CallbackParseResult.Success)?.fragment?.wipe()
            setState(locked("Sign-in expired before completing. Please try again.", flow.origin))
            return true
        }
        when (parsed) {
            CallbackParseResult.Ignored -> Unit
            is CallbackParseResult.OAuthError -> {
                flow.wipe()
                setState(locked(parsed.errorDescription.ifBlank { "Sign-in cancelled (${parsed.error})." }, flow.origin))
            }
            is CallbackParseResult.FragmentRejected -> {
                flow.wipe()
                setState(locked(parsed.message, flow.origin))
            }
            is CallbackParseResult.Success -> {
                setState(KeyringUiState.Exchanging)
                val ep = epoch
                val device = deviceName
                work(ep) { exchange(ep, flow, parsed.code, parsed.fragment, device) }
            }
        }
        return true
    }

    /** Runs off the actor. Owns [flow] and [fragment] and wipes both before returning. */
    private suspend fun exchange(
        ep: Long,
        flow: PendingNativeFlow,
        code: String,
        fragment: HandoffFragment?,
        device: String,
    ): Event {
        val origin = flow.origin
        var minted: NativeExchange? = null
        var handedOff = false
        try {
            val ex = try {
                server.exchange(origin, code, flow.state, flow.codeVerifier, flow.keyringPk, flow.pin)
            } catch (x: KeyringServerException) {
                val msg = if (x.errorCode == "code_expired") {
                    "Sign-in code expired before completing. Tap Try again to restart."
                } else {
                    x.message ?: "Could not complete sign-in."
                }
                return Event.Failed(ep, locked(msg, origin))
            }
            minted = ex
            if (!ex.handoffExpected) {
                return Event.Failed(ep, locked("Server did not confirm keyring handoff for this sign-in. Sign in again.", origin))
            }
            val profile = ex.profile ?: try {
                server.profile(origin, ex.token, flow.pin)
            } catch (x: Exception) {
                if (x is CancellationException) throw x
                KeyringProfile(ex.userId, ex.userId, ex.userId, "user", ex.orgId)
            }
            val binding = server.claimBinding(origin, ex.token, flow.pin)
                ?: return Event.Failed(ep, locked("Keyring handoff expired before binding could be claimed. Sign in again.", origin))
            if (!binding.handoffExpected) {
                return Event.Failed(ep, locked("Server declined keyring handoff for this sign-in. Sign in again.", origin))
            }
            if (listOf(binding.issuer, binding.orgId, binding.userId, binding.clientId).any { it.isBlank() }) {
                return Event.Failed(ep, locked("Server returned an incomplete keyring scope. Sign in again.", origin))
            }
            if (fragment == null) {
                return Event.Failed(ep, locked("Keyring handoff packet was missing from the callback. Sign in again.", origin))
            }
            val subkey = KeyringProtocol.openHandoffPacket(
                seed = flow.seed,
                binding = binding,
                fragment = fragment,
                expectedIssuer = flow.expectedIssuer,
                expectedClientId = flow.expectedClientId,
                expectedRedirectUri = flow.redirectUri,
                expectedKeyringPk = flow.keyringPk,
            )
            val scope = KeyringSubkeyScope(
                issuer = binding.issuer,
                orgId = binding.orgId,
                userId = binding.userId,
                clientId = binding.clientId,
                keyringVersion = fragment.keyringVersion,
                keyVersion = fragment.keyVersion,
            )
            val session = HostedSession(
                origin = origin,
                pin = flow.pin,
                token = ex.token,
                profile = profile,
                deviceName = device,
                paired = true,
                account = KeyringAccount(binding.issuer, binding.orgId, binding.userId, binding.clientId),
                keyringState = profile.keyringState ?: "ready",
            )
            handedOff = true
            return Event.Handoff(ep, session, scope, subkey, flow.fresh)
        } catch (x: Exception) {
            if (x is CancellationException) throw x
            return Event.Failed(ep, locked(x.message ?: "Could not complete sign-in.", origin))
        } finally {
            flow.wipe()
            fragment?.wipe()
            // The server already knows this phone. It has to hear that nobody uses that sign-in, also after no answer or a restart.
            if (!handedOff) minted?.let { app.oweSignOut(it.unused(flow, device)) }
        }
    }

    private fun NativeExchange.unused(flow: PendingNativeFlow, device: String) = HostedSession(
        origin = flow.origin,
        pin = flow.pin,
        token = token,
        profile = KeyringProfile(userId, "", "", "", orgId),
        deviceName = device,
    )

    private fun handoff(e: Event.Handoff) {
        if (e.epoch != epoch) return dispose(e)
        // A new session must never share storage with a wipe that has not finished.
        if (!finishWipes()) {
            dispose(e)
            setState(locked(wipeProblem(), e.session.origin))
            return
        }
        if (session?.isRenewedBy(e.session) == false) {
            dispose(e)
            setState(locked(ANOTHER_ACCOUNT, e.session.origin))
            return
        }
        val f = newFence()
        verifying = e.session
        val seal = vault.beginSeal(e.scope)
        val ep = epoch
        setState(KeyringUiState.Unlocking)
        // The server already knows this phone, so it has to hear of it if nobody takes the session over.
        val unused = {
            f.close()
            e.subkey.fill(0)
            vault.discard(seal.ownerId)
            app.oweSignOut(e.session)
        }
        work(ep, cleanup = unused) {
            val outcome: VerifyOutcome
            var sealed: SealedSubkey? = null
            var sealError: Exception? = null
            try {
                outcome = try {
                    app.verify(e.session, e.scope, e.subkey, f)
                } catch (x: Exception) {
                    if (x is CancellationException) throw x
                    VerifyOutcome.Failed(x.message)
                }
                if (outcome is VerifyOutcome.Verified && f.isOpen) {
                    try {
                        sealed = seal.seal(e.subkey)
                    } catch (x: Exception) {
                        if (x is CancellationException) throw x
                        sealError = x
                    }
                }
            } finally {
                e.subkey.fill(0)
            }
            Event.SignInVerified(ep, e.session, outcome, seal.ownerId, sealed, sealError, e.fresh, f)
        }
    }

    private fun signInVerified(e: Event.SignInVerified) {
        closeOwnFence(e.fence)
        if (e.epoch != epoch) return dispose(e)
        val origin = e.session.origin
        when (val o = e.outcome) {
            is VerifyOutcome.Verified -> {
                val sealed = e.sealed
                if (sealed == null) {
                    runCatching { app.unpublish() }
                    vault.discard(e.ownerId)
                    app.oweSignOut(e.session)
                    val err = e.sealError
                    setState(
                        if (err is KeyringUserAuthRequiredException) {
                            locked(err.message ?: "Confirm your device lock to protect encryption keys, then try again.", origin, requiresDeviceAuth = true)
                        } else {
                            locked(err?.message ?: "Could not save encryption key to device security hardware.", origin)
                        },
                    )
                    return
                }
                try {
                    app.saveSignIn(e.session) {
                        vault.commit(sealed)
                        refreshCached()
                        commitSession(e.session)
                    }
                } catch (x: Exception) {
                    runCatching { app.unpublish() }
                    vault.discard(e.ownerId)
                    app.oweSignOut(e.session)
                    setState(locked(x.message ?: "Could not save encryption key to device security hardware.", origin))
                    return
                }
                goReady(o.restoredSessions)
            }
            else -> {
                runCatching { app.unpublish() }
                vault.discard(e.ownerId)
                app.oweSignOut(e.session)
                setState(verifyFailure(o, origin, e.fresh))
            }
        }
    }

    // -- Unlock from the cached subkey --

    private fun unlock(s: HostedSession?) {
        s ?: return
        when (_state.value) {
            is KeyringUiState.Ready, KeyringUiState.Unlocking, KeyringUiState.Starting, KeyringUiState.Exchanging,
            is KeyringUiState.AwaitingBrowser, is KeyringUiState.BrowserPicker,
            -> return
            else -> Unit
        }
        val origin = KeyringOriginPolicy.normalizeOrigin(s.origin)
        if (KeyringOriginPolicy.hostOf(origin) !in callbackHosts) {
            setState(locked(UNSUPPORTED_SERVER, origin, allowRetry = false))
            return
        }
        if (s.unverifiedBuild) {
            setState(
                KeyringUiState.Locked(
                    reason = "Automatic encryption-key unlock is unavailable for this build signature.",
                    origin = origin,
                    host = KeyringOriginPolicy.hostOf(origin),
                    isUnverifiedBuild = true,
                    allowRetry = false,
                ),
            )
            return
        }
        verifying = null
        if (s.paused || overdue(s)) {
            held = true
            setState(if (s.paused) locked(PAUSED_REFUSED, origin) else KeyringUiState.Unlocking)
            probe(s, restart = true)
            return
        }
        val account = s.account
        val start = if (account == null) SubkeyLoadStart.Missing else vault.beginLoad(account)
        when (start) {
            SubkeyLoadStart.Missing ->
                setState(locked("Encryption keys are locked on this device. Sign in again to unlock.", origin))
            // The next sign-in replaces the cached key; until then it stays, it may be another account's.
            SubkeyLoadStart.ScopeMismatch ->
                setState(locked("This account's encryption key is not on this device. Sign in again to get it back. Your notes and drafts are still here.", origin))
            SubkeyLoadStart.Invalidated ->
                setState(locked("Device security key was invalidated. Sign in again to restore encryption keys.", origin))
            SubkeyLoadStart.AuthenticationRequired ->
                setState(locked("Confirm your device lock to unlock encryption keys.", origin, requiresDeviceAuth = true))
            is SubkeyLoadStart.Ready -> {
                setState(KeyringUiState.Unlocking)
                val ep = epoch
                work(ep) { Event.Opened(ep, s, start.request.open()) }
            }
        }
    }

    private fun opened(e: Event.Opened) {
        if (e.epoch != epoch) return dispose(e)
        val origin = KeyringOriginPolicy.normalizeOrigin(e.session.origin)
        when (val r = e.result) {
            SubkeyOpenResult.AuthenticationRequired ->
                setState(locked("Confirm your device lock to unlock encryption keys.", origin, requiresDeviceAuth = true))
            SubkeyOpenResult.Invalidated ->
                setState(locked("Device security key was invalidated. Sign in again to restore encryption keys.", origin))
            is SubkeyOpenResult.Loaded -> {
                val f = newFence()
                verifying = e.session
                val ep = epoch
                work(ep, cleanup = { f.close() }) {
                    val outcome = try {
                        app.verify(e.session, r.scope, r.subkey, f)
                    } catch (x: Exception) {
                        if (x is CancellationException) throw x
                        VerifyOutcome.Failed(x.message)
                    } finally {
                        r.subkey.fill(0)
                    }
                    Event.UnlockVerified(ep, outcome, f)
                }
            }
        }
    }

    private fun unlockVerified(e: Event.UnlockVerified) {
        closeOwnFence(e.fence)
        if (e.epoch != epoch) return
        val origin = session?.origin ?: run {
            runCatching { app.unpublish() }
            return
        }
        when (val o = e.outcome) {
            is VerifyOutcome.Verified -> goReady(o.restoredSessions)
            else -> {
                runCatching { app.unpublish() }
                setState(verifyFailure(o, KeyringOriginPolicy.normalizeOrigin(origin), fresh = false))
            }
        }
    }

    private fun verifyFailure(o: VerifyOutcome, origin: String, fresh: Boolean): KeyringUiState = when (o) {
        VerifyOutcome.LegacyKey -> KeyringUiState.Locked(
            reason = LEGACY_KEY_LOCKED_REASON,
            origin = origin,
            host = KeyringOriginPolicy.hostOf(origin),
            allowRetry = false,
            errorCode = LEGACY_KEY_ERROR_CODE,
        )
        VerifyOutcome.StepUp ->
            if (fresh) {
                locked("Fresh re-authentication is required to set up your encryption key.", origin)
            } else {
                KeyringUiState.StepUpRequired(origin)
            }
        is VerifyOutcome.Failed -> locked(o.message ?: "Could not unlock encryption keys.", origin)
        is VerifyOutcome.Verified -> error("not a failure")
    }

    // -- Refusals, pauses and wipes --

    private fun rejected(e: Event.Rejected) {
        val s = session ?: return
        if (e.identity != s.identity || e.order < successOrder || e.errorCode in NOT_A_REFUSAL) return
        if (e.errorCode in REFUSAL_CODES) pause(e.order)
        probe(s)
    }

    private fun succeeded(e: Event.Succeeded) {
        val s = session ?: return
        if (e.identity != s.identity || s.paused || e.order < refusedOrder) return
        successOrder = maxOf(successOrder, e.order)
        val next = s.copy(verified = clock())
        session = next
        if (!storedSuccess.within(STORE_SUCCESS_EVERY_MS)) save(next)
    }

    private fun checkAccessNow(restart: Boolean = false) {
        val s = session
        if (s == null) {
            val waiting = (_state.value as? KeyringUiState.Locked)?.reason in setOf(WIPE_UNFINISHED, WIPES_UNREADABLE)
            if (finishWipes() && waiting) setState(KeyringUiState.Idle)
            return
        }
        closeIfOverdue()
        when {
            held -> probe(s, restart = true)
            !s.verified.within(CONFIRM_EVERY_MS) -> probe(s, restart)
        }
    }

    /** True when it closed the session. Before the server is asked: the retries take minutes, and the confirmation has run out now. */
    private fun closeIfOverdue(): Boolean {
        val s = session ?: return false
        if (held || _state.value !is KeyringUiState.Ready || !overdue(s)) return false
        hold(PAUSED_OUTAGE)
        return true
    }

    /** Asks the server about [s], again with growing gaps while it gives no usable answer. */
    private fun probe(s: HostedSession, restart: Boolean = false) {
        if (probing && !restart) return
        probeJob?.cancel()
        probing = true
        probeJob = scope.launch(workDispatcher) {
            var wait = PROBE_RETRY_MS
            for (attempt in 1..PROBE_ATTEMPTS) {
                val order = RequestOrder.next()
                val check = try {
                    server.checkSession(s.origin, s.token, s.pin)
                } catch (x: Exception) {
                    if (x is CancellationException) throw x
                    SessionCheck.TRANSIENT_ERROR
                }
                val last = check != SessionCheck.TRANSIENT_ERROR || attempt == PROBE_ATTEMPTS
                post(Event.Checked(s.identity, order, check, last))
                if (last) return@launch
                delay(wait)
                wait *= 2
            }
        }
    }

    private fun checked(e: Event.Checked) {
        val s = session?.takeIf { it.identity == e.identity } ?: return
        if (e.last) probing = false
        if (e.check != SessionCheck.VALID) savePause()
        when (e.check) {
            SessionCheck.VALID -> {
                if (e.order < refusedOrder) return probe(s)
                successOrder = maxOf(successOrder, e.order)
                val next = s.copy(paused = false, verified = clock())
                session = next
                unsavedPause = false
                save(next)
                if (held && !signingIn()) {
                    held = false
                    setState(KeyringUiState.Idle)
                    unlock(next)
                }
            }
            SessionCheck.TRANSIENT_ERROR -> if (!s.paused && overdue(s)) hold(PAUSED_OUTAGE)
            SessionCheck.EXPIRED, SessionCheck.UNAUTHENTICATED -> if (e.order > successOrder) pause(e.order)
            SessionCheck.REVOKED -> if (e.order > successOrder) {
                // The wipe first: once it is recorded, no start can miss it. Only if that fails is the session saved as paused.
                runCatching { tearDown(s, app::recordWipe) }.onFailure {
                    pause(e.order)
                    setState(locked(wipeProblem(), s.origin))
                }
            }
        }
    }

    /** Locks the session after a refusal, durably, and deletes nothing. */
    private fun pause(order: Long) {
        val s = session ?: return
        refusedOrder = maxOf(refusedOrder, order)
        val next = s.copy(paused = true)
        session = next
        unsavedPause = next.account != null
        savePause()
        if (!s.paused || !held) hold(PAUSED_REFUSED)
    }

    /**
     * The older copy doesn't know of the refusal, and a restart in an outage would open it. So it gets a
     * note that makes it start paused; the notes, drafts and keys stay. Tried again after
     * every check of the session, and each return to the app makes one, until it holds.
     */
    private fun savePause() {
        val s = session ?: return
        if (unsavedPause) unsavedPause = !save(s) && !runCatching { app.dropSavedSession(s) }.getOrDefault(false)
    }

    private fun hold(reason: String) {
        val s = session ?: return
        held = true
        if (signingIn()) return
        // A sign-in started before Android stopped the app may still come back from the browser.
        bump(settle = null, dropSignIn = false)
        setState(locked(reason, KeyringOriginPolicy.normalizeOrigin(s.origin)))
    }

    private fun overdue(s: HostedSession): Boolean = !s.verified.within(ACCESS_GRACE_MS)

    /**
     * Counted on the clock nobody can set, so it holds only until the phone restarts. After a
     * restart nothing counts as confirmed, whatever the wall clock says.
     */
    private fun PhoneTime?.within(limitMs: Long): Boolean {
        val now = clock()
        return this != null && boot == now.boot && now.elapsedMs - elapsedMs in 0 until limitMs
    }

    /** A sign-in is under way; it replaces the paused session itself, so leave it alone. */
    private fun signingIn(): Boolean = _state.value.inProgress() &&
        (_state.value != KeyringUiState.Unlocking || verifying?.let { it.identity != session?.identity } == true)

    /**
     * Records the end of [s], then ends the session and runs its wipe. Throws if it could not be
     * recorded: then nothing was deleted and the session stands.
     */
    private fun tearDown(s: HostedSession, record: (HostedSession) -> Unit) {
        record(s)
        bump(settle = null)
        adopt(null)
        setState(KeyringUiState.Idle)
        runCatching { app.clearSession(s) }
        if (!finishWipes()) setState(locked(wipeProblem(), s.origin))
    }

    /** Runs every recorded wipe. False while one is unfinished; it stays recorded. */
    private fun finishWipes(): Boolean {
        val done = runCatching { app.finishWipes(vault::wipe) }.getOrDefault(false)
        refreshCached()
        return done
    }

    private fun wipeProblem(otherwise: String = WIPE_UNFINISHED): String =
        if (runCatching { app.wipesUnreadable() }.getOrDefault(false)) WIPES_UNREADABLE else otherwise

    private fun signOutNow() {
        bump(settle = null)
        val s = session
        if (s == null) {
            setState(if (finishWipes()) KeyringUiState.Idle else KeyringUiState.Locked(reason = wipeProblem()))
            return
        }
        try {
            tearDown(s, app::recordSignOut)
        } catch (_: SignOutNotSavedException) {
            setState(locked(SIGN_OUT_NOT_SAVED, s.origin))
        } catch (_: Exception) {
            setState(locked(wipeProblem(SIGN_OUT_FAILED), s.origin))
        }
    }

    // -- Profile refresh --

    private fun refresh() {
        val s = session ?: return
        scope.launch(workDispatcher) {
            val profile = try {
                server.profile(s.origin, s.token, s.pin)
            } catch (x: Exception) {
                if (x is CancellationException) throw x
                return@launch
            }
            post(Event.Profile(s.identity, profile))
        }
    }

    private fun profileFetched(e: Event.Profile) {
        val s = session ?: return
        if (s.identity != e.identity || s.paused) return
        val updated = s.copy(profile = e.profile, keyringState = e.profile.keyringState ?: s.keyringState)
        if (updated == s) return
        session = updated
        app.persistSession(updated)
    }

    // -- Helpers --

    private fun commitSession(next: HostedSession) {
        val fresh = next.copy(paused = false, verified = clock())
        app.persistSession(fresh)
        adopt(fresh)
        storedSuccess = fresh.verified
    }

    /** Makes [next] the live session. A different account's stores stay sealed for its next sign-in. */
    private fun adopt(next: HostedSession?) {
        session = next
        held = false
        unsavedPause = false
        refusedOrder = 0L
        successOrder = 0L
        probeJob?.cancel()
        probing = false
    }

    /** Best effort: a lost success only pauses access sooner. A pause needs more, see [pause]. */
    private fun save(s: HostedSession): Boolean {
        if (s.account == null) return false // adopted, not signed in: the caller's record stays as it is
        return runCatching { app.persistSession(s) }.onSuccess { storedSuccess = s.verified }.isSuccess
    }

    private fun goReady(restored: Int) {
        val s = session ?: return setState(KeyringUiState.Idle)
        try {
            app.prepare(s)
        } catch (x: Exception) {
            runCatching { app.unpublish() }
            setState(locked(x.message ?: "Could not open encrypted notes storage.", s.origin))
            return
        }
        // Opening takes a while, a device-lock prompt even longer: the confirmation may have run out meanwhile.
        if (overdue(s)) {
            runCatching { app.unpublish() }
            hold(PAUSED_OUTAGE)
            probe(s, restart = true)
            return
        }
        published = true
        _state.value = KeyringUiState.Ready(restored)
        try {
            app.publish()
        } catch (x: Exception) {
            setState(locked(x.message ?: "Could not start encrypted notes.", s.origin))
        }
    }

    /** Every state change goes through here, so leaving Ready always unpublishes. */
    private fun setState(next: KeyringUiState) {
        val leaving = next !is KeyringUiState.Ready && published
        _state.value = next
        if (leaving) {
            published = false
            app.unpublish()
        }
    }

    private fun bump(settle: String? = "This was interrupted. Try again.", dropSignIn: Boolean = true) {
        epoch++
        closeFence()
        if (dropSignIn) clearFlow()
        if (!published && verifying != null) {
            // Wipe any identity staged by the cancelled epoch before a newer epoch can start;
            // stale events arriving later never call app.unpublish() so they cannot touch a newer Ready state.
            runCatching { app.unpublish() }
        }
        verifying = null
        val reason = settle ?: return
        if (!_state.value.inProgress()) return
        val origin = lastOrigin()?.let { KeyringOriginPolicy.normalizeOrigin(it) }
        setState(KeyringUiState.Locked(reason = reason, origin = origin, host = origin?.let { KeyringOriginPolicy.hostOf(it) }))
    }

    private fun newFence(): WriteFence {
        closeFence()
        return WriteFence().also { fence = it }
    }

    private fun closeOwnFence(own: WriteFence) {
        own.close()
        if (fence === own) fence = null
    }

    private fun closeFence() {
        fence?.close()
        fence = null
    }

    private fun clearFlow() {
        val state = pendingFlow?.state
        pendingFlow?.wipe()
        pendingFlow = null
        picker = null
        runCatching { vault.clearPendingFlow() }.onFailure { state?.let(abandonedStates::add) }
    }

    private fun activeFlow(): PendingNativeFlow? {
        val now = clock().wallMs
        pendingFlow?.let { mem ->
            if (now <= mem.expiresAtMs) return mem
            clearFlow()
            return null
        }
        val loaded = vault.loadPendingFlow(now) ?: return null
        if (loaded.state in abandonedStates) {
            loaded.wipe()
            return null
        }
        return loaded.also { pendingFlow = it }
    }

    private fun refreshCached() {
        _hasCachedSubkey.value = runCatching { vault.hasCachedSubkey() }.getOrDefault(false)
    }

    private fun fail(reason: String, origin: String?) {
        bump(settle = null)
        setState(KeyringUiState.Locked(reason = reason, origin = origin, host = origin?.let { KeyringOriginPolicy.hostOf(it) }))
    }

    private fun lastOrigin(): String? = session?.origin ?: signInOrigin

    private fun locked(
        reason: String,
        origin: String,
        allowRetry: Boolean = true,
        requiresDeviceAuth: Boolean = false,
    ) = KeyringUiState.Locked(
        reason = reason,
        origin = origin,
        host = KeyringOriginPolicy.hostOf(origin),
        allowRetry = allowRetry,
        requiresDeviceAuth = requiresDeviceAuth,
    )

    /** [cleanup] runs only if [block] gave no event: what it made is then nobody's. */
    private fun work(ep: Long, cleanup: () -> Unit = {}, block: suspend () -> Event) {
        val delivered = AtomicBoolean()
        val job = scope.launch(workDispatcher) {
            val event = try {
                block()
            } catch (x: Exception) {
                if (x is CancellationException) throw x
                Event.Failed(ep, KeyringUiState.Locked(reason = x.message ?: "Unexpected keyring error."), cleanup)
            }
            delivered.set(true)
            post(event)
        }
        job.invokeOnCompletion { cause -> if (cause != null && !delivered.get()) post(Event.Dropped(ep, cleanup)) }
    }

    private fun dispose(e: Event) {
        when (e) {
            is Event.Started -> e.flow.wipe()
            is Event.Callback -> e.accepted.complete(false)
            is Event.Handoff -> {
                e.subkey.fill(0)
                app.oweSignOut(e.session)
            }
            is Event.SignInVerified -> {
                e.sealed?.record?.fill(0)
                vault.discard(e.ownerId)
                app.oweSignOut(e.session)
            }
            is Event.Opened -> (e.result as? SubkeyOpenResult.Loaded)?.subkey?.fill(0)
            is Event.Failed -> e.cleanup()
            is Event.Dropped -> e.cleanup()
            else -> Unit
        }
    }

    private fun KeyringUiState.inProgress(): Boolean = this == KeyringUiState.Starting ||
        this == KeyringUiState.Exchanging ||
        this == KeyringUiState.Unlocking ||
        this is KeyringUiState.AwaitingBrowser ||
        this is KeyringUiState.BrowserPicker

    private class Picker(val url: String, val launcher: BrowserLauncher)

    private sealed class Event {
        data object Init : Event()
        class Begin(val request: SignInRequest, val origin: String, val advert: KeyringAdvert?, val refetch: Boolean) : Event()
        class Unsupported(val origin: String) : Event()
        class Started(val epoch: Long, val flow: PendingNativeFlow, val url: String, val request: SignInRequest) : Event()
        class Pick(val browser: AllowedBrowser, val launcher: BrowserLauncher) : Event()
        data object HostResumed : Event()
        class Callback(val rawUri: String, val accepted: CompletableDeferred<Boolean>) : Event()
        class Handoff(
            val epoch: Long,
            val session: HostedSession,
            val scope: KeyringSubkeyScope,
            val subkey: ByteArray,
            val fresh: Boolean,
        ) : Event()
        class SignInVerified(
            val epoch: Long,
            val session: HostedSession,
            val outcome: VerifyOutcome,
            val ownerId: String,
            val sealed: SealedSubkey?,
            val sealError: Exception?,
            val fresh: Boolean,
            val fence: WriteFence,
        ) : Event()
        data object Unlock : Event()
        class Opened(val epoch: Long, val session: HostedSession, val result: SubkeyOpenResult) : Event()
        class UnlockVerified(val epoch: Long, val outcome: VerifyOutcome, val fence: WriteFence) : Event()
        class Failed(val epoch: Long, val locked: KeyringUiState, val cleanup: () -> Unit = {}) : Event()
        class Rejected(val identity: SessionIdentity, val errorCode: String?, val order: Long) : Event()
        class Succeeded(val identity: SessionIdentity, val order: Long) : Event()
        class Checked(val identity: SessionIdentity, val order: Long, val check: SessionCheck, val last: Boolean) : Event()
        data object CheckAccess : Event()
        class Confirm(val done: CompletableDeferred<Unit>) : Event()
        data object CheckTime : Event()
        data object Refresh : Event()
        class Profile(val identity: SessionIdentity, val profile: KeyringProfile) : Event()
        data object SignOut : Event()
        class Adopt(val session: HostedSession) : Event()
        class Policy(val apply: () -> Unit) : Event()
        data object Reset : Event()
        class Dropped(val epoch: Long, val cleanup: () -> Unit) : Event()
    }

    companion object {
        const val LEGACY_KEY_ERROR_CODE = "legacy_key"
        const val UNSUPPORTED_SERVER = "This build can't use keyring sign-in with this server."
        const val LEGACY_KEY_LOCKED_REASON =
            "This account uses a legacy encryption identity that cannot be unlocked with the suite keyring."
        const val PAUSED_REFUSED = "Your session ended. Sign in again with the same account. Your notes and drafts are still on this device."
        const val PAUSED_OUTAGE = "The server has to confirm this device after a restart, and at least once every 24 hours. Your notes and drafts are still on this device and open as soon as it does."
        const val ANOTHER_ACCOUNT = "This phone still holds the notes of another account. Sign in with that account, or sign out first."
        const val WIPE_UNFINISHED = "Some data of a signed-out account could not be deleted yet. The app will finish this later, before the next sign-in."
        const val WIPES_UNREADABLE = "The list of signed-out accounts on this device is damaged, so the app can't delete their data or sign in. " +
            "Clear this app's storage in Android's settings, then sign in again. Notes on the server are safe. Drafts on this device that were not sent are lost."
        const val SIGN_OUT_FAILED = "Could not start signing out. Nothing was deleted. Try again."
        const val SIGN_OUT_NOT_SAVED = "You're still signed in: the phone couldn't save the sign-out. Free up storage."

        /** How long access survives without any success from the server. */
        const val ACCESS_GRACE_MS = 24 * 60 * 60 * 1000L

        /** The server is asked again once its last success is older than this: a removed phone must hear of it. */
        const val CONFIRM_EVERY_MS = 15 * 60 * 1000L
        private const val STORE_SUCCESS_EVERY_MS = 5 * 60 * 1000L
        private const val PROBE_RETRY_MS = 30_000L
        private const val PROBE_ATTEMPTS = 6

        /**
         * Codes that refuse the session itself. Any other 401/403 only asks [KeyringServer.checkSession]:
         * routes meant for browser sessions answer a healthy device "unauthenticated" too.
         */
        private val REFUSAL_CODES = setOf("session_expired", "device_expired", "session_revoked", "device_revoked")
        private val NOT_A_REFUSAL = setOf("reauthentication_required", "legacy_key", "step_up_required")
    }
}

/** Numbers requests as they start, so an old answer never overrules a newer one. */
object RequestOrder {
    private val last = AtomicLong()
    fun next(): Long = last.incrementAndGet()
}
