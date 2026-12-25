package org.kysecurity.notes.core.keyring.lifecycle

import org.kysecurity.notes.core.keyring.KeyringBinding
import org.kysecurity.notes.core.keyring.KeyringOriginPolicy
import org.kysecurity.notes.core.keyring.KeyringSubkeyScope
import org.kysecurity.notes.core.keyring.PendingNativeFlow

/** The phone couldn't save what the server has to be told, so the sign-out hasn't started. */
class SignOutNotSavedException : java.io.IOException("The sign-out could not be saved.")

/** What a server's public settings say about keyring sign-in. */
data class KeyringAdvert(
    val hostedMode: Boolean,
    val issuer: String,
    val clientId: String,
)

data class KeyringProfile(
    val id: String,
    val username: String,
    val displayName: String,
    val role: String,
    val orgId: String,
    val keyringState: String? = null,
)

/** The account a cached subkey belongs to. */
data class KeyringAccount(
    val issuer: String,
    val orgId: String,
    val subject: String,
    val clientId: String,
)

data class SessionIdentity(val origin: String, val token: String)

/** The phone's clocks, read together. */
data class PhoneTime(
    /** The wall clock, which the person can set. */
    val wallMs: Long,
    /** Since the phone started, asleep or not; nobody can set it. */
    val elapsedMs: Long,
    /** Which start of the phone [elapsedMs] counts from. */
    val boot: Int,
)

/** A hosted keyring session. Only [KeyringLifecycle] creates, persists or clears one. */
data class HostedSession(
    val origin: String,
    val pin: String?,
    val token: String,
    val profile: KeyringProfile,
    val deviceName: String,
    val paired: Boolean = false,
    val unverifiedBuild: Boolean = false,
    val account: KeyringAccount? = null,
    val keyringState: String = "",
    /** The server refused this session: locked, with everything kept, until a newer success. */
    val paused: Boolean = false,
    /** When the server last accepted this session; null if never or not known, which keeps it locked. */
    val verified: PhoneTime? = null,
) {
    val identity: SessionIdentity get() = SessionIdentity(KeyringOriginPolicy.normalizeOrigin(origin), token)

    /**
     * Whether signing in as [next] continues this session. Any other account has to wait until this one
     * signed out, or its data would stay here with nobody left to delete it. A session that was only
     * adopted knows at most its user; one that doesn't know its person at all renews for nobody.
     */
    fun isRenewedBy(next: HostedSession): Boolean =
        KeyringOriginPolicy.normalizeOrigin(origin) == KeyringOriginPolicy.normalizeOrigin(next.origin) &&
            if (account != null) account.subject.isNotBlank() && account == next.account
            else profile.id.isNotBlank() && profile.id == next.profile.id
}

data class NativeStart(val authorizeUrl: String, val state: String)

data class NativeExchange(
    val token: String,
    val userId: String,
    val orgId: String,
    val handoffExpected: Boolean,
    /** Null if the answer has none: then [KeyringServer.profile] is asked. */
    val profile: KeyringProfile? = null,
)

enum class SessionCheck { VALID, REVOKED, EXPIRED, UNAUTHENTICATED, TRANSIENT_ERROR }

class KeyringServerException(
    val statusCode: Int,
    message: String,
    val errorCode: String? = null,
) : Exception(message)

/** The app server's keyring routes. Calls run off the lifecycle; failures throw. */
interface KeyringServer {
    /** `null` when the server publishes no settings the policy can use. */
    suspend fun advert(origin: String, pin: String?): KeyringAdvert?
    suspend fun start(origin: String, keyringPk: String, codeChallenge: String, fresh: Boolean, pin: String?): NativeStart
    suspend fun exchange(origin: String, code: String, state: String, codeVerifier: String, keyringPk: String, pin: String?): NativeExchange
    suspend fun profile(origin: String, token: String, pin: String?): KeyringProfile

    /** `null` when the binding expired or was already claimed. */
    suspend fun claimBinding(origin: String, token: String, pin: String?): KeyringBinding?

    /**
     * [SessionCheck.REVOKED] only if two different endpoints both said so; an answer that is not
     * the server's own is [SessionCheck.TRANSIENT_ERROR]. Must not report its own 401/403 back to
     * [KeyringLifecycle.onRejection].
     */
    suspend fun checkSession(origin: String, token: String, pin: String?): SessionCheck
}

sealed class VerifyOutcome {
    data class Verified(val restoredSessions: Int) : VerifyOutcome()

    /** Spec D2: the server holds a pre-keyring identity. Never overwrite it. */
    data object LegacyKey : VerifyOutcome()

    /** The key server wants a fresh sign-in before the first identity write. */
    data object StepUp : VerifyOutcome()

    data class Failed(val message: String?) : VerifyOutcome()
}

/**
 * The app-specific half. [KeyringLifecycle] calls everything here from its own thread, except
 * [verify], which runs off it and may write only through [WriteFence.write], and [oweSignOut], which may run on any.
 */
interface HostedAppPort {
    fun persistSession(session: HostedSession)

    /**
     * Runs [save], which saves [session] as a new sign-in, while no noted wipe is left and none can be noted.
     * Throws without running it if one is unfinished: that wipe could later take what [save] saves. Throws too
     * unless the phone holds no account or one that [session] renews ([HostedSession.isRenewedBy]).
     */
    fun saveSignIn(session: HostedSession, save: () -> Unit)

    /**
     * Deletes the saved copy of [session] and nothing else or, if it won't go, makes it start
     * paused or unreadable for good. False if it could still open after a restart.
     */
    fun dropSavedSession(session: HostedSession): Boolean

    /** Drops [session] from the running app, if it is still the live one. Its files go in [finishWipes]. */
    fun clearSession(session: HostedSession)

    /**
     * Verifies, restores or provisions the app's E2EE identity from [subkey] in an isolated
     * context. Every local write goes through [fence]; the context is closed and its key
     * material zeroed when this returns or when [fence] closes, whichever comes first.
     */
    suspend fun verify(session: HostedSession, scope: KeyringSubkeyScope, subkey: ByteArray, fence: WriteFence): VerifyOutcome

    /**
     * Opens the app's stores and builds its published state, invisible to the app until the
     * lifecycle's state is Ready: every lookup checks that state. Throws on failure.
     */
    fun prepare(session: HostedSession)

    /** Publishes the prepared state and starts sync. Called only after the state is Ready. */
    fun publish()

    /** Closes the published state and stops sync; no write survives the return. */
    fun unpublish()

    /**
     * Tells the server that this sign-in, which was never saved, has ended, and keeps trying until it confirms. Keeps only
     * what that takes. Never throws and never waits for the server.
     */
    fun oweSignOut(session: HostedSession)

    /**
     * [recordWipe] for the person's own sign-out: first saves what the server has to be told, and tells
     * it once the wipe is recorded. Throws if either could not be saved; the phone is then still
     * signed in ([SignOutNotSavedException] if it was the first).
     */
    fun recordSignOut(session: HostedSession)

    /** Durably notes that [session]'s saved session, keys and stores must go. Throws if it could not. */
    fun recordWipe(session: HostedSession)

    /**
     * Runs every noted wipe, each limited to its own account, and forgets the finished ones.
     * [eraseSubkey] deletes the cached subkey. Returns false while any is unfinished.
     */
    fun finishWipes(eraseSubkey: () -> Boolean): Boolean

    /** The list of noted wipes is damaged for good, so [finishWipes] can never succeed. */
    fun wipesUnreadable(): Boolean = false
}

sealed class SubkeyLoadStart {
    data object Missing : SubkeyLoadStart()
    data object ScopeMismatch : SubkeyLoadStart()
    data object Invalidated : SubkeyLoadStart()

    /** The device is locked or the Keystore wants fresh authentication; the cache is intact. */
    data object AuthenticationRequired : SubkeyLoadStart()
    class Ready(val request: SubkeyOpenRequest) : SubkeyLoadStart()
}

sealed class SubkeyOpenResult {
    class Loaded(val scope: KeyringSubkeyScope, val subkey: ByteArray) : SubkeyOpenResult()
    data object AuthenticationRequired : SubkeyOpenResult()
    data object Invalidated : SubkeyOpenResult()
}

/** Decrypts a cached subkey; may show the device-lock prompt. Touches no files. */
fun interface SubkeyOpenRequest {
    suspend fun open(): SubkeyOpenResult
}

/** One save's own Keystore key. Sealing may show the device-lock prompt and touches no files. */
interface SubkeySealRequest {
    val ownerId: String

    /** Throws [org.kysecurity.notes.core.keyring.KeyringUserAuthRequiredException] if the prompt was declined. */
    suspend fun seal(subkey: ByteArray): SealedSubkey
}

class SealedSubkey(val ownerId: String, val scope: KeyringSubkeyScope, val record: ByteArray)

/**
 * Keystore-backed subkey cache. Only [KeyringLifecycle] calls it, always from its own thread;
 * the two request types do their slow part (the prompt) elsewhere without touching storage.
 */
interface SubkeyVault {
    /** Startup crash recovery: keeps the active save, deletes every other artifact. */
    fun reconcile()
    fun hasCachedSubkey(): Boolean
    fun beginLoad(account: KeyringAccount): SubkeyLoadStart
    fun beginSeal(scope: KeyringSubkeyScope): SubkeySealRequest

    /** Writes the save's own artifacts, then atomically points the cache at them. */
    fun commit(sealed: SealedSubkey)

    /** Deletes one uncommitted save's own artifacts; never the active cache. */
    fun discard(ownerId: String)

    /** Returns false if anything could not be deleted. */
    fun wipe(): Boolean

    fun savePendingFlow(flow: PendingNativeFlow)
    fun loadPendingFlow(nowMs: Long): PendingNativeFlow?
    fun clearPendingFlow()
}
