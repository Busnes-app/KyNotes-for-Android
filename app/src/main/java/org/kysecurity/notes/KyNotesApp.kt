package org.kysecurity.notes

import android.app.Application
import android.os.SystemClock
import androidx.activity.ComponentActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.launch
import org.kysecurity.notes.core.AccountWiper
import org.kysecurity.notes.core.AuthApi
import org.kysecurity.notes.core.AuthenticatedRejection
import org.kysecurity.notes.core.DemoNotes
import org.kysecurity.notes.core.DraftStore
import org.kysecurity.notes.core.IdentityKeyPair
import org.kysecurity.notes.core.NotesClient
import org.kysecurity.notes.core.OwedSignOut
import org.kysecurity.notes.core.OwedSignOutFile
import org.kysecurity.notes.core.OwedSignOuts
import org.kysecurity.notes.core.SignOutTraces
import org.kysecurity.notes.core.signOutSettler
import org.kysecurity.notes.core.WipeTarget
import org.kysecurity.notes.core.WorkspaceCoordinator
import org.kysecurity.notes.core.keyring.AppLinkPreflightResult
import org.kysecurity.notes.core.keyring.KeyringOriginPolicy
import org.kysecurity.notes.core.keyring.KeyringSubkeyScope
import org.kysecurity.notes.core.keyring.KeyringUiState
import org.kysecurity.notes.core.keyring.lifecycle.HostedAppPort
import org.kysecurity.notes.core.keyring.lifecycle.HostedSession
import org.kysecurity.notes.core.keyring.lifecycle.KeyringLifecycle
import org.kysecurity.notes.core.keyring.lifecycle.KeyringProfile
import org.kysecurity.notes.core.keyring.lifecycle.PublishedEngine
import org.kysecurity.notes.core.keyring.lifecycle.SessionIdentity
import org.kysecurity.notes.core.keyring.lifecycle.SubkeyVault
import org.kysecurity.notes.core.keyring.lifecycle.VerifyOutcome
import org.kysecurity.notes.core.keyring.lifecycle.WriteFence
import org.kysecurity.notes.keyring.AndroidAppLinkPreflight
import org.kysecurity.notes.keyring.AuthApiKeyringServer
import org.kysecurity.notes.keyring.DeviceLockAuthenticator
import org.kysecurity.notes.keyring.GatedEngineCache
import org.kysecurity.notes.keyring.KeyringClassifier
import org.kysecurity.notes.keyring.NotesKeyringCrypto
import org.kysecurity.notes.keyring.phoneTime
import org.kysecurity.notes.keyring.restorableFor
import org.kysecurity.notes.keyring.toHostedSession
import org.kysecurity.notes.keyring.toStoredAccount
import org.kysecurity.notes.storage.AuthMode
import org.kysecurity.notes.storage.EncryptedNoteCache
import org.kysecurity.notes.storage.HeldIdentity
import org.kysecurity.notes.storage.IdentityVault
import org.kysecurity.notes.storage.KeyringIdentityCache
import org.kysecurity.notes.storage.KeyringSubkeyStore
import org.kysecurity.notes.storage.KeystoreCipher
import org.kysecurity.notes.storage.PreferencesStore
import org.kysecurity.notes.storage.SessionStore
import org.kysecurity.notes.storage.StoredAccount
import org.kysecurity.notes.storage.TrustStore
import org.kysecurity.notes.storage.neverOpens
import java.io.File
import java.lang.ref.WeakReference

/** Published in-memory hosted PQ identity; zeroed automatically when [PublishedEngine] unpublishes. */
class HostedIdentity(
    val key: String,
    private val held: HeldIdentity,
) : AutoCloseable {
    fun copyHeld(): HeldIdentity = HeldIdentity(
        userId = held.userId,
        deviceId = held.deviceId,
        orgId = held.orgId,
        keyPair = IdentityKeyPair(
            privateKey = held.keyPair.privateKey.copyOf(),
            publicKey = held.keyPair.publicKey.copyOf(),
        ),
    )

    override fun close() {
        held.close()
    }
}

class KyNotesApp : Application() {
    lateinit var sessionStore: SessionStore
        private set
    lateinit var identityVault: IdentityVault
        private set
    lateinit var keyringIdentityCache: KeyringIdentityCache
        private set
    lateinit var noteCache: EncryptedNoteCache
        private set
    lateinit var trustStore: TrustStore
        private set
    lateinit var preferencesStore: PreferencesStore
        private set
    lateinit var authApi: AuthApi
        private set
    lateinit var signInController: SignInController
        private set
    lateinit var notesClient: NotesClient
        private set
    lateinit var workspaceCoordinator: WorkspaceCoordinator
        private set
    private lateinit var wiper: AccountWiper
    @Volatile
    lateinit var keyring: KeyringLifecycle
        private set

    @Volatile
    private var activeActivityRef: WeakReference<ComponentActivity> = WeakReference(null)
    private val stagedLock = Any()
    private var stagedHostedIdentity: Pair<SessionIdentity, HeldIdentity>? = null
    private val hosted = PublishedEngine<HostedIdentity> { it.close() }
    private val ordinary = GatedEngineCache<Unit> {}

    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    lateinit var owedSignOuts: OwedSignOuts
        private set
    lateinit var drafts: DraftStore
        private set
    private lateinit var subkeyVault: SubkeyVault

    private val _starts = MutableStateFlow(0)
    /** Goes up when [keyring] and [signInController] are replaced: a screen must then take them anew. */
    val starts: StateFlow<Int> = _starts.asStateFlow()

    override fun onCreate() {
        super.onCreate()
        sessionStore = SessionStore(this)
        identityVault = IdentityVault(this)
        keyringIdentityCache = KeyringIdentityCache(this)
        noteCache = EncryptedNoteCache(this)
        trustStore = TrustStore(this)
        preferencesStore = PreferencesStore(this)
        workspaceCoordinator = WorkspaceCoordinator()
        drafts = DraftStore(workspaceCoordinator, noteCache::saveDrafts) { block -> appScope.launch { block() } }
        wiper = AccountWiper(
            journal = File(noBackupFilesDir, "pending_wipes.json"),
            touched = listOf(filesDir, noteCache.dir, noBackupFilesDir, keyringIdentityCache.dir),
            erase = ::erase,
        )
        authApi = DeviceTls.authApi()
        notesClient = NotesClient(authApi)
        val owedCipher = KeystoreCipher("org.kysecurity.notes.owed_sign_outs.v1")
        val owedFile = OwedSignOutFile(File(noBackupFilesDir, "owed_sign_outs.sealed"), owedCipher::seal, owedCipher::open, ::neverOpens)
        val stored = sessionStore.load()
        val atStart = signOutTraces(stored)
        owedSignOuts = OwedSignOuts(
            load = owedFile::load,
            save = owedFile::save,
            send = { authApi.revokeOwnDevice(it.origin, it.deviceId, it.deviceSecret, it.pin) },
            scope = appScope,
            dispatcher = Dispatchers.IO,
            now = { phoneTime(this) },
            wentThrough = signOutSettler(atStart) { signOutTraces(sessionStore.load()) },
        )
        // Local on purpose: only the lifecycle may reach the subkey vault.
        val vault = KeyringSubkeyStore(
            context = this,
            requireDeviceLockProvider = { preferencesStore.requireDeviceLockForKeyring() },
            authenticateCipher = { cipher, aad, input ->
                val activity = activeActivityRef.get() ?: return@KeyringSubkeyStore null
                DeviceLockAuthenticator.authenticateAndDoFinal(
                    activity = activity,
                    title = getString(R.string.keyring_device_lock_prompt_title),
                    subtitle = getString(R.string.keyring_device_lock_prompt_subtitle),
                    cipher = cipher,
                    aad = aad,
                    input = input,
                )
            },
        )
        // A sign-out cut short by a crash finishes in the lifecycle's start; its session never comes back.
        // It opens without asking the server first: up to 24 hours offline are allowed, but only in the boot
        // that confirmed it. A refusal is kept by the first of four steps that works: saved with the session,
        // the session deleted, a note that pauses it, or its key deleted (SessionStore.shut). If the phone
        // takes none of them, they are tried again on every check and return, and those 24 hours still end it.
        subkeyVault = vault
        startWith(stored)
        owedSignOuts.retry()
        appScope.launch { starts.collectLatest { signInController.account.collect { keepAccessChecks() } } }
    }

    /** Has [AccessCheckJob] wait while it is needed, and forgets it otherwise. */
    fun keepAccessChecks() = AccessCheckJob.keep(this) {
        needsAccessChecks(signInController.account.value, unreadable = { sessionStore.unreadable }, recorded = { wiper.recorded })
    }

    /** The demo is a new start: why an earlier account is gone has been read by then. */
    fun enterDemo() {
        signInController.enterDemo()
        if (signInController.account.value?.authMode == AuthMode.DEMO) preferencesStore.setRemovedNotice(false)
    }

    /** Whether the account on this phone is shown on a confirmation older than 15 minutes. */
    fun isAccessCheckDue(): Boolean = keyring.isCheckDue() || signInController.isRemovalCheckDue()

    /** Asks the server whether this phone still has access, and returns once the answer was acted on. The caller sets a limit. */
    suspend fun confirmAccess() {
        keyring.confirmAccess()
        signInController.checkRemoval()
        signInController.awaitRemovalCheck()
    }

    /** [stored] is what [SessionStore.load] just returned: null with a saved session there means it couldn't be opened. */
    private fun startWith(stored: StoredAccount?) {
        val saved = stored?.takeUnless { wiper.covers(it.origin, it.userId, it.deviceId) }
        install(
            subkeyVault,
            saved?.restorableFor(BuildConfig.IS_STAGING),
            unreadable = stored == null && sessionStore.exists && !removesEverything(),
        )
    }

    private fun removesEverything() = wiper.recorded?.contains(WipeTarget.EVERYTHING) == true

    private fun signOutTraces(session: StoredAccount?) = SignOutTraces(
        wipes = wiper.recorded,
        signedIn = session?.let { it.origin to it.deviceId },
        sessionUnread = session == null && sessionStore.exists,
    )

    private fun owed(account: StoredAccount) =
        OwedSignOut(account.origin, account.pin, account.deviceId, account.deviceSecret)

    private fun recordSignOut(account: StoredAccount) = owedSignOuts.signOut(owed(account)) { recordWipe(account) }

    private fun recordWipe(account: StoredAccount) =
        wiper.record(WipeTarget(account.origin, account.userId, account.deviceId, account.hostedKeyring))

    /** Deletes everything stored for one account and nothing of any other. False if something is left. */
    private fun erase(target: WipeTarget): Boolean {
        if (target == WipeTarget.EVERYTHING) {
            workspaceCoordinator.invalidate()
            return listOf(sessionStore.clear(), noteCache.clearAll(), keyringIdentityCache.clearAll(), identityVault.clearAll()).all { it }
        }
        workspaceCoordinator.invalidateForWipe(target.origin to target.userId)
        drafts.forget(target.origin, target.userId)
        return listOf(
            sessionStore.clearFor(target),
            noteCache.clear(target.origin, target.userId),
            keyringIdentityCache.clear(target.origin, target.userId),
            identityVault.clearFor(target.userId),
        ).all { it }
    }

    private fun install(
        vault: SubkeyVault,
        restored: StoredAccount?,
        port: HostedAppPort = hostedPort,
        callbackHosts: Set<String> = setOfNotNull(KeyringOriginPolicy.callbackHost(BuildConfig.IS_STAGING)),
        allowLoopbackHttp: Boolean = false,
        unreadable: Boolean = false,
    ) {
        keyring = KeyringLifecycle(
            server = AuthApiKeyringServer(
                api = { authApi },
                existingProfile = { origin, token ->
                    val current = signInController.account.value
                    if (current != null &&
                        current.hostedKeyring &&
                        KeyringOriginPolicy.normalizeOrigin(current.origin) == KeyringOriginPolicy.normalizeOrigin(origin) &&
                        current.toHostedSession().token == token
                    ) {
                        KeyringProfile(
                            id = current.userId,
                            username = current.username,
                            displayName = "",
                            role = current.role,
                            orgId = current.orgId,
                            keyringState = current.keyringState.ifBlank { null },
                        )
                    } else {
                        null
                    }
                },
            ),
            vault = vault,
            app = port,
            restored = restored?.takeIf { it.hostedKeyring }?.toHostedSession(),
            scope = appScope,
            actorDispatcher = Dispatchers.IO.limitedParallelism(1),
            workDispatcher = Dispatchers.IO,
            callbackHosts = callbackHosts,
            stagingEnabled = BuildConfig.IS_STAGING,
            allowLoopbackHttp = allowLoopbackHttp,
            clock = { phoneTime(this) },
        )
        signInController = SignInController(
            authApi = authApi,
            loadSession = { restored },
            startedUnreadable = unreadable,
            saveSession = {
                sessionStore.save(it)
                preferencesStore.setRemovedNotice(false)
            },
            clearSession = {
                ordinary.clear()
                sessionStore.clear()
            },
            saveIdentity = { identityVault.save(it) },
            clearIdentity = { identityVault.clear() },
            recordSignOut = { account ->
                recordSignOut(account)
                workspaceCoordinator.invalidate() // a sync under way sends nothing more
                ordinary.clear()
            },
            recordRemoval = { account ->
                recordWipe(account)
                preferencesStore.setRemovedNotice(true)
                workspaceCoordinator.invalidate()
                ordinary.clear()
            },
            oweSignOut = { owedSignOuts.add(owed(it)) },
            // Only the lifecycle may delete the cached subkey: if that is what is left, ask it to.
            finishWipes = { wiper.finish { false }.also { if (!it) keyring.checkAccess() } },
            wipesUnreadable = { wiper.unreadable },
            // One whose removal is recorded already only waits for that.
            savedUnreadable = { sessionStore.unreadable && !removesEverything() },
            savedLostForGood = { sessionStore.lostForGood },
            recordRemoveAll = { wiper.record(WipeTarget.EVERYTHING) },
            reopen = {
                startWith(sessionStore.load())
                _starts.value++
            },
            hosted = keyringOwner,
            isHostedKeyringOrigin = { origin ->
                KeyringOriginPolicy.isPinnedHostedOrigin(origin, BuildConfig.IS_STAGING)
            },
            advertisesKeyring = KeyringClassifier(
                fetchSsoConfig = { origin, pin -> authApi.ssoConfig(origin, pin) },
                memory = preferencesStore.keyringOrigins,
                stagingEnabled = BuildConfig.IS_STAGING,
            )::classify,
            isAppLinkVerified = { origin ->
                val host = KeyringOriginPolicy.hostOf(origin)
                host != null && AndroidAppLinkPreflight.check(this, host) is AppLinkPreflightResult.Verified
            },
            elapsedMs = SystemClock::elapsedRealtime,
        )
        // Last: from here on the lifecycle calls into the port, which uses signInController.
        keyring.start()
    }

    private val keyringOwner = object : HostedSessionOwner {
        override fun onRejection(rejection: AuthenticatedRejection) = keyring.onRejection(
            origin = rejection.origin,
            token = rejection.credentialToken,
            errorCode = rejection.errorCode,
            order = rejection.order,
        )

        override fun onSuccess(origin: String, credentialToken: String, order: Long) =
            keyring.onSuccess(origin, credentialToken, order)

        override fun signOut() = keyring.signOut()

        override fun adopt(account: StoredAccount) {
            ordinary.closeForKeyring(
                markKeyring = { preferencesStore.keyringOrigins.remember(account.origin) },
                // Closed, not wiped: the server's settings alone never delete notes, drafts or keys.
                stop = { workspaceCoordinator.invalidate() },
            )
            keyring.adoptSession(account.toHostedSession())
        }
    }

    private val hostedPort = object : HostedAppPort {
        override fun persistSession(session: HostedSession) {
            preferencesStore.keyringOrigins.remember(session.origin)
            val stored = session.toStoredAccount()
            sessionStore.save(stored)
            // Bookkeeping alone must not make the open screens reload.
            val shown = signInController.account.value
                ?.copy(keyringPaused = stored.keyringPaused, keyringVerified = stored.keyringVerified)
            if (shown != stored) signInController.publishHostedAccount(stored)
        }

        override fun saveSignIn(session: HostedSession, save: () -> Unit) {
            signInController.saveHostedSignIn(session, save)
            preferencesStore.setRemovedNotice(false)
        }

        private fun accountOf(session: HostedSession): StoredAccount? = signInController.account.value
            ?.takeIf { it.hostedKeyring && it.toHostedSession().identity == session.identity }

        // The saved session is this one: only the lifecycle writes hosted sessions, and it is published.
        override fun dropSavedSession(session: HostedSession): Boolean =
            accountOf(session) != null && sessionStore.shut()

        override fun clearSession(session: HostedSession) {
            clearStagedHostedIdentity()
            if (accountOf(session) != null) signInController.publishHostedAccount(null)
        }

        override suspend fun verify(
            session: HostedSession,
            scope: KeyringSubkeyScope,
            subkey: ByteArray,
            fence: WriteFence,
        ): VerifyOutcome = NotesKeyringCrypto.verify(
            api = authApi,
            session = session,
            scope = scope,
            subkey = subkey,
            fence = fence,
            loadCachedRecord = { origin, userId -> keyringIdentityCache.load(origin, userId) },
            saveCachedRecord = { origin, userId, record -> keyringIdentityCache.save(origin, userId, record) },
            onVerifiedIdentity = { held -> setStagedHostedIdentity(session.identity to held) },
        )

        override fun prepare(session: HostedSession) {
            val staged = takeStagedHostedIdentity()
            if (staged == null || staged.first != session.identity) {
                staged?.second?.close()
                error("Hosted identity was not verified before prepare.")
            }
            val account = session.toStoredAccount()
            hosted.prepare(HostedIdentity(accountIdentityKey(account), staged.second))
        }

        override fun publish() {
            hosted.publish()
        }

        override fun unpublish() {
            clearStagedHostedIdentity()
            hosted.unpublish()
            workspaceCoordinator.invalidate()
        }

        override fun oweSignOut(session: HostedSession) = owedSignOuts.add(owed(session.toStoredAccount()))

        override fun recordSignOut(session: HostedSession) = recordSignOut(accountOf(session) ?: session.toStoredAccount())

        override fun recordWipe(session: HostedSession) {
            recordWipe(accountOf(session) ?: session.toStoredAccount())
            preferencesStore.setRemovedNotice(true)
        }

        override fun finishWipes(eraseSubkey: () -> Boolean): Boolean = wiper.finish(eraseSubkey)

        override fun wipesUnreadable(): Boolean = wiper.unreadable
    }

    private fun setStagedHostedIdentity(next: Pair<SessionIdentity, HeldIdentity>) {
        val prev = synchronized(stagedLock) {
            val old = stagedHostedIdentity
            stagedHostedIdentity = next
            old
        }
        prev?.second?.close()
    }

    private fun takeStagedHostedIdentity(): Pair<SessionIdentity, HeldIdentity>? =
        synchronized(stagedLock) {
            val cur = stagedHostedIdentity
            stagedHostedIdentity = null
            cur
        }

    private fun clearStagedHostedIdentity() {
        takeStagedHostedIdentity()?.second?.close()
    }

    private fun accountIdentityKey(account: StoredAccount): String =
        "${KeyringOriginPolicy.normalizeOrigin(account.origin)}\n${account.userId}\n${account.deviceId}\n${account.deviceSecret.hashCode()}"

    private fun ordinaryIdentityAllowed(account: StoredAccount): Boolean =
        account.keyringClassified && !preferencesStore.keyringOrigins.isKeyring(account.origin)

    /**
     * Loads a defensive copy of the active [HeldIdentity] for [account]:
     * - Hosted keyring accounts read ONLY from [PublishedEngine] (non-null strictly while `Ready`);
     *   the unwrapped PQ private key never touches `IdentityVault` on disk.
     * - Ordinary (self-hosted) accounts read from `IdentityVault` only once classified non-keyring.
     */
    fun loadIdentityFor(account: StoredAccount): HeldIdentity? {
        if (account.authMode == AuthMode.DEMO || account.userId.isBlank()) return null
        if (account.hostedKeyring) {
            val key = accountIdentityKey(account)
            return hosted.withLive { h -> if (h.key == key) h.copyHeld() else null }
        }
        if (!ordinaryIdentityAllowed(account)) {
            signInController.validateRestoredSession()
            return null
        }
        ordinary.getOrBuild(accountIdentityKey(account), { ordinaryIdentityAllowed(account) }) {}
        return identityVault.load(account.userId)
    }

    internal fun hasPublishedHostedIdentityForTest(): Boolean = hosted.current() != null

    internal data class TestHarnessBackup(
        val authApi: AuthApi,
        val notesClient: NotesClient,
        val keyring: KeyringLifecycle,
        val signInController: SignInController,
    )

    internal fun installTestHarness(
        testAuthApi: AuthApi,
        testVault: SubkeyVault,
        restored: StoredAccount?,
        testPort: HostedAppPort = hostedPort,
        testCallbackHosts: Set<String>? = null,
        allowLoopbackHttp: Boolean = true,
    ): TestHarnessBackup {
        val backup = TestHarnessBackup(authApi, notesClient, keyring, signInController)
        clearStagedHostedIdentity()
        hosted.unpublish()
        ordinary.clear()
        authApi = testAuthApi
        notesClient = NotesClient(testAuthApi)
        val unreadable = restored == null && sessionStore.unreadable && !removesEverything()
        if (testCallbackHosts == null) {
            install(testVault, restored, testPort, allowLoopbackHttp = allowLoopbackHttp, unreadable = unreadable)
        } else {
            install(testVault, restored, testPort, testCallbackHosts, allowLoopbackHttp, unreadable)
        }
        return backup
    }

    internal fun restoreTestHarness(backup: TestHarnessBackup) {
        clearStagedHostedIdentity()
        hosted.unpublish()
        ordinary.clear()
        authApi = backup.authApi
        notesClient = backup.notesClient
        keyring = backup.keyring
        signInController = backup.signInController
    }

    fun setActiveActivity(activity: ComponentActivity?) {
        activeActivityRef = WeakReference(activity)
    }

    fun clearActiveActivity(activity: ComponentActivity) {
        if (activeActivityRef.get() === activity) {
            activeActivityRef = WeakReference(null)
        }
    }

    /**
     * D1 opt-in toggle. Refuses when the device has no screen lock or when a hosted keyring
     * account is locked (preventing an unauthenticated policy downgrade from the lock screen).
     * The lifecycle stores the new policy and wipes the old cache, so the next unlock wraps the
     * subkey under the new policy.
     */
    fun setRequireDeviceLockForKeyring(required: Boolean): Boolean {
        if (signInController.account.value?.hostedKeyring == true && keyring.state.value !is KeyringUiState.Ready) {
            return false
        }
        if (required && !DeviceLockAuthenticator.canAuthenticate(this)) return false
        if (preferencesStore.requireDeviceLockForKeyring() == required) return true
        keyring.changeDeviceLockPolicy { preferencesStore.setRequireDeviceLockForKeyring(required) }
        return true
    }

    fun clearDemoDrafts() = drafts.forget(DemoNotes.DEMO_ORIGIN, "")
}
