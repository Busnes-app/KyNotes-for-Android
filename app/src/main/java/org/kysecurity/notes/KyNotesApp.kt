package org.kysecurity.notes

import android.app.Application
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import org.kysecurity.notes.core.AuthApi
import org.kysecurity.notes.core.DraftKey
import org.kysecurity.notes.core.NotesClient
import org.kysecurity.notes.core.PageDraft
import org.kysecurity.notes.core.PageDrafts
import org.kysecurity.notes.core.WorkspaceCoordinator
import org.kysecurity.notes.storage.EncryptedNoteCache
import org.kysecurity.notes.storage.IdentityVault
import org.kysecurity.notes.storage.PreferencesStore
import org.kysecurity.notes.storage.SessionStore
import org.kysecurity.notes.storage.TrustStore

data class ScopedDrafts(
    val scope: Pair<String, String>? = null,
    val drafts: Map<DraftKey, PageDraft> = emptyMap(),
)

class KyNotesApp : Application() {
    lateinit var sessionStore: SessionStore
        private set
    lateinit var identityVault: IdentityVault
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

    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val _scopedDrafts = MutableStateFlow(ScopedDrafts())
    val scopedDrafts: StateFlow<ScopedDrafts> = _scopedDrafts.asStateFlow()
    private val _draftPersistenceError = MutableStateFlow<String?>(null)
    val draftPersistenceError: StateFlow<String?> = _draftPersistenceError.asStateFlow()

    override fun onCreate() {
        super.onCreate()
        sessionStore = SessionStore(this)
        identityVault = IdentityVault(this)
        noteCache = EncryptedNoteCache(this)
        trustStore = TrustStore(this)
        preferencesStore = PreferencesStore(this)
        workspaceCoordinator = WorkspaceCoordinator(
            clearCache = { noteCache.clearSnapshots() },
            clearDrafts = { noteCache.clearDrafts() },
            cleanupScope = appScope,
        )
        authApi = DeviceTls.authApi()
        notesClient = NotesClient(authApi)
        signInController = SignInController(
            authApi = authApi,
            loadSession = { sessionStore.load() },
            saveSession = { sessionStore.save(it) },
            clearSession = { sessionStore.clear() },
            saveIdentity = { identityVault.save(it) },
            clearIdentity = { identityVault.clear() },
        )
    }

    fun restorePersistedDrafts(origin: String, userId: String, persisted: Map<DraftKey, PageDraft>) {
        if (persisted.isEmpty()) return
        val scope = origin to userId
        _scopedDrafts.update { current ->
            val inMemory = if (current.scope == scope) current.drafts else emptyMap()
            ScopedDrafts(scope, PageDrafts.mergePreservingExisting(inMemory, persisted))
        }
    }

    fun updateDraft(origin: String, userId: String, epoch: Long, key: DraftKey, draft: PageDraft) {
        val scope = origin to userId
        _scopedDrafts.update { current ->
            val base = if (current.scope == scope) current.drafts else emptyMap()
            ScopedDrafts(scope, base + (key to draft))
        }
        persistDraftsAsync(origin, userId, epoch)
    }

    fun afterDraftSaved(
        origin: String,
        userId: String,
        epoch: Long,
        key: DraftKey,
        submitted: PageDraft?,
        savedVersion: Long?,
    ) {
        val scope = origin to userId
        _scopedDrafts.update { current ->
            if (current.scope != scope) current
            else ScopedDrafts(scope, PageDrafts.afterSave(current.drafts, key, submitted, savedVersion))
        }
        persistDraftsAsync(origin, userId, epoch)
    }

    fun afterDraftDeleted(origin: String, userId: String, epoch: Long, key: DraftKey) {
        val scope = origin to userId
        _scopedDrafts.update { current ->
            if (current.scope != scope) current
            else ScopedDrafts(scope, PageDrafts.afterDelete(current.drafts, key))
        }
        persistDraftsAsync(origin, userId, epoch)
    }

    fun afterDraftsFlushed(
        origin: String,
        userId: String,
        epoch: Long,
        flushedVersions: Map<DraftKey, Long>,
    ) {
        if (flushedVersions.isEmpty()) return
        val scope = origin to userId
        _scopedDrafts.update { current ->
            if (current.scope != scope) current
            else ScopedDrafts(scope, PageDrafts.afterFlushed(current.drafts, flushedVersions))
        }
        persistDraftsAsync(origin, userId, epoch)
    }

    fun clearDraftsOnSignOut() {
        _scopedDrafts.value = ScopedDrafts()
        _draftPersistenceError.value = null
    }

    private fun persistDraftsAsync(origin: String, userId: String, epoch: Long) {
        if (origin == org.kysecurity.notes.core.DemoNotes.DEMO_ORIGIN) return
        val scope = origin to userId
        appScope.launch {
            try {
                workspaceCoordinator.runDraft(epoch) { isStillCurrent ->
                    if (isStillCurrent()) {
                        val snapshot = _scopedDrafts.value
                        val toSave = if (snapshot.scope == scope) snapshot.drafts else emptyMap()
                        noteCache.saveDrafts(origin, userId, toSave)
                        _draftPersistenceError.value = null
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                if (workspaceCoordinator.isCurrent(epoch)) {
                    _draftPersistenceError.value = "Draft kept in memory; could not save locally"
                }
            }
        }
    }
}
