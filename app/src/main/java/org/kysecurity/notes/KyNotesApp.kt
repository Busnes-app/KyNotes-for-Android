package org.kysecurity.notes

import android.app.Application
import kotlinx.coroutines.sync.Mutex
import org.kysecurity.notes.core.AuthApi
import org.kysecurity.notes.core.NotesClient
import org.kysecurity.notes.storage.EncryptedNoteCache
import org.kysecurity.notes.storage.IdentityVault
import org.kysecurity.notes.storage.PreferencesStore
import org.kysecurity.notes.storage.SessionStore
import org.kysecurity.notes.storage.TrustStore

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
    val workspaceMutex = Mutex()

    override fun onCreate() {
        super.onCreate()
        sessionStore = SessionStore(this)
        identityVault = IdentityVault(this)
        noteCache = EncryptedNoteCache(this)
        trustStore = TrustStore(this)
        preferencesStore = PreferencesStore(this)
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
}
