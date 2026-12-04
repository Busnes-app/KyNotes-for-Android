package org.kysecurity.notes

import android.app.Application
import org.kysecurity.notes.core.AuthApi
import org.kysecurity.notes.storage.IdentityVault
import org.kysecurity.notes.storage.PreferencesStore
import org.kysecurity.notes.storage.SessionStore

class KyNotesApp : Application() {
    lateinit var sessionStore: SessionStore
        private set
    lateinit var identityVault: IdentityVault
        private set
    lateinit var preferencesStore: PreferencesStore
        private set
    lateinit var authApi: AuthApi
        private set
    lateinit var signInController: SignInController
        private set

    override fun onCreate() {
        super.onCreate()
        sessionStore = SessionStore(this)
        identityVault = IdentityVault(this)
        preferencesStore = PreferencesStore(this)
        authApi = DeviceTls.authApi()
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
