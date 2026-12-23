package org.kysecurity.notes

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeout
import org.kysecurity.notes.core.AuthApi
import org.kysecurity.notes.core.DeviceCredentialToken
import org.kysecurity.notes.core.keyring.KeyringSubkeyScope
import org.kysecurity.notes.core.keyring.KeyringUiState
import org.kysecurity.notes.core.keyring.lifecycle.HostedAppPort
import org.kysecurity.notes.core.keyring.lifecycle.HostedSession
import org.kysecurity.notes.core.keyring.lifecycle.KeyringAccount
import org.kysecurity.notes.core.keyring.lifecycle.KeyringLifecycle
import org.kysecurity.notes.core.keyring.lifecycle.KeyringProfile
import org.kysecurity.notes.core.keyring.lifecycle.SubkeyLoadStart
import org.kysecurity.notes.core.keyring.lifecycle.SubkeyOpenResult
import org.kysecurity.notes.core.keyring.lifecycle.SubkeyVault
import org.kysecurity.notes.core.keyring.lifecycle.VerifyOutcome
import org.kysecurity.notes.core.keyring.lifecycle.WriteFence
import org.kysecurity.notes.keyring.AuthApiKeyringServer
import org.kysecurity.notes.keyring.phoneTime
import org.kysecurity.notes.storage.KeyringSubkeyStore
import java.security.KeyStore

internal suspend fun SubkeyVault.saveForTest(scope: KeyringSubkeyScope, subkey: ByteArray) {
    val request = beginSeal(scope)
    try {
        commit(request.seal(subkey))
    } catch (e: Exception) {
        discard(request.ownerId)
        throw e
    }
}

internal suspend fun SubkeyVault.loadForTest(account: KeyringAccount): Any =
    when (val start = beginLoad(account)) {
        is SubkeyLoadStart.Ready -> start.request.open()
        else -> start
    }

internal fun KeyringSubkeyScope.account() = KeyringAccount(issuer, orgId, userId, clientId)

internal fun keyringArtifacts(context: Context): List<String> {
    val files = context.noBackupFilesDir.list().orEmpty().filter { it.startsWith("keyring-subkey") }
    val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    val aliases = ks.aliases().toList().filter { it.startsWith(KeyringSubkeyStore.SUBKEY_KEY_ALIAS) }
    return files + aliases
}

internal fun testPhoneTime() = phoneTime(ApplicationProvider.getApplicationContext())

internal fun hostedSession(
    origin: String,
    deviceId: String,
    deviceSecret: String,
    scope: KeyringSubkeyScope,
    userId: String = "usr-dev-1",
) = HostedSession(
    origin = origin,
    pin = null,
    token = DeviceCredentialToken.encode(deviceId, deviceSecret),
    profile = KeyringProfile(userId, "alice", "", "user", "org-dev-1", "ready"),
    deviceName = "Android",
    account = scope.account(),
    keyringState = "ready",
    verified = testPhoneTime(),
)

internal class RecordingPort(private val outcome: VerifyOutcome = VerifyOutcome.Verified(1)) : HostedAppPort {
    @Volatile var persisted: HostedSession? = null
    @Volatile var published: HostedSession? = null
    @Volatile var verifiedSubkey: ByteArray? = null
    @Volatile var wipedStores = 0

    override fun persistSession(session: HostedSession) {
        persisted = session
    }

    override fun saveSignIn(session: HostedSession, save: () -> Unit) = save()

    override fun dropSavedSession(session: HostedSession): Boolean {
        persisted = null
        return true
    }

    override fun clearSession(session: HostedSession) {
        persisted = null
    }

    override suspend fun verify(session: HostedSession, scope: KeyringSubkeyScope, subkey: ByteArray, fence: WriteFence): VerifyOutcome {
        verifiedSubkey = subkey.copyOf()
        return outcome
    }

    override fun prepare(session: HostedSession) {
        published = session
    }

    override fun publish() = Unit

    override fun unpublish() {
        published = null
    }

    val owedSignOuts = mutableListOf<String>()

    override fun oweSignOut(session: HostedSession) {
        owedSignOuts += session.token
    }

    override fun recordSignOut(session: HostedSession) {
        recordWipe(session)
        owedSignOuts += session.token
    }

    private var recorded = 0

    override fun recordWipe(session: HostedSession) {
        recorded++
    }

    override fun finishWipes(eraseSubkey: () -> Boolean): Boolean {
        if (recorded == 0) return true
        if (!eraseSubkey()) return false
        wipedStores += recorded
        recorded = 0
        return true
    }
}

internal fun deviceLifecycle(api: AuthApi, vault: SubkeyVault, port: HostedAppPort, restored: HostedSession? = null) =
    KeyringLifecycle(
        server = AuthApiKeyringServer(api = { api }),
        vault = vault,
        app = port,
        restored = restored,
        scope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
        actorDispatcher = Dispatchers.IO.limitedParallelism(1),
        workDispatcher = Dispatchers.IO,
        callbackHosts = setOf("127.0.0.1", "localhost"),
        clock = ::testPhoneTime,
    ).also { it.start() }

internal suspend fun KeyringLifecycle.awaitState(timeoutMs: Long = 10_000, pred: (KeyringUiState) -> Boolean): KeyringUiState =
    withTimeout(timeoutMs) {
        while (!pred(state.value)) delay(15)
        state.value
    }

internal suspend fun awaitTrue(timeoutMs: Long = 5_000, cond: () -> Boolean) = withTimeout(timeoutMs) {
    while (!cond()) delay(15)
}
