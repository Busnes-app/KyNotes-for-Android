package org.kysecurity.notes

import android.app.Activity
import android.app.Application
import android.app.KeyguardManager
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.View
import android.view.ViewGroup
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.notes.core.AuthApi
import org.kysecurity.notes.core.DemoNotes
import org.kysecurity.notes.core.DeviceCredentialToken
import org.kysecurity.notes.core.NoteDocument
import org.kysecurity.notes.core.NotePage
import org.kysecurity.notes.core.NotebookSnapshot
import org.kysecurity.notes.core.NotebookSummary
import org.kysecurity.notes.core.PqCrypto
import org.kysecurity.notes.core.Section
import org.kysecurity.notes.core.TrustState
import org.kysecurity.notes.core.keyring.AppLinkPreflightResult
import org.kysecurity.notes.core.keyring.BrowserAllowList
import org.kysecurity.notes.core.keyring.BrowserSelection
import org.kysecurity.notes.core.keyring.CanonicalTranscript
import org.kysecurity.notes.core.keyring.KeyringBinding
import org.kysecurity.notes.core.keyring.KeyringProtocol
import org.kysecurity.notes.core.keyring.KeyringSubkeyScope
import org.kysecurity.notes.core.keyring.KeyringUiState
import org.kysecurity.notes.core.keyring.PendingNativeFlow
import org.kysecurity.notes.core.keyring.lifecycle.KeyringAccount
import org.kysecurity.notes.core.keyring.lifecycle.KeyringAdvert
import org.kysecurity.notes.core.keyring.lifecycle.KeyringLifecycle
import org.kysecurity.notes.core.keyring.lifecycle.SealedSubkey
import org.kysecurity.notes.core.keyring.lifecycle.SignInRequest
import org.kysecurity.notes.core.keyring.lifecycle.SubkeyLoadStart
import org.kysecurity.notes.core.keyring.lifecycle.SubkeyOpenResult
import org.kysecurity.notes.core.keyring.lifecycle.SubkeySealRequest
import org.kysecurity.notes.core.keyring.lifecycle.SubkeyVault
import org.kysecurity.notes.storage.AuthMode
import org.kysecurity.notes.storage.CachedWorkspace
import org.kysecurity.notes.storage.KeyringSubkeyStore
import org.kysecurity.notes.storage.StoredAccount
import java.io.BufferedReader
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Instrumented UI + network-isolation + Keystore concurrency proof on Android:
 * - Proves hosted keyring accounts render ONLY the fail-closed lock screen (zero notebook/page/search
 *   plaintext, zero hosted identity published, zero note/E2EE network traffic against a fail-on-call
 *   transport, apart from the one access check at start) across cancelled D1 auth, missing subkey, and `Locked`/unverified states.
 * - Proves self-hosted (`hostedKeyring = false`) stays gated until `/api/v1/auth/sso-config`
 *   classifies it, then enters `AppShell` unchanged.
 * - Proves Demo mode opens offline without touching the server.
 * - Proves the real `KeyringSubkeyStore` leaves no file or Keystore alias behind when a wipe
 *   races a pending device-lock prompt, and a stale prompt never deletes a newer cache.
 * - Proves hosted `keyring/1` identity verification publishes `HostedIdentity` ONLY at `Ready` and
 *   fails closed on `403 legacy_key` without leaking an identity or making note API calls.
 * - Proves `KeyringCallbackActivity` strips `#kh=` on idle and wrong-state intents without
 *   foregrounding `MainActivity` or wiping a live pending sign-in seed.
 */
@RunWith(AndroidJUnit4::class)
class KeyringLockGateInstrumentedTest {
    private lateinit var app: KyNotesApp
    private var harnessBackup: KyNotesApp.TestHarnessBackup? = null
    private var httpsServer: LoopbackHttpsServer? = null
    private var serverThread: Thread? = null
    private val serverRunning = AtomicBoolean(false)
    private val forbiddenApiHits = CopyOnWriteArrayList<String>()
    @Volatile
    private var identityGetStatus: Int? = null
    @Volatile
    private var identityGetBody: String? = null
    @Volatile
    private var storedIdentityPub: String? = null
    @Volatile
    private var storedIdentityEnv: String? = null
    private lateinit var testOrigin: String
    @Volatile
    private var nativeKeyringPk: String = ""
    private val nativeState = "native-state-forged-test"

    private var originsBefore: Set<String>? = null
    private val uiPrefs get() = app.getSharedPreferences("kynotes_ui_prefs", android.content.Context.MODE_PRIVATE)

    @Before
    fun setUp() {
        app = ApplicationProvider.getApplicationContext()
        forbiddenApiHits.clear()
        identityGetStatus = null
        identityGetBody = null
        storedIdentityPub = null
        storedIdentityEnv = null
        val srv = LoopbackHttpsServer.bind()
        httpsServer = srv
        val ss = srv.serverSocket
        testOrigin = srv.origin
        // Hosted origins are remembered for good, and a later test's server can get an earlier one's port.
        originsBefore = uiPrefs.getStringSet(KEYRING_ORIGINS, null)?.toSet()
        assertTrue(uiPrefs.edit().remove(KEYRING_ORIGINS).commit())
        assertFalse(app.preferencesStore.keyringOrigins.isKeyring(testOrigin))
        serverRunning.set(true)
        serverThread = Thread {
            while (serverRunning.get()) {
                try {
                    val sock = ss.accept()
                    sock.use { s ->
                        val reader = BufferedReader(InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8))
                        val reqLine = reader.readLine() ?: return@use
                        val method = reqLine.split(' ').getOrElse(0) { "GET" }
                        val path = reqLine.split(' ').getOrElse(1) { "" }
                        var contentLength = 0
                        while (true) {
                            val line = reader.readLine() ?: break
                            if (line.isEmpty()) break
                            if (line.lowercase().startsWith("content-length:")) {
                                contentLength = line.substringAfter(':').trim().toIntOrNull() ?: 0
                            }
                        }
                        var reqBody = ""
                        if (contentLength > 0) {
                            val buf = CharArray(contentLength)
                            var off = 0
                            while (off < contentLength) {
                                val n = reader.read(buf, off, contentLength - off)
                                if (n <= 0) break
                                off += n
                            }
                            reqBody = String(buf, 0, off)
                        }
                        val (status, respJson) = when {
                            path == "/api/v1/auth/native/oidc/start" -> {
                                val req = JSONObject(reqBody)
                                nativeKeyringPk = req.getString("keyring_pk")
                                val authUrl = "$testOrigin/oauth/authorize?response_type=code&client_id=kynotes" +
                                    "&keyring_pk=$nativeKeyringPk&code_challenge=${req.getString("code_challenge")}" +
                                    "&code_challenge_method=S256" +
                                    "&redirect_uri=${java.net.URLEncoder.encode("$testOrigin/auth/android/callback", "UTF-8")}" +
                                    "&state=$nativeState"
                                200 to JSONObject().put("authorize_url", authUrl).put("state", nativeState).toString()
                            }
                            path == "/api/v1/auth/native/oidc/exchange" -> 200 to JSONObject()
                                .put("device_id", "dev-native-gate")
                                .put("device_secret", "sec-native-gate")
                                .put("user_id", "usr-gate")
                                .put("org_id", "org-1")
                                .put("handoff_expected", true)
                                .toString()
                            path == "/api/v1/auth/sso/keyring-binding" -> 200 to nativeBinding().let { b ->
                                JSONObject()
                                    .put("handoff_expected", true)
                                    .put("issuer", b.issuer)
                                    .put("org_id", b.orgId)
                                    .put("user_id", b.userId)
                                    .put("client_id", b.clientId)
                                    .put("redirect_uri", b.redirectUri)
                                    .put("code", b.code)
                                    .put("nonce", b.nonce)
                                    .put("keyring_pk", b.keyringPk)
                                    .toString()
                            }
                            path == "/api/v1/auth/sso-config" -> 200 to """{"enabled":false,"hosted":false}"""
                            path == "/api/v1/me/identity" && method == "GET" && (identityGetStatus != null || storedIdentityEnv != null) -> {
                                val st = identityGetStatus
                                if (st != null) {
                                    st to (identityGetBody ?: "{}")
                                } else {
                                    200 to JSONObject()
                                        .put("publicKey", storedIdentityPub)
                                        .put("wrappedPrivateKey", storedIdentityEnv)
                                        .put("wrapAlg", "keyring/1")
                                        .put("deviceId", "dev_0123456789abcdefghjkmnpqrs")
                                        .put("orgId", "org-1")
                                        .toString()
                                }
                            }
                            path == "/api/v1/me/identity" && method == "PUT" && identityGetStatus == 404 -> {
                                val putObj = JSONObject(reqBody)
                                storedIdentityPub = putObj.getString("publicKey")
                                storedIdentityEnv = putObj.getString("wrappedPrivateKey")
                                identityGetStatus = null
                                200 to JSONObject()
                                    .put("deviceId", "dev_0123456789abcdefghjkmnpqrs")
                                    .put("orgId", "org-1")
                                    .toString()
                            }
                            // Every start asks once whether this device still has access.
                            path == "/api/v1/sync/pending" && method == "GET" -> 200 to "[]"
                            path.startsWith("/api/v1/containers") ||
                                path.startsWith("/api/v1/sync") ||
                                path.startsWith("/api/v1/me/identity") ||
                                path.startsWith("/api/v1/attachments") -> {
                                forbiddenApiHits.add(reqLine)
                                500 to """{"error":"forbidden notes/e2ee network call while locked"}"""
                            }
                            else -> 200 to "{}"
                        }
                        val bytes = respJson.toByteArray(StandardCharsets.UTF_8)
                        val out = s.getOutputStream()
                        val headers = "HTTP/1.1 $status OK\r\nContent-Type: application/json\r\nContent-Length: ${bytes.size}\r\nConnection: close\r\n\r\n"
                        out.write(headers.toByteArray(StandardCharsets.US_ASCII))
                        out.write(bytes)
                        out.flush()
                    }
                } catch (_: Exception) {
                }
            }
        }.apply { start() }
    }

    @After
    fun tearDown() {
        serverRunning.set(false)
        httpsServer?.close()
        httpsServer = null
        serverThread?.join(1_000)
        harnessBackup?.let { app.restoreTestHarness(it) }
        harnessBackup = null
        uiPrefs.edit().putStringSet(KEYRING_ORIGINS, originsBefore).commit()
        app.noteCache.clear(testOrigin, "usr-gate")
        app.keyringIdentityCache.clear(testOrigin, "usr-gate")
        app.keyringIdentityCache.clear(testOrigin, "usr-previous")
    }

    private fun seedLocalPlaintextCache(notebookName: String, pageTitle: String, pageBody: String) {
        val snap = NotebookSnapshot(
            notebook = NotebookSummary(
                id = "nb-secret-1",
                kind = "personal",
                name = notebookName,
                keyGeneration = 1L,
                sharedGeneration = 1L,
                metaVersion = 1L,
                changeSeq = 1L,
                migratedV2 = true,
            ),
            groups = emptyList(),
            sections = listOf(Section("sec-1", "General", "blue", "a0", null, 1L)),
            pages = listOf(
                NotePage(
                    id = "pg-secret-1",
                    title = pageTitle,
                    body = NoteDocument.fromPlainText(pageBody).toWireJson(),
                    section = "sec-1",
                    order = "a0",
                    level = 0,
                    version = 1L,
                    savedAt = "2026-12-10T00:00:00Z",
                    legacy = null,
                ),
            ),
        )
        app.noteCache.save(
            testOrigin,
            "usr-gate",
            CachedWorkspace(snapshots = listOf(snap), trust = TrustState(), pendingEdits = emptyList()),
        )
    }

    private fun hostedAccount(unverifiedBuild: Boolean = false) = StoredAccount(
        origin = testOrigin,
        pin = null,
        authMode = AuthMode.PAIRED_DEVICE,
        userId = "usr-gate",
        username = "alice",
        role = "user",
        sessionCookie = "",
        csrfToken = "",
        deviceId = "dev-hosted-gate",
        deviceSecret = "sec-hosted-gate",
        deviceFingerprint = "",
        devicePrivateKeyB64 = "",
        orgId = "org-1",
        hostedKeyring = true,
        keyringUnverifiedBuild = unverifiedBuild,
        keyringIssuer = testOrigin,
        keyringOrgId = "kyid-org-1",
        keyringSubject = "kyid-sub-1",
        keyringClientId = "kynotes",
        keyringState = "ready",
        keyringVerified = testPhoneTime(),
    )

    private fun installHarness(account: StoredAccount?, vault: SubkeyVault) {
        val api = AuthApi(tls = httpsServer!!.tls)
        val backup = app.installTestHarness(
            testAuthApi = api,
            testVault = vault,
            restored = account,
            testCallbackHosts = setOf("127.0.0.1"),
            allowLoopbackHttp = false,
        )
        if (harnessBackup == null) harnessBackup = backup
    }

    private open class StaticVault(
        private val start: SubkeyLoadStart,
        private val hasCached: Boolean,
    ) : SubkeyVault {
        val pending = AtomicReference<PendingNativeFlow?>(null)
        override fun reconcile() = Unit
        override fun hasCachedSubkey() = hasCached
        override fun beginLoad(account: KeyringAccount) = start
        override fun beginSeal(scope: KeyringSubkeyScope): SubkeySealRequest = error("no saves in this test")
        override fun commit(sealed: SealedSubkey) = error("no saves in this test")
        override fun discard(ownerId: String) = Unit
        override fun wipe() = true
        override fun savePendingFlow(flow: PendingNativeFlow) = pending.set(flow)
        override fun loadPendingFlow(nowMs: Long): PendingNativeFlow? = pending.get()
        override fun clearPendingFlow() = pending.set(null)
    }

    private fun assertLockScreenWithZeroPlaintextAndZeroTraffic(
        account: StoredAccount,
        expectedText: String,
        secretNotebook: String,
        secretPage: String,
    ) {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val texts = awaitComposeTexts(scenario, requiredText = expectedText)
            assertTrue("Expected '$expectedText' on lock screen; saw $texts", texts.any { it.contains(expectedText) })
            assertTrue("Expected Settings button on lock screen; saw $texts", texts.any { it.contains("Settings") })
            assertTrue("Expected Sign out button on lock screen; saw $texts", texts.any { it.contains("Sign out") })
            assertFalse("Secret notebook leaked while locked: $texts", texts.any { it.contains(secretNotebook) })
            assertFalse("Secret page leaked while locked: $texts", texts.any { it.contains(secretPage) })
            assertFalse("Hosted identity must NOT be published while locked", app.hasPublishedHostedIdentityForTest())
            assertNull("loadIdentityFor must return null while locked", app.loadIdentityFor(account))

            Thread.sleep(300)
            assertEquals(
                "Zero notes or E2EE network traffic allowed while keyring is locked",
                emptyList<String>(),
                forbiddenApiHits.toList(),
            )
        }
    }

    @Test
    fun hostedCancelledDeviceAuthRendersLockScreenWithZeroPlaintextAndZeroNetworkTraffic() {
        val secretNb = "SECRET_NB_CANCELLED_AUTH"
        val secretPage = "SECRET_PAGE_CANCELLED_AUTH"
        seedLocalPlaintextCache(secretNb, secretPage, "SECRET_BODY")
        val account = hostedAccount()
        installHarness(account, StaticVault(SubkeyLoadStart.AuthenticationRequired, hasCached = true))

        assertLockScreenWithZeroPlaintextAndZeroTraffic(
            account = account,
            expectedText = "Unlock with device lock",
            secretNotebook = secretNb,
            secretPage = secretPage,
        )
    }

    @Test
    fun hostedMissingSubkeyRendersLockScreenWithZeroPlaintextAndZeroNetworkTraffic() {
        val secretNb = "SECRET_NB_MISSING_SUBKEY"
        val secretPage = "SECRET_PAGE_MISSING_SUBKEY"
        seedLocalPlaintextCache(secretNb, secretPage, "SECRET_BODY")
        val account = hostedAccount()
        installHarness(account, StaticVault(SubkeyLoadStart.Missing, hasCached = false))

        assertLockScreenWithZeroPlaintextAndZeroTraffic(
            account = account,
            expectedText = "Encryption keys locked",
            secretNotebook = secretNb,
            secretPage = secretPage,
        )
    }

    @Test
    fun hostedLockedAndUnverifiedBuildRenderLockScreenWithZeroPlaintextAndZeroNetworkTraffic() {
        val secretNb = "SECRET_NB_UNVERIFIED_LOCKED"
        val secretPage = "SECRET_PAGE_UNVERIFIED_LOCKED"
        seedLocalPlaintextCache(secretNb, secretPage, "SECRET_BODY")
        val account = hostedAccount(unverifiedBuild = true)
        installHarness(account, StaticVault(SubkeyLoadStart.Missing, hasCached = false))

        assertLockScreenWithZeroPlaintextAndZeroTraffic(
            account = account,
            expectedText = "Automatic key unlock unavailable",
            secretNotebook = secretNb,
            secretPage = secretPage,
        )
    }

    @Test
    fun selfHostedNonKeyringAccountEntersAppShellUnchanged() {
        val selfHostedNb = "SELF_HOSTED_VISIBLE_NB"
        seedLocalPlaintextCache(selfHostedNb, "Self Hosted Page", "SELF_HOSTED_BODY")
        val selfHosted = StoredAccount(
            origin = testOrigin,
            pin = null,
            authMode = AuthMode.SESSION,
            userId = "usr-gate",
            username = "alice",
            role = "user",
            sessionCookie = "sess-self-hosted",
            csrfToken = "csrf-self-hosted",
            deviceId = "dev-self-hosted",
            deviceSecret = "",
            deviceFingerprint = "",
            devicePrivateKeyB64 = "",
            hostedKeyring = false,
        )
        installHarness(selfHosted, StaticVault(SubkeyLoadStart.Missing, hasCached = false))

        assertNull("no identity before classification", app.loadIdentityFor(selfHosted))

        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val texts = awaitComposeTexts(scenario, requiredText = selfHostedNb, timeoutMs = 20_000L)
            val classified = app.signInController.account.value
            assertTrue(
                "Self-hosted account must open AppShell and show cached notebook; saw $texts (account=$classified)",
                texts.any { it.contains(selfHostedNb) },
            )
            assertFalse("Self-hosted account must not show keyring lock screen", texts.any { it.contains("Encryption keys locked") })
            assertTrue("the session is classified as self-hosted", classified?.keyringClassified == true && !classified.hostedKeyring)
        }
    }

    @Test
    fun demoModeOpensOfflineAndNeverCallsServer() {
        val demo = StoredAccount(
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
        installHarness(demo, StaticVault(SubkeyLoadStart.Missing, hasCached = false))
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val texts = awaitComposeTexts(scenario, requiredText = "Project Plan", timeoutMs = 20_000L)
            assertTrue("the demo must open offline; saw $texts", texts.any { it.contains("Project Plan") })
            assertFalse(texts.any { it.contains("Checking whether this server needs keyring sign-in") })
            assertNull(app.loadIdentityFor(demo))
            assertEquals("the demo makes no server calls", emptyList<String>(), forbiddenApiHits.toList())
        }
    }

    @Test
    fun realKeyringSubkeyStoreWipeDuringSuspendedLoadAndSaveLeavesNoArtifacts() = runBlocking {
        val km = app.getSystemService(KeyguardManager::class.java)
        assertFalse(
            "Test device/emulator must be unlocked (deviceLocked=0) for Android Keystore tests",
            km?.isDeviceLocked == true,
        )
        val scope = KeyringSubkeyScope(
            issuer = "https://id.staging.krotri.app",
            orgId = "org-race",
            userId = "sub-race",
            clientId = "kynotes",
            keyringVersion = "26142ca4-a93c-4dc3-b314-dad35b7fb82f",
            keyVersion = 1,
        )
        val subkey = ByteArray(32) { (0xA0 + it).toByte() }

        val savePromptEntered = CompletableDeferred<Unit>()
        val releaseSavePrompt = CompletableDeferred<Unit>()
        val saveStore = KeyringSubkeyStore(
            context = app,
            requireDeviceLockProvider = { true },
            authenticateCipher = { _, _, input ->
                savePromptEntered.complete(Unit)
                releaseSavePrompt.await()
                ByteArray(12) { 1 } to ByteArray(input.size + 16) { 2 }
            },
        )
        saveStore.wipe()
        val request = saveStore.beginSeal(scope)
        val saveJob = launch(Dispatchers.IO) { runCatching { request.seal(subkey) } }
        withTimeout(5_000) { savePromptEntered.await() }
        saveStore.wipe()
        releaseSavePrompt.complete(Unit)
        withTimeout(5_000) { saveJob.join() }
        saveStore.discard(request.ownerId)
        assertFalse(saveStore.hasCachedSubkey())
        assertEquals(emptyList<String>(), keyringArtifacts(app))

        val loadPromptEntered = CompletableDeferred<Unit>()
        val releaseLoadPrompt = CompletableDeferred<Unit>()
        var requireLockNow = false
        val loadStore = KeyringSubkeyStore(
            context = app,
            requireDeviceLockProvider = { requireLockNow },
            authenticateCipher = { _, _, _ ->
                loadPromptEntered.complete(Unit)
                releaseLoadPrompt.await()
                null to subkey.copyOf()
            },
        )
        loadStore.saveForTest(scope, subkey)
        assertTrue(loadStore.hasCachedSubkey())
        requireLockNow = true
        val start = loadStore.beginLoad(scope.account())
        assertTrue(start is SubkeyLoadStart.Ready)
        val loadJob = launch(Dispatchers.IO) { (start as SubkeyLoadStart.Ready).request.open() }
        withTimeout(5_000) { loadPromptEntered.await() }
        loadStore.wipe()
        releaseLoadPrompt.complete(Unit)
        withTimeout(5_000) { loadJob.join() }
        assertFalse(loadStore.hasCachedSubkey())
        assertEquals(emptyList<String>(), keyringArtifacts(app))
    }

    @Test
    fun hostedUnlockVerifiesKeyringV1IdentityAndPublishesOnlyAtReady() = runBlocking {
        val account = hostedAccount()
        val scope = KeyringSubkeyScope(
            issuer = testOrigin,
            orgId = "kyid-org-1",
            userId = "kyid-sub-1",
            clientId = "kynotes",
            keyringVersion = "26142ca4-a93c-4dc3-b314-dad35b7fb82f",
            keyVersion = 1,
        )
        val subkey = ByteArray(32) { (0x44 + it).toByte() }
        val openGate = CompletableDeferred<Unit>()
        val vault = StaticVault(
            SubkeyLoadStart.Ready {
                openGate.await()
                SubkeyOpenResult.Loaded(scope, subkey.copyOf())
            },
            hasCached = true,
        )

        // 1) Failure path: server returns 403 legacy_key.
        identityGetStatus = 403
        identityGetBody = """{"code":"legacy_key","error":"legacy password-wrapped identity"}"""
        installHarness(account, vault)
        assertFalse(app.hasPublishedHostedIdentityForTest())
        assertNull(app.loadIdentityFor(account))

        openGate.complete(Unit)
        app.keyring.unlock()
        val legacy = app.keyring.awaitState { it is KeyringUiState.Locked || it is KeyringUiState.Ready }
        assertEquals(
            "Pre-keyring legacy identity must fail closed; got $legacy",
            KeyringLifecycle.LEGACY_KEY_ERROR_CODE,
            (legacy as? KeyringUiState.Locked)?.errorCode,
        )
        assertFalse("Failed verification must NOT publish HostedIdentity", app.hasPublishedHostedIdentityForTest())
        assertNull(app.loadIdentityFor(account))

        // 2) Success path: 404 -> provisions keyring/1 identity and publishes HostedIdentity ONLY at Ready.
        identityGetStatus = 404
        identityGetBody = """{"error":"not found"}"""
        val gate2 = CompletableDeferred<Unit>()
        val vault2 = StaticVault(
            SubkeyLoadStart.Ready {
                gate2.await()
                SubkeyOpenResult.Loaded(scope, subkey.copyOf())
            },
            hasCached = true,
        )
        installHarness(account, vault2)
        app.keyring.unlock()
        app.keyring.awaitState { it == KeyringUiState.Unlocking }
        assertFalse("no hosted identity while unlocking", app.hasPublishedHostedIdentityForTest())
        gate2.complete(Unit)
        val ready = app.keyring.awaitState { it is KeyringUiState.Ready || it is KeyringUiState.Locked }
        assertTrue("expected Ready; got $ready", ready is KeyringUiState.Ready)
        assertTrue("lifecycle publishes HostedIdentity at Ready", app.hasPublishedHostedIdentityForTest())
        val held = app.loadIdentityFor(account)
        assertNotNull("loadIdentityFor returns active hosted identity at Ready", held)
        held!!.close()
        assertEquals(
            "unlock must never issue container/sync/attachment requests",
            emptyList<String>(),
            forbiddenApiHits.toList(),
        )
    }

    @Test
    fun anotherAccountIsRefusedUntilTheSavedOneSignsOut() = runBlocking<Unit> {
        // Start with a previous hosted account ("usr-previous") that has cached snapshots and identity cache.
        val prevAccount = hostedAccount().copy(
            userId = "usr-previous",
            deviceId = "dev_previous_00000000000000",
            deviceSecret = "sec-previous",
            keyringSubject = "kyid-sub-previous",
        )
        val vault = KeyringSubkeyStore(app, requireDeviceLockProvider = { false })
        vault.wipe()
        identityGetStatus = 404
        identityGetBody = """{"error":"not found"}"""
        storedIdentityPub = null
        storedIdentityEnv = null
        // Use the real production hostedPort so persistSession(next) + prepare(next) run for real.
        installHarness(prevAccount, vault)
        app.keyringIdentityCache.save(
            testOrigin,
            "usr-previous",
            org.kysecurity.notes.core.ServerIdentityRecord(
                deviceId = "dev_previous_00000000000000",
                orgId = "org-1",
                publicKeyBase64 = "cHJldg==",
                wrapAlg = "keyring/1",
                wrappedPrivateKeyBase64 = "ZW52",
                recoveryId = null,
            ),
        )
        assertNotNull(app.keyringIdentityCache.load(testOrigin, "usr-previous"))

        // Sign in as a different account ("usr-gate") through the native keyring flow.
        val subkey = ByteArray(32) { (0x66 + it).toByte() }
        suspend fun signInAsAnother(): KeyringUiState {
            val chrome = BrowserAllowList.findByPackage("com.android.chrome")!!
            assertTrue(
                app.keyring.beginSignIn(
                    SignInRequest(
                        origin = testOrigin,
                        advert = KeyringAdvert(hostedMode = true, issuer = testOrigin, clientId = "kynotes"),
                        preflight = AppLinkPreflightResult.Verified,
                        browsers = BrowserSelection.Direct(chrome),
                        launcher = { _, _ -> true },
                    ),
                ),
            )
            app.keyring.awaitState { it is KeyringUiState.AwaitingBrowser }
            val (info, aad) = CanonicalTranscript.handoffTranscript(nativeBinding(), 1, "26142ca4-a93c-4dc3-b314-dad35b7fb82f")
            val sealed = PqCrypto.xwingSeal(KeyringProtocol.decodeStrictBase64UrlNoPad(nativeKeyringPk)!!, info, aad, subkey)
            val callback = "$testOrigin/auth/android/callback?code=gate-code-1&state=$nativeState" +
                "#kh=${KeyringProtocol.encodeBase64UrlNoPad(sealed)}&kh_pk=xwing:1&kh_kv=1&kh_rv=26142ca4-a93c-4dc3-b314-dad35b7fb82f"
            assertTrue(app.keyring.deliverCallback(callback).await())
            return app.keyring.awaitState { it is KeyringUiState.Ready || it is KeyringUiState.Locked }
        }

        val refused = signInAsAnother()
        assertEquals(KeyringLifecycle.ANOTHER_ACCOUNT, (refused as? KeyringUiState.Locked)?.reason)
        assertNotNull("a refused account must not touch the saved one's stores", app.keyringIdentityCache.load(testOrigin, "usr-previous"))
        assertNull("a refused account must leave nothing", app.keyringIdentityCache.load(testOrigin, "usr-gate"))
        assertEquals("usr-previous", app.signInController.account.value?.userId)
        assertFalse(app.hasPublishedHostedIdentityForTest())

        app.keyring.signOut()
        app.keyring.awaitState { it is KeyringUiState.Idle }
        // The state changes before the files are deleted.
        withTimeout(10_000) { while (app.keyringIdentityCache.load(testOrigin, "usr-previous") != null) delay(50) }

        val done = signInAsAnother()
        assertTrue("after the sign-out the other account must reach Ready; got $done", done is KeyringUiState.Ready)
        assertNotNull("incoming account identity cache must be stored", app.keyringIdentityCache.load(testOrigin, "usr-gate"))
        val active = app.signInController.account.value
        assertEquals("usr-gate", active?.userId)
        assertTrue("incoming account HostedIdentity must be published at Ready", app.hasPublishedHostedIdentityForTest())
        val held = app.loadIdentityFor(active!!)
        assertNotNull("incoming account identity must be readable at Ready", held)
        assertEquals("usr-gate", held!!.userId)
        held.close()
        assertEquals("signing in must not issue container/sync/attachment traffic", emptyList<String>(), forbiddenApiHits.toList())
        vault.wipe()
    }

    @Test
    fun staleSavePromptCompletingAfterNewerSavePreservesNewerCache() = runBlocking {
        val km = app.getSystemService(KeyguardManager::class.java)
        assertFalse(
            "Test device/emulator must be unlocked (deviceLocked=0) for Android Keystore tests",
            km?.isDeviceLocked == true,
        )
        val scope1 = KeyringSubkeyScope(
            issuer = "https://id.staging.krotri.app",
            orgId = "org-gen-1",
            userId = "sub-gen-1",
            clientId = "kynotes",
            keyringVersion = "11111111-1111-4111-8111-111111111111",
            keyVersion = 1,
        )
        val subkey1 = ByteArray(32) { (0x10 + it).toByte() }
        val scope2 = KeyringSubkeyScope(
            issuer = "https://id.staging.krotri.app",
            orgId = "org-gen-2",
            userId = "sub-gen-2",
            clientId = "kynotes",
            keyringVersion = "22222222-2222-4222-8222-222222222222",
            keyVersion = 2,
        )
        val subkey2 = ByteArray(32) { (0x80 + it).toByte() }

        val save1Entered = CompletableDeferred<Unit>()
        val releaseSave1 = CompletableDeferred<Unit>()
        var requireLockForNextCall = true
        val store = KeyringSubkeyStore(
            context = app,
            requireDeviceLockProvider = { requireLockForNextCall },
            authenticateCipher = { _, _, input ->
                save1Entered.complete(Unit)
                releaseSave1.await()
                ByteArray(12) { 7 } to ByteArray(input.size + 16) { 9 }
            },
        )
        store.wipe()
        try {
            val stale = store.beginSeal(scope1)
            val staleSaveJob = launch(Dispatchers.IO) { runCatching { stale.seal(subkey1) } }
            withTimeout(5_000) { save1Entered.await() }

            requireLockForNextCall = false
            store.saveForTest(scope2, subkey2)
            val activeFileAfterSave2 = store.activeSubkeyFileForTest()
            assertNotNull(activeFileAfterSave2)
            assertTrue(activeFileAfterSave2!!.exists())

            releaseSave1.complete(Unit)
            withTimeout(5_000) { staleSaveJob.join() }
            store.discard(stale.ownerId)

            assertTrue(store.hasCachedSubkey())
            assertEquals(activeFileAfterSave2, store.activeSubkeyFileForTest())
            val loadedAfterStaleCommit = store.loadForTest(scope2.account())
            assertTrue(loadedAfterStaleCommit is SubkeyOpenResult.Loaded)
            assertEquals(scope2, (loadedAfterStaleCommit as SubkeyOpenResult.Loaded).scope)
            assertArrayEquals(subkey2, loadedAfterStaleCommit.subkey)
            loadedAfterStaleCommit.subkey.fill(0)
        } finally {
            store.wipe()
        }
    }

    private fun nativeBinding() = KeyringBinding(
        handoffExpected = true,
        issuer = testOrigin,
        orgId = "kyid-org-1",
        userId = "kyid-sub-1",
        clientId = "kynotes",
        redirectUri = "$testOrigin/auth/android/callback",
        code = "gate-code-1",
        nonce = "gate-nonce-1",
        keyringPk = nativeKeyringPk,
    )

    @Test
    fun forgedCallbackIntentNeitherForegroundsTheAppNorKillsARealSignIn() = runBlocking<Unit> {
        val port = RecordingPort()
        val vault = KeyringSubkeyStore(app, requireDeviceLockProvider = { false })
        vault.wipe()
        harnessBackup = app.installTestHarness(
            testAuthApi = AuthApi(tls = httpsServer!!.tls),
            testVault = vault,
            restored = null,
            testPort = port,
            testCallbackHosts = setOf("127.0.0.1"),
            allowLoopbackHttp = false,
        )
        val chrome = BrowserAllowList.findByPackage("com.android.chrome")!!
        assertTrue(
            app.keyring.beginSignIn(
                SignInRequest(
                    origin = testOrigin,
                    advert = KeyringAdvert(hostedMode = true, issuer = testOrigin, clientId = "kynotes"),
                    preflight = AppLinkPreflightResult.Verified,
                    browsers = BrowserSelection.Direct(chrome),
                    launcher = { _, _ -> true },
                ),
            ),
        )
        app.keyring.awaitState { it is KeyringUiState.AwaitingBrowser }

        val mainResumes = java.util.concurrent.atomic.AtomicInteger(0)
        val callbackDestroyed = CountDownLatch(1)
        val watcher = object : Application.ActivityLifecycleCallbacks {
            override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
            override fun onActivityStarted(activity: Activity) = Unit
            override fun onActivityResumed(activity: Activity) {
                if (activity is MainActivity) mainResumes.incrementAndGet()
            }
            override fun onActivityPaused(activity: Activity) = Unit
            override fun onActivityStopped(activity: Activity) = Unit
            override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
            override fun onActivityDestroyed(activity: Activity) {
                if (activity is KeyringCallbackActivity) callbackDestroyed.countDown()
            }
        }
        app.registerActivityLifecycleCallbacks(watcher)
        try {
            app.startActivity(
                Intent(app, KeyringCallbackActivity::class.java).apply {
                    action = Intent.ACTION_VIEW
                    data = Uri.parse("$testOrigin/auth/android/callback?code=evil&state=forged#kh=x&kh_pk=xwing:1&kh_kv=1&kh_rv=rv1")
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                },
            )
            assertTrue("callback activity must finish", callbackDestroyed.await(10, TimeUnit.SECONDS))
            Thread.sleep(500)
        } finally {
            app.unregisterActivityLifecycleCallbacks(watcher)
        }
        assertEquals("a forged callback must not bring MainActivity forward", 0, mainResumes.get())
        assertTrue("the real sign-in is still waiting", app.keyring.state.value is KeyringUiState.AwaitingBrowser)
        assertNotNull("its seed is intact", vault.loadPendingFlow(System.currentTimeMillis()))

        val subkey = ByteArray(32) { (0x5C + it).toByte() }
        val (info, aad) = CanonicalTranscript.handoffTranscript(nativeBinding(), 1, "26142ca4-a93c-4dc3-b314-dad35b7fb82f")
        val sealed = PqCrypto.xwingSeal(KeyringProtocol.decodeStrictBase64UrlNoPad(nativeKeyringPk)!!, info, aad, subkey)
        val real = "$testOrigin/auth/android/callback?code=gate-code-1&state=$nativeState" +
            "#kh=${KeyringProtocol.encodeBase64UrlNoPad(sealed)}&kh_pk=xwing:1&kh_kv=1&kh_rv=26142ca4-a93c-4dc3-b314-dad35b7fb82f"
        assertTrue(app.keyring.deliverCallback(real).await())
        val done = app.keyring.awaitState { it is KeyringUiState.Ready || it is KeyringUiState.Locked }
        assertEquals(KeyringUiState.Ready(1), done)
        assertEquals(DeviceCredentialToken.encode("dev-native-gate", "sec-native-gate"), port.persisted?.token)
        vault.wipe()
    }

    @Test
    fun callbackActivityClearsFragmentOnWrongStateAndIdleIntentsWithoutWipingPendingSeed() {
        val pendingVault = StaticVault(SubkeyLoadStart.Missing, hasCached = false)
        installHarness(hostedAccount(), pendingVault)

        val mainResumes = java.util.concurrent.atomic.AtomicInteger(0)

        fun launchAndCaptureIntentData(uri: String): String? {
            val postCreatedLatch = CountDownLatch(1)
            val destroyedLatch = CountDownLatch(1)
            val observedData = AtomicReference<String?>("UNSET")
            val callbacks = object : Application.ActivityLifecycleCallbacks {
                override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
                override fun onActivityPostCreated(activity: Activity, savedInstanceState: Bundle?) {
                    if (activity is KeyringCallbackActivity) {
                        observedData.set(activity.intent?.dataString)
                        postCreatedLatch.countDown()
                    }
                }
                override fun onActivityStarted(activity: Activity) = Unit
                override fun onActivityResumed(activity: Activity) {
                    if (activity is MainActivity) mainResumes.incrementAndGet()
                }
                override fun onActivityPaused(activity: Activity) = Unit
                override fun onActivityStopped(activity: Activity) = Unit
                override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
                override fun onActivityDestroyed(activity: Activity) {
                    if (activity is KeyringCallbackActivity) destroyedLatch.countDown()
                }
            }
            app.registerActivityLifecycleCallbacks(callbacks)
            try {
                val intent = Intent(app, KeyringCallbackActivity::class.java).apply {
                    action = Intent.ACTION_VIEW
                    data = Uri.parse(uri)
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                app.startActivity(intent)
                assertTrue("KeyringCallbackActivity did not finish onCreate", postCreatedLatch.await(10, TimeUnit.SECONDS))
                assertTrue("a rejected callback must finish the activity", destroyedLatch.await(10, TimeUnit.SECONDS))
                return observedData.get()
            } finally {
                app.unregisterActivityLifecycleCallbacks(callbacks)
            }
        }

        val idleData = launchAndCaptureIntentData(
            "https://notes.krotri.app/auth/android/callback?code=c1&state=idle-state#kh=secret_idle_frag&kh_pk=xwing:1&kh_kv=1&kh_rv=rv1",
        )
        assertNull("Idle KeyringCallbackActivity intent.data must be scrubbed before early return; saw $idleData", idleData)

        val liveFlow = PendingNativeFlow(
            origin = testOrigin,
            pin = null,
            expectedIssuer = testOrigin,
            expectedClientId = "kynotes",
            redirectUri = "$testOrigin/auth/android/callback",
            state = "live-expected-state-42",
            keyringPk = "pk-placeholder",
            seed = ByteArray(32) { 0x5A },
            codeVerifier = "verifier-42",
            codeChallenge = "challenge-42",
            expiresAtMs = System.currentTimeMillis() + 600_000L,
            fresh = false,
        )
        pendingVault.savePendingFlow(liveFlow)
        val wrongStateData = launchAndCaptureIntentData(
            "https://notes.krotri.app/auth/android/callback?code=c2&state=forged-wrong-state#kh=secret_wrong_frag&kh_pk=xwing:1&kh_kv=1&kh_rv=rv1",
        )
        assertNull("Wrong-state KeyringCallbackActivity intent.data must be scrubbed before early return; saw $wrongStateData", wrongStateData)
        Thread.sleep(500)
        assertEquals(
            "live-expected-state-42",
            pendingVault.loadPendingFlow(System.currentTimeMillis())?.state,
        )
        assertTrue(pendingVault.loadPendingFlow(System.currentTimeMillis())!!.seed.all { it == 0x5A.toByte() })
        assertEquals(0, mainResumes.get())
    }

    private fun awaitComposeTexts(
        scenario: ActivityScenario<MainActivity>,
        requiredText: String,
        timeoutMs: Long = 10_000L,
    ): List<String> {
        val deadline = System.currentTimeMillis() + timeoutMs
        var last = emptyList<String>()
        while (System.currentTimeMillis() < deadline) {
            scenario.onActivity { activity ->
                last = collectComposeTexts(activity)
            }
            if (last.any { it.contains(requiredText) }) return last
            Thread.sleep(100)
        }
        return last
    }

    private fun collectComposeTexts(activity: Activity): List<String> {
        val roots = allViews(activity.window.decorView).filterIsInstance<ViewRootForTest>()
        return roots.flatMap { root ->
            allSemantics(root.semanticsOwner.unmergedRootSemanticsNode).flatMap { node ->
                val texts = node.config.getOrNull(SemanticsProperties.Text)?.map { it.text }.orEmpty()
                val desc = node.config.getOrNull(SemanticsProperties.ContentDescription).orEmpty()
                texts + desc
            }
        }
    }

    private fun allViews(view: View): List<View> =
        listOf(view) + ((view as? ViewGroup)?.let { g -> (0 until g.childCount).flatMap { allViews(g.getChildAt(it)) } } ?: emptyList())

    private fun allSemantics(node: SemanticsNode): List<SemanticsNode> =
        listOf(node) + node.children.flatMap { allSemantics(it) }
}

private const val KEYRING_ORIGINS = "keyring_origins"
