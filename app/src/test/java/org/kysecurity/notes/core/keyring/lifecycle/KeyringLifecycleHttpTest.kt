package org.kysecurity.notes.core.keyring.lifecycle

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.kysecurity.notes.core.AuthApi
import org.kysecurity.notes.core.DeviceCredentialToken
import org.kysecurity.notes.core.PqCrypto
import org.kysecurity.notes.core.SsoConfig
import org.kysecurity.notes.core.keyring.AppLinkPreflightResult
import org.kysecurity.notes.core.keyring.BrowserAllowList
import org.kysecurity.notes.core.keyring.BrowserSelection
import org.kysecurity.notes.core.keyring.CanonicalTranscript
import org.kysecurity.notes.core.keyring.KeyringBinding
import org.kysecurity.notes.core.keyring.KeyringProtocol
import org.kysecurity.notes.core.keyring.KeyringUiState
import org.kysecurity.notes.core.keyring.toAdvert
import org.kysecurity.notes.keyring.AuthApiKeyringServer
import java.net.InetSocketAddress
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicInteger

/** The lifecycle against Notes' real [AuthApi] over loopback HTTP, on real dispatchers. */
class KeyringLifecycleHttpTest {
    private lateinit var vault: FakeVault
    private lateinit var app: FakeApp
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private lateinit var server: HttpServer
    private lateinit var origin: String
    private lateinit var issuerOrigin: String
    private lateinit var api: AuthApi

    private var nowMs = 1_700_000_000_000L
    private var startCount = AtomicInteger(0)
    private var lastKeyringPk = ""
    private var lastState = ""
    private var lastStartHadUnknownField = false
    private var returnCodeExpired = false
    private var returnHandoffExpected = true
    private var returnUsername: String? = null
    private var returnBindingHandoffExpected = true
    private val nonce = "nonce-test-123"
    private val keyringVersion = "26142ca4-a93c-4dc3-b314-dad35b7fb82f"
    private val subkey = ByteArray(32) { (0x20 + it).toByte() }
    private val chrome = BrowserAllowList.findByPackage("com.android.chrome")!!

    private fun hostedSsoConfig(): SsoConfig = SsoConfig(
        enabled = true,
        issuerUrl = issuerOrigin,
        providerName = "Krotri",
        clientId = "kynotes",
        hosted = true,
    )

    @Before
    fun setUp() {
        vault = FakeVault()
        app = FakeApp()
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        origin = "http://127.0.0.1:${server.address.port}"
        issuerOrigin = origin
        api = AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true)

        server.createContext("/api/v1/auth/sso-config") { ex ->
            val body = JSONObject()
                .put("enabled", true)
                .put("issuerUrl", issuerOrigin)
                .put("clientId", "kynotes")
                .put("hosted", true)
                .toString()
            respond(ex, 200, body)
        }

        // Strict DisallowUnknownFields check matching kynotes-server's /api/v1/auth/native/oidc/start!
        server.createContext("/api/v1/auth/native/oidc/start") { ex ->
            val req = JSONObject(ex.requestBody.readBytes().toString(StandardCharsets.UTF_8))
            val allowedKeys = setOf("keyring_pk", "code_challenge", "code_challenge_method")
            val unknown = req.keys().asSequence().filter { it !in allowedKeys }.toList()
            if (unknown.isNotEmpty()) {
                lastStartHadUnknownField = true
                respond(ex, 400, """{"error":"unknown field $unknown"}""")
                return@createContext
            }
            val n = startCount.incrementAndGet()
            lastKeyringPk = req.getString("keyring_pk")
            lastState = "state-native-$n"
            val redirectUri = "$origin/auth/android/callback"
            val authUrl = "$issuerOrigin/oauth/authorize?response_type=code&client_id=kynotes" +
                "&keyring_pk=$lastKeyringPk" +
                "&code_challenge=${req.getString("code_challenge")}" +
                "&code_challenge_method=${req.getString("code_challenge_method")}" +
                "&redirect_uri=${URLEncoder.encode(redirectUri, "UTF-8")}" +
                "&state=$lastState"
            respond(ex, 200, JSONObject().put("authorize_url", authUrl).put("state", lastState).toString())
        }
        server.createContext("/api/v1/auth/native/oidc/exchange") { ex ->
            if (returnCodeExpired) {
                respond(ex, 400, """{"code":"code_expired","error":"authorization code expired"}""")
                return@createContext
            }
            respond(
                ex,
                200,
                JSONObject()
                    .put("device_id", "dev_0123456789abcdefghjkmnpqrs")
                    .put("device_secret", "sec-native-tok")
                    .put("user_id", "usr-notes-1")
                    .put("org_id", "org-notes-1")
                    .put("handoff_expected", returnHandoffExpected)
                    .putOpt("username", returnUsername)
                    .toString(),
            )
        }
        server.createContext("/api/v1/auth/sso/keyring-binding") { ex ->
            // Verify native device auth headers match kynotes-server's X-Kynotes-Device-Id / Secret.
            val devId = ex.requestHeaders.getFirst("X-Kynotes-Device-Id")
            val devSec = ex.requestHeaders.getFirst("X-Kynotes-Device-Secret")
            if (devId != "dev_0123456789abcdefghjkmnpqrs" || devSec != "sec-native-tok") {
                respond(ex, 401, """{"code":"unauthenticated","error":"missing device headers"}""")
                return@createContext
            }
            respond(
                ex,
                200,
                JSONObject()
                    .put("handoff_expected", returnBindingHandoffExpected)
                    .put("issuer", issuerOrigin)
                    .put("org_id", "kyid-org-9")
                    .put("user_id", "kyid-sub-42")
                    .put("client_id", "kynotes")
                    .put("redirect_uri", "$origin/auth/android/callback")
                    .put("code", "auth-code-77")
                    .put("nonce", nonce)
                    .put("keyring_pk", lastKeyringPk)
                    .toString(),
            )
        }
        server.start()
    }

    @After
    fun tearDown() {
        server.stop(0)
        scope.cancel()
    }

    private fun respond(ex: com.sun.net.httpserver.HttpExchange, code: Int, body: String) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        ex.responseHeaders.add("Content-Type", "application/json")
        ex.sendResponseHeaders(code, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
    }

    private fun sealPacketForCurrentStart(code: String = "auth-code-77"): String {
        val binding = KeyringBinding(
            handoffExpected = true,
            issuer = issuerOrigin,
            orgId = "kyid-org-9",
            userId = "kyid-sub-42",
            clientId = "kynotes",
            redirectUri = "$origin/auth/android/callback",
            code = code,
            nonce = nonce,
            keyringPk = lastKeyringPk,
        )
        val (info, aad) = CanonicalTranscript.handoffTranscript(binding, 1, keyringVersion)
        val pkBytes = KeyringProtocol.decodeStrictBase64UrlNoPad(lastKeyringPk)!!
        val sealed = PqCrypto.xwingSeal(pkBytes, info, aad, subkey)
        val kh = KeyringProtocol.encodeBase64UrlNoPad(sealed)
        return "$origin/auth/android/callback?code=$code&state=$lastState#kh=$kh&kh_pk=xwing:1&kh_kv=1&kh_rv=$keyringVersion"
    }

    private fun lifecycle() = KeyringLifecycle(
        server = AuthApiKeyringServer(api = { api }),
        vault = vault,
        app = app,
        restored = null,
        scope = scope,
        actorDispatcher = Dispatchers.IO.limitedParallelism(1),
        workDispatcher = Dispatchers.IO,
        callbackHosts = setOf("127.0.0.1"),
        allowLoopbackHttp = true,
        clock = { Fx.at(nowMs) },
    ).also { it.start() }

    private fun request(
        advert: KeyringAdvert?,
        isRetry: Boolean = false,
        fresh: Boolean = false,
        onLaunch: (String) -> Unit = {},
    ) = SignInRequest(
        origin = origin,
        advert = advert,
        preflight = AppLinkPreflightResult.Verified,
        browsers = BrowserSelection.Direct(chrome),
        fresh = fresh,
        isRetry = isRetry,
        launcher = { _, url ->
            onLaunch(url)
            true
        },
    )

    private suspend fun KeyringLifecycle.await(pred: (KeyringUiState) -> Boolean): KeyringUiState = withTimeout(5_000) {
        while (!pred(state.value)) delay(10)
        state.value
    }

    @Test
    fun endToEndOverHttpIgnoresAForgedCallbackAndReachesReady() = runBlocking {
        val lc = lifecycle()
        assertTrue(lc.beginSignIn(request(hostedSsoConfig().toAdvert())))
        lc.await { it is KeyringUiState.AwaitingBrowser }
        assertFalse("start request must not send unknown fields like fresh", lastStartHadUnknownField)

        lc.deliverCallback("$origin/auth/android/callback?code=evil&state=wrong#kh=bad&kh_pk=xwing:1&kh_kv=1&kh_rv=$keyringVersion")
        delay(100)
        assertTrue(lc.state.value is KeyringUiState.AwaitingBrowser)

        lc.deliverCallback(sealPacketForCurrentStart())
        assertEquals(KeyringUiState.Ready(2), lc.await { it is KeyringUiState.Ready || it is KeyringUiState.Locked })
        val creds = DeviceCredentialToken.decode(app.persisted!!.token)
        assertEquals("dev_0123456789abcdefghjkmnpqrs" to "sec-native-tok", creds)
        assertEquals("kyid-sub-42", app.persisted!!.account!!.subject)
        assertArrayEquals(subkey, vault.activeSubkey())
        assertNull(vault.pending)
    }

    @Test
    fun theServersNameForThePersonIsShownAndItsAddressWithoutOne() = runBlocking {
        for ((sent, shown) in listOf("mila\u202e\n" to "mila", null to "127.0.0.1", "  " to "127.0.0.1")) {
            returnUsername = sent
            vault = FakeVault()
            app = FakeApp()
            val lc = lifecycle()
            assertTrue(lc.beginSignIn(request(hostedSsoConfig().toAdvert())))
            lc.await { it is KeyringUiState.AwaitingBrowser }
            lc.deliverCallback(sealPacketForCurrentStart())
            lc.await { it is KeyringUiState.Ready }
            assertEquals(shown, app.persisted!!.profile.username)
            assertEquals("usr-notes-1", app.persisted!!.profile.id)
        }
    }

    @Test
    fun codeExpiredOverHttpLocksWithRetry() = runBlocking {
        returnCodeExpired = true
        val lc = lifecycle()
        lc.beginSignIn(request(hostedSsoConfig().toAdvert()))
        lc.await { it is KeyringUiState.AwaitingBrowser }
        lc.deliverCallback(sealPacketForCurrentStart())
        val locked = lc.await { it is KeyringUiState.Locked } as KeyringUiState.Locked
        assertTrue(locked.reason.contains("expired", ignoreCase = true))
        assertTrue(locked.allowRetry)
        assertNull(app.persisted)
    }

    @Test
    fun coldRetryRefetchesSsoConfigOverHttp() = runBlocking {
        val lc = lifecycle()
        assertTrue(lc.beginSignIn(request(advert = null, isRetry = true)))
        val awaiting = lc.await { it is KeyringUiState.AwaitingBrowser } as KeyringUiState.AwaitingBrowser
        assertEquals(origin, awaiting.origin)
        assertEquals(1, startCount.get())
    }

    @Test
    fun freshStepUpAppendsPromptLoginWhileKeepingStrictStartJson() = runBlocking {
        val launchedUrls = mutableListOf<String>()
        val lc = lifecycle()

        assertTrue(lc.beginSignIn(request(hostedSsoConfig().toAdvert(), fresh = false) { launchedUrls += it }))
        lc.await { it is KeyringUiState.AwaitingBrowser }
        assertFalse("normal start must not send unknown JSON fields", lastStartHadUnknownField)
        assertFalse("normal sign-in must not force prompt=login", launchedUrls.last().contains("prompt=login"))

        lc.onHostActivityResumed()
        lc.await { it is KeyringUiState.NoCallback }

        assertTrue(lc.beginSignIn(request(hostedSsoConfig().toAdvert(), fresh = true, isRetry = true) { launchedUrls += it }))
        val awaitingFresh = lc.await { it is KeyringUiState.AwaitingBrowser } as KeyringUiState.AwaitingBrowser
        assertFalse("fresh start must still omit unknown JSON fields", lastStartHadUnknownField)
        assertTrue("fresh step-up retry must append prompt=login to authorize URL", launchedUrls.last().contains("&prompt=login"))
        assertTrue(awaitingFresh.fresh)
    }
}
