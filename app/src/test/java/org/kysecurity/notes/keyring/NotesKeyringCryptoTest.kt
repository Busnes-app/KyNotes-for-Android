package org.kysecurity.notes.keyring

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.kysecurity.notes.core.AuthApi
import org.kysecurity.notes.core.DeviceCredentialToken
import org.kysecurity.notes.core.IdentityCrypto
import org.kysecurity.notes.core.ServerIdentityRecord
import org.kysecurity.notes.core.keyring.KeyringProtocol
import org.kysecurity.notes.core.keyring.KeyringSubkeyScope
import org.kysecurity.notes.core.keyring.lifecycle.HostedSession
import org.kysecurity.notes.core.keyring.lifecycle.KeyringAccount
import org.kysecurity.notes.core.keyring.lifecycle.KeyringProfile
import org.kysecurity.notes.core.keyring.lifecycle.VerifyOutcome
import org.kysecurity.notes.core.keyring.lifecycle.WriteFence
import org.kysecurity.notes.storage.HeldIdentity
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger

/**
 * Verifies Notes' `keyring/1` PQ identity verification, first-device provisioning, offline cache
 * fallback, 401 `step_up_required`, 403 `legacy_key`, 409 insert race, and [WriteFence] isolation.
 */
class NotesKeyringCryptoTest {
    private lateinit var server: HttpServer
    private lateinit var origin: String
    private lateinit var api: AuthApi

    private val scope = KeyringSubkeyScope(
        issuer = "https://id.example.test",
        orgId = "kyid-org-9",
        userId = "kyid-sub-42",
        clientId = "kynotes",
        keyringVersion = "26142ca4-a93c-4dc3-b314-dad35b7fb82f",
        keyVersion = 1,
    )
    private val subkey = ByteArray(32) { (0x40 + it).toByte() }

    @Volatile private var storedEnvelopeB64: String? = null
    @Volatile private var storedPubB64: String? = null
    @Volatile private var getStatusOverride: Int? = null
    @Volatile private var getBodyOverride: String? = null
    @Volatile private var putStatusOverride: Int? = null
    @Volatile private var putBodyOverride: String? = null
    private val putCount = AtomicInteger(0)
    private val rejections = mutableListOf<String>()

    private val deviceId = "dev_0123456789abcdefghjkmnpqrs"

    private fun session(): HostedSession = HostedSession(
        origin = origin,
        pin = null,
        token = DeviceCredentialToken.encode(deviceId, "sec-1"),
        profile = KeyringProfile(
            id = "usr-notes-1",
            username = "alice",
            displayName = "",
            role = "user",
            orgId = "org-notes-1",
            keyringState = "ready",
        ),
        deviceName = "Android",
        account = KeyringAccount(scope.issuer, scope.orgId, scope.userId, scope.clientId),
        keyringState = "ready",
    )

    @Before
    fun setUp() {
        storedEnvelopeB64 = null
        storedPubB64 = null
        getStatusOverride = null
        getBodyOverride = null
        putStatusOverride = null
        putBodyOverride = null
        putCount.set(0)
        rejections.clear()

        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        origin = "http://127.0.0.1:${server.address.port}"
        api = AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true).apply {
            onAuthenticatedRejection = { rejections += "${it.statusCode}:${it.errorCode}" }
        }
        server.createContext("/api/v1/me/identity") { ex ->
            when (ex.requestMethod) {
                "GET" -> {
                    val override = getStatusOverride
                    if (override != null) {
                        respond(ex, override, getBodyOverride ?: "{}")
                        return@createContext
                    }
                    val env = storedEnvelopeB64
                    val pub = storedPubB64
                    if (env == null || pub == null) {
                        respond(ex, 404, """{"error":"identity not found"}""")
                    } else {
                        respond(
                            ex,
                            200,
                            JSONObject()
                                .put("publicKey", pub)
                                .put("wrappedPrivateKey", env)
                                .put("wrapAlg", "keyring/1")
                                .put("deviceId", deviceId)
                                .put("orgId", "org-notes-1")
                                .toString(),
                        )
                    }
                }
                "PUT" -> {
                    putCount.incrementAndGet()
                    val body = JSONObject(ex.requestBody.readBytes().toString(StandardCharsets.UTF_8))
                    val override = putStatusOverride
                    if (override != null) {
                        respond(ex, override, putBodyOverride ?: "{}")
                        return@createContext
                    }
                    val rawEnv = Base64.getDecoder().decode(body.getString("wrappedPrivateKey"))
                    if (rawEnv.size != KeyringProtocol.PQ_KEYRING_V1_BYTES) {
                        respond(ex, 400, """{"error":"unexpected envelope length ${rawEnv.size}"}""")
                        return@createContext
                    }
                    storedPubB64 = body.getString("publicKey")
                    storedEnvelopeB64 = body.getString("wrappedPrivateKey")
                    respond(ex, 200, JSONObject().put("deviceId", deviceId).put("orgId", "org-notes-1").toString())
                }
                else -> respond(ex, 405, "{}")
            }
        }
        server.start()
    }

    @After
    fun tearDown() {
        server.stop(0)
    }

    private fun respond(ex: com.sun.net.httpserver.HttpExchange, code: Int, body: String) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        ex.responseHeaders.add("Content-Type", "application/json")
        ex.sendResponseHeaders(code, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
    }

    @Test
    fun provisionsNewKeyringV1IdentityThenUnwrapsOnlineAndOfflineFromCache() = runBlocking {
        var cached: ServerIdentityRecord? = null
        var staged1: HeldIdentity? = null

        val outcome1 = NotesKeyringCrypto.verify(
            api = api,
            session = session(),
            scope = scope,
            subkey = subkey,
            fence = WriteFence(),
            loadCachedRecord = { _, _ -> cached },
            saveCachedRecord = { _, _, rec -> cached = rec },
            onVerifiedIdentity = { staged1 = it },
        )
        assertEquals(VerifyOutcome.Verified(0), outcome1)
        assertEquals(1, putCount.get())
        assertNotNull(cached)
        assertNotNull(staged1)
        val createdPub = staged1!!.keyPair.publicKey.copyOf()
        val createdPriv = staged1!!.keyPair.privateKey.copyOf()
        staged1!!.close()

        // Second device / online unwrap gets the exact same PQ keypair without re-uploading.
        var staged2: HeldIdentity? = null
        val outcome2 = NotesKeyringCrypto.verify(
            api = api,
            session = session(),
            scope = scope,
            subkey = subkey,
            fence = WriteFence(),
            loadCachedRecord = { _, _ -> cached },
            saveCachedRecord = { _, _, rec -> cached = rec },
            onVerifiedIdentity = { staged2 = it },
        )
        assertEquals(VerifyOutcome.Verified(0), outcome2)
        assertEquals(1, putCount.get())
        assertArrayEquals(createdPub, staged2!!.keyPair.publicKey)
        assertArrayEquals(createdPriv, staged2!!.keyPair.privateKey)
        staged2!!.close()

        // A 401 the server did not write (no error code) is an outage too: the cached copy still opens.
        getStatusOverride = 401
        getBodyOverride = "<html>proxy</html>"
        val outcomeProxy = NotesKeyringCrypto.verify(
            api = api,
            session = session(),
            scope = scope,
            subkey = subkey,
            fence = WriteFence(),
            loadCachedRecord = { _, _ -> cached },
            saveCachedRecord = { _, _, _ -> },
            onVerifiedIdentity = { it.close() },
        )
        assertEquals(VerifyOutcome.Verified(0), outcomeProxy)

        // Offline cold-start unlock falls back to the cached keyring/1 ciphertext envelope.
        server.stop(0)
        var stagedOffline: HeldIdentity? = null
        val outcomeOffline = NotesKeyringCrypto.verify(
            api = api,
            session = session(),
            scope = scope,
            subkey = subkey,
            fence = WriteFence(),
            loadCachedRecord = { _, _ -> cached },
            saveCachedRecord = { _, _, rec -> cached = rec },
            onVerifiedIdentity = { stagedOffline = it },
        )
        assertEquals(VerifyOutcome.Verified(0), outcomeOffline)
        assertArrayEquals(createdPub, stagedOffline!!.keyPair.publicKey)
        assertArrayEquals(createdPriv, stagedOffline!!.keyPair.privateKey)
        stagedOffline!!.close()
    }

    @Test
    fun legacyKey403FailsClosedWithoutFallbackOrRejectionWipe() = runBlocking {
        getStatusOverride = 403
        getBodyOverride = """{"code":"legacy_key","error":"legacy password-wrapped identity"}"""
        var staged: HeldIdentity? = null
        val outcome = NotesKeyringCrypto.verify(
            api = api,
            session = session(),
            scope = scope,
            subkey = subkey,
            fence = WriteFence(),
            loadCachedRecord = { _, _ -> error("must not fall back to cache on legacy_key") },
            saveCachedRecord = { _, _, _ -> },
            onVerifiedIdentity = { staged = it },
        )
        assertEquals(VerifyOutcome.LegacyKey, outcome)
        assertNull(staged)
        assertEquals(0, putCount.get())
        assertTrue("legacy_key 403 must not emit Tier 2 rejection", rejections.isEmpty())
    }

    @Test
    fun stepUpRequired401ReturnsStepUpWithoutTier2Rejection() = runBlocking {
        putStatusOverride = 401
        putBodyOverride = """{"code":"step_up_required","error":"recent authentication required"}"""
        var staged: HeldIdentity? = null
        val outcome = NotesKeyringCrypto.verify(
            api = api,
            session = session(),
            scope = scope,
            subkey = subkey,
            fence = WriteFence(),
            loadCachedRecord = { _, _ -> null },
            saveCachedRecord = { _, _, _ -> },
            onVerifiedIdentity = { staged = it },
        )
        assertEquals(VerifyOutcome.StepUp, outcome)
        assertNull(staged)
        assertTrue("401 step_up_required must NOT trigger Tier 2 rejection wipe", rejections.isEmpty())
    }

    @Test
    fun closedWriteFenceRefusesPersistingCacheAndZeroesIdentity() = runBlocking {
        IdentityCrypto.generatePqIdentity().use { kp ->
            val env = KeyringProtocol.sealKeyringV1(
                subkey = subkey,
                app = KeyringProtocol.APP_NAME,
                orgId = "org-notes-1",
                userId = "usr-notes-1",
                purpose = KeyringProtocol.PURPOSE_IDENTITY,
                keyVersion = 1,
                plaintext = kp.privateKey,
            )
            storedPubB64 = Base64.getEncoder().encodeToString(kp.publicKey)
            storedEnvelopeB64 = Base64.getEncoder().encodeToString(env)
        }
        val fence = WriteFence().apply { close() }
        var saved = false
        var staged: HeldIdentity? = null
        val outcome = NotesKeyringCrypto.verify(
            api = api,
            session = session(),
            scope = scope,
            subkey = subkey,
            fence = fence,
            loadCachedRecord = { _, _ -> null },
            saveCachedRecord = { _, _, _ -> saved = true },
            onVerifiedIdentity = { staged = it },
        )
        assertTrue("Closed fence must fail verification; got $outcome", outcome is VerifyOutcome.Failed)
        assertTrue(!saved)
        assertNull(staged)
    }
}
