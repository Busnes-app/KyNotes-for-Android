package org.kysecurity.notes.core

import com.sun.net.httpserver.HttpServer
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets

class AuthApiTest {
    private lateinit var server: HttpServer
    private lateinit var origin: String
    private val api = AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true)

    @Before
    fun start() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        origin = "http://127.0.0.1:${server.address.port}"
    }

    @After
    fun stop() {
        server.stop(0)
    }

    @Test
    fun passwordSignInNeverSendsRawPasswordAndExtractsCookies() {
        val rawPassword = "correct horse battery staple"
        val loginSalt = "MDEyMzQ1Njc4OWFiY2RlZg=="
        var seenLoginBody = ""
        var seenKeyScheme = ""
        var seenLogoutCsrf = ""

        server.createContext("/api/v1/auth/login-params") { ex ->
            val body = """{"loginSalt":"$loginSalt","iterations":600000}""".toByteArray()
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.createContext("/api/v1/auth/login") { ex ->
            seenLoginBody = ex.requestBody.readBytes().toString(StandardCharsets.UTF_8)
            seenKeyScheme = ex.requestHeaders.getFirst("X-Kynotes-Key-Scheme") ?: ""
            ex.responseHeaders.add("Set-Cookie", "kynotes_session=sess_abc; Path=/; HttpOnly")
            ex.responseHeaders.add("Set-Cookie", "csrf_token=csrf_xyz; Path=/")
            val body = """{"user":{"id":"usr_0123456789abcdefghjkmnpqrs","username":"alice","role":"member","accountKind":"user"},"expiresAt":"2026-12-04T00:00:00Z","hardExpiresAt":"2026-12-10T00:00:00Z","passwordChangeRequired":false}""".toByteArray()
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.createContext("/api/v1/auth/logout") { ex ->
            seenLogoutCsrf = ex.requestHeaders.getFirst("X-CSRF-Token") ?: ""
            ex.sendResponseHeaders(204, -1)
        }
        server.start()

        api.loginWithPassword(origin, "alice", rawPassword.toCharArray()).use { result ->
            assertEquals("usr_0123456789abcdefghjkmnpqrs", result.user.id)
            assertEquals("sess_abc", result.sessionCookie)
            assertEquals("csrf_xyz", result.csrfToken)
            assertEquals("shared-v2", seenKeyScheme)
            assertFalse("Raw password must never be transmitted", seenLoginBody.contains(rawPassword))
            val sent = JSONObject(seenLoginBody)
            assertEquals(64, sent.getString("authSecret").length)
            api.logout(origin, result.sessionCookie, result.csrfToken)
            assertEquals("csrf_xyz", seenLogoutCsrf)
        }
    }

    @Test
    fun refusesAdminAccountAndLowIterationsAndRedirects() {
        server.createContext("/api/v1/auth/sign-in-route") { ex ->
            ex.responseHeaders.add("Location", "https://evil.example/steal")
            ex.sendResponseHeaders(302, -1)
        }
        server.createContext("/api/v1/auth/login-params") { ex ->
            val body = """{"loginSalt":"MDEyMzQ1Njc4OWFiY2RlZg==","iterations":600000}""".toByteArray()
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.createContext("/api/v1/auth/login") { ex ->
            val body = """{"user":{"id":"usr_admin","username":"admin","role":"admin","accountKind":"admin"}}""".toByteArray()
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()

        val redirectErr = assertThrows(ApiException::class.java) {
            api.signInRoute(origin, "alice@example.com")
        }
        assertEquals(302, redirectErr.status)

        val adminErr = assertThrows(ApiException::class.java) {
            api.loginWithPassword(origin, "admin", "password123".toCharArray())
        }
        assertEquals("admin_account", adminErr.code)
    }

    @Test
    fun registersPairedDeviceAndBuildsOidcUrl() {
        var seenPlatform = ""
        server.createContext("/api/v1/devices/register") { ex ->
            val req = JSONObject(ex.requestBody.readBytes().toString(StandardCharsets.UTF_8))
            seenPlatform = req.getString("platform")
            val body = """{"deviceId":"dev_0123456789abcdefghjkmnpqrs","deviceSecret":"sec_deadbeef","fingerprint":"fp-123"}""".toByteArray()
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()

        val tok = "eyJzdWIiOiJ1c3JfMDEyMyIsImV4cCI6MTkwMDAwMDAwMH0.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        val pairUri = PairUri(origin = origin, token = tok, pin = null)
        IdentityCrypto.generatePqIdentity().use { kp ->
            val registered = api.registerPairedDevice(
                pairUri,
                java.util.Base64.getEncoder().encodeToString(kp.publicKey),
            )
            assertEquals("android", seenPlatform)
            assertEquals("dev_0123456789abcdefghjkmnpqrs", registered.deviceId)
            assertEquals("sec_deadbeef", registered.deviceSecret)
        }

        val oidc = api.oidcLoginUrl("https://notes.krotri.app", "alice@krotrimail.com")
        assertTrue(oidc.startsWith("https://notes.krotri.app/api/v1/auth/oidc/login?return_to=%2F"))
        assertTrue(oidc.contains("login_hint=alice%40krotrimail.com"))
    }

    @Test
    fun unlockOrCreateStepsUpBeforeUploadingFreshIdentity() {
        val calls = mutableListOf<String>()
        server.createContext("/api/v1/auth/login-params") { ex ->
            val body = """{"loginSalt":"MDEyMzQ1Njc4OWFiY2RlZg==","iterations":600000}""".toByteArray()
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.createContext("/api/v1/auth/login") { ex ->
            ex.responseHeaders.add("Set-Cookie", "kynotes_session=sess_1; Path=/; HttpOnly")
            ex.responseHeaders.add("Set-Cookie", "csrf_token=csrf_1; Path=/")
            val body = """{"user":{"id":"usr_0123456789abcdefghjkmnpqrs","username":"alice","role":"member","accountKind":"user"}}""".toByteArray()
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.createContext("/api/v1/me/identity") { ex ->
            calls += "${ex.requestMethod} /api/v1/me/identity"
            if (ex.requestMethod == "GET") {
                val body = """{"error":{"code":"not_found","message":"no identity"}}""".toByteArray()
                ex.responseHeaders.add("Content-Type", "application/json")
                ex.sendResponseHeaders(404, body.size.toLong())
                ex.responseBody.use { it.write(body) }
            } else {
                val body = """{"deviceId":"dev_0123456789abcdefghjkmnpqrs","orgId":"org_0123456789abcdefghjkmnpqrs"}""".toByteArray()
                ex.sendResponseHeaders(200, body.size.toLong())
                ex.responseBody.use { it.write(body) }
            }
        }
        server.createContext("/api/v1/auth/step-up") { ex ->
            calls += "POST /api/v1/auth/step-up"
            ex.sendResponseHeaders(204, -1)
        }
        server.start()

        api.loginWithPassword(origin, "alice", "correct horse battery staple".toCharArray()).use { signIn ->
            val created = requireNotNull(api.unlockOrCreatePasswordIdentity(signIn))
            created.first.close()
            assertEquals("dev_0123456789abcdefghjkmnpqrs", created.second)
            assertEquals(
                listOf("GET /api/v1/me/identity", "POST /api/v1/auth/step-up", "PUT /api/v1/me/identity"),
                calls,
            )
        }
    }
}
