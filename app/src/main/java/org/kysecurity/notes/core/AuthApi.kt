package org.kysecurity.notes.core

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONException
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.URI
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.security.cert.CertificateException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

enum class SignInRouteKind { PASSWORD, SSO }

data class SsoConfig(
    val enabled: Boolean,
    val issuerUrl: String,
    val providerName: String,
)

data class LoginParams(
    val loginSalt: String,
    val iterations: Int,
)

data class UserProfile(
    val id: String,
    val username: String,
    val role: String,
    val accountKind: String,
    val tenancy: String?,
)

data class ServerIdentityRecord(
    val deviceId: String,
    val orgId: String,
    val publicKeyBase64: String,
    val wrapAlg: String,
    val wrappedPrivateKeyBase64: String?,
    val recoveryId: String?,
)

data class PasswordSignInResult(
    val origin: String,
    val user: UserProfile,
    val sessionCookie: String,
    val csrfToken: String,
    val expiresAt: String,
    val hardExpiresAt: String,
    val passwordChangeRequired: Boolean,
    val identity: ServerIdentityRecord?,
    val authSecret: String,
    val userKek: ByteArray,
) : AutoCloseable {
    val hasIdentity: Boolean get() = identity != null
    val identityDeviceId: String? get() = identity?.deviceId
    val identityOrgId: String? get() = identity?.orgId

    override fun close() {
        userKek.fill(0)
    }
}

data class PairedDeviceResult(
    val origin: String,
    val pin: String?,
    val deviceId: String,
    val deviceSecret: String,
    val fingerprint: String,
)

class ApiException(
    val status: Int,
    val code: String?,
    override val message: String,
) : IOException(message)

/**
 * Pure-JVM HTTP client for KyNotes-server authentication and device pairing endpoints.
 *
 * Every network connection passes through [open] with redirects disabled (`instanceFollowRedirects = false`)
 * and HTTPS protected by [tls]. All server responses are treated as untrusted input with bounded reads.
 */
class AuthApi(
    private val tls: Tls,
    private val allowLoopbackHttp: Boolean = false,
    private val connectTimeoutMs: Int = 15_000,
    private val readTimeoutMs: Int = 20_000,
) {
    fun ssoConfig(rawOrigin: String, pin: String? = null): SsoConfig {
        val origin = requireOrigin(rawOrigin)
        val res = send(origin, "GET", "/api/v1/auth/sso-config", pin = pin)
        if (res.status !in 200..299) throw toApiException(res)
        val json = parseJson(res.body)
        return SsoConfig(
            enabled = json.optBoolean("enabled", false),
            issuerUrl = json.optString("issuerUrl", ""),
            providerName = json.optString("providerName", ""),
        )
    }

    fun signInRoute(rawOrigin: String, email: String, pin: String? = null): SignInRouteKind {
        val origin = requireOrigin(rawOrigin)
        val payload = JSONObject().put("email", email.trim()).toString()
        val res = send(origin, "POST", "/api/v1/auth/sign-in-route", body = payload, pin = pin)
        if (res.status == 404) {
            // Multi-tenant hosted cells gate sign-in-route as single-mode-only; check SSO config instead.
            return if (ssoConfig(origin, pin).enabled) SignInRouteKind.SSO else SignInRouteKind.PASSWORD
        }
        if (res.status !in 200..299) throw toApiException(res)
        return when (parseJson(res.body).optString("kind")) {
            "sso" -> SignInRouteKind.SSO
            "password" -> SignInRouteKind.PASSWORD
            else -> throw ApiException(res.status, "invalid_response", "Server returned an unknown sign-in route")
        }
    }

    fun loginParams(rawOrigin: String, username: String, pin: String? = null): LoginParams {
        val origin = requireOrigin(rawOrigin)
        val payload = JSONObject().put("username", username.trim()).toString()
        val res = send(origin, "POST", "/api/v1/auth/login-params", body = payload, pin = pin)
        if (res.status !in 200..299) throw toApiException(res)
        val json = parseJson(res.body)
        val salt = json.optString("loginSalt", "")
        val iterations = json.optInt("iterations", 0)
        if (salt.isEmpty() || iterations <= 0) {
            throw ApiException(res.status, "invalid_response", "Server returned incomplete login parameters")
        }
        return LoginParams(loginSalt = salt, iterations = iterations)
    }

    fun loginWithPassword(
        rawOrigin: String,
        username: String,
        password: CharArray,
        pin: String? = null,
    ): PasswordSignInResult {
        val origin = requireOrigin(rawOrigin)
        val cleanUser = username.trim()
        require(cleanUser.isNotEmpty()) { "Enter your username or email" }
        val params = loginParams(origin, cleanUser, pin)
        val keys = LoginDerivation.deriveLoginKeys(password, params.loginSalt, params.iterations)
        try {
            val payload = JSONObject()
                .put("username", cleanUser)
                .put("authSecret", keys.authSecret)
                .toString()
            val res = send(origin, "POST", "/api/v1/auth/login", body = payload, pin = pin)
            if (res.status !in 200..299) {
                keys.close()
                throw toApiException(res)
            }
            val json = parseJson(res.body)
            val userObj = json.optJSONObject("user")
                ?: throw ApiException(res.status, "invalid_response", "Server omitted user profile")
            val accountKind = userObj.optString("accountKind", "")
            if (accountKind != "user") {
                keys.close()
                throw ApiException(
                    403,
                    "admin_account",
                    "Administrator accounts cannot open notes; sign in with your everyday account.",
                )
            }
            val sessionCookie = res.cookies["kynotes_session"]
                ?: throw ApiException(res.status, "missing_session", "Server did not issue a session cookie")
            val csrfToken = res.cookies["csrf_token"] ?: ""
            val identityObj = json.optJSONObject("identity")
            val identityRecord = identityObj?.let { parseIdentityRecord(it) }
            val user = UserProfile(
                id = userObj.optString("id", ""),
                username = userObj.optString("username", cleanUser).ifBlank { cleanUser },
                role = userObj.optString("role", "member"),
                accountKind = accountKind,
                tenancy = userObj.optString("tenancy", "").ifBlank { null },
            )
            return PasswordSignInResult(
                origin = origin,
                user = user,
                sessionCookie = sessionCookie,
                csrfToken = csrfToken,
                expiresAt = json.optString("expiresAt", ""),
                hardExpiresAt = json.optString("hardExpiresAt", ""),
                passwordChangeRequired = json.optBoolean("passwordChangeRequired", false),
                identity = identityRecord,
                authSecret = keys.authSecret,
                userKek = keys.userKek,
            )
        } catch (t: Throwable) {
            keys.close()
            throw t
        }
    }

    fun registerPairedDevice(
        pairUri: PairUri,
        publicKeyBase64: String,
        platform: String = "android",
        labelCiphertextBase64: String = "",
    ): PairedDeviceResult {
        val origin = requireOrigin(pairUri.origin)
        val payload = JSONObject()
            .put("pairingToken", pairUri.token)
            .put("publicKey", publicKeyBase64)
            .put("platform", platform)
            .put("labelCiphertext", labelCiphertextBase64)
            .toString()
        val res = send(origin, "POST", "/api/v1/devices/register", body = payload, pin = pairUri.pin)
        if (res.status !in 200..299) throw toApiException(res)
        val json = parseJson(res.body)
        val deviceId = json.optString("deviceId", "")
        val deviceSecret = json.optString("deviceSecret", "")
        val fingerprint = json.optString("fingerprint", "")
        if (deviceId.isEmpty() || deviceSecret.isEmpty()) {
            throw ApiException(res.status, "invalid_response", "Server returned incomplete device registration")
        }
        return PairedDeviceResult(
            origin = origin,
            pin = pairUri.pin,
            deviceId = deviceId,
            deviceSecret = deviceSecret,
            fingerprint = fingerprint,
        )
    }

    /** Exchanges a store-reviewer code at the compiled-in demo review helper with no device credentials. */
    fun exchangeReviewCode(
        endpointOrigin: String,
        path: String,
        code: String,
        app: String = "kynotes",
    ): JSONObject {
        val origin = requireOrigin(endpointOrigin)
        val payload = JSONObject()
            .put("code", code)
            .put("app", app)
            .toString()
        val res = send(origin, "POST", path, body = payload)
        if (res.status !in 200..299) throw toApiException(res)
        return parseJson(res.body)
    }

    fun fetchSession(rawOrigin: String, sessionCookie: String, pin: String? = null): Pair<UserProfile, String> {
        val origin = requireOrigin(rawOrigin)
        val res = send(
            origin,
            "GET",
            "/api/v1/auth/session",
            headers = mapOf("Cookie" to "kynotes_session=$sessionCookie"),
            pin = pin,
        )
        if (res.status !in 200..299) throw toApiException(res)
        val json = parseJson(res.body)
        val userObj = json.optJSONObject("user")
            ?: throw ApiException(res.status, "invalid_response", "Server omitted user profile")
        val profile = UserProfile(
            id = userObj.optString("id", ""),
            username = userObj.optString("username", ""),
            role = userObj.optString("role", "member"),
            accountKind = userObj.optString("accountKind", "user"),
            tenancy = userObj.optString("tenancy", "").ifBlank { null },
        )
        return profile to (res.cookies["csrf_token"] ?: "")
    }

    fun logout(rawOrigin: String, sessionCookie: String, csrfToken: String, pin: String? = null) {
        val origin = requireOrigin(rawOrigin)
        val cookieHeader = if (csrfToken.isNotEmpty()) {
            "kynotes_session=$sessionCookie; csrf_token=$csrfToken"
        } else {
            "kynotes_session=$sessionCookie"
        }
        val headers = buildMap {
            put("Cookie", cookieHeader)
            if (csrfToken.isNotEmpty()) put("X-CSRF-Token", csrfToken)
        }
        val res = send(origin, "POST", "/api/v1/auth/logout", headers = headers, pin = pin)
        if (res.status !in 200..299 && res.status != 401) throw toApiException(res)
    }

    fun myIdentity(rawOrigin: String, sessionCookie: String, pin: String? = null): ServerIdentityRecord? {
        val origin = requireOrigin(rawOrigin)
        val res = send(
            origin,
            "GET",
            "/api/v1/me/identity",
            headers = mapOf("Cookie" to "kynotes_session=$sessionCookie"),
            pin = pin,
        )
        if (res.status == 404) return null
        if (res.status !in 200..299) throw toApiException(res)
        return parseIdentityRecord(parseJson(res.body))
    }

    fun stepUpPassword(
        rawOrigin: String,
        sessionCookie: String,
        csrfToken: String,
        authSecret: String,
        pin: String? = null,
    ) {
        val origin = requireOrigin(rawOrigin)
        val payload = JSONObject().put("authSecret", authSecret).toString()
        val cookieHeader = if (csrfToken.isNotEmpty()) {
            "kynotes_session=$sessionCookie; csrf_token=$csrfToken"
        } else {
            "kynotes_session=$sessionCookie"
        }
        val headers = buildMap {
            put("Cookie", cookieHeader)
            if (csrfToken.isNotEmpty()) put("X-CSRF-Token", csrfToken)
        }
        val res = send(origin, "POST", "/api/v1/auth/step-up", body = payload, headers = headers, pin = pin)
        if (res.status !in 200..299) throw toApiException(res)
    }

    fun uploadPasswordIdentity(
        rawOrigin: String,
        sessionCookie: String,
        csrfToken: String,
        publicKeyBase64: String,
        wrappedPrivateKeyBase64: String,
        pin: String? = null,
    ): Pair<String, String> {
        val origin = requireOrigin(rawOrigin)
        val payload = JSONObject()
            .put("publicKey", publicKeyBase64)
            .put("wrapAlg", IdentityCrypto.IDENTITY_WRAP_ALG)
            .put("wrappedPrivateKey", wrappedPrivateKeyBase64)
            .toString()
        val cookieHeader = if (csrfToken.isNotEmpty()) {
            "kynotes_session=$sessionCookie; csrf_token=$csrfToken"
        } else {
            "kynotes_session=$sessionCookie"
        }
        val headers = buildMap {
            put("Cookie", cookieHeader)
            if (csrfToken.isNotEmpty()) put("X-CSRF-Token", csrfToken)
        }
        val res = send(origin, "PUT", "/api/v1/me/identity", body = payload, headers = headers, pin = pin)
        if (res.status !in 200..299) throw toApiException(res)
        val json = parseJson(res.body)
        val deviceId = json.optString("deviceId", "")
        if (!Ids.isValid("dev", deviceId)) {
            throw ApiException(res.status, "invalid_response", "Server returned invalid identity device ID")
        }
        return deviceId to json.optString("orgId", "")
    }

    /**
     * Unwraps the account's server-held password identity or creates and uploads a new PQ
     * identity if none exists yet, verifying the unwrapped public key matches the server listing.
     */
    fun unlockOrCreatePasswordIdentity(
        signIn: PasswordSignInResult,
        pin: String? = null,
    ): Triple<IdentityKeyPair, String, String>? {
        val existing = signIn.identity ?: myIdentity(signIn.origin, signIn.sessionCookie, pin)
        if (existing != null) {
            if (existing.wrapAlg != IdentityCrypto.IDENTITY_WRAP_ALG || existing.wrappedPrivateKeyBase64.isNullOrEmpty()) {
                return null
            }
            val wrapped = java.util.Base64.getDecoder().decode(existing.wrappedPrivateKeyBase64)
            val serverPub = java.util.Base64.getDecoder().decode(existing.publicKeyBase64)
            val unwrapped = IdentityCrypto.unwrapIdentity(signIn.userKek, wrapped, signIn.user.id)
            if (!java.security.MessageDigest.isEqual(unwrapped.publicKey, serverPub)) {
                unwrapped.close()
                throw java.security.GeneralSecurityException("Unwrapped identity does not match server public key")
            }
            return Triple(unwrapped, existing.deviceId, existing.orgId)
        }
        val fresh = IdentityCrypto.generatePqIdentity()
        val wrapped = IdentityCrypto.wrapIdentity(signIn.userKek, fresh.privateKey, signIn.user.id)
        val b64 = java.util.Base64.getEncoder()
        return try {
            stepUpPassword(
                rawOrigin = signIn.origin,
                sessionCookie = signIn.sessionCookie,
                csrfToken = signIn.csrfToken,
                authSecret = signIn.authSecret,
                pin = pin,
            )
            val (deviceId, orgId) = uploadPasswordIdentity(
                rawOrigin = signIn.origin,
                sessionCookie = signIn.sessionCookie,
                csrfToken = signIn.csrfToken,
                publicKeyBase64 = b64.encodeToString(fresh.publicKey),
                wrappedPrivateKeyBase64 = b64.encodeToString(wrapped),
                pin = pin,
            )
            Triple(fresh, deviceId, orgId)
        } catch (t: Throwable) {
            fresh.close()
            throw t
        }
    }

    private fun parseIdentityRecord(json: JSONObject): ServerIdentityRecord = ServerIdentityRecord(
        deviceId = json.optString("deviceId", ""),
        orgId = json.optString("orgId", ""),
        publicKeyBase64 = json.optString("publicKey", ""),
        wrapAlg = json.optString("wrapAlg", ""),
        wrappedPrivateKeyBase64 = json.optString("wrappedPrivateKey", "").ifBlank { null },
        recoveryId = json.optString("recoveryId", "").ifBlank { null },
    )

    fun oidcLoginUrl(rawOrigin: String, emailHint: String? = null): String {
        val origin = requireOrigin(rawOrigin)
        val hint = emailHint?.trim()?.takeIf { it.isNotEmpty() }
        val suffix = if (hint != null) {
            "&login_hint=" + URLEncoder.encode(hint, StandardCharsets.UTF_8.name())
        } else {
            ""
        }
        return "$origin/api/v1/auth/oidc/login?return_to=%2F$suffix"
    }

    private fun requireOrigin(raw: String): String =
        PairUri.parseOrigin(raw, allowLoopbackHttp)
            ?: throw IllegalArgumentException("Server address must be a bare HTTPS origin")

    internal data class RawResponse(
        val status: Int,
        val body: String,
        val bodyBytes: ByteArray,
        val headers: Map<String, String>,
        val cookies: Map<String, String>,
    )

    private val clients = ConcurrentHashMap<String, OkHttpClient>()

    internal fun sendRaw(
        rawOrigin: String,
        method: String,
        path: String,
        bodyBytes: ByteArray? = null,
        contentType: String = "application/json; charset=utf-8",
        accept: String = "application/json",
        headers: Map<String, String> = emptyMap(),
        pin: String? = null,
        maxResponseBytes: Int = MAX_RESPONSE_BYTES,
    ): RawResponse {
        val origin = requireOrigin(rawOrigin)
        val fullUrl = origin + path
        val uri = URI(fullUrl)
        val client = clientFor(uri, pin)
        val reqBuilder = Request.Builder()
            .url(fullUrl)
            .header("Accept", accept)
        if (method in setOf("POST", "PUT", "PATCH", "DELETE")) {
            reqBuilder.header("X-Kynotes-Key-Scheme", KEY_SCHEME)
        }
        for ((k, v) in headers) reqBuilder.header(k, v)
        val requestBody = when {
            bodyBytes != null -> bodyBytes.toRequestBody(contentType.toMediaType())
            method in setOf("POST", "PUT", "PATCH") -> ByteArray(0).toRequestBody(null)
            else -> null
        }
        reqBuilder.method(method, requestBody)
        client.newCall(reqBuilder.build()).execute().use { response ->
            val bytes = response.body.byteStream().use { readBoundedBytes(it, maxResponseBytes) }
            val flatHeaders = LinkedHashMap<String, String>()
            for (name in response.headers.names()) {
                val first = response.headers.values(name).firstOrNull()
                if (first != null) flatHeaders[name.lowercase()] = first
            }
            val cookies = parseSetCookieValues(response.headers.values("Set-Cookie"))
            return RawResponse(
                status = response.code,
                body = String(bytes, StandardCharsets.UTF_8),
                bodyBytes = bytes,
                headers = flatHeaders,
                cookies = cookies,
            )
        }
    }

    private fun send(
        origin: String,
        method: String,
        path: String,
        body: String? = null,
        headers: Map<String, String> = emptyMap(),
        pin: String? = null,
    ): RawResponse = sendRaw(
        rawOrigin = origin,
        method = method,
        path = path,
        bodyBytes = body?.toByteArray(StandardCharsets.UTF_8),
        headers = headers,
        pin = pin,
    )

    private fun clientFor(uri: URI, pin: String?): OkHttpClient {
        val scheme = uri.scheme.orEmpty().lowercase()
        val host = uri.host.orEmpty().lowercase()
        val key = "$scheme|$host|${pin.orEmpty()}"
        return clients.computeIfAbsent(key) {
            val builder = OkHttpClient.Builder()
                .connectTimeout(connectTimeoutMs.toLong(), TimeUnit.MILLISECONDS)
                .readTimeout(readTimeoutMs.toLong(), TimeUnit.MILLISECONDS)
                .followRedirects(false)
                .followSslRedirects(false)
            if (scheme == "https") {
                val ctx = tls.contextFor(host, pin)
                if (ctx != null) {
                    builder.sslSocketFactory(ctx.socketFactory, ctx.trustManager)
                } else if (!allowLoopbackHttp) {
                    throw CertificateException("Missing TLS policy for $host")
                }
            }
            builder.build()
        }
    }

    private fun readBoundedBytes(stream: InputStream, maxBytes: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        while (true) {
            val read = stream.read(buf)
            if (read < 0) break
            total += read
            if (total > maxBytes) {
                throw IOException("Server response exceeded $maxBytes bytes")
            }
            out.write(buf, 0, read)
        }
        return out.toByteArray()
    }

    private fun parseJson(text: String): JSONObject = try {
        JSONObject(text)
    } catch (e: JSONException) {
        throw ApiException(502, "invalid_json", "Server returned malformed JSON")
    }

    private fun toApiException(res: RawResponse): ApiException {
        val parsed = try {
            JSONObject(res.body).optJSONObject("error")
        } catch (_: JSONException) {
            null
        }
        val code = parsed?.optString("code", "")?.ifBlank { null }
        val message = parsed?.optString("message", "")?.ifBlank { null }
            ?: "Server returned HTTP ${res.status}"
        return ApiException(status = res.status, code = code, message = message)
    }

    private fun parseSetCookieValues(values: List<String>): Map<String, String> {
        val out = LinkedHashMap<String, String>()
        for (raw in values) {
            val pair = raw.substringBefore(';').trim()
            val eq = pair.indexOf('=')
            if (eq > 0) {
                val cookieName = pair.substring(0, eq).trim()
                val cookieVal = pair.substring(eq + 1).trim()
                out[cookieName] = cookieVal
            }
        }
        return out
    }

    companion object {
        const val KEY_SCHEME = "shared-v2"
        const val HOSTED_ORIGIN = "https://notes.krotri.app"
        private const val MAX_RESPONSE_BYTES = 1024 * 1024
    }
}
