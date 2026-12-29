package org.kysecurity.notes.core

import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import org.kysecurity.notes.core.keyring.KeyringBinding
import org.kysecurity.notes.core.keyring.KeyringProtocol
import org.kysecurity.notes.core.keyring.lifecycle.RequestOrder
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
    val clientId: String = "",
    val hosted: Boolean = false,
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

data class NativeKeyringStartResponse(
    val authorizeUrl: String,
    val state: String,
)

data class NativeKeyringExchangeResponse(
    val deviceId: String,
    val deviceSecret: String,
    val userId: String,
    val orgId: String,
    val handoffExpected: Boolean,
    /** The person's name to show, or empty if the server sends none. */
    val username: String = "",
)

enum class SessionCheckStatus {
    VALID,
    REVOKED,
    EXPIRED,
    UNAUTHENTICATED,
    TRANSIENT_ERROR,
}

/**
 * Encodes/decodes `(deviceId, deviceSecret)` as an opaque token string for the app-neutral
 * keyring lifecycle (`SessionIdentity(origin, token)`). Never logged.
 */
object DeviceCredentialToken {
    private const val SEP = '\u0000'

    fun encode(deviceId: String, deviceSecret: String): String =
        if (deviceId.isEmpty() || deviceSecret.isEmpty()) "" else "$deviceId$SEP$deviceSecret"

    fun decode(token: String): Pair<String, String>? {
        val idx = token.indexOf(SEP)
        if (idx <= 0 || idx >= token.length - 1) return null
        val id = token.substring(0, idx)
        val secret = token.substring(idx + 1)
        if (id.isEmpty() || secret.isEmpty() || SEP in secret) return null
        return id to secret
    }
}

/**
 * Event emitted by [AuthApi] whenever a device-authenticated HTTP call receives a `401` or `403`
 * response (excluding `403 legacy_key`, `403 reauthentication_required`, and `401/403 step_up_required`).
 * Observed centrally by `SignInController` / `KeyringLifecycle`, which decide whether it pauses the session.
 */
data class AuthenticatedRejection(
    val origin: String,
    val credentialToken: String,
    val statusCode: Int,
    /** Null when the answer was not the server's own, such as a proxy's error page. */
    val errorCode: String?,
    /** [RequestOrder] taken when the request started. */
    val order: Long,
)

/** A server this build may never contact, such as production from a staging build. */
class DeniedOriginException : SecurityException("This build can't sign in to that server.")

class ApiException(
    val status: Int,
    val code: String?,
    override val message: String,
    /** False when something in between answered, such as a proxy's 404 page. [status] is still what it said. */
    val fromServer: Boolean = true,
) : IOException(message) {
    /**
     * The status to act on. An answer that is not the server's own is an outage, and so is a paused
     * organization or person: neither ever drops or moves an edit. A request the server gave up waiting
     * for (408, slow network) says nothing about the edit either, so it is tried again.
     */
    val verdict: Int get() = when {
        !fromServer -> 502
        status == 403 && code == "org_not_active" -> 503
        status == 408 -> 503
        else -> status
    }
}

/**
 * Pure-JVM HTTP client for KyNotes-server authentication, native keyring handoff, and device pairing endpoints.
 *
 * Every network connection passes through [sendRaw] with redirects disabled (`followRedirects = false`)
 * and HTTPS protected by [tls]. All server responses are treated as untrusted input with bounded reads.
 */
class AuthApi(
    private val tls: Tls,
    private val allowLoopbackHttp: Boolean = false,
    private val connectTimeoutMs: Int = 15_000,
    private val readTimeoutMs: Int = 20_000,
    /** Checked before every request and every sign-in URL: a denied origin is never contacted. */
    private val deniesOrigin: (String) -> Boolean = { false },
) {
    /** Centralized observer invoked on device-authenticated `401`/`403` responses across all callers. */
    @Volatile
    var onAuthenticatedRejection: ((AuthenticatedRejection) -> Unit)? = null

    /** Invoked on device-authenticated JSON successes, with the request's [RequestOrder]. */
    @Volatile
    var onAuthenticatedSuccess: ((origin: String, credentialToken: String, order: Long) -> Unit)? = null

    fun notifyAuthenticatedRejection(
        origin: String,
        credentialToken: String,
        statusCode: Int,
        errorCode: String?,
        order: Long,
    ) {
        if (credentialToken.isEmpty()) return
        if (statusCode != 401 && statusCode != 403) return
        if (statusCode == 403 && (errorCode == "reauthentication_required" || errorCode == "legacy_key")) return
        if ((statusCode == 401 || statusCode == 403) && errorCode == "step_up_required") return
        val normalizedOrigin = PairUri.parseOrigin(origin, allowLoopbackHttp) ?: origin.trim().trimEnd('/')
        onAuthenticatedRejection?.invoke(
            AuthenticatedRejection(
                origin = normalizedOrigin,
                credentialToken = credentialToken,
                statusCode = statusCode,
                errorCode = errorCode,
                order = order,
            ),
        )
    }

    fun ssoConfig(rawOrigin: String, pin: String? = null): SsoConfig {
        val origin = requireOrigin(rawOrigin)
        val res = send(origin, "GET", "/api/v1/auth/sso-config", pin = pin)
        if (res.status !in 200..299) throw toApiException(res)
        val json = parseJson(res.body)
        return SsoConfig(
            enabled = json.optBoolean("enabled", false),
            issuerUrl = json.optString("issuerUrl", ""),
            providerName = json.optString("providerName", ""),
            clientId = json.optString("clientId", ""),
            hosted = json.optBoolean("hosted", false),
        )
    }

    fun signInRoute(rawOrigin: String, email: String, pin: String? = null): SignInRouteKind {
        val origin = requireOrigin(rawOrigin)
        val payload = JSONObject().put("email", email.trim()).toString()
        val res = send(origin, "POST", "/api/v1/auth/sign-in-route", body = payload, pin = pin)
        if (res.status == 404) {
            // Multi-tenant hosted cells gate sign-in-route as single-mode-only; check SSO config instead.
            val cfg = ssoConfig(origin, pin)
            return if (cfg.enabled || cfg.hosted) SignInRouteKind.SSO else SignInRouteKind.PASSWORD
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
        var session = "" to ""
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
            session = res.cookies["kynotes_session"].orEmpty() to res.cookies["csrf_token"].orEmpty()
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
            // The server signed in, but this sign-in can't be used.
            if (session.first.isNotEmpty()) runCatching { logout(origin, session.first, session.second, pin) }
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

    /**
     * Wave 3 native keyring start (`POST /api/v1/auth/native/oidc/start`, spec §2.3 step 3).
     * Never uses GET so `keyring_pk` never reaches an access log.
     * Strict JSON schema matching `kynotes-server` (`DisallowUnknownFields`).
     */
    fun startNativeKeyringSignIn(
        rawOrigin: String,
        keyringPk: String,
        codeChallenge: String,
        pin: String? = null,
    ): NativeKeyringStartResponse {
        val origin = requireOrigin(rawOrigin)
        require(keyringPk.length == KeyringProtocol.XWING_PK_B64_LEN) { "Invalid X-Wing public key." }
        require(codeChallenge.isNotBlank()) { "Missing PKCE code_challenge." }
        val payload = JSONObject()
            .put("keyring_pk", keyringPk)
            .put("code_challenge", codeChallenge)
            .put("code_challenge_method", "S256")
            .toString()
        val res = send(origin, "POST", "/api/v1/auth/native/oidc/start", body = payload, pin = pin)
        if (res.status == 429) {
            throw ApiException(429, "rate_limited", "Too many sign-in attempts. Wait a minute and try again.")
        }
        if (res.status !in 200..299) throw toApiException(res)
        val json = parseJson(res.body)
        val authorizeUrl = json.optString("authorize_url", "")
        val state = json.optString("state", "")
        if (authorizeUrl.isBlank() || state.isBlank()) {
            throw ApiException(502, "invalid_response", "Incomplete native sign-in start response")
        }
        if (deniesOrigin(authorizeUrl)) throw DeniedOriginException()
        return NativeKeyringStartResponse(authorizeUrl = authorizeUrl, state = state)
    }

    /**
     * Wave 3 native keyring code exchange (`POST /api/v1/auth/native/oidc/exchange`, spec §2.3 step 7).
     * Never transmits `#kh=` to the app server.
     */
    fun exchangeNativeKeyringCode(
        rawOrigin: String,
        code: String,
        state: String,
        codeVerifier: String,
        keyringPk: String,
        devicePublicKeyBase64: String,
        labelCiphertextBase64: String = "",
        pin: String? = null,
    ): NativeKeyringExchangeResponse {
        val origin = requireOrigin(rawOrigin)
        val payload = JSONObject()
            .put("code", code)
            .put("state", state)
            .put("code_verifier", codeVerifier)
            .put("keyring_pk", keyringPk)
            .put("device_public_key", devicePublicKeyBase64)
            .put("label_ciphertext", labelCiphertextBase64)
            .toString()
        val res = send(origin, "POST", "/api/v1/auth/native/oidc/exchange", body = payload, pin = pin)
        if (res.status !in 200..299) throw toApiException(res)
        val json = parseJson(res.body)
        val deviceId = json.optString("device_id", "")
        val deviceSecret = json.optString("device_secret", "")
        val userId = json.optString("user_id", "")
        val orgId = json.optString("org_id", "")
        if (deviceId.isBlank() || deviceSecret.isBlank() || userId.isBlank() || orgId.isBlank()) {
            throw ApiException(502, "invalid_response", "Incomplete native sign-in exchange response")
        }
        return NativeKeyringExchangeResponse(
            deviceId = deviceId,
            deviceSecret = deviceSecret,
            userId = userId,
            orgId = orgId,
            handoffExpected = json.optBoolean("handoff_expected", false),
            // Only shown. Never what an account is told apart by.
            username = (json.opt("username") as? String)?.let(ColleagueKey::displayId).orEmpty(),
        )
    }

    /**
     * Claims the single-use 60-second keyring binding (`POST /api/v1/auth/sso/keyring-binding`,
     * device-authenticated via `X-Kynotes-Device-Id`/`X-Kynotes-Device-Secret`, no CSRF).
     * Returns `null` on `404` (expired or replayed).
     */
    fun claimKeyringBinding(
        rawOrigin: String,
        deviceId: String,
        deviceSecret: String,
        pin: String? = null,
    ): KeyringBinding? {
        val origin = requireOrigin(rawOrigin)
        val headers = deviceAuthHeaders(deviceId, deviceSecret)
        for (attempt in 0..2) {
            val res = send(
                origin = origin,
                method = "POST",
                path = "/api/v1/auth/sso/keyring-binding",
                body = "{}",
                headers = headers,
                pin = pin,
            )
            if (res.status == 404) return null
            if (res.status == 429 && attempt < 2) {
                val waitSec = (res.headers["retry-after"]?.trim()?.toLongOrNull() ?: 1L).coerceIn(1L, 10L)
                Thread.sleep(waitSec * 1000L)
                continue
            }
            if (res.status !in 200..299) throw toApiException(res)
            val json = parseJson(res.body)
            return KeyringBinding(
                handoffExpected = json.optBoolean("handoff_expected", false),
                issuer = json.optString("issuer", ""),
                orgId = json.optString("org_id", ""),
                userId = json.optString("user_id", ""),
                clientId = json.optString("client_id", ""),
                redirectUri = json.optString("redirect_uri", ""),
                code = json.optString("code", ""),
                nonce = json.optString("nonce", ""),
                keyringPk = json.optString("keyring_pk", ""),
            )
        }
        throw ApiException(429, "rate_limited", "Too many keyring binding requests")
    }

    /**
     * Fetches the user's `keyring/1` identity record authenticated by native device headers.
     * Returns `null` on `404`; throws `ApiException(403, "legacy_key", ...)` for non-`keyring/1`.
     */
    fun myIdentityByDevice(
        rawOrigin: String,
        deviceId: String,
        deviceSecret: String,
        pin: String? = null,
    ): ServerIdentityRecord? {
        val origin = requireOrigin(rawOrigin)
        val res = send(
            origin = origin,
            method = "GET",
            path = "/api/v1/me/identity",
            headers = deviceAuthHeaders(deviceId, deviceSecret),
            pin = pin,
        )
        if (res.status == 404 && isServersOwn(res)) return null
        if (res.status !in 200..299) throw toApiException(res)
        val record = parseIdentityRecord(parseJson(res.body))
        if (record.publicKeyBase64.isNotBlank() && record.wrapAlg.isNotBlank()) res.accept()
        return record
    }

    /**
     * Uploads the insert-only first `keyring/1` PQ identity using native device headers under the
     * server's 60 s `sso_device_key_setup` allowance.
     */
    fun uploadKeyringIdentityByDevice(
        rawOrigin: String,
        deviceId: String,
        deviceSecret: String,
        publicKeyBase64: String,
        wrappedPrivateKeyBase64: String,
        pin: String? = null,
    ): Pair<String, String> {
        val origin = requireOrigin(rawOrigin)
        val payload = JSONObject()
            .put("publicKey", publicKeyBase64)
            .put("wrapAlg", KeyringProtocol.WRAP_ALG_KEYRING_V1)
            .put("wrappedPrivateKey", wrappedPrivateKeyBase64)
            .toString()
        val res = send(
            origin = origin,
            method = "PUT",
            path = "/api/v1/me/identity",
            body = payload,
            headers = deviceAuthHeaders(deviceId, deviceSecret),
            pin = pin,
        )
        if (res.status !in 200..299) throw toApiException(res)
        val json = parseJson(res.body)
        val identityDeviceId = json.optString("deviceId", "")
        if (!Ids.isValid("dev", identityDeviceId)) {
            throw ApiException(res.status, "invalid_response", "Server returned invalid identity device ID")
        }
        return identityDeviceId to json.optString("orgId", "")
    }

    /**
     * Diagnostic device-credential check with `notify = false` so it never recurses into
     * [onAuthenticatedRejection]. Asks `GET /api/v1/sync/pending` and, only if that says the device
     * was revoked, `GET /api/v1/me/identity`: one endpoint alone never confirms a revocation. An
     * answer that is not the server's own JSON is an outage, whatever its status.
     */
    fun checkDeviceSessionStatus(
        rawOrigin: String,
        deviceId: String,
        deviceSecret: String,
        pin: String? = null,
    ): SessionCheckStatus {
        val origin = requireOrigin(rawOrigin)
        val headers = deviceAuthHeaders(deviceId, deviceSecret)
        fun ask(path: String): SessionCheckStatus = try {
            val res = sendRaw(origin, "GET", path, headers = headers, pin = pin, notify = false)
            when {
                res.status == 200 && path == PENDING_PATH && isPendingList(res) -> SessionCheckStatus.VALID
                res.status != 401 && res.status != 403 -> SessionCheckStatus.TRANSIENT_ERROR
                else -> when (serverErrorCode(res.headers, res.body)) {
                    // Only a 401 may delete anything; with any other status it ends access and no more.
                    "device_revoked" -> if (res.status == 401) SessionCheckStatus.REVOKED else SessionCheckStatus.EXPIRED
                    // An ended session says nothing about the device: a new sign-in opens everything again.
                    "session_revoked", "session_expired", "device_expired" -> SessionCheckStatus.EXPIRED
                    "unauthenticated" -> SessionCheckStatus.UNAUTHENTICATED
                    else -> SessionCheckStatus.TRANSIENT_ERROR
                }
            }
        } catch (_: Exception) {
            SessionCheckStatus.TRANSIENT_ERROR
        }
        val first = ask(PENDING_PATH)
        return if (first == SessionCheckStatus.REVOKED) ask("/api/v1/me/identity") else first
    }

    /** The server always answers this route with a plain array, `[]` or items that carry a `containerId`. */
    private fun isPendingList(res: RawResponse): Boolean = isJson(res.headers) &&
        runCatching { JSONArray(res.body).let { a -> (0 until a.length()).all { a.getJSONObject(it).has("containerId") } } }
            .getOrDefault(false)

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

    /**
     * Ends this device's own credential on the server. The local copy is already gone, so no answer
     * changes anything here, and a refusal is not reported as one of a live session.
     */
    fun revokeOwnDevice(rawOrigin: String, deviceId: String, deviceSecret: String, pin: String? = null): SignOutAnswer {
        val res = sendRaw(
            requireOrigin(rawOrigin),
            "POST",
            "/api/v1/devices/self/revoke",
            headers = deviceAuthHeaders(deviceId, deviceSecret),
            pin = pin,
            notify = false,
        )
        return when {
            // The route answers 204; a page some proxy serves with 200 confirms nothing.
            res.status == 204 -> SignOutAnswer.Ended
            res.status == 404 || res.status == 405 -> SignOutAnswer.NoRoute(serverTimeMs(res.headers))
            res.status != 401 -> SignOutAnswer.Retry
            else -> when (serverErrorCode(res.headers, res.body)) {
                "device_revoked", "device_expired", "session_revoked", "session_expired" -> SignOutAnswer.Ended
                "unauthenticated" -> SignOutAnswer.Unknown(serverTimeMs(res.headers))
                else -> SignOutAnswer.Retry
            }
        }
    }

    private fun serverTimeMs(headers: Map<String, String>): Long? = headers["date"]?.let {
        runCatching { ZonedDateTime.parse(it.trim(), DateTimeFormatter.RFC_1123_DATE_TIME).toInstant().toEpochMilli() }.getOrNull()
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
        if (res.status == 404 && isServersOwn(res)) return null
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

    private fun requireOrigin(raw: String): String {
        val origin = PairUri.parseOrigin(raw, allowLoopbackHttp)
            ?: throw IllegalArgumentException("Server address must be a bare HTTPS origin")
        if (deniesOrigin(origin)) throw DeniedOriginException()
        return origin
    }

    private fun deviceAuthHeaders(deviceId: String, deviceSecret: String): Map<String, String> = mapOf(
        HEADER_DEVICE_ID to deviceId,
        HEADER_DEVICE_SECRET to deviceSecret,
    )

    internal data class RawResponse(
        val status: Int,
        val bodyBytes: ByteArray,
        val headers: Map<String, String>,
        val cookies: Map<String, String>,
        /** Reports this answer as a success of the session. Call it only once the endpoint has checked the answer. */
        val accept: () -> Unit = {},
    ) {
        /** Made only when asked for: a downloaded file is never turned into text. */
        val body: String by lazy(LazyThreadSafetyMode.NONE) { String(bodyBytes, StandardCharsets.UTF_8) }
    }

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
        notify: Boolean = true,
    ): RawResponse {
        val order = RequestOrder.next()
        val origin = requireOrigin(rawOrigin)
        require(path.startsWith("/") && !path.startsWith("//") && "://" !in path) {
            "API path must be relative to origin"
        }
        val fullUrl = origin + path
        val uri = URI(fullUrl)
        val client = clientFor(uri, pin)
        val reqBuilder = Request.Builder()
            .url(fullUrl)
            .header("Accept", accept)
        val byDevice = headers.keys.any { it.equals(HEADER_DEVICE_ID, ignoreCase = true) }
        if (byDevice || method in setOf("POST", "PUT", "PATCH", "DELETE")) {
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
            var acceptSuccess: () -> Unit = {}
            if (notify) {
                val devId = headers.entries.firstOrNull { it.key.equals(HEADER_DEVICE_ID, ignoreCase = true) }?.value.orEmpty()
                val devSecret = headers.entries.firstOrNull { it.key.equals(HEADER_DEVICE_SECRET, ignoreCase = true) }?.value.orEmpty()
                val credToken = DeviceCredentialToken.encode(devId, devSecret)
                if (credToken.isNotEmpty() && response.code in 200..299 && isJson(flatHeaders)) {
                    acceptSuccess = { onAuthenticatedSuccess?.invoke(origin, credToken, order) }
                } else if (credToken.isNotEmpty() && (response.code == 401 || response.code == 403)) {
                    notifyAuthenticatedRejection(
                        origin = origin,
                        credentialToken = credToken,
                        statusCode = response.code,
                        errorCode = serverErrorCode(flatHeaders, String(bytes, StandardCharsets.UTF_8)),
                        order = order,
                    )
                }
            }
            return RawResponse(
                status = response.code,
                bodyBytes = bytes,
                headers = flatHeaders,
                cookies = cookies,
                accept = acceptSuccess,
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
        val host = PairUri.hostPort(uri)?.first ?: uri.host.orEmpty().lowercase()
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

    private fun isJson(headers: Map<String, String>): Boolean =
        headers["content-type"].orEmpty().substringBefore(';').trim().equals("application/json", ignoreCase = true)

    /** Whether an error answer was written by the server itself: JSON with an `error`. */
    internal fun isServersOwn(res: RawResponse): Boolean =
        isJson(res.headers) && runCatching { JSONObject(res.body).has("error") }.getOrDefault(false)

    /** The `error.code` of the server's own JSON answer; null for anything else, a top-level `code` included. */
    private fun serverErrorCode(headers: Map<String, String>, body: String): String? = if (!isJson(headers)) null else try {
        JSONObject(body).optJSONObject("error")?.optString("code", "")?.ifBlank { null }
    } catch (_: JSONException) {
        null
    }

    private fun toApiException(res: RawResponse): ApiException {
        val root = try {
            JSONObject(res.body)
        } catch (_: JSONException) {
            null
        }
        val nested = root?.optJSONObject("error")
        val code = nested?.optString("code", "")?.ifBlank { null }
            ?: root?.optString("code", "")?.ifBlank { null }
        val message = nested?.optString("message", "")?.ifBlank { null }
            ?: root?.optString("message", "")?.ifBlank { null }
            ?: root?.optString("error", "")?.takeIf { nested == null && it.isNotBlank() }
            ?: "Server returned HTTP ${res.status}"
        return ApiException(status = res.status, code = code, message = message, fromServer = isServersOwn(res))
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
        const val HEADER_DEVICE_ID = "X-Kynotes-Device-Id"
        const val HEADER_DEVICE_SECRET = "X-Kynotes-Device-Secret"
        private const val PENDING_PATH = "/api/v1/sync/pending"
        internal const val MAX_RESPONSE_BYTES = 1024 * 1024
    }
}
