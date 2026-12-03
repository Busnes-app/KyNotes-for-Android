package org.kysecurity.notes.core

import java.net.URI
import java.net.URISyntaxException
import java.net.URLDecoder
import java.nio.charset.StandardCharsets

/**
 * Strict parser for server origins and `kynotes://pair?host=<origin>&token=<tok>[&pin=sha256/<b64>]`.
 *
 * Production callers require HTTPS bare origins with no userinfo, path, query, or fragment.
 * Loopback HTTP (`http://127.0.0.1:...` or `http://localhost:...`) is accepted only when a test
 * caller explicitly sets [allowLoopbackHttp] to true.
 */
data class PairUri(
    val origin: String,
    val token: String,
    val pin: String? = null,
) {
    val host: String get() = origin.substringAfter("://")

    companion object {
        // Pairing token is base64url(payload).base64url(hmac-sha256) from kynotes-server.
        private val TOKEN_PATTERN = Regex("""^[A-Za-z0-9_-]{16,512}\.[A-Za-z0-9_-]{43}$""")
        private val LOOPBACK_HOSTS = setOf("127.0.0.1", "localhost", "[::1]")
        private const val MAX_URI_LENGTH = 2048

        fun parse(text: String, allowLoopbackHttp: Boolean = false): PairUri? {
            val trimmed = text.trim()
            if (trimmed.isEmpty() || trimmed.length > MAX_URI_LENGTH) return null
            val uri = parseUri(trimmed) ?: return null
            if (uri.scheme != "kynotes" || uri.host != "pair" ||
                !uri.rawPath.isNullOrEmpty() || uri.rawFragment != null || uri.rawUserInfo != null
            ) {
                return null
            }
            val rawQuery = uri.rawQuery ?: return null
            val pairs = rawQuery.split('&').map { it.split('=', limit = 2) }
            if (pairs.any { it.size != 2 || it[0].isEmpty() }) return null
            val names = pairs.map { it[0] }.sorted()
            if (names != listOf("host", "token") && names != listOf("host", "pin", "token")) return null
            val values = try {
                pairs.associate { it[0] to URLDecoder.decode(it[1], StandardCharsets.UTF_8.name()) }
            } catch (_: IllegalArgumentException) {
                return null
            }
            val origin = parseOrigin(values.getValue("host"), allowLoopbackHttp) ?: return null
            val token = values.getValue("token").takeIf { TOKEN_PATTERN.matches(it) } ?: return null
            val pin = values["pin"]?.let { if (TlsPins.valid(it)) it else return null }
            return PairUri(origin = origin, token = token, pin = pin)
        }

        fun parseOrigin(text: String, allowLoopbackHttp: Boolean = false): String? {
            val trimmed = text.trim()
            if (trimmed.isEmpty() || trimmed.length > 512) return null
            val withScheme = if ("://" in trimmed) trimmed else "https://$trimmed"
            val uri = parseUri(withScheme) ?: return null
            val scheme = uri.scheme?.lowercase() ?: return null
            val host = uri.host?.lowercase() ?: return null
            if (uri.rawUserInfo != null || uri.rawQuery != null || uri.rawFragment != null) return null
            if (uri.rawPath.orEmpty() !in setOf("", "/")) return null
            if (uri.port != -1 && uri.port !in 1..65535) return null
            val allowedScheme = when (scheme) {
                "https" -> true
                "http" -> allowLoopbackHttp && host in LOOPBACK_HOSTS
                else -> false
            }
            if (!allowedScheme) return null
            return "$scheme://$host" + if (uri.port == -1) "" else ":${uri.port}"
        }

        private fun parseUri(text: String): URI? = try {
            URI(text)
        } catch (_: URISyntaxException) {
            null
        }
    }
}
