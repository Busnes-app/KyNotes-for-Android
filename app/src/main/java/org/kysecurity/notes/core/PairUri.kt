package org.kysecurity.notes.core

import java.net.URI
import java.net.URISyntaxException
import java.net.URLDecoder
import java.nio.charset.StandardCharsets

/**
 * Strict parser for server origins and `kynotes://pair?host=<origin>&token=<tok>[&pin=sha256/<b64>]`.
 *
 * Production callers require HTTPS bare origins with no userinfo, path, query, or fragment.
 * Loopback HTTP (`http://127.0.0.1:...`, `http://localhost:...`, `http://[::1]:...`) is accepted
 * only when a test caller explicitly sets [allowLoopbackHttp] to true.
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
            val (host, port) = hostPort(uri) ?: return null
            if (uri.rawQuery != null || uri.rawFragment != null) return null
            if (uri.rawPath.orEmpty() !in setOf("", "/")) return null
            val allowedScheme = when (scheme) {
                "https" -> true
                "http" -> allowLoopbackHttp && host in LOOPBACK_HOSTS
                else -> false
            }
            if (!allowedScheme) return null
            return "$scheme://$host" + if (port == -1) "" else ":$port"
        }

        /**
         * The URI's host in [canonicalHost] form and its port (-1 if none), or null if it has user
         * info, an invalid port or a host that fails [canonicalHost]. Java's URI leaves the host
         * null for valid private names such as `notes.123`, so the raw authority is read then.
         */
        fun hostPort(uri: URI): Pair<String, Int>? {
            if (uri.rawUserInfo != null) return null
            if (uri.host != null) {
                if (uri.port != -1 && uri.port !in 1..65535) return null
                return canonicalHost(uri.host)?.let { it to uri.port }
            }
            val m = AUTHORITY.matchEntire(uri.rawAuthority ?: return null) ?: return null
            val port = m.groupValues[2].ifEmpty { null }?.toInt() ?: -1
            if (port != -1 && port !in 1..65535) return null
            return canonicalHost(m.groupValues[1])?.let { it to port }
        }

        /** Validates an HTTPS browser URL and rebuilds it around its canonical host. */
        fun parseSafeBrowserUrl(text: String, allowLoopbackHttp: Boolean = false): String? {
            val trimmed = text.trim()
            if (trimmed.isEmpty() || trimmed.length > 4096) return null
            val uri = parseUri(trimmed) ?: return null
            val scheme = uri.scheme?.lowercase() ?: return null
            val (host, port) = hostPort(uri) ?: return null
            val allowedScheme = when (scheme) {
                "https" -> true
                "http" -> allowLoopbackHttp && host in LOOPBACK_HOSTS
                else -> false
            }
            if (!allowedScheme) return null
            return "$scheme://$host" + (if (port == -1) "" else ":$port") + uri.rawPath.orEmpty() +
                (uri.rawQuery?.let { "?$it" } ?: "") + (uri.rawFragment?.let { "#$it" } ?: "")
        }

        /**
         * The one spelling of a host, used for every connection and comparison: lowercase, no
         * trailing root dot, an IPv6 literal in RFC 5952 form. Null for anything else that could
         * name the same server another way: non-ASCII (IDN) hosts, IPv4 shorthands such as `127.1`
         * or `0x7f.0.0.1`, zone IDs and embedded IPv4 in IPv6.
         */
        fun canonicalHost(raw: String): String? {
            val host = raw.lowercase().removeSuffix(".")
            if (host.startsWith("[") && host.endsWith("]")) {
                return canonicalIpv6(host.substring(1, host.length - 1))?.let { "[$it]" }
            }
            val labels = host.split('.')
            if (labels.any { !DNS_LABEL.matches(it) }) return null
            if (labels.all { IP_PART.matches(it) }) return host.takeIf { IPV4.matches(it) }
            return host
        }

        private fun canonicalIpv6(text: String): String? {
            if (!IPV6_CHARS.matches(text)) return null
            val halves = text.split("::")
            if (halves.size > 2) return null
            fun groups(s: String) = if (s.isEmpty()) emptyList() else s.split(':')
            val head = groups(halves[0])
            val tail = if (halves.size == 2) groups(halves[1]) else emptyList()
            val fill = 8 - head.size - tail.size
            if (if (halves.size == 2) fill < 1 else fill != 0) return null
            val all = head + List(fill) { "0" } + tail
            if (all.any { it.isEmpty() || it.length > 4 }) return null
            val g = all.map { it.trimStart('0').ifEmpty { "0" } }
            var best = -1
            var bestLen = 1
            var i = 0
            while (i < 8) {
                var j = i
                while (j < 8 && g[j] == "0") j++
                if (j - i > bestLen) {
                    best = i
                    bestLen = j - i
                }
                i = maxOf(j, i + 1)
            }
            if (best < 0) return g.joinToString(":")
            return g.subList(0, best).joinToString(":") + "::" + g.subList(best + bestLen, 8).joinToString(":")
        }

        private val DNS_LABEL = Regex("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
        private val IPV4 = Regex("(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(\\.(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3}")
        private val IPV6_CHARS = Regex("[0-9a-f:]+")
        private val IP_PART = Regex("[0-9]+|0x[0-9a-f]*")
        private val AUTHORITY = Regex("([^:@\\[\\]]+|\\[[0-9A-Fa-f:]+\\])(?::([0-9]{0,5}))?")

        private fun parseUri(text: String): URI? = try {
            URI(text)
        } catch (_: URISyntaxException) {
            null
        }
    }
}
