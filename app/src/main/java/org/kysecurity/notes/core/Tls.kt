package org.kysecurity.notes.core

import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.X509TrustManager

data class TlsContext(
    val socketFactory: SSLSocketFactory,
    val trustManager: X509TrustManager,
)

/** Settles how one HTTPS connection is trusted, before anything is sent over it. */
fun interface Tls {
    fun contextFor(host: String, pin: String?): TlsContext?
}

/**
 * Certificate strength floor matching KyDrive-for-Android and kynotes-server STRONG-CRYPTO:
 * RSA >= 2048 bits, EC >= 256 bits, and SHA-2 or stronger signature on every verified certificate.
 * Unmeasurable key types (DSA, unnamed curves, unknown digests) are refused.
 */
object CertFloor {
    const val RSA_BITS = 2048
    const val EC_BITS = 256

    private val SHA2_OR_BETTER = Regex("""SHA-?(224|256|384|512|3-\d+)""")

    fun check(chain: List<X509Certificate>) {
        if (chain.isEmpty()) throw CertificateException("Server sent no certificate chain")
        for ((index, cert) in chain.withIndex()) {
            checkKey(cert)
            if (index != chain.lastIndex || cert.subjectX500Principal != cert.issuerX500Principal) {
                checkDigest(cert)
            }
        }
    }

    private fun checkKey(cert: X509Certificate) {
        when (val key = cert.publicKey) {
            is RSAPublicKey -> {
                val bits = key.modulus.bitLength()
                if (bits < RSA_BITS) refuse(cert, "an RSA key of $bits bits")
            }
            is ECPublicKey -> {
                val params = key.params ?: refuse(cert, "an elliptic-curve key without parameters")
                val bits = minOf(params.order.bitLength(), params.curve.field.fieldSize)
                if (bits < EC_BITS) refuse(cert, "an elliptic-curve key of $bits bits")
            }
            else -> refuse(cert, "a ${key.algorithm} key the certificate floor does not measure")
        }
    }

    private fun checkDigest(cert: X509Certificate) {
        if (!SHA2_OR_BETTER.containsMatchIn(cert.sigAlgName.uppercase())) {
            refuse(cert, "a ${cert.sigAlgName} signature")
        }
    }

    private fun refuse(cert: X509Certificate, what: String): Nothing =
        throw CertificateException("Refusing ${cert.subjectX500Principal.name}: $what")
}

/**
 * Wraps the platform trust manager with [CertFloor] and optional leaf certificate pinning.
 * A different [pin] uses a distinct [SSLContext] so resumed TLS sessions cannot cross pins.
 */
fun floorTls(
    base: X509TrustManager,
    validate: (Array<X509Certificate>, String) -> List<X509Certificate>,
): Tls = object : Tls {
    @Volatile
    private var last: Pair<String?, TlsContext>? = null

    override fun contextFor(host: String, pin: String?): TlsContext =
        last?.takeIf { it.first == pin }?.second ?: run {
            val tm = FloorTrustManager(base, validate, pin)
            val ssl = SSLContext.getInstance("TLS")
            ssl.init(null, arrayOf(tm), null)
            TlsContext(ssl.socketFactory, tm).also { last = pin to it }
        }
}

private class FloorTrustManager(
    private val base: X509TrustManager,
    private val validate: (Array<X509Certificate>, String) -> List<X509Certificate>,
    private val pin: String?,
) : X509TrustManager {
    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String): Unit =
        throw CertificateException("Client certificates are not presented")

    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
        val validated = validate(chain, authType)
        CertFloor.check(validated)
        if (pin != null && !TlsPins.matches(validated.first(), pin)) {
            throw CertificateException("Server leaf certificate does not match pinned key")
        }
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = base.acceptedIssuers
}
