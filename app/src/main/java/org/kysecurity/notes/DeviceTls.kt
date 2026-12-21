package org.kysecurity.notes

import android.net.http.X509TrustManagerExtensions
import org.kysecurity.notes.core.AuthApi
import org.kysecurity.notes.core.Tls
import org.kysecurity.notes.core.floorTls
import org.kysecurity.notes.core.keyring.KeyringOriginPolicy
import java.security.KeyStore
import java.security.cert.CertificateException
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Single production [AuthApi] factory enforcing the platform trust store plus [CertFloor]
 * per target host so `X509TrustManagerExtensions` always validates the real host chain.
 */
object DeviceTls {
    private val byHost = ConcurrentHashMap<String, Tls>()

    private fun ofHost(host: String): Tls = byHost.computeIfAbsent(host.lowercase()) { h ->
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(null as KeyStore?)
        val base = tmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
            ?: throw CertificateException("No system X509TrustManager available")
        val ext = X509TrustManagerExtensions(base)
        floorTls(base) { chain, authType -> ext.checkServerTrusted(chain, authType, h) }
    }

    fun authApi(): AuthApi {
        val tls = Tls { host: String, pin: String? ->
            val clean = host.takeIf { it.isNotBlank() }
                ?: throw CertificateException("Missing target host for TLS validation")
            ofHost(clean).contextFor(clean, pin)
        }
        return AuthApi(
            tls = tls,
            allowLoopbackHttp = false,
            deniesOrigin = { KeyringOriginPolicy.isProductionOriginBlockedInStaging(it, BuildConfig.IS_STAGING) },
        )
    }
}
