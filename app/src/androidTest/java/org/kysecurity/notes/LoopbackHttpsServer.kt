package org.kysecurity.notes

import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.DERBitString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.ExtensionsGenerator
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x509.Time
import org.bouncycastle.asn1.x509.V3TBSCertificateGenerator
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.kysecurity.notes.core.CertFloor
import org.kysecurity.notes.core.Tls
import org.kysecurity.notes.core.TlsContext
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.net.InetAddress
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * In-process ephemeral HTTPS loopback listener (`https://127.0.0.1:<port>`) for Android
 * instrumented tests so tests never violate `network_security_config.xml`'s
 * `cleartextTrafficPermitted="false"` on API 31-35+ devices and emulators.
 */
internal class LoopbackHttpsServer private constructor(
    val serverSocket: SSLServerSocket,
    val tls: Tls,
) {
    val origin: String = "https://127.0.0.1:${serverSocket.localPort}"

    fun close() {
        runCatching { serverSocket.close() }
    }

    companion object {
        fun bind(): LoopbackHttpsServer {
            val kpg = KeyPairGenerator.getInstance("EC")
            kpg.initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
            val kp = kpg.generateKeyPair()

            val now = System.currentTimeMillis()
            val subject = X500Name("CN=127.0.0.1")
            val sigAlg = AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA256)
            val extGen = ExtensionsGenerator().apply {
                val san = GeneralNames(GeneralName(GeneralName.iPAddress, "127.0.0.1"))
                addExtension(Extension.subjectAlternativeName, false, san)
            }
            val tbs = V3TBSCertificateGenerator().apply {
                setSerialNumber(ASN1Integer(BigInteger(64, SecureRandom()).abs().max(BigInteger.ONE)))
                setSignature(sigAlg)
                setIssuer(subject)
                setStartDate(Time(Date(now - 3_600_000L)))
                setEndDate(Time(Date(now + 86_400_000L)))
                setSubject(subject)
                setSubjectPublicKeyInfo(SubjectPublicKeyInfo.getInstance(kp.public.encoded))
                setExtensions(extGen.generate())
            }.generateTBSCertificate()

            val signer = Signature.getInstance("SHA256withECDSA")
            signer.initSign(kp.private)
            signer.update(tbs.encoded)
            val sigBytes = signer.sign()

            val certSeq = DERSequence(
                ASN1EncodableVector().apply {
                    add(tbs)
                    add(sigAlg)
                    add(DERBitString(sigBytes))
                },
            )
            val cert = CertificateFactory.getInstance("X.509")
                .generateCertificate(ByteArrayInputStream(certSeq.encoded)) as X509Certificate
            CertFloor.check(listOf(cert))

            val pass = "loopback".toCharArray()
            val serverKs = KeyStore.getInstance("PKCS12").apply {
                load(null, pass)
                setKeyEntry("loopback", kp.private, pass, arrayOf(cert))
            }
            val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
                init(serverKs, pass)
            }
            val serverCtx = SSLContext.getInstance("TLS").apply {
                init(kmf.keyManagers, null, SecureRandom())
            }
            val serverSocket = serverCtx.serverSocketFactory
                .createServerSocket(0, 16, InetAddress.getByName("127.0.0.1")) as SSLServerSocket

            val trustKs = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                load(null, null)
                setCertificateEntry("loopback", cert)
            }
            val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
                init(trustKs)
            }
            val tm = tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
            val clientCtx = SSLContext.getInstance("TLS").apply {
                init(null, arrayOf(tm), SecureRandom())
            }
            val tls = Tls { _, _ -> TlsContext(clientCtx.socketFactory, tm) }
            return LoopbackHttpsServer(serverSocket = serverSocket, tls = tls)
        }
    }
}
