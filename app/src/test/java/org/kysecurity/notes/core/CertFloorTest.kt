package org.kysecurity.notes.core

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date

class CertFloorTest {
    private val bc = BouncyCastleProvider()

    @Test
    fun acceptsStrongRsaAndEcChains() {
        val rsa2048 = rsa(2048)
        val ec256 = ec("secp256r1")
        val root = cert("CN=Root", "CN=Root", rsa2048, rsa2048, "SHA256withRSA")
        val leaf = cert("CN=Leaf", "CN=Root", ec256, rsa2048, "SHA256withRSA")
        CertFloor.check(listOf(leaf, root))

        val pin = TlsPins.ofLeaf(leaf)
        assertTrue(TlsPins.valid(pin))
        assertTrue(TlsPins.matches(leaf, pin))
        assertFalse(TlsPins.matches(root, pin))
    }

    @Test
    fun acceptsSelfSignedSha1RootWithStrongKey() {
        val rootKey = rsa(2048)
        val leafKey = rsa(2048)
        val root = cert("CN=LegacyRoot", "CN=LegacyRoot", rootKey, rootKey, "SHA1withRSA")
        val leaf = cert("CN=Leaf", "CN=LegacyRoot", leafKey, rootKey, "SHA256withRSA")
        CertFloor.check(listOf(leaf, root))
    }

    @Test
    fun refusesWeakKeysAndDigests() {
        assertThrows(CertificateException::class.java) { CertFloor.check(emptyList()) }

        val rsa1024 = rsa(1024)
        val weakRsa = cert("CN=WeakRsa", "CN=WeakRsa", rsa1024, rsa1024, "SHA256withRSA")
        assertThrows(CertificateException::class.java) { CertFloor.check(listOf(weakRsa)) }

        val rsa2048 = rsa(2048)
        val sha1Leaf = cert("CN=Sha1Leaf", "CN=Root", rsa2048, rsa2048, "SHA1withRSA")
        val root = cert("CN=Root", "CN=Root", rsa2048, rsa2048, "SHA256withRSA")
        assertThrows(CertificateException::class.java) { CertFloor.check(listOf(sha1Leaf, root)) }

        val pssSha1Leaf = cert("CN=PssSha1Leaf", "CN=Root", rsa2048, rsa2048, "SHA1withRSAandMGF1")
        assertThrows(CertificateException::class.java) { CertFloor.check(listOf(pssSha1Leaf, root)) }
    }

    @Test
    fun acceptsRsaPssWithSha256() {
        val rootKey = rsa(2048)
        val leafKey = rsa(2048)
        val root = cert("CN=Root", "CN=Root", rootKey, rootKey, "SHA256withRSA")
        val pssLeaf = cert("CN=PssLeaf", "CN=Root", leafKey, rootKey, "SHA256withRSAandMGF1")
        CertFloor.check(listOf(pssLeaf, root))
    }

    private fun rsa(bits: Int): KeyPair =
        KeyPairGenerator.getInstance("RSA", bc).apply { initialize(bits) }.generateKeyPair()

    private fun ec(curve: String): KeyPair =
        KeyPairGenerator.getInstance("EC", bc).apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()

    private fun cert(
        subject: String,
        issuer: String,
        subjectKey: KeyPair,
        issuerKey: KeyPair,
        sigAlg: String,
    ): X509Certificate {
        val now = System.currentTimeMillis()
        val builder = JcaX509v3CertificateBuilder(
            X500Name(issuer),
            BigInteger.valueOf(now),
            Date(now - 60_000),
            Date(now + 86_400_000),
            X500Name(subject),
            subjectKey.public,
        )
        val signer = JcaContentSignerBuilder(sigAlg).setProvider(bc).build(issuerKey.private)
        return JcaX509CertificateConverter().setProvider(bc).getCertificate(builder.build(signer))
    }
}
