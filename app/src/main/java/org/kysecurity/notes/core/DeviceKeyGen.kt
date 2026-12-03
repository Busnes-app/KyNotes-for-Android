package org.kysecurity.notes.core

import org.bouncycastle.crypto.generators.X25519KeyPairGenerator
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import java.security.SecureRandom
import java.util.Base64

data class PairingKeyPair(
    val publicKeyBase64: String,
    val privateKeyBase64: String,
)

/** Generates a 32-byte X25519 pairing keypair accepted by `POST /api/v1/devices/register`. */
object DeviceKeyGen {
    fun generateX25519(random: SecureRandom = SecureRandom()): PairingKeyPair {
        val gen = X25519KeyPairGenerator()
        gen.init(X25519KeyGenerationParameters(random))
        val pair = gen.generateKeyPair()
        val priv = (pair.private as X25519PrivateKeyParameters).encoded
        val pub = (pair.public as X25519PublicKeyParameters).encoded
        return try {
            PairingKeyPair(
                publicKeyBase64 = Base64.getEncoder().encodeToString(pub),
                privateKeyBase64 = Base64.getEncoder().encodeToString(priv),
            )
        } finally {
            priv.fill(0)
        }
    }
}
