package org.kysecurity.notes.storage

import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** The same AES-GCM sealing as [KeystoreCipher], with a key the JVM can hold. */
internal class TestSeal {
    private val rng = SecureRandom()
    private val key = SecretKeySpec(ByteArray(32).also(rng::nextBytes), "AES")

    fun seal(plaintext: ByteArray, aad: ByteArray): ByteArray {
        val iv = ByteArray(12).also(rng::nextBytes)
        return iv + run(Cipher.ENCRYPT_MODE, iv, plaintext, aad)
    }

    fun open(sealed: ByteArray, aad: ByteArray): ByteArray =
        run(Cipher.DECRYPT_MODE, sealed.copyOfRange(0, 12), sealed.copyOfRange(12, sealed.size), aad)

    private fun run(mode: Int, iv: ByteArray, input: ByteArray, aad: ByteArray): ByteArray =
        Cipher.getInstance("AES/GCM/NoPadding").run {
            init(mode, key, GCMParameterSpec(128, iv))
            updateAAD(aad)
            doFinal(input)
        }
}
