package org.kysecurity.notes.core.keyring

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.notes.core.IdentityCrypto
import org.kysecurity.notes.core.PqCrypto
import java.nio.charset.StandardCharsets

/**
 * Hard vectors gate (`0a` / `2b`): validates Kotlin + BouncyCastle 1.87 byte-for-byte against:
 * - `ky-primitives/keyringhandoff/testdata/vectors.json`
 * - `ky-primitives/xwing/testdata/vectors.json`
 * - `KyIdentity-server/internal/api/testdata/keyring_xwing.json`
 * Plus KyNotes' 3,411-byte `keyring/1` PQ identity envelope seal/open round-trip and tamper checks.
 */
class KeyringVectorsTest {
    private fun loadJsonResource(name: String): JSONObject {
        val stream = requireNotNull(javaClass.classLoader?.getResourceAsStream("keyring/$name")) {
            "Missing test resource keyring/$name"
        }
        return JSONObject(stream.readBytes().toString(StandardCharsets.UTF_8))
    }

    private fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0) { "Odd hex length: ${hex.length}" }
        return ByteArray(hex.length / 2) { i ->
            hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }

    @Test
    fun canonicalTranscriptVectorsMatchByteForByte() {
        val root = loadJsonResource("keyringhandoff-vectors.json")
        val cases = root.getJSONArray("canonical_transcripts")
        assertTrue(cases.length() >= 4)
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val name = c.getString("name")
            val rawParts = c.getJSONArray("parts")
            val parts = List(rawParts.length()) { idx -> rawParts.get(idx) }
            val actual = CanonicalTranscript.marshal(parts)
            assertEquals("canonical_transcripts[$name]", c.getString("expected_utf8_hex"), bytesToHex(actual))
        }
    }

    @Test
    fun invalidLoneSurrogateTranscriptsAreRejected() {
        val root = loadJsonResource("keyringhandoff-vectors.json")
        val cases = root.getJSONArray("invalid_transcripts")
        assertEquals(4, cases.length())
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val name = c.getString("name")
            val units: JSONArray = c.getJSONArray("utf16_code_units")
            val chars = CharArray(units.length()) { idx -> units.getInt(idx).toChar() }
            val bad = String(chars)
            val ex = assertThrows("Expected rejection for $name", KeyringException::class.java) {
                CanonicalTranscript.marshal(listOf("ky-keyring/1", bad))
            }
            assertEquals("invalid_transcripts[$name]", KeyringErrorCode.INVALID_TRANSCRIPT, ex.code)
        }
    }

    @Test
    fun deriveSecretVectorsMatchWebParity() {
        val root = loadJsonResource("keyringhandoff-vectors.json")
        val cases = root.getJSONArray("derive_secret")
        assertTrue(cases.length() >= 2)
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val subkey = hexToBytes(c.getString("subkey_hex"))
            val app = c.getString("app")
            val orgId = c.getString("org_id")
            val userId = c.getString("user_id")
            val purpose = c.getString("purpose")
            val kv = c.getInt("key_version")

            val info = KeyringProtocol.wrapInfo(app, orgId, userId, purpose, kv)
            assertEquals("info[$purpose]", c.getString("info_hex"), bytesToHex(info))

            val derived = KeyringProtocol.deriveSecret(subkey, app, orgId, userId, purpose, kv)
            assertEquals("derived[$purpose]", c.getString("expected_hex"), bytesToHex(derived))
        }
    }

    @Test
    fun handoffXWingVectorsOpenAndRejectTampering() {
        val root = loadJsonResource("keyringhandoff-vectors.json")
        val cases = root.getJSONArray("handoff_xwing")
        assertTrue(cases.length() >= 2)
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val name = c.getString("name")
            val b = c.getJSONObject("binding")
            val binding = KeyringBinding(
                handoffExpected = b.getBoolean("handoff_expected"),
                issuer = b.getString("issuer"),
                orgId = b.getString("org_id"),
                userId = b.getString("user_id"),
                clientId = b.getString("client_id"),
                redirectUri = b.getString("redirect_uri"),
                code = b.getString("code"),
                nonce = b.getString("nonce"),
                keyringPk = b.getString("keyring_pk"),
            )
            val kv = c.getInt("key_version")
            val rv = c.getString("keyring_version")
            val (info, aad) = CanonicalTranscript.handoffTranscript(binding, kv, rv)
            assertEquals("aad[$name]", c.getString("aad_hex"), bytesToHex(aad))
            assertEquals("info[$name]", c.getString("info_hex"), bytesToHex(info))

            val seed = requireNotNull(KeyringProtocol.decodeStrictBase64UrlNoPad(c.getString("seed")))
            val expectedSubkey = requireNotNull(KeyringProtocol.decodeStrictBase64UrlNoPad(c.getString("subkey")))
            val sealed = requireNotNull(KeyringProtocol.decodeStrictBase64UrlNoPad(c.getString("sealed")))
            val tampered = requireNotNull(KeyringProtocol.decodeStrictBase64UrlNoPad(c.getString("tampered_sealed")))

            val opened = KeyringProtocol.openHandoffPacket(
                seed = seed,
                binding = binding,
                fragment = HandoffFragment(
                    kh = sealed,
                    khPk = c.getString("sender_key"),
                    keyVersion = kv,
                    keyringVersion = rv,
                ),
                expectedIssuer = binding.issuer,
                expectedClientId = binding.clientId,
                expectedRedirectUri = binding.redirectUri,
                expectedKeyringPk = binding.keyringPk,
            )
            assertArrayEquals("subkey[$name]", expectedSubkey, opened)

            val ex = assertThrows("tampered[$name]", KeyringException::class.java) {
                KeyringProtocol.openHandoffPacket(
                    seed = seed,
                    binding = binding,
                    fragment = HandoffFragment(
                        kh = tampered,
                        khPk = c.getString("sender_key"),
                        keyVersion = kv,
                        keyringVersion = rv,
                    ),
                    expectedIssuer = binding.issuer,
                    expectedClientId = binding.clientId,
                    expectedRedirectUri = binding.redirectUri,
                    expectedKeyringPk = binding.keyringPk,
                )
            }
            assertEquals(KeyringErrorCode.DECRYPT_FAILED, ex.code)
        }
    }

    @Test
    fun keyringV1EnvelopesOpenAcrossAllProductsAndRoundTripNotesIdentity() {
        val root = loadJsonResource("keyringhandoff-vectors.json")
        val cases = root.getJSONArray("keyring_v1_envelopes")
        assertTrue(cases.length() >= 3)
        var sawKynotes = false
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val app = c.getString("app")
            if (app == KeyringProtocol.APP_NAME) sawKynotes = true
            val pt = KeyringProtocol.openKeyringV1(
                subkey = hexToBytes(c.getString("subkey_hex")),
                app = app,
                orgId = c.getString("org_id"),
                userId = c.getString("user_id"),
                purpose = c.getString("purpose"),
                envelope = hexToBytes(c.getString("envelope_hex")),
            )
            assertEquals("keyring_v1[$app]", c.getString("plaintext_hex"), bytesToHex(pt))
        }
        assertTrue("keyring_v1_envelopes must include kynotes", sawKynotes)

        // Notes PQ identity sealKeyringV1/openKeyringV1 round-trip produces exact 3,411-byte envelope.
        val subkey = ByteArray(32) { (0x11 + it).toByte() }
        IdentityCrypto.generatePqIdentity().use { kp ->
            val env = KeyringProtocol.sealKeyringV1(
                subkey = subkey,
                app = KeyringProtocol.APP_NAME,
                orgId = "org-notes-1",
                userId = "usr-notes-1",
                purpose = KeyringProtocol.PURPOSE_IDENTITY,
                keyVersion = 1,
                plaintext = kp.privateKey,
            )
            assertEquals(KeyringProtocol.PQ_KEYRING_V1_BYTES, env.size)
            val opened = KeyringProtocol.openKeyringV1(
                subkey = subkey,
                app = KeyringProtocol.APP_NAME,
                orgId = "org-notes-1",
                userId = "usr-notes-1",
                purpose = KeyringProtocol.PURPOSE_IDENTITY,
                envelope = env,
            )
            assertArrayEquals(kp.privateKey, opened)

            // Wrong orgId / userId / tampered byte MUST fail closed.
            assertThrows(KeyringException::class.java) {
                KeyringProtocol.openKeyringV1(subkey, KeyringProtocol.APP_NAME, "wrong-org", "usr-notes-1", KeyringProtocol.PURPOSE_IDENTITY, env)
            }
            val flipped = env.copyOf().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0x01).toByte() }
            assertThrows(KeyringException::class.java) {
                KeyringProtocol.openKeyringV1(subkey, KeyringProtocol.APP_NAME, "org-notes-1", "usr-notes-1", KeyringProtocol.PURPOSE_IDENTITY, flipped)
            }
        }
    }

    @Test
    fun xWingPrimitivesVectorsPassAllValidAndRejectAllInvalid() {
        val root = loadJsonResource("xwing-vectors.json")
        val seed = hexToBytes(root.getString("seed"))
        val kp = PqCrypto.xwingFromSeed(seed)
        assertEquals(root.getString("public_key"), bytesToHex(kp.publicKey))
        val idDigest = java.security.MessageDigest.getInstance("SHA-256").apply {
            update("ky/xwing/1/key-id\u0000".toByteArray(StandardCharsets.UTF_8))
            update(kp.publicKey)
        }.digest()
        assertEquals(root.getString("id"), bytesToHex(idDigest))

        val valid = root.getJSONArray("valid")
        assertEquals(3, valid.length())
        for (i in 0 until valid.length()) {
            val v = valid.getJSONObject(i)
            val opened = PqCrypto.xwingOpen(
                recipientSeed = seed,
                info = hexToBytes(v.getString("info")),
                aad = hexToBytes(v.getString("aad")),
                sealed = hexToBytes(v.getString("sealed")),
            )
            assertEquals("xwing.valid[${v.getString("name")}]", v.getString("msg"), bytesToHex(opened))
        }

        val invalid = root.getJSONArray("invalid")
        assertEquals(7, invalid.length())
        for (i in 0 until invalid.length()) {
            val v = invalid.getJSONObject(i)
            assertThrows("xwing.invalid[${v.getString("name")}]", Exception::class.java) {
                PqCrypto.xwingOpen(
                    recipientSeed = seed,
                    info = hexToBytes(v.getString("info")),
                    aad = hexToBytes(v.getString("aad")),
                    sealed = hexToBytes(v.getString("sealed")),
                )
            }
        }
    }

    @Test
    fun kyIdentityKeyringXWingFixtureVectorsOpenCleanly() {
        val root = loadJsonResource("keyring_xwing.json")
        val seed = requireNotNull(KeyringProtocol.decodeStrictBase64UrlNoPad(root.getString("seed")))
        val expectedMsg = requireNotNull(KeyringProtocol.decodeStrictBase64UrlNoPad(root.getString("msg")))
        val h = root.getJSONObject("handoff")
        val hCtx = h.getJSONObject("context")
        val binding = KeyringBinding(
            handoffExpected = true,
            issuer = hCtx.getString("issuer"),
            orgId = hCtx.getString("org_id"),
            userId = hCtx.getString("user_id"),
            clientId = h.getString("client"),
            redirectUri = h.getString("redirect_uri"),
            code = h.getString("code"),
            nonce = h.getString("nonce"),
            keyringPk = h.getString("recipient_key"),
        )
        val kv = h.getInt("version")
        val rv = hCtx.getString("keyring_version")

        for (field in listOf("payload", "go_payload")) {
            val obj = root.getJSONObject(field)
            val opened = KeyringProtocol.openHandoffPacket(
                seed = seed,
                binding = binding,
                fragment = HandoffFragment(
                    kh = requireNotNull(KeyringProtocol.decodeStrictBase64UrlNoPad(obj.getString("sealed"))),
                    khPk = obj.getString("sender_key"),
                    keyVersion = kv,
                    keyringVersion = rv,
                ),
                expectedIssuer = binding.issuer,
                expectedClientId = binding.clientId,
                expectedRedirectUri = binding.redirectUri,
                expectedKeyringPk = binding.keyringPk,
            )
            assertArrayEquals("keyring_xwing.$field", expectedMsg, opened)
        }

        val nsc = root.getJSONObject("native_special_chars")
        val nCtx = nsc.getJSONObject("context")
        val nH = nsc.getJSONObject("handoff")
        val nBinding = KeyringBinding(
            handoffExpected = true,
            issuer = nCtx.getString("issuer"),
            orgId = nCtx.getString("org_id"),
            userId = nCtx.getString("user_id"),
            clientId = nH.getString("client"),
            redirectUri = nH.getString("redirect_uri"),
            code = nH.getString("code"),
            nonce = nH.getString("nonce"),
            keyringPk = nH.getString("recipient_key"),
        )
        val nSeed = requireNotNull(KeyringProtocol.decodeStrictBase64UrlNoPad(nsc.getString("seed")))
        val nMsg = requireNotNull(KeyringProtocol.decodeStrictBase64UrlNoPad(nsc.getString("msg")))
        val nPayload = nsc.getJSONObject("payload")
        val nOpened = KeyringProtocol.openHandoffPacket(
            seed = nSeed,
            binding = nBinding,
            fragment = HandoffFragment(
                kh = requireNotNull(KeyringProtocol.decodeStrictBase64UrlNoPad(nPayload.getString("sealed"))),
                khPk = nPayload.getString("sender_key"),
                keyVersion = nH.getInt("version"),
                keyringVersion = nCtx.getString("keyring_version"),
            ),
            expectedIssuer = nBinding.issuer,
            expectedClientId = nBinding.clientId,
            expectedRedirectUri = nBinding.redirectUri,
            expectedKeyringPk = nBinding.keyringPk,
        )
        assertArrayEquals("native_special_chars", nMsg, nOpened)
    }
}
