package org.kysecurity.notes.core

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException

/**
 * Cross-implementation verification against every frozen protocol vector file shipped in
 * `Busnes-app/KyNotes-server` (`testdata/protocol/`).
 */
class ProtocolVectorsTest {
    private fun resourceText(name: String): String =
        requireNotNull(javaClass.classLoader?.getResourceAsStream("protocol/$name")) {
            "Missing protocol test vector: $name"
        }.bufferedReader(StandardCharsets.UTF_8).use { it.readText() }

    private fun unhex(hex: String): ByteArray {
        require(hex.length % 2 == 0) { "Odd hex string length" }
        return ByteArray(hex.length / 2) { i ->
            hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    @Test
    fun authVectors() {
        val arr = JSONArray(resourceText("auth_vectors.json"))
        assertTrue(arr.length() > 0)
        for (i in 0 until arr.length()) {
            val v = arr.getJSONObject(i)
            val keys = LoginDerivation.deriveLoginKeys(
                password = v.getString("password").toCharArray(),
                loginSaltBase64 = v.getString("loginSalt"),
                iterations = v.getInt("iterations"),
                floor = LoginDerivation.LEGACY_MIN_ITERATIONS,
            )
            keys.use {
                assertEquals(v.getString("authSecret"), it.authSecret)
            }
        }
    }

    @Test
    fun envelopeVectorsLoginIdentityV2AndV3() {
        val root = JSONObject(resourceText("envelope_vectors.json"))

        val logins = root.getJSONArray("login")
        for (i in 0 until logins.length()) {
            val v = logins.getJSONObject(i)
            LoginDerivation.deriveLoginKeys(
                password = v.getString("password").toCharArray(),
                loginSaltBase64 = v.getString("loginSalt"),
                iterations = v.getInt("iterations"),
                floor = LoginDerivation.LEGACY_MIN_ITERATIONS,
            ).use { keys ->
                assertEquals(v.getString("authSecret"), keys.authSecret)
                assertEquals(v.getString("userKEK"), LoginDerivation.toHex(keys.userKek))
            }
        }

        val identities = root.getJSONArray("identity")
        for (i in 0 until identities.length()) {
            val v = identities.getJSONObject(i)
            val userKek = unhex(v.getString("userKEK"))
            val priv = unhex(v.getString("privateKey"))
            val pub = unhex(v.getString("publicKey"))
            val nonce = unhex(v.getString("nonce"))
            val expectedWrapped = unhex(v.getString("wrapped"))
            val userId = v.getString("userId")

            assertArrayEquals(pub, IdentityCrypto.identityPublic(priv))
            val wrapped = IdentityCrypto.wrapIdentity(userKek, priv, userId, nonce)
            assertArrayEquals(expectedWrapped, wrapped)
            IdentityCrypto.unwrapIdentity(userKek, expectedWrapped, userId).use { opened ->
                assertArrayEquals(priv, opened.privateKey)
                assertArrayEquals(pub, opened.publicKey)
            }
        }

        // Legacy v2 envelopes (read-only).
        val v2 = root.getJSONArray("envelopes")
        for (i in 0 until v2.length()) {
            val v = v2.getJSONObject(i)
            val opened = EnvelopeCrypto.openEnvelope(
                alg = EnvelopeCrypto.LEGACY_ENVELOPE_ALG,
                envelope = unhex(v.getString("envelope")),
                recipientPrivateKey = unhex(v.getString("recipientPrivateKey")),
                orgId = "",
                containerId = v.getString("containerId"),
                generation = v.getLong("keyGeneration"),
                recipientDeviceId = v.getString("recipientDeviceId"),
                senderPublicKey = unhex(v.getString("senderPublicKey")),
            )
            assertArrayEquals(unhex(v.getString("contentKey")), opened)
        }

        // Classical v3 HPKE Auth envelopes (read-only).
        val v3 = root.getJSONArray("hpkeEnvelopes")
        for (i in 0 until v3.length()) {
            val v = v3.getJSONObject(i)
            val opened = EnvelopeCrypto.openEnvelope(
                alg = EnvelopeCrypto.AUTH_ENVELOPE_ALG,
                envelope = unhex(v.getString("envelope")),
                recipientPrivateKey = unhex(v.getString("recipientPrivateKey")),
                orgId = "",
                containerId = v.getString("containerId"),
                generation = v.getLong("keyGeneration"),
                recipientDeviceId = v.getString("recipientDeviceId"),
                senderPublicKey = unhex(v.getString("senderPublicKey")),
            )
            assertArrayEquals(unhex(v.getString("contentKey")), opened)
        }
    }

    @Test
    fun pqVectorsIdentityAndEnvelopeV4() {
        val v = JSONObject(resourceText("pq_vectors.json"))
        val senderPriv = unhex(v.getString("SenderPrivate"))
        val senderPub = unhex(v.getString("SenderPublic"))
        val recipientPriv = unhex(v.getString("RecipientPrivate"))
        val recipientPub = unhex(v.getString("RecipientPublic"))
        val envelope = unhex(v.getString("Envelope"))
        val orgId = v.getString("OrgID")
        val containerId = v.getString("ContainerID")
        val recipientId = v.getString("RecipientID")
        val senderId = v.getString("SenderID")
        val generation = v.getLong("Generation")

        assertEquals(IdentityCrypto.PQ_PRIVATE_BYTES, senderPriv.size)
        assertEquals(IdentityCrypto.PQ_PUBLIC_BYTES, senderPub.size)
        assertEquals(EnvelopeCrypto.PQ_ENVELOPE_BYTES, envelope.size)

        // Derive public keys from seeds and confirm exact match against Go's ky-primitives.
        assertArrayEquals(senderPub, IdentityCrypto.identityPublic(senderPriv))
        assertArrayEquals(recipientPub, IdentityCrypto.identityPublic(recipientPriv))
        IdentityCrypto.validatePublicIdentity(senderPub)
        IdentityCrypto.validatePublicIdentity(recipientPub)

        // Open Go-generated v4 envelope (content key is 32 x 42 per pq_test.go).
        assertEquals(senderId, EnvelopeCrypto.envelopeSender(EnvelopeCrypto.PQ_ENVELOPE_ALG, envelope))
        val expectedCk = ByteArray(32) { 42 }
        val opened = EnvelopeCrypto.openEnvelope(
            alg = EnvelopeCrypto.PQ_ENVELOPE_ALG,
            envelope = envelope,
            recipientPrivateKey = recipientPriv,
            orgId = orgId,
            containerId = containerId,
            generation = generation,
            recipientDeviceId = recipientId,
            senderPublicKey = senderPub,
        )
        assertArrayEquals(expectedCk, opened)

        // Wrong org must fail verification before decryption.
        assertThrows(GeneralSecurityException::class.java) {
            EnvelopeCrypto.openPqEnvelope(envelope, recipientPriv, "org_other", containerId, generation, recipientId, senderPub)
        }
        // Single flipped byte in signature must fail.
        val tamperedSig = envelope.copyOf().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 1).toByte() }
        assertThrows(GeneralSecurityException::class.java) {
            EnvelopeCrypto.openPqEnvelope(tamperedSig, recipientPriv, orgId, containerId, generation, recipientId, senderPub)
        }
        // Single flipped byte in X-Wing ciphertext must fail.
        val tamperedCt = envelope.copyOf().also { it[40] = (it[40].toInt() xor 1).toByte() }
        assertThrows(GeneralSecurityException::class.java) {
            EnvelopeCrypto.openPqEnvelope(tamperedCt, recipientPriv, orgId, containerId, generation, recipientId, senderPub)
        }

        // Round-trip fresh PQ identity generation, wrap/unwrap, and v4 envelope seal/open.
        val freshSender = IdentityCrypto.generatePqIdentity()
        val freshRecipient = IdentityCrypto.generatePqIdentity()
        freshSender.use { s ->
            freshRecipient.use { r ->
                val ck = ByteArray(32) { (it + 7).toByte() }
                val sealed = EnvelopeCrypto.sealPqEnvelope(
                    ck, r.publicKey, orgId, containerId, 1, recipientId, s.privateKey, senderId,
                )
                assertEquals(EnvelopeCrypto.PQ_ENVELOPE_BYTES, sealed.size)
                val decrypted = EnvelopeCrypto.openPqEnvelope(
                    sealed, r.privateKey, orgId, containerId, 1, recipientId, s.publicKey,
                )
                assertArrayEquals(ck, decrypted)

                // PQ password wrap round-trip.
                val kek = ByteArray(32) { (it * 3).toByte() }
                val userId = "usr_0123456789abcdefghjkmnpqrs"
                val wrapped = IdentityCrypto.wrapIdentity(kek, s.privateKey, userId)
                assertEquals(IdentityCrypto.PQ_WRAPPED_IDENTITY_BYTES, wrapped.size)
                IdentityCrypto.unwrapIdentity(kek, wrapped, userId).use { restored ->
                    assertArrayEquals(s.privateKey, restored.privateKey)
                    assertArrayEquals(s.publicKey, restored.publicKey)
                }
            }
        }
    }

    @Test
    fun payloadVectorsV1AndV2() {
        val root = JSONObject(resourceText("payload_vectors.json"))
        val dummyObjId = "obj_0123456789abcdefghjkmnpqrs"

        // v1 objects
        val objects = root.getJSONArray("objects")
        for (i in 0 until objects.length()) {
            val v = objects.getJSONObject(i)
            val opened = NoteCrypto.openContent(
                contentKey = unhex(v.getString("key")),
                containerId = v.getString("containerId"),
                boundId = dummyObjId,
                kind = ContentKind.OBJECT,
                sealed = unhex(v.getString("sealed")),
                allowV1 = true,
            )
            assertTrue(opened.legacyV1)
            assertEquals(v.getString("plaintext"), String(opened.plaintext, StandardCharsets.UTF_8))
        }

        // v1 container names
        val names = root.getJSONArray("containerNames")
        for (i in 0 until names.length()) {
            val v = names.getJSONObject(i)
            val cid = v.getString("containerId")
            val opened = NoteCrypto.openContent(
                contentKey = unhex(v.getString("key")),
                containerId = cid,
                boundId = cid,
                kind = ContentKind.CONTAINER_META,
                sealed = unhex(v.getString("sealed")),
                allowV1 = true,
            )
            assertTrue(opened.legacyV1)
            assertEquals(v.getString("name"), JSONObject(String(opened.plaintext, StandardCharsets.UTF_8)).getString("name"))
        }

        // v1 attachment meta
        val attMeta = root.getJSONArray("attachmentMeta")
        for (i in 0 until attMeta.length()) {
            val v = attMeta.getJSONObject(i)
            val opened = NoteCrypto.openContent(
                contentKey = unhex(v.getString("key")),
                containerId = v.getString("containerId"),
                boundId = dummyObjId,
                kind = ContentKind.ATTACHMENT_META,
                sealed = unhex(v.getString("sealed")),
                allowV1 = true,
            )
            assertTrue(opened.legacyV1)
            val decodedMeta = JSONObject(String(opened.plaintext, StandardCharsets.UTF_8))
            assertEquals(v.getJSONObject("meta").getString("name"), decodedMeta.getString("name"))
            assertEquals(v.getJSONObject("meta").getString("type"), decodedMeta.getString("type"))
            assertEquals(v.getJSONObject("meta").getLong("size"), decodedMeta.getLong("size"))
        }

        // v1 attachment bytes
        val atts = root.getJSONArray("attachments")
        for (i in 0 until atts.length()) {
            val v = atts.getJSONObject(i)
            val opened = NoteCrypto.openContent(
                contentKey = unhex(v.getString("key")),
                containerId = v.getString("containerId"),
                boundId = dummyObjId,
                kind = ContentKind.ATTACHMENT,
                sealed = unhex(v.getString("sealed")),
                allowV1 = true,
            )
            assertTrue(opened.legacyV1)
            assertArrayEquals(unhex(v.getString("plaintext")), opened.plaintext)
        }

        // v2 bound content vectors (exact AAD + sealed byte match + open with allowV1=false).
        val v2 = root.getJSONArray("v2")
        assertTrue(v2.length() >= 5)
        for (i in 0 until v2.length()) {
            val v = v2.getJSONObject(i)
            val kind = ContentKind.entries.first { it.wire == v.getString("kind") }
            val containerId = v.getString("containerId")
            val boundId = v.getString("boundId")
            val key = unhex(v.getString("key"))
            val nonce = unhex(v.getString("nonce"))
            val plaintext = unhex(v.getString("plaintext"))
            val expectedSealed = unhex(v.getString("sealed"))
            val expectedAad = unhex(v.getString("aad"))

            assertArrayEquals(expectedAad, NoteCrypto.contentAad(containerId, boundId, kind))
            val sealed = NoteCrypto.sealContent(key, containerId, boundId, kind, plaintext, nonce)
            assertArrayEquals(expectedSealed, sealed)

            val opened = NoteCrypto.openContent(key, containerId, boundId, kind, expectedSealed, allowV1 = false)
            assertFalse(opened.legacyV1)
            assertArrayEquals(plaintext, opened.plaintext)

            // Cross-kind substitution must fail!
            val wrongKind = ContentKind.entries.first { it != kind && (it == ContentKind.OBJECT || it == ContentKind.COMMENT || it == ContentKind.ATTACHMENT) }
            if (kind != ContentKind.CONTAINER_META && kind != ContentKind.SHARE_LABEL) {
                assertThrows(GeneralSecurityException::class.java) {
                    NoteCrypto.openContent(key, containerId, boundId, wrongKind, expectedSealed, allowV1 = false)
                }
            }
        }
    }

    @Test
    fun recoveryVectorsAndRejects() {
        val root = JSONObject(resourceText("recovery_vectors.json"))
        val codes = root.getJSONArray("codes")
        for (i in 0 until codes.length()) {
            val v = codes.getJSONObject(i)
            val secret = unhex(v.getString("secret"))
            val expectedCode = v.getString("code")
            val userId = v.getString("userId")
            val priv = unhex(v.getString("privateKey"))
            val pub = unhex(v.getString("publicKey"))
            val salt = unhex(v.getString("salt"))
            val nonce = unhex(v.getString("nonce"))
            val expectedKek = unhex(v.getString("kek"))
            val expectedWrapped = unhex(v.getString("wrapped"))

            assertEquals(expectedCode, IdentityCrypto.formatRecoveryCode(secret))
            assertArrayEquals(secret, IdentityCrypto.parseRecoveryCode(expectedCode))
            assertArrayEquals(expectedKek, IdentityCrypto.deriveRecoveryKek(secret, salt))
            assertArrayEquals(expectedWrapped, IdentityCrypto.sealRecovery(secret, priv, userId, salt, nonce))

            IdentityCrypto.openRecovery(secret, expectedWrapped, userId, pub).use { opened ->
                assertArrayEquals(priv, opened.privateKey)
                assertArrayEquals(pub, opened.publicKey)
            }
        }

        val aliases = root.getJSONArray("aliases")
        for (i in 0 until aliases.length()) {
            val v = aliases.getJSONObject(i)
            val parsed = IdentityCrypto.parseRecoveryCode(v.getString("input"))
            assertEquals(v.getString("code"), IdentityCrypto.formatRecoveryCode(parsed))
        }

        val rejects = root.getJSONArray("rejects")
        for (i in 0 until rejects.length()) {
            val v = rejects.getJSONObject(i)
            assertThrows("Expected reject for ${v.getString("case")}", IllegalArgumentException::class.java) {
                IdentityCrypto.parseRecoveryCode(v.getString("input"))
            }
        }

        val openRejects = root.getJSONArray("openRejects")
        for (i in 0 until openRejects.length()) {
            val v = openRejects.getJSONObject(i)
            if (v.getString("wrapAlg") != IdentityCrypto.RECOVERY_ALG) continue
            assertThrows("Expected openReject for ${v.getString("case")}", Exception::class.java) {
                IdentityCrypto.openRecovery(
                    secret = unhex(v.getString("secret")),
                    wrapped = unhex(v.getString("wrapped")),
                    userId = v.getString("userId"),
                    expectedPublicKey = unhex(v.getString("publicKey")),
                )
            }
        }
    }

    @Test
    fun linkVectorsLegacyAndPqRoundTrip() {
        val root = JSONObject(resourceText("link_vectors.json"))
        val links = root.getJSONArray("links")
        for (i in 0 until links.length()) {
            val v = links.getJSONObject(i)
            val newcomerPub = unhex(v.getString("newcomerPublicKey"))
            val approverPub = unhex(v.getString("approverPublicKey"))
            assertArrayEquals(unhex(v.getString("commitment")), LinkCrypto.legacyCommitmentV1(newcomerPub))
            assertEquals(
                v.getString("checkCode"),
                LinkCrypto.legacyCheckCodeV1(v.getString("userId"), v.getString("requestId"), approverPub, newcomerPub),
            )
            val ctx = LinkContext(
                userId = v.getString("userId"),
                requestId = v.getString("requestId"),
                identityDeviceId = v.getString("identityDeviceId"),
                approverPublicKey = approverPub,
                newcomerPublicKey = newcomerPub,
            )
            val opened = LinkCrypto.openLegacyLinkBundleV2(
                bundle = unhex(v.getString("bundle")),
                newcomerPriv32 = unhex(v.getString("newcomerPrivateKey")),
                context = ctx,
            )
            assertArrayEquals(unhex(v.getString("identityPrivateKey")), opened)
        }

        // PQ link v3 round-trip + SAS sensitivity check.
        IdentityCrypto.generatePqIdentity().use { identity ->
            IdentityCrypto.generatePqIdentity().use { approver ->
                IdentityCrypto.generatePqIdentity().use { newcomer ->
                    val ctx = LinkContext(
                        userId = "usr_0123456789abcdefghjkmnpqrs",
                        requestId = "lnk_00000000000000000000000000",
                        identityDeviceId = "dev_00000000000000000000000000",
                        approverPublicKey = approver.publicKey,
                        newcomerPublicKey = newcomer.publicKey,
                    )
                    val commit = LinkCrypto.commitment(newcomer.publicKey)
                    assertEquals(32, commit.size)
                    val sas = LinkCrypto.checkCode(ctx.userId, ctx.requestId, approver.publicKey, newcomer.publicKey)
                    assertTrue(Regex("""^\d{3} \d{3}$""").matches(sas))

                    val bundle = LinkCrypto.sealLinkBundle(identity.privateKey, approver, ctx)
                    assertEquals(LinkCrypto.PQ_LINK_BUNDLE_BYTES, bundle.size)
                    val opened = LinkCrypto.openLinkBundle(bundle, newcomer, ctx)
                    assertArrayEquals(identity.privateKey, opened)

                    // Flipping a bit in bundle must refuse.
                    val tampered = bundle.copyOf().also { it[50] = (it[50].toInt() xor 1).toByte() }
                    assertThrows(GeneralSecurityException::class.java) {
                        LinkCrypto.openLinkBundle(tampered, newcomer, ctx)
                    }
                }
            }
        }
    }

    @Test
    fun rfc9180AppendixA23AuthVector() {
        val v = JSONObject(resourceText("rfc9180_a2_3_auth.json"))
        val skR = unhex(v.getString("skRm"))
        val pkS = unhex(v.getString("pkSm"))
        val enc = unhex(v.getString("enc"))
        val info = unhex(v.getString("info"))
        val enc0 = v.getJSONArray("encryptions").getJSONObject(0)
        val opened = EnvelopeCrypto.hpkeAuthOpen(
            recipientX25519Private = skR,
            senderX25519Public = pkS,
            enc = enc,
            info = info,
            aad = unhex(enc0.getString("aad")),
            ct = unhex(enc0.getString("ct")),
        )
        assertArrayEquals(unhex(enc0.getString("pt")), opened)
    }

    @Test
    fun sharePayloadRefusesShortKeys() {
        val plaintext = """{"title":"Hi","body":"Secret"}""".toByteArray(StandardCharsets.UTF_8)
        val (sealed, key) = NoteCrypto.sealSharePayload(plaintext)
        assertArrayEquals(plaintext, NoteCrypto.openSharePayload(sealed, key))

        // 16-byte AES-128 key must be refused.
        val shortKey = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(16))
        assertThrows(GeneralSecurityException::class.java) {
            NoteCrypto.openSharePayload(sealed, shortKey)
        }
    }
}
