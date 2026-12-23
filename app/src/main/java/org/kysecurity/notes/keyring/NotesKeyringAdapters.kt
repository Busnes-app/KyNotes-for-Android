package org.kysecurity.notes.keyring

import org.kysecurity.notes.core.ApiException
import org.kysecurity.notes.core.AuthApi
import org.kysecurity.notes.core.DeviceCredentialToken
import org.kysecurity.notes.core.IdentityCrypto
import org.kysecurity.notes.core.IdentityKeyPair
import org.kysecurity.notes.core.ServerIdentityRecord
import org.kysecurity.notes.core.SessionCheckStatus
import org.kysecurity.notes.core.keyring.KeyringBinding
import org.kysecurity.notes.core.keyring.KeyringException
import org.kysecurity.notes.core.keyring.KeyringOriginPolicy
import org.kysecurity.notes.core.keyring.KeyringProtocol
import org.kysecurity.notes.core.keyring.KeyringSubkeyScope
import org.kysecurity.notes.core.keyring.lifecycle.HostedSession
import org.kysecurity.notes.core.keyring.lifecycle.KeyringAccount
import org.kysecurity.notes.core.keyring.lifecycle.KeyringAdvert
import org.kysecurity.notes.core.keyring.lifecycle.KeyringProfile
import org.kysecurity.notes.core.keyring.lifecycle.KeyringServer
import org.kysecurity.notes.core.keyring.lifecycle.KeyringServerException
import org.kysecurity.notes.core.keyring.lifecycle.NativeExchange
import org.kysecurity.notes.core.keyring.lifecycle.NativeStart
import org.kysecurity.notes.core.keyring.lifecycle.SessionCheck
import org.kysecurity.notes.core.keyring.lifecycle.VerifyOutcome
import org.kysecurity.notes.core.keyring.lifecycle.WriteFence
import org.kysecurity.notes.core.keyring.toAdvert
import org.kysecurity.notes.storage.AuthMode
import org.kysecurity.notes.storage.HeldIdentity
import org.kysecurity.notes.storage.StoredAccount
import java.io.IOException
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap

/** Notes' [AuthApi] as the lifecycle's [KeyringServer]. Blocking calls; run on work dispatcher. */
class AuthApiKeyringServer(
    private val api: () -> AuthApi,
    private val existingProfile: (origin: String, token: String) -> KeyringProfile? = { _, _ -> null },
) : KeyringServer {
    private val recentExchanges = ConcurrentHashMap<String, Pair<String, String>>()

    override suspend fun advert(origin: String, pin: String?): KeyringAdvert? =
        mapped { api().ssoConfig(origin, pin).toAdvert() }

    override suspend fun start(
        origin: String,
        keyringPk: String,
        codeChallenge: String,
        fresh: Boolean,
        pin: String?,
    ): NativeStart = mapped {
        // kynotes-server uses strict JSON (DisallowUnknownFields) with no `fresh` body field;
        // request fresh authentication on step-up retries via standard OIDC `prompt=login` on the
        // authorize URL without mutating any server-supplied `prompt` parameter.
        val started = api().startNativeKeyringSignIn(origin, keyringPk, codeChallenge, pin)
        val url = if (fresh) appendPromptLogin(started.authorizeUrl) else started.authorizeUrl
        NativeStart(url, started.state)
    }

    override suspend fun exchange(
        origin: String,
        code: String,
        state: String,
        codeVerifier: String,
        keyringPk: String,
        pin: String?,
    ): NativeExchange = mapped {
        val devicePubB64 = IdentityCrypto.generatePqIdentity().use { kp ->
            Base64.getEncoder().encodeToString(kp.publicKey)
        }
        val res = api().exchangeNativeKeyringCode(
            rawOrigin = origin,
            code = code,
            state = state,
            codeVerifier = codeVerifier,
            keyringPk = keyringPk,
            devicePublicKeyBase64 = devicePubB64,
            labelCiphertextBase64 = "",
            pin = pin,
        )
        val token = DeviceCredentialToken.encode(res.deviceId, res.deviceSecret)
        if (recentExchanges.size > 16) recentExchanges.clear()
        recentExchanges[token] = res.userId to res.orgId
        NativeExchange(token = token, userId = res.userId, orgId = res.orgId, handoffExpected = res.handoffExpected)
    }

    override suspend fun profile(origin: String, token: String, pin: String?): KeyringProfile = mapped {
        // Validate device credential shape locally; kynotes-server has no device-authenticated
        // profile route and `/api/v1/sync/pending` is only for checkSession(), which the lifecycle
        // asks after a refusal or once access has gone too long without a success.
        if (DeviceCredentialToken.decode(token) == null) {
            throw KeyringServerException(401, "Missing device credential.", "unauthenticated")
        }
        existingProfile(origin, token) ?: run {
            val ids = recentExchanges.remove(token)
            val uid = ids?.first.orEmpty()
            val oid = ids?.second.orEmpty()
            val label = KeyringOriginPolicy.hostOf(origin).orEmpty().ifBlank { uid }
            KeyringProfile(
                id = uid,
                username = label,
                displayName = "",
                role = "member",
                orgId = oid,
                keyringState = "ready",
            )
        }
    }

    private fun appendPromptLogin(rawUrl: String): String {
        if ('#' in rawUrl) return rawUrl
        val uri = runCatching { java.net.URI(rawUrl) }.getOrNull() ?: return rawUrl
        val rawQuery = uri.rawQuery.orEmpty()
        val hasPrompt = rawQuery.split('&').any { part ->
            part.isNotEmpty() && part.substringBefore('=').equals("prompt", ignoreCase = true)
        }
        if (hasPrompt) return rawUrl
        return if (rawQuery.isEmpty()) "$rawUrl?prompt=login" else "$rawUrl&prompt=login"
    }

    override suspend fun claimBinding(origin: String, token: String, pin: String?): KeyringBinding? = mapped {
        val (deviceId, deviceSecret) = DeviceCredentialToken.decode(token) ?: return@mapped null
        api().claimKeyringBinding(origin, deviceId, deviceSecret, pin)
    }

    override suspend fun checkSession(origin: String, token: String, pin: String?): SessionCheck {
        val (deviceId, deviceSecret) = DeviceCredentialToken.decode(token) ?: return SessionCheck.UNAUTHENTICATED
        return when (api().checkDeviceSessionStatus(origin, deviceId, deviceSecret, pin)) {
            SessionCheckStatus.VALID -> SessionCheck.VALID
            SessionCheckStatus.REVOKED -> SessionCheck.REVOKED
            SessionCheckStatus.EXPIRED -> SessionCheck.EXPIRED
            SessionCheckStatus.UNAUTHENTICATED -> SessionCheck.UNAUTHENTICATED
            SessionCheckStatus.TRANSIENT_ERROR -> SessionCheck.TRANSIENT_ERROR
        }
    }

    override suspend fun logout(origin: String, token: String, pin: String?) {
        // kynotes-server has no device-authenticated logout route (cookie sessions only;
        // back-channel logout revokes native devices server-side).
        recentExchanges.remove(token)
    }

    private inline fun <T> mapped(block: () -> T): T = try {
        block()
    } catch (e: ApiException) {
        throw KeyringServerException(e.status, e.message, e.code)
    }
}

/**
 * A session saved before keyring support has no `hostedKeyring` flag. If it is for a compiled-in
 * hosted origin, it is a hosted account all the same: hand it to the keyring lifecycle, which
 * keeps it locked until a keyring sign-in (it has no cached subkey or scope).
 */
fun StoredAccount.migratedToKeyring(stagingEnabled: Boolean): StoredAccount =
    if (!hostedKeyring && authMode != AuthMode.DEMO && KeyringOriginPolicy.isPinnedHostedOrigin(origin, stagingEnabled)) {
        copy(hostedKeyring = true)
    } else {
        this
    }

/**
 * The session a build may restore. A staging build shares the production app id, so it never
 * restores a production session (left on disk for a production build); anything else is
 * migrated with [migratedToKeyring].
 */
fun StoredAccount.restorableFor(stagingEnabled: Boolean): StoredAccount? =
    if (stagingEnabled && KeyringOriginPolicy.isProductionOriginBlockedInStaging(origin, stagingEnabled)) {
        null
    } else {
        migratedToKeyring(stagingEnabled)
    }

fun StoredAccount.toHostedSession(): HostedSession {
    val credToken = DeviceCredentialToken.encode(deviceId, deviceSecret)
    return HostedSession(
        origin = origin,
        pin = pin,
        token = credToken,
        profile = KeyringProfile(
            id = userId,
            username = username,
            displayName = "",
            role = role,
            orgId = orgId,
            keyringState = keyringState.ifBlank { null },
        ),
        deviceName = "Android",
        paired = authMode == AuthMode.PAIRED_DEVICE,
        unverifiedBuild = keyringUnverifiedBuild,
        account = if (keyringIssuer.isBlank()) null else KeyringAccount(keyringIssuer, keyringOrgId, keyringSubject, keyringClientId),
        keyringState = keyringState,
        paused = keyringPaused,
        verifiedAtMs = keyringVerifiedAtMs,
    )
}

fun HostedSession.toStoredAccount(): StoredAccount {
    val decoded = DeviceCredentialToken.decode(token)
    val devId = decoded?.first.orEmpty()
    val devSecret = decoded?.second.orEmpty()
    return StoredAccount(
        origin = origin,
        pin = pin,
        authMode = AuthMode.PAIRED_DEVICE,
        userId = profile.id,
        username = profile.username.ifBlank { KeyringOriginPolicy.hostOf(origin).orEmpty() },
        role = profile.role.ifBlank { "member" },
        sessionCookie = "",
        csrfToken = "",
        deviceId = devId,
        deviceSecret = devSecret,
        deviceFingerprint = "",
        devicePrivateKeyB64 = "",
        orgId = profile.orgId,
        hostedKeyring = true,
        keyringUnverifiedBuild = unverifiedBuild,
        keyringIssuer = account?.issuer.orEmpty(),
        keyringOrgId = account?.orgId.orEmpty(),
        keyringSubject = account?.subject.orEmpty(),
        keyringClientId = account?.clientId.orEmpty(),
        keyringState = keyringState,
        keyringPaused = paused,
        keyringVerifiedAtMs = verifiedAtMs,
    )
}

/**
 * Notes `keyring/1` identity unwrap and silent first-open provisioning (`app="kynotes"`,
 * `purpose="identity"`, 3,411-byte PQ envelope), matching `kynotes-server/web/src/appKeyring.ts`
 * and Wave 3 spec §6 & D2.
 */
object NotesKeyringCrypto {
    fun verify(
        api: AuthApi,
        session: HostedSession,
        scope: KeyringSubkeyScope,
        subkey: ByteArray,
        fence: WriteFence,
        loadCachedRecord: (origin: String, userId: String) -> ServerIdentityRecord?,
        saveCachedRecord: (origin: String, userId: String, record: ServerIdentityRecord) -> Unit,
        onVerifiedIdentity: (HeldIdentity) -> Unit,
        retriedAfterConflict: Boolean = false,
    ): VerifyOutcome {
        val (deviceId, deviceSecret) = DeviceCredentialToken.decode(session.token)
            ?: return VerifyOutcome.Failed("Missing native device credential.")

        var fromServer = true
        val existing: ServerIdentityRecord? = try {
            api.myIdentityByDevice(session.origin, deviceId, deviceSecret, session.pin)
        } catch (e: ApiException) {
            if (e.status == 403 && e.code == "legacy_key") return VerifyOutcome.LegacyKey
            if ((e.status == 401 || e.status == 403) && e.fromServer && e.code != null) return VerifyOutcome.Failed(e.message)
            // 5xx, or a refusal the server did not write itself: fall back to cached keyring/1 ciphertext when unlocking offline.
            val cached = loadCachedRecord(session.origin, session.profile.id)
                ?: return VerifyOutcome.Failed(e.message)
            fromServer = false
            cached
        } catch (e: IOException) {
            val cached = loadCachedRecord(session.origin, session.profile.id)
                ?: return VerifyOutcome.Failed(e.message ?: "Could not reach server to unlock encryption identity.")
            fromServer = false
            cached
        }

        if (existing != null) {
            if (existing.wrapAlg != KeyringProtocol.WRAP_ALG_KEYRING_V1 || existing.wrappedPrivateKeyBase64.isNullOrBlank()) {
                return VerifyOutcome.LegacyKey
            }
            val held = unwrapAndVerifyRecord(existing, session.profile.id, session.profile.orgId, scope, subkey)
                ?: return VerifyOutcome.Failed("Could not unwrap encryption identity with suite keyring.")
            return try {
                fence.write {
                    if (fromServer) saveCachedRecord(session.origin, session.profile.id, existing)
                    onVerifiedIdentity(held)
                }
                VerifyOutcome.Verified(0)
            } catch (e: Exception) {
                held.close()
                VerifyOutcome.Failed(e.message)
            }
        }

        // First open (404): silently generate PQ identity, wrap as keyring/1 (3,411 B), and upload.
        val fresh = IdentityCrypto.generatePqIdentity()
        val wrapped = try {
            KeyringProtocol.sealKeyringV1(
                subkey = subkey,
                app = KeyringProtocol.APP_NAME,
                orgId = scope.orgId,
                userId = scope.userId,
                purpose = KeyringProtocol.PURPOSE_IDENTITY,
                keyVersion = scope.keyVersion,
                plaintext = fresh.privateKey,
            )
        } catch (e: Exception) {
            fresh.close()
            return VerifyOutcome.Failed(e.message)
        }
        if (wrapped.size != KeyringProtocol.PQ_KEYRING_V1_BYTES) {
            fresh.close()
            return VerifyOutcome.Failed("Unexpected wrapped identity size: ${wrapped.size}")
        }
        val b64 = Base64.getEncoder()
        val pubB64 = b64.encodeToString(fresh.publicKey)
        val wrappedB64 = b64.encodeToString(wrapped)
        val uploaded = try {
            api.uploadKeyringIdentityByDevice(
                rawOrigin = session.origin,
                deviceId = deviceId,
                deviceSecret = deviceSecret,
                publicKeyBase64 = pubB64,
                wrappedPrivateKeyBase64 = wrappedB64,
                pin = session.pin,
            )
        } catch (e: ApiException) {
            fresh.close()
            if ((e.status == 401 || e.status == 403) && e.code == "step_up_required") {
                return VerifyOutcome.StepUp
            }
            if (e.status == 409) {
                if (retriedAfterConflict) return VerifyOutcome.Failed("Identity already exists on server; try again.")
                return verify(
                    api = api,
                    session = session,
                    scope = scope,
                    subkey = subkey,
                    fence = fence,
                    loadCachedRecord = loadCachedRecord,
                    saveCachedRecord = saveCachedRecord,
                    onVerifiedIdentity = onVerifiedIdentity,
                    retriedAfterConflict = true,
                )
            }
            return VerifyOutcome.Failed(e.message)
        } catch (e: Exception) {
            fresh.close()
            return VerifyOutcome.Failed(e.message)
        }

        val (identityDeviceId, identityOrgId) = uploaded
        val effectiveOrgId = identityOrgId.ifBlank { session.profile.orgId }
        val record = ServerIdentityRecord(
            deviceId = identityDeviceId,
            orgId = effectiveOrgId,
            publicKeyBase64 = pubB64,
            wrapAlg = KeyringProtocol.WRAP_ALG_KEYRING_V1,
            wrappedPrivateKeyBase64 = wrappedB64,
            recoveryId = null,
        )
        val held = HeldIdentity(
            userId = session.profile.id,
            deviceId = identityDeviceId,
            orgId = effectiveOrgId,
            keyPair = fresh,
        )
        return try {
            fence.write {
                saveCachedRecord(session.origin, session.profile.id, record)
                onVerifiedIdentity(held)
            }
            VerifyOutcome.Verified(0)
        } catch (e: Exception) {
            held.close()
            VerifyOutcome.Failed(e.message)
        }
    }

    private fun unwrapAndVerifyRecord(
        record: ServerIdentityRecord,
        userId: String,
        fallbackOrgId: String,
        scope: KeyringSubkeyScope,
        subkey: ByteArray,
    ): HeldIdentity? {
        val wrapped = try {
            Base64.getDecoder().decode(record.wrappedPrivateKeyBase64)
        } catch (_: Exception) {
            return null
        }
        val serverPub = try {
            Base64.getDecoder().decode(record.publicKeyBase64)
        } catch (_: Exception) {
            return null
        }
        val privateKey = try {
            KeyringProtocol.openKeyringV1(
                subkey = subkey,
                app = KeyringProtocol.APP_NAME,
                orgId = scope.orgId,
                userId = scope.userId,
                purpose = KeyringProtocol.PURPOSE_IDENTITY,
                envelope = wrapped,
            )
        } catch (_: KeyringException) {
            return null
        } catch (_: Exception) {
            return null
        }
        val derivedPub = try {
            IdentityCrypto.identityPublic(privateKey)
        } catch (_: Exception) {
            privateKey.fill(0)
            return null
        }
        if (!MessageDigest.isEqual(derivedPub, serverPub)) {
            privateKey.fill(0)
            return null
        }
        return HeldIdentity(
            userId = userId,
            deviceId = record.deviceId,
            orgId = record.orgId.ifBlank { fallbackOrgId },
            keyPair = IdentityKeyPair(privateKey = privateKey, publicKey = derivedPub),
        )
    }
}
