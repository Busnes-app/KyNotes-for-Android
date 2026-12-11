package org.kysecurity.notes.core.keyring.lifecycle

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.notes.core.keyring.AppLinkPreflightResult
import org.kysecurity.notes.core.keyring.BrowserSelection
import org.kysecurity.notes.core.keyring.KeyringOriginPolicy
import org.kysecurity.notes.core.keyring.KeyringUiState
import org.kysecurity.notes.core.keyring.KeyringUserAuthRequiredException

/**
 * Deterministic tests of [KeyringLifecycle] on a virtual-time dispatcher.
 * Covers Invariants 1-4 plus fail-closed protocol paths and Notes revocation codes (`device_revoked`, `step_up_required`).
 */
@OptIn(ExperimentalCoroutinesApi::class)
class KeyringLifecycleTest {
    private val server = FakeServer()
    private val vault = FakeVault()
    private val app = FakeApp()
    private var nowMs = 1_700_000_000_000L
    private val launched = mutableListOf<String>()
    private val scopes = mutableListOf<CoroutineScope>()

    @After
    fun tearDown() = scopes.forEach { it.cancel() }

    private fun TestScope.lifecycle(
        restored: HostedSession? = null,
        staging: Boolean = false,
    ): KeyringLifecycle {
        val d = StandardTestDispatcher(testScheduler)
        val actorScope = CoroutineScope(d + SupervisorJob()).also { scopes += it }
        return KeyringLifecycle(
            server = server,
            vault = vault,
            app = app,
            restored = restored,
            scope = actorScope,
            actorDispatcher = d,
            workDispatcher = d,
            callbackHosts = setOf("notes.example.test"),
            sessionPaths = setOf("/api/v1/sync/pending", "/api/v1/me/identity"),
            stagingEnabled = staging,
            clockMs = { nowMs },
        ).also { advanceUntilIdle() }
    }

    private fun request(
        origin: String = Fx.ORIGIN,
        advert: KeyringAdvert? = Fx.advert,
        preflight: AppLinkPreflightResult = AppLinkPreflightResult.Verified,
        fresh: Boolean = false,
        isRetry: Boolean = false,
        launch: Boolean = true,
    ) = SignInRequest(
        origin = origin,
        advert = advert,
        preflight = preflight,
        browsers = BrowserSelection.Direct(Fx.chrome),
        fresh = fresh,
        isRetry = isRetry,
        launcher = { pkg, _ ->
            launched += pkg
            launch
        },
    )

    private fun TestScope.signIn(lc: KeyringLifecycle, fresh: Boolean = false) {
        assertTrue(lc.beginSignIn(request(fresh = fresh)))
        advanceUntilIdle()
        assertTrue(lc.state.value is KeyringUiState.AwaitingBrowser)
        lc.deliverCallback(server.callback())
        advanceUntilIdle()
    }

    private fun KeyringLifecycle.reject(token: String, status: Int, code: String?, path: String = "/api/v1/containers/nb1") =
        onRejection(Fx.ORIGIN, token, status, code, path)

    @Test
    fun signInPublishesOnlyAtReadyAndClosesTheVerificationFence() = runTest {
        app.verifyGate = CompletableDeferred()
        val lc = lifecycle()
        assertTrue(lc.beginSignIn(request()))
        advanceUntilIdle()
        assertEquals(0, app.publishCount)
        lc.deliverCallback(server.callback())
        advanceUntilIdle()

        assertEquals(KeyringUiState.Unlocking, lc.state.value)
        assertEquals(0, app.publishCount)
        assertNull(app.persisted)
        assertTrue(app.lastFence!!.isOpen)
        assertTrue(vault.commits.isEmpty())

        app.verifyGate!!.complete(Unit)
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertEquals(1, app.publishCount)
        assertFalse(app.lastFence!!.isOpen)
        assertArrayEquals(Fx.subkey, vault.activeSubkey())
        assertEquals("tok-new-1", app.persisted!!.token)
    }

    @Test
    fun cacheUnlockPublishesOnlyAfterVerificationAndLeavingReadyUnpublishes() = runTest {
        vault.seed()
        app.verifyGate = CompletableDeferred()
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        assertEquals(KeyringUiState.Unlocking, lc.state.value)
        assertEquals(0, app.publishCount)

        app.verifyGate!!.complete(Unit)
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertEquals(1, app.publishCount)
        assertArrayEquals(Fx.subkey, app.verifiedSubkeys.single())

        lc.reject("tok-0", 401, "session_expired")
        advanceUntilIdle()
        assertNull(app.published)
        assertEquals(1, app.unpublishCount)
    }

    @Test
    fun failedVerificationNeverPublishesOrCachesAndClosesTheFence() = runTest {
        app.outcome = VerifyOutcome.Failed("key server unreachable")
        val lc = lifecycle()
        signIn(lc)
        val locked = lc.state.value as KeyringUiState.Locked
        assertTrue(locked.reason.contains("unreachable"))
        assertEquals(0, app.publishCount)
        assertNull(app.persisted)
        assertTrue(vault.commits.isEmpty())
        assertEquals(1, vault.discarded.size)
        assertFalse(app.lastFence!!.isOpen)
    }

    @Test
    fun revocationDuringVerificationLeavesNothingPersisted() = runTest {
        vault.seed()
        app.store += "old-state"
        app.verifyGate = CompletableDeferred()
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        assertEquals(listOf("old-state", "opened:notes-u1"), app.store)

        lc.reject("tok-0", 401, "device_revoked")
        advanceUntilIdle()
        assertEquals(listOf("notes-u1"), app.wipedStores)
        assertTrue(app.store.isEmpty())

        app.verifyGate!!.complete(Unit)
        advanceUntilIdle()
        assertEquals(1, app.fencedWritesRefused)
        assertTrue(app.store.isEmpty())
        assertNull(vault.active)
        assertNull(app.persisted)
        assertEquals(0, app.publishCount)
        assertTrue(lc.state.value !is KeyringUiState.Ready)
    }

    @Test
    fun revocationDuringSaveDiscardsTheSaveAndCommitsNothing() = runTest {
        vault.seed()
        val gate = CompletableDeferred<Unit>().also { vault.sealGates += it }
        val lc = lifecycle(restored = Fx.session("tok-0"))
        signIn(lc)
        assertEquals(KeyringUiState.Unlocking, lc.state.value)

        lc.reject("tok-0", 401, "device_revoked")
        advanceUntilIdle()
        gate.complete(Unit)
        advanceUntilIdle()

        assertNull(vault.active)
        assertEquals(listOf("save-2"), vault.discarded)
        assertTrue(vault.commits.isEmpty())
        assertNull(app.persisted)
        assertEquals(0, app.publishCount)
        assertTrue(app.store.isEmpty())
    }

    @Test
    fun revocationJustBeforeTheCommitEventDropsTheCommit() = runTest {
        vault.seed()
        val gate = CompletableDeferred<Unit>().also { vault.sealGates += it }
        val lc = lifecycle(restored = Fx.session("tok-0"))
        signIn(lc)
        lc.reject("tok-0", 401, "device_revoked")
        gate.complete(Unit)
        advanceUntilIdle()

        assertNull(vault.active)
        assertNull(app.persisted)
        assertEquals(0, app.publishCount)
        assertTrue(lc.state.value !is KeyringUiState.Ready)
    }

    @Test
    fun revocationJustAfterTheCommitWipesTheNewSession() = runTest {
        val lc = lifecycle()
        signIn(lc)
        assertEquals(KeyringUiState.Ready(2), lc.state.value)

        lc.reject("tok-new-1", 401, "device_revoked")
        advanceUntilIdle()
        assertNull(vault.active)
        assertNull(app.persisted)
        assertNull(app.published)
        assertTrue(app.store.isEmpty())
        assertEquals(listOf("notes-u1"), app.wipedStores)
    }

    @Test
    fun signOutDuringUnlockWipesEverythingAndTheUnlockCannotFinish() = runTest {
        vault.seed()
        vault.openGate = CompletableDeferred()
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()

        lc.signOut()
        advanceUntilIdle()
        assertNull(vault.active)
        assertNull(app.persisted)
        assertEquals(listOf("tok-0"), server.logouts)

        vault.openGate!!.complete(Unit)
        advanceUntilIdle()
        assertEquals(0, app.verifyCalls)
        assertEquals(KeyringUiState.Idle, lc.state.value)
    }

    @Test
    fun staleSignInCompletionLeavesTheNewerVerificationRunning() = runTest {
        val first = CompletableDeferred<Unit>().also { app.verifyGates += it }
        val second = CompletableDeferred<Unit>().also { app.verifyGates += it }
        val lc = lifecycle()
        signIn(lc)
        signIn(lc)
        assertEquals(KeyringUiState.Unlocking, lc.state.value)

        first.complete(Unit)
        advanceUntilIdle()
        assertEquals(KeyringUiState.Unlocking, lc.state.value)
        assertTrue(app.fences[1].isOpen)
        assertFalse(app.fences[0].isOpen)

        second.complete(Unit)
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertFalse(app.fences[1].isOpen)
    }

    @Test
    fun callbackDuringAnAutoUnlockLeavesOneTrackedVerificationAndSignOutStopsBoth() = runTest {
        val beforeDeath = lifecycle()
        assertTrue(beforeDeath.beginSignIn(request()))
        advanceUntilIdle()
        assertNotNull(vault.pending)

        vault.seed()
        val unlockGate = CompletableDeferred<Unit>().also { app.verifyGates += it }
        val signInGate = CompletableDeferred<Unit>().also { app.verifyGates += it }
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        lc.deliverCallback(server.callback())
        advanceUntilIdle()
        assertEquals(2, app.verifyCalls)
        assertFalse(app.fences[0].isOpen)

        unlockGate.complete(Unit)
        advanceUntilIdle()
        assertEquals(KeyringUiState.Unlocking, lc.state.value)
        assertTrue(app.fences[1].isOpen)

        lc.signOut()
        advanceUntilIdle()
        assertTrue(app.fences.none { it.isOpen })

        signInGate.complete(Unit)
        advanceUntilIdle()
        assertEquals(2, app.fencedWritesRefused)
        assertTrue(app.store.isEmpty())
        assertNull(vault.active)
        assertNull(app.persisted)
        assertEquals(0, app.publishCount)
    }

    @Test
    fun callbackVerdictIsFalseForAForgedCallbackAndTrueForTheRealOne() = runTest {
        val lc = lifecycle()
        assertTrue(lc.beginSignIn(request()))
        advanceUntilIdle()
        val forged = lc.deliverCallback("${Fx.ORIGIN}/auth/android/callback?code=evil&state=wrong#kh=bad&kh_pk=xwing:1&kh_kv=1&kh_rv=${Fx.KEYRING_VERSION}")
        advanceUntilIdle()
        assertFalse(forged.await())
        assertNotNull(vault.pending)
        assertTrue(lc.state.value is KeyringUiState.AwaitingBrowser)

        val real = lc.deliverCallback(server.callback())
        advanceUntilIdle()
        assertTrue(real.await())
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
    }

    @Test
    fun callbackWhoseCleanupFailsStillWipesTheSeed() = runTest {
        val beforeDeath = lifecycle()
        assertTrue(beforeDeath.beginSignIn(request()))
        advanceUntilIdle()
        val lc = lifecycle()
        vault.clearPendingError = java.io.IOException("disk gone")
        val verdict = lc.deliverCallback(server.callback())
        advanceUntilIdle()
        assertFalse(verdict.await())
        val owned = vault.loadedFlows.last()
        assertTrue(owned.seed.all { it == 0.toByte() })

        vault.clearPendingError = null
        assertNotNull(vault.pending)
        val tokens = server.tokenCount
        assertFalse(lc.deliverCallback(server.callback()).also { advanceUntilIdle() }.await())
        assertEquals(tokens, server.tokenCount)
    }

    @Test
    fun policyChangeDuringUnlockAndFromReadyStopsAppAndEndsRetryable() = runTest {
        val lc = lifecycle()
        signIn(lc)
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertTrue(app.backgroundRunning)

        var applied = false
        lc.changeDeviceLockPolicy { applied = true }
        advanceUntilIdle()
        assertTrue(applied)
        val locked = lc.state.value as KeyringUiState.Locked
        assertTrue(locked.allowRetry)
        assertNull(app.published)
        assertFalse(app.backgroundRunning)
        assertNull(vault.active)
        assertNotNull(app.persisted)
    }

    @Test
    fun engineIsInvisibleUntilReadyAndBackgroundWorkStartsOnlyAfter() = runTest {
        val lc = lifecycle()
        app.stateProbe = { lc.state.value }
        val seen = mutableListOf<Pair<KeyringUiState, Boolean>>()
        val observer = launch { lc.state.collect { seen += it to app.backgroundRunning; assertTrue(it !is KeyringUiState.Ready || app.published != null) } }
        signIn(lc)
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertEquals(listOf<KeyringUiState?>(KeyringUiState.Unlocking), app.prepareStates)
        assertEquals(listOf<KeyringUiState?>(KeyringUiState.Ready(2)), app.publishStates)
        assertTrue(seen.filter { it.first !is KeyringUiState.Ready }.none { it.second })
        observer.cancel()
    }

    @Test
    fun expiredThenUnknown401StillWipesSubkeyAndThenRevokedEscalatesToTier1() = runTest {
        vault.seed()
        app.store += "drafts"
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, "session_expired")
        advanceUntilIdle()
        assertNull(app.persisted)
        assertNotNull(vault.active)
        assertEquals(listOf("drafts"), app.store)

        lc.reject("tok-0", 401, null)
        advanceUntilIdle()
        assertNull(vault.active)
        assertTrue(app.wipedStores.isEmpty())

        lc.reject("tok-0", 401, "device_revoked")
        advanceUntilIdle()
        assertEquals(listOf("notes-u1"), app.wipedStores)
        assertTrue(app.store.isEmpty())
    }

    @Test
    fun stepUp401AndResourceOnly403DoNotWipeSession() = runTest {
        vault.seed()
        server.check = SessionCheck.VALID
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, "step_up_required", path = "/api/v1/me/identity")
        advanceUntilIdle()
        assertNotNull("401 step_up_required is not a rejection", vault.active)
        assertEquals(0, app.clears)
        assertEquals(0, server.checkCalls)

        lc.reject("tok-0", 403, null, path = "/api/v1/containers/nb-secret")
        advanceUntilIdle()
        assertNotNull(vault.active)
        assertEquals(0, app.clears)

        lc.reject("tok-0", 403, null, path = "/api/v1/sync/pending")
        advanceUntilIdle()
        assertNull("session-route 403 is at least Tier 2", vault.active)
    }

    @Test
    fun diagnosticCanRaiseButNeverRescue() = runTest {
        vault.seed()
        server.check = SessionCheck.VALID
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, null)
        advanceUntilIdle()
        assertEquals(1, server.checkCalls)
        assertNull(vault.active)
        assertNull(app.persisted)

        vault.seed()
        server.check = SessionCheck.REVOKED
        val lc2 = lifecycle(restored = Fx.session("tok-1"))
        lc2.reject("tok-1", 401, null)
        advanceUntilIdle()
        assertEquals(listOf("notes-u1"), app.wipedStores)
    }

    @Test
    fun stalePromptFinishingAfterANewerSaveNeverTouchesTheNewerCache() = runTest {
        val firstPrompt = CompletableDeferred<Unit>().also { vault.sealGates += it }
        val lc = lifecycle()
        signIn(lc)
        assertEquals(KeyringUiState.Unlocking, lc.state.value)

        signIn(lc)
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertEquals(listOf("save-2"), vault.commits)

        firstPrompt.complete(Unit)
        advanceUntilIdle()
        assertEquals("save-2", vault.active!!.ownerId)
        assertEquals(listOf("save-1"), vault.discarded)
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
    }

    @Test
    fun forgedCallbackIsIgnoredWithoutTouchingTheSeed() = runTest {
        val lc = lifecycle()
        assertTrue(lc.beginSignIn(request()))
        advanceUntilIdle()
        val seed = vault.pending!!.seed.copyOf()
        lc.deliverCallback("${Fx.ORIGIN}/auth/android/callback?code=evil&state=wrong#kh=bad&kh_pk=xwing:1&kh_kv=1&kh_rv=${Fx.KEYRING_VERSION}")
        lc.deliverCallback("${Fx.ORIGIN}/auth/android/callback?code=c&state=${server.lastState}&bad=%zz#kh=abc")
        advanceUntilIdle()
        assertTrue(lc.state.value is KeyringUiState.AwaitingBrowser)
        assertArrayEquals(seed, vault.pending!!.seed)

        lc.deliverCallback("${Fx.ORIGIN}/auth/android/callback?code=c&state=${server.lastState}#kh=%zz&kh_pk=xwing:1&kh_kv=1&kh_rv=${Fx.KEYRING_VERSION}")
        advanceUntilIdle()
        assertTrue((lc.state.value as KeyringUiState.Locked).reason.contains("Malformed", ignoreCase = true))
        assertNull(vault.pending)
    }

    @Test
    fun resumingWithoutACallbackWipesTheSeedAndOffersTryAgain() = runTest {
        val lc = lifecycle()
        lc.beginSignIn(request())
        advanceUntilIdle()
        assertNotNull(vault.pending)
        lc.onHostActivityResumed()
        advanceUntilIdle()
        assertTrue(lc.state.value is KeyringUiState.NoCallback)
        assertNull(vault.pending)
    }

    @Test
    fun stepUpRetriesFreshOnceAndNeverLoops() = runTest {
        app.outcome = VerifyOutcome.StepUp
        val lc = lifecycle()
        signIn(lc)
        assertFalse(server.lastFresh)
        assertEquals(KeyringUiState.StepUpRequired(Fx.ORIGIN), lc.state.value)
        signIn(lc, fresh = true)
        assertTrue(server.lastFresh)
        assertTrue(lc.state.value is KeyringUiState.Locked)
        assertNull(app.persisted)
    }

    @Test
    fun preflightFailuresNeverCallStart() = runTest {
        val lc = lifecycle()
        assertTrue(lc.beginSignIn(request(preflight = AppLinkPreflightResult.LinkHandlingDisabled("notes.example.test", "pkg"))))
        advanceUntilIdle()
        assertTrue(lc.state.value is KeyringUiState.LinkHandlingDisabled)
        assertTrue(lc.beginSignIn(request(preflight = AppLinkPreflightResult.UnverifiedBuild("notes.example.test"))))
        advanceUntilIdle()
        assertTrue(lc.state.value is KeyringUiState.UnverifiedBuild)
        assertEquals(0, server.startCount)
        assertTrue(launched.isEmpty())
    }

    @Test
    fun codeExpiredInvalidatedKeyAndUnverifiedBuildFailClosedWithoutRegenerating() = runTest {
        server.exchangeError = KeyringServerException(400, "authorization code expired", "code_expired")
        val lc = lifecycle(restored = Fx.session("tok-0").copy(account = Fx.account))
        signIn(lc)
        val locked = lc.state.value as KeyringUiState.Locked
        assertTrue(locked.reason.contains("expired", ignoreCase = true))
        assertTrue(locked.allowRetry)

        vault.seed()
        vault.openResult = SubkeyOpenResult.Invalidated
        lc.unlock()
        advanceUntilIdle()
        assertTrue(lc.state.value is KeyringUiState.Locked)
        assertNull(vault.active)
        assertEquals(0, app.verifyCalls)

        val unverified = lifecycle(restored = Fx.session("tok-u").copy(unverifiedBuild = true))
        unverified.unlock()
        advanceUntilIdle()
        val u = unverified.state.value as KeyringUiState.Locked
        assertTrue(u.isUnverifiedBuild)
        assertFalse(u.allowRetry)
    }

    @Test
    fun declinedDeviceLockNeverWipesAndRetriesCleanly() = runTest {
        vault.sealError = KeyringUserAuthRequiredException("Device unlock required")
        val lc = lifecycle()
        signIn(lc)
        val authLocked = lc.state.value as KeyringUiState.Locked
        assertTrue(authLocked.requiresDeviceAuth)
        assertEquals(Fx.ORIGIN, authLocked.origin)
        assertNull(app.persisted)

        vault.sealError = null
        signIn(lc)
        assertEquals(KeyringUiState.Ready(2), lc.state.value)

        val wipes = vault.wipes
        vault.openResult = SubkeyOpenResult.AuthenticationRequired
        app.published = null
        val relaunch = lifecycle(restored = app.persisted)
        relaunch.unlock()
        advanceUntilIdle()
        assertTrue((relaunch.state.value as KeyringUiState.Locked).requiresDeviceAuth)
        assertEquals(wipes, vault.wipes)
        assertNotNull(vault.active)

        vault.openResult = null
        relaunch.unlock()
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), relaunch.state.value)
    }

    @Test
    fun legacyIdentityFailsClosedOnSignInAndCacheUnlock() = runTest {
        app.outcome = VerifyOutcome.LegacyKey
        val lc = lifecycle()
        signIn(lc)
        val signInLocked = lc.state.value as KeyringUiState.Locked
        assertEquals(KeyringLifecycle.LEGACY_KEY_ERROR_CODE, signInLocked.errorCode)
        assertFalse(signInLocked.allowRetry)
        assertNull(app.persisted)
        assertNull(vault.active)

        vault.seed()
        val relaunch = lifecycle(restored = Fx.session("tok-legacy"))
        relaunch.unlock()
        advanceUntilIdle()
        val cacheLocked = relaunch.state.value as KeyringUiState.Locked
        assertEquals(KeyringLifecycle.LEGACY_KEY_ERROR_CODE, cacheLocked.errorCode)
        assertEquals(0, app.publishCount)
    }

    @Test
    fun stagingBuildRejectsProductionAndNeverCallsStart() = runTest {
        val lc = lifecycle(staging = true)
        assertTrue(lc.beginSignIn(request(origin = KeyringOriginPolicy.PROD_NOTES_ORIGIN)))
        advanceUntilIdle()
        val locked = lc.state.value as KeyringUiState.Locked
        assertFalse(locked.allowRetry)
        assertTrue(locked.reason.contains("Staging"))
        assertEquals(0, server.startCount)
    }

    @Test
    fun differentAccountOnReauthWipesTheOldAccountsStores() = runTest {
        val lc = lifecycle(restored = Fx.session("tok-0", userId = "someone-else"))
        signIn(lc)
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertEquals(listOf("someone-else"), app.wipedStores)
    }

    @Test
    fun selfHostedServerNeverEntersTheLifecycle() = runTest {
        val lc = lifecycle()
        val handled = lc.beginSignIn(request(advert = KeyringAdvert(hostedMode = false, issuer = "", clientId = "")))
        advanceUntilIdle()
        assertFalse(handled)
        assertEquals(KeyringUiState.Idle, lc.state.value)
        assertEquals(0, server.startCount)
        assertNull(vault.pending)
    }
}
