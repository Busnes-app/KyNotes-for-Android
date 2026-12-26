package org.kysecurity.notes.core.keyring.lifecycle

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.notes.core.DeviceCredentialToken
import org.kysecurity.notes.core.OwedSignOut
import org.kysecurity.notes.core.OwedSignOuts
import org.kysecurity.notes.core.SignOutAnswer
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
    private var nowMs = Fx.START_MS

    /** Set to move the wall clock and the running clock apart, or to restart the phone. */
    private var phone: PhoneTime? = null
    private val launched = mutableListOf<String>()
    private val scopes = mutableListOf<CoroutineScope>()
    private var owedList = emptyList<OwedSignOut>()

    @After
    fun tearDown() = scopes.forEach { it.cancel() }

    private fun TestScope.lifecycle(
        restored: HostedSession? = null,
        staging: Boolean = false,
        port: HostedAppPort = app,
    ): KeyringLifecycle {
        val d = StandardTestDispatcher(testScheduler)
        val actorScope = CoroutineScope(d + SupervisorJob()).also { scopes += it }
        return KeyringLifecycle(
            server = server,
            vault = vault,
            app = port,
            restored = restored,
            scope = actorScope,
            actorDispatcher = d,
            workDispatcher = d,
            callbackHosts = setOf("notes.example.test"),
            stagingEnabled = staging,
            clock = { phone ?: Fx.at(nowMs) },
        ).also { it.start(); advanceUntilIdle() }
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

    private fun KeyringLifecycle.reject(token: String, code: String?, order: Long = RequestOrder.next()) =
        onRejection(Fx.ORIGIN, token, code, order)

    /** Nothing was deleted: session, cached key and stores are all still there. */
    private fun assertKept(stores: List<String> = listOf("drafts")) {
        assertNotNull(vault.active)
        assertEquals(0, vault.wipes)
        assertEquals(0, app.clears)
        assertTrue(app.wipedStores.isEmpty())
        assertEquals(stores, app.store.filter { it in stores })
    }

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

        lc.reject("tok-0", "session_expired")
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

        server.check = SessionCheck.REVOKED
        lc.reject("tok-0", "device_revoked")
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

        server.check = SessionCheck.REVOKED
        lc.reject("tok-0", "device_revoked")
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
    fun aSignInThatFinishesBeforeTheOldRevocationIsConfirmedStands() = runTest {
        server.check = SessionCheck.REVOKED
        server.checkGate = CompletableDeferred()
        vault.seed()
        val gate = CompletableDeferred<Unit>().also { vault.sealGates += it }
        val lc = lifecycle(restored = Fx.session("tok-0"))
        signIn(lc)
        lc.reject("tok-0", "device_revoked")
        gate.complete(Unit)
        advanceUntilIdle()
        server.checkGate!!.complete(Unit)
        advanceUntilIdle()

        assertEquals("the old session's answer never touches the new one", KeyringUiState.Ready(2), lc.state.value)
        assertEquals("tok-new-1", app.persisted!!.token)
        assertFalse(app.persisted!!.paused)
        assertTrue(app.wipedStores.isEmpty())
    }

    @Test
    fun revocationJustAfterTheCommitWipesTheNewSession() = runTest {
        server.check = SessionCheck.REVOKED
        val lc = lifecycle()
        signIn(lc)
        assertEquals(KeyringUiState.Ready(2), lc.state.value)

        lc.reject("tok-new-1", "device_revoked")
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
        assertEquals(listOf("tok-0"), app.owedSignOuts)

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
    fun noRefusalOrOutageDeletesAnything() = runTest {
        for (code in listOf("unauthenticated", "session_expired", "device_expired", "device_revoked", "some_proxy", null)) {
            for (check in SessionCheck.entries - SessionCheck.REVOKED) {
                vault.seed()
                app.store.clear()
                app.store += "drafts"
                app.published = null
                server.check = check
                val lc = lifecycle(restored = Fx.session("tok-0"))
                lc.unlock()
                advanceUntilIdle()
                lc.reject("tok-0", code)
                advanceUntilIdle()
                assertKept()
                val refused = check == SessionCheck.EXPIRED || check == SessionCheck.UNAUTHENTICATED ||
                    (check != SessionCheck.VALID && code in listOf("session_expired", "device_expired", "device_revoked"))
                assertEquals("$code then $check", !refused, lc.state.value is KeyringUiState.Ready)
            }
        }
    }

    @Test
    fun refusalPausesDurablyAndOutlastsOutagesAndRestartsUntilANewerSuccess() = runTest {
        vault.seed()
        app.store += "drafts"
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        lc.reject("tok-0", "session_expired")
        advanceUntilIdle()
        assertTrue(server.checkCalls > 1)
        assertEquals(KeyringLifecycle.PAUSED_REFUSED, (lc.state.value as KeyringUiState.Locked).reason)
        assertNull(app.published)
        assertTrue("the pause is saved", app.persisted!!.paused)

        val relaunch = lifecycle(restored = app.persisted)
        relaunch.unlock()
        advanceUntilIdle()
        assertEquals(KeyringLifecycle.PAUSED_REFUSED, (relaunch.state.value as KeyringUiState.Locked).reason)

        server.check = SessionCheck.VALID
        relaunch.checkAccess()
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), relaunch.state.value)
        assertFalse(app.persisted!!.paused)
        assertKept()
    }

    @Test
    fun aRouteThatRefusesDevicesNeverInterruptsAHealthySession() = runTest {
        vault.seed()
        server.check = SessionCheck.VALID
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        val unpublished = app.unpublishCount
        server.checkCalls = 0
        repeat(3) {
            lc.reject("tok-0", "unauthenticated")
            advanceUntilIdle()
        }
        assertEquals(3, server.checkCalls)
        assertEquals(unpublished, app.unpublishCount)
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
    }

    @Test
    fun answersAreJudgedInTheOrderTheirRequestsStarted() = runTest {
        vault.seed()
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        val older = RequestOrder.next()
        lc.onSuccess(Fx.ORIGIN, "tok-0", RequestOrder.next())
        lc.reject("tok-0", "session_expired", order = older)
        advanceUntilIdle()
        assertTrue("a refusal older than a success is stale", lc.state.value is KeyringUiState.Ready)

        // The check starts, the server then refuses a later request, and only then answers "valid".
        server.checkGate = CompletableDeferred()
        server.checks += listOf(SessionCheck.VALID, SessionCheck.UNAUTHENTICATED)
        lc.reject("tok-0", "some_proxy")
        advanceUntilIdle()
        lc.reject("tok-0", "session_expired")
        advanceUntilIdle()
        server.checkGate!!.complete(Unit)
        advanceUntilIdle()
        assertTrue("an older success never lifts a newer refusal", lc.state.value is KeyringUiState.Locked)
        assertTrue(app.persisted!!.paused)
    }

    @Test
    fun accessPausesOnlyAfter24HoursOfOutageAndComesBackWithTheServer() = runTest {
        vault.seed()
        app.store += "drafts"
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        server.checkCalls = 0 // the start asked already
        nowMs += KeyringLifecycle.ACCESS_GRACE_MS - 1
        lc.checkAccess()
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertTrue("asked, but nobody answered", server.checkCalls > 0)

        nowMs += 1
        lc.checkAccess()
        advanceUntilIdle()
        assertEquals(KeyringLifecycle.PAUSED_OUTAGE, (lc.state.value as KeyringUiState.Locked).reason)

        val relaunch = lifecycle(restored = Fx.session("tok-0"))
        relaunch.unlock()
        advanceUntilIdle()
        assertEquals(KeyringLifecycle.PAUSED_OUTAGE, (relaunch.state.value as KeyringUiState.Locked).reason)
        assertKept()

        server.check = SessionCheck.VALID
        relaunch.checkAccess()
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), relaunch.state.value)
        assertEquals(Fx.at(nowMs), app.persisted!!.verified)
    }

    @Test
    fun aHealthyAccountIsAskedAboutAgainOnlyAfterItsConfirmationIsOld() = runTest {
        vault.seed()
        server.check = SessionCheck.VALID
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        assertFalse(lc.isCheckDue())
        server.checkCalls = 0
        nowMs += KeyringLifecycle.CONFIRM_EVERY_MS - 1
        lc.confirmAccess()
        assertEquals(0, server.checkCalls)

        nowMs += 1
        assertTrue(lc.isCheckDue())
        lc.confirmAccess()
        assertEquals(1, server.checkCalls)
        assertFalse(lc.isCheckDue())
        assertEquals(KeyringUiState.Ready(2), lc.state.value)

        // A clock that went back, or a restarted phone, proves nothing: it asks.
        phone = PhoneTime(elapsedMs = 1, boot = Fx.at(nowMs).boot + 1, wallMs = nowMs)
        assertTrue(lc.isCheckDue())
    }

    @Test
    fun confirmingReturnsOnceTheAnswerWasActedOn() = runTest {
        for (answer in listOf(SessionCheck.REVOKED, SessionCheck.EXPIRED, SessionCheck.TRANSIENT_ERROR)) {
            vault.seed()
            server.check = SessionCheck.VALID
            val lc = lifecycle(restored = Fx.session("tok-0"))
            lc.unlock()
            advanceUntilIdle()
            nowMs += KeyringLifecycle.CONFIRM_EVERY_MS
            server.check = answer
            app.wipedStores.clear()
            val gate = CompletableDeferred<Unit>().also { server.checkGate = it }
            val waits = launch { lc.confirmAccess() }
            runCurrent()
            assertTrue("no answer yet", waits.isActive)
            gate.complete(Unit)
            waits.join()
            assertEquals(answer.name, if (answer == SessionCheck.REVOKED) 1 else 0, app.wipedStores.size)
            when (answer) {
                SessionCheck.REVOKED -> assertFalse("nobody is left to ask about", lc.isCheckDue())
                SessionCheck.EXPIRED -> {
                    assertTrue(lc.state.value is KeyringUiState.Locked)
                    assertFalse("paused: nothing is shown", lc.isCheckDue())
                }
                else -> {
                    assertEquals(KeyringUiState.Ready(2), lc.state.value)
                    assertTrue(lc.isCheckDue())
                }
            }
            server.checkGate = null
        }
    }

    @Test
    fun confirmingWithoutAnAccountReturnsAtOnce() = runTest {
        val lc = lifecycle(restored = null)
        assertFalse(lc.isCheckDue())
        lc.confirmAccess()
        assertEquals(0, server.checkCalls)
    }

    @Test
    fun anOpenScreenIsClosedByTimeAloneAndAsksNothingBefore() = runTest {
        vault.seed()
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        server.checkCalls = 0
        nowMs += KeyringLifecycle.ACCESS_GRACE_MS - 1
        lc.checkTime()
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertEquals(0, server.checkCalls)

        nowMs += 1
        lc.checkTime()
        advanceUntilIdle()
        assertEquals(KeyringLifecycle.PAUSED_OUTAGE, (lc.state.value as KeyringUiState.Locked).reason)
        val asked = server.checkCalls
        assertTrue("the server is asked at once", asked > 0)

        repeat(3) { lc.checkTime() }
        advanceUntilIdle()
        assertEquals("a pause is not asked about every time", asked, server.checkCalls)
    }

    @Test
    fun settingTheWallClockNeitherLengthensNorShortensThe24Hours() = runTest {
        vault.seed()
        app.store += "drafts"
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        val start = Fx.at(Fx.START_MS)
        val days = 5 * KeyringLifecycle.ACCESS_GRACE_MS

        for (wall in listOf(start.wallMs + days, start.wallMs - days)) {
            phone = start.copy(wallMs = wall, elapsedMs = start.elapsedMs + KeyringLifecycle.ACCESS_GRACE_MS - 1)
            lc.checkAccess()
            advanceUntilIdle()
            assertEquals(KeyringUiState.Ready(2), lc.state.value)
        }

        // Set back by a day, the wall clock says no time has passed.
        phone = start.copy(elapsedMs = start.elapsedMs + KeyringLifecycle.ACCESS_GRACE_MS)
        lc.checkAccess()
        advanceUntilIdle()
        assertEquals(KeyringLifecycle.PAUSED_OUTAGE, (lc.state.value as KeyringUiState.Locked).reason)
        assertNull("nothing is published", app.published)
        val published = app.publishCount
        val relaunch = lifecycle(restored = Fx.session("tok-0"))
        relaunch.unlock()
        advanceUntilIdle()
        assertEquals(KeyringLifecycle.PAUSED_OUTAGE, (relaunch.state.value as KeyringUiState.Locked).reason)
        assertEquals(published, app.publishCount)
        assertKept()
    }

    @Test
    fun aRestartedPhoneOpensOnlyOnceTheServerConfirms() = runTest {
        vault.seed()
        app.store += "drafts"
        val confirmed = Fx.at(Fx.START_MS)
        // A minute later by either clock: only the count of starts tells.
        phone = confirmed.copy(wallMs = confirmed.wallMs + 60_000, elapsedMs = confirmed.elapsedMs + 60_000, boot = confirmed.boot + 1)
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        assertEquals(KeyringLifecycle.PAUSED_OUTAGE, (lc.state.value as KeyringUiState.Locked).reason)
        assertEquals("nothing is published", 0, app.publishCount)
        assertNull("no success is made up", app.persisted)
        assertKept()

        server.check = SessionCheck.VALID
        lc.checkAccess()
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertEquals("counted from this start of the phone on", phone, app.persisted!!.verified)

        server.check = SessionCheck.TRANSIENT_ERROR
        app.unpublish()
        val offline = lifecycle(restored = app.persisted)
        offline.unlock()
        advanceUntilIdle()
        assertEquals("until the next restart it opens offline", KeyringUiState.Ready(2), offline.state.value)
        assertKept()
    }

    @Test
    fun anOverdueSessionIsLockedBeforeTheServerIsAsked() = runTest {
        vault.seed()
        app.store += "drafts"
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        server.checkCalls = 0
        server.checkGate = CompletableDeferred()
        server.check = SessionCheck.VALID
        nowMs += KeyringLifecycle.ACCESS_GRACE_MS
        lc.checkAccess()
        advanceUntilIdle()
        assertEquals("the server hasn't answered yet", 1, server.checkCalls)
        assertEquals(KeyringLifecycle.PAUSED_OUTAGE, (lc.state.value as KeyringUiState.Locked).reason)
        assertKept()

        server.checkGate!!.complete(Unit)
        advanceUntilIdle()
        assertEquals("a valid answer opens it again", KeyringUiState.Ready(2), lc.state.value)
    }

    @Test
    fun anUnlockThatOutlastsThe24HoursNeverOpens() = runTest {
        vault.seed()
        app.store += "drafts"
        val seen = mutableListOf<KeyringUiState>()
        val lc = lifecycle(restored = Fx.session("tok-0"))
        backgroundScope.launch(UnconfinedTestDispatcher(testScheduler)) { lc.state.collect { seen += it } }
        advanceUntilIdle()
        app.verifyGate = CompletableDeferred()
        lc.unlock()
        advanceUntilIdle()
        assertEquals("confirmed when it began", KeyringUiState.Unlocking, lc.state.value)

        nowMs += KeyringLifecycle.ACCESS_GRACE_MS
        app.verifyGate!!.complete(Unit)
        advanceUntilIdle()
        assertEquals(KeyringLifecycle.PAUSED_OUTAGE, (lc.state.value as KeyringUiState.Locked).reason)
        assertTrue("$seen", seen.none { it is KeyringUiState.Ready })
        assertNull("nothing stays published", app.published)
        assertTrue(app.publishStates.isEmpty())
        assertKept()

        server.check = SessionCheck.VALID
        lc.checkAccess()
        advanceUntilIdle()
        assertEquals("a valid answer opens it", KeyringUiState.Ready(2), lc.state.value)
    }

    @Test
    fun aPauseAfterTheAppWasStoppedMidSignInKeepsThatSignIn() = runTest {
        for (check in listOf(SessionCheck.TRANSIENT_ERROR, SessionCheck.EXPIRED)) {
            server.check = check
            val lc = lifecycle(restored = Fx.session("tok-0"))
            assertTrue(lc.beginSignIn(request()))
            advanceUntilIdle()
            assertTrue(lc.state.value is KeyringUiState.AwaitingBrowser)

            nowMs = Fx.START_MS + KeyringLifecycle.ACCESS_GRACE_MS
            vault.pending = vault.pending!!.copy(expiresAtMs = nowMs + 60_000)
            val relaunch = lifecycle(restored = Fx.session("tok-0"))
            advanceUntilIdle()
            assertTrue("$check pauses the old session", relaunch.state.value is KeyringUiState.Locked)
            assertTrue("$check", relaunch.deliverCallback(server.callback()).await())
            advanceUntilIdle()
            assertEquals("$check", KeyringUiState.Ready(2), relaunch.state.value)
            assertNull("$check: the sign-in is used once", vault.pending)
            app.unpublish()
        }
    }

    @Test
    fun aSessionWithoutARecordedSuccessStaysLockedUntilTheServerAccepts() = runTest {
        vault.seed()
        val lc = lifecycle(restored = Fx.session("tok-0").copy(verified = null))
        lc.unlock()
        advanceUntilIdle()
        assertEquals(KeyringLifecycle.PAUSED_OUTAGE, (lc.state.value as KeyringUiState.Locked).reason)
        assertNull("no success is made up", app.persisted)

        server.check = SessionCheck.VALID
        val relaunch = lifecycle(restored = Fx.session("tok-0").copy(verified = null))
        relaunch.unlock()
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), relaunch.state.value)
        assertEquals("the 24 hours start with a real success", Fx.at(nowMs), app.persisted!!.verified)
    }

    @Test
    fun aPauseThatCannotBeSavedNeverOpensAfterARestartInAnOutage() = runTest {
        vault.seed()
        app.store += "drafts"
        val saved = Fx.session("tok-0").also { app.persisted = it }
        val lc = lifecycle(restored = saved)
        lc.unlock()
        advanceUntilIdle()
        app.persistError = java.io.IOException("disk full")
        lc.reject("tok-0", "session_expired")
        server.check = SessionCheck.TRANSIENT_ERROR
        advanceUntilIdle()
        assertEquals(KeyringLifecycle.PAUSED_REFUSED, (lc.state.value as KeyringUiState.Locked).reason)
        assertNull("the older session, which knows of no pause, is gone", app.persisted)
        assertKept()

        val relaunch = lifecycle(restored = app.persisted)
        relaunch.unlock()
        advanceUntilIdle()
        assertEquals(KeyringUiState.Idle, relaunch.state.value)
        assertKept()

        // A success that lifts the pause saves the session again.
        app.persistError = null
        server.check = SessionCheck.VALID
        lc.checkAccess()
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertFalse(app.persisted!!.paused)
    }

    @Test
    fun aPauseThatCanNeitherBeSavedNorDroppedHoldsAndTheNextStartAsksTheServer() = runTest {
        vault.seed()
        app.persistError = java.io.IOException("read-only")
        app.dropError = java.io.IOException("read-only")
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        lc.reject("tok-0", "session_expired")
        server.check = SessionCheck.TRANSIENT_ERROR
        advanceUntilIdle()
        lc.unlock()
        advanceUntilIdle()
        assertEquals(KeyringLifecycle.PAUSED_REFUSED, (lc.state.value as KeyringUiState.Locked).reason)

        server.check = SessionCheck.EXPIRED
        server.checkCalls = 0
        val relaunch = lifecycle(restored = Fx.session("tok-0"))
        assertEquals(1, server.checkCalls)
        relaunch.unlock()
        advanceUntilIdle()
        assertEquals(KeyringLifecycle.PAUSED_REFUSED, (relaunch.state.value as KeyringUiState.Locked).reason)
    }

    @Test
    fun aDamagedWipeListTellsTheUserHowToGetOut() = runTest {
        app.listUnreadable = true
        val lc = lifecycle()
        assertEquals(KeyringLifecycle.WIPES_UNREADABLE, (lc.state.value as KeyringUiState.Locked).reason)
        assertTrue(lc.beginSignIn(request()))
        advanceUntilIdle()
        assertEquals(KeyringLifecycle.WIPES_UNREADABLE, (lc.state.value as KeyringUiState.Locked).reason)
        assertEquals(0, server.startCount)
    }

    @Test
    fun revocationWithoutConfirmationPausesAndIsConfirmedAfterARestart() = runTest {
        vault.seed()
        app.store += "drafts"
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", "device_revoked")
        advanceUntilIdle()
        assertKept()

        server.check = SessionCheck.REVOKED
        val relaunch = lifecycle(restored = app.persisted)
        relaunch.unlock()
        advanceUntilIdle()
        assertEquals(listOf("notes-u1"), app.wipedStores)
        assertNull(vault.active)
        assertNull(app.persisted)
    }

    @Test
    fun wipeThatCannotBeRecordedDeletesNothingAndStopsTheSignOut() = runTest {
        vault.seed()
        app.store += "drafts"
        app.recordError = java.io.IOException("disk full")
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.signOut()
        advanceUntilIdle()
        assertEquals(KeyringLifecycle.SIGN_OUT_FAILED, (lc.state.value as KeyringUiState.Locked).reason)
        assertKept()
        assertTrue(app.owedSignOuts.isEmpty())

        app.recordError = null
        lc.signOut()
        advanceUntilIdle()
        assertEquals(listOf("notes-u1"), app.wipedStores)
        assertEquals(KeyringUiState.Idle, lc.state.value)
    }

    @Test
    fun aSignOutTheServerCouldNotBeToldOfHasNotStarted() = runTest {
        vault.seed()
        app.store += "drafts"
        app.saveError = SignOutNotSavedException()
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.signOut()
        advanceUntilIdle()
        assertEquals(KeyringLifecycle.SIGN_OUT_NOT_SAVED, (lc.state.value as KeyringUiState.Locked).reason)
        assertKept()
        assertTrue(app.owedSignOuts.isEmpty())

        app.saveError = null
        lc.signOut()
        advanceUntilIdle()
        assertEquals(listOf("tok-0"), app.owedSignOuts)
        assertEquals(listOf("notes-u1"), app.wipedStores)
        assertEquals(KeyringUiState.Idle, lc.state.value)
    }

    @Test
    fun aRevocationTheServerConfirmedNeedsNoRoomForItsPart() = runTest {
        vault.seed()
        app.saveError = SignOutNotSavedException()
        server.check = SessionCheck.REVOKED
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", "device_revoked")
        advanceUntilIdle()
        assertEquals(listOf("notes-u1"), app.wipedStores)
        assertTrue(app.owedSignOuts.isEmpty())
    }

    @Test
    fun unfinishedWipeIsShownBlocksSignInAndFinishesAfterARestart() = runTest {
        vault.seed()
        vault.wipeFails = true
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.signOut()
        advanceUntilIdle()
        assertEquals(KeyringLifecycle.WIPE_UNFINISHED, (lc.state.value as KeyringUiState.Locked).reason)

        assertTrue(lc.beginSignIn(request()))
        advanceUntilIdle()
        assertEquals(KeyringLifecycle.WIPE_UNFINISHED, (lc.state.value as KeyringUiState.Locked).reason)
        assertEquals("no sign-in may share storage with an unfinished wipe", 0, server.startCount)

        val stillStuck = lifecycle()
        assertEquals(KeyringLifecycle.WIPE_UNFINISHED, (stillStuck.state.value as KeyringUiState.Locked).reason)
        vault.wipeFails = false
        lifecycle()
        assertEquals(listOf("notes-u1"), app.wipedStores)
        assertNull(vault.active)
    }

    @Test
    fun aSignInIsNotSavedWhileAWipeNotedMeanwhileIsUnfinished() = runTest {
        app.verifyGate = CompletableDeferred()
        val lc = lifecycle()
        signIn(lc)
        app.recordWipe(Fx.session("tok-other", userId = "usr_other"))
        app.verifyGate!!.complete(Unit)
        advanceUntilIdle()
        assertEquals(KeyringLifecycle.WIPE_UNFINISHED, (lc.state.value as KeyringUiState.Locked).reason)
        assertNull(app.persisted)
        assertTrue(vault.commits.isEmpty())
        assertEquals("the server is told", 1, app.owedSignOuts.size)
    }

    @Test
    fun nothingRunsBeforeStart() = runTest {
        val d = StandardTestDispatcher(testScheduler)
        val lc = KeyringLifecycle(
            server, vault, app, Fx.session("tok-0"), CoroutineScope(d + SupervisorJob()).also { scopes += it }, d, d,
            callbackHosts = setOf("notes.example.test"), clock = { Fx.at(nowMs) },
        )
        lc.signOut()
        advanceUntilIdle()
        assertEquals(0, vault.reconciled)
        lc.start()
        advanceUntilIdle()
        assertEquals(1, vault.reconciled)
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
    fun aSignInThatFailsAfterTheExchangeIsEndedOnTheServer() = runTest {
        val lc = lifecycle()
        server.handoffExpected = false
        signIn(lc)
        assertTrue(lc.state.value is KeyringUiState.Locked)
        assertEquals(listOf("tok-new-1"), app.owedSignOuts)

        server.handoffExpected = true
        server.bindingHandoffExpected = false
        signIn(lc)
        assertEquals(listOf("tok-new-1", "tok-new-2"), app.owedSignOuts)

        // Signing out while the exchange still runs drops its answer, too.
        server.bindingHandoffExpected = true
        val answer = CompletableDeferred<Unit>().also { server.profileGate = it }
        signIn(lc)
        assertEquals(KeyringUiState.Exchanging, lc.state.value)
        lc.signOut()
        advanceUntilIdle()
        answer.complete(Unit)
        advanceUntilIdle()
        assertEquals(listOf("tok-new-1", "tok-new-2", "tok-new-3"), app.owedSignOuts)

        // The work after the exchange is dropped before it said anything.
        server.profileGate = null
        app.verifyGate = CompletableDeferred<Unit>().also { it.cancel() }
        signIn(lc)
        assertTrue(lc.state.value is KeyringUiState.Locked)
        assertEquals(listOf("tok-new-1", "tok-new-2", "tok-new-3", "tok-new-4"), app.owedSignOuts)

        app.verifyGate = null
        signIn(lc)
        assertTrue(lc.state.value is KeyringUiState.Ready)
        assertEquals("one that succeeded stays", 4, app.owedSignOuts.size)
    }

    /** A full disk: the wipe is recorded or the session stays, so that the next start knows of it either way. */
    @Test
    fun aConfirmedRevocationRecordsItsWipeBeforeItTouchesTheSession() = runTest {
        vault.seed()
        app.store += "drafts"
        val saved = Fx.session("tok-0").also { app.persisted = it }
        app.persistError = java.io.IOException("disk full")
        var drops = 0
        val lc = lifecycle(restored = saved, port = object : HostedAppPort by app {
            override fun dropSavedSession(session: HostedSession): Boolean {
                drops++
                return true
            }
        })
        lc.unlock()
        advanceUntilIdle()
        app.recordError = java.io.IOException("disk full")
        server.check = SessionCheck.REVOKED
        lc.reject("tok-0", "device_revoked")
        advanceUntilIdle()
        assertEquals(KeyringLifecycle.WIPE_UNFINISHED, (lc.state.value as KeyringUiState.Locked).reason)
        assertKept()
        assertTrue("the session is kept shut", drops > 0)

        app.recordError = null
        val before = drops
        lc.checkAccess()
        advanceUntilIdle()
        assertEquals(listOf("notes-u1"), app.wipedStores)
        assertEquals("with the wipe recorded the session needs no note", before, drops)
        assertEquals(KeyringUiState.Idle, lc.state.value)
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
        assertNotNull(vault.active)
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
    fun anotherAccountIsRefusedUntilTheOneOnThisPhoneSignsOut() = runTest {
        app.store += "drafts"
        val lc = lifecycle(restored = Fx.session("tok-0", userId = "notes-u2").copy(account = Fx.account.copy(subject = "someone-else")))
        val saved = app.persisted
        signIn(lc)
        assertEquals(KeyringLifecycle.ANOTHER_ACCOUNT, (lc.state.value as KeyringUiState.Locked).reason)
        assertEquals("nothing was saved", saved, app.persisted)
        assertEquals("its access ends again", 1, app.owedSignOuts.size)
        assertTrue(app.wipedStores.isEmpty())
        assertTrue("drafts" in app.store)

        lc.signOut()
        advanceUntilIdle()
        assertFalse("drafts" in app.store)
        signIn(lc)
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
    }

    /** A phone paired by a code doesn't know whose it is, so not even its own person may sign in over it. */
    @Test
    fun aPairedPhoneMustSignOutBeforeAnybodySignsIn() = runTest {
        val ended = mutableListOf<String>()
        var reachable = false
        val telling = TestCoroutineScheduler() // its pauses never end here
        val owed = OwedSignOuts(
            load = { owedList },
            save = { owedList = it },
            send = { if (reachable) SignOutAnswer.Ended.also { _ -> ended += "${it.deviceId}/${it.deviceSecret}" } else SignOutAnswer.Retry },
            scope = CoroutineScope(SupervisorJob()).also { scopes += it },
            dispatcher = StandardTestDispatcher(telling),
            now = { Fx.at(nowMs) },
            wentThrough = { true },
        )
        val port = object : HostedAppPort by app {
            override fun recordSignOut(session: HostedSession) {
                val (device, secret) = DeviceCredentialToken.decode(session.token)!!
                owed.signOut(OwedSignOut(session.origin, session.pin, device, secret)) { app.recordWipe(session) }
            }
        }
        app.store += "drafts"
        val paired = Fx.session(DeviceCredentialToken.encode("dev-1", "sec-1"), userId = "").copy(paired = true, account = null)
        val lc = lifecycle(port = port)
        lc.adoptSession(paired)
        advanceUntilIdle()
        for (subject in listOf("someone-else", Fx.SUB)) {
            server.subject = subject
            signIn(lc)
            assertEquals(KeyringLifecycle.ANOTHER_ACCOUNT, (lc.state.value as KeyringUiState.Locked).reason)
            assertNull("nothing was saved", app.persisted)
            assertTrue("drafts" in app.store)
        }
        assertEquals("both new accesses end again", 2, app.owedSignOuts.size)
        assertTrue("the paired one is untouched", owedList.isEmpty())

        lc.signOut() // from the locked screen, and offline
        advanceUntilIdle()
        telling.runCurrent()
        assertEquals(listOf("dev-1" to true), owedList.map { it.deviceId to it.started })
        assertFalse("drafts" in app.store)
        reachable = true
        owed.retry()
        telling.runCurrent()
        assertEquals(listOf("dev-1/sec-1"), ended)
        assertTrue(owedList.isEmpty())

        signIn(lc)
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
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
