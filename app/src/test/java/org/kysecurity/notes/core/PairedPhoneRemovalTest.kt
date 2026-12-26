package org.kysecurity.notes.core

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.kysecurity.notes.SignInController
import org.kysecurity.notes.core.keyring.lifecycle.Fx
import org.kysecurity.notes.core.keyring.lifecycle.KeyringLifecycle
import org.kysecurity.notes.core.keyring.lifecycle.PhoneTime
import org.kysecurity.notes.keyring.ServerMode
import org.kysecurity.notes.storage.AuthMode
import org.kysecurity.notes.storage.StoredAccount
import java.io.File
import java.io.IOException
import java.net.InetSocketAddress
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import kotlin.coroutines.CoroutineContext

/** When a paired phone asks whether it was removed, and what may run beside the deletion. Uses the real list of wipes. */
class PairedPhoneRemovalTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private data class Answer(val status: Int, val body: String = "{}")

    private lateinit var server: HttpServer
    private val pool = Executors.newCachedThreadPool()
    private val answers = ConcurrentHashMap<String, () -> Answer>()
    private val asked = CopyOnWriteArrayList<String>()
    private val api = AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true)
    private val client = NotesClient(api)
    private val coordinator = WorkspaceCoordinator()
    private val origin get() = "http://127.0.0.1:${server.address.port}"
    private val creds get() = SessionCredentials(origin, null, "", "", "dev-1", "sec-1")

    private val pending = "GET /api/v1/sync/pending"
    private val identity = "GET /api/v1/me/identity"
    private val list = "GET /api/v1/containers"
    private val register = "POST /api/v1/devices/register"
    private val revoke = "POST /api/v1/devices/self/revoke"
    private val login = "POST /api/v1/auth/login"
    private val removed = Answer(401, """{"error":{"code":"device_revoked","message":"removed"}}""")

    /** Each account's data on this phone, as `<user>/<device>`. */
    private val data by lazy { tmp.newFolder("data") }
    private val lists by lazy { tmp.newFolder("lists") }
    private var stuck = false
    private var stuckUser: String? = null
    private var removedNotice = false
    private var now = 0L
    private val wiper by lazy {
        AccountWiper(File(lists, "pending_wipes.json")) { t ->
            coordinator.invalidateForWipe(t.origin to t.userId) // as the app does
            !stuck && t.userId != stuckUser && deleteFully(dataOf(t.userId))
        }
    }
    private var full = false
    private val owedFile by lazy { File(lists, "owed_sign_outs") }

    /** As in the app; each one is a start of it. */
    private fun owedSignOuts() = OwedSignOutFile(owedFile, { b, _ -> b }, { b, _ -> b }, { false }).let { file ->
        OwedSignOuts(
            load = file::load,
            save = file::save,
            send = { api.revokeOwnDevice(it.origin, it.deviceId, it.deviceSecret, it.pin) },
            scope = CoroutineScope(SupervisorJob()),
            dispatcher = AtOnce,
            now = { PhoneTime(elapsedMs = 1, boot = 1, wallMs = 1) },
            wentThrough = { true },
        )
    }

    @Before
    fun setUp() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = pool
        server.createContext("/") { ex ->
            val line = "${ex.requestMethod} ${ex.requestURI.path}"
            ex.requestBody.readBytes()
            asked += line
            val a = answers[line]?.invoke() ?: Answer(503)
            if (line == login) ex.responseHeaders.add("Set-Cookie", "kynotes_session=sess; Path=/")
            ex.responseHeaders.add("Content-Type", "application/json")
            val bytes = a.body.toByteArray()
            ex.sendResponseHeaders(a.status, bytes.size.toLong())
            ex.responseBody.use { it.write(bytes) }
        }
        server.start()
    }

    @After
    fun tearDown() {
        server.stop(0)
        pool.shutdownNow()
    }

    private fun dataOf(userId: String) = File(data, "notes-$userId")

    private fun phone() = StoredAccount(
        origin = origin, pin = null, authMode = AuthMode.PAIRED_DEVICE, userId = "", username = "alice",
        role = "paired device", sessionCookie = "", csrfToken = "", deviceId = "dev-1", deviceSecret = "sec-1",
        deviceFingerprint = "fp-1", devicePrivateKeyB64 = "priv-1",
    )

    private fun record(a: StoredAccount) {
        wiper.record(WipeTarget(a.origin, a.userId, a.deviceId, a.hostedKeyring))
        coordinator.invalidate()
    }

    /** Like [Dispatchers.Unconfined], which can't take turns. */
    private object AtOnce : CoroutineDispatcher() {
        override fun dispatch(context: CoroutineContext, block: Runnable) = block.run()
    }

    /** By default everything a call starts is done when it returns. */
    private fun controller(
        account: StoredAccount? = phone(),
        dispatcher: CoroutineDispatcher = Dispatchers.Unconfined,
        mode: () -> ServerMode = { ServerMode.UNKNOWN },
    ): SignInController {
        if (account != null) dataOf(account.userId).writeText("notes")
        return SignInController(
            authApi = api,
            loadSession = { account },
            saveSession = {
                dataOf(it.userId).writeText("signed in as ${it.deviceId}")
                if (full) throw IOException("The directory could not be synced")
            },
            clearSession = { if (full) dataOf("").delete() },
            oweSignOut = { owedSignOuts().add(OwedSignOut(it.origin, it.pin, it.deviceId, it.deviceSecret)) },
            recordSignOut = ::record,
            recordRemoval = {
                record(it)
                removedNotice = true
            },
            finishWipes = { wiper.finish { false } },
            wipesUnreadable = { wiper.unreadable },
            advertisesKeyring = { _, _ -> mode() },
            scope = CoroutineScope(SupervisorJob() + dispatcher),
            ioDispatcher = dispatcher,
            elapsedMs = { now },
        )
    }

    private fun serverSays(first: Answer, second: Answer = first) {
        answers[pending] = { first }
        answers[identity] = { second }
    }

    private fun assertErased(c: SignInController) {
        assertNull(c.account.value)
        assertFalse(dataOf("").exists())
        assertEquals(emptyList<WipeTarget>(), wiper.recorded)
        assertNull(c.error.value)
        assertTrue("kept for the sign-in screen, also after a restart", removedNotice)
    }

    private fun assertKept(c: SignInController) {
        assertNotNull(c.account.value)
        assertEquals("notes", dataOf("").readText())
    }

    @Test
    fun aRemovedPhoneAsksAtItsStartWithoutAnyOtherRequest() {
        serverSays(removed)
        assertErased(controller())
        assertEquals(listOf(pending, identity), asked)
    }

    @Test
    fun aPhoneAsksAgainWhenTheAppComesBackButRarelyWhileAllIsWell() {
        val c = controller() // offline
        assertKept(c)
        for (unclear in listOf(removed to Answer(503), Answer(403, removed.body) to removed, Answer(401) to removed)) {
            serverSays(unclear.first, unclear.second)
            asked.clear()
            c.checkRemoval()
            assertTrue("no clear answer, so it asks at once", asked.isNotEmpty())
            assertKept(c)
        }
        serverSays(Answer(200, "[]"))
        c.checkRemoval()
        serverSays(removed)
        asked.clear()
        now += 15 * 60_000 - 1
        c.checkRemoval()
        assertTrue(asked.isEmpty())
        assertKept(c)
        now += 1
        c.checkRemoval()
        assertErased(c)
    }

    @Test
    fun aCheckIsDueForAPairedPhoneOnly() = runBlocking {
        serverSays(Answer(200, "[]"))
        val c = controller()
        assertFalse("accepted just now", c.isRemovalCheckDue())
        now += 15 * 60_000
        assertTrue(c.isRemovalCheckDue())
        serverSays(removed)
        c.checkRemoval()
        withTimeout(10_000) { c.awaitRemovalCheck() }
        assertErased(c)
        assertFalse(c.isRemovalCheckDue())
        assertFalse(controller(account = null).isRemovalCheckDue())
        assertFalse(controller(phone().copy(authMode = AuthMode.SESSION)).isRemovalCheckDue())
    }

    @Test
    fun neitherAnotherAccountsWipeNorAnOwedSignOutDelaysTheErase() {
        // Both of an earlier account: its files can't be deleted, and its server can't be reached.
        stuckUser = "usr-earlier"
        dataOf("usr-earlier").writeText("in the way")
        wiper.record(WipeTarget(origin, "usr-earlier", "dev-0", false))
        owedSignOuts().add(OwedSignOut(origin, null, "dev-0", "sec-0"))
        serverSays(removed)
        val c = controller()
        assertNull(c.account.value)
        assertFalse(dataOf("").exists())
        assertEquals("only the other one is still owed", listOf("usr-earlier"), wiper.recorded.orEmpty().map { it.userId })
        assertTrue(owedFile.exists())
        assertTrue(removedNotice)
    }

    @Test
    fun aRemovalThatCouldNotBeRecordedIsTriedAgainWithoutAnotherRefusal() {
        serverSays(removed)
        val blocked = File(lists, "pending_wipes.json.tmp").apply { mkdirs() }
        File(blocked, "in the way").writeText("")
        val c = controller()
        assertKept(c)
        blocked.deleteRecursively()
        c.checkRemoval()
        assertErased(c)
    }

    @Test
    fun aRefusalDuringACheckIsFollowedByAnotherCheck() {
        answers[list] = { removed }
        var asks = 0
        // The first check was accepted; before its answer is here, the phone is removed and refused.
        answers[pending] = {
            if (asks++ > 0) {
                removed
            } else {
                runCatching { client.listContainers(creds) }
                runCatching { client.listContainers(creds) }
                Answer(200, "[]")
            }
        }
        answers[identity] = { removed }
        assertErased(controller())
        assertEquals("one more, not one for each", 2, asks)
    }

    @Test
    fun noSignInIsSavedWhileAWipeRecordedMeanwhileIsUnfinished() {
        answers[register] = {
            record(phone())
            Answer(200, """{"deviceId":"dev-2","deviceSecret":"sec-2","fingerprint":"fp-2"}""")
        }
        answers["POST /api/v1/auth/login-params"] = { Answer(200, """{"loginSalt":"MDEyMzQ1Njc4OWFiY2RlZg==","iterations":600000}""") }
        answers[login] = {
            record(phone())
            Answer(200, """{"user":{"id":"usr-2","username":"bob","role":"member","accountKind":"user"},"identity":{"deviceId":"dev-9","orgId":"org-1","publicKey":"AA==","wrapAlg":"other"}}""")
        }
        val pair = PairUri(origin = origin, token = "tok", pin = null)
        val ways = listOf<(SignInController) -> Unit>(
            { it.pairDevice(pair) },
            { it.signInWithPassword(origin, "bob", "correct horse".toCharArray()) },
        )
        for (signIn in ways) {
            stuck = true
            val c = controller(account = null, mode = { ServerMode.ORDINARY })
            signIn(c)
            assertEquals(KeyringLifecycle.WIPE_UNFINISHED, c.error.value)
            assertNull(c.account.value)
            assertTrue("nothing was saved", data.list().orEmpty().isEmpty())
            var saved = false
            assertThrows(IllegalStateException::class.java) { c.saveHostedSignIn(Fx.session("tok")) { saved = true } }
            assertFalse(saved)

            // Once that wipe can finish, it does so before the sign-in saves, and takes nothing of it.
            stuck = false
            signIn(c)
            assertNull(c.error.value)
            val now = c.account.value!!
            assertTrue(wiper.finish { false })
            assertEquals("signed in as ${now.deviceId}", dataOf(now.userId).readText())
            val refused = assertThrows(IllegalStateException::class.java) { c.saveHostedSignIn(Fx.session("tok")) { error("saved") } }
            assertNotEquals("saved", refused.message)
            c.signOut()
            c.saveHostedSignIn(Fx.session("tok")) { saved = true }
            assertTrue(saved)
        }
    }

    @Test
    fun aSignInOvertakenByASignOutIsNotSaved() {
        lateinit var c: SignInController
        answers[register] = {
            c.signOut()
            Answer(200, """{"deviceId":"dev-2","deviceSecret":"sec-2","fingerprint":"fp-2"}""")
        }
        c = controller(account = null)
        c.pairDevice(PairUri(origin = origin, token = "tok", pin = null))
        assertEquals(SignInController.SIGN_IN_INTERRUPTED, c.error.value)
        assertNull(c.account.value)
        assertTrue(data.list().orEmpty().isEmpty())
        assertEquals("the server is told", "POST /api/v1/devices/self/revoke", asked.last())
    }

    @Test
    fun aPairingThatFailsAfterTheServerRegisteredThePhoneEndsThatAccess() {
        val pair = PairUri(origin = origin, token = "tok", pin = null)
        answers[register] = { Answer(200, """{"deviceId":"dev-2","deviceSecret":"sec-2","fingerprint":"fp-2"}""") }
        var registeredMode: () -> ServerMode = { ServerMode.ORDINARY }
        val mode = { if (register in asked) registeredMode() else ServerMode.ORDINARY }
        val failures = listOf<() -> Unit>(
            { registeredMode = { ServerMode.DENIED } },
            { registeredMode = { error("the settings could not be read") } },
            { registeredMode = { ServerMode.ORDINARY }; full = true },
        )
        for (fail in failures) {
            fail()
            answers.remove(revoke) // the server can't be reached
            asked.clear()
            val c = controller(account = null, mode = mode)
            c.pairDevice(pair)
            assertNull(c.account.value)
            assertNotNull(c.error.value)
            assertFalse("nothing of it is left", dataOf("").exists())
            assertEquals(1, asked.count { it == revoke })
            assertTrue("kept to tell the server later", owedFile.readText().contains("dev-2"))

            answers[revoke] = { Answer(204, "") }
            owedSignOuts().retry() // the next start of the app
            assertEquals(2, asked.count { it == revoke })
            assertFalse(owedFile.exists())
        }
    }

    @Test
    fun aPasswordSignInThatFailsAfterTheServerOpenedASessionEndsThatSession() {
        val logout = "POST /api/v1/auth/logout"
        answers["POST /api/v1/auth/login-params"] = { Answer(200, """{"loginSalt":"MDEyMzQ1Njc4OWFiY2RlZg==","iterations":600000}""") }
        val good = """{"user":{"id":"usr-2","username":"bob","role":"member","accountKind":"user"},"identity":{"deviceId":"dev-9","orgId":"org-1","publicKey":"AA==","wrapAlg":"other"}}"""
        var openedMode: () -> ServerMode = { ServerMode.ORDINARY }
        val mode = { if (login in asked) openedMode() else ServerMode.ORDINARY }
        val failures = listOf<() -> Unit>(
            { answers[login] = { Answer(200, good.replace("\"user\"}", "\"admin\"}")) } },
            { answers[login] = { Answer(200, "not json") } },
            { answers[login] = { Answer(200, good) }; openedMode = { ServerMode.DENIED } },
            { openedMode = { error("the settings could not be read") } },
            { openedMode = { ServerMode.KEYRING }; full = true },
        )
        for (fail in failures) {
            fail()
            asked.clear()
            val c = controller(account = null, mode = mode)
            c.signInWithPassword(origin, "bob", "correct horse".toCharArray())
            assertNull(c.account.value)
            assertNotNull(c.error.value)
            assertEquals(listOf(logout), asked.takeLast(1))
        }
    }

    @Test
    fun nobodyElseSignsInBeforeTheAccountOfThisPhoneHasEndedWithItsData() {
        lateinit var c: SignInController
        val pair = PairUri(origin = origin, token = "tok", pin = null)
        answers[register] = { Answer(200, """{"deviceId":"dev-2","deviceSecret":"sec-2","fingerprint":"fp-2"}""") }
        c = controller() // offline
        // Somebody signs in while the server is saying that the first account was removed.
        serverSays(removed)
        answers[identity] = {
            c.pairDevice(pair)
            assertEquals(SignInController.SIGN_OUT_FIRST, c.error.value)
            assertKept(c)
            removed
        }
        asked.clear()
        c.checkRemoval()
        assertErased(c)
        assertFalse("nothing was registered", register in asked)

        serverSays(Answer(200, "[]"))
        c.pairDevice(pair)
        assertEquals("dev-2", c.account.value?.deviceId)
        assertEquals("only the new account's data is here", listOf("signed in as dev-2"), data.listFiles().orEmpty().map { it.readText() })
    }

    @Test
    fun aNewSessionForgetsWhenTheServerLastAcceptedTheOldOne() {
        serverSays(Answer(200, "[]"))
        val c = controller()
        c.signOut()
        // The same phone once more: only the session is new.
        answers[register] = { Answer(200, """{"deviceId":"dev-1","deviceSecret":"sec-1","fingerprint":"fp-1"}""") }
        c.pairDevice(PairUri(origin = origin, token = "tok", pin = null))
        asked.clear()
        c.checkRemoval()
        assertEquals(pending, asked.first())
    }

    @Test
    fun anAnswerThatArrivesAfterTheEndWritesNothing() {
        val account = origin to ""
        val requests = listOf<Pair<String, (SessionCredentials) -> Unit>>(
            list to { client.listContainers(it) },
            "DELETE /api/v1/containers/cnt-1" to { client.deleteContainer(it, "cnt-1") },
        )
        val ends = listOf<(SignInController) -> Unit>({ serverSays(removed); it.checkRemoval() }, { it.signOut() })
        for ((line, request) in requests) {
            for (end in ends) {
                answers.remove(pending)
                val c = controller()
                val epoch = coordinator.currentEpoch()
                answers[line] = {
                    end(c)
                    Answer(200, "[]")
                }
                request(creds.copy(isCurrent = { coordinator.isCurrent(epoch) }))
                assertNull(c.account.value)
                // Every write of the open screens goes through one of these two.
                assertFalse(coordinator.writeIfCurrent(epoch) { error("written") })
                assertFalse(coordinator.writeDrafts(epoch, account) { error("written") })
            }
        }
    }

    @Test
    fun aQueueOfEditsStopsWhereTheSignInEnds() {
        val rng = SecureRandom()
        val user = Ids.mint("usr", rng)
        val dev = Ids.mint("dev", rng)
        val notebook = Ids.mint("cnt", rng)
        val pages = List(3) { Ids.mint("obj", rng) }
        val keys = IdentityCrypto.generatePqIdentity(random = rng)
        val envelope = EnvelopeCrypto.sealPqEnvelope(
            contentKey = ByteArray(32).also(rng::nextBytes), recipientPublicKey = keys.publicKey, orgId = "org-1", containerId = notebook,
            generation = 1L, recipientDeviceId = dev, senderPrivateKey = keys.privateKey, senderDeviceId = dev,
        )
        answers["GET /api/v1/containers"] = {
            Answer(200, """[{"id":"$notebook","kind":"workbook","metaVersion":1,"changeSeq":1,"keyGeneration":1,"sharedGeneration":1}]""")
        }
        answers["GET /api/v1/containers/$notebook/members"] = { Answer(200, "[]") }
        answers["GET /api/v1/containers/$notebook/envelopes"] = {
            Answer(200, """[{"id":"e1","deviceId":"$dev","keyGeneration":1,"alg":"${EnvelopeCrypto.PQ_ENVELOPE_ALG}","envelope":"${Base64.getEncoder().encodeToString(envelope)}"}]""")
        }
        val ends = listOf<(SignInController) -> Unit>(
            { serverSays(removed); it.checkRemoval() },
            { it.signOut() },
            { coordinator.invalidate() }, // a hosted account that was paused or ended
        )
        for (end in ends) {
            answers.remove(pending)
            val c = controller()
            val epoch = coordinator.currentEpoch()
            val mine = creds.copy(isCurrent = { coordinator.isCurrent(epoch) })
            answers["PUT /api/v1/objects/${pages[0]}"] = {
                end(c)
                Answer(200, """{"version":2,"commitReceipt":"r"}""")
            }
            NotesSyncEngine(client, user, dev, "org-1", keys, TrustState(), rng).use { engine ->
                engine.loadPendingEdits(
                    pages.map { PendingEdit(notebook, it, ObjectPayload.Page("T", NoteDocument.empty().toWireJson(), null, "a0", 0, null), 1L, "k-$it") },
                )
                asked.clear()
                engine.flushPendingEditsDetailed(mine)
                assertEquals(listOf("PUT /api/v1/objects/${pages[0]}"), asked.filter { it.startsWith("PUT") })
                assertEquals("the others stay queued", pages.drop(1).toSet(), engine.pendingEditsSnapshot().map { it.objectId }.toSet())
                asked.clear()
                assertThrows(SignInEndedException::class.java) { engine.syncAll(mine) }
                assertTrue(asked.isEmpty())
            }
        }
    }
}
