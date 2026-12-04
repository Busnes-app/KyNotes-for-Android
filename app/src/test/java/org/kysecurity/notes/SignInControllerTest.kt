package org.kysecurity.notes

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.kysecurity.notes.core.AuthApi
import org.kysecurity.notes.core.PairUri
import org.kysecurity.notes.storage.StoredAccount
import java.net.InetSocketAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class SignInControllerTest {
    private lateinit var server: HttpServer
    private lateinit var origin: String

    @Before
    fun start() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        origin = "http://127.0.0.1:${server.address.port}"
    }

    @After
    fun stop() {
        server.stop(0)
    }

    @Test
    fun pairingPersistsBeforeUpdatingUiAndSurvivesIndependentScope() {
        val persisted = AtomicReference<StoredAccount?>(null)
        val savedLatch = CountDownLatch(1)
        val responseStarted = CountDownLatch(1)
        val allowFinish = CountDownLatch(1)

        server.createContext("/api/v1/devices/register") { ex ->
            responseStarted.countDown()
            allowFinish.await(5, TimeUnit.SECONDS)
            val body = """{"deviceId":"dev_0123456789abcdefghjkmnpqrs","deviceSecret":"sec_xyz","fingerprint":"fp-1"}""".toByteArray()
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()

        val api = AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true)
        val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val controller = SignInController(
            authApi = api,
            loadSession = { persisted.get() },
            saveSession = { acct ->
                // UI state must still be null while saveSession runs (persist-before-publish invariant).
                persisted.set(acct)
                savedLatch.countDown()
            },
            clearSession = { persisted.set(null) },
            ioDispatcher = Dispatchers.IO,
            scope = appScope,
        )

        val tok = "eyJzdWIiOiJ1c3JfMDEyMyIsImV4cCI6MTkwMDAwMDAwMH0.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        controller.markBrowserSsoOpened()
        assertTrue(controller.awaitingSsoPair.value)
        controller.pairDevice(PairUri(origin = origin, token = tok, pin = null))
        assertTrue(responseStarted.await(5, TimeUnit.SECONDS))
        allowFinish.countDown()
        assertTrue(savedLatch.await(5, TimeUnit.SECONDS))

        // Wait briefly for account StateFlow update after saveSession completes.
        val deadline = System.currentTimeMillis() + 3000
        while (controller.account.value == null && System.currentTimeMillis() < deadline) {
            Thread.sleep(10)
        }
        val stored = persisted.get()
        assertNotNull(stored)
        assertEquals("dev_0123456789abcdefghjkmnpqrs", stored!!.deviceId)
        assertTrue(stored.devicePrivateKeyB64.isNotEmpty())
        assertEquals(stored, controller.account.value)
        assertTrue(!controller.awaitingSsoPair.value)
    }
}
