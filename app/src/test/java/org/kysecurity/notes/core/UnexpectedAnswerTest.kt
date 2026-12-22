package org.kysecurity.notes.core

import com.sun.net.httpserver.HttpServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.InetSocketAddress

/** A proxy page, an empty object or one lone "revoked" must never look like the server's final word. */
class UnexpectedAnswerTest {
    private data class Answer(val status: Int, val body: String, val type: String = "application/json; charset=utf-8")

    private lateinit var server: HttpServer
    private val answers = HashMap<String, Answer>()
    private val asked = mutableListOf<String>()
    private val api = AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true)
    private val client = NotesClient(api)
    private val pending = "/api/v1/sync/pending"
    private val identity = "/api/v1/me/identity"
    private val html = "<html>Sign in to the Wi-Fi</html>"
    private val objectId = "obj_01h0000000000000000000001"
    private val origin get() = "http://127.0.0.1:${server.address.port}"
    private val creds get() = SessionCredentials(origin, null, "", "", "dev-1", "sec-1")

    @Before
    fun setUp() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { ex ->
            asked += ex.requestURI.path
            val a = answers[ex.requestURI.path] ?: Answer(500, "{}")
            val bytes = a.body.toByteArray()
            ex.responseHeaders.add("Content-Type", a.type)
            ex.sendResponseHeaders(a.status, bytes.size.toLong())
            ex.responseBody.use { it.write(bytes) }
        }
        server.start()
    }

    @After
    fun tearDown() = server.stop(0)

    private fun refusal(code: String, status: Int = 401) = Answer(status, """{"error":{"code":"$code","message":"m"}}""")
    private fun check() = api.checkDeviceSessionStatus(origin, "dev-1", "sec-1")

    @Test
    fun revocationNeedsBothEndpoints() {
        answers[pending] = refusal("device_revoked")
        for ((second, expected) in listOf(
            refusal("device_revoked") to SessionCheckStatus.REVOKED,
            refusal("unauthenticated") to SessionCheckStatus.UNAUTHENTICATED,
            Answer(503, "{}") to SessionCheckStatus.TRANSIENT_ERROR,
            Answer(200, "{}") to SessionCheckStatus.TRANSIENT_ERROR,
            refusal("device_revoked").copy(type = "text/html") to SessionCheckStatus.TRANSIENT_ERROR,
        )) {
            answers[identity] = second
            asked.clear()
            assertEquals(expected, check())
            assertEquals(listOf(pending, identity), asked)
        }
    }

    @Test
    fun onlyTheServersOwnAnswersCount() {
        for ((answer, expected) in listOf(
            Answer(200, "[]") to SessionCheckStatus.VALID,
            Answer(200, """[{"containerId":"c","changeSeq":1}]""") to SessionCheckStatus.VALID,
            Answer(200, "{}") to SessionCheckStatus.TRANSIENT_ERROR,
            Answer(200, html, "text/html") to SessionCheckStatus.TRANSIENT_ERROR,
            Answer(401, html, "text/html") to SessionCheckStatus.TRANSIENT_ERROR,
            Answer(401, "{}") to SessionCheckStatus.TRANSIENT_ERROR,
            refusal("proxy_denied", 403) to SessionCheckStatus.TRANSIENT_ERROR,
            refusal("session_expired") to SessionCheckStatus.EXPIRED,
            refusal("unauthenticated") to SessionCheckStatus.UNAUTHENTICATED,
        )) {
            answers[pending] = answer
            assertEquals("$answer", expected, check())
        }
    }

    @Test
    fun observersSeeACodeOnlyFromTheServerAndOnlyJsonSuccesses() {
        val refusals = mutableListOf<String?>()
        var successes = 0
        api.onAuthenticatedRejection = { refusals += it.errorCode }
        api.onAuthenticatedSuccess = { _, _, _ -> successes++ }
        val path = "/api/v1/containers"
        for (a in listOf(refusal("device_revoked"), Answer(401, html, "text/html"), Answer(200, html, "text/html"), Answer(200, "[]"))) {
            answers[path] = a
            runCatching { client.listContainers(creds) }
        }
        assertEquals(listOf("device_revoked", null), refusals)
        assertEquals(1, successes)
    }

    @Test
    fun saveWithoutAConfirmedVersionStaysQueuedAsAnOutage() {
        for (body in listOf("{}", """{"version":0}""")) {
            answers["/api/v1/objects/$objectId"] = Answer(200, body)
            val e = assertThrows(ApiException::class.java) { client.saveObject(creds, objectId, byteArrayOf(1), 3L, 1L, "idem") }
            assertEquals(502, e.status)
        }
    }

    @Test
    fun missingChangeListOrObjectVersionIsNotAnEmptyNotebook() {
        answers["/api/v1/containers/c1/changes"] = Answer(200, "{}")
        assertEquals(502, assertThrows(ApiException::class.java) { client.listChanges(creds, "c1") }.status)
        answers["/api/v1/objects/$objectId"] = Answer(200, html, "text/html")
        assertEquals(502, assertThrows(ApiException::class.java) { client.readObject(creds, objectId) }.status)
    }

    @Test
    fun aProxys404IsAnOutageButTheServersIsNot() {
        answers["/api/v1/objects/$objectId"] = Answer(404, html, "text/html")
        assertEquals(502, assertThrows(ApiException::class.java) { client.readObject(creds, objectId) }.status)
        answers["/api/v1/objects/$objectId"] = refusal("not_found", 404)
        assertEquals(404, assertThrows(ApiException::class.java) { client.readObject(creds, objectId) }.status)
        assertTrue(asked.isNotEmpty())
    }
}
