package org.kysecurity.notes.core

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.notes.BuildConfig
import org.kysecurity.notes.SignInController
import org.kysecurity.notes.storage.AuthMode
import java.net.InetSocketAddress
import java.net.URLEncoder

class ReviewPairingTest {
    private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply { start() }
    private val localOrigin = "http://127.0.0.1:${server.address.port}"

    private val demoPairUrl = "https://id.demo.krotri.app/review/pair"
    private val demoNotesOrigin = "https://notes.demo.krotri.app"
    private val validReviewCode = "KR-7F3A9-2K4M8-5N6P7-8Q9R2"
    private val validPairToken = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo.0123456789abcdef0123456789abcdef0123456789a"

    @After
    fun stop() = server.stop(0)

    private fun pairLinkFor(host: String, token: String = validPairToken): String =
        "kynotes://pair?host=${URLEncoder.encode(host, "UTF-8")}&token=$token"

    @Test
    fun reviewCodeRequiresAtLeast100BitsOfCrockfordBase32() {
        assertEquals(validReviewCode, ReviewCode.normalize("kr-7f3a9 2k4m8-5n6p7 8q9r2"))
        assertEquals(validReviewCode, ReviewCode.normalize("  KR-7F3A92K4M85N6P78Q9R2  "))
        assertNull(ReviewCode.normalize("KR-7F3A9-2K4M8-5N6P7-8Q9R")) // 19 symbols (< 100 bits)
        assertNull(ReviewCode.normalize("KR-7F3A9-2K4M8-5N6P7-8Q9RI"))
        assertNull(ReviewCode.normalize("KR-7F3A9-2K4M8-5N6P7-8Q9RL"))
        assertNull(ReviewCode.normalize("KR-7F3A9-2K4M8-5N6P7-8Q9RO"))
        assertNull(ReviewCode.normalize("KR-7F3A9-2K4M8-5N6P7-8Q9RU"))
        assertNull(ReviewCode.normalize("not-a-code"))
    }

    @Test
    fun reviewCodeRoutesOnlyToDemoEndpointAndRedactsToString() {
        val route = ManualPairRouter.route(validReviewCode.lowercase(), demoPairUrl, demoNotesOrigin)
        assertTrue(route is ManualPairRoute.Review)
        val rev = route as ManualPairRoute.Review
        assertEquals(validReviewCode, rev.code)
        assertEquals(demoPairUrl, rev.endpoint)
        assertEquals(demoNotesOrigin, rev.expectedOrigin)
        assertFalse(rev.toString().contains(validReviewCode))
        assertFalse(rev.toString().contains("7F3A9"))
    }

    @Test
    fun malformedReviewCodeFailsClosedLocally() {
        for (raw in listOf("KR-", "KR-SHORT", "KR-7F3A9-2K4M8-5N6P7-8Q9R", "KR-7F3A9-2K4M8-5N6P7-8Q9RO")) {
            assertEquals(
                "malformed $raw",
                ManualPairRoute.Rejected(ManualPairRejection.MALFORMED_REVIEW_CODE),
                ManualPairRouter.route(raw, demoPairUrl, demoNotesOrigin),
            )
        }
    }

    @Test
    fun normalPairLinkNeverRoutesToDemoOrigin() {
        val normal = ManualPairRouter.route(pairLinkFor("https://notes.example.org"), demoPairUrl, demoNotesOrigin)
        assertTrue(normal is ManualPairRoute.Normal)
        assertEquals("https://notes.example.org", (normal as ManualPairRoute.Normal).pairUri.origin)

        val demoLink = ManualPairRouter.route(pairLinkFor(demoNotesOrigin), demoPairUrl, demoNotesOrigin)
        assertEquals(ManualPairRoute.Rejected(ManualPairRejection.DEMO_ORIGIN_REQUIRES_REVIEW_CODE), demoLink)
    }

    @Test
    fun kyFlavorHasNoDemoOriginAndRefusesReviewCodes() {
        assertEquals(
            ManualPairRoute.Rejected(ManualPairRejection.REVIEW_UNAVAILABLE),
            ManualPairRouter.route(validReviewCode, reviewPairUrl = "", reviewAppOrigin = ""),
        )
        val current = ManualPairRouter.route(validReviewCode, BuildConfig.REVIEW_PAIR_URL, BuildConfig.REVIEW_APP_ORIGIN)
        if (BuildConfig.BRAND_PROFILE == "krotri") {
            assertTrue(current is ManualPairRoute.Review)
            assertEquals(demoPairUrl, (current as ManualPairRoute.Review).endpoint)
            assertEquals(demoNotesOrigin, current.expectedOrigin)
        } else {
            assertEquals(ManualPairRoute.Rejected(ManualPairRejection.REVIEW_UNAVAILABLE), current)
        }
    }

    @Test
    fun exchangePostsOnlyToDemoEndpointAndValidatesResponseOrigin() {
        var seenMethod = ""
        var seenPath = ""
        var seenBody = ""
        server.createContext("/review/pair") { ex: HttpExchange ->
            seenMethod = ex.requestMethod
            seenPath = ex.requestURI.toString()
            seenBody = ex.requestBody.readBytes().toString(Charsets.UTF_8)
            val resp = JSONObject()
                .put("origin", demoNotesOrigin)
                .put("payload", pairLinkFor(demoNotesOrigin))
                .toString()
                .toByteArray()
            ex.sendResponseHeaders(200, resp.size.toLong())
            ex.responseBody.use { it.write(resp) }
        }
        val api = AuthApi(tls = NoOpTls, allowLoopbackHttp = true)
        val route = ManualPairRoute.Review(validReviewCode, "$localOrigin/review/pair", demoNotesOrigin)
        val res = ReviewPairing.exchange(route, api, allowLoopbackHttp = true)

        assertEquals("POST", seenMethod)
        assertEquals("/review/pair", seenPath)
        val sent = JSONObject(seenBody)
        assertEquals(validReviewCode, sent.getString("code"))
        assertEquals("kynotes", sent.getString("app"))

        assertTrue(res is ReviewExchangeResult.Ready)
        val pair = (res as ReviewExchangeResult.Ready).pairUri
        assertEquals(demoNotesOrigin, pair.origin)
        assertEquals(validPairToken, pair.token)
    }

    @Test
    fun parseResponseRefusesPayloadNamingAnotherOrigin() {
        val badCases = listOf(
            JSONObject().put("origin", "https://notes.krotri.app").put("payload", pairLinkFor(demoNotesOrigin)),
            JSONObject().put("origin", "https://evil.example").put("payload", pairLinkFor(demoNotesOrigin)),
            JSONObject().put("origin", "http://notes.demo.krotri.app").put("payload", pairLinkFor(demoNotesOrigin)),
            JSONObject().put("origin", demoNotesOrigin).put("payload", pairLinkFor("https://notes.krotri.app")),
            JSONObject().put("origin", demoNotesOrigin).put("payload", pairLinkFor("https://evil.example")),
            JSONObject().put("origin", demoNotesOrigin).put("payload", pairLinkFor("https://notes.demo.krotri.app:8443")),
            JSONObject().put("origin", demoNotesOrigin).put("payload", ""),
            JSONObject().put("origin", demoNotesOrigin).put("payload", "https://notes.demo.krotri.app/not-kynotes"),
        )
        badCases.forEachIndexed { idx, json ->
            val res = ReviewPairing.parseResponse(json, demoNotesOrigin)
            assertTrue("bad case #$idx must be refused: $res", res is ReviewExchangeResult.Failed)
        }
    }

    @Test
    fun exchangeMapsOnlyInvalidCodeStatusesToInvalidCode() {
        var nextStatus = 404
        server.createContext("/review/pair-status") { ex: HttpExchange ->
            val bytes = """{"error":"nope"}""".toByteArray()
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(nextStatus, bytes.size.toLong())
            ex.responseBody.use { it.write(bytes) }
        }
        val api = AuthApi(tls = NoOpTls, allowLoopbackHttp = true)
        val route = ManualPairRoute.Review(
            code = validReviewCode,
            endpoint = "$localOrigin/review/pair-status",
            expectedOrigin = localOrigin,
        )

        for (code in listOf(400, 404, 410, 422)) {
            nextStatus = code
            assertEquals(
                "HTTP $code should report INVALID_CODE",
                ReviewExchangeResult.Failed(ReviewFailure.INVALID_CODE),
                ReviewPairing.exchange(route, api, allowLoopbackHttp = true),
            )
        }
        for (code in listOf(401, 403, 408, 429, 500, 503)) {
            nextStatus = code
            assertEquals(
                "HTTP $code should report UNREACHABLE",
                ReviewExchangeResult.Failed(ReviewFailure.UNREACHABLE),
                ReviewPairing.exchange(route, api, allowLoopbackHttp = true),
            )
        }
    }

    @Test
    fun demoNotesProducesSearchableNotebooksAndNeverPersistsSession() {
        val snaps = DemoNotes.initialSnapshots("Krotri Notes")
        assertTrue(snaps.size >= 2)
        assertTrue(snaps.flatMap { it.pages }.all { it.document().blocks.isNotEmpty() })
        val hits = LocalSearch.search(snaps, "Packing")
        assertTrue(hits.any { it.pageTitle.contains("Packing") })

        var saved = false
        var cleared = false
        val controller = SignInController(
            authApi = AuthApi(tls = NoOpTls, allowLoopbackHttp = true),
            loadSession = { null },
            saveSession = { saved = true },
            clearSession = { cleared = true },
        )
        controller.enterDemo()
        assertEquals(AuthMode.DEMO, controller.account.value?.authMode)
        assertFalse(saved)
        controller.signOut()
        assertNull(controller.account.value)
        assertFalse(saved)
        assertFalse(cleared)
    }

    private object NoOpTls : Tls {
        override fun contextFor(host: String, pin: String?) = null
    }
}
