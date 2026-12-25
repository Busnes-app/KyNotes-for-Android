package org.kysecurity.notes.core

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.net.HttpURLConnection
import java.net.ServerSocket
import java.net.URI
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.security.SecureRandom
import java.util.Base64

/**
 * End-to-end integration test against a real `kynotes-server` binary (`KYNOTES_SERVER_BIN`).
 *
 * Proves that an Android client can sign in, unlock/create its PQ identity, create encrypted
 * notebooks/sections/rich-text `kynotes.blocknote.v1` pages, sync bidirectionally with an
 * independent second client (web-client equivalent), recover edit conflicts, and search locally.
 */
class RealServerTest {
    @Test
    fun fullEncryptedRoundTripSyncAndConflictAgainstRealServer() {
        val serverBin = System.getenv("KYNOTES_SERVER_BIN")?.trim().orEmpty()
        assumeTrue("KYNOTES_SERVER_BIN not set; skipping real-server integration test", serverBin.isNotEmpty())
        val binFile = File(serverBin)
        assertTrue("KYNOTES_SERVER_BIN does not exist: $serverBin", binFile.isFile && binFile.canExecute())

        val dataDir = Files.createTempDirectory("kynotes-android-realserver").toFile()
        val port = ServerSocket(0).use { it.localPort }
        val origin = "http://127.0.0.1:$port"
        val cfgFile = File(dataDir, "kynotes.yaml")
        cfgFile.writeText(
            """
            server:
              bind: "127.0.0.1:$port"
              behind_proxy: false
              dev_insecure_cookies: true
            data_dir: "${dataDir.absolutePath}"
            ratelimit:
              login_per_minute: 1000
              pairing_per_hour: 1000
            """.trimIndent() + "\n",
        )

        val pb = ProcessBuilder(binFile.absolutePath, "-config", cfgFile.absolutePath)
            .redirectErrorStream(true)
        // Production push relays must always be disabled on throwaway test instances.
        pb.environment()["PUSH_RELAY_URL"] = ""
        pb.environment()["APNS_RELAY_URL"] = ""
        val logFile = File(dataDir, "server.log")
        pb.redirectOutput(logFile)
        val proc = pb.start()
        try {
            waitForHealthAndSetupToken(origin, File(dataDir, "secrets/setup.token"), logFile)
            val setupToken = File(dataDir, "secrets/setup.token").readText().trim()

            // Bootstrap admin + everyday account ("alice") using PBKDF2-derived auth secrets.
            val rng = SecureRandom()
            val adminSalt = Base64.getEncoder().encodeToString(ByteArray(16).also { rng.nextBytes(it) })
            val aliceSalt = Base64.getEncoder().encodeToString(ByteArray(16).also { rng.nextBytes(it) })
            val adminPassword = "admin-pass-phrase-01"
            val alicePassword = "alice-pass-phrase-01"
            val adminSecret = LoginDerivation.deriveLoginKeys(adminPassword.toCharArray(), adminSalt, 600_000).use { it.authSecret }
            val aliceSecret = LoginDerivation.deriveLoginKeys(alicePassword.toCharArray(), aliceSalt, 600_000).use { it.authSecret }

            val authApi = AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = true)
            val setupBody = JSONObject()
                .put("setupToken", setupToken)
                .put(
                    "admin",
                    JSONObject()
                        .put("username", "admin")
                        .put("authSecret", adminSecret)
                        .put("loginSalt", adminSalt)
                        .put("iterations", 600_000),
                )
                .put(
                    "everyday",
                    JSONObject()
                        .put("username", "alice")
                        .put("authSecret", aliceSecret)
                        .put("loginSalt", aliceSalt)
                        .put("iterations", 600_000),
                )
                .toString()
            val setupRes = authApi.sendRaw(origin, "POST", "/api/v1/setup", setupBody.toByteArray(StandardCharsets.UTF_8))
            assertTrue("Setup failed (${setupRes.status}): ${setupRes.body}", setupRes.status in 200..299)

            // Client A (Android): sign in, create PQ identity, create notebook + section + rich-text page.
            // Also verify single-tenant sso-config reports hosted=false and native keyring routes stay disabled (404).
            val ssoCfg = authApi.ssoConfig(origin)
            assertTrue("Single-tenant server must not advertise hosted mode", !ssoCfg.hosted)
            val nativeStartStatus = authApi.sendRaw(
                origin,
                "POST",
                "/api/v1/auth/native/oidc/start",
                """{"keyring_pk":"x","code_challenge":"y","code_challenge_method":"S256"}""".toByteArray(StandardCharsets.UTF_8),
            ).status
            assertEquals("Single-tenant server must return 404 on native keyring OIDC start", 404, nativeStartStatus)

            val notesClient = NotesClient(authApi)
            val signInA = authApi.loginWithPassword(origin, "alice", alicePassword.toCharArray())
            val credsA = SessionCredentials(origin, null, signInA.sessionCookie, signInA.csrfToken)
            val (idA, devIdA, orgIdA) = requireNotNull(authApi.unlockOrCreatePasswordIdentity(signInA))
            signInA.close()

            try {
                val engineA = NotesSyncEngine(notesClient, signInA.user.id, devIdA, orgIdA, idA)
                val nb = engineA.createNotebook(credsA, "Field Notes")
                val sec = engineA.createSection(credsA, nb.notebook.id, "Trips")
                val richDoc = NoteDocument(
                    blocks = listOf(
                        NoteBlock(BlockType.HEADING, listOf(InlineSpan("Kyoto")), headingLevel = 1),
                        NoteBlock(
                            BlockType.PARAGRAPH,
                            listOf(
                                InlineSpan("Meet at "),
                                InlineSpan("Kyoto Station", InlineStyles(bold = true)),
                            ),
                        ),
                        NoteBlock(BlockType.CHECK_LIST_ITEM, listOf(InlineSpan("IC card")), checked = true),
                    ),
                )
                val pageA = engineA.createPage(credsA, nb.notebook.id, sec.id, "Day 1", richDoc)
                assertEquals(1L, pageA.version)

                // Client B (independent web-client equivalent): sign in fresh, unwrap PQ identity, decrypt A's note.
                val signInB = authApi.loginWithPassword(origin, "alice", alicePassword.toCharArray())
                val credsB = SessionCredentials(origin, null, signInB.sessionCookie, signInB.csrfToken)
                val (idB, devIdB, orgIdB) = requireNotNull(authApi.unlockOrCreatePasswordIdentity(signInB))
                signInB.close()

                try {
                    val engineB = NotesSyncEngine(notesClient, signInB.user.id, devIdB, orgIdB, idB)
                    val syncedB = engineB.syncAll(credsB)
                    assertEquals(1, syncedB.size)
                    assertEquals("Field Notes", syncedB[0].notebook.name)
                    assertTrue(syncedB[0].notebook.migratedV2)
                    assertEquals(1, syncedB[0].sections.size)
                    assertEquals("Trips", syncedB[0].sections[0].title)
                    assertEquals(1, syncedB[0].pages.size)
                    val readByB = syncedB[0].pages[0]
                    assertEquals("Day 1", readByB.title)
                    val docByB = readByB.document()
                    assertEquals("Kyoto", docByB.blocks[0].plainText)
                    assertTrue(docByB.blocks[1].spans[1].styles.bold)
                    assertTrue(docByB.blocks[2].checked)

                    // Client B edits Day 1 (v1 -> v2) and creates Day 2.
                    val editedDocB = NoteDocument(
                        blocks = listOf(NoteBlock(BlockType.PARAGRAPH, listOf(InlineSpan("Updated from web client")))),
                    )
                    val saveB = engineB.savePage(credsB, nb.notebook.id, readByB.copy(body = editedDocB.toWireJson()))
                    assertTrue("Expected Saved from client B, got $saveB", saveB is PageSaveOutcome.Saved)
                    assertEquals(2L, (saveB as PageSaveOutcome.Saved).page.version)
                    engineB.createPage(
                        credsB,
                        nb.notebook.id,
                        sec.id,
                        "Day 2",
                        NoteDocument.fromPlainText("Arashiyama bamboo grove"),
                        afterOrder = readByB.order,
                    )

                    // Conflict test: Client A saves against stale baseVersion=1 -> server returns 409 ->
                    // engineA recovers sibling conflict copy and resolves the server conflict.
                    val staleEditA = pageA.copy(
                        body = NoteDocument.fromPlainText("Offline edit from phone").toWireJson(),
                    )
                    val conflictOutcome = engineA.savePage(credsA, nb.notebook.id, staleEditA)
                    assertTrue("Expected RecoveredConflict, got $conflictOutcome", conflictOutcome is PageSaveOutcome.RecoveredConflict)
                    val recovered = conflictOutcome as PageSaveOutcome.RecoveredConflict
                    assertEquals(2L, recovered.serverPage.version)
                    assertEquals("Updated from web client", recovered.serverPage.document().toPlainText())
                    assertEquals(1, recovered.conflictCopies.size)
                    assertEquals("Day 1 (conflict copy)", recovered.conflictCopies[0].title)
                    assertEquals("Offline edit from phone", recovered.conflictCopies[0].document().toPlainText())

                    // Client A syncs and sees all 3 pages (Day 1, Day 1 conflict copy, Day 2), searchable on-device.
                    val syncedA = engineA.syncAll(credsA)
                    assertEquals(3, syncedA[0].pages.size)
                    val searchHits = LocalSearch.search(syncedA, "bamboo")
                    assertEquals(1, searchHits.size)
                    assertEquals("Day 2", searchHits[0].pageTitle)

                    // Attachments: Client A encrypts & uploads an attachment bound to Day 1;
                    // Client B lists, decrypts metadata, downloads & verifies exact plaintext, then deletes.
                    val sampleBytes = "KyNotes encrypted attachment payload 12345".toByteArray(StandardCharsets.UTF_8)
                    val uploaded = engineA.uploadAttachment(
                        creds = credsA,
                        containerId = nb.notebook.id,
                        pageId = recovered.serverPage.id,
                        pageVersion = recovered.serverPage.version,
                        name = "itinerary.txt",
                        mimeType = "text/plain",
                        plaintextBytes = sampleBytes,
                    )
                    assertTrue(Ids.isValid("att", uploaded.id))
                    val listedByB = engineB.listAttachments(credsB, nb.notebook.id, recovered.serverPage.id, recovered.serverPage)
                    assertEquals(1, listedByB.size)
                    assertEquals("itinerary.txt", listedByB[0].name)
                    assertEquals("text/plain", listedByB[0].mimeType)
                    assertEquals(sampleBytes.size.toLong(), listedByB[0].plaintextSize)
                    assertEquals(uploaded.ciphertextDigest, listedByB[0].ciphertextDigest)
                    val downloadedByB = engineB.downloadAttachment(
                        creds = credsB,
                        containerId = nb.notebook.id,
                        pageId = recovered.serverPage.id,
                        page = recovered.serverPage,
                        attachment = listedByB[0],
                    )
                    assertEquals(String(sampleBytes, StandardCharsets.UTF_8), String(downloadedByB, StandardCharsets.UTF_8))
                    engineA.deleteAttachment(credsA, nb.notebook.id, recovered.serverPage.id, uploaded.id)
                    assertTrue(engineB.listAttachments(credsB, nb.notebook.id, recovered.serverPage.id, recovered.serverPage).isEmpty())

                    // Sealed share links: Client A seals a share link, unauthenticated reader opens via
                    // GET /api/v1/share-links/{token} + #fragment key, then Client A lists and revokes it.
                    val shareLink = engineA.createShareLink(
                        creds = credsA,
                        title = recovered.serverPage.title,
                        body = recovered.serverPage.body,
                        ttlDays = 7L,
                    )
                    assertTrue(shareLink.url.startsWith("$origin/share/"))
                    assertTrue(shareLink.url.contains('#'))
                    val opened = SharingAndAttachments.openShareUrl(
                        client = notesClient,
                        shareUrl = shareLink.url,
                        allowLoopbackHttp = true,
                    )
                    assertEquals(recovered.serverPage.title, opened.title)
                    assertEquals(recovered.serverPage.body, opened.body)
                    val liveLinks = engineA.listShareLinks(credsA)
                    assertTrue(liveLinks.any { it.id == shareLink.id })
                    engineA.revokeShareLink(credsA, shareLink.id)
                    val afterRevoke = runCatching {
                        SharingAndAttachments.openShareUrl(notesClient, shareLink.url, allowLoopbackHttp = true)
                    }
                    assertTrue("Revoked share link must fail to open", afterRevoke.isFailure)

                    pairedPhoneEndsItsOwnAccess(authApi, credsB)
                } finally {
                    idB.close()
                }
            } finally {
                idA.close()
            }
        } finally {
            proc.destroy()
            proc.waitFor()
            dataDir.deleteRecursively()
        }
    }

    /** Pairs a phone from the browser session [web]; its sign-out ends that phone only. */
    private fun pairedPhoneEndsItsOwnAccess(authApi: AuthApi, web: SessionCredentials) {
        fun pair(): PairedDeviceResult {
            val res = authApi.sendRaw(
                web.origin, "POST", "/api/v1/devices/pairing-token",
                bodyBytes = "{}".toByteArray(), headers = web.authHeaders(includeCsrf = true),
            )
            assertEquals(res.body, 200, res.status)
            val uri = requireNotNull(PairUri.parse(JSONObject(res.body).getString("deepLink"), allowLoopbackHttp = true))
            return IdentityCrypto.generatePqIdentity().use {
                authApi.registerPairedDevice(uri, Base64.getEncoder().encodeToString(it.publicKey))
            }
        }
        val phone = pair()
        val other = pair()
        fun status(p: PairedDeviceResult) = authApi.checkDeviceSessionStatus(web.origin, p.deviceId, p.deviceSecret)
        assertEquals(SessionCheckStatus.VALID, status(phone))
        // Older servers have no such route: the sign-out then ends the phone's own copy only.
        val known = authApi.sendRaw(web.origin, "POST", "/api/v1/devices/self/revoke", notify = false).status !in setOf(404, 405)
        println("server ends a phone's own access: $known")
        authApi.revokeOwnDevice(web.origin, phone.deviceId, phone.deviceSecret)
        // "device_revoked" is for hosted sign-ins alone; a phone paired by QR code reads as not signed in.
        assertEquals(if (known) SessionCheckStatus.UNAUTHENTICATED else SessionCheckStatus.VALID, status(phone))
        assertEquals(SessionCheckStatus.VALID, status(other))
    }

    private fun waitForHealthAndSetupToken(origin: String, tokenFile: File, logFile: File) {
        val deadline = System.currentTimeMillis() + 20_000
        while (System.currentTimeMillis() < deadline) {
            if (tokenFile.isFile && tokenFile.length() > 0) {
                try {
                    val conn = URI("$origin/healthz").toURL().openConnection() as HttpURLConnection
                    conn.connectTimeout = 500
                    conn.readTimeout = 500
                    val code = conn.responseCode
                    conn.disconnect()
                    if (code == 200) return
                } catch (_: Exception) {
                    // server still starting
                }
            }
            Thread.sleep(100)
        }
        val log = if (logFile.exists()) logFile.readText() else "(no server log)"
        throw AssertionError("kynotes-server did not become healthy in 20s.\nLog:\n$log")
    }
}
