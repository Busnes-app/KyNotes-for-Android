package org.kysecurity.notes.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class SharingAndAttachmentsTest {
    @Test
    fun sha256HexAndAttachmentMetadataRoundTrip() {
        assertEquals(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            SharingAndAttachments.sha256Hex(ByteArray(0)),
        )
        val sampleDigest = "a".repeat(64)
        val raw = SharingAndAttachments.buildAttachmentMetaJson("  report.pdf  ", "application/pdf", 1024L, sampleDigest)
        val meta = SharingAndAttachments.parseAttachmentMetaJson(raw)
        assertEquals("report.pdf", meta.name)
        assertEquals("application/pdf", meta.mimeType)
        assertEquals(1024L, meta.size)
        assertEquals(sampleDigest, meta.ciphertextDigest)

        val fallback = SharingAndAttachments.buildAttachmentMetaJson("   ", "", -5L)
        val fallbackMeta = SharingAndAttachments.parseAttachmentMetaJson(fallback)
        assertEquals("attachment", fallbackMeta.name)
        assertEquals("application/octet-stream", fallbackMeta.mimeType)
        assertEquals(0L, fallbackMeta.size)
        assertEquals(null, fallbackMeta.ciphertextDigest)
        // One that is there but is no digest never counts as "none".
        for (bad in listOf("\"\"", "\"abc\"", "null", "7")) {
            val wrong = SharingAndAttachments.parseAttachmentMetaJson("""{"name":"a","type":"b","size":1,"ciphertextDigest":$bad}""".toByteArray())
            assertEquals(false, wrong.ciphertextDigest == null || SharingAndAttachments.isValidSha256Hex(wrong.ciphertextDigest))
        }

        val traversal = SharingAndAttachments.buildAttachmentMetaJson("../../etc/passwd\r\n", "text/plain\n", 12L)
        val traversalMeta = SharingAndAttachments.parseAttachmentMetaJson(traversal)
        assertEquals("passwd", traversalMeta.name)
        assertEquals("text/plain", traversalMeta.mimeType)
        assertEquals(12L, traversalMeta.size)
        assertEquals("attachment", SharingAndAttachments.sanitizeAttachmentName(".."))
    }

    @Test
    fun openShareUrlRejectsHttpMissingFragmentAndBadTokens() {
        val dummyClient = NotesClient(AuthApi(tls = { _, _ -> null }, allowLoopbackHttp = false))
        val validToken = "A".repeat(43)
        val validKey = "B".repeat(43)

        assertThrows(IllegalArgumentException::class.java) {
            SharingAndAttachments.openShareUrl(dummyClient, "http://notes.example.com/share/$validToken#$validKey")
        }
        assertThrows(IllegalArgumentException::class.java) {
            SharingAndAttachments.openShareUrl(dummyClient, "https://notes.example.com/share/$validToken")
        }
        assertThrows(IllegalArgumentException::class.java) {
            SharingAndAttachments.openShareUrl(dummyClient, "https://notes.example.com/share/short#$validKey")
        }
        assertThrows(IllegalArgumentException::class.java) {
            SharingAndAttachments.openShareUrl(dummyClient, "https://notes.example.com/other/$validToken#$validKey")
        }
        assertThrows(IllegalArgumentException::class.java) {
            SharingAndAttachments.openShareUrl(dummyClient, "https://notes.example.com/share/${"A".repeat(42)}!#$validKey")
        }
        assertEquals(true, SharingAndAttachments.isValidShareToken(validToken))
        assertEquals(false, SharingAndAttachments.isValidShareToken("bad#fragment_token_1234567890"))
        assertEquals(false, SharingAndAttachments.isValidShareToken("bad/path_token_1234567890123"))
        assertEquals(false, SharingAndAttachments.isValidShareToken("short"))
    }
}
