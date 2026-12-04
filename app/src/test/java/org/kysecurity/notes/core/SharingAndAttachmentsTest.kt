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
        val raw = SharingAndAttachments.buildAttachmentMetaJson("  report.pdf  ", "application/pdf", 1024L)
        val (name, mime, size) = SharingAndAttachments.parseAttachmentMetaJson(raw)
        assertEquals("report.pdf", name)
        assertEquals("application/pdf", mime)
        assertEquals(1024L, size)

        val fallback = SharingAndAttachments.buildAttachmentMetaJson("   ", "", -5L)
        val (fName, fMime, fSize) = SharingAndAttachments.parseAttachmentMetaJson(fallback)
        assertEquals("attachment", fName)
        assertEquals("application/octet-stream", fMime)
        assertEquals(0L, fSize)

        val traversal = SharingAndAttachments.buildAttachmentMetaJson("../../etc/passwd\r\n", "text/plain\n", 12L)
        val (tName, tMime, tSize) = SharingAndAttachments.parseAttachmentMetaJson(traversal)
        assertEquals("passwd", tName)
        assertEquals("text/plain", tMime)
        assertEquals(12L, tSize)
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
