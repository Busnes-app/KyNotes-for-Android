package org.kysecurity.notes

import android.net.Uri
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.notes.storage.DocumentUriGuard
import java.io.File

/**
 * Verifies on-device that document-picker URI validation rejects non-content schemes (such as
 * `file://` returned by a malicious picker activity) before opening any stream, leaving private
 * app-storage sentinel files completely unchanged.
 */
@RunWith(AndroidJUnit4::class)
class DocumentUriGuardAndroidTest {
    @Test
    fun rejectsNonContentSaveAndReadUrisAndLeavesPrivateSentinelUnchanged() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val sentinel = File(context.filesDir, "document_uri_guard_sentinel.txt")
        val sentinelText = "PRIVATE-SENTINEL-DO-NOT-OVERWRITE"
        sentinel.writeText(sentinelText)
        try {
            val badUris = listOf(
                Uri.fromFile(sentinel),
                Uri.parse("file://${sentinel.absolutePath}"),
                Uri.parse("FILE://${sentinel.absolutePath}"),
                Uri.parse("android.resource://${context.packageName}/raw/sentinel"),
                Uri.parse(sentinel.absolutePath),
            )
            for (badUri in badUris) {
                assertFalse("Must reject non-content URI $badUri", DocumentUriGuard.isContentUri(badUri))

                var writeRejected = false
                try {
                    DocumentUriGuard.openContentOutputStream(context.contentResolver, badUri)?.use { out ->
                        out.write("OVERWRITTEN".toByteArray())
                    }
                } catch (_: SecurityException) {
                    writeRejected = true
                }
                assertTrue("openContentOutputStream must throw SecurityException for $badUri", writeRejected)
                assertEquals(
                    "Private sentinel file must remain unchanged after rejected write to $badUri",
                    sentinelText,
                    sentinel.readText(),
                )

                var readRejected = false
                try {
                    DocumentUriGuard.openContentInputStream(context.contentResolver, badUri)?.use { it.readBytes() }
                } catch (_: SecurityException) {
                    readRejected = true
                }
                assertTrue("openContentInputStream must throw SecurityException for $badUri", readRejected)
            }

            val contentUri = Uri.parse("content://com.android.externalstorage.documents/document/primary%3Anote.txt")
            assertTrue(DocumentUriGuard.isContentUri(contentUri))
            assertEquals(contentUri, DocumentUriGuard.requireContentUri(contentUri))
        } finally {
            sentinel.delete()
        }
    }
}
