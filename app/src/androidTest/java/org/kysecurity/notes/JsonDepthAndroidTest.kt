package org.kysecurity.notes

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.notes.core.JsonDepthGuard
import org.kysecurity.notes.core.NoteDocument
import org.kysecurity.notes.core.PayloadCodec

/**
 * Verifies on Android's real platform `org.json.JSONTokener` that lenient JSON syntax
 * (single-quoted strings, line/block/hash comments, unquoted keys) combined with excessive
 * nesting is rejected strictly before recursive parsing, without throwing StackOverflowError.
 */
@RunWith(AndroidJUnit4::class)
class JsonDepthAndroidTest {
    @Test
    fun lenientPlatformTokenizerSyntaxWithDeepNestingIsRejectedSafely() {
        val deep = "[".repeat(10_000) + "]".repeat(10_000)
        val payloads = listOf(
            """{"a":'"',"b":$deep,"c":'"'}""",
            "// \"\n{\"format\":\"kynotes.blocknote.v1\",\"document\":$deep}",
            "/* \" */{\"format\":\"kynotes.blocknote.v1\",\"document\":$deep}",
            "# \"\n{\"format\":\"kynotes.blocknote.v1\",\"document\":$deep}",
            "{format:'kynotes.blocknote.v1',document:$deep}",
        )
        for (payload in payloads) {
            assertFalse("Must reject lenient deep JSON before platform org.json", JsonDepthGuard.withinLimit(payload))
            assertNull("PayloadCodec must return null on lenient deep JSON", PayloadCodec.parse(payload))
            val doc = NoteDocument.parse(payload)
            assertEquals(payload, doc.toPlainText())
        }
    }
}
