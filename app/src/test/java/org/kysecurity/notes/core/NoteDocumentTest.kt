package org.kysecurity.notes.core

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NoteDocumentTest {
    @Test
    fun roundTripsRichBlockNoteV1Document() {
        val doc = NoteDocument(
            blocks = listOf(
                NoteBlock(BlockType.HEADING, listOf(InlineSpan("Trip Plan")), headingLevel = 1),
                NoteBlock(
                    BlockType.PARAGRAPH,
                    listOf(
                        InlineSpan("Pack ", InlineStyles()),
                        InlineSpan("passport", InlineStyles(bold = true)),
                        InlineSpan(" and ", InlineStyles()),
                        InlineSpan("charger", InlineStyles(italic = true, code = true)),
                    ),
                ),
                NoteBlock(BlockType.CHECK_LIST_ITEM, listOf(InlineSpan("Book train")), checked = true),
                NoteBlock(BlockType.BULLET_LIST_ITEM, listOf(InlineSpan("Station map"))),
                NoteBlock(BlockType.QUOTE, listOf(InlineSpan("Travel light"))),
                NoteBlock(BlockType.CODE_BLOCK, listOf(InlineSpan("echo ok")), language = "bash"),
                NoteBlock(BlockType.DIVIDER),
            ),
        )
        val wire = doc.toWireJson()
        val json = JSONObject(wire)
        assertEquals(NoteDocument.FORMAT_BLOCKNOTE_V1, json.getString("format"))
        assertEquals(7, json.getJSONArray("document").length())

        val parsed = NoteDocument.parse(wire)
        assertFalse(parsed.isCanvas)
        assertEquals(7, parsed.blocks.size)
        assertEquals(BlockType.HEADING, parsed.blocks[0].type)
        assertEquals(1, parsed.blocks[0].headingLevel)
        assertEquals("Trip Plan", parsed.blocks[0].plainText)
        assertTrue(parsed.blocks[1].spans[1].styles.bold)
        assertTrue(parsed.blocks[2].checked)
        assertEquals("bash", parsed.blocks[5].language)
        assertEquals(BlockType.DIVIDER, parsed.blocks[6].type)
        assertTrue(parsed.toPlainText().contains("Pack passport and charger"))
    }

    @Test
    fun readsLegacyTipTapAndPreservesCanvasPages() {
        val tiptap = """{"format":"kynotes.tiptap.v1","document":{"type":"doc","content":[{"type":"heading","attrs":{"level":2},"content":[{"type":"text","text":"Old Heading"}]},{"type":"paragraph","content":[{"type":"text","text":"Bold","marks":[{"type":"bold"}]}]}]}}"""
        val parsed = NoteDocument.parse(tiptap)
        assertEquals(2, parsed.blocks.size)
        assertEquals(BlockType.HEADING, parsed.blocks[0].type)
        assertEquals("Old Heading", parsed.blocks[0].plainText)
        assertTrue(parsed.blocks[1].spans[0].styles.bold)

        val canvas = """{"format":"kynotes.canvas.v1","boxes":[{"id":"b1","x":10,"y":20,"width":400,"blocks":[{"type":"paragraph","content":"Canvas note"}]}],"strokes":[]}"""
        val parsedCanvas = NoteDocument.parse(canvas)
        assertTrue(parsedCanvas.isCanvas)
        assertEquals("Canvas note", parsedCanvas.toPlainText())
        assertEquals(canvas, parsedCanvas.toWireJson())
    }
}
