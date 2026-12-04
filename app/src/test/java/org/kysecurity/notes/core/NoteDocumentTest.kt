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

    @Test
    fun plainTextEditPreservesUnaffectedInlineStylesAndLinks() {
        val original = NoteBlock(
            type = BlockType.PARAGRAPH,
            spans = listOf(
                InlineSpan("Meet at ", InlineStyles()),
                InlineSpan("Kyoto Station", InlineStyles(bold = true)),
                InlineSpan(" — ", InlineStyles()),
                InlineSpan("map", InlineStyles(underline = true), linkHref = "https://krotri.com/map"),
            ),
        )

        // Fixing a typo in the first span preserves bold and hyperlink spans intact.
        val typoFixed = original.applyPlainTextEdit("Meet near Kyoto Station — map")
        assertEquals("Meet near Kyoto Station — map", typoFixed.plainText)
        assertEquals(4, typoFixed.spans.size)
        assertEquals(InlineSpan("Meet near ", InlineStyles()), typoFixed.spans[0])
        assertEquals(InlineSpan("Kyoto Station", InlineStyles(bold = true)), typoFixed.spans[1])
        assertEquals(InlineSpan(" — ", InlineStyles()), typoFixed.spans[2])
        assertEquals(InlineSpan("map", InlineStyles(underline = true), linkHref = "https://krotri.com/map"), typoFixed.spans[3])

        // Editing inside a styled span keeps its style and surrounding spans.
        val editedBold = typoFixed.applyPlainTextEdit("Meet near Kyoto Sta. — map")
        assertEquals(InlineSpan("Kyoto Sta.", InlineStyles(bold = true)), editedBold.spans[1])
        assertEquals("https://krotri.com/map", editedBold.spans[3].linkHref)

        // Appending text right after a hyperlink does not stretch the link target onto new text.
        val appended = editedBold.applyPlainTextEdit("Meet near Kyoto Sta. — map!")
        assertEquals("https://krotri.com/map", appended.spans[3].linkHref)
        assertEquals("map", appended.spans[3].text)
        assertEquals(InlineSpan("!", InlineStyles(), linkHref = null), appended.spans[4])

        // Clearing the block produces empty spans.
        assertEquals(emptyList<InlineSpan>(), appended.applyPlainTextEdit("").spans)
    }

    @Test
    fun pageDraftsPreserveBaseVersionAcrossRefreshAndKeepNewerEditsDuringSave() {
        val doc1 = NoteDocument(listOf(NoteBlock(BlockType.PARAGRAPH, listOf(InlineSpan("hello")))))
        val doc2 = NoteDocument(listOf(NoteBlock(BlockType.PARAGRAPH, listOf(InlineSpan("hello world")))))
        val pageV1 = NotePage("obj_1", "Original", doc1.toWireJson(), null, "a0", 0, 1L, "", null)

        // User starts editing on v1, then a background refresh updates the page to v2.
        val draft1 = PageDrafts.edit(null, pageV1.version, "Draft 1", doc1)
        val refreshedPageV2 = pageV1.copy(version = 2L, title = "Remote v2")
        val draft2 = PageDrafts.edit(draft1, refreshedPageV2.version, "Draft 1+", doc2)
        assertEquals(1L, draft2.baseVersion)

        // Saving uses the original baseVersion (1L), never the refreshed 2L, so conflict detection fires.
        val toSave = PageDrafts.pageForSave(refreshedPageV2, draft2)
        assertEquals(1L, toSave.version)
        assertEquals("Draft 1+", toSave.title)

        // While draft2 is saving, the user keeps typing -> draft3 has a newer revision.
        val key = DraftKey("cnt_1", "obj_1")
        val draft3 = PageDrafts.edit(draft2, refreshedPageV2.version, "Draft 1++", doc2)
        val afterSaveWithNewerTyping = PageDrafts.afterSave(mapOf(key to draft3), key, draft2, savedVersion = 3L)
        assertEquals("Draft 1++", afterSaveWithNewerTyping[key]?.title)
        assertEquals(3L, afterSaveWithNewerTyping[key]?.baseVersion)

        // When no newer edits arrived during save, completion clears the draft.
        val afterCleanSave = PageDrafts.afterSave(mapOf(key to draft2), key, draft2, savedVersion = 3L)
        assertTrue(afterCleanSave.isEmpty())
    }

    @Test
    fun draftsAreScopedByContainerIdSoDuplicatePageIdsNeverCrossNotebooks() {
        val sharedPageId = "obj_01j00000000000000000000001"
        val privateContainer = "cnt_01j00000000000000000000001"
        val sharedContainer = "cnt_01j00000000000000000000002"

        val privateDoc = NoteDocument(listOf(NoteBlock(BlockType.PARAGRAPH, listOf(InlineSpan("TOP SECRET DRAFT")))))
        val sharedDoc = NoteDocument(listOf(NoteBlock(BlockType.PARAGRAPH, listOf(InlineSpan("Public note")))))
        val sharedPage = NotePage(sharedPageId, "Public", sharedDoc.toWireJson(), null, "a0", 0, 1L, "", null)

        val privateKey = DraftKey(privateContainer, sharedPageId)
        val sharedKey = DraftKey(sharedContainer, sharedPageId)
        val privateDraft = PageDrafts.edit(null, 1L, "Private Secret", privateDoc)
        val drafts = mapOf(privateKey to privateDraft)

        // Looking up the duplicate page ID in another notebook must never see the private draft.
        assertEquals(null, drafts[sharedKey])
        val savedInShared = PageDrafts.pageForSave(sharedPage, drafts[sharedKey])
        assertEquals("Public", savedInShared.title)
        assertFalse(savedInShared.body.contains("TOP SECRET DRAFT"))

        // Saving or deleting the duplicate page in the other notebook leaves the private draft intact.
        val afterOtherSave = PageDrafts.afterDelete(drafts, sharedKey)
        assertEquals(privateDraft, afterOtherSave[privateKey])

        // Pressing Save on an unchanged page (submitted = null) while the user starts typing must
        // preserve the newly typed draft and advance its baseVersion on clean save.
        val typedDuringUnchangedSave = PageDrafts.afterSave(
            drafts = drafts,
            key = privateKey,
            submitted = null,
            savedVersion = 2L,
        )
        assertEquals("Private Secret", typedDuringUnchangedSave[privateKey]?.title)
        assertEquals(2L, typedDuringUnchangedSave[privateKey]?.baseVersion)
    }

    @Test
    fun nestedBlockChildrenAreAddressableEditableAndRemovableByPath() {
        val doc = NoteDocument(
            blocks = listOf(
                NoteBlock(
                    type = BlockType.BULLET_LIST_ITEM,
                    spans = listOf(InlineSpan("Parent item")),
                    children = listOf(
                        NoteBlock(
                            type = BlockType.BULLET_LIST_ITEM,
                            spans = listOf(InlineSpan("Nested child")),
                        ),
                    ),
                ),
            ),
        )
        assertEquals(2, doc.totalBlockCount())
        assertEquals("Nested child", doc.blockAt(listOf(0, 0))?.plainText)

        val edited = doc.updateAt(listOf(0, 0)) { it.applyPlainTextEdit("Nested child edited") }
        assertEquals("Nested child edited", edited.blockAt(listOf(0, 0))?.plainText)
        assertEquals("Parent item", edited.blockAt(listOf(0))?.plainText)

        val inserted = edited.insertAfter(listOf(0, 0), listOf(NoteBlock(BlockType.PARAGRAPH, listOf(InlineSpan("Second child")))))
        assertEquals(3, inserted.totalBlockCount())
        assertEquals("Second child", inserted.blockAt(listOf(0, 1))?.plainText)

        val removed = inserted.removeAt(listOf(0, 0))
        assertEquals(2, removed.totalBlockCount())
        assertEquals("Second child", removed.blockAt(listOf(0, 0))?.plainText)
    }
}
