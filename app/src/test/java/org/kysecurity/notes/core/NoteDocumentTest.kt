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

    @Test
    fun unsupportedBlockNoteBlocksArePreservedVerbatimAcrossSiblingEdits() {
        val raw = """
            {
              "format": "kynotes.blocknote.v1",
              "document": [
                {"type": "paragraph", "content": "Intro"},
                {
                  "id": "img-1",
                  "type": "image",
                  "props": {"url": "https://cdn.example/photo.png", "caption": "Diagram", "previewWidth": 512},
                  "children": []
                },
                {
                  "id": "tbl-1",
                  "type": "table",
                  "content": {
                    "type": "tableContent",
                    "rows": [{"cells": [["A1"], ["B1"]]}]
                  }
                }
              ]
            }
        """.trimIndent()

        val parsed = NoteDocument.parse(raw)
        assertEquals(3, parsed.blocks.size)
        assertEquals(BlockType.PARAGRAPH, parsed.blocks[0].type)
        assertEquals(BlockType.UNSUPPORTED, parsed.blocks[1].type)
        assertEquals("image", parsed.blocks[1].rawBlockType)
        assertEquals(BlockType.UNSUPPORTED, parsed.blocks[2].type)
        assertEquals("table", parsed.blocks[2].rawBlockType)

        // Editing the sibling paragraph (or page title) must leave image/table blocks verbatim.
        val edited = parsed.updateAt(listOf(0)) { it.applyPlainTextEdit("Intro updated") }
        val wire = org.json.JSONObject(edited.toWireJson())
        val docArr = wire.getJSONArray("document")
        assertEquals(3, docArr.length())
        assertEquals("Intro updated", docArr.getJSONObject(0).getString("content"))

        val imageOut = docArr.getJSONObject(1)
        assertEquals("image", imageOut.getString("type"))
        assertEquals("img-1", imageOut.getString("id"))
        assertEquals("https://cdn.example/photo.png", imageOut.getJSONObject("props").getString("url"))
        assertEquals("Diagram", imageOut.getJSONObject("props").getString("caption"))
        assertEquals(512, imageOut.getJSONObject("props").getInt("previewWidth"))

        val tableOut = docArr.getJSONObject(2)
        assertEquals("table", tableOut.getString("type"))
        assertEquals("tbl-1", tableOut.getString("id"))
        assertEquals("tableContent", tableOut.getJSONObject("content").getString("type"))
        assertEquals(
            "B1",
            tableOut.getJSONObject("content").getJSONArray("rows").getJSONObject(0)
                .getJSONArray("cells").getJSONArray(1).getString(0),
        )
    }

    @Test
    fun supportedBlockNoteBlocksPreserveIdsUnmodeledPropsAndInlineColorsOnRoundTrip() {
        val raw = """
            {
              "format": "kynotes.blocknote.v1",
              "document": [
                {
                  "id": "blk-para-1",
                  "type": "paragraph",
                  "props": {
                    "textAlignment": "center",
                    "textColor": "blue",
                    "backgroundColor": "yellow"
                  },
                  "content": [
                    {
                      "type": "text",
                      "text": "Highlighted",
                      "styles": {"bold": true, "textColor": "red", "backgroundColor": "gray"}
                    }
                  ],
                  "customMeta": "keep-me"
                },
                {
                  "id": "blk-head-2",
                  "type": "heading",
                  "props": {"level": 2, "textAlignment": "right", "isToggleable": true},
                  "content": "Subheading"
                }
              ]
            }
        """.trimIndent()

        val parsed = NoteDocument.parse(raw)
        val wire = org.json.JSONObject(parsed.toWireJson())
        val docArr = wire.getJSONArray("document")
        assertEquals(2, docArr.length())

        val para = docArr.getJSONObject(0)
        assertEquals("blk-para-1", para.getString("id"))
        assertEquals("keep-me", para.getString("customMeta"))
        val paraProps = para.getJSONObject("props")
        assertEquals("center", paraProps.getString("textAlignment"))
        assertEquals("blue", paraProps.getString("textColor"))
        assertEquals("yellow", paraProps.getString("backgroundColor"))
        val spanStyles = para.getJSONArray("content").getJSONObject(0).getJSONObject("styles")
        assertEquals(true, spanStyles.getBoolean("bold"))
        assertEquals("red", spanStyles.getString("textColor"))
        assertEquals("gray", spanStyles.getString("backgroundColor"))

        val head = docArr.getJSONObject(1)
        assertEquals("blk-head-2", head.getString("id"))
        val headProps = head.getJSONObject("props")
        assertEquals(2, headProps.getInt("level"))
        assertEquals("right", headProps.getString("textAlignment"))
        assertEquals(true, headProps.getBoolean("isToggleable"))
    }

    @Test
    fun legacyTipTapWithUnsupportedLeafNodeOpensReadOnlyAndPreservesRawJson() {
        val raw = """{"format":"kynotes.tiptap.v1","document":{"type":"doc","content":[{"type":"paragraph","content":[{"type":"text","text":"Caption"}]},{"type":"image","attrs":{"src":"https://cdn.example/scan.png","alt":"Receipt"}}]}}"""
        val parsed = NoteDocument.parse(raw)
        assertTrue(parsed.isReadOnlyLegacy)
        assertTrue(parsed.isReadOnly)
        assertEquals(raw, parsed.toWireJson())
        assertTrue(parsed.toPlainText().contains("Caption"))
    }

    @Test
    fun legacyTipTapWithUnsupportedMarkOpensReadOnlyAndPreservesRawJson() {
        val raw = """{"format":"kynotes.tiptap.v1","document":{"type":"doc","content":[{"type":"paragraph","content":[{"type":"text","text":"Colored","marks":[{"type":"textStyle","attrs":{"color":"#c00"}}]}]}]}}"""
        val parsed = NoteDocument.parse(raw)
        assertTrue(parsed.isReadOnlyLegacy)
        assertTrue(parsed.isReadOnly)
        assertEquals(raw, parsed.toWireJson())
        assertEquals("Colored", parsed.toPlainText())
    }

    @Test
    fun legacyTipTapWithHeadingLevelAboveThreeOpensReadOnlyAndPreservesRawJson() {
        val raw = """{"format":"kynotes.tiptap.v1","document":{"type":"doc","content":[{"type":"heading","attrs":{"level":5},"content":[{"type":"text","text":"Deep Heading"}]}]}}"""
        val parsed = NoteDocument.parse(raw)
        assertTrue(parsed.isReadOnlyLegacy)
        assertTrue(parsed.isReadOnly)
        assertEquals(raw, parsed.toWireJson())
        assertEquals("Deep Heading", parsed.toPlainText())
    }

    @Test
    fun legacyTipTapWithUnmodeledParagraphAttrsOpensReadOnlyAndPreservesRawJson() {
        val raw = """{"format":"kynotes.tiptap.v1","document":{"type":"doc","content":[{"type":"paragraph","attrs":{"textAlign":"center"},"content":[{"type":"text","text":"Centered"}]}]}}"""
        val parsed = NoteDocument.parse(raw)
        assertTrue(parsed.isReadOnlyLegacy)
        assertTrue(parsed.isReadOnly)
        assertEquals(raw, parsed.toWireJson())
        assertEquals("Centered", parsed.toPlainText())
    }

    @Test
    fun pageDraftsAfterFlushedAdvancesBaseVersionWhilePreservingNewerEdits() {
        val key = DraftKey("cnt_00000000000000000000000001", "obj_00000000000000000000000001")
        val otherKey = DraftKey("cnt_00000000000000000000000001", "obj_00000000000000000000000002")
        val newerDraft = PageDraft(
            title = "Edited after offline save",
            document = NoteDocument.fromPlainText("Post-offline body"),
            baseVersion = 1L,
            revision = 3L,
        )
        val unrelatedDraft = PageDraft(
            title = "Other page",
            document = NoteDocument.fromPlainText("Unrelated"),
            baseVersion = 5L,
            revision = 1L,
        )
        val updated = PageDrafts.afterFlushed(
            drafts = mapOf(key to newerDraft, otherKey to unrelatedDraft),
            flushedVersions = mapOf(key to 2L),
        )
        assertEquals(2L, updated[key]?.baseVersion)
        assertEquals("Edited after offline save", updated[key]?.title)
        assertEquals("Post-offline body", updated[key]?.document?.toPlainText())
        assertEquals(5L, updated[otherKey]?.baseVersion)
    }

    @Test
    fun deeplyNestedDocumentFallsBackToPlainTextWithoutStackOverflow() {
        val deepJson = "[".repeat(10_000) + "]".repeat(10_000)
        val parsed = NoteDocument.parse(deepJson)
        assertEquals(deepJson, parsed.toPlainText())
    }

    @Test
    fun unknownBlockNoteInlineNodePreservesBlockVerbatim() {
        val raw = """
            {
              "format": "kynotes.blocknote.v1",
              "document": [
                {
                  "id": "p-mention",
                  "type": "paragraph",
                  "content": [
                    {"type": "text", "text": "Hi ", "styles": {}},
                    {"type": "mention", "props": {"user": "alice"}}
                  ]
                }
              ]
            }
        """.trimIndent()
        val parsed = NoteDocument.parse(raw)
        assertEquals(1, parsed.blocks.size)
        assertEquals(BlockType.UNSUPPORTED, parsed.blocks[0].type)
        val out = org.json.JSONObject(parsed.toWireJson())
            .getJSONArray("document")
            .getJSONObject(0)
        assertEquals("p-mention", out.getString("id"))
        assertEquals("mention", out.getJSONArray("content").getJSONObject(1).getString("type"))
        assertEquals("alice", out.getJSONArray("content").getJSONObject(1).getJSONObject("props").getString("user"))
    }

    @Test
    fun numberedListOrdinalsResetsAfterNonNumberedBlocks() {
        val blocks = listOf(
            NoteBlock(type = BlockType.HEADING, headingLevel = 1, spans = listOf(InlineSpan("Title"))),
            NoteBlock(type = BlockType.PARAGRAPH, spans = listOf(InlineSpan("Intro"))),
            NoteBlock(type = BlockType.NUMBERED_LIST_ITEM, spans = listOf(InlineSpan("First"))),
            NoteBlock(type = BlockType.NUMBERED_LIST_ITEM, spans = listOf(InlineSpan("Second"))),
            NoteBlock(type = BlockType.BULLET_LIST_ITEM, spans = listOf(InlineSpan("Aside"))),
            NoteBlock(type = BlockType.NUMBERED_LIST_ITEM, spans = listOf(InlineSpan("Restart 1"))),
            NoteBlock(type = BlockType.NUMBERED_LIST_ITEM, spans = listOf(InlineSpan("Restart 2"))),
            NoteBlock(type = BlockType.NUMBERED_LIST_ITEM, spans = listOf(InlineSpan("Restart 3"))),
        )
        assertEquals(
            listOf(0, 0, 1, 2, 0, 1, 2, 3),
            NoteDocument.numberedListOrdinals(blocks).toList(),
        )
    }

    @Test
    fun toPlainTextPreservesBlankLinesAndLeadingTrailingSpacing() {
        assertEquals("", NoteDocument.fromPlainText("").toPlainText())
        assertEquals("first\n\nsecond", NoteDocument.fromPlainText("first\n\nsecond").toPlainText())
        assertEquals("\nleading", NoteDocument.fromPlainText("\nleading").toPlainText())
        assertEquals("trailing\n", NoteDocument.fromPlainText("trailing\n").toPlainText())
        assertEquals("\n", NoteDocument.fromPlainText("\n").toPlainText())
        assertEquals("a\n\n\nb", NoteDocument.fromPlainText("a\n\n\nb").toPlainText())
    }
}
