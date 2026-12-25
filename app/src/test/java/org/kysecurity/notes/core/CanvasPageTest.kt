package org.kysecurity.notes.core

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Every page of the web app is a canvas: text boxes with a place, and drawings. An edit here changes only the text. */
class CanvasPageTest {
    private val strokes = """[{"id":"s1","tool":"pen","color":"ink","size":4.5,"points":[1.25,700,0.5,3,900.5,0.75],"later":"kept"}]"""
    private val low = """{"id":"low","x":10.5,"y":400,"width":320,"tint":"kept","blocks":[
        {"id":"l1","type":"heading","props":{"level":5,"textColor":"red"},"content":[{"type":"text","text":"Lower","styles":{"bold":true}}],"children":[]},
        {"id":"l2","type":"table","content":{"type":"tableContent","rows":[]},"children":[]},
        {"id":"l3","type":"paragraph","props":{"textColor":"default"},"content":[{"type":"link","href":"https://krotri.com","content":[{"type":"text","text":"site","styles":{}}]}],"children":[]}]}"""
    private val top = """{"id":"top","x":0,"y":20,"width":640,"blocks":[{"id":"t1","type":"paragraph","props":{},"content":[{"type":"text","text":"Upper","styles":{}}],"children":[]}]}"""
    private val raw = """{"format":"kynotes.canvas.v1","boxes":[$low,$top],"strokes":$strokes,"later":{"kept":true}}"""

    private fun page(doc: NoteDocument) = JSONObject(doc.toWireJson())
    private fun box(page: JSONObject, i: Int) = page.getJSONArray("boxes").getJSONObject(i)
    private fun assertSame(expected: Any, actual: Any) = assertTrue("expected $expected\nbut was $actual", similar(expected, actual))
    private fun names(obj: JSONObject) = obj.keys().asSequence().toSet()
    private fun similar(a: Any?, b: Any?): Boolean = when {
        a is JSONObject && b is JSONObject -> names(a) == names(b) && names(a).all { similar(a.get(it), b.get(it)) }
        a is JSONArray && b is JSONArray -> a.length() == b.length() && (0 until a.length()).all { similar(a.get(it), b.get(it)) }
        a is Number && b is Number -> a.toDouble() == b.toDouble()
        else -> a == b
    }

    @Test
    fun boxesReadFromTopToBottomAndAnUntouchedPageStaysAsItWas() {
        val doc = NoteDocument.parse(raw)
        assertFalse(doc.isReadOnly)
        assertTrue(doc.hasStrokes)
        assertEquals("Upper", doc.blocks.first().plainText)
        assertEquals(raw, doc.toWireJson())
        val undone = doc.updateAt(listOf(0)) { it.applyPlainTextEdit("Other") }.updateAt(listOf(0)) { it.applyPlainTextEdit("Upper") }
        assertEquals(raw, undone.toWireJson())
    }

    @Test
    fun anEditChangesOnlyItsBlock() {
        val before = JSONObject(raw)
        val after = page(NoteDocument.parse(raw).updateAt(listOf(1)) { it.applyPlainTextEdit("Lower down") })
        assertSame(before.getJSONArray("strokes"), after.getJSONArray("strokes"))
        assertSame(before.getJSONObject("later"), after.getJSONObject("later"))
        assertSame(box(before, 1), box(after, 1))

        val was = box(before, 0)
        val now = box(after, 0)
        for (name in listOf("id", "x", "y", "width", "tint")) assertSame(was.get(name), now.get(name))
        val heading = now.getJSONArray("blocks").getJSONObject(0)
        assertEquals("l1", heading.getString("id"))
        assertEquals(5, heading.getJSONObject("props").getInt("level"))
        assertEquals("red", heading.getJSONObject("props").getString("textColor"))
        val text = heading.getJSONArray("content").getJSONObject(0)
        assertEquals("Lower down", text.getString("text"))
        assertTrue(text.getJSONObject("styles").getBoolean("bold"))
        for (n in 1..2) assertSame(was.getJSONArray("blocks").get(n), now.getJSONArray("blocks").get(n))
    }

    @Test
    fun newAndRemovedBlocksStayInTheirBox() {
        val doc = NoteDocument.parse(raw)
        val added = page(doc.insertAfter(listOf(0), listOf(NoteBlock(spans = listOf(InlineSpan("Second"))))))
        assertEquals(2, box(added, 1).getJSONArray("blocks").length())
        assertSame(box(JSONObject(raw), 0), box(added, 0))

        // The last block of a box leaves an empty line, not a box without text.
        val emptied = page(doc.removeAt(listOf(0)))
        assertEquals("", box(emptied, 1).getJSONArray("blocks").getJSONObject(0).getString("content"))
        assertEquals("top", box(emptied, 1).getString("id"))
        assertSame(box(JSONObject(raw), 0), box(emptied, 0))
    }

    @Test
    fun aSavedEditCanBeEditedAgain() {
        val once = NoteDocument.parse(raw).updateAt(listOf(0)) { it.applyPlainTextEdit("One") }
        val twice = NoteDocument.parse(once.toWireJson()).updateAt(listOf(0)) { it.applyPlainTextEdit("Two") }
        assertEquals("Two", NoteDocument.parse(twice.toWireJson()).blocks.first().plainText)
        assertSame(JSONObject(raw).getJSONArray("strokes"), page(twice).getJSONArray("strokes"))
    }

    @Test
    fun aNewPageOfTheWebAppGetsItsFirstBox() {
        val empty = """{"format":"kynotes.canvas.v1","boxes":[],"strokes":[]}"""
        assertEquals(empty, NoteDocument.parse(empty).toWireJson())
        val doc = NoteDocument.parse(empty).updateAt(listOf(0)) { it.applyPlainTextEdit("Hello") }
        val box = box(page(doc), 0)
        assertTrue(Regex("[A-Za-z0-9-]{1,64}").matches(box.getString("id")))
        assertEquals("Hello", box.getJSONArray("blocks").getJSONObject(0).getString("content"))
        assertEquals(0.0, box.getDouble("y"), 0.0)
        assertEquals("The same edit is written the same way", doc.toWireJson(), doc.toWireJson())

        val drawn = NoteDocument.parse("""{"format":"kynotes.canvas.v1","boxes":[],"strokes":$strokes}""")
        val below = page(drawn.updateAt(listOf(0)) { it.applyPlainTextEdit("Caption") })
        assertTrue("Text starts below the drawing", box(below, 0).getDouble("y") > 900.5)
        assertSame(JSONArray(strokes), below.getJSONArray("strokes"))
    }

    @Test
    fun removingABlockLeavesTheDocumentWithTheOthersInTheirBoxes() {
        val doc = NoteDocument.parse(raw)
        // First the only block of the upper box, then one of three in the lower box.
        val emptied = doc.removeAt(listOf(0))
        assertEquals(doc.blocks.map { it.boxIndex }, emptied.blocks.map { it.boxIndex })
        assertEquals("", emptied.blocks.first().plainText)
        val shorter = doc.removeAt(listOf(1))
        assertEquals(doc.blocks.filterIndexed { i, _ -> i != 1 }, shorter.blocks)
    }

    @Test
    fun boxesAtTheSameHeightReadFromLeftToRight() {
        fun box(id: String, x: Int, y: Int) = """{"id":"$id","x":$x,"y":$y,"blocks":[{"type":"paragraph","content":"$id"}]}"""
        val doc = NoteDocument.parse("""{"format":"kynotes.canvas.v1","boxes":[${box("right", 300, 50)},${box("low", 0, 90)},${box("left", 20, 50)}],"strokes":[]}""")
        assertEquals(listOf("left", "right", "low"), doc.blocks.map { it.plainText })
    }

    @Test
    fun aPageWithMoreBoxesThanTheWebAppKeepsIsReadOnly() {
        fun page(count: Int) = """{"format":"kynotes.canvas.v1","boxes":[${(1..count).joinToString(",") { """{"id":"b$it","blocks":[]}""" }}],"strokes":[]}"""
        assertFalse(NoteDocument.parse(page(500)).isReadOnly)
        assertTrue(NoteDocument.parse(page(501)).isReadOnly)
    }

    @Test
    fun aPageThatCantBeKeptWholeIsReadOnly() {
        val block = """{"type":"paragraph","content":"x"}"""
        for (boxes in listOf(
            """[{"id":"not valid!","blocks":[$block]}]""",
            """[{"id":"a","blocks":[$block]},{"id":"a","blocks":[$block]}]""",
            """[{"id":"a","blocks":["text"]}]""",
            """[{"id":"a","blocks":{}}]""",
            """["a"]""",
            """{}""",
        )) {
            val body = """{"format":"kynotes.canvas.v1","boxes":$boxes,"strokes":[]}"""
            val doc = NoteDocument.parse(body)
            assertTrue(boxes, doc.isReadOnly)
            assertEquals(body, doc.updateAt(listOf(0)) { it.applyPlainTextEdit("Changed") }.toWireJson())
        }
    }

    @Test
    fun numberedListsStartAgainInTheNextBox() {
        fun item(box: Int) = NoteBlock(BlockType.NUMBERED_LIST_ITEM, boxIndex = box)
        assertEquals(listOf(1, 2, 1), NoteDocument.numberedListOrdinals(listOf(item(0), item(0), item(1))).toList())
    }
}
