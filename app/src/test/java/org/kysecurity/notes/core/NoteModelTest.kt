package org.kysecurity.notes.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class NoteModelTest {
    private val obj1 = "obj_00000000000000000000000001"
    private val obj2 = "obj_00000000000000000000000002"
    private val obj3 = "obj_00000000000000000000000003"
    private val obj4 = "obj_00000000000000000000000004"

    @Test
    fun payloadCodecHandlesHostileAndValidInputs() {
        val valid = PayloadCodec.parse("""{"type":"page","title":"A","body":"B","section":"$obj1","order":"a1","level":2,"legacy":{"cmt_00000000000000000000000001":"${"a".repeat(64)}","bad":"x"}}""")
        val page = valid as ObjectPayload.Page
        assertEquals("A", page.title)
        assertEquals(obj1, page.section)
        assertEquals(2, page.level)
        assertEquals(1, page.legacy?.size)
        // No list and an unreadable one aren't the same: the second vouches for nothing.
        assertNull((PayloadCodec.parse("""{"type":"page","body":""}""") as ObjectPayload.Page).legacy)
        for (bad in listOf("{}", "null", "[]", "\"x\"", "7", """{"cmt_00000000000000000000000001":7}""")) {
            assertEquals(bad, emptyMap<String, String>(), (PayloadCodec.parse("""{"type":"page","body":"","legacy":$bad}""") as ObjectPayload.Page).legacy)
        }

        // Out-of-range level and bad section ID are dropped without throwing.
        val hostile = PayloadCodec.parse("""{"type":"page","title":"X","body":"Y","section":"not-an-id","order":"a0","level":9}""") as ObjectPayload.Page
        assertNull(hostile.section)
        assertNull(hostile.order)
        assertNull(hostile.level)
        assertNull(PayloadCodec.parse("not json"))
    }

    @Test
    fun normalizesSubpageLevelsAndCollapse() {
        val pages = listOf(
            NotePage(obj1, "Parent", "", null, "a", 2, 1, "", null), // clamped to 0
            NotePage(obj2, "Child", "", null, "b", 2, 1, "", null),  // clamped to 1
            NotePage(obj3, "Grandchild", "", null, "c", 2, 1, "", null), // stays 2
            NotePage(obj4, "Sibling", "", null, "d", 0, 1, "", null),
        )
        val norm = NotebookHierarchy.normalizeLevels(pages)
        assertEquals(listOf(0, 1, 2, 0), norm.map { it.level })

        val collapsed = NotebookHierarchy.visiblePages(norm, setOf(obj1))
        assertEquals(listOf(obj1, obj4), collapsed.map { it.id })
    }

    @Test
    fun breaksGroupCyclesAndGroupsConflicts() {
        val g1 = SectionGroup(obj1, "G1", "blue", "a", obj2, 1)
        val g2 = SectionGroup(obj2, "G2", "blue", "b", obj1, 1)
        val byId = mapOf(obj1 to g1, obj2 to g2)
        assertNull(NotebookHierarchy.resolveGroupParent(obj1, byId))
        assertNull(NotebookHierarchy.resolveGroupParent(obj2, byId))

        val grouped = NotebookHierarchy.groupConflicts(
            serverTitle = "Same",
            serverBody = "ServerBody",
            rejected = listOf(
                NotebookHierarchy.RejectedConflict("c1", "2026-01-01T00:00:01Z", ObjectPayload.Page("Same", "ServerBody", null, null, 0, null)),
                NotebookHierarchy.RejectedConflict("c2", "2026-01-01T00:00:02Z", ObjectPayload.Page("Same", "Mine", null, null, 0, null)),
                NotebookHierarchy.RejectedConflict("c3", "2026-01-01T00:00:03Z", ObjectPayload.Page("Same", "Mine", null, null, 0, null)),
            ),
        )
        assertEquals(listOf("c1"), grouped.resolveOnlyIds)
        assertEquals(1, grouped.copies.size)
        assertEquals(listOf("c2", "c3"), grouped.copies[0].conflictIds)
    }

    @Test
    fun localSearchFindsMatchesAcrossNotebooks() {
        val doc = NoteDocument(listOf(NoteBlock(BlockType.PARAGRAPH, listOf(InlineSpan("Shinkansen tickets booked")))))
        val snap = NotebookSnapshot(
            notebook = NotebookSummary("cnt_00000000000000000000000001", "workbook", "Travel", 1, 1, 1, 1, true),
            groups = emptyList(),
            sections = listOf(Section(obj1, "Japan", "blue", "a", null, 1)),
            pages = listOf(NotePage(obj2, "Kyoto Itinerary", doc.toWireJson(), obj1, "a", 0, 1, "", null)),
        )
        val hits = LocalSearch.search(listOf(snap), "shinkansen kyoto")
        assertEquals(1, hits.size)
        assertEquals("Kyoto Itinerary", hits[0].pageTitle)
        assertEquals("Japan", hits[0].sectionTitle)
        assertTrue(hits[0].snippet.contains("Shinkansen"))
        assertTrue(LocalSearch.search(listOf(snap), "missing-term").isEmpty())
    }

    @Test
    fun localSearchHandlesExpandingUnicodeLowercaseWithoutCrashing() {
        val expandingBody = "\u0130".repeat(40) + "x"
        val doc = NoteDocument(listOf(NoteBlock(BlockType.PARAGRAPH, listOf(InlineSpan(expandingBody)))))
        val snap = NotebookSnapshot(
            notebook = NotebookSummary("cnt_00000000000000000000000001", "workbook", "Unicode", 1, 1, 1, 1, true),
            groups = emptyList(),
            sections = emptyList(),
            pages = listOf(NotePage(obj1, "Turkish Dotted I", doc.toWireJson(), null, "a", 0, 1, "", null)),
        )
        val hits = LocalSearch.search(listOf(snap), "x")
        assertEquals(1, hits.size)
        assertTrue(hits[0].snippet.contains("x"))
    }

    @Test
    fun payloadCodecRejectsDeeplyNestedJsonWithoutStackOverflow() {
        val deepOuter = """{"type":"page","title":"Boom","extra":""" + "[".repeat(10_000) + "]".repeat(10_000) + "}"
        assertNull(PayloadCodec.parse(deepOuter))

        // Lenient org.json constructs (single quotes, comments, unquoted keys) must also be
        // rejected before org.json runs so they cannot disguise deep nesting.
        val singleQuoteBypass = """{"a":'"',"b":""" + "[".repeat(10_000) + "]".repeat(10_000) + ""","c":'"'}"""
        assertNull(PayloadCodec.parse(singleQuoteBypass))
        val lineCommentBypass = "// \"\n" + """{"type":"page","x":""" + "[".repeat(10_000) + "]".repeat(10_000) + "}"
        assertNull(PayloadCodec.parse(lineCommentBypass))
        val blockCommentBypass = "/* \" */" + """{"type":"page","x":""" + "[".repeat(10_000) + "]".repeat(10_000) + "}"
        assertNull(PayloadCodec.parse(blockCommentBypass))
        val hashCommentBypass = "# \"\n" + """{"type":"page","x":""" + "[".repeat(10_000) + "]".repeat(10_000) + "}"
        assertNull(PayloadCodec.parse(hashCommentBypass))
        assertNull(PayloadCodec.parse("""{unquoted: "value"}"""))

        // Brackets inside a strict RFC 8259 string literal must not falsely trip the nesting guard.
        val stringWithBrackets = """{"type":"page","title":"Ok","body":"${"[".repeat(200)}"}"""
        val parsed = PayloadCodec.parse(stringWithBrackets) as? ObjectPayload.Page
        assertEquals("Ok", parsed?.title)
        assertEquals("[".repeat(200), parsed?.body)
    }

    @Test
    fun groupConflictsPreservesDistinctLegacyReferences() {
        val serverLegacy = mapOf("att_1" to "a".repeat(64))
        val otherLegacyA = mapOf("att_1" to "a".repeat(64), "cmt_2" to "b".repeat(64))
        val otherLegacyB = mapOf("att_1" to "a".repeat(64), "cmt_3" to "c".repeat(64))
        val grouped = NotebookHierarchy.groupConflicts(
            serverTitle = "Same",
            serverBody = "SameBody",
            serverLegacy = serverLegacy,
            rejected = listOf(
                NotebookHierarchy.RejectedConflict(
                    "c-match",
                    "2026-01-01T00:00:01Z",
                    ObjectPayload.Page("Same", "SameBody", null, null, 0, serverLegacy),
                ),
                NotebookHierarchy.RejectedConflict(
                    "c-ref-a",
                    "2026-01-01T00:00:02Z",
                    ObjectPayload.Page("Same", "SameBody", null, null, 0, otherLegacyA),
                ),
                NotebookHierarchy.RejectedConflict(
                    "c-ref-b",
                    "2026-01-01T00:00:03Z",
                    ObjectPayload.Page("Same", "SameBody", null, null, 0, otherLegacyB),
                ),
            ),
        )
        assertEquals(listOf("c-match"), grouped.resolveOnlyIds)
        assertEquals(2, grouped.copies.size)
        assertEquals(otherLegacyA, grouped.copies[0].payload.legacy)
        assertEquals(otherLegacyB, grouped.copies[1].payload.legacy)
    }
}
