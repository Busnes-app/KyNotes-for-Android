package org.kysecurity.notes.core

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.util.UUID

data class InlineStyles(
    val bold: Boolean = false,
    val italic: Boolean = false,
    val underline: Boolean = false,
    val strike: Boolean = false,
    val code: Boolean = false,
    val extraJson: String? = null,
) {
    val isEmpty: Boolean get() = !bold && !italic && !underline && !strike && !code && extraJson == null
}

data class InlineSpan(
    val text: String,
    val styles: InlineStyles = InlineStyles(),
    val linkHref: String? = null,
)

enum class BlockType(val wire: String) {
    PARAGRAPH("paragraph"),
    HEADING("heading"),
    BULLET_LIST_ITEM("bulletListItem"),
    NUMBERED_LIST_ITEM("numberedListItem"),
    CHECK_LIST_ITEM("checkListItem"),
    QUOTE("quote"),
    CODE_BLOCK("codeBlock"),
    DIVIDER("divider"),
    UNSUPPORTED("unsupported"),
}

data class DraftKey(
    val containerId: String,
    val pageId: String,
)

data class PageDraft(
    val title: String,
    val document: NoteDocument,
    val baseVersion: Long,
    val revision: Long = 0L,
)

/**
 * Pure-Kotlin state transitions for unsaved page drafts keyed by `(containerId, pageId)` so
 * drafts never cross notebook trust boundaries, base versions survive background refreshes,
 * and in-flight saves never clobber edits typed after pressing Save.
 */
object PageDrafts {
    fun edit(existing: PageDraft?, pageVersion: Long, title: String, document: NoteDocument): PageDraft =
        PageDraft(
            title = title,
            document = document,
            baseVersion = existing?.baseVersion ?: pageVersion,
            revision = (existing?.revision ?: 0L) + 1L,
        )

    fun pageForSave(page: NotePage, draft: PageDraft?): NotePage =
        if (draft == null) page
        else page.copy(
            title = draft.title,
            body = draft.document.toWireJson(),
            version = draft.baseVersion,
        )

    /**
     * What a save sends once it is its turn: the draft as it is by then, on the version it is based on by then.
     * Null if there's nothing left to send because an earlier save took this draft along.
     */
    fun inTurn(edited: NotePage, submitted: PageDraft?, now: PageDraft?): NotePage? =
        if (now == null && submitted != null) null else pageForSave(edited, now)

    fun afterSave(
        drafts: Map<DraftKey, PageDraft>,
        key: DraftKey,
        submitted: PageDraft?,
        savedVersion: Long?,
    ): Map<DraftKey, PageDraft> {
        val current = drafts[key] ?: return drafts
        if (submitted == null) {
            // Save was triggered on an unchanged page; keep any draft typed while in flight.
            return if (savedVersion != null && current.baseVersion < savedVersion) {
                drafts + (key to current.copy(baseVersion = savedVersion))
            } else {
                drafts
            }
        }
        if (current == submitted) {
            return drafts - key
        }
        if (savedVersion != null && current.baseVersion == submitted.baseVersion) {
            return drafts + (key to current.copy(baseVersion = savedVersion))
        }
        return drafts
    }

    fun afterDelete(drafts: Map<DraftKey, PageDraft>, key: DraftKey): Map<DraftKey, PageDraft> =
        drafts - key

    /**
     * Advances [PageDraft.baseVersion] for drafts whose earlier offline save just flushed on the
     * server, while keeping any edits typed after that offline save intact.
     */
    fun afterFlushed(
        drafts: Map<DraftKey, PageDraft>,
        flushedVersions: Map<DraftKey, Long>,
    ): Map<DraftKey, PageDraft> {
        if (drafts.isEmpty() || flushedVersions.isEmpty()) return drafts
        var changed = false
        val updated = LinkedHashMap<DraftKey, PageDraft>(drafts.size)
        for ((key, draft) in drafts) {
            val flushed = flushedVersions[key]
            if (flushed != null && draft.baseVersion < flushed) {
                updated[key] = draft.copy(baseVersion = flushed)
                changed = true
            } else {
                updated[key] = draft
            }
        }
        return if (changed) updated else drafts
    }

    /**
     * Merges [preserved] drafts (for example, restored from disk or reconstructed from a
     * permanently rejected offline edit) into [existing] drafts without ever overwriting a newer
     * in-memory draft already present for the same [DraftKey].
     */
    fun mergePreservingExisting(
        existing: Map<DraftKey, PageDraft>,
        preserved: Map<DraftKey, PageDraft>,
    ): Map<DraftKey, PageDraft> =
        if (preserved.isEmpty()) existing else preserved + existing

    data class SyncDraftReconciliation(
        val newlyPreserved: Map<DraftKey, PageDraft>,
        val mergedDrafts: Map<DraftKey, PageDraft>,
    )

    /**
     * Reconciles the up-to-date [liveDrafts] after a flush/sync finishes:
     * - Advances base versions for cleanly flushed edits via [afterFlushed].
     * - Reconstructs drafts from unrecovered [rejectedEdits] ONLY for keys absent from
     *   [liveDrafts] so an older rejected offline save never overwrites a newer unsaved draft.
     */
    fun reconcileAfterSync(
        liveDrafts: Map<DraftKey, PageDraft>,
        savedVersions: Map<DraftKey, Long>,
        rejectedEdits: List<RejectedEdit>,
    ): SyncDraftReconciliation {
        val advanced = afterFlushed(liveDrafts, savedVersions)
        val newlyPreserved = LinkedHashMap<DraftKey, PageDraft>()
        for (rejected in rejectedEdits) {
            if (rejected.recoveredPageId != null) continue
            val key = DraftKey(rejected.edit.containerId, rejected.edit.objectId)
            if (key in advanced) continue
            val payload = rejected.edit.payload as? ObjectPayload.Page ?: continue
            newlyPreserved[key] = PageDraft(
                title = payload.title,
                document = NoteDocument.parse(payload.body),
                baseVersion = rejected.edit.baseVersion,
            )
        }
        return SyncDraftReconciliation(
            newlyPreserved = newlyPreserved,
            mergedDrafts = mergePreservingExisting(advanced, newlyPreserved),
        )
    }
}

data class NoteBlock(
    val type: BlockType = BlockType.PARAGRAPH,
    val spans: List<InlineSpan> = emptyList(),
    val headingLevel: Int = 1,
    val checked: Boolean = false,
    val language: String = "",
    val children: List<NoteBlock> = emptyList(),
    val rawBlockJson: String? = null,
    val rawBlockType: String? = null,
    val blockId: String? = null,
    val extraPropsJson: String? = null,
    val extraFieldsJson: String? = null,
    /** Which text box of a canvas page a top-level block belongs to, by its place in the page's list of boxes. */
    val boxIndex: Int = 0,
) {
    val plainText: String get() = spans.joinToString("") { it.text }

    /**
     * Applies a plain-text edit to this block while preserving unaffected inline styles and
     * hyperlinks across mixed-format paragraphs (e.g., web-authored bold/link spans).
     */
    fun applyPlainTextEdit(newText: String): NoteBlock {
        val oldText = plainText
        if (newText == oldText) return this
        if (newText.isEmpty()) return copy(spans = emptyList())
        if (spans.isEmpty()) return copy(spans = listOf(InlineSpan(newText)))

        var prefix = 0
        val minLen = minOf(oldText.length, newText.length)
        while (prefix < minLen && oldText[prefix] == newText[prefix]) {
            prefix++
        }
        var suffix = 0
        val maxSuffix = minLen - prefix
        while (suffix < maxSuffix && oldText[oldText.length - 1 - suffix] == newText[newText.length - 1 - suffix]) {
            suffix++
        }
        val delStart = prefix
        val delEnd = oldText.length - suffix
        val inserted = newText.substring(prefix, newText.length - suffix)

        val out = mutableListOf<InlineSpan>()
        var cursor = 0
        var insertedEmitted = false

        fun appendSpan(text: String, styles: InlineStyles, linkHref: String?) {
            if (text.isEmpty()) return
            val last = out.lastOrNull()
            if (last != null && last.styles == styles && last.linkHref == linkHref) {
                out[out.lastIndex] = last.copy(text = last.text + text)
            } else {
                out.add(InlineSpan(text, styles, linkHref))
            }
        }

        for (span in spans) {
            val spanStart = cursor
            val spanEnd = cursor + span.text.length
            cursor = spanEnd

            if (spanEnd < delStart || (spanEnd == delStart && delStart < delEnd)) {
                appendSpan(span.text, span.styles, span.linkHref)
                continue
            }
            if (spanStart > delEnd || (spanStart == delEnd && insertedEmitted)) {
                appendSpan(span.text, span.styles, span.linkHref)
                continue
            }

            val beforeLen = (delStart - spanStart).coerceIn(0, span.text.length)
            val afterStart = (delEnd - spanStart).coerceIn(0, span.text.length)
            val before = span.text.substring(0, beforeLen)
            val after = span.text.substring(afterStart)

            appendSpan(before, span.styles, span.linkHref)
            if (!insertedEmitted && delStart in spanStart..spanEnd) {
                insertedEmitted = true
                if (inserted.isNotEmpty()) {
                    // Do not stretch a hyperlink into text appended directly after its end.
                    val atLinkEnd = span.linkHref != null && delStart == spanEnd && after.isEmpty()
                    val insStyles = if (atLinkEnd) InlineStyles() else span.styles
                    val insLink = if (atLinkEnd) null else span.linkHref
                    appendSpan(inserted, insStyles, insLink)
                }
            }
            appendSpan(after, span.styles, span.linkHref)
        }

        if (!insertedEmitted && inserted.isNotEmpty()) {
            val fallback = spans.last()
            val styles = if (fallback.linkHref != null) InlineStyles() else fallback.styles
            appendSpan(inserted, styles, null)
        }
        return copy(spans = out)
    }
}

/**
 * Rich-text document parser & serializer matching `kynotes-server/web/src/document.ts`.
 *
 * Writes `kynotes.blocknote.v1` JSON verbatim so the web client's BlockNote editor opens
 * Android-authored pages with full formatting. Reads `kynotes.blocknote.v1`, legacy
 * `kynotes.tiptap.v1`, `kynotes.canvas.v1`, and plain text.
 *
 * A canvas page is edited in place: only the blocks of a text box that was changed are written again. The box
 * keeps its ID, position and width, and all other boxes and every stroke stay as they were in [rawCanvasJson].
 */
data class NoteDocument(
    val blocks: List<NoteBlock>,
    val isCanvas: Boolean = false,
    val rawCanvasJson: String? = null,
    val isReadOnlyLegacy: Boolean = false,
    val rawLegacyJson: String? = null,
    /** The page has parts an edit here couldn't keep. */
    val isReadOnlyCanvas: Boolean = false,
    /** The page has drawings, which this app keeps but doesn't show. */
    val hasStrokes: Boolean = false,
) {
    val isReadOnly: Boolean get() = isReadOnlyCanvas || isReadOnlyLegacy

    fun toWireJson(): String {
        if (isCanvas && rawCanvasJson != null) return if (isReadOnlyCanvas) rawCanvasJson else editedCanvas(rawCanvasJson, blocks)
        if (isReadOnlyLegacy && rawLegacyJson != null) return rawLegacyJson
        val doc = JSONArray()
        val effective = blocks.ifEmpty { listOf(NoteBlock(BlockType.PARAGRAPH, emptyList())) }
        for (block in effective) {
            doc.put(serializeBlock(block))
        }
        return JSONObject()
            .put("format", FORMAT_BLOCKNOTE_V1)
            .put("document", doc)
            .toString()
    }

    fun toPlainText(): String {
        val lines = mutableListOf<String>()
        fun walk(list: List<NoteBlock>) {
            for (b in list) {
                if (b.type != BlockType.DIVIDER) {
                    val t = b.plainText
                    if (b.type != BlockType.UNSUPPORTED || t.isNotEmpty()) {
                        lines.add(t)
                    }
                }
                if (b.children.isNotEmpty()) walk(b.children)
            }
        }
        walk(blocks)
        return lines.joinToString("\n")
    }

    fun blockAt(path: List<Int>): NoteBlock? {
        if (path.isEmpty()) return null
        var list = blocks
        var current: NoteBlock? = null
        for (idx in path) {
            if (idx !in list.indices) return null
            current = list[idx]
            list = current.children
        }
        return current
    }

    fun updateAt(path: List<Int>, transform: (NoteBlock) -> NoteBlock): NoteDocument {
        if (path.isEmpty()) return this
        fun walk(list: List<NoteBlock>, depth: Int): List<NoteBlock> {
            val idx = path[depth]
            if (idx !in list.indices) return list
            val next = list.toMutableList()
            next[idx] = if (depth == path.lastIndex) {
                transform(list[idx])
            } else {
                list[idx].copy(children = walk(list[idx].children, depth + 1))
            }
            return next
        }
        return copy(blocks = walk(blocks, 0))
    }

    fun removeAt(path: List<Int>): NoteDocument {
        if (path.isEmpty()) return this
        fun walk(list: List<NoteBlock>, depth: Int): List<NoteBlock> {
            val idx = path[depth]
            if (idx !in list.indices) return list
            val next = list.toMutableList()
            if (depth == path.lastIndex) {
                val removed = next.removeAt(idx)
                // A text box never ends up without a block: the web editor refuses that.
                if (depth == 0 && next.none { it.boxIndex == removed.boxIndex }) next.add(idx, NoteBlock(boxIndex = removed.boxIndex))
            } else {
                next[idx] = list[idx].copy(children = walk(list[idx].children, depth + 1))
            }
            return next
        }
        return copy(blocks = walk(blocks, 0))
    }

    fun insertAfter(path: List<Int>, inserted: List<NoteBlock>): NoteDocument {
        if (inserted.isEmpty()) return this
        if (path.isEmpty()) return copy(blocks = blocks + inserted.map { it.copy(boxIndex = blocks.lastOrNull()?.boxIndex ?: 0) })
        fun walk(list: List<NoteBlock>, depth: Int): List<NoteBlock> {
            val idx = path[depth]
            if (idx !in list.indices) return list
            val next = list.toMutableList()
            if (depth == path.lastIndex) {
                next.addAll(idx + 1, if (depth == 0) inserted.map { it.copy(boxIndex = list[idx].boxIndex) } else inserted)
            } else {
                next[idx] = list[idx].copy(children = walk(list[idx].children, depth + 1))
            }
            return next
        }
        return copy(blocks = walk(blocks, 0))
    }

    fun totalBlockCount(): Int {
        fun count(list: List<NoteBlock>): Int = list.sumOf { 1 + count(it.children) }
        return count(blocks)
    }

    companion object {
        const val FORMAT_BLOCKNOTE_V1 = "kynotes.blocknote.v1"
        const val FORMAT_TIPTAP_V1 = "kynotes.tiptap.v1"
        const val FORMAT_CANVAS_V1 = "kynotes.canvas.v1"

        fun empty(): NoteDocument = NoteDocument(listOf(NoteBlock(BlockType.PARAGRAPH)))

        fun fromPlainText(text: String): NoteDocument {
            if (text.isEmpty()) return empty()
            val blocks = text.split('\n').map { line ->
                NoteBlock(
                    type = BlockType.PARAGRAPH,
                    spans = if (line.isEmpty()) emptyList() else listOf(InlineSpan(line)),
                )
            }
            return NoteDocument(blocks)
        }

        fun parse(body: String): NoteDocument {
            val trimmed = body.trim()
            if (trimmed.isEmpty()) return empty()
            if (!JsonDepthGuard.withinLimit(trimmed)) return fromPlainText(body)
            if (trimmed.startsWith("[")) {
                return try {
                    val arr = JSONArray(trimmed)
                    NoteDocument(parseBlockNoteArray(arr).ifEmpty { listOf(NoteBlock()) })
                } catch (_: JSONException) {
                    fromPlainText(body)
                }
            }
            if (!trimmed.startsWith("{")) return fromPlainText(body)
            val obj = try {
                JSONObject(trimmed)
            } catch (_: JSONException) {
                return fromPlainText(body)
            }
            return when (obj.optString("format")) {
                FORMAT_BLOCKNOTE_V1 -> {
                    val arr = obj.optJSONArray("document") ?: return empty()
                    NoteDocument(parseBlockNoteArray(arr).ifEmpty { listOf(NoteBlock()) })
                }
                FORMAT_CANVAS_V1 -> parseCanvas(obj, body)
                FORMAT_TIPTAP_V1 -> {
                    val doc = obj.optJSONObject("document")
                    val content = doc?.optJSONArray("content") ?: return empty()
                    parseTipTapDocument(content, body)
                }
                else -> {
                    if (obj.optString("type") == "doc") {
                        val content = obj.optJSONArray("content") ?: return empty()
                        parseTipTapDocument(content, body)
                    } else {
                        fromPlainText(body)
                    }
                }
            }
        }

        private val CANVAS_ITEM_ID = Regex("[A-Za-z0-9-]{1,64}")
        private const val MAX_CANVAS_BOXES = 500
        private const val MAX_CANVAS_COORD = 100_000.0
        private const val NEW_BOX_WIDTH = 640
        private const val NEW_BOX_GAP = 40.0

        /** The boxes in the order they are read: top to bottom, then left to right, as in the web app. */
        private fun parseCanvas(obj: JSONObject, body: String): NoteDocument {
            val rawBoxes = obj.opt("boxes")
            val boxes = rawBoxes as? JSONArray ?: JSONArray()
            var editable = (rawBoxes == null || rawBoxes is JSONArray) && boxes.length() <= MAX_CANVAS_BOXES
            val ids = HashSet<String>()
            val order = ArrayList<Triple<Double, Double, Int>>()
            for (i in 0 until boxes.length()) {
                val box = boxes.optJSONObject(i)
                val id = box?.opt("id") as? String
                val blocks = box?.opt("blocks")
                // The web app drops a box like this, so where an edit would end up isn't certain.
                if (id == null || !CANVAS_ITEM_ID.matches(id) || !ids.add(id)) editable = false
                if (blocks != null && (blocks !is JSONArray || (0 until blocks.length()).any { blocks.opt(it) !is JSONObject })) editable = false
                if (box != null) order.add(Triple(coordinate(box, "y"), coordinate(box, "x"), i))
            }
            order.sortWith(compareBy({ it.first }, { it.second }))
            return NoteDocument(
                blocks = order.flatMap { (_, _, i) -> boxBlocks(boxes.getJSONObject(i), i) }.ifEmpty { listOf(NoteBlock()) },
                isCanvas = true,
                rawCanvasJson = body,
                isReadOnlyCanvas = !editable,
                hasStrokes = (obj.optJSONArray("strokes")?.length() ?: 0) > 0,
            )
        }

        private fun coordinate(box: JSONObject, name: String): Double {
            val value = (box.opt(name) as? Number)?.toDouble() ?: 0.0
            return if (value.isFinite()) value.coerceIn(0.0, MAX_CANVAS_COORD) else 0.0
        }

        private fun boxBlocks(box: JSONObject, index: Int): List<NoteBlock> =
            parseBlockNoteArray(box.optJSONArray("blocks") ?: JSONArray()).ifEmpty { listOf(NoteBlock()) }.map { it.copy(boxIndex = index) }

        /** [raw] with the text of the boxes that changed. A block that didn't change is written exactly as it was. */
        private fun editedCanvas(raw: String, blocks: List<NoteBlock>): String {
            val page = JSONObject(raw)
            val boxes = page.optJSONArray("boxes") ?: JSONArray()
            var changed = false
            if (boxes.length() == 0) {
                if (blocks == listOf(NoteBlock())) return raw
                // A new page of the web app has no box yet.
                boxes.put(
                    JSONObject().put("id", UUID.nameUUIDFromBytes(raw.toByteArray()).toString()).put("x", 0).put("y", belowStrokes(page))
                        .put("width", NEW_BOX_WIDTH).put("blocks", serializeBlocks(blocks)),
                )
                page.put("boxes", boxes)
                changed = true
            } else {
                val byBox = blocks.groupBy { it.boxIndex }
                for (i in 0 until boxes.length()) {
                    val box = boxes.getJSONObject(i)
                    val before = boxBlocks(box, i)
                    val now = byBox[i] ?: listOf(NoteBlock(boxIndex = i))
                    if (now == before) continue
                    val originals = HashMap<NoteBlock, JSONObject>()
                    box.optJSONArray("blocks")?.let { list -> before.forEachIndexed { n, block -> list.optJSONObject(n)?.let { originals.putIfAbsent(block, it) } } }
                    box.put("blocks", serializeBlocks(now, originals))
                    changed = true
                }
            }
            return if (changed) page.toString() else raw
        }

        private fun belowStrokes(page: JSONObject): Double {
            val strokes = page.optJSONArray("strokes") ?: return 0.0
            var lowest = -NEW_BOX_GAP
            for (i in 0 until strokes.length()) {
                val points = strokes.optJSONObject(i)?.optJSONArray("points") ?: continue
                for (n in 1 until points.length() step 3) lowest = maxOf(lowest, points.optDouble(n, 0.0))
            }
            return (lowest + NEW_BOX_GAP).coerceIn(0.0, MAX_CANVAS_COORD)
        }

        private fun serializeBlocks(blocks: List<NoteBlock>, originals: Map<NoteBlock, JSONObject> = emptyMap()) =
            JSONArray().apply { blocks.forEach { put(originals[it] ?: serializeBlock(it)) } }

        private fun serializeBlock(block: NoteBlock): JSONObject {
            if (block.type == BlockType.UNSUPPORTED && block.rawBlockJson != null) {
                return JSONObject(block.rawBlockJson)
            }
            val obj = if (block.extraFieldsJson != null) JSONObject(block.extraFieldsJson) else JSONObject()
            if (!block.blockId.isNullOrBlank()) {
                obj.put("id", block.blockId)
            }
            obj.put("type", block.type.wire)
            val propsObj = if (block.extraPropsJson != null) JSONObject(block.extraPropsJson) else JSONObject()
            when (block.type) {
                BlockType.HEADING -> propsObj.put("level", block.headingLevel.coerceIn(1, 6))
                BlockType.CHECK_LIST_ITEM -> propsObj.put("checked", block.checked)
                BlockType.CODE_BLOCK -> propsObj.put("language", block.language)
                else -> Unit
            }
            if (propsObj.length() > 0) {
                obj.put("props", propsObj)
            }
            if (block.type != BlockType.DIVIDER) {
                if (block.type == BlockType.CODE_BLOCK) {
                    obj.put("content", block.plainText)
                } else if (block.spans.isEmpty()) {
                    obj.put("content", "")
                } else if (block.spans.size == 1 && block.spans[0].styles.isEmpty && block.spans[0].linkHref == null) {
                    obj.put("content", block.spans[0].text)
                } else {
                    val content = JSONArray()
                    for (span in block.spans) {
                        val stylesObj = if (span.styles.extraJson != null) JSONObject(span.styles.extraJson) else JSONObject()
                        if (span.styles.bold) stylesObj.put("bold", true)
                        if (span.styles.italic) stylesObj.put("italic", true)
                        if (span.styles.underline) stylesObj.put("underline", true)
                        if (span.styles.strike) stylesObj.put("strike", true)
                        if (span.styles.code) stylesObj.put("code", true)
                        val textNode = JSONObject()
                            .put("type", "text")
                            .put("text", span.text)
                            .put("styles", stylesObj)
                        if (!span.linkHref.isNullOrBlank()) {
                            content.put(
                                JSONObject()
                                    .put("type", "link")
                                    .put("href", span.linkHref)
                                    .put("content", JSONArray().put(textNode)),
                            )
                        } else {
                            content.put(textNode)
                        }
                    }
                    obj.put("content", content)
                }
            }
            if (block.children.isNotEmpty()) {
                val kids = JSONArray()
                for (child in block.children) kids.put(serializeBlock(child))
                obj.put("children", kids)
            }
            return obj
        }

        private fun parseBlockNoteArray(arr: JSONArray, depth: Int = 0): List<NoteBlock> {
            if (depth > JsonDepthGuard.DEFAULT_MAX_DEPTH) return emptyList()
            val out = mutableListOf<NoteBlock>()
            for (i in 0 until arr.length()) {
                val item = arr.optJSONObject(i) ?: continue
                val rawType = item.optString("type", "paragraph")
                val type = BlockType.entries.firstOrNull { it != BlockType.UNSUPPORTED && it.wire == rawType }
                if (type == null) {
                    out.add(
                        NoteBlock(
                            type = BlockType.UNSUPPORTED,
                            spans = parseBlockNoteContent(item.opt("content"), depth + 1),
                            rawBlockJson = item.toString(),
                            rawBlockType = rawType,
                        ),
                    )
                    continue
                }
                val blockId = item.optString("id", "").ifBlank { null }
                val props = item.optJSONObject("props")
                val extraProps = if (props != null) {
                    val modeledPropKey = when (type) {
                        BlockType.HEADING -> "level"
                        BlockType.CHECK_LIST_ITEM -> "checked"
                        BlockType.CODE_BLOCK -> "language"
                        else -> null
                    }
                    JSONObject().apply {
                        val keys = props.keys()
                        while (keys.hasNext()) {
                            val k = keys.next()
                            if (k != modeledPropKey) put(k, props.get(k))
                        }
                    }.takeIf { it.length() > 0 }?.toString()
                } else {
                    null
                }
                val extraFields = JSONObject().apply {
                    val keys = item.keys()
                    while (keys.hasNext()) {
                        val k = keys.next()
                        if (k != "id" && k != "type" && k != "props" && k != "content" && k != "children") {
                            put(k, item.get(k))
                        }
                    }
                }.takeIf { it.length() > 0 }?.toString()
                val inlineLossless = booleanArrayOf(true)
                val spans = parseBlockNoteContent(item.opt("content"), depth + 1, inlineLossless)
                if (!inlineLossless[0]) {
                    out.add(
                        NoteBlock(
                            type = BlockType.UNSUPPORTED,
                            spans = spans,
                            rawBlockJson = item.toString(),
                            rawBlockType = rawType,
                        ),
                    )
                    continue
                }
                val children = item.optJSONArray("children")?.let { parseBlockNoteArray(it, depth + 1) } ?: emptyList()
                out.add(
                    NoteBlock(
                        type = type,
                        spans = spans,
                        headingLevel = (props?.optInt("level", 1) ?: 1).coerceIn(1, 6),
                        checked = props?.optBoolean("checked", false) ?: false,
                        language = props?.optString("language", "") ?: "",
                        children = children,
                        blockId = blockId,
                        extraPropsJson = extraProps,
                        extraFieldsJson = extraFields,
                    ),
                )
            }
            return out
        }

        private fun parseBlockNoteContent(
            raw: Any?,
            depth: Int = 0,
            lossless: BooleanArray? = null,
        ): List<InlineSpan> {
            if (depth > JsonDepthGuard.DEFAULT_MAX_DEPTH) {
                lossless?.set(0, false)
                return emptyList()
            }
            return when (raw) {
                null, JSONObject.NULL -> emptyList()
                is String -> if (raw.isEmpty()) emptyList() else listOf(InlineSpan(raw))
                is JSONArray -> {
                    val out = mutableListOf<InlineSpan>()
                    for (i in 0 until raw.length()) {
                        val elem = raw.opt(i)
                        when (elem) {
                            is String -> if (elem.isNotEmpty()) out.add(InlineSpan(elem))
                            is JSONObject -> {
                                when (elem.optString("type")) {
                                    "text" -> {
                                        val text = elem.optString("text", "")
                                        val styles = parseStyles(elem.optJSONObject("styles"))
                                        out.add(InlineSpan(text, styles))
                                    }
                                    "link" -> {
                                        val href = elem.optString("href", "").ifBlank { null }
                                        val nested = parseBlockNoteContent(elem.opt("content"), depth + 1, lossless)
                                        nested.forEach { out.add(it.copy(linkHref = href)) }
                                    }
                                    else -> lossless?.set(0, false)
                                }
                            }
                            else -> lossless?.set(0, false)
                        }
                    }
                    out
                }
                else -> {
                    lossless?.set(0, false)
                    emptyList()
                }
            }
        }

        private fun parseStyles(obj: JSONObject?): InlineStyles {
            if (obj == null) return InlineStyles()
            val extra = JSONObject().apply {
                val keys = obj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    if (k != "bold" && k != "italic" && k != "underline" && k != "strike" && k != "code") {
                        put(k, obj.get(k))
                    }
                }
            }.takeIf { it.length() > 0 }?.toString()
            return InlineStyles(
                bold = obj.optBoolean("bold", false),
                italic = obj.optBoolean("italic", false),
                underline = obj.optBoolean("underline", false),
                strike = obj.optBoolean("strike", false),
                code = obj.optBoolean("code", false),
                extraJson = extra,
            )
        }

        private fun parseTipTapDocument(content: JSONArray, rawBody: String): NoteDocument {
            val lossless = booleanArrayOf(true)
            val blocks = parseTipTapArray(content, lossless).ifEmpty { listOf(NoteBlock()) }
            return if (lossless[0]) {
                NoteDocument(blocks)
            } else {
                NoteDocument(
                    blocks = blocks,
                    isReadOnlyLegacy = true,
                    rawLegacyJson = rawBody,
                )
            }
        }

        private fun hasUnmodeledKeys(obj: JSONObject?, allowed: Set<String> = emptySet()): Boolean {
            if (obj == null) return false
            val keys = obj.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                if (k !in allowed && !obj.isNull(k)) return true
            }
            return false
        }

        private fun parseTipTapArray(arr: JSONArray, lossless: BooleanArray, depth: Int = 0): List<NoteBlock> {
            if (depth > JsonDepthGuard.DEFAULT_MAX_DEPTH) {
                lossless[0] = false
                return emptyList()
            }
            val out = mutableListOf<NoteBlock>()
            for (i in 0 until arr.length()) {
                val node = arr.optJSONObject(i) ?: continue
                when (node.optString("type")) {
                    "paragraph" -> {
                        if (hasUnmodeledKeys(node.optJSONObject("attrs"))) lossless[0] = false
                        out.add(NoteBlock(BlockType.PARAGRAPH, parseTipTapInline(node.optJSONArray("content"), lossless, depth + 1)))
                    }
                    "heading" -> {
                        val attrs = node.optJSONObject("attrs")
                        if (hasUnmodeledKeys(attrs, setOf("level"))) lossless[0] = false
                        val rawLevel = attrs?.optInt("level", 1) ?: 1
                        if (rawLevel !in 1..3) lossless[0] = false
                        out.add(
                            NoteBlock(
                                BlockType.HEADING,
                                parseTipTapInline(node.optJSONArray("content"), lossless, depth + 1),
                                headingLevel = rawLevel.coerceIn(1, 3),
                            ),
                        )
                    }
                    "bulletList" -> {
                        if (hasUnmodeledKeys(node.optJSONObject("attrs"))) lossless[0] = false
                        parseTipTapList(node.optJSONArray("content"), BlockType.BULLET_LIST_ITEM, out, lossless, depth + 1)
                    }
                    "orderedList" -> {
                        if (hasUnmodeledKeys(node.optJSONObject("attrs"))) lossless[0] = false
                        parseTipTapList(node.optJSONArray("content"), BlockType.NUMBERED_LIST_ITEM, out, lossless, depth + 1)
                    }
                    "blockquote" -> {
                        if (hasUnmodeledKeys(node.optJSONObject("attrs"))) lossless[0] = false
                        val kids = node.optJSONArray("content")?.let { parseTipTapArray(it, lossless, depth + 1) } ?: emptyList()
                        out.add(NoteBlock(BlockType.QUOTE, children = kids))
                    }
                    "codeBlock" -> {
                        val attrs = node.optJSONObject("attrs")
                        if (hasUnmodeledKeys(attrs, setOf("language"))) lossless[0] = false
                        val lang = attrs?.optString("language", "") ?: ""
                        val text = parseTipTapInline(node.optJSONArray("content"), lossless, depth + 1).joinToString("") { it.text }
                        out.add(NoteBlock(BlockType.CODE_BLOCK, spans = listOf(InlineSpan(text)), language = lang))
                    }
                    "horizontalRule" -> {
                        if (hasUnmodeledKeys(node.optJSONObject("attrs"))) lossless[0] = false
                        out.add(NoteBlock(BlockType.DIVIDER))
                    }
                    else -> {
                        lossless[0] = false
                        val rawType = node.optString("type", "legacy")
                        val nested = node.optJSONArray("content")?.let { parseTipTapArray(it, lossless, depth + 1) }.orEmpty()
                        if (nested.isNotEmpty()) {
                            out.addAll(nested)
                        } else {
                            out.add(
                                NoteBlock(
                                    type = BlockType.UNSUPPORTED,
                                    rawBlockJson = node.toString(),
                                    rawBlockType = rawType,
                                ),
                            )
                        }
                    }
                }
            }
            return out
        }

        private fun parseTipTapList(
            items: JSONArray?,
            type: BlockType,
            out: MutableList<NoteBlock>,
            lossless: BooleanArray,
            depth: Int = 0,
        ) {
            if (items == null || depth > JsonDepthGuard.DEFAULT_MAX_DEPTH) return
            for (i in 0 until items.length()) {
                val item = items.optJSONObject(i) ?: continue
                if (item.optString("type") != "listItem") {
                    lossless[0] = false
                    continue
                }
                if (hasUnmodeledKeys(item.optJSONObject("attrs"))) lossless[0] = false
                val blocks = item.optJSONArray("content")?.let { parseTipTapArray(it, lossless, depth + 1) } ?: emptyList()
                val first = blocks.firstOrNull() ?: NoteBlock()
                out.add(first.copy(type = type, children = blocks.drop(1)))
            }
        }

        private fun parseTipTapInline(arr: JSONArray?, lossless: BooleanArray, depth: Int = 0): List<InlineSpan> {
            if (arr == null || depth > JsonDepthGuard.DEFAULT_MAX_DEPTH) return emptyList()
            val out = mutableListOf<InlineSpan>()
            for (i in 0 until arr.length()) {
                val node = arr.optJSONObject(i) ?: continue
                if (node.optString("type") == "hardBreak") {
                    if (hasUnmodeledKeys(node.optJSONObject("attrs"))) lossless[0] = false
                    out.add(InlineSpan("\n"))
                    continue
                }
                if (node.optString("type") != "text") {
                    lossless[0] = false
                    out.addAll(parseTipTapInline(node.optJSONArray("content"), lossless, depth + 1))
                    continue
                }
                val text = node.optString("text", "")
                var bold = false
                var italic = false
                var underline = false
                var strike = false
                var code = false
                var href: String? = null
                val marks = node.optJSONArray("marks")
                if (marks != null) {
                    for (m in 0 until marks.length()) {
                        val mark = marks.optJSONObject(m) ?: continue
                        val markAttrs = mark.optJSONObject("attrs")
                        when (mark.optString("type")) {
                            "bold" -> {
                                if (hasUnmodeledKeys(markAttrs)) lossless[0] = false
                                bold = true
                            }
                            "italic" -> {
                                if (hasUnmodeledKeys(markAttrs)) lossless[0] = false
                                italic = true
                            }
                            "underline" -> {
                                if (hasUnmodeledKeys(markAttrs)) lossless[0] = false
                                underline = true
                            }
                            "strike" -> {
                                if (hasUnmodeledKeys(markAttrs)) lossless[0] = false
                                strike = true
                            }
                            "code" -> {
                                if (hasUnmodeledKeys(markAttrs)) lossless[0] = false
                                code = true
                            }
                            "link" -> {
                                if (hasUnmodeledKeys(markAttrs, setOf("href"))) lossless[0] = false
                                href = markAttrs?.optString("href", "")?.ifBlank { null }
                            }
                            else -> lossless[0] = false
                        }
                    }
                }
                out.add(InlineSpan(text, InlineStyles(bold, italic, underline, strike, code), href))
            }
            return out
        }

        /**
         * Returns the 1-based list ordinal for each sibling block in [blocks], resetting to 1
         * whenever a non-[BlockType.NUMBERED_LIST_ITEM] block intervenes (0 for non-numbered items).
         */
        fun numberedListOrdinals(blocks: List<NoteBlock>): IntArray {
            val ordinals = IntArray(blocks.size)
            var run = 0
            for (i in blocks.indices) {
                if (i > 0 && blocks[i].boxIndex != blocks[i - 1].boxIndex) run = 0
                if (blocks[i].type == BlockType.NUMBERED_LIST_ITEM) {
                    run += 1
                    ordinals[i] = run
                } else {
                    run = 0
                }
            }
            return ordinals
        }
    }
}
