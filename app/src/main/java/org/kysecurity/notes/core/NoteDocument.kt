package org.kysecurity.notes.core

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

data class InlineStyles(
    val bold: Boolean = false,
    val italic: Boolean = false,
    val underline: Boolean = false,
    val strike: Boolean = false,
    val code: Boolean = false,
) {
    val isEmpty: Boolean get() = !bold && !italic && !underline && !strike && !code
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
}

data class NoteBlock(
    val type: BlockType = BlockType.PARAGRAPH,
    val spans: List<InlineSpan> = emptyList(),
    val headingLevel: Int = 1,
    val checked: Boolean = false,
    val language: String = "",
    val children: List<NoteBlock> = emptyList(),
) {
    val plainText: String get() = spans.joinToString("") { it.text }
}

/**
 * Rich-text document parser & serializer matching `kynotes-server/web/src/document.ts`.
 *
 * Writes `kynotes.blocknote.v1` JSON verbatim so the web client's BlockNote editor opens
 * Android-authored pages with full formatting. Reads `kynotes.blocknote.v1`, legacy
 * `kynotes.tiptap.v1`, `kynotes.canvas.v1` (preserving raw JSON when unmodified), and plain text.
 */
data class NoteDocument(
    val blocks: List<NoteBlock>,
    val isCanvas: Boolean = false,
    val rawCanvasJson: String? = null,
) {
    fun toWireJson(): String {
        if (isCanvas && rawCanvasJson != null) return rawCanvasJson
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
        val sb = StringBuilder()
        fun walk(list: List<NoteBlock>) {
            for (b in list) {
                val t = b.plainText
                if (t.isNotEmpty()) {
                    if (sb.isNotEmpty()) sb.append('\n')
                    sb.append(t)
                }
                if (b.children.isNotEmpty()) walk(b.children)
            }
        }
        walk(blocks)
        return sb.toString()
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
                FORMAT_CANVAS_V1 -> {
                    val boxes = obj.optJSONArray("boxes") ?: JSONArray()
                    val blocks = mutableListOf<NoteBlock>()
                    for (i in 0 until boxes.length()) {
                        val box = boxes.optJSONObject(i) ?: continue
                        val boxBlocks = box.optJSONArray("blocks") ?: continue
                        blocks.addAll(parseBlockNoteArray(boxBlocks))
                    }
                    NoteDocument(
                        blocks = blocks.ifEmpty { listOf(NoteBlock()) },
                        isCanvas = true,
                        rawCanvasJson = body,
                    )
                }
                FORMAT_TIPTAP_V1 -> {
                    val doc = obj.optJSONObject("document")
                    val content = doc?.optJSONArray("content") ?: return empty()
                    NoteDocument(parseTipTapArray(content).ifEmpty { listOf(NoteBlock()) })
                }
                else -> {
                    if (obj.optString("type") == "doc") {
                        val content = obj.optJSONArray("content") ?: return empty()
                        NoteDocument(parseTipTapArray(content).ifEmpty { listOf(NoteBlock()) })
                    } else {
                        fromPlainText(body)
                    }
                }
            }
        }

        private fun serializeBlock(block: NoteBlock): JSONObject {
            val obj = JSONObject().put("type", block.type.wire)
            when (block.type) {
                BlockType.HEADING -> obj.put("props", JSONObject().put("level", block.headingLevel.coerceIn(1, 3)))
                BlockType.CHECK_LIST_ITEM -> obj.put("props", JSONObject().put("checked", block.checked))
                BlockType.CODE_BLOCK -> obj.put("props", JSONObject().put("language", block.language))
                else -> Unit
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
                        val stylesObj = JSONObject()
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

        private fun parseBlockNoteArray(arr: JSONArray): List<NoteBlock> {
            val out = mutableListOf<NoteBlock>()
            for (i in 0 until arr.length()) {
                val item = arr.optJSONObject(i) ?: continue
                val rawType = item.optString("type", "paragraph")
                val type = BlockType.entries.firstOrNull { it.wire == rawType } ?: BlockType.PARAGRAPH
                val props = item.optJSONObject("props")
                val spans = parseBlockNoteContent(item.opt("content"))
                val children = item.optJSONArray("children")?.let { parseBlockNoteArray(it) } ?: emptyList()
                out.add(
                    NoteBlock(
                        type = type,
                        spans = spans,
                        headingLevel = (props?.optInt("level", 1) ?: 1).coerceIn(1, 3),
                        checked = props?.optBoolean("checked", false) ?: false,
                        language = props?.optString("language", "") ?: "",
                        children = children,
                    ),
                )
            }
            return out
        }

        private fun parseBlockNoteContent(raw: Any?): List<InlineSpan> = when (raw) {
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
                                    val nested = parseBlockNoteContent(elem.opt("content"))
                                    nested.forEach { out.add(it.copy(linkHref = href)) }
                                }
                            }
                        }
                    }
                }
                out
            }
            else -> emptyList()
        }

        private fun parseStyles(obj: JSONObject?): InlineStyles {
            if (obj == null) return InlineStyles()
            return InlineStyles(
                bold = obj.optBoolean("bold", false),
                italic = obj.optBoolean("italic", false),
                underline = obj.optBoolean("underline", false),
                strike = obj.optBoolean("strike", false),
                code = obj.optBoolean("code", false),
            )
        }

        private fun parseTipTapArray(arr: JSONArray): List<NoteBlock> {
            val out = mutableListOf<NoteBlock>()
            for (i in 0 until arr.length()) {
                val node = arr.optJSONObject(i) ?: continue
                when (node.optString("type")) {
                    "paragraph" -> out.add(NoteBlock(BlockType.PARAGRAPH, parseTipTapInline(node.optJSONArray("content"))))
                    "heading" -> out.add(
                        NoteBlock(
                            BlockType.HEADING,
                            parseTipTapInline(node.optJSONArray("content")),
                            headingLevel = (node.optJSONObject("attrs")?.optInt("level", 1) ?: 1).coerceIn(1, 3),
                        ),
                    )
                    "bulletList" -> parseTipTapList(node.optJSONArray("content"), BlockType.BULLET_LIST_ITEM, out)
                    "orderedList" -> parseTipTapList(node.optJSONArray("content"), BlockType.NUMBERED_LIST_ITEM, out)
                    "blockquote" -> {
                        val kids = node.optJSONArray("content")?.let { parseTipTapArray(it) } ?: emptyList()
                        out.add(NoteBlock(BlockType.QUOTE, children = kids))
                    }
                    "codeBlock" -> {
                        val lang = node.optJSONObject("attrs")?.optString("language", "") ?: ""
                        val text = parseTipTapInline(node.optJSONArray("content")).joinToString("") { it.text }
                        out.add(NoteBlock(BlockType.CODE_BLOCK, spans = listOf(InlineSpan(text)), language = lang))
                    }
                    "horizontalRule" -> out.add(NoteBlock(BlockType.DIVIDER))
                    else -> node.optJSONArray("content")?.let { out.addAll(parseTipTapArray(it)) }
                }
            }
            return out
        }

        private fun parseTipTapList(items: JSONArray?, type: BlockType, out: MutableList<NoteBlock>) {
            if (items == null) return
            for (i in 0 until items.length()) {
                val item = items.optJSONObject(i) ?: continue
                if (item.optString("type") != "listItem") continue
                val blocks = item.optJSONArray("content")?.let { parseTipTapArray(it) } ?: emptyList()
                val first = blocks.firstOrNull() ?: NoteBlock()
                out.add(first.copy(type = type, children = blocks.drop(1)))
            }
        }

        private fun parseTipTapInline(arr: JSONArray?): List<InlineSpan> {
            if (arr == null) return emptyList()
            val out = mutableListOf<InlineSpan>()
            for (i in 0 until arr.length()) {
                val node = arr.optJSONObject(i) ?: continue
                if (node.optString("type") == "hardBreak") {
                    out.add(InlineSpan("\n"))
                    continue
                }
                if (node.optString("type") != "text") {
                    out.addAll(parseTipTapInline(node.optJSONArray("content")))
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
                        when (mark.optString("type")) {
                            "bold" -> bold = true
                            "italic" -> italic = true
                            "underline" -> underline = true
                            "strike" -> strike = true
                            "code" -> code = true
                            "link" -> href = mark.optJSONObject("attrs")?.optString("href", "")?.ifBlank { null }
                        }
                    }
                }
                out.add(InlineSpan(text, InlineStyles(bold, italic, underline, strike, code), href))
            }
            return out
        }
    }
}
