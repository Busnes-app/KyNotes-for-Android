package org.kysecurity.notes.core

import org.json.JSONException
import org.json.JSONObject

/**
 * OneNote hierarchy model matching `kynotes-server/web/src/pages.ts` and
 * `internal/notecrypto/notecrypto.go`: Notebook -> SectionGroup -> Section (+ Quick Notes) -> Page.
 */
object NoteColors {
    val VALID = listOf("orange", "blue", "green", "purple", "red", "teal", "yellow", "gray")
    const val DEFAULT = "blue"
}

data class NotebookSummary(
    val id: String,
    val kind: String,
    val name: String,
    val keyGeneration: Long,
    val sharedGeneration: Long,
    val metaVersion: Long,
    val changeSeq: Long,
    val migratedV2: Boolean,
)

data class SectionGroup(
    val id: String,
    val title: String,
    val color: String,
    val order: String?,
    val group: String?,
    val version: Long,
)

data class Section(
    val id: String,
    val title: String,
    val color: String,
    val order: String?,
    val group: String?,
    val version: Long,
)

data class NotePage(
    val id: String,
    val title: String,
    val body: String,
    val section: String?,
    val order: String?,
    val level: Int,
    val version: Long,
    val savedAt: String,
    val legacy: Map<String, String>?,
) {
    fun document(): NoteDocument = NoteDocument.parse(body)
}

data class NotebookSnapshot(
    val notebook: NotebookSummary,
    val groups: List<SectionGroup>,
    val sections: List<Section>,
    val pages: List<NotePage>,
    val unreadableCount: Int = 0,
)

sealed interface ObjectPayload {
    data class Page(
        val title: String,
        val body: String,
        val section: String?,
        val order: String?,
        val level: Int?,
        val legacy: Map<String, String>?,
    ) : ObjectPayload

    data class SectionItem(
        val title: String,
        val color: String,
        val order: String?,
        val group: String?,
    ) : ObjectPayload

    data class GroupItem(
        val title: String,
        val color: String,
        val order: String?,
        val group: String?,
    ) : ObjectPayload
}

object JsonDepthGuard {
    const val DEFAULT_MAX_DEPTH = 64

    /**
     * Linear-time, constant-stack preflight check ensuring [json] does not exceed [maxDepth]
     * nested `{` / `[` levels before handing untrusted decrypted text to `org.json`.
     */
    fun withinLimit(json: String, maxDepth: Int = DEFAULT_MAX_DEPTH): Boolean {
        var depth = 0
        var inString = false
        var escaped = false
        for (i in 0 until json.length) {
            val c = json[i]
            if (inString) {
                if (escaped) {
                    escaped = false
                } else if (c == '\\') {
                    escaped = true
                } else if (c == '"') {
                    inString = false
                }
            } else {
                when (c) {
                    '"' -> inString = true
                    '{', '[' -> {
                        depth++
                        if (depth > maxDepth) return false
                    }
                    '}', ']' -> if (depth > 0) depth--
                }
            }
        }
        return true
    }
}

object PayloadCodec {
    private val CHILD_ID = Regex("""^(cmt_[0-9a-hjkmnp-tv-z]{26}|att_[0-9a-hjkmnp-tv-z]{26}(/meta)?)$""")
    private val DIGEST_HEX = Regex("""^[0-9a-f]{64}$""")

    /** Untrusted decrypted JSON narrowed field by field; malformed fields are dropped, never thrown. */
    fun parse(plaintext: String): ObjectPayload? {
        if (!JsonDepthGuard.withinLimit(plaintext)) return null
        val obj = try {
            JSONObject(plaintext)
        } catch (_: JSONException) {
            return null
        }
        return when (obj.optString("type")) {
            "section" -> ObjectPayload.SectionItem(
                title = obj.optString("title", "").ifBlank { "Untitled section" },
                color = obj.optString("color", "").takeIf { it in NoteColors.VALID } ?: NoteColors.DEFAULT,
                order = obj.optString("order", "").takeIf { OrderKey.isValid(it) },
                group = obj.optString("group", "").takeIf { Ids.isValid("obj", it) },
            )
            "group" -> ObjectPayload.GroupItem(
                title = obj.optString("title", "").ifBlank { "Untitled group" },
                color = obj.optString("color", "").takeIf { it in NoteColors.VALID } ?: NoteColors.DEFAULT,
                order = obj.optString("order", "").takeIf { OrderKey.isValid(it) },
                group = obj.optString("group", "").takeIf { Ids.isValid("obj", it) },
            )
            else -> {
                val rawLevel = obj.opt("level")
                val level = if (rawLevel is Number && rawLevel.toInt() in 0..2 && rawLevel.toDouble() == rawLevel.toInt().toDouble()) {
                    rawLevel.toInt()
                } else {
                    null
                }
                val legacyObj = obj.optJSONObject("legacy")
                val legacy = legacyObj?.let { mapObj ->
                    val map = LinkedHashMap<String, String>()
                    val keys = mapObj.keys()
                    while (keys.hasNext()) {
                        val k = keys.next()
                        val v = mapObj.optString(k, "")
                        if (CHILD_ID.matches(k) && DIGEST_HEX.matches(v)) {
                            map[k] = v
                        }
                    }
                    map
                }
                ObjectPayload.Page(
                    title = if (obj.opt("title") is String) obj.getString("title") else "",
                    body = if (obj.opt("body") is String) obj.getString("body") else "",
                    section = obj.optString("section", "").takeIf { Ids.isValid("obj", it) },
                    order = obj.optString("order", "").takeIf { OrderKey.isValid(it) },
                    level = level,
                    legacy = legacy,
                )
            }
        }
    }

    fun serialize(payload: ObjectPayload): String = when (payload) {
        is ObjectPayload.Page -> JSONObject().apply {
            put("type", "page")
            put("title", payload.title)
            put("body", payload.body)
            if (payload.section != null && Ids.isValid("obj", payload.section)) put("section", payload.section)
            if (payload.order != null && OrderKey.isValid(payload.order)) put("order", payload.order)
            if (payload.level != null && payload.level in 0..2) put("level", payload.level)
            if (payload.legacy != null) {
                val legacyJson = JSONObject()
                for ((k, v) in payload.legacy) legacyJson.put(k, v)
                put("legacy", legacyJson)
            }
        }.toString()

        is ObjectPayload.SectionItem -> JSONObject().apply {
            put("type", "section")
            put("title", payload.title)
            put("color", payload.color.takeIf { it in NoteColors.VALID } ?: NoteColors.DEFAULT)
            if (payload.order != null && OrderKey.isValid(payload.order)) put("order", payload.order)
            if (payload.group != null && Ids.isValid("obj", payload.group)) put("group", payload.group)
        }.toString()

        is ObjectPayload.GroupItem -> JSONObject().apply {
            put("type", "group")
            put("title", payload.title)
            put("color", payload.color.takeIf { it in NoteColors.VALID } ?: NoteColors.DEFAULT)
            if (payload.order != null && OrderKey.isValid(payload.order)) put("order", payload.order)
            if (payload.group != null && Ids.isValid("obj", payload.group)) put("group", payload.group)
        }.toString()
    }
}

/** Pure ordering, subpage-level clamping, cycle-safe section groups, and conflict grouping. */
object NotebookHierarchy {
    const val QUICK_NOTES = "quick"
    const val MAX_GROUP_DEPTH = 4

    fun compareOrdered(orderA: String?, idA: String, orderB: String?, idB: String): Int {
        if (!orderA.isNullOrEmpty() && !orderB.isNullOrEmpty() && orderA != orderB) {
            return orderA.compareTo(orderB)
        }
        if (!orderA.isNullOrEmpty() != !orderB.isNullOrEmpty()) {
            return if (!orderA.isNullOrEmpty()) -1 else 1
        }
        return idA.compareTo(idB)
    }

    fun sortedSections(sections: List<Section>): List<Section> =
        sections.sortedWith { a, b -> compareOrdered(a.order, a.id, b.order, b.id) }

    fun sortedGroups(groups: List<SectionGroup>): List<SectionGroup> =
        groups.sortedWith { a, b -> compareOrdered(a.order, a.id, b.order, b.id) }

    /** Resolves safe parent group IDs (missing parent, cycle, or depth > 4 renders at root). */
    fun resolveGroupParent(groupId: String, groupsById: Map<String, SectionGroup>): String? {
        val item = groupsById[groupId] ?: return null
        val parent = item.group ?: return null
        if (parent !in groupsById) return null
        val visited = HashSet<String>().apply { add(groupId) }
        var cur: String? = parent
        var depth = 0
        while (cur != null) {
            if (!visited.add(cur)) return null // cycle -> root
            depth++
            if (depth > MAX_GROUP_DEPTH) return null // depth cap -> root
            val next = groupsById[cur]?.group
            if (next != null && next !in groupsById) break
            cur = next
        }
        return parent
    }

    fun pagesInSection(pages: List<NotePage>, sections: List<Section>, sectionId: String): List<NotePage> {
        val knownSectionIds = sections.mapTo(HashSet()) { it.id }
        val filtered = pages.filter { p ->
            if (sectionId == QUICK_NOTES) p.section == null || p.section !in knownSectionIds
            else p.section == sectionId
        }
        val sorted = filtered.sortedWith { a, b -> compareOrdered(a.order, a.id, b.order, b.id) }
        return normalizeLevels(sorted)
    }

    /** Clamps each page's subpage level so it is at most one level deeper than the page above it. */
    fun normalizeLevels(orderedPages: List<NotePage>): List<NotePage> {
        var prevLevel = -1
        return orderedPages.map { page ->
            val maxAllowed = (prevLevel + 1).coerceAtMost(2)
            val clamped = page.level.coerceIn(0, maxAllowed)
            prevLevel = clamped
            if (clamped == page.level) page else page.copy(level = clamped)
        }
    }

    /** Filters out descendants of collapsed parent pages. */
    fun visiblePages(normalizedPages: List<NotePage>, collapsedParentIds: Set<String>): List<NotePage> {
        val out = mutableListOf<NotePage>()
        var hideBelowLevel: Int? = null
        for (page in normalizedPages) {
            if (hideBelowLevel != null) {
                if (page.level > hideBelowLevel) continue
                hideBelowLevel = null
            }
            out.add(page)
            if (page.id in collapsedParentIds) {
                hideBelowLevel = page.level
            }
        }
        return out
    }

    fun hasChildren(normalizedPages: List<NotePage>, index: Int): Boolean =
        index + 1 < normalizedPages.size && normalizedPages[index + 1].level > normalizedPages[index].level

    data class RejectedConflict(
        val id: String,
        val createdAt: String,
        val payload: ObjectPayload.Page,
    )

    data class ConflictGroup(
        val payload: ObjectPayload.Page,
        val conflictIds: List<String>,
    )

    data class GroupedConflicts(
        val resolveOnlyIds: List<String>,
        val copies: List<ConflictGroup>,
    )

    /** Matches `web/src/pages.ts` `groupConflicts`: deduplicates rejected edits against server text. */
    fun groupConflicts(serverTitle: String, serverBody: String, rejected: List<RejectedConflict>): GroupedConflicts {
        val serverKey = serverTitle to serverBody
        val resolveOnly = mutableListOf<String>()
        val groups = LinkedHashMap<Pair<String, String>, MutableList<RejectedConflict>>()
        for (item in rejected.sortedBy { it.createdAt }) {
            val key = item.payload.title to item.payload.body
            if (key == serverKey) {
                resolveOnly.add(item.id)
            } else {
                groups.getOrPut(key) { mutableListOf() }.add(item)
            }
        }
        val copies = groups.values.map { list ->
            ConflictGroup(payload = list.first().payload, conflictIds = list.map { it.id })
        }
        return GroupedConflicts(resolveOnlyIds = resolveOnly, copies = copies)
    }
}
