package org.kysecurity.notes.core

data class SearchHit(
    val containerId: String,
    val notebookName: String,
    val sectionId: String,
    val sectionTitle: String,
    val pageId: String,
    val pageTitle: String,
    val snippet: String,
    val score: Int,
)

/**
 * Pure on-device full-text search across decrypted notebooks.
 * Never makes network calls or sends search queries to any server.
 */
object LocalSearch {
    fun search(snapshots: List<NotebookSnapshot>, query: String, limit: Int = 50): List<SearchHit> {
        val terms = query.trim().lowercase().split(Regex("""\s+""")).filter { it.isNotEmpty() }
        if (terms.isEmpty()) return emptyList()

        val hits = mutableListOf<SearchHit>()
        for (snap in snapshots) {
            val sectionNames = snap.sections.associate { it.id to it.title }
            for (page in snap.pages) {
                val title = page.title.ifBlank { "Untitled" }
                val titleLower = title.lowercase()
                val bodyText = page.document().toPlainText()
                val bodyLower = bodyText.lowercase()

                if (!terms.all { it in titleLower || it in bodyLower }) continue

                var score = 0
                for (term in terms) {
                    if (term in titleLower) score += 10
                    if (titleLower.startsWith(term)) score += 5
                    if (term in bodyLower) score += 3
                }

                val secId = page.section?.takeIf { it in sectionNames } ?: NotebookHierarchy.QUICK_NOTES
                val secTitle = sectionNames[secId] ?: "Quick Notes"
                hits.add(
                    SearchHit(
                        containerId = snap.notebook.id,
                        notebookName = snap.notebook.name,
                        sectionId = secId,
                        sectionTitle = secTitle,
                        pageId = page.id,
                        pageTitle = title,
                        snippet = buildSnippet(bodyText, terms.first()),
                        score = score,
                    ),
                )
            }
        }
        return hits.sortedWith(compareByDescending<SearchHit> { it.score }.thenBy { it.pageTitle }).take(limit)
    }

    private fun buildSnippet(bodyText: String, firstTerm: String): String {
        val compact = bodyText.replace(Regex("""\s+"""), " ").trim()
        if (compact.isEmpty()) return ""
        val match = Regex(Regex.escape(firstTerm), RegexOption.IGNORE_CASE)
            .find(compact)
        if (match != null) {
            val start = (match.range.first - 30).coerceAtLeast(0)
            val end = (match.range.first + 90).coerceAtMost(compact.length)
            val prefix = if (start > 0) "…" else ""
            val suffix = if (end < compact.length) "…" else ""
            return prefix + compact.substring(start, end) + suffix
        }
        val lower = compact.lowercase()
        val idx = lower.indexOf(firstTerm)
        if (idx < 0) return compact.take(120)
        val start = (idx - 30).coerceAtLeast(0)
        val end = (idx + 90).coerceAtMost(lower.length)
        val prefix = if (start > 0) "…" else ""
        val suffix = if (end < lower.length) "…" else ""
        return prefix + lower.substring(start, end) + suffix
    }
}
