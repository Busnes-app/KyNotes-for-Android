package org.kysecurity.notes.core

/**
 * Pure-JVM sample notebooks, sections, and rich block-note pages for offline "Try demo" mode.
 * Zero network calls, zero Keystore or disk persistence.
 */
object DemoNotes {
    const val DEMO_ORIGIN = "https://demo.invalid"
    const val DEMO_USERNAME = "demo@example.invalid"

    fun initialSnapshots(brandName: String): List<NotebookSnapshot> {
        val personal = NotebookSummary(
            id = "demo-nb-personal",
            kind = "personal",
            name = "Personal",
            keyGeneration = 1L,
            sharedGeneration = 1L,
            metaVersion = 1L,
            changeSeq = 1L,
            migratedV2 = true,
        )
        val work = NotebookSummary(
            id = "demo-nb-work",
            kind = "personal",
            name = "Project Plan",
            keyGeneration = 1L,
            sharedGeneration = 1L,
            metaVersion = 1L,
            changeSeq = 1L,
            migratedV2 = true,
        )

        val secGettingStarted = Section(
            id = "demo-sec-start",
            title = "Getting started",
            color = "purple",
            order = "a0",
            group = null,
            version = 1L,
        )
        val secIdeas = Section(
            id = "demo-sec-ideas",
            title = "Ideas",
            color = "teal",
            order = "a1",
            group = null,
            version = 1L,
        )
        val secMeetings = Section(
            id = "demo-sec-meetings",
            title = "Meetings",
            color = "blue",
            order = "a0",
            group = null,
            version = 1L,
        )

        val welcomeDoc = NoteDocument(
            blocks = listOf(
                NoteBlock(type = BlockType.HEADING, headingLevel = 1, spans = listOf(InlineSpan("Welcome to $brandName"))),
                NoteBlock(
                    type = BlockType.PARAGRAPH,
                    spans = listOf(
                        InlineSpan("This offline demo runs entirely on your device. Explore notebooks, sections, rich blocks, on-device search, and Settings without signing in."),
                    ),
                ),
                NoteBlock(type = BlockType.CHECK_LIST_ITEM, checked = true, spans = listOf(InlineSpan("Browse notebooks and sections"))),
                NoteBlock(type = BlockType.CHECK_LIST_ITEM, checked = true, spans = listOf(InlineSpan("Edit rich block notes offline"))),
                NoteBlock(type = BlockType.CHECK_LIST_ITEM, checked = false, spans = listOf(InlineSpan("Try on-device Search and Appearance settings"))),
                NoteBlock(type = BlockType.QUOTE, spans = listOf(InlineSpan("Nothing created or edited in demo mode is uploaded or saved to disk."))),
            ),
        )

        val tripDoc = NoteDocument(
            blocks = listOf(
                NoteBlock(type = BlockType.HEADING, headingLevel = 2, spans = listOf(InlineSpan("Weekend Packing List"))),
                NoteBlock(type = BlockType.BULLET_LIST_ITEM, spans = listOf(InlineSpan("Charger and travel adapter"))),
                NoteBlock(type = BlockType.BULLET_LIST_ITEM, spans = listOf(InlineSpan("Rain jacket and trail shoes"))),
                NoteBlock(type = BlockType.BULLET_LIST_ITEM, spans = listOf(InlineSpan("Paper notebook and pen"))),
            ),
        )

        val quickDoc = NoteDocument(
            blocks = listOf(
                NoteBlock(type = BlockType.PARAGRAPH, spans = listOf(InlineSpan("Remember to pick up coffee beans and check the train schedule for Friday."))),
            ),
        )

        val releaseDoc = NoteDocument(
            blocks = listOf(
                NoteBlock(type = BlockType.HEADING, headingLevel = 1, spans = listOf(InlineSpan("Launch Readiness Notes"))),
                NoteBlock(type = BlockType.PARAGRAPH, spans = listOf(InlineSpan("Key milestones for the upcoming release across mobile and web."))),
                NoteBlock(type = BlockType.CODE_BLOCK, language = "sh", spans = listOf(InlineSpan("./gradlew testKrotriPlayDebugUnitTest lintKrotriPlayDebug"))),
                NoteBlock(type = BlockType.CHECK_LIST_ITEM, checked = true, spans = listOf(InlineSpan("Verify light and dark themes"))),
                NoteBlock(type = BlockType.CHECK_LIST_ITEM, checked = false, spans = listOf(InlineSpan("Review tablet navigation rail layout"))),
            ),
        )

        return listOf(
            NotebookSnapshot(
                notebook = personal,
                groups = emptyList(),
                sections = listOf(secGettingStarted, secIdeas),
                pages = listOf(
                    NotePage(
                        id = "demo-page-welcome",
                        title = "Welcome to $brandName",
                        body = welcomeDoc.toWireJson(),
                        section = secGettingStarted.id,
                        order = "a0",
                        level = 0,
                        version = 1L,
                        savedAt = "2026-12-04T10:00:00Z",
                        legacy = null,
                    ),
                    NotePage(
                        id = "demo-page-trip",
                        title = "Weekend Packing List",
                        body = tripDoc.toWireJson(),
                        section = secIdeas.id,
                        order = "a0",
                        level = 0,
                        version = 1L,
                        savedAt = "2026-12-03T15:30:00Z",
                        legacy = null,
                    ),
                    NotePage(
                        id = "demo-page-quick",
                        title = "Friday Errands",
                        body = quickDoc.toWireJson(),
                        section = null,
                        order = "a0",
                        level = 0,
                        version = 1L,
                        savedAt = "2026-12-04T08:15:00Z",
                        legacy = null,
                    ),
                ),
            ),
            NotebookSnapshot(
                notebook = work,
                groups = emptyList(),
                sections = listOf(secMeetings),
                pages = listOf(
                    NotePage(
                        id = "demo-page-release",
                        title = "Launch Readiness Notes",
                        body = releaseDoc.toWireJson(),
                        section = secMeetings.id,
                        order = "a0",
                        level = 0,
                        version = 1L,
                        savedAt = "2026-12-04T09:45:00Z",
                        legacy = null,
                    ),
                ),
            ),
        )
    }
}
