package org.kysecurity.notes.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.AttachFile
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Save
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.kysecurity.notes.R
import org.kysecurity.notes.core.DecryptedAttachment
import org.kysecurity.notes.core.DraftKey
import org.kysecurity.notes.core.NoteDocument
import org.kysecurity.notes.core.NotePage
import org.kysecurity.notes.core.NotebookHierarchy
import org.kysecurity.notes.core.NotebookSnapshot
import org.kysecurity.notes.core.NotesSyncEngine
import org.kysecurity.notes.core.PageDraft
import org.kysecurity.notes.core.PageDrafts

/**
 * OneNote-style Notebook -> Section (+ Quick Notes) -> Page workspace.
 * Displays side-by-side list + editor on wide foldables, and list/editor drill-down on phones.
 */
@Composable
fun NotesWorkspace(
    isWide: Boolean,
    snapshots: List<NotebookSnapshot>,
    selectedNotebookId: String?,
    selectedSectionId: String,
    selectedPageId: String?,
    syncStatus: String?,
    pendingCount: Int,
    drafts: Map<DraftKey, PageDraft> = emptyMap(),
    onDraftChange: (DraftKey, PageDraft) -> Unit = { _, _ -> },
    onSelectNotebook: (String) -> Unit,
    onSelectSection: (String) -> Unit,
    onSelectPage: (String?) -> Unit,
    onRefresh: () -> Unit,
    onCreateNotebook: (String) -> Unit,
    onCreateSection: (String, String) -> Unit,
    onCreatePage: (String, String) -> Unit,
    onSavePage: (String, NotePage, PageDraft?) -> Unit,
    onDeletePage: (String, String) -> Unit,
    /** False where the server makes share links only in the browser. */
    canShare: Boolean = true,
    onCreateShareLink: (NotePage) -> Unit = {},
    onOpenAttachments: (String, NotePage) -> Unit = { _, _ -> },
) {
    val activeSnapshot = snapshots.firstOrNull { it.notebook.id == selectedNotebookId } ?: snapshots.firstOrNull()
    var showNewNotebookDialog by remember { mutableStateOf(false) }
    var showNewSectionDialog by remember { mutableStateOf(false) }
    var collapsedParents by remember(activeSnapshot?.notebook?.id) { mutableStateOf(emptySet<String>()) }

    if (showNewNotebookDialog) {
        NamePromptDialog(
            title = stringResource(R.string.notes_new_notebook),
            label = stringResource(R.string.notes_notebook_name),
            onDismiss = { showNewNotebookDialog = false },
            onConfirm = { name ->
                showNewNotebookDialog = false
                onCreateNotebook(name)
            },
        )
    }

    if (showNewSectionDialog && activeSnapshot != null) {
        NamePromptDialog(
            title = stringResource(R.string.notes_new_section),
            label = stringResource(R.string.notes_section_name),
            onDismiss = { showNewSectionDialog = false },
            onConfirm = { name ->
                showNewSectionDialog = false
                onCreateSection(activeSnapshot.notebook.id, name)
            },
        )
    }

    val normalizedPages = remember(activeSnapshot, selectedSectionId) {
        if (activeSnapshot == null) emptyList()
        else NotebookHierarchy.pagesInSection(activeSnapshot.pages, activeSnapshot.sections, selectedSectionId)
    }
    val visiblePages = remember(normalizedPages, collapsedParents) {
        NotebookHierarchy.visiblePages(normalizedPages, collapsedParents)
    }
    val activePage = remember(activeSnapshot, selectedPageId) {
        activeSnapshot?.pages?.firstOrNull { it.id == selectedPageId }
    }

    if (!isWide && activePage != null && activeSnapshot != null) {
        val draftKey = DraftKey(activeSnapshot.notebook.id, activePage.id)
        Column(modifier = Modifier.fillMaxSize()) {
            SyncStatusBanner(syncStatus = syncStatus, pendingCount = pendingCount)
            PageEditorPane(
                containerId = activeSnapshot.notebook.id,
                page = activePage,
                draft = drafts[draftKey],
                onDraftChange = { onDraftChange(draftKey, it) },
                showBack = true,
                onBack = { onSelectPage(null) },
                onSave = { updated, submitted -> onSavePage(activeSnapshot.notebook.id, updated, submitted) },
                onDelete = { onDeletePage(activeSnapshot.notebook.id, activePage.id) },
                onShare = if (canShare) onCreateShareLink else null,
                onAttachments = { current -> onOpenAttachments(activeSnapshot.notebook.id, current) },
                modifier = Modifier.weight(1f).fillMaxWidth(),
            )
        }
        return
    }

    Row(modifier = Modifier.fillMaxSize()) {
        Column(
            modifier = if (isWide) Modifier.width(320.dp).fillMaxHeight() else Modifier.fillMaxSize(),
        ) {
            // Top bar: notebooks + sync
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = stringResource(R.string.nav_notebooks),
                    style = MaterialTheme.typography.titleLarge,
                    color = MaterialTheme.colorScheme.onBackground,
                    modifier = Modifier.weight(1f),
                )
                IconButton(onClick = { showNewNotebookDialog = true }) {
                    Icon(Icons.Rounded.Add, contentDescription = stringResource(R.string.notes_new_notebook))
                }
                IconButton(onClick = onRefresh) {
                    Icon(Icons.Rounded.Sync, contentDescription = stringResource(R.string.notes_sync))
                }
            }

            SyncStatusBanner(syncStatus = syncStatus, pendingCount = pendingCount)

            // Notebook selector strip
            if (snapshots.isNotEmpty()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState())
                        .padding(horizontal = 16.dp, vertical = 4.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    snapshots.forEach { snap ->
                        FilterChip(
                            selected = snap.notebook.id == activeSnapshot?.notebook?.id,
                            onClick = { onSelectNotebook(snap.notebook.id) },
                            label = { Text(snap.notebook.name, maxLines = 1) },
                        )
                    }
                }
            }

            if (activeSnapshot == null) {
                Box(modifier = Modifier.weight(1f).fillMaxWidth().padding(20.dp), contentAlignment = Alignment.Center) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text(
                            text = stringResource(R.string.notes_empty_notebooks),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Button(onClick = { showNewNotebookDialog = true }) {
                            Text(stringResource(R.string.notes_new_notebook))
                        }
                    }
                }
            } else {
                val isLocalRecoveryNotebook = activeSnapshot.notebook.id == NotesSyncEngine.LOCAL_RECOVERY_CONTAINER_ID
                // Section tabs + Quick Notes + "+" button
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState())
                        .padding(horizontal = 16.dp, vertical = 4.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    activeSnapshot.sections.forEach { sec ->
                        FilterChip(
                            selected = selectedSectionId == sec.id,
                            onClick = { onSelectSection(sec.id) },
                            label = { Text(sec.title, maxLines = 1) },
                        )
                    }
                    FilterChip(
                        selected = selectedSectionId == NotebookHierarchy.QUICK_NOTES,
                        onClick = { onSelectSection(NotebookHierarchy.QUICK_NOTES) },
                        label = { Text(stringResource(R.string.notes_quick_notes)) },
                    )
                    if (!isLocalRecoveryNotebook) {
                        IconButton(onClick = { showNewSectionDialog = true }) {
                            Icon(Icons.Rounded.Add, contentDescription = stringResource(R.string.notes_new_section))
                        }
                    }
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outline)

                // Page list header + New page button
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = stringResource(R.string.notes_pages_header, visiblePages.size),
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.weight(1f),
                    )
                    if (!isLocalRecoveryNotebook) {
                        TextButton(onClick = { onCreatePage(activeSnapshot.notebook.id, selectedSectionId) }) {
                            Icon(Icons.Rounded.Add, contentDescription = null)
                            Spacer(Modifier.width(4.dp))
                            Text(stringResource(R.string.notes_new_page))
                        }
                    }
                }

                val previews = remember(activeSnapshot.notebook.id) { mutableMapOf<String, String>() }
                LazyColumn(
                    modifier = Modifier.weight(1f).fillMaxWidth().padding(horizontal = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    itemsIndexed(visiblePages, key = { _, p -> p.id }) { _, page ->
                        val normIndex = normalizedPages.indexOfFirst { it.id == page.id }
                        val hasKids = normIndex >= 0 && NotebookHierarchy.hasChildren(normalizedPages, normIndex)
                        val isCollapsed = page.id in collapsedParents
                        val isSelected = page.id == activePage?.id
                        Card(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = (page.level * 16).dp)
                                .clickable { onSelectPage(page.id) },
                            colors = CardDefaults.cardColors(
                                containerColor = if (isSelected) MaterialTheme.colorScheme.primaryContainer
                                else MaterialTheme.colorScheme.surface,
                            ),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                if (hasKids) {
                                    IconButton(
                                        onClick = {
                                            collapsedParents = if (isCollapsed) collapsedParents - page.id
                                            else collapsedParents + page.id
                                        },
                                    ) {
                                        Icon(
                                            imageVector = if (isCollapsed) Icons.Rounded.ExpandMore else Icons.Rounded.ExpandLess,
                                            contentDescription = stringResource(R.string.notes_toggle_subpages),
                                        )
                                    }
                                }
                                Column(modifier = Modifier.weight(1f)) {
                                    val draft = drafts[DraftKey(activeSnapshot.notebook.id, page.id)]
                                    val displayTitle = (draft?.title ?: page.title).ifBlank { stringResource(R.string.notes_untitled_page) }
                                    Text(
                                        text = displayTitle,
                                        style = MaterialTheme.typography.titleSmall,
                                        color = MaterialTheme.colorScheme.onSurface,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    val previewText = pagePreview(page, draft?.document, previews)
                                    val preview = if (draft != null) {
                                        val tag = stringResource(R.string.notes_unsaved)
                                        if (previewText.isNotBlank()) "$tag · $previewText" else tag
                                    } else {
                                        previewText
                                    }
                                    if (preview.isNotBlank()) {
                                        Text(
                                            text = preview,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = if (draft != null) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if (isWide) {
            VerticalDivider(color = MaterialTheme.colorScheme.outline)
            if (activePage != null && activeSnapshot != null) {
                val draftKey = DraftKey(activeSnapshot.notebook.id, activePage.id)
                PageEditorPane(
                    containerId = activeSnapshot.notebook.id,
                    page = activePage,
                    draft = drafts[draftKey],
                    onDraftChange = { onDraftChange(draftKey, it) },
                    showBack = false,
                    onBack = {},
                    onSave = { updated, submitted -> onSavePage(activeSnapshot.notebook.id, updated, submitted) },
                    onDelete = { onDeletePage(activeSnapshot.notebook.id, activePage.id) },
                    onShare = if (canShare) onCreateShareLink else null,
                    onAttachments = { current -> onOpenAttachments(activeSnapshot.notebook.id, current) },
                    modifier = Modifier.weight(1f).fillMaxHeight(),
                )
            } else {
                Box(modifier = Modifier.weight(1f).fillMaxHeight(), contentAlignment = Alignment.Center) {
                    Text(
                        text = stringResource(R.string.notes_select_page_hint),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

@Composable
private fun PageEditorPane(
    containerId: String,
    page: NotePage,
    draft: PageDraft?,
    onDraftChange: (PageDraft) -> Unit,
    showBack: Boolean,
    onBack: () -> Unit,
    onSave: (NotePage, PageDraft?) -> Unit,
    onDelete: () -> Unit,
    onShare: ((NotePage) -> Unit)?,
    onAttachments: (NotePage) -> Unit,
    modifier: Modifier = Modifier,
) {
    val isLocalRecovery = containerId == NotesSyncEngine.LOCAL_RECOVERY_CONTAINER_ID
    val effectiveDraft = if (isLocalRecovery) null else draft
    val title = effectiveDraft?.title ?: page.title
    val doc = remember(page.id, page.version, page.body, effectiveDraft) {
        effectiveDraft?.document ?: NoteDocument.parse(page.body)
    }
    val dirty = effectiveDraft != null
    val leave = {
        if (!isLocalRecovery && dirty) onSave(PageDrafts.pageForSave(page, effectiveDraft), effectiveDraft)
        onBack()
    }
    // The phone's own Back does the same as the arrow. Side by side with the list, there's nothing to go back to.
    BackHandler(enabled = showBack, onBack = leave)

    Column(modifier = modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            if (showBack) {
                IconButton(onClick = leave) {
                    Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = stringResource(R.string.action_back))
                }
            }
            Text(
                text = when {
                    isLocalRecovery -> stringResource(R.string.notes_local_recovery_readonly)
                    dirty -> stringResource(R.string.notes_unsaved)
                    else -> stringResource(R.string.notes_saved_v, page.version)
                },
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.weight(1f),
            )
            if (!isLocalRecovery) {
                IconButton(onClick = { onAttachments(page.copy(title = title, body = doc.toWireJson())) }) {
                    Icon(Icons.Rounded.AttachFile, contentDescription = stringResource(R.string.notes_attachments))
                }
                if (onShare != null) {
                    IconButton(onClick = { onShare(page.copy(title = title, body = doc.toWireJson())) }) {
                        Icon(Icons.Rounded.Share, contentDescription = stringResource(R.string.notes_share_link))
                    }
                }
                IconButton(
                    onClick = {
                        onSave(PageDrafts.pageForSave(page, effectiveDraft), effectiveDraft)
                    },
                ) {
                    Icon(Icons.Rounded.Save, contentDescription = stringResource(R.string.notes_save))
                }
            }
            IconButton(onClick = onDelete) {
                Icon(
                    Icons.Rounded.Delete,
                    contentDescription = stringResource(
                        if (isLocalRecovery) R.string.notes_dismiss_recovered else R.string.notes_delete_page,
                    ),
                )
            }
        }

        OutlinedTextField(
            value = title,
            onValueChange = { nextTitle ->
                if (!isLocalRecovery) onDraftChange(PageDrafts.edit(effectiveDraft, page.version, nextTitle, doc))
            },
            readOnly = isLocalRecovery,
            label = { Text(stringResource(R.string.notes_page_title)) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )

        Column(modifier = Modifier.weight(1f).fillMaxWidth().verticalScroll(rememberScrollState())) {
            BlockNoteEditor(
                document = doc,
                onDocumentChange = { nextDoc ->
                    if (!isLocalRecovery) onDraftChange(PageDrafts.edit(effectiveDraft, page.version, title, nextDoc))
                },
                readOnly = isLocalRecovery,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

@Composable
private fun NamePromptDialog(
    title: String,
    label: String,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit,
) {
    var text by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            OutlinedTextField(
                value = text,
                onValueChange = { text = it },
                label = { Text(label) },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        },
        confirmButton = {
            Button(onClick = { if (text.isNotBlank()) onConfirm(text.trim()) }) {
                Text(stringResource(R.string.notes_create))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.notes_cancel))
            }
        },
    )
}

@Composable
private fun SyncStatusBanner(syncStatus: String?, pendingCount: Int) {
    if (syncStatus == null && pendingCount <= 0) return
    val banner = listOfNotNull(
        syncStatus,
        if (pendingCount > 0) "$pendingCount edit(s) queued offline" else null,
    ).joinToString(" · ")
    Text(
        text = banner,
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.primary,
        modifier = Modifier.padding(horizontal = 16.dp, vertical = 2.dp),
    )
}

/**
 * The first words of a page for the list. Reading a long note takes a while, so it happens off the main thread;
 * until then the row keeps its height, or shows what [last] remembers from before it was scrolled away.
 */
@Composable
private fun pagePreview(page: NotePage, draft: NoteDocument?, last: MutableMap<String, String>): String {
    val shown by produceState(last[page.id] ?: if (page.body.isBlank()) "" else "\u00a0", page.id, page.body, draft) {
        value = withContext(Dispatchers.Default) {
            (draft ?: page.document()).toPlainText().replace('\n', ' ').trim().take(80)
        }
        last[page.id] = value
    }
    return shown
}
