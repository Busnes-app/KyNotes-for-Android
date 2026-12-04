package org.kysecurity.notes.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Logout
import androidx.compose.material.icons.rounded.Book
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.kysecurity.notes.R
import org.kysecurity.notes.core.DraftKey
import org.kysecurity.notes.core.NoteDocument
import org.kysecurity.notes.core.NotePage
import org.kysecurity.notes.core.NotebookHierarchy
import org.kysecurity.notes.core.NotebookSnapshot
import org.kysecurity.notes.core.NotesClient
import org.kysecurity.notes.core.NotesSyncEngine
import org.kysecurity.notes.core.ObjectPayload
import org.kysecurity.notes.core.PageDraft
import org.kysecurity.notes.core.PageDrafts
import org.kysecurity.notes.core.PageSaveOutcome
import org.kysecurity.notes.core.PendingEdit
import org.kysecurity.notes.core.RejectedEdit
import org.kysecurity.notes.core.SessionCredentials
import org.kysecurity.notes.core.WorkspaceCoordinator
import org.kysecurity.notes.storage.CacheLoadResult
import org.kysecurity.notes.storage.CachedWorkspace
import org.kysecurity.notes.storage.DraftsLoadResult
import org.kysecurity.notes.storage.EncryptedNoteCache
import org.kysecurity.notes.storage.IdentityVault
import org.kysecurity.notes.storage.StoredAccount
import org.kysecurity.notes.storage.TrustStore

private enum class TopDestination { NOTEBOOKS, SEARCH }

private data class SyncOutcome(
    val snapshots: List<NotebookSnapshot>,
    val pendingEdits: List<PendingEdit>,
    val allRejectedEdits: List<RejectedEdit>,
    val savedVersions: Map<DraftKey, Long>,
    val rejectedEdits: List<RejectedEdit>,
)

/**
 * Signed-in application shell following the Ky suite Android UI rules:
 * - Wide foldables (>= 600.dp): NavigationRail on the right by default (user-switchable to left).
 * - Account footer: user name & role on the left; Settings and Sign out icon buttons on the right
 *   (never the visible words "Sign out").
 * - Account, Phones & apps, and Appearance live strictly inside Settings, never in top navigation.
 */
@Composable
fun AppShell(
    account: StoredAccount,
    notesClient: NotesClient,
    identityVault: IdentityVault,
    noteCache: EncryptedNoteCache,
    trustStore: TrustStore,
    workspaceCoordinator: WorkspaceCoordinator = remember(noteCache) {
        WorkspaceCoordinator(
            clearCache = { noteCache.clearSnapshots() },
            clearDrafts = { noteCache.clearDrafts() },
        )
    },
    railOnRight: Boolean,
    drafts: Map<DraftKey, PageDraft> = emptyMap(),
    draftPersistenceError: String? = null,
    onRestoreDrafts: (Map<DraftKey, PageDraft>) -> Unit = {},
    onDraftChange: (Long, DraftKey, PageDraft) -> Unit = { _, _, _ -> },
    onDraftSaved: (Long, DraftKey, PageDraft?, Long?) -> Unit = { _, _, _, _ -> },
    onDraftDeleted: (Long, DraftKey) -> Unit = { _, _ -> },
    onDraftsFlushed: (Long, Map<DraftKey, Long>) -> Unit = { _, _ -> },
    onOpenSettings: () -> Unit,
    onSignOut: () -> Unit,
) {
    val accountKey = remember(account.origin, account.userId, account.sessionCookie, account.deviceId) {
        Triple(account.origin, account.userId, account.sessionCookie.ifBlank { account.deviceId })
    }
    val sessionEpoch = remember(accountKey, workspaceCoordinator) { workspaceCoordinator.currentEpoch() }
    var destination by remember(accountKey) { mutableStateOf(TopDestination.NOTEBOOKS) }
    var snapshots by remember(accountKey) { mutableStateOf<List<NotebookSnapshot>>(emptyList()) }
    var selectedNotebookId by remember(accountKey) { mutableStateOf<String?>(null) }
    var selectedSectionId by remember(accountKey) { mutableStateOf(NotebookHierarchy.QUICK_NOTES) }
    var selectedPageId by remember(accountKey) { mutableStateOf<String?>(null) }
    var syncStatus by remember(accountKey) { mutableStateOf<String?>(null) }
    var pendingCount by remember(accountKey) { mutableStateOf(0) }
    val scope = rememberCoroutineScope()
    val latestDraftsState = rememberUpdatedState(drafts)

    val creds = remember(account) {
        SessionCredentials(
            origin = account.origin,
            pin = account.pin,
            sessionCookie = account.sessionCookie,
            csrfToken = account.csrfToken,
            deviceId = account.deviceId,
            deviceSecret = account.deviceSecret,
        )
    }

    fun <T> withEngine(cached: CachedWorkspace?, block: (NotesSyncEngine) -> T): T? {
        if (account.userId.isBlank()) return null
        val held = identityVault.load(account.userId) ?: return null
        return held.use { identity ->
            val durableTrust = trustStore.load(account.origin, account.userId)
            NotesSyncEngine(
                client = notesClient,
                userId = identity.userId,
                identityDeviceId = identity.deviceId,
                orgId = identity.orgId,
                identity = identity.keyPair,
                trust = durableTrust,
            ).use { engine ->
                if (cached != null) {
                    engine.loadPendingEdits(cached.pendingEdits)
                    engine.loadRejectedEdits(cached.rejectedEdits)
                    engine.loadPendingConflictResolutions(cached.pendingConflictResolutions)
                    engine.loadPendingCopyUploads(cached.pendingCopyUploads)
                }
                try {
                    block(engine)
                } finally {
                    trustStore.save(account.origin, account.userId, engine.trust)
                }
            }
        }
    }

    fun persistCache(
        nextSnapshots: List<NotebookSnapshot>,
        engine: NotesSyncEngine,
        isStillCurrent: () -> Boolean,
    ) {
        if (account.userId.isNotBlank()) {
            trustStore.save(account.origin, account.userId, engine.trust)
            if (isStillCurrent()) {
                noteCache.save(
                    account.origin,
                    account.userId,
                    CachedWorkspace(
                        snapshots = nextSnapshots,
                        trust = engine.trust,
                        pendingEdits = engine.pendingEditsSnapshot(),
                        rejectedEdits = engine.rejectedEditsSnapshot(),
                        pendingConflictResolutions = engine.pendingConflictResolutionsSnapshot(),
                        pendingCopyUploads = engine.pendingCopyUploadsSnapshot(),
                    ),
                )
            }
        }
    }

    fun loadCachedWorkspaceOrThrow(): CachedWorkspace? {
        val uid = account.userId.takeIf { it.isNotBlank() } ?: return null
        return when (val result = noteCache.loadStrict(account.origin, uid)) {
            is CacheLoadResult.Absent -> null
            is CacheLoadResult.Loaded -> result.workspace
            is CacheLoadResult.Unreadable -> throw IllegalStateException(
                "Offline cache could not be read; refusing to overwrite pending edits",
                result.cause,
            )
        }
    }

    fun triggerSync(extraDrafts: Map<DraftKey, PageDraft> = emptyMap()) {
        scope.launch {
            syncStatus = "Syncing…"
            val initialDrafts = PageDrafts.mergePreservingExisting(latestDraftsState.value, extraDrafts)
            var flushedVersionsAfterFlush: Map<DraftKey, Long> = emptyMap()
            var pendingAfterFlush: Int? = null
            var snapshotsAfterFlush: List<NotebookSnapshot>? = null
            try {
                val outcome = workspaceCoordinator.run(sessionEpoch) { isStillCurrent ->
                    withContext(Dispatchers.IO) {
                        val cached = loadCachedWorkspaceOrThrow()
                        withEngine(cached) { engine ->
                            val flush = engine.flushPendingEditsDetailed(creds) { partial ->
                                flushedVersionsAfterFlush = partial.savedVersions
                                pendingAfterFlush = engine.pendingEditsSnapshot().size
                                var baseWithCopies = (cached?.snapshots ?: snapshots).map { snap ->
                                    snap.copy(
                                        pages = snap.pages.map { page ->
                                            val v = partial.savedVersions[DraftKey(snap.notebook.id, page.id)]
                                            if (v != null && page.version < v) page.copy(version = v) else page
                                        },
                                    )
                                }
                                for ((cid, copies) in partial.createdCopies) {
                                    baseWithCopies = NotesSyncEngine.mergeRecoveredPages(baseWithCopies, cid, copies)
                                }
                                val checkpointSnapshots = NotesSyncEngine.applyOfflineOverlays(
                                    snapshots = baseWithCopies,
                                    pendingEdits = engine.pendingEditsSnapshot(),
                                    rejectedEdits = engine.rejectedEditsSnapshot(),
                                    drafts = PageDrafts.afterFlushed(initialDrafts, partial.savedVersions),
                                )
                                snapshotsAfterFlush = checkpointSnapshots
                                persistCache(checkpointSnapshots, engine, isStillCurrent)
                            }
                            val fresh = engine.syncAll(creds)
                            val overlaidFresh = NotesSyncEngine.applyOfflineOverlays(
                                snapshots = fresh,
                                pendingEdits = engine.pendingEditsSnapshot(),
                                rejectedEdits = engine.rejectedEditsSnapshot(),
                                drafts = PageDrafts.afterFlushed(initialDrafts, flush.savedVersions),
                            )
                            persistCache(overlaidFresh, engine, isStillCurrent)
                            SyncOutcome(
                                snapshots = overlaidFresh,
                                pendingEdits = engine.pendingEditsSnapshot(),
                                allRejectedEdits = engine.rejectedEditsSnapshot(),
                                savedVersions = flush.savedVersions,
                                rejectedEdits = flush.rejectedEdits,
                            )
                        } ?: SyncOutcome(
                            snapshots = NotesSyncEngine.applyOfflineOverlays(
                                snapshots = cached?.snapshots ?: emptyList(),
                                pendingEdits = cached?.pendingEdits ?: emptyList(),
                                rejectedEdits = cached?.rejectedEdits ?: emptyList(),
                                drafts = initialDrafts,
                            ),
                            pendingEdits = cached?.pendingEdits ?: emptyList(),
                            allRejectedEdits = cached?.rejectedEdits ?: emptyList(),
                            savedVersions = emptyMap(),
                            rejectedEdits = emptyList(),
                        )
                    }
                } ?: return@launch
                if (outcome.savedVersions.isNotEmpty()) {
                    onDraftsFlushed(sessionEpoch, outcome.savedVersions)
                }
                // Read the latest recomposed drafts after network work so edits typed while sync
                // was in flight are never dropped or overwritten by older rejected queued payloads.
                val liveDraftsAfterSync = PageDrafts.mergePreservingExisting(latestDraftsState.value, extraDrafts)
                val reconciled = PageDrafts.reconcileAfterSync(
                    liveDrafts = liveDraftsAfterSync,
                    savedVersions = outcome.savedVersions,
                    rejectedEdits = outcome.rejectedEdits,
                )
                if (reconciled.newlyPreserved.isNotEmpty()) {
                    onRestoreDrafts(reconciled.newlyPreserved)
                }
                val finalSnapshots = NotesSyncEngine.applyOfflineOverlays(
                    snapshots = outcome.snapshots,
                    pendingEdits = outcome.pendingEdits,
                    rejectedEdits = outcome.allRejectedEdits,
                    drafts = reconciled.mergedDrafts,
                )
                snapshots = finalSnapshots
                pendingCount = outcome.pendingEdits.size
                if ((selectedNotebookId == null || finalSnapshots.none { it.notebook.id == selectedNotebookId }) && finalSnapshots.isNotEmpty()) {
                    selectedNotebookId = finalSnapshots.first().notebook.id
                    selectedSectionId = finalSnapshots.first().sections.firstOrNull()?.id ?: NotebookHierarchy.QUICK_NOTES
                    selectedPageId = null
                }
                val recoveredCopies = outcome.rejectedEdits.count { it.recoveredPageId != null }
                val locallyPreserved = outcome.rejectedEdits.count { it.recoveredPageId == null }
                syncStatus = when {
                    locallyPreserved > 0 && recoveredCopies > 0 ->
                        "$recoveredCopies offline edit(s) recovered as copies; $locallyPreserved preserved in Recovered Offline Edits"
                    locallyPreserved > 0 ->
                        "$locallyPreserved offline edit(s) preserved in Recovered Offline Edits"
                    recoveredCopies > 0 ->
                        "$recoveredCopies offline edit(s) recovered as copies after remote deletion"
                    else -> null
                }
            } catch (e: Exception) {
                if (workspaceCoordinator.isCurrent(sessionEpoch)) {
                    if (flushedVersionsAfterFlush.isNotEmpty()) {
                        onDraftsFlushed(sessionEpoch, flushedVersionsAfterFlush)
                    }
                    snapshotsAfterFlush?.let { snapshots = it }
                    pendingAfterFlush?.let { pendingCount = it }
                    syncStatus = e.message ?: "Offline (showing encrypted cache)"
                }
            }
        }
    }

    LaunchedEffect(accountKey, sessionEpoch) {
        val draftsLoad = workspaceCoordinator.runDraft(sessionEpoch) {
            withContext(Dispatchers.IO) {
                account.userId.takeIf { it.isNotBlank() }
                    ?.let { noteCache.loadDraftsStrict(account.origin, it) }
                    ?: DraftsLoadResult.Absent
            }
        }
        val persistedDrafts = (draftsLoad as? DraftsLoadResult.Loaded)?.drafts.orEmpty()
        if (persistedDrafts.isNotEmpty()) {
            onRestoreDrafts(persistedDrafts)
        }
        val cacheLoad = workspaceCoordinator.run(sessionEpoch) {
            withContext(Dispatchers.IO) {
                account.userId.takeIf { it.isNotBlank() }
                    ?.let { noteCache.loadStrict(account.origin, it) }
                    ?: CacheLoadResult.Absent
            }
        }
        val cached = (cacheLoad as? CacheLoadResult.Loaded)?.workspace
        val startupDrafts = PageDrafts.mergePreservingExisting(latestDraftsState.value, persistedDrafts)
        if (cached != null || startupDrafts.isNotEmpty()) {
            val hydrated = NotesSyncEngine.applyOfflineOverlays(
                snapshots = cached?.snapshots.orEmpty(),
                pendingEdits = cached?.pendingEdits.orEmpty(),
                rejectedEdits = cached?.rejectedEdits.orEmpty(),
                drafts = startupDrafts,
            )
            snapshots = hydrated
            pendingCount = cached?.pendingEdits?.size ?: 0
            if (selectedNotebookId == null && hydrated.isNotEmpty()) {
                selectedNotebookId = hydrated.first().notebook.id
                selectedSectionId = hydrated.first().sections.firstOrNull()?.id ?: NotebookHierarchy.QUICK_NOTES
            }
        }
        if (cacheLoad is CacheLoadResult.Unreadable) {
            if (workspaceCoordinator.isCurrent(sessionEpoch)) {
                syncStatus = "Offline cache could not be read; refusing to overwrite pending edits"
            }
        } else if (draftsLoad is DraftsLoadResult.Unreadable) {
            if (workspaceCoordinator.isCurrent(sessionEpoch)) {
                syncStatus = "Saved drafts could not be read; refusing to overwrite them"
            }
        } else if (workspaceCoordinator.isCurrent(sessionEpoch)) {
            triggerSync(extraDrafts = persistedDrafts)
        }
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val isWide = maxWidth >= 600.dp

        val mainContent: @Composable () -> Unit = {
            when (destination) {
                TopDestination.NOTEBOOKS -> NotesWorkspace(
                    isWide = isWide,
                    snapshots = snapshots,
                    selectedNotebookId = selectedNotebookId,
                    selectedSectionId = selectedSectionId,
                    selectedPageId = selectedPageId,
                    syncStatus = syncStatus ?: draftPersistenceError,
                    pendingCount = pendingCount,
                    drafts = drafts,
                    onDraftChange = { key, draft -> onDraftChange(sessionEpoch, key, draft) },
                    onSelectNotebook = { id ->
                        selectedNotebookId = id
                        val snap = snapshots.firstOrNull { it.notebook.id == id }
                        selectedSectionId = snap?.sections?.firstOrNull()?.id ?: NotebookHierarchy.QUICK_NOTES
                        selectedPageId = null
                    },
                    onSelectSection = { sec ->
                        selectedSectionId = sec
                        selectedPageId = null
                    },
                    onSelectPage = { pageId -> selectedPageId = pageId },
                    onRefresh = { triggerSync() },
                    onCreateNotebook = { name ->
                        scope.launch {
                            syncStatus = "Creating notebook…"
                            try {
                                val (nb, updated, nextPending) = workspaceCoordinator.run(sessionEpoch) { isStillCurrent ->
                                    withContext(Dispatchers.IO) {
                                        val cached = loadCachedWorkspaceOrThrow()
                                        val base = cached?.snapshots ?: snapshots
                                        withEngine(cached) { engine ->
                                            val createdNb = engine.createNotebook(creds, name)
                                            val next = base + createdNb
                                            persistCache(next, engine, isStillCurrent)
                                            Triple(createdNb, next, engine.pendingEditsSnapshot().size)
                                        } ?: error("Encryption identity not unlocked")
                                    }
                                } ?: return@launch
                                snapshots = updated
                                pendingCount = nextPending
                                selectedNotebookId = nb.notebook.id
                                selectedSectionId = NotebookHierarchy.QUICK_NOTES
                                selectedPageId = null
                                syncStatus = null
                            } catch (e: Exception) {
                                if (workspaceCoordinator.isCurrent(sessionEpoch)) {
                                    syncStatus = e.message ?: "Could not create notebook"
                                }
                            }
                        }
                    },
                    onCreateSection = { containerId, title ->
                        scope.launch {
                            if (containerId == NotesSyncEngine.LOCAL_RECOVERY_CONTAINER_ID) {
                                syncStatus = "Recovered notes are read-only; copy content into another notebook or delete to dismiss"
                                return@launch
                            }
                            try {
                                val (sec, updated, nextPending) = workspaceCoordinator.run(sessionEpoch) { isStillCurrent ->
                                    withContext(Dispatchers.IO) {
                                        val cached = loadCachedWorkspaceOrThrow()
                                        val base = cached?.snapshots ?: snapshots
                                        withEngine(cached) { engine ->
                                            val snap = base.first { it.notebook.id == containerId }
                                            val lastOrder = snap.sections.lastOrNull()?.order
                                            val created = engine.createSection(creds, containerId, title, afterOrder = lastOrder)
                                            val next = base.map {
                                                if (it.notebook.id == containerId) it.copy(sections = it.sections + created) else it
                                            }
                                            persistCache(next, engine, isStillCurrent)
                                            Triple(created, next, engine.pendingEditsSnapshot().size)
                                        } ?: error("Encryption identity not unlocked")
                                    }
                                } ?: return@launch
                                snapshots = updated
                                pendingCount = nextPending
                                selectedSectionId = sec.id
                            } catch (e: Exception) {
                                if (workspaceCoordinator.isCurrent(sessionEpoch)) {
                                    syncStatus = e.message ?: "Could not create section"
                                }
                            }
                        }
                    },
                    onCreatePage = { containerId, sectionId ->
                        scope.launch {
                            if (containerId == NotesSyncEngine.LOCAL_RECOVERY_CONTAINER_ID) {
                                syncStatus = "Recovered notes are read-only; copy content into another notebook or delete to dismiss"
                                return@launch
                            }
                            try {
                                val (page, updated, nextPending) = workspaceCoordinator.run(sessionEpoch) { isStillCurrent ->
                                    withContext(Dispatchers.IO) {
                                        val cached = loadCachedWorkspaceOrThrow()
                                        val base = cached?.snapshots ?: snapshots
                                        withEngine(cached) { engine ->
                                            val snap = base.first { it.notebook.id == containerId }
                                            val existing = NotebookHierarchy.pagesInSection(snap.pages, snap.sections, sectionId)
                                            val created = engine.createPage(
                                                creds = creds,
                                                containerId = containerId,
                                                sectionId = sectionId,
                                                title = "",
                                                afterOrder = existing.lastOrNull()?.order,
                                            )
                                            val next = base.map {
                                                if (it.notebook.id == containerId) it.copy(pages = it.pages + created) else it
                                            }
                                            persistCache(next, engine, isStillCurrent)
                                            Triple(created, next, engine.pendingEditsSnapshot().size)
                                        } ?: error("Encryption identity not unlocked")
                                    }
                                } ?: return@launch
                                snapshots = updated
                                pendingCount = nextPending
                                selectedPageId = page.id
                            } catch (e: Exception) {
                                if (workspaceCoordinator.isCurrent(sessionEpoch)) {
                                    syncStatus = e.message ?: "Could not create page"
                                }
                            }
                        }
                    },
                    onSavePage = { containerId, edited, submittedDraft ->
                        scope.launch {
                            if (containerId == NotesSyncEngine.LOCAL_RECOVERY_CONTAINER_ID) {
                                syncStatus = "Recovered notes are read-only; copy content into another notebook or delete to dismiss"
                                return@launch
                            }
                            var pendingAfterCheckpoint: Int? = null
                            var snapshotsAfterCheckpoint: List<NotebookSnapshot>? = null
                            try {
                                val (nextSnapshots, nextPending, resultPair) = workspaceCoordinator.run(sessionEpoch) { isStillCurrent ->
                                    withContext(Dispatchers.IO) {
                                        val cached = loadCachedWorkspaceOrThrow()
                                        val base = cached?.snapshots ?: snapshots
                                        withEngine(cached) { engine ->
                                            val outcome = engine.savePage(
                                                creds = creds,
                                                containerId = containerId,
                                                page = edited,
                                                onConflictCheckpoint = { createdCopies ->
                                                    pendingAfterCheckpoint = engine.pendingEditsSnapshot().size
                                                    val withCopies = NotesSyncEngine.mergeRecoveredPages(
                                                        snapshots = base,
                                                        containerId = containerId,
                                                        pages = createdCopies,
                                                    )
                                                    snapshotsAfterCheckpoint = withCopies
                                                    persistCache(withCopies, engine, isStillCurrent)
                                                },
                                            )
                                            when (outcome) {
                                                is PageSaveOutcome.Saved -> {
                                                    val updated = base.map { s ->
                                                        if (s.notebook.id != containerId) s
                                                        else s.copy(pages = s.pages.map { if (it.id == edited.id) outcome.page else it })
                                                    }
                                                    persistCache(updated, engine, isStillCurrent)
                                                    Triple(updated, engine.pendingEditsSnapshot().size, null to outcome.page.version)
                                                }
                                                is PageSaveOutcome.RecoveredConflict -> {
                                                    val withServerPage = base.map { s ->
                                                        if (s.notebook.id != containerId) s
                                                        else s.copy(pages = s.pages.map { if (it.id == edited.id) outcome.serverPage else it })
                                                    }
                                                    val updated = NotesSyncEngine.mergeRecoveredPages(
                                                        snapshots = withServerPage,
                                                        containerId = containerId,
                                                        pages = outcome.conflictCopies,
                                                    )
                                                    persistCache(updated, engine, isStillCurrent)
                                                    Triple(
                                                        updated,
                                                        engine.pendingEditsSnapshot().size,
                                                        "Conflict detected: saved a sibling conflict copy" to null,
                                                    )
                                                }
                                                is PageSaveOutcome.QueuedOffline -> {
                                                    val updated = base.map { s ->
                                                        if (s.notebook.id != containerId) s
                                                        else s.copy(pages = s.pages.map { if (it.id == edited.id) edited else it })
                                                    }
                                                    persistCache(updated, engine, isStillCurrent)
                                                    Triple(
                                                        updated,
                                                        engine.pendingEditsSnapshot().size,
                                                        "Saved offline; will sync when online" to null,
                                                    )
                                                }
                                            }
                                        } ?: error("Encryption identity not unlocked")
                                    }
                                } ?: return@launch
                                onDraftSaved(sessionEpoch, DraftKey(containerId, edited.id), submittedDraft, resultPair.second)
                                snapshots = nextSnapshots
                                pendingCount = nextPending
                                syncStatus = resultPair.first
                            } catch (e: Exception) {
                                if (workspaceCoordinator.isCurrent(sessionEpoch)) {
                                    snapshotsAfterCheckpoint?.let { snapshots = it }
                                    pendingAfterCheckpoint?.let { pendingCount = it }
                                    syncStatus = e.message ?: "Could not save page"
                                }
                            }
                        }
                    },
                    onDeletePage = { containerId, pageId ->
                        scope.launch {
                            try {
                                val currentDrafts = latestDraftsState.value
                                val dismissedDraftKeys = mutableListOf<DraftKey>()
                                val (updated, nextPending) = workspaceCoordinator.run(sessionEpoch) { isStillCurrent ->
                                    withContext(Dispatchers.IO) {
                                        val cached = loadCachedWorkspaceOrThrow()
                                        val base = cached?.snapshots ?: snapshots
                                        withEngine(cached) { engine ->
                                            val next = if (containerId == NotesSyncEngine.LOCAL_RECOVERY_CONTAINER_ID) {
                                                val sourceKey = NotesSyncEngine.parseRecoveryPageId(pageId)
                                                if (sourceKey != null) {
                                                    engine.dismissRejectedEdit(sourceKey.containerId, sourceKey.pageId)
                                                    engine.discardPendingEdits(sourceKey.containerId, sourceKey.pageId)
                                                    dismissedDraftKeys.add(sourceKey)
                                                } else {
                                                    engine.dismissRejectedEdit(pageId)
                                                    engine.discardPendingEdits(pageId)
                                                    val nonRecoveryPages = base
                                                        .filterNot { it.notebook.id == NotesSyncEngine.LOCAL_RECOVERY_CONTAINER_ID }
                                                        .flatMap { snap -> snap.pages.map { DraftKey(snap.notebook.id, it.id) } }
                                                        .toSet()
                                                    dismissedDraftKeys.addAll(
                                                        currentDrafts.keys.filter { it.pageId == pageId && it !in nonRecoveryPages },
                                                    )
                                                }
                                                dismissedDraftKeys.add(DraftKey(containerId, pageId))
                                                NotesSyncEngine.applyOfflineOverlays(
                                                    snapshots = base,
                                                    pendingEdits = engine.pendingEditsSnapshot(),
                                                    rejectedEdits = engine.rejectedEditsSnapshot(),
                                                    drafts = currentDrafts - dismissedDraftKeys.toSet(),
                                                )
                                            } else {
                                                engine.deleteObject(creds, pageId)
                                                engine.discardPendingEdits(containerId, pageId)
                                                dismissedDraftKeys.add(DraftKey(containerId, pageId))
                                                base.map { s ->
                                                    if (s.notebook.id != containerId) s
                                                    else s.copy(pages = s.pages.filterNot { it.id == pageId })
                                                }
                                            }
                                            persistCache(next, engine, isStillCurrent)
                                            next to engine.pendingEditsSnapshot().size
                                        } ?: error("Encryption identity not unlocked")
                                    }
                                } ?: return@launch
                                dismissedDraftKeys.distinct().forEach { key ->
                                    onDraftDeleted(sessionEpoch, key)
                                }
                                snapshots = updated
                                pendingCount = nextPending
                                if (selectedPageId == pageId) selectedPageId = null
                                if (selectedNotebookId != null && updated.none { it.notebook.id == selectedNotebookId }) {
                                    selectedNotebookId = updated.firstOrNull()?.notebook?.id
                                    selectedSectionId = updated.firstOrNull()?.sections?.firstOrNull()?.id
                                        ?: NotebookHierarchy.QUICK_NOTES
                                }
                            } catch (e: Exception) {
                                if (workspaceCoordinator.isCurrent(sessionEpoch)) {
                                    syncStatus = e.message ?: "Could not delete page"
                                }
                            }
                        }
                    },
                )

                TopDestination.SEARCH -> SearchScreen(
                    snapshots = snapshots,
                    onSelectHit = { hit ->
                        selectedNotebookId = hit.containerId
                        selectedSectionId = hit.sectionId
                        selectedPageId = hit.pageId
                        destination = TopDestination.NOTEBOOKS
                    },
                )
            }
        }

        if (isWide) {
            val rail: @Composable () -> Unit = {
                NavigationRail(
                    containerColor = MaterialTheme.colorScheme.surface,
                    modifier = Modifier.fillMaxHeight(),
                ) {
                    NavigationRailItem(
                        selected = destination == TopDestination.NOTEBOOKS,
                        onClick = { destination = TopDestination.NOTEBOOKS },
                        icon = { Icon(Icons.Rounded.Book, contentDescription = null) },
                        label = { Text(stringResource(R.string.nav_notebooks)) },
                    )
                    NavigationRailItem(
                        selected = destination == TopDestination.SEARCH,
                        onClick = { destination = TopDestination.SEARCH },
                        icon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                        label = { Text(stringResource(R.string.nav_search)) },
                    )
                    Spacer(Modifier.weight(1f))
                }
            }
            Scaffold(containerColor = MaterialTheme.colorScheme.background) { innerPadding ->
                Row(modifier = Modifier.fillMaxSize().padding(innerPadding)) {
                    if (!railOnRight) {
                        rail()
                        VerticalDivider(color = MaterialTheme.colorScheme.outline)
                    }
                    Column(modifier = Modifier.weight(1f).fillMaxHeight()) {
                        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                            mainContent()
                        }
                        AccountFooter(
                            account = account,
                            onOpenSettings = onOpenSettings,
                            onSignOut = onSignOut,
                        )
                    }
                    if (railOnRight) {
                        VerticalDivider(color = MaterialTheme.colorScheme.outline)
                        rail()
                    }
                }
            }
        } else {
            Scaffold(
                containerColor = MaterialTheme.colorScheme.background,
                bottomBar = {
                    Column {
                        AccountFooter(
                            account = account,
                            onOpenSettings = onOpenSettings,
                            onSignOut = onSignOut,
                        )
                        NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                            NavigationBarItem(
                                selected = destination == TopDestination.NOTEBOOKS,
                                onClick = { destination = TopDestination.NOTEBOOKS },
                                icon = { Icon(Icons.Rounded.Book, contentDescription = null) },
                                label = { Text(stringResource(R.string.nav_notebooks)) },
                            )
                            NavigationBarItem(
                                selected = destination == TopDestination.SEARCH,
                                onClick = { destination = TopDestination.SEARCH },
                                icon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                                label = { Text(stringResource(R.string.nav_search)) },
                            )
                        }
                    }
                },
            ) { innerPadding ->
                Box(modifier = Modifier.fillMaxSize().padding(innerPadding)) {
                    mainContent()
                }
            }
        }
    }
}

@Composable
private fun AccountFooter(
    account: StoredAccount,
    onOpenSettings: () -> Unit,
    onSignOut: () -> Unit,
) {
    HorizontalDivider(color = MaterialTheme.colorScheme.outline)
    Surface(color = MaterialTheme.colorScheme.surface) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = account.username.ifBlank { account.origin.removePrefix("https://") },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = account.role,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            IconButton(onClick = onOpenSettings) {
                Icon(
                    imageVector = Icons.Rounded.Settings,
                    contentDescription = stringResource(R.string.action_settings),
                )
            }
            IconButton(onClick = onSignOut) {
                Icon(
                    imageVector = Icons.AutoMirrored.Rounded.Logout,
                    contentDescription = stringResource(R.string.action_sign_out),
                )
            }
        }
    }
}
