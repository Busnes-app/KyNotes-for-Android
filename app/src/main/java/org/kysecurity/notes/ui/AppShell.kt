package org.kysecurity.notes.ui

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Logout
import androidx.compose.material.icons.rounded.Book
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.kysecurity.notes.BuildConfig
import org.kysecurity.notes.R
import org.kysecurity.notes.core.ColleagueKey
import org.kysecurity.notes.core.CreatedShareLink
import org.kysecurity.notes.core.DecryptedAttachment
import org.kysecurity.notes.core.DemoNotes
import org.kysecurity.notes.core.DraftKey
import org.kysecurity.notes.core.NoteBlock
import org.kysecurity.notes.core.NoteDocument
import org.kysecurity.notes.core.NotePage
import org.kysecurity.notes.core.NotebookSummary
import org.kysecurity.notes.core.Section
import java.io.ByteArrayOutputStream
import java.util.concurrent.atomic.AtomicInteger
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
import org.kysecurity.notes.storage.AuthMode
import org.kysecurity.notes.storage.CacheLoadResult
import org.kysecurity.notes.storage.CachedWorkspace
import org.kysecurity.notes.storage.DocumentUriGuard
import org.kysecurity.notes.storage.DraftsLoadResult
import org.kysecurity.notes.storage.EncryptedNoteCache
import org.kysecurity.notes.storage.HeldIdentity
import org.kysecurity.notes.storage.StoredAccount
import org.kysecurity.notes.storage.TrustStore

private enum class TopDestination { NOTEBOOKS, SEARCH }

private data class SyncOutcome(
    val snapshots: List<NotebookSnapshot>,
    val pendingEdits: List<PendingEdit>,
    val allRejectedEdits: List<RejectedEdit>,
    val savedVersions: Map<DraftKey, Long>,
    val rejectedEdits: List<RejectedEdit>,
    val keyChanges: List<ColleagueKey> = emptyList(),
    val keptBack: String? = null,
    /** Set if a notebook's answer could not be accepted; the others synced. */
    val refused: String? = null,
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
    loadIdentity: () -> HeldIdentity?,
    noteCache: EncryptedNoteCache,
    trustStore: TrustStore,
    workspaceCoordinator: WorkspaceCoordinator = remember(noteCache) {
        WorkspaceCoordinator()
    },
    railOnRight: Boolean,
    drafts: Map<DraftKey, PageDraft> = emptyMap(),
    /** The draft as it is this moment. [drafts] is only as new as the last frame. */
    liveDraft: (DraftKey) -> PageDraft? = { drafts[it] },
    draftPersistenceError: String? = null,
    onRestoreDrafts: (Long, Map<DraftKey, PageDraft>) -> Unit = { _, _ -> },
    onDraftChange: (Long, DraftKey, PageDraft) -> Unit = { _, _, _ -> },
    onDraftSaved: (Long, DraftKey, PageDraft?, Long?) -> Unit = { _, _, _, _ -> },
    onDraftDeleted: (Long, DraftKey) -> Unit = { _, _ -> },
    onDraftsFlushed: (Long, Map<DraftKey, Long>) -> Unit = { _, _ -> },
    /** Raised when something outside asks for a sync, such as a key trusted in Settings. */
    syncRequest: Int = 0,
    /** Shown instead of the notes while it is set. The open note, the selection and a sync under way stay. */
    settings: (@Composable () -> Unit)? = null,
    onOpenSettings: () -> Unit,
    onSignOut: () -> Unit,
) {
    val isDemo = account.authMode == AuthMode.DEMO
    val accountKey = remember(account.origin, account.userId, account.sessionCookie, account.deviceId, account.authMode) {
        Triple(account.origin, account.userId, account.sessionCookie.ifBlank { account.deviceId.ifBlank { account.authMode.name } })
    }
    val demoIdGen = remember(accountKey) { AtomicInteger(100) }
    val sessionEpoch = remember(accountKey, workspaceCoordinator) { workspaceCoordinator.currentEpoch() }
    var destination by remember(accountKey) { mutableStateOf(TopDestination.NOTEBOOKS) }
    var snapshots by remember(accountKey) { mutableStateOf<List<NotebookSnapshot>>(emptyList()) }
    var selectedNotebookId by remember(accountKey) { mutableStateOf<String?>(null) }
    var selectedSectionId by remember(accountKey) { mutableStateOf(NotebookHierarchy.QUICK_NOTES) }
    var selectedPageId by remember(accountKey) { mutableStateOf<String?>(null) }
    var syncStatus by remember(accountKey) { mutableStateOf<String?>(null) }
    var pendingCount by remember(accountKey) { mutableStateOf(0) }
    var createdShareLink by remember(accountKey) { mutableStateOf<CreatedShareLink?>(null) }
    var attachmentContainerId by rememberSaveable(accountKey.first, accountKey.second, accountKey.third) {
        mutableStateOf<String?>(null)
    }
    var attachmentPageId by rememberSaveable(accountKey.first, accountKey.second, accountKey.third) {
        mutableStateOf<String?>(null)
    }
    var attachmentPageVersion by rememberSaveable(accountKey.first, accountKey.second, accountKey.third) {
        mutableStateOf(0L)
    }
    var pendingSaveContainerId by rememberSaveable(accountKey.first, accountKey.second, accountKey.third) {
        mutableStateOf<String?>(null)
    }
    var pendingSavePageId by rememberSaveable(accountKey.first, accountKey.second, accountKey.third) {
        mutableStateOf<String?>(null)
    }
    var pendingSaveAttachmentId by rememberSaveable(accountKey.first, accountKey.second, accountKey.third) {
        mutableStateOf<String?>(null)
    }
    var pendingSaveAttachmentName by rememberSaveable(accountKey.first, accountKey.second, accountKey.third) {
        mutableStateOf<String?>(null)
    }
    var pendingSaveAttachmentKeyGen by rememberSaveable(accountKey.first, accountKey.second, accountKey.third) {
        mutableStateOf(0L)
    }
    var pendingSaveAttachmentDigest by rememberSaveable(accountKey.first, accountKey.second, accountKey.third) {
        mutableStateOf<String?>(null)
    }
    var pageAttachments by remember(accountKey) { mutableStateOf<List<DecryptedAttachment>>(emptyList()) }
    // Changed colleague keys from the last sync; each is prompted once per session until trusted.
    var keyChangePrompts by remember(accountKey) { mutableStateOf<List<ColleagueKey>>(emptyList()) }
    val dismissedKeyChanges = remember(accountKey) { mutableSetOf<Triple<String, String?, Boolean>>() }
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val latestDraftsState = rememberUpdatedState(drafts)
    val latestSnapshotsState = rememberUpdatedState(snapshots)
    val latestAttachmentPageVersionState = rememberUpdatedState(attachmentPageVersion)

    val creds = remember(account, sessionEpoch) {
        SessionCredentials(
            origin = account.origin,
            pin = account.pin,
            sessionCookie = account.sessionCookie,
            csrfToken = account.csrfToken,
            deviceId = account.deviceId,
            deviceSecret = account.deviceSecret,
            isCurrent = { workspaceCoordinator.isCurrent(sessionEpoch) },
        )
    }

    fun <T> withEngine(cached: CachedWorkspace?, block: (NotesSyncEngine) -> T): T? {
        if (account.userId.isBlank()) return null
        val held = loadIdentity() ?: return null
        return held.use { identity ->
            val durableTrust = trustStore.load(account.origin, account.userId)
            NotesSyncEngine(
                client = notesClient,
                userId = identity.userId,
                identityDeviceId = identity.deviceId,
                orgId = identity.orgId,
                identity = identity.keyPair,
                trust = durableTrust,
                saveTrust = { trust ->
                    val stored = workspaceCoordinator.writeIfCurrent(sessionEpoch) {
                        trustStore.save(account.origin, account.userId, trust)
                    }
                    check(stored) { "The session ended" }
                },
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
                    // A sync outliving its session must not put old pins and floors over newer ones.
                    workspaceCoordinator.writeIfCurrent(sessionEpoch) {
                        trustStore.save(account.origin, account.userId, engine.trust)
                    }
                }
            }
        }
    }

    fun persistCache(
        nextSnapshots: List<NotebookSnapshot>,
        engine: NotesSyncEngine,
    ) {
        if (account.userId.isNotBlank()) {
            workspaceCoordinator.writeIfCurrent(sessionEpoch) {
                // The queue is stored even if the trust state can't be: a waiting edit must not depend on it.
                val trustSaved = runCatching { trustStore.save(account.origin, account.userId, engine.trust) }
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
                trustSaved.getOrThrow()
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
        if (isDemo) {
            syncStatus = null
            return
        }
        scope.launch {
            syncStatus = "Syncing…"
            val initialDrafts = PageDrafts.mergePreservingExisting(latestDraftsState.value, extraDrafts)
            val initialSnapshots = snapshots
            var partialOutcome: SyncOutcome? = null
            fun publishOutcome(result: SyncOutcome): List<NotebookSnapshot> {
                if (result.savedVersions.isNotEmpty()) {
                    onDraftsFlushed(sessionEpoch, result.savedVersions)
                }
                // Read the latest recomposed drafts after network work so edits typed while sync
                // was in flight are never dropped or overwritten by older rejected queued payloads.
                val liveDraftsAfterSync = PageDrafts.mergePreservingExisting(latestDraftsState.value, extraDrafts)
                val reconciled = PageDrafts.reconcileAfterSync(
                    liveDrafts = liveDraftsAfterSync,
                    savedVersions = result.savedVersions,
                    rejectedEdits = result.rejectedEdits,
                )
                if (reconciled.newlyPreserved.isNotEmpty()) {
                    onRestoreDrafts(sessionEpoch, reconciled.newlyPreserved)
                }
                val finalSnapshots = NotesSyncEngine.applyOfflineOverlays(
                    snapshots = result.snapshots,
                    pendingEdits = result.pendingEdits,
                    rejectedEdits = result.allRejectedEdits,
                    drafts = reconciled.mergedDrafts,
                )
                snapshots = finalSnapshots
                pendingCount = result.pendingEdits.size
                return finalSnapshots
            }
            var published = emptyList<NotebookSnapshot>()
            try {
                val outcome = workspaceCoordinator.run(sessionEpoch) {
                    withContext(Dispatchers.IO) {
                        val cached = loadCachedWorkspaceOrThrow()
                        withEngine(cached) { engine ->
                            val flush = engine.flushPendingEditsDetailed(creds) { partial ->
                                val baseWithFlushed = NotesSyncEngine.applyFlushedPages(
                                    snapshots = cached?.snapshots ?: initialSnapshots,
                                    savedPages = partial.savedPages,
                                    createdCopies = partial.createdCopies,
                                )
                                val currentPending = engine.pendingEditsSnapshot()
                                val currentAllRejected = engine.rejectedEditsSnapshot()
                                val checkpointSnapshots = NotesSyncEngine.applyOfflineOverlays(
                                    snapshots = baseWithFlushed,
                                    pendingEdits = currentPending,
                                    rejectedEdits = currentAllRejected,
                                    drafts = PageDrafts.afterFlushed(initialDrafts, partial.savedVersions),
                                )
                                partialOutcome = SyncOutcome(
                                    snapshots = checkpointSnapshots,
                                    pendingEdits = currentPending,
                                    allRejectedEdits = currentAllRejected,
                                    savedVersions = partial.savedVersions,
                                    rejectedEdits = partial.rejectedEdits,
                                )
                                persistCache(checkpointSnapshots, engine)
                            }
                            var refused: String? = null
                            val fresh = engine.syncAll(creds, partialOutcome?.snapshots ?: cached?.snapshots.orEmpty()) { id, _ ->
                                val kept = (partialOutcome?.snapshots ?: cached?.snapshots).orEmpty().firstOrNull { it.notebook.id == id }
                                refused = refused ?: if (kept == null) {
                                    "A notebook couldn't be checked and isn't shown."
                                } else {
                                    "“${kept.notebook.name}” couldn't be checked. It stays as this phone last had it."
                                }
                                kept
                            }
                            val overlaidFresh = NotesSyncEngine.applyOfflineOverlays(
                                snapshots = fresh,
                                pendingEdits = engine.pendingEditsSnapshot(),
                                rejectedEdits = engine.rejectedEditsSnapshot(),
                                drafts = PageDrafts.afterFlushed(initialDrafts, flush.savedVersions),
                            )
                            persistCache(overlaidFresh, engine)
                            SyncOutcome(
                                snapshots = overlaidFresh,
                                pendingEdits = engine.pendingEditsSnapshot(),
                                allRejectedEdits = engine.rejectedEditsSnapshot(),
                                savedVersions = flush.savedVersions,
                                rejectedEdits = flush.rejectedEdits,
                                keyChanges = engine.colleagueKeys().filter { it.changedTo != null },
                                keptBack = flush.keptBack,
                                refused = refused,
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
                    }.also { if (workspaceCoordinator.isCurrent(sessionEpoch)) published = publishOutcome(it) }
                } ?: return@launch
                val finalSnapshots = published
                keyChangePrompts = outcome.keyChanges
                if ((selectedNotebookId == null || finalSnapshots.none { it.notebook.id == selectedNotebookId }) && finalSnapshots.isNotEmpty()) {
                    selectedNotebookId = finalSnapshots.first().notebook.id
                    selectedSectionId = finalSnapshots.first().sections.firstOrNull()?.id ?: NotebookHierarchy.QUICK_NOTES
                    selectedPageId = null
                }
                val recoveredCopies = outcome.rejectedEdits.count { it.recoveredPageId != null }
                val locallyPreserved = outcome.rejectedEdits.count { it.recoveredPageId == null }
                val waiting = finalSnapshots.firstOrNull { it.waitsForKey }
                syncStatus = when {
                    outcome.keptBack != null -> "An edit isn't saved on the server yet: ${outcome.keptBack}"
                    locallyPreserved > 0 && recoveredCopies > 0 ->
                        "$recoveredCopies offline edit(s) recovered as copies; $locallyPreserved preserved in Recovered Offline Edits"
                    locallyPreserved > 0 ->
                        "$locallyPreserved offline edit(s) preserved in Recovered Offline Edits"
                    recoveredCopies > 0 ->
                        "$recoveredCopies offline edit(s) recovered as copies after remote deletion"
                    outcome.refused != null -> outcome.refused
                    waiting != null -> "“${waiting.notebook.name}” isn't up to date yet. ${NotesSyncEngine.NEWEST_KEY_MISSING}"
                    else -> null
                }
            } catch (e: Exception) {
                if (workspaceCoordinator.isCurrent(sessionEpoch)) {
                    partialOutcome?.let { publishOutcome(it) }
                    syncStatus = e.message ?: "Offline (showing encrypted cache)"
                }
            }
        }
    }

    LaunchedEffect(accountKey, sessionEpoch) {
        if (isDemo) {
            val seeded = DemoNotes.initialSnapshots(BuildConfig.BRAND_NAME)
            snapshots = seeded
            pendingCount = 0
            syncStatus = null
            selectedNotebookId = seeded.firstOrNull()?.notebook?.id
            selectedSectionId = seeded.firstOrNull()?.sections?.firstOrNull()?.id ?: NotebookHierarchy.QUICK_NOTES
            selectedPageId = null
            return@LaunchedEffect
        }
        val draftsLoad = workspaceCoordinator.runDraft(sessionEpoch) {
            withContext(Dispatchers.IO) {
                account.userId.takeIf { it.isNotBlank() }
                    ?.let { noteCache.loadDraftsStrict(account.origin, it) }
                    ?: DraftsLoadResult.Absent
            }
        }
        val persistedDrafts = (draftsLoad as? DraftsLoadResult.Loaded)?.drafts.orEmpty()
        if (persistedDrafts.isNotEmpty()) {
            onRestoreDrafts(sessionEpoch, persistedDrafts)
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

    val syncRequestAtStart = remember(accountKey) { syncRequest }
    LaunchedEffect(syncRequest) { if (syncRequest != syncRequestAtStart) triggerSync() }

    LaunchedEffect(accountKey, sessionEpoch, attachmentContainerId, attachmentPageId) {
        val cid = attachmentContainerId
        val pid = attachmentPageId
        if (cid == null || pid == null) {
            pageAttachments = emptyList()
            return@LaunchedEffect
        }
        if (isDemo) {
            pageAttachments = emptyList()
            return@LaunchedEffect
        }
        pageAttachments = emptyList()
        try {
            val loaded = workspaceCoordinator.run(sessionEpoch) {
                withContext(Dispatchers.IO) {
                    val cached = noteCache.load(account.origin, account.userId)
                    withEngine(cached) { engine ->
                        engine.listAttachments(creds, cid, pid, cached.page(cid, pid))
                    } ?: emptyList()
                }
            } ?: return@LaunchedEffect
            if (attachmentContainerId == cid && attachmentPageId == pid) {
                pageAttachments = loaded
            }
        } catch (e: Exception) {
            if (workspaceCoordinator.isCurrent(sessionEpoch)) {
                syncStatus = e.message ?: "Could not load attachments"
            }
        }
    }

    val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (isDemo) {
            syncStatus = "Attachments are disabled in offline demo mode"
            return@rememberLauncherForActivityResult
        }
        val cid = attachmentContainerId ?: return@rememberLauncherForActivityResult
        val pid = attachmentPageId ?: return@rememberLauncherForActivityResult
        if (uri == null) return@rememberLauncherForActivityResult
        if (!DocumentUriGuard.isContentUri(uri)) {
            syncStatus = "Refused unsupported document URI"
            return@rememberLauncherForActivityResult
        }
        scope.launch {
            syncStatus = "Encrypting and uploading attachment…"
            try {
                val result = withContext(Dispatchers.IO) {
                    val contentUri = DocumentUriGuard.requireContentUri(uri)
                    val resolver = context.contentResolver
                    val mime = resolver.getType(contentUri) ?: "application/octet-stream"
                    var displayName = "attachment"
                    resolver.query(contentUri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                        if (c.moveToFirst()) {
                            c.getString(0)?.takeIf { it.isNotBlank() }?.let { displayName = it }
                        }
                    }
                    val maxBytes = 16 * 1024 * 1024
                    val bytes = DocumentUriGuard.openContentInputStream(resolver, contentUri)?.use { stream ->
                        val out = ByteArrayOutputStream()
                        val buf = ByteArray(8192)
                        var total = 0
                        while (true) {
                            val n = stream.read(buf)
                            if (n < 0) break
                            total += n
                            if (total > maxBytes) error("Attachment exceeds 16 MiB limit")
                            out.write(buf, 0, n)
                        }
                        out.toByteArray()
                    } ?: error("Could not read selected file")
                    workspaceCoordinator.run(sessionEpoch) {
                        val cached = noteCache.load(account.origin, account.userId)
                        val cachedVersion = cached?.snapshots
                            ?.firstOrNull { it.notebook.id == cid }
                            ?.pages
                            ?.firstOrNull { it.id == pid }
                            ?.version
                        val liveVersion = latestSnapshotsState.value
                            .firstOrNull { it.notebook.id == cid }
                            ?.pages
                            ?.firstOrNull { it.id == pid }
                            ?.version
                        val fallbackVersion = latestAttachmentPageVersionState.value
                        val resolvedVersion = listOfNotNull(
                            cachedVersion,
                            liveVersion,
                            fallbackVersion.takeIf { it > 0L },
                        ).maxOrNull() ?: fallbackVersion
                        withEngine(cached) { engine ->
                            val added = engine.uploadAttachment(
                                creds = creds,
                                containerId = cid,
                                pageId = pid,
                                pageVersion = resolvedVersion,
                                name = displayName,
                                mimeType = mime,
                                plaintextBytes = bytes,
                            )
                            val list = engine.listAttachments(creds, cid, pid, cached.page(cid, pid))
                            added to list
                        } ?: error("Encryption identity not unlocked")
                    }
                } ?: return@launch
                val (uploaded, refreshed) = result
                if (attachmentContainerId == cid && attachmentPageId == pid) {
                    pageAttachments = refreshed
                }
                syncStatus = "Attached ${uploaded.name}"
            } catch (e: Exception) {
                if (workspaceCoordinator.isCurrent(sessionEpoch)) {
                    syncStatus = e.message ?: "Could not upload attachment"
                }
            }
        }
    }

    val saveFilePicker = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("*/*")) { uri ->
        val cid = pendingSaveContainerId
        val pid = pendingSavePageId
        val attId = pendingSaveAttachmentId
        val attName = pendingSaveAttachmentName ?: "attachment"
        val keyGen = pendingSaveAttachmentKeyGen
        val digest = pendingSaveAttachmentDigest
        pendingSaveContainerId = null
        pendingSavePageId = null
        pendingSaveAttachmentId = null
        pendingSaveAttachmentName = null
        pendingSaveAttachmentKeyGen = 0L
        pendingSaveAttachmentDigest = null
        if (uri == null || cid == null || pid == null || attId == null || keyGen <= 0L) {
            return@rememberLauncherForActivityResult
        }
        if (!DocumentUriGuard.isContentUri(uri)) {
            syncStatus = "Refused unsupported save destination"
            return@rememberLauncherForActivityResult
        }
        scope.launch {
            syncStatus = "Downloading and decrypting $attName…"
            try {
                val saved = workspaceCoordinator.run(sessionEpoch) {
                    withContext(Dispatchers.IO) {
                        val contentUri = DocumentUriGuard.requireContentUri(uri)
                        val cached = noteCache.load(account.origin, account.userId)
                        val plaintext = withEngine(cached) { engine ->
                            engine.downloadAttachment(
                                creds = creds,
                                containerId = cid,
                                pageId = pid,
                                page = cached.page(cid, pid),
                                attachmentId = attId,
                                keyGeneration = keyGen,
                                expectedCiphertextDigest = digest,
                            )
                        } ?: error("Encryption identity not unlocked")
                        DocumentUriGuard.openContentOutputStream(context.contentResolver, contentUri)?.use { out ->
                            out.write(plaintext)
                            out.flush()
                        } ?: error("Could not write destination file")
                        attName
                    }
                } ?: return@launch
                syncStatus = "Saved $saved"
            } catch (e: Exception) {
                if (workspaceCoordinator.isCurrent(sessionEpoch)) {
                    syncStatus = e.message ?: "Could not save attachment"
                }
            }
        }
    }

    if (settings != null) {
        settings()
        return
    }

    keyChangePrompts.firstOrNull { Triple(it.userId, it.changedTo, it.isNew) !in dismissedKeyChanges }?.let { row ->
        val notSaved = stringResource(R.string.keys_changed_again)
        fun dismiss() {
            dismissedKeyChanges += Triple(row.userId, row.changedTo, row.isNew)
            keyChangePrompts = keyChangePrompts.toList()
        }
        KeyChangeDialog(
            row = row,
            onTrust = {
                dismiss()
                scope.launch {
                    val keys = LiveColleagueKeys(account, notesClient, loadIdentity, trustStore, workspaceCoordinator)
                    if (runCatching { keys.trustNewKey(row) }.getOrDefault(false)) triggerSync() else syncStatus = notSaved
                }
            },
            onDismiss = { dismiss() },
        )
    }

    createdShareLink?.let { link ->
        val copiedMsg = stringResource(R.string.notes_share_copied)
        AlertDialog(
            onDismissRequest = { createdShareLink = null },
            title = { Text(stringResource(R.string.notes_share_dialog_title)) },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 320.dp)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = stringResource(R.string.notes_share_dialog_hint),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    OutlinedTextField(
                        value = link.url,
                        onValueChange = {},
                        readOnly = true,
                        maxLines = 3,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                        val clip = ClipData.newPlainText("Encrypted note share link", link.url)
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            clip.description.extras = PersistableBundle().apply {
                                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                            }
                        }
                        cm?.setPrimaryClip(clip)
                        syncStatus = copiedMsg
                        createdShareLink = null
                    },
                ) {
                    Text(stringResource(R.string.notes_copy_link))
                }
            },
            dismissButton = {
                TextButton(onClick = { createdShareLink = null }) {
                    Text(stringResource(R.string.notes_close))
                }
            },
        )
    }

    val activeAttachmentContainerId = attachmentContainerId
    val activeAttachmentPageId = attachmentPageId
    if (activeAttachmentContainerId != null && activeAttachmentPageId != null) {
        AlertDialog(
            onDismissRequest = {
                attachmentContainerId = null
                attachmentPageId = null
                attachmentPageVersion = 0L
            },
            title = { Text(stringResource(R.string.notes_attachments)) },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 320.dp)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    if (pageAttachments.isEmpty()) {
                        Text(
                            text = stringResource(R.string.notes_attachments_empty),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    } else {
                        for (att in pageAttachments) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(att.name, style = MaterialTheme.typography.bodyMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    Text("${att.mimeType} · ${att.plaintextSize} B", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                                IconButton(
                                    onClick = {
                                        val suggestedName = att.name
                                            .replace('/', '_')
                                            .replace('\\', '_')
                                            .filterNot { it.isISOControl() }
                                            .ifBlank { "attachment" }
                                        pendingSaveContainerId = activeAttachmentContainerId
                                        pendingSavePageId = activeAttachmentPageId
                                        pendingSaveAttachmentId = att.id
                                        pendingSaveAttachmentName = suggestedName
                                        pendingSaveAttachmentKeyGen = att.keyGeneration
                                        pendingSaveAttachmentDigest = att.ciphertextDigest
                                        saveFilePicker.launch(suggestedName)
                                    },
                                ) {
                                    Icon(Icons.Rounded.Download, contentDescription = stringResource(R.string.notes_save_attachment))
                                }
                                IconButton(
                                    onClick = {
                                        scope.launch {
                                            try {
                                                val remaining = workspaceCoordinator.run(sessionEpoch) {
                                                    withContext(Dispatchers.IO) {
                                                        val cached = noteCache.load(account.origin, account.userId)
                                                        withEngine(cached) { engine ->
                                                            engine.deleteAttachment(creds, activeAttachmentContainerId, activeAttachmentPageId, att.id)
                                                            engine.listAttachments(creds, activeAttachmentContainerId, activeAttachmentPageId, cached.page(activeAttachmentContainerId, activeAttachmentPageId))
                                                        } ?: emptyList()
                                                    }
                                                } ?: return@launch
                                                if (attachmentContainerId == activeAttachmentContainerId && attachmentPageId == activeAttachmentPageId) {
                                                    pageAttachments = remaining
                                                }
                                            } catch (e: Exception) {
                                                if (workspaceCoordinator.isCurrent(sessionEpoch)) {
                                                    syncStatus = e.message ?: "Could not delete attachment"
                                                }
                                            }
                                        }
                                    },
                                ) {
                                    Icon(Icons.Rounded.Delete, contentDescription = stringResource(R.string.notes_delete_attachment))
                                }
                            }
                        }
                    }
                }
            },
            confirmButton = {
                Button(onClick = { filePicker.launch(arrayOf("*/*")) }) {
                    Text(stringResource(R.string.notes_attach_file))
                }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        attachmentContainerId = null
                        attachmentPageId = null
                        attachmentPageVersion = 0L
                    },
                ) {
                    Text(stringResource(R.string.notes_close))
                }
            },
        )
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
                        if (isDemo) {
                            val id = "demo-nb-${demoIdGen.incrementAndGet()}"
                            val nb = NotebookSnapshot(
                                notebook = NotebookSummary(id, "personal", name.trim().ifBlank { "Untitled" }, 1L, 1L, 1L, 1L, true),
                                groups = emptyList(),
                                sections = emptyList(),
                                pages = emptyList(),
                            )
                            snapshots = snapshots + nb
                            selectedNotebookId = id
                            selectedSectionId = NotebookHierarchy.QUICK_NOTES
                            selectedPageId = null
                            return@NotesWorkspace
                        }
                        scope.launch {
                            syncStatus = "Creating notebook…"
                            try {
                                val (nb, updated, nextPending) = workspaceCoordinator.run(sessionEpoch) {
                                    withContext(Dispatchers.IO) {
                                        val cached = loadCachedWorkspaceOrThrow()
                                        val base = cached?.snapshots ?: snapshots
                                        withEngine(cached) { engine ->
                                            val createdNb = engine.createNotebook(creds, name)
                                            val next = base + createdNb
                                            persistCache(next, engine)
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
                        if (isDemo) {
                            val id = "demo-sec-${demoIdGen.incrementAndGet()}"
                            val created = Section(id, title.trim().ifBlank { "New section" }, "blue", "z${demoIdGen.get()}", null, 1L)
                            snapshots = snapshots.map { if (it.notebook.id == containerId) it.copy(sections = it.sections + created) else it }
                            selectedSectionId = id
                            return@NotesWorkspace
                        }
                        scope.launch {
                            if (containerId == NotesSyncEngine.LOCAL_RECOVERY_CONTAINER_ID) {
                                syncStatus = "Recovered notes are read-only; copy content into another notebook or delete to dismiss"
                                return@launch
                            }
                            try {
                                val (sec, updated, nextPending) = workspaceCoordinator.run(sessionEpoch) {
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
                                            persistCache(next, engine)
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
                        if (isDemo) {
                            val id = "demo-page-${demoIdGen.incrementAndGet()}"
                            val sec = sectionId.takeIf { it != NotebookHierarchy.QUICK_NOTES }
                            val created = NotePage(id, "", NoteDocument(blocks = listOf(NoteBlock())).toWireJson(), sec, "z${demoIdGen.get()}", 0, 1L, "2026-12-04T12:00:00Z", null)
                            snapshots = snapshots.map { if (it.notebook.id == containerId) it.copy(pages = it.pages + created) else it }
                            selectedPageId = id
                            return@NotesWorkspace
                        }
                        scope.launch {
                            if (containerId == NotesSyncEngine.LOCAL_RECOVERY_CONTAINER_ID) {
                                syncStatus = "Recovered notes are read-only; copy content into another notebook or delete to dismiss"
                                return@launch
                            }
                            try {
                                val (page, updated, nextPending) = workspaceCoordinator.run(sessionEpoch) {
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
                                            persistCache(next, engine)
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
                        if (isDemo) {
                            val saved = edited.copy(version = edited.version + 1L)
                            snapshots = snapshots.map { s ->
                                if (s.notebook.id != containerId) s
                                else s.copy(pages = s.pages.map { if (it.id == edited.id) saved else it })
                            }
                            onDraftSaved(sessionEpoch, DraftKey(containerId, edited.id), submittedDraft, saved.version)
                            return@NotesWorkspace
                        }
                        scope.launch {
                            if (containerId == NotesSyncEngine.LOCAL_RECOVERY_CONTAINER_ID) {
                                syncStatus = "Recovered notes are read-only; copy content into another notebook or delete to dismiss"
                                return@launch
                            }
                            var pendingAfterCheckpoint: Int? = null
                            var snapshotsAfterCheckpoint: List<NotebookSnapshot>? = null
                            try {
                                val draftKey = DraftKey(containerId, edited.id)
                                workspaceCoordinator.savePage(
                                    expectedEpoch = sessionEpoch,
                                    edited = edited,
                                    submitted = submittedDraft,
                                    current = { liveDraft(draftKey) },
                                    saved = { (nextSnapshots, nextPending, resultPair), sent ->
                                        onDraftSaved(sessionEpoch, draftKey, sent, resultPair.second)
                                        if (workspaceCoordinator.isCurrent(sessionEpoch)) {
                                            snapshots = nextSnapshots
                                            pendingCount = nextPending
                                            syncStatus = resultPair.first
                                        }
                                    },
                                    save = { page -> withContext(Dispatchers.IO) {
                                        val cached = loadCachedWorkspaceOrThrow()
                                        val base = cached?.snapshots ?: snapshots
                                        withEngine(cached) { engine ->
                                            val outcome = engine.savePage(
                                                creds = creds,
                                                containerId = containerId,
                                                page = page,
                                                onConflictCheckpoint = { createdCopies ->
                                                    pendingAfterCheckpoint = engine.pendingEditsSnapshot().size
                                                    val withCopies = NotesSyncEngine.mergeRecoveredPages(
                                                        snapshots = base,
                                                        containerId = containerId,
                                                        pages = createdCopies,
                                                    )
                                                    snapshotsAfterCheckpoint = withCopies
                                                    persistCache(withCopies, engine)
                                                },
                                            )
                                            when (outcome) {
                                                is PageSaveOutcome.Saved -> {
                                                    val updated = base.map { s ->
                                                        if (s.notebook.id != containerId) s
                                                        else s.copy(pages = s.pages.map { if (it.id == edited.id) outcome.page else it })
                                                    }
                                                    persistCache(updated, engine)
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
                                                    persistCache(updated, engine)
                                                    Triple(
                                                        updated,
                                                        engine.pendingEditsSnapshot().size,
                                                        "Conflict detected: saved a sibling conflict copy" to null,
                                                    )
                                                }
                                                is PageSaveOutcome.QueuedOffline -> {
                                                    val updated = base.map { s ->
                                                        if (s.notebook.id != containerId) s
                                                        else s.withWaiting(page)
                                                    }
                                                    persistCache(updated, engine)
                                                    Triple(
                                                        updated,
                                                        engine.pendingEditsSnapshot().size,
                                                        (outcome.reason?.let { "This edit is saved on this phone, but not on the server yet: $it" }
                                                            ?: "Saved offline; will sync when online") to null,
                                                    )
                                                }
                                            }
                                        } ?: error("Encryption identity not unlocked")
                                    } },
                                )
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
                        if (isDemo) {
                            onDraftDeleted(sessionEpoch, DraftKey(containerId, pageId))
                            snapshots = snapshots.map { s ->
                                if (s.notebook.id != containerId) s
                                else s.copy(pages = s.pages.filterNot { it.id == pageId })
                            }
                            if (selectedPageId == pageId) selectedPageId = null
                            return@NotesWorkspace
                        }
                        scope.launch {
                            try {
                                val currentDrafts = latestDraftsState.value
                                val dismissedDraftKeys = mutableListOf<DraftKey>()
                                val (updated, nextPending) = workspaceCoordinator.run(sessionEpoch) {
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
                                            persistCache(next, engine)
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
                    canShare = !account.hostedKeyring,
                    onCreateShareLink = { page ->
                        if (isDemo) {
                            createdShareLink = CreatedShareLink(
                                id = "demo-share",
                                token = "demo-preview-token",
                                url = "${DemoNotes.DEMO_ORIGIN}/share/demo-preview-token#demo-offline-key",
                                expiresAt = "2026-12-11T00:00:00Z",
                            )
                            return@NotesWorkspace
                        }
                        scope.launch {
                            syncStatus = "Sealing encrypted share link…"
                            try {
                                val created = workspaceCoordinator.run(sessionEpoch) {
                                    withContext(Dispatchers.IO) {
                                        val cached = noteCache.load(account.origin, account.userId)
                                        withEngine(cached) { engine ->
                                            engine.createShareLink(creds, page.title, page.body)
                                        } ?: error("Encryption identity not unlocked")
                                    }
                                } ?: return@launch
                                createdShareLink = created
                                syncStatus = null
                            } catch (e: Exception) {
                                if (workspaceCoordinator.isCurrent(sessionEpoch)) {
                                    syncStatus = e.message ?: "Could not create share link"
                                }
                            }
                        }
                    },
                    onOpenAttachments = { containerId, page ->
                        if (containerId == NotesSyncEngine.LOCAL_RECOVERY_CONTAINER_ID) {
                            syncStatus = "Attachments are unavailable for locally recovered notes"
                        } else {
                            attachmentContainerId = containerId
                            attachmentPageId = page.id
                            attachmentPageVersion = page.version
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

/** The page as this phone last opened it. */
private fun CachedWorkspace?.page(containerId: String, pageId: String): NotePage? =
    this?.snapshots?.firstOrNull { it.notebook.id == containerId }?.pages?.firstOrNull { it.id == pageId }
