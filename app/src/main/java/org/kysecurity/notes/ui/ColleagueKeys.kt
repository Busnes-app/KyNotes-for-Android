package org.kysecurity.notes.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Verified
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.layout.Row
import androidx.compose.ui.Alignment
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.kysecurity.notes.R
import org.kysecurity.notes.core.ColleagueKey
import org.kysecurity.notes.core.ColleagueKeySource
import org.kysecurity.notes.core.NotesClient
import org.kysecurity.notes.core.NotesSyncEngine
import org.kysecurity.notes.core.SessionCredentials
import org.kysecurity.notes.core.WorkspaceCoordinator
import org.kysecurity.notes.storage.HeldIdentity
import org.kysecurity.notes.storage.StoredAccount
import org.kysecurity.notes.storage.TrustStore

/** Colleague keys of the signed-in account, read and changed under the workspace lock so a sync cannot overwrite them. */
class LiveColleagueKeys(
    private val account: StoredAccount,
    private val notesClient: NotesClient,
    private val loadIdentity: () -> HeldIdentity?,
    private val trustStore: TrustStore,
    private val coordinator: WorkspaceCoordinator,
    private val onTrusted: () -> Unit = {},
) : ColleagueKeySource {
    private val epoch = coordinator.currentEpoch()
    private val creds = SessionCredentials(
        origin = account.origin,
        pin = account.pin,
        sessionCookie = account.sessionCookie,
        csrfToken = account.csrfToken,
        deviceId = account.deviceId,
        deviceSecret = account.deviceSecret,
        isCurrent = { coordinator.isCurrent(epoch) },
    )

    private suspend fun <T> withEngine(block: (NotesSyncEngine) -> T): T? = coordinator.run(epoch) {
        withContext(Dispatchers.IO) {
            if (account.userId.isBlank()) return@withContext null
            loadIdentity()?.use { held ->
                val trust = trustStore.load(account.origin, account.userId)
                NotesSyncEngine(notesClient, held.userId, held.deviceId, held.orgId, held.keyPair, trust).use { engine ->
                    block(engine).also {
                        coordinator.writeIfCurrent(epoch) { trustStore.save(account.origin, account.userId, engine.trust) }
                    }
                }
            }
        }
    }

    override suspend fun rows(): List<ColleagueKey> = withEngine { it.colleagueKeys() }.orEmpty()

    override suspend fun markVerified(row: ColleagueKey): Boolean =
        withEngine { it.markVerified(creds, row.userId, row.pinned) } == true

    override suspend fun trustNewKey(row: ColleagueKey): Boolean =
        withEngine {
            when {
                row.changedTo == null -> false
                row.isNew -> it.trustNewSteward(creds, row.userId, row.changedTo)
                else -> it.trustNewKey(creds, row.userId, row.changedTo)
            }
        }.let { trusted -> (trusted == true).also { if (it) onTrusted() } }
}

/** Settings → Colleague keys: each pin's fingerprint, safety number and verified mark, as in Notes web. */
@Composable
fun ColleagueKeysSection(source: ColleagueKeySource) {
    val scope = rememberCoroutineScope()
    var rows by remember(source) { mutableStateOf<List<ColleagueKey>?>(null) }
    var problem by remember(source) { mutableStateOf("") }
    var confirmVerify by remember(source) { mutableStateOf<ColleagueKey?>(null) }
    var confirmTrust by remember(source) { mutableStateOf<ColleagueKey?>(null) }
    val unreadable = stringResource(R.string.keys_unreadable)
    val changedAgain = stringResource(R.string.keys_changed_again)
    suspend fun load() {
        rows = runCatching { source.rows() }.getOrElse {
            problem = unreadable
            emptyList()
        }
    }
    fun act(action: suspend () -> Boolean) {
        scope.launch {
            problem = if (runCatching { action() }.getOrDefault(false)) "" else changedAgain
            load()
        }
    }
    LaunchedEffect(source) { load() }

    Text(
        text = stringResource(R.string.keys_intro),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    if (problem.isNotEmpty()) {
        Text(text = problem, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
    }
    if (rows?.isEmpty() == true) {
        Text(
            text = stringResource(R.string.keys_empty),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
    rows?.forEach { row ->
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(
                text = ColleagueKey.displayId(row.userId),
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurface,
            )
            VerifiedMark(row.verified)
            MonoText(row.pinnedPrint)
            row.safetyNumber?.let {
                Text(
                    text = stringResource(R.string.keys_safety_number),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                MonoText(it)
            }
            if (row.changedTo == null && !row.verified && row.safetyNumber != null) {
                OutlinedButton(onClick = { confirmVerify = row }) { Text(stringResource(R.string.keys_mark_verified)) }
            }
            if (row.changedTo != null) {
                Text(
                    text = stringResource(if (row.isNew) R.string.keys_new else R.string.keys_changed_to),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.error,
                )
                if (!row.isNew) MonoText(row.changedPrint.orEmpty())
                if (row.changedPrint != ColleagueKey.UNREADABLE) {
                    OutlinedButton(onClick = { confirmTrust = row }) { Text(stringResource(R.string.keys_trust_new)) }
                }
            }
        }
    }

    confirmVerify?.let { row ->
        ConfirmKeyDialog(
            title = stringResource(R.string.keys_mark_verified),
            message = ColleagueKey.verifyMessage(row),
            confirmLabel = stringResource(R.string.keys_mark_verified),
            onConfirm = {
                confirmVerify = null
                act { source.markVerified(row) }
            },
            onDismiss = { confirmVerify = null },
        )
    }
    confirmTrust?.let { row ->
        KeyChangeDialog(
            row = row,
            onTrust = {
                confirmTrust = null
                act { source.trustNewKey(row) }
            },
            onDismiss = { confirmTrust = null },
        )
    }
}

/** The key-change prompt: nothing is sealed to or opened from the new key until the user trusts it here. */
@Composable
fun KeyChangeDialog(row: ColleagueKey, onTrust: () -> Unit, onDismiss: () -> Unit) {
    ConfirmKeyDialog(
        title = stringResource(if (row.isNew) R.string.keys_new_title else R.string.keys_changed_title),
        message = ColleagueKey.retrustMessage(row),
        confirmLabel = stringResource(R.string.keys_trust_new),
        onConfirm = onTrust,
        onDismiss = onDismiss,
    )
}

@Composable
private fun ConfirmKeyDialog(
    title: String,
    message: String,
    confirmLabel: String,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            SelectionContainer(Modifier.heightIn(max = 420.dp).verticalScroll(rememberScrollState())) {
                Text(message, style = MaterialTheme.typography.bodyMedium)
            }
        },
        confirmButton = { Button(onClick = onConfirm) { Text(confirmLabel) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.keys_not_now)) } },
    )
}

/** The verified mark, shown wherever a colleague's key appears. */
@Composable
fun VerifiedMark(verified: Boolean) {
    if (verified) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            Icon(Icons.Rounded.Verified, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
            Text(stringResource(R.string.keys_verified), style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
        }
    } else {
        Text(stringResource(R.string.keys_not_verified), style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun MonoText(text: String) {
    SelectionContainer(Modifier.fillMaxWidth()) {
        Text(text = text, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurface)
    }
}
