package org.kysecurity.notes.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.kysecurity.notes.BuildConfig
import org.kysecurity.notes.R
import org.kysecurity.notes.core.ColleagueKeySource
import org.kysecurity.notes.core.keyring.KeyringOriginPolicy
import org.kysecurity.notes.core.keyring.KeyringUiState
import org.kysecurity.notes.storage.AuthMode
import org.kysecurity.notes.storage.StoredAccount

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(
    account: StoredAccount,
    themeSelection: ThemeSelection,
    railOnRight: Boolean,
    onSelectTheme: (ThemeSelection) -> Unit,
    onSelectRailOnRight: (Boolean) -> Unit,
    colleagueKeys: ColleagueKeySource? = null,
    keyringState: KeyringUiState = KeyringUiState.Idle,
    requireDeviceLockForKeyring: Boolean = false,
    onToggleRequireDeviceLockForKeyring: (Boolean) -> Unit = {},
    onUnlockKeyring: () -> Unit = {},
    onOpenUrl: (String) -> Unit = {},
    onExitDemo: () -> Unit = {},
    onBack: () -> Unit,
) {
    val availablePairs = Themes.pairsForBrand(BuildConfig.BRAND_PROFILE)

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.settings_title)) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                            contentDescription = stringResource(R.string.action_back),
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    titleContentColor = MaterialTheme.colorScheme.onSurface,
                ),
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            SettingsCard(title = stringResource(R.string.settings_account)) {
                KeyValueRow(
                    label = stringResource(R.string.signin_email_label),
                    value = account.username.ifBlank { "—" },
                )
                KeyValueRow(
                    label = stringResource(R.string.settings_server),
                    value = if (account.authMode == AuthMode.DEMO) stringResource(R.string.demo_mode_label) else account.origin,
                )
                KeyValueRow(
                    label = stringResource(R.string.settings_auth_mode),
                    value = when (account.authMode) {
                        AuthMode.SESSION -> "Account session (${account.role})"
                        AuthMode.PAIRED_DEVICE -> "Paired device"
                        AuthMode.DEMO -> stringResource(R.string.demo_mode_device)
                    },
                )
                if (account.authMode == AuthMode.DEMO) {
                    OutlinedButton(onClick = onExitDemo) {
                        Text(stringResource(R.string.demo_exit))
                    }
                }
            }

            val accountPage = KeyringOriginPolicy.accountPageFor(account.origin, BuildConfig.IS_STAGING)
            if (accountPage != null && account.authMode != AuthMode.DEMO) {
                SettingsCard(title = stringResource(R.string.delete_hosted_account)) {
                    Text(
                        text = stringResource(R.string.delete_hosted_account_note),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    OutlinedButton(onClick = { onOpenUrl(accountPage) }) {
                        Text(stringResource(R.string.delete_hosted_account))
                    }
                }
            }

            SettingsCard(title = stringResource(R.string.settings_devices)) {
                KeyValueRow(
                    label = stringResource(R.string.settings_device_id),
                    value = account.deviceId.ifBlank { "Not paired yet" },
                )
                if (account.deviceFingerprint.isNotBlank()) {
                    KeyValueRow(
                        label = stringResource(R.string.settings_device_fp),
                        value = account.deviceFingerprint,
                    )
                }
            }

            if (account.hostedKeyring) {
                SettingsCard(title = stringResource(R.string.settings_encryption)) {
                    when {
                        account.keyringUnverifiedBuild -> {
                            val host = KeyringOriginPolicy.hostOf(account.origin).orEmpty()
                                .ifBlank { KeyringOriginPolicy.hostOf(BuildConfig.HOSTED_ORIGIN).orEmpty() }
                            Text(
                                text = stringResource(R.string.keyring_unverified_build_body, host, BuildConfig.BRAND_NAME),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                        keyringState is KeyringUiState.Ready -> {
                            Text(
                                text = stringResource(R.string.keyring_ready_summary, BuildConfig.ACCOUNT_BRAND_NAME),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                        }
                        else -> {
                            val lockedReason = when (keyringState) {
                                is KeyringUiState.Locked -> keyringState.reason
                                else -> stringResource(R.string.keyring_unlocking_body)
                            }
                            Text(
                                text = lockedReason,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.error,
                            )
                            val canRetryUnlock = keyringState is KeyringUiState.Idle ||
                                (keyringState is KeyringUiState.Locked && (keyringState.allowRetry || keyringState.requiresDeviceAuth))
                            if (canRetryUnlock) {
                                Button(
                                    onClick = onUnlockKeyring,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.keyring_unlock_button, BuildConfig.ACCOUNT_BRAND_NAME))
                                }
                            }
                        }
                    }
                    if (!account.keyringUnverifiedBuild) {
                        val canChangeDeviceLock = keyringState is KeyringUiState.Ready
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(
                                modifier = Modifier.weight(1f).padding(end = 12.dp),
                                verticalArrangement = Arrangement.spacedBy(2.dp),
                            ) {
                                Text(
                                    text = stringResource(R.string.keyring_require_lock_title),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                                Text(
                                    text = stringResource(R.string.keyring_require_lock_summary),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            Switch(
                                checked = requireDeviceLockForKeyring,
                                enabled = canChangeDeviceLock,
                                onCheckedChange = { next ->
                                    if (canChangeDeviceLock) onToggleRequireDeviceLockForKeyring(next)
                                },
                            )
                        }
                    }
                }
            }

            SettingsCard(title = stringResource(R.string.settings_appearance)) {
                Text(
                    text = stringResource(R.string.settings_theme_pair),
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    availablePairs.forEach { pair ->
                        FilterChip(
                            selected = themeSelection.pairId == pair.id,
                            onClick = { onSelectTheme(themeSelection.copy(pairId = pair.id)) },
                            label = { Text(pair.name) },
                        )
                    }
                }

                Text(
                    text = stringResource(R.string.settings_theme_mode),
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    ThemeMode.entries.forEach { mode ->
                        FilterChip(
                            selected = themeSelection.mode == mode,
                            onClick = { onSelectTheme(themeSelection.copy(mode = mode)) },
                            label = { Text(mode.label) },
                        )
                    }
                }

                Text(
                    text = stringResource(R.string.settings_rail_side),
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    FilterChip(
                        selected = railOnRight,
                        onClick = { onSelectRailOnRight(true) },
                        label = { Text(stringResource(R.string.settings_rail_right)) },
                    )
                    FilterChip(
                        selected = !railOnRight,
                        onClick = { onSelectRailOnRight(false) },
                        label = { Text(stringResource(R.string.settings_rail_left)) },
                    )
                }
            }

            if (colleagueKeys != null) {
                SettingsCard(title = stringResource(R.string.settings_colleague_keys)) {
                    ColleagueKeysSection(colleagueKeys)
                }
            }

            SettingsCard(title = stringResource(R.string.settings_about)) {
                Text(
                    text = BuildConfig.BRAND_NAME,
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                KeyValueRow(
                    label = stringResource(R.string.settings_version),
                    value = BuildConfig.VERSION_NAME,
                )
                Text(
                    text = BuildConfig.OPERATOR_LINE,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
private fun SettingsCard(
    title: String,
    content: @Composable () -> Unit,
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.primary,
            )
            content()
        }
    }
}

@Composable
private fun KeyValueRow(label: String, value: String) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}
