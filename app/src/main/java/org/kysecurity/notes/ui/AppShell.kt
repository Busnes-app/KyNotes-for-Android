package org.kysecurity.notes.ui

import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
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
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.kysecurity.notes.BuildConfig
import org.kysecurity.notes.R
import org.kysecurity.notes.storage.StoredAccount

private enum class TopDestination { NOTEBOOKS, SEARCH }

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
    railOnRight: Boolean,
    onOpenSettings: () -> Unit,
    onSignOut: () -> Unit,
) {
    var destination by remember { mutableStateOf(TopDestination.NOTEBOOKS) }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val isWide = maxWidth >= 600.dp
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
            Scaffold(
                containerColor = MaterialTheme.colorScheme.background,
            ) { innerPadding ->
                Row(modifier = Modifier.fillMaxSize().padding(innerPadding)) {
                    if (!railOnRight) {
                        rail()
                        VerticalDivider(color = MaterialTheme.colorScheme.outline)
                    }
                    Column(modifier = Modifier.weight(1f).fillMaxHeight()) {
                        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                            DestinationContent(destination = destination)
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
                    DestinationContent(destination = destination)
                }
            }
        }
    }
}

@Composable
private fun DestinationContent(destination: TopDestination) {
    Column(
        modifier = Modifier.fillMaxSize().padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            text = when (destination) {
                TopDestination.NOTEBOOKS -> stringResource(R.string.nav_notebooks)
                TopDestination.SEARCH -> stringResource(R.string.nav_search)
            },
            style = MaterialTheme.typography.headlineSmall,
            color = MaterialTheme.colorScheme.onBackground,
        )
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        ) {
            Column(
                modifier = Modifier.padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = stringResource(R.string.home_placeholder_title, BuildConfig.BRAND_NAME),
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Text(
                    text = when (destination) {
                        TopDestination.NOTEBOOKS -> stringResource(R.string.home_placeholder_body)
                        TopDestination.SEARCH -> stringResource(R.string.search_placeholder_body)
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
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
