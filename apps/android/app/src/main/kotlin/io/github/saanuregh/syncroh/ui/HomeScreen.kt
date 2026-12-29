// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh.ui

import androidx.compose.foundation.layout.size
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import io.github.saanuregh.syncroh.R
import io.github.saanuregh.syncroh.Status
import io.github.saanuregh.syncroh.Tone
import io.github.saanuregh.syncroh.engine.Overview
import io.github.saanuregh.syncroh.lookOf

class HomeActions(
    val syncNow: () -> Unit,
    val setPaused: (Boolean) -> Unit,
    val openFolder: (String) -> Unit,
    val addFolder: (String) -> Unit,
    val manage: () -> Unit,
    val settings: () -> Unit,
)

@Composable
fun HomeScreen(
    status: Status,
    overview: Overview?,
    running: Boolean,
    messages: SnackbarHostState,
    actions: HomeActions,
) {
    val paused = overview?.paused == true
    Page(
        title = "syncroh",
        messages = messages,
        actions = {
            IconButton(actions.settings) { Icon(painterResource(R.drawable.ic_settings), "Settings") }
        },
        bottom = {
            Button(
                actions.syncNow,
                Modifier.wideButton(),
                enabled = !paused,
            ) { Text("Sync now") }
            TextButton({ actions.setPaused(!paused) }, Modifier.wideButton(), enabled = running) {
                Text(if (paused) "Continue syncing" else "Pause syncing")
            }
        },
    ) {
        StateCard(status)
        overview?.needs?.forEach { need ->
            Block(LocalStateColors.current.warnBackground) {
                Line(need.subject, detail = need.text, onClick = actions.manage, end = { Forward() })
            }
        }
        if (overview != null) {
            Folders(overview, actions)
        }
    }
}

@Composable
private fun StateCard(status: Status) {
    val background = when (status.tone) {
        Tone.NEEDS_YOU -> LocalStateColors.current.warnBackground
        Tone.BROKEN -> LocalStateColors.current.badBackground
        else -> MaterialTheme.colorScheme.surfaceContainer
    }
    Block(background) {
        Line(
            status.title,
            // The same height with and without a second line, so that nothing below it jumps.
            detail = status.detail ?: " ",
            start = {
                Icon(painterResource(status.icon), null, Modifier.size(28.dp), tint = status.tone.color())
            },
        )
    }
}

@Composable
private fun Folders(overview: Overview, actions: HomeActions) {
    if (overview.folders.isNotEmpty()) {
        Heading("Folders")
        Block {
            overview.folders.forEach { folder ->
                val (icon, tone) = lookOf(folder.state.health)
                Line(
                    folder.id,
                    detail = folder.path.removePrefix("/storage/emulated/0/"),
                    detailLines = 1,
                    onClick = { actions.openFolder(folder.id) },
                    start = { Icon(painterResource(icon), null, Modifier.size(20.dp), tint = tone.color()) },
                    end = {
                        Text(
                            folder.state.label,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    },
                )
            }
        }
    }
    if (overview.offered.isNotEmpty()) {
        Heading("Shared with this phone")
        Block {
            overview.offered.forEach { id ->
                Line(id, end = { OutlinedButton({ actions.addFolder(id) }) { Text("Add") } })
            }
        }
    }
    if (overview.folders.isEmpty() && overview.offered.isEmpty()) {
        Block {
            Line(
                "No folder is shared with this phone yet",
                detail = "On a computer in the cluster, share one with “${overview.device}”, in its web UI " +
                    "or with “syncroh folder share”. It appears here by itself.",
            )
        }
    }
}
