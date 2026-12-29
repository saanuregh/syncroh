// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh.ui

import android.os.Environment
import androidx.activity.compose.BackHandler
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.listSaver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.snapshots.SnapshotStateList
import androidx.lifecycle.compose.LifecycleStartEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.saanuregh.syncroh.EngineState
import io.github.saanuregh.syncroh.JoinState
import io.github.saanuregh.syncroh.MainActivity
import io.github.saanuregh.syncroh.SyncService
import io.github.saanuregh.syncroh.Syncer
import io.github.saanuregh.syncroh.SyncrohApplication
import io.github.saanuregh.syncroh.engine.SyncApp
import io.github.saanuregh.syncroh.messageOf
import io.github.saanuregh.syncroh.statusOf
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch

/** The screens above the home screen, as `name` or `name:argument` so that they can be saved. */
private const val SETTINGS = "settings"
private const val MANAGE = "manage"
private const val ADD = "add:"
private const val FOLDER = "folder:"

@Composable
fun Root(app: SyncrohApplication, asked: MutableStateFlow<String?>) {
    val messages = remember { SnackbarHostState() }
    LaunchedEffect(Unit) { app.messages.collect { messages.showSnackbar(it) } }
    CompositionLocalProvider(LocalMessages provides messages) { Screen(app, asked) }
}

/** Chooses the screen: what must be settled first, or the one the user opened. */
@Composable
private fun Screen(app: SyncrohApplication, asked: MutableStateFlow<String?>) {
    val choices by app.settings.choices.collectAsStateWithLifecycle()
    val filesAccess by app.syncer.filesAccess.collectAsStateWithLifecycle()
    val state by app.syncer.state.collectAsStateWithLifecycle()
    val overview by app.syncer.overview.collectAsStateWithLifecycle()
    val joining by app.joining.state.collectAsStateWithLifecycle()
    val open = rememberSaveable(saver = STACK) { mutableStateListOf() }

    val screen by asked.collectAsState()
    LaunchedEffect(screen) {
        if (screen == MainActivity.MANAGE && choices.joined && open.lastOrNull() != MANAGE) open.add(MANAGE)
        asked.value = null
    }

    if (!choices.setUp || !filesAccess) {
        SetupScreen {
            app.settings.change { it.copy(setUp = true) }
            SyncService.ensure(app)
        }
        return
    }
    if (!choices.joined || joining is JoinState.Confirm) {
        KeepRunning(app.syncer)
        JoinScreen(
            state = joining,
            engineError = (state as? EngineState.Failed)?.message,
            onJoin = app.joining::join,
            onConfirm = app.joining::confirm,
            onCancel = app.joining::cancel,
        )
        return
    }

    val back = { open.removeAt(open.lastIndex); Unit }
    BackHandler(open.isNotEmpty(), back)
    val top = open.lastOrNull()
    when {
        top == null -> HomeScreen(
            status = statusOf(state, overview),
            overview = overview,
            running = state is EngineState.Running,
            actions = HomeActions(
                syncNow = { app.act { it.syncOnce() } },
                setPaused = { paused -> app.act { it.setPaused(paused) } },
                openFolder = { open.add(FOLDER + it) },
                addFolder = { open.add(ADD + it) },
                manage = { open.add(MANAGE) },
                settings = { open.add(SETTINGS) },
            ),
        )
        top == SETTINGS -> SettingsScreen(
            choices = choices,
            onChange = { change ->
                app.settings.change(change)
                SyncService.ensure(app)
            },
            onManage = { open.add(MANAGE) },
            onBack = back,
        )
        top == MANAGE -> ManageScreen(app.syncer, back)
        top.startsWith(ADD) -> {
            val id = top.removePrefix(ADD)
            val storage = remember { Environment.getExternalStorageDirectory().path }
            AddFolderScreen(id, storage, back) { path ->
                back()
                app.act { it.addFolder(id, path) }
            }
        }
        top.startsWith(FOLDER) -> {
            val folder = overview?.folders?.find { it.id == top.removePrefix(FOLDER) }
            // It is gone once it was removed, here or in the web UI.
            if (folder == null) {
                LaunchedEffect(top) { back() }
            } else {
                FolderScreen(folder, onManage = { open.add(MANAGE) }, onBack = back) {
                    app.act { it.removeFolder(folder.id) }
                }
            }
        }
    }
}

/** Does [work] with the engine, even when the screen closes, and shows why it failed. */
private fun SyncrohApplication.act(work: suspend (SyncApp) -> Unit) {
    scope.launch {
        try {
            syncer.withEngine(work)
        } catch (error: Exception) {
            messages.emit(messageOf(error))
        }
    }
}

/** Runs the engine for as long as this is on the screen. */
@Composable
private fun KeepRunning(syncer: Syncer) {
    val scope = rememberCoroutineScope()
    LifecycleStartEffect(syncer) {
        val kept = scope.launch { syncer.needed { awaitCancellation() } }
        onStopOrDispose { kept.cancel() }
    }
}

private val STACK = listSaver<SnapshotStateList<String>, String>(
    save = { it.toList() },
    restore = { mutableStateListOf<String>().apply { addAll(it) } },
)
