// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh.ui

import android.content.ActivityNotFoundException
import android.net.Uri
import android.provider.DocumentsContract
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.OpenDocumentTree
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.unit.dp
import io.github.saanuregh.syncroh.engine.FolderOverview
import io.github.saanuregh.syncroh.lookOf
import io.github.saanuregh.syncroh.pathOfDocument
import io.github.saanuregh.syncroh.refusalOf
import java.io.File

/** Asks where to keep the folder [id] on this phone, below [storage] or on a memory card. */
@Composable
fun AddFolderScreen(id: String, storage: String, onBack: () -> Unit, onAdd: (String) -> Unit) {
    var path by rememberSaveable { mutableStateOf("$storage/$id") }
    val keyboard = LocalSoftwareKeyboardController.current
    var pickProblem by rememberSaveable { mutableStateOf<String?>(null) }
    val pick = rememberLauncherForActivityResult(OpenDocumentTree()) { tree ->
        if (tree != null) {
            val picked = pathOf(tree, storage)
            if (picked != null) path = picked
            pickProblem = if (picked == null) "Choose a folder in the phone’s own storage or on its memory card." else null
        }
    }
    val refusal = refusalOf(path.trim(), storage)
    val filled = remember(path) { File(path.trim()).list()?.any { it != ".syncroh" } == true }
    Page(
        title = "Add $id",
        onBack = onBack,
        bottom = {
            Button({
                keyboard?.hide()
                onAdd(path.trim().trimEnd('/'))
            }, Modifier.wideButton(), enabled = refusal == null) {
                Text("Add folder")
            }
        },
    ) {
        OutlinedTextField(
            path,
            {
                path = it
                pickProblem = null
            },
            Modifier.fillMaxWidth(),
            label = { Text("Folder on this phone") },
            isError = refusal != null || pickProblem != null,
            supportingText = {
                Text(
                    pickProblem ?: refusal ?: if (filled) {
                        "The files already there are merged with the cluster’s."
                    } else {
                        "It is created if needed."
                    },
                )
            },
            keyboardOptions = KeyboardOptions(KeyboardCapitalization.None, autoCorrectEnabled = false),
        )
        OutlinedButton(
            {
                try {
                    pick.launch(null)
                } catch (_: ActivityNotFoundException) {
                    pickProblem = "This phone has no folder picker; type the path."
                }
            },
            Modifier.wideButton(),
        ) { Text("Choose a folder") }
    }
}

private fun pathOf(tree: Uri, storage: String): String? {
    if (tree.authority != "com.android.externalstorage.documents") return null
    return pathOfDocument(DocumentsContract.getTreeDocumentId(tree), storage)
}

@Composable
fun FolderScreen(folder: FolderOverview, onManage: () -> Unit, onBack: () -> Unit, onRemove: () -> Unit) {
    var asking by rememberSaveable { mutableStateOf(false) }
    val (icon, tone) = lookOf(folder.state.health)
    Page(folder.id, onBack) {
        Block {
            Line(
                folder.state.label.replaceFirstChar(Char::uppercase),
                detail = folder.state.detail.ifEmpty { null },
                start = { Icon(painterResource(icon), null, Modifier.size(28.dp), tint = tone.color()) },
            )
        }
        Block { Line("Folder on this phone", detail = folder.path) }
        Block {
            Line(
                "Conflicts, trash and history",
                detail = "Opens this phone’s web page",
                onClick = onManage,
                end = { Forward() },
            )
        }
        OutlinedButton({ asking = true }, Modifier.wideButton()) {
            Text("Stop syncing on this phone", color = MaterialTheme.colorScheme.error)
        }
    }
    if (asking) {
        AlertDialog(
            onDismissRequest = { asking = false },
            title = { Text("Stop syncing ${folder.id}?") },
            text = { Text("Its files stay on this phone and on your other devices. Changes no longer sync here.") },
            confirmButton = {
                TextButton({
                    asking = false
                    onRemove()
                }) { Text("Stop syncing", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton({ asking = false }) { Text("Cancel") } },
        )
    }
}
