// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh.ui

import android.Manifest
import android.content.ClipboardManager
import android.content.Context
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.RequestPermission
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.LinearProgressIndicator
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import io.github.saanuregh.syncroh.JoinState
import io.github.saanuregh.syncroh.isGranted

private const val LINK_START = "syncroh://"
private const val WORD_COUNT = 12

private enum class Way { CHOOSE, SCAN, WORDS }

@Composable
fun JoinScreen(
    state: JoinState,
    engineError: String?,
    onJoin: (String) -> Unit,
    onConfirm: (String) -> Unit,
    onCancel: () -> Unit,
) {
    if (state is JoinState.Confirm) {
        ConfirmScreen(state, onConfirm, onCancel)
        return
    }
    val context = LocalContext.current
    var way by rememberSaveable { mutableStateOf(Way.CHOOSE) }
    var problem by rememberSaveable { mutableStateOf<String?>(null) }
    // Never saved: the words let a device into the cluster.
    var words by remember { mutableStateOf("") }
    val working = state == JoinState.Working
    val camera = rememberLauncherForActivityResult(RequestPermission()) { given ->
        way = if (given) Way.SCAN else Way.CHOOSE
        problem = if (given) null else "Without the camera, paste the link or type the words."
    }
    val keyboard = LocalSoftwareKeyboardController.current
    val join = { invite: String ->
        keyboard?.hide()
        problem = null
        way = Way.CHOOSE
        onJoin(invite)
    }
    BackHandler(way != Way.CHOOSE) { way = Way.CHOOSE }
    Page(
        "Join your devices",
        onBack = if (way == Way.CHOOSE) null else ({ way = Way.CHOOSE }),
        bottom = {
            if (way == Way.WORDS) {
                val typed = words.trim().split(Regex("\\s+")).filter(String::isNotEmpty)
                Button({ join(typed.joinToString(" ")) }, Modifier.wideButton(), enabled = typed.size == WORD_COUNT) {
                    Text(if (typed.size == WORD_COUNT) "Join" else "${typed.size} of $WORD_COUNT words")
                }
            } else {
                if (way == Way.CHOOSE) {
                    Button(
                        {
                            if (context.isGranted(Manifest.permission.CAMERA)) way = Way.SCAN else camera.launch(Manifest.permission.CAMERA)
                        },
                        Modifier.wideButton(),
                        enabled = !working,
                    ) { Text("Scan the code") }
                }
                OutlinedButton(
                    {
                        val link = clipboardText(context).trim()
                        if (link.startsWith(LINK_START)) {
                            // It lets a device into the cluster, so it does not stay there.
                            context.getSystemService(ClipboardManager::class.java).clearPrimaryClip()
                            join(link)
                        } else {
                            problem = "Copy the invite link first; it starts with $LINK_START"
                        }
                    },
                    Modifier.wideButton(),
                    enabled = !working,
                ) { Text("Paste the link") }
                TextButton({ way = Way.WORDS }, Modifier.wideButton(), enabled = !working) {
                    Text("Type the $WORD_COUNT words")
                }
            }
        },
    ) {
        when (way) {
            Way.SCAN -> {
                Scanner(
                    Modifier.fillMaxWidth().aspectRatio(1f).clip(MaterialTheme.shapes.large),
                    onProblem = {
                        problem = it
                        way = Way.CHOOSE
                    },
                ) { text ->
                    text.startsWith(LINK_START).also { found -> if (found) join(text) }
                }
                Text("Point the camera at the code on the other device.", color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Way.WORDS -> OutlinedTextField(
                words,
                { words = it },
                Modifier.fillMaxWidth(),
                label = { Text("The $WORD_COUNT words of the invite") },
                minLines = 3,
                keyboardOptions = KeyboardOptions(
                    KeyboardCapitalization.None,
                    autoCorrectEnabled = false,
                    // Keyboards do not learn what is typed here.
                    keyboardType = KeyboardType.Password,
                ),
            )
            Way.CHOOSE -> {
                Block {
                    Step("1", "On a computer in your cluster, open syncroh and choose “Invite a device”, or run “syncroh device invite phone”.")
                    Step("2", "Scan the code it shows, paste its link, or type its $WORD_COUNT words.")
                }
                Text(
                    "No cluster yet? Create one on a computer with “syncroh init”. It shows recovery words to keep on paper.",
                    Modifier.padding(horizontal = 4.dp),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        if (working) {
            Block {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("Joining. This can take half a minute.")
                    LinearProgressIndicator(Modifier.fillMaxWidth())
                }
            }
        }
        val failed = problem ?: engineError ?: (state as? JoinState.Idle)?.error
        if (failed != null && !working) {
            Block(LocalStateColors.current.badBackground) { Text(failed, Modifier.padding(16.dp)) }
        }
    }
}

@Composable
private fun Step(number: String, text: String) {
    Line(
        text,
        start = { Text(number, style = MaterialTheme.typography.titleLarge, color = MaterialTheme.colorScheme.primary) },
    )
}

@Composable
private fun ConfirmScreen(step: JoinState.Confirm, onConfirm: (String) -> Unit, onCancel: () -> Unit) {
    BackHandler(onBack = onCancel)
    Page(
        "Is it your cluster?",
        bottom = {
            Button({ onConfirm(step.root) }, Modifier.wideButton()) { Text("They are the same") }
            TextButton(onCancel, Modifier.wideButton()) { Text("They differ: do not join") }
        },
    ) {
        Text("Compare this with the root that the inviting device shows below its $WORD_COUNT words.")
        Block {
            Text(
                grouped(step.root),
                Modifier.padding(16.dp),
                style = MaterialTheme.typography.titleMedium,
                fontFamily = FontFamily.Monospace,
            )
        }
        Text(
            "The device that invites calls itself ${step.inviter}.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

/** A fingerprint in groups of four, which are easier to compare. */
private fun grouped(fingerprint: String): String =
    fingerprint.removePrefix("sha384:").chunked(4).joinToString(" ")

private fun clipboardText(context: Context): String =
    context.getSystemService(ClipboardManager::class.java).primaryClip
        ?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty()
