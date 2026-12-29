// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh.ui

import android.Manifest
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Environment
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.RequestPermission
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.core.net.toUri
import androidx.lifecycle.compose.LifecycleResumeEffect
import io.github.saanuregh.syncroh.R
import io.github.saanuregh.syncroh.Syncer
import io.github.saanuregh.syncroh.Tone

/** What the user has allowed. */
data class Allowed(
    val files: Boolean,
    val notifications: Boolean,
    val localNetwork: Boolean,
    val battery: Boolean,
)

class SetupActions(
    val files: () -> Unit,
    val notifications: () -> Unit,
    val localNetwork: () -> Unit,
    val battery: () -> Unit,
    val done: () -> Unit,
)

@Composable
fun SetupScreen(onDone: () -> Unit) {
    val context = LocalContext.current
    var allowed by remember { mutableStateOf(allowedNow(context)) }
    LifecycleResumeEffect(Unit) {
        allowed = allowedNow(context)
        onPauseOrDispose {}
    }
    // A second refusal answers at once without a dialog; the app's settings page is left then.
    val ask = rememberLauncherForActivityResult(RequestPermission()) { given ->
        if (!given) context.startActivity(appSettings(context))
        allowed = allowedNow(context)
    }
    SetupContent(
        allowed,
        SetupActions(
            files = { openFilesAccess(context) },
            notifications = {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    ask.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
            },
            localNetwork = {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.CINNAMON_BUN) {
                    ask.launch(Manifest.permission.ACCESS_LOCAL_NETWORK)
                }
            },
            battery = { context.startActivity(batteryIntent(context, exempt = false)) },
            done = onDone,
        ),
    )
}

@Composable
fun SetupContent(allowed: Allowed, actions: SetupActions) {
    Page(
        "Welcome to syncroh",
        bottom = {
            Button(actions.done, Modifier.wideButton(), enabled = allowed.files) {
                Text(if (allowed.files) "Continue" else "Allow files to continue")
            }
        },
    ) {
        Block {
            Permission(
                "Files",
                "Needed. To sync the folders you choose, and nothing else.",
                allowed.files,
                actions.files,
            )
            Permission(
                "Notifications",
                "To show what syncs, and to tell you when something needs a decision.",
                allowed.notifications,
                actions.notifications,
            )
            Permission(
                "Your local network",
                "To sync directly with devices on the same Wi-Fi. Without it everything goes the long way, " +
                    "through a relay.",
                allowed.localNetwork,
                actions.localNetwork,
            )
            Permission(
                "No battery limits",
                "To sync while the phone sleeps. By default syncroh runs on Wi-Fi only.",
                allowed.battery,
                actions.battery,
            )
        }
    }
}

@Composable
private fun Permission(title: String, why: String, given: Boolean, onAllow: () -> Unit) {
    Line(
        title,
        detail = why,
        end = {
            if (given) {
                Icon(painterResource(R.drawable.ic_synced), "Allowed", tint = Tone.GOOD.color())
            } else {
                OutlinedButton(onAllow) { Text("Allow") }
            }
        },
    )
}

private fun allowedNow(context: Context) = Allowed(
    files = Environment.isExternalStorageManager(),
    notifications = Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
        context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED,
    localNetwork = Syncer.hasLocalNetwork(context),
    battery = isExemptFromBatteryLimits(context),
)

private fun appSettings(context: Context) =
    Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, "package:${context.packageName}".toUri())

private fun openFilesAccess(context: Context) {
    val own = Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, "package:${context.packageName}".toUri())
    try {
        context.startActivity(own)
    } catch (_: ActivityNotFoundException) {
        // Some makers have only the list of all apps.
        context.startActivity(Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION))
    }
}
