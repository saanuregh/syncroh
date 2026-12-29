// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh.ui

import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.PowerManager
import android.provider.Settings
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.CreateDocument
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.core.net.toUri
import androidx.lifecycle.compose.LifecycleResumeEffect
import io.github.saanuregh.syncroh.Choices
import io.github.saanuregh.syncroh.engine.RunSettings
import io.github.saanuregh.syncroh.engine.logDir
import io.github.saanuregh.syncroh.messageOf
import java.io.File
import java.io.IOException
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
fun SettingsScreen(
    choices: Choices,
    onChange: ((Choices) -> Choices) -> Unit,
    onManage: () -> Unit,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val export = rememberLauncherForActivityResult(CreateDocument("application/zip")) { target ->
        if (target != null) {
            scope.launch {
                val said = try {
                    exportLog(context, target)
                    "Log saved"
                } catch (error: IOException) {
                    "Could not save the log: ${messageOf(error)}"
                }
                Toast.makeText(context, said, Toast.LENGTH_LONG).show()
            }
        }
    }
    var exempt by remember { mutableStateOf(isExemptFromBatteryLimits(context)) }
    LifecycleResumeEffect(Unit) {
        exempt = isExemptFromBatteryLimits(context)
        onPauseOrDispose {}
    }
    fun run(change: (RunSettings) -> RunSettings) = onChange { it.copy(run = change(it.run)) }
    val on = choices.switchedOn
    Page("Settings", onBack) {
        Block {
            SwitchLine(
                "Sync in the background",
                on,
                { value -> onChange { it.copy(switchedOn = value) } },
                detail = "Off: only while you use “Sync now”",
            )
        }
        Heading("When to sync")
        Block {
            SwitchLine(
                "Only on Wi-Fi",
                choices.run.onlyWifi,
                { value -> run { it.copy(onlyWifi = value) } },
                detail = "Mobile data costs about 1.4 GB a month even when nothing changes",
                enabled = on,
            )
            SwitchLine(
                "Also on metered networks",
                choices.run.allowMetered,
                { value -> run { it.copy(allowMetered = value) } },
                detail = "Such as another phone’s hotspot, and most mobile data",
                enabled = on,
            )
            SwitchLine(
                "Only while charging",
                choices.run.onlyCharging,
                { value -> run { it.copy(onlyCharging = value) } },
                enabled = on,
            )
            SwitchLine(
                "Stop in battery saver",
                choices.run.stopInBatterySaver,
                { value -> run { it.copy(stopInBatterySaver = value) } },
                enabled = on,
            )
            Line(
                "Battery limits",
                detail = if (exempt) {
                    "Android lets syncroh sync while the phone sleeps"
                } else {
                    "Android stops syncroh while the phone sleeps; tap to allow it"
                },
                onClick = { openBatteryLimits(context, exempt) },
                end = { Forward() },
            )
        }
        Heading("This device")
        Block {
            Line(
                "Manage devices, conflicts and trash",
                detail = "Opens this phone’s web page",
                onClick = onManage,
                end = { Forward() },
            )
            Line(
                "Save the log",
                detail = "It names your files; look before you share it",
                onClick = { export.launch("syncroh-log.zip") },
                end = { Forward() },
            )
            Line("Version", detail = versionOf(context))
        }
    }
}

fun isExemptFromBatteryLimits(context: Context): Boolean =
    context.getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(context.packageName)

/** Opens the question to be exempt, or the list to take it back. */
@SuppressLint("BatteryLife") // Syncing at any time is what the app is for.
fun openBatteryLimits(context: Context, exempt: Boolean) {
    val page = if (exempt) {
        Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
    } else {
        ownSettings(context, Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS)
    }
    try {
        context.startActivity(page)
    } catch (_: ActivityNotFoundException) {
        // Some makers left these out; the app's own page leads to their battery settings.
        context.startActivity(ownSettings(context, Settings.ACTION_APPLICATION_DETAILS_SETTINGS))
    }
}

/** The page of the system's settings that [action] names, for this app. */
fun ownSettings(context: Context, action: String) = Intent(action, "package:${context.packageName}".toUri())

private fun versionOf(context: Context): String =
    context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: ""

private suspend fun exportLog(context: Context, target: Uri) = withContext(Dispatchers.IO) {
    val files = logDir()?.let { File(it).listFiles() }.orEmpty().sorted()
    val out = context.contentResolver.openOutputStream(target) ?: throw IOException("the file cannot be opened")
    ZipOutputStream(out).use { zip ->
        for (file in files) {
            zip.putNextEntry(ZipEntry(file.name))
            file.inputStream().use { it.copyTo(zip) }
            zip.closeEntry()
        }
    }
}
