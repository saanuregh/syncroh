// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh

import android.content.Context
import androidx.core.content.edit
import io.github.saanuregh.syncroh.engine.RunSettings
import io.github.saanuregh.syncroh.engine.defaultRunSettings
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** What the user chose in this app. Everything about folders and devices is the engine's. */
data class Choices(
    /** Whether syncing goes on in the background. */
    val switchedOn: Boolean,
    val run: RunSettings,
    /** Whether the user went through the permissions once. */
    val setUp: Boolean,
    /** Whether this phone was in a cluster when the engine last ran. */
    val joined: Boolean,
)

class Settings(context: Context) {
    private val file = context.getSharedPreferences("settings", Context.MODE_PRIVATE)
    private val current = MutableStateFlow(read())
    val choices: StateFlow<Choices> = current.asStateFlow()

    @Synchronized
    fun change(change: (Choices) -> Choices) {
        val new = change(current.value)
        if (new == current.value) return
        file.edit {
            putBoolean("switchedOn", new.switchedOn)
            putBoolean("onlyWifi", new.run.onlyWifi)
            putBoolean("allowMetered", new.run.allowMetered)
            putBoolean("onlyCharging", new.run.onlyCharging)
            putBoolean("stopInBatterySaver", new.run.stopInBatterySaver)
            putBoolean("setUp", new.setUp)
            putBoolean("joined", new.joined)
        }
        current.value = new
    }

    private fun read(): Choices {
        val default = defaultRunSettings()
        return Choices(
            switchedOn = file.getBoolean("switchedOn", true),
            run = RunSettings(
                onlyWifi = file.getBoolean("onlyWifi", default.onlyWifi),
                allowMetered = file.getBoolean("allowMetered", default.allowMetered),
                onlyCharging = file.getBoolean("onlyCharging", default.onlyCharging),
                stopInBatterySaver = file.getBoolean("stopInBatterySaver", default.stopInBatterySaver),
            ),
            setUp = file.getBoolean("setUp", false),
            joined = file.getBoolean("joined", false),
        )
    }
}
