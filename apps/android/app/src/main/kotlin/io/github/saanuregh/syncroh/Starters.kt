// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import java.util.concurrent.TimeUnit

/** Starts the service after the phone started and after an update of the app. */
class StartReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action in listOf(Intent.ACTION_BOOT_COMPLETED, Intent.ACTION_MY_PACKAGE_REPLACED)) {
            SyncService.ensure(context)
        }
    }
}

/** Starts the service again where the phone's maker ended it. */
class Watchdog(context: Context, parameters: WorkerParameters) : Worker(context, parameters) {
    override fun doWork(): Result {
        SyncService.ensure(applicationContext)
        return Result.success()
    }

    companion object {
        fun schedule(context: Context) {
            val work = PeriodicWorkRequestBuilder<Watchdog>(6, TimeUnit.HOURS).build()
            WorkManager.getInstance(context)
                .enqueueUniquePeriodicWork("watchdog", ExistingPeriodicWorkPolicy.KEEP, work)
        }
    }
}

/** Switches background syncing on and off from the quick settings. */
class SyncTile : TileService() {
    private val app get() = application as SyncrohApplication

    override fun onStartListening() = show()

    override fun onClick() {
        app.settings.change { it.copy(switchedOn = !it.switchedOn) }
        SyncService.ensure(this)
        show()
    }

    private fun show() {
        val tile = qsTile ?: return
        val choices = app.settings.choices.value
        tile.state = when {
            !choices.setUp -> Tile.STATE_UNAVAILABLE
            choices.switchedOn -> Tile.STATE_ACTIVE
            else -> Tile.STATE_INACTIVE
        }
        tile.subtitle = if (choices.switchedOn) {
            statusOf(app.syncer.state.value, app.syncer.overview.value).title
        } else {
            "Off"
        }
        tile.updateTile()
    }
}
