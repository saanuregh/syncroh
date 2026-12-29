// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh

import android.app.ForegroundServiceStartNotAllowedException
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.IBinder
import android.util.Log
import androidx.annotation.RequiresApi
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.launch

/**
 * Keeps the process, and so the engine in [Syncer], alive while no screen is open. It also runs
 * while the engine waits, since nothing else would notice that Wi-Fi is back.
 */
class SyncService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private var showing: Job? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val app = application as SyncrohApplication
        if (intent?.action == SWITCH_OFF) {
            app.settings.change { it.copy(switchedOn = false) }
        }
        // Android wants this within seconds of every start, also of one that ends at once.
        startForeground(
            Notes.STATUS_ID,
            app.notes.status(app.syncer.state.value, app.syncer.overview.value),
        )
        if (!wanted(app)) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }
        if (showing == null) {
            showing = scope.launch {
                combine(app.syncer.state, app.syncer.overview, app.settings.choices) { state, overview, choices ->
                    statusOf(state, overview).takeIf { choices.switchedOn }
                }.distinctUntilChanged().collect { status ->
                    if (status == null) {
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf()
                    } else {
                        app.notes.showStatus(app.notes.status(app.syncer.state.value, app.syncer.overview.value))
                    }
                }
            }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    companion object {
        private const val TAG = "syncroh"
        const val SWITCH_OFF = "io.github.saanuregh.syncroh.SWITCH_OFF"

        private fun wanted(app: SyncrohApplication): Boolean =
            app.settings.choices.value.let { it.switchedOn && it.setUp }

        /** Starts the service if the user wants it; harmless when it runs. */
        fun ensure(context: Context) {
            val app = context.applicationContext as SyncrohApplication
            if (!wanted(app)) return
            val start = { app.startForegroundService(Intent(app, SyncService::class.java)); Unit }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) startIfAllowed(start) else start()
        }

        @RequiresApi(Build.VERSION_CODES.S)
        private fun startIfAllowed(start: () -> Unit) {
            try {
                start()
            } catch (error: ForegroundServiceStartNotAllowedException) {
                // From the background only while the battery exemption is given; opening the app
                // starts it.
                Log.w(TAG, "Android does not let the service start now", error)
            }
        }
    }
}
