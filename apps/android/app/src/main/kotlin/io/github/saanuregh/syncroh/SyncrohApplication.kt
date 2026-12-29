// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh

import android.app.Application
import android.util.Log
import io.github.saanuregh.syncroh.engine.AppException
import io.github.saanuregh.syncroh.engine.initLogging
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableSharedFlow

class SyncrohApplication : Application() {
    /** Lives as long as the process, so what a screen started goes on when the screen closes. */
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    lateinit var settings: Settings
        private set
    lateinit var notes: Notes
        private set
    lateinit var syncer: Syncer
        private set
    lateinit var joining: Joining
        private set

    /** Why something the user started failed, for the screen that is open. */
    val messages = MutableSharedFlow<String>()

    override fun onCreate() {
        super.onCreate()
        NativeContext.install(this)
        try {
            initLogging(File(noBackupFilesDir, "logs").path)
        } catch (error: AppException) {
            Log.e("syncroh", "no log files", error)
        }
        settings = Settings(this)
        notes = Notes(this)
        syncer = Syncer(this, settings, scope, notes)
        syncer.start()
        joining = Joining(syncer, scope)
        Watchdog.schedule(this)
    }
}
