// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import io.github.saanuregh.syncroh.ui.Root
import io.github.saanuregh.syncroh.ui.SyncrohTheme
import kotlinx.coroutines.flow.MutableStateFlow

class MainActivity : ComponentActivity() {
    /** The screen a notification asked for, until it is shown. */
    private val asked = MutableStateFlow<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (savedInstanceState == null) asked.value = intent.action
        setContent { SyncrohTheme { Root(application as SyncrohApplication, asked) } }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        asked.value = intent.action
    }

    override fun onResume() {
        super.onResume()
        // The user may come back from the system's settings.
        (application as SyncrohApplication).syncer.checkAccess()
        SyncService.ensure(this)
    }

    companion object {
        const val HOME = "io.github.saanuregh.syncroh.HOME"
        const val MANAGE = "io.github.saanuregh.syncroh.MANAGE"
    }
}
