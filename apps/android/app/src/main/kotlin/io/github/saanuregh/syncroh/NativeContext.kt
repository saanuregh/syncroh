// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh

import android.content.Context

/** Gives the engine the app's context; see `crates/syncroh-mobile/src/android.rs`. */
object NativeContext {
    init {
        System.loadLibrary("syncroh_mobile")
    }

    /** [context] must be the application context, which lives as long as the process. */
    @JvmStatic
    external fun install(context: Context)
}
