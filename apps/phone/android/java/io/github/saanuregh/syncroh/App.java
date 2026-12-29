// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh;

import android.content.Context;
import com.longbridge.nsh.NshView;

/** Wakes the app, whose logic is all in Rust, when the system and not the user starts it. */
final class App {
    /** The application's own, which lives as long as the process. */
    static Context context;

    private static boolean loaded;

    private App() {}

    static void use(Context any) {
        context = any.getApplicationContext();
    }

    /** Starts the app if it does not run, and has it look at everything again. Main thread only. */
    static void wake(Context any) {
        use(any);
        if (!loaded) {
            // Loads the library, and hands it the app's context, which NSH does with its first view.
            new NshView(context).destroy();
            loaded = true;
        }
        nativeWake();
    }

    private static native void nativeWake();
}
