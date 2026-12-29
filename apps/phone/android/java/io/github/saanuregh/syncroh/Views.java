// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh;

import android.view.View;
import android.view.ViewGroup;
import android.view.inspector.WindowInspector;
import android.webkit.CookieManager;
import android.webkit.WebView;
import java.util.function.Consumer;

/** What NSH's views need on Android beyond what NSH gives them. */
final class Views {
    private Views() {}

    /**
     * Has the web page drawn into a layer of its own. Where Android draws with OpenGL, NSH's web
     * view otherwise stays blank, as on the emulator with Android 16.
     */
    static void showWebPage() {
        inWindows(Views::layer);
    }

    private static void layer(View view) {
        if (view instanceof WebView) view.setLayerType(View.LAYER_TYPE_HARDWARE, null);
        if (!(view instanceof ViewGroup)) return;
        ViewGroup group = (ViewGroup) view;
        for (int i = 0; i < group.getChildCount(); i++) layer(group.getChildAt(i));
    }

    /** Signs the web page out. NSH's web view keeps its cookies, also when it is incognito. */
    static void forgetWebPage() {
        App.context.getMainExecutor().execute(() -> CookieManager.getInstance().removeAllCookies(null));
    }

    /**
     * Keeps password managers from offering to store an invite. NSH's field takes no suggestions
     * from the keyboard only as a password.
     */
    static void neverFillIn() {
        inWindows(root -> root.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS));
    }

    private static void inWindows(Consumer<View> work) {
        App.context.getMainExecutor().execute(() -> WindowInspector.getGlobalWindowViews().forEach(work));
    }
}
