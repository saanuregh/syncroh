// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh;

import android.view.View;
import android.view.ViewGroup;
import android.view.inspector.WindowInspector;
import android.webkit.CookieManager;
import android.webkit.WebView;

/** What the engine's web page needs beyond NSH's web view. */
final class WebPage {
    private WebPage() {}

    /**
     * Has the page drawn into a layer of its own. Where Android draws with OpenGL, NSH's web view
     * otherwise stays blank, as on the emulator with Android 16.
     */
    static void makeVisible() {
        App.context.getMainExecutor().execute(() -> WindowInspector.getGlobalWindowViews().forEach(WebPage::layer));
    }

    private static void layer(View view) {
        if (view instanceof WebView) view.setLayerType(View.LAYER_TYPE_HARDWARE, null);
        if (!(view instanceof ViewGroup)) return;
        ViewGroup group = (ViewGroup) view;
        for (int i = 0; i < group.getChildCount(); i++) layer(group.getChildAt(i));
    }

    /** Signs the page out. NSH's web view keeps its cookies on Android, also when it is incognito. */
    static void forget() {
        CookieManager.getInstance().removeAllCookies(null);
    }
}
