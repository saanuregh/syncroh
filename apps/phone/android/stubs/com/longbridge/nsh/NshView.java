// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package com.longbridge.nsh;

/** The part of NSH's class that `java/` uses, to compile against. `nsh` packages the real one. */
public class NshView extends android.widget.FrameLayout {
    public NshView(android.content.Context context) {
        super(context);
    }

    public void destroy() {}
}
