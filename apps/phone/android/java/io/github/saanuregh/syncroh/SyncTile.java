// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh;

import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;

/** Switches background syncing on and off from the quick settings. */
public final class SyncTile extends TileService {
    @Override
    public void onStartListening() {
        App.wake(this);
        show();
    }

    @Override
    public void onClick() {
        App.wake(this);
        nativeToggle();
        show();
    }

    private void show() {
        Tile tile = getQsTile();
        if (tile == null) return;
        // The state's title, "" while syncing is off, or null before the app was set up.
        String title = nativeTitle();
        tile.setState(title == null ? Tile.STATE_UNAVAILABLE : title.isEmpty() ? Tile.STATE_INACTIVE : Tile.STATE_ACTIVE);
        tile.setSubtitle(title == null || title.isEmpty() ? "Off" : title);
        tile.updateTile();
    }

    private static native void nativeToggle();

    private static native String nativeTitle();
}
