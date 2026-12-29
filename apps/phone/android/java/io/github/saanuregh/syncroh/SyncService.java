// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;

/** Keeps the process alive, and with it the engine, for as long as the user wants to sync. */
public final class SyncService extends Service {
    static final String SWITCH_OFF = "io.github.saanuregh.syncroh.SWITCH_OFF";

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        App.use(this);
        synchronized (Phone.class) {
            try {
                // Android wants this within seconds of every start, also of one that ends at once.
                startForeground(Notes.STATUS_ID, Notes.status());
            } catch (IllegalStateException error) {
                // Android itself started the service again, after it had ended the app.
                Phone.refused(error);
                stopSelf();
                return START_NOT_STICKY;
            }
            Phone.service = this;
        }
        Notes.runs();
        // Not under the lock: other threads of the app, which this may wait for, take it.
        App.wake(this);
        if (intent != null && SWITCH_OFF.equals(intent.getAction())) nativeSwitchOff();
        synchronized (Phone.class) {
            if (Phone.background) return START_STICKY;
            end();
            return START_NOT_STICKY;
        }
    }

    /** Under the lock of {@link Phone}. */
    void end() {
        Phone.service = null;
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    @Override
    public void onDestroy() {
        synchronized (Phone.class) {
            if (Phone.service == this) Phone.service = null;
        }
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private static native void nativeSwitchOff();
}
