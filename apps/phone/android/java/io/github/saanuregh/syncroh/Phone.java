// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh;

import android.app.ForegroundServiceStartNotAllowedException;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.wifi.WifiManager;
import android.os.BatteryManager;
import android.os.Build;
import android.os.PowerManager;
import android.provider.Settings;
import android.util.Log;

/** What the app's Rust code asks of Android. All of it may be called from any thread. */
final class Phone {
    private static final int NO_NETWORK = 0;
    private static final int WIFI = 1;
    private static final int ETHERNET = 2;
    private static final int CELLULAR = 3;
    private static final int OTHER = 4;

    /**
     * Whether the app wants to run without a screen, and the service that lets it. Both change only
     * under the lock of this class, so that a service that ends does not take a new start with it.
     */
    static volatile boolean background;
    static volatile SyncService service;

    private static WifiManager.MulticastLock hearing;
    private static PowerManager.WakeLock awake;

    private Phone() {}

    /** Called once, before anything else here. */
    static void start(Context any) {
        App.use(any);
        hearing = App.context.getSystemService(WifiManager.class).createMulticastLock("syncroh");
        hearing.setReferenceCounted(false);
        awake = App.context.getSystemService(PowerManager.class)
                .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "syncroh:sync");
        awake.setReferenceCounted(false);
        watchPower();
        watchNetwork();
        Watchdog.schedule();
    }

    static String name() {
        String name = Settings.Global.getString(App.context.getContentResolver(), Settings.Global.DEVICE_NAME);
        return name == null ? Build.MODEL : name;
    }

    static void hearLocalNetwork(boolean on) {
        if (on) hearing.acquire();
        else hearing.release();
    }

    static void keepAwake(boolean on, long limitMillis) {
        if (on) awake.acquire(limitMillis);
        else awake.release();
    }

    static synchronized void runInBackground(boolean on) {
        background = on;
        SyncService running = service;
        if (!on) {
            if (running != null) running.end();
            return;
        }
        if (running != null) return;
        try {
            App.context.startForegroundService(new Intent(App.context, SyncService.class));
        } catch (IllegalStateException error) {
            refused(error);
        }
    }

    /**
     * Android lets the service start from the background only while the battery exemption is given;
     * opening the app starts it.
     */
    static void refused(IllegalStateException error) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S
                || !(error instanceof ForegroundServiceStartNotAllowedException)) throw error;
        Log.w("syncroh", "Android does not let the service start now", error);
        Notes.notRunning();
    }

    private static void watchNetwork() {
        App.context.getSystemService(ConnectivityManager.class).registerDefaultNetworkCallback(
                new ConnectivityManager.NetworkCallback() {
                    @Override
                    public void onCapabilitiesChanged(Network network, NetworkCapabilities able) {
                        boolean metered = !able.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED);
                        nativeNetwork(network.getNetworkHandle(), kindOf(able), metered);
                    }

                    @Override
                    public void onLost(Network network) {
                        nativeNetwork(0, NO_NETWORK, false);
                    }
                });
    }

    /** A VPN has the transports of the network below it too, where the system knows them. */
    private static int kindOf(NetworkCapabilities able) {
        if (able.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) return CELLULAR;
        if (able.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return WIFI;
        if (able.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) return ETHERNET;
        return OTHER;
    }

    private static void watchPower() {
        IntentFilter changes = new IntentFilter();
        changes.addAction(Intent.ACTION_POWER_CONNECTED);
        changes.addAction(Intent.ACTION_POWER_DISCONNECTED);
        changes.addAction(PowerManager.ACTION_POWER_SAVE_MODE_CHANGED);
        App.context.registerReceiver(
                new BroadcastReceiver() {
                    @Override
                    public void onReceive(Context any, Intent intent) {
                        tellPower(intent.getAction());
                    }
                },
                changes);
        tellPower(null);
    }

    private static void tellPower(String change) {
        Intent battery = App.context.registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
        boolean charging = battery != null && battery.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) != 0;
        // The battery's own broadcast can still have the old state here.
        if (Intent.ACTION_POWER_CONNECTED.equals(change)) charging = true;
        if (Intent.ACTION_POWER_DISCONNECTED.equals(change)) charging = false;
        nativePower(charging, App.context.getSystemService(PowerManager.class).isPowerSaveMode());
    }

    private static native void nativeNetwork(long id, int kind, boolean metered);

    private static native void nativePower(boolean charging, boolean saver);
}
