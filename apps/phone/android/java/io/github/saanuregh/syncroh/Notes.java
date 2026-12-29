// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.graphics.drawable.Icon;
import java.util.List;

/** The app's notifications: the one Android wants for the service, and what needs the user. */
final class Notes {
    static final int STATUS_ID = 1;
    private static final int NEEDS_ID = 2;
    private static final int NOT_RUNNING_ID = 3;
    private static final String STATUS = "status";
    private static final String NEEDS = "needs";

    private static volatile String title = "Starting";
    private static volatile String detail;
    private static volatile String icon = "ic_syncing";

    private Notes() {}

    private static boolean channelsMade;

    private static synchronized NotificationManager manager() {
        NotificationManager manager = App.context.getSystemService(NotificationManager.class);
        if (channelsMade) return manager;
        NotificationChannel status =
                new NotificationChannel(STATUS, "Syncing in the background", NotificationManager.IMPORTANCE_LOW);
        status.setShowBadge(false);
        manager.createNotificationChannels(List.of(
                status, new NotificationChannel(NEEDS, "Something needs you", NotificationManager.IMPORTANCE_DEFAULT)));
        channelsMade = true;
        return manager;
    }

    static Notification status() {
        manager();
        Intent stop = new Intent(App.context, SyncService.class).setAction(SyncService.SWITCH_OFF);
        PendingIntent pressed = PendingIntent.getService(App.context, 0, stop, PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(App.context, STATUS)
                .setSmallIcon(icon(icon))
                .setContentTitle(title)
                .setContentText(detail)
                .setContentIntent(open("home"))
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setShowWhen(false)
                .setCategory(Notification.CATEGORY_SERVICE)
                .addAction(new Notification.Action.Builder(null, "Switch off", pressed).build())
                .build();
    }

    /** What the service's notification says from now on, also when the service starts later. */
    static void setStatus(String newTitle, String newDetail, String newIcon) {
        title = newTitle;
        detail = newDetail;
        icon = newIcon;
        if (Phone.service != null) manager().notify(STATUS_ID, status());
    }

    static void needsYou(String title, String text) {
        manager().notify(NEEDS_ID, needs(title, text, "manage").build());
    }

    static void nothingNeedsYou() {
        manager().cancel(NEEDS_ID);
    }

    /** Android refused to start the service, which it does only while the app is not open. */
    static void notRunning() {
        String text = "Android did not let it start in the background. Open syncroh to start it, and "
                + "remove its battery limits in the settings.";
        manager().notify(
                NOT_RUNNING_ID, needs("syncroh is not running", text, "home").setOnlyAlertOnce(true).build());
    }

    static void runs() {
        manager().cancel(NOT_RUNNING_ID);
    }

    private static Notification.Builder needs(String title, String text, String screen) {
        return new Notification.Builder(App.context, NEEDS)
                .setSmallIcon(icon("ic_needs_you"))
                .setContentTitle(title)
                .setContentText(text)
                .setStyle(new Notification.BigTextStyle().bigText(text))
                .setContentIntent(open(screen))
                .setAutoCancel(true);
    }

    /** Opens the app at `screen`, which the app reads as the pressed notification's payload. */
    private static PendingIntent open(String screen) {
        Intent intent = App.context.getPackageManager().getLaunchIntentForPackage(App.context.getPackageName());
        // The one that is open comes to the front, and not a second one on top of it.
        intent.setAction("io.github.saanuregh.syncroh.OPEN")
                .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)
                .putExtra("screen", screen);
        return PendingIntent.getActivity(
                App.context, screen.hashCode(), intent, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    private static Icon icon(String name) {
        String app = App.context.getPackageName();
        return Icon.createWithResource(app, App.context.getResources().getIdentifier(name, "drawable", app));
    }
}
