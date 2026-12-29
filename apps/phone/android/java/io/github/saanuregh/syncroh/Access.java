// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh;

import android.Manifest;
import android.annotation.SuppressLint;
import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.os.FileUtils;
import android.os.PowerManager;
import android.provider.DocumentsContract;
import android.provider.Settings;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/** What the user allows, the system's own pages for it, and files the user picks in other apps. */
final class Access {
    private Access() {}

    static boolean files() {
        return Environment.isExternalStorageManager();
    }

    /** Older versions of Android ask for no permission to show notifications. */
    static boolean notifications() {
        return Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU
                || granted(Manifest.permission.POST_NOTIFICATIONS);
    }

    /** Nor to use the local network. */
    static boolean localNetwork() {
        return Build.VERSION.SDK_INT < 37 || granted("android.permission.ACCESS_LOCAL_NETWORK");
    }

    static boolean battery() {
        return App.context.getSystemService(PowerManager.class).isIgnoringBatteryOptimizations(App.context.getPackageName());
    }

    private static boolean granted(String permission) {
        return App.context.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED;
    }

    static void openFiles() {
        // Some makers have only the list of all apps.
        open(own(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION),
                new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION));
    }

    /** The question to be exempt from the battery limits, or the list to take that back. */
    @SuppressLint("BatteryLife") // Syncing at any time is what the app is for.
    static void openBattery() {
        // Some makers left these out; the app's own page leads to their battery settings.
        open(battery()
                        ? new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
                        : own(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS),
                own(Settings.ACTION_APPLICATION_DETAILS_SETTINGS));
    }

    /** The app's page in the settings, for a permission Android no longer asks for. */
    static void openOwn() {
        open(own(Settings.ACTION_APPLICATION_DETAILS_SETTINGS), null);
    }

    private static Intent own(String action) {
        return new Intent(action, Uri.fromParts("package", App.context.getPackageName(), null));
    }

    private static void open(Intent page, Intent otherwise) {
        try {
            App.context.startActivity(page.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        } catch (ActivityNotFoundException error) {
            if (otherwise == null) throw error;
            App.context.startActivity(otherwise.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        }
    }

    static String storage() {
        return Environment.getExternalStorageDirectory().getPath();
    }

    static Intent folderPicker() {
        return new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
    }

    /** The document id of a picked folder of the phone's own storage, or null for another place. */
    static String pickedFolder(Intent answer) {
        Uri tree = answer.getData();
        return "com.android.externalstorage.documents".equals(tree.getAuthority())
                ? DocumentsContract.getTreeDocumentId(tree)
                : null;
    }

    static Intent logPicker() {
        return new Intent(Intent.ACTION_CREATE_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType("application/zip")
                .putExtra(Intent.EXTRA_TITLE, "syncroh-log.zip");
    }

    /** Writes the files of the directory `logs` into the zip file the user picked. */
    static void saveLog(Intent answer, String logs) throws IOException {
        File[] files = new File(logs).listFiles();
        if (files == null) throw new IOException("there is no log yet");
        Arrays.sort(files);
        try (OutputStream out = App.context.getContentResolver().openOutputStream(answer.getData(), "wt");
                ZipOutputStream zip = new ZipOutputStream(out)) {
            for (File file : files) {
                zip.putNextEntry(new ZipEntry(file.getName()));
                try (FileInputStream in = new FileInputStream(file)) {
                    FileUtils.copy(in, zip);
                }
                zip.closeEntry();
            }
        }
    }
}
