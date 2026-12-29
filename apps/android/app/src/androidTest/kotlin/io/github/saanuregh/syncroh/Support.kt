// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh

import android.os.Build
import android.os.Environment
import android.os.ParcelFileDescriptor
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import kotlinx.coroutines.delay
import org.junit.Assert.assertTrue

/** The app under test, in the process the tests run in. */
val testedApp: SyncrohApplication
    get() = InstrumentationRegistry.getInstrumentation().targetContext.applicationContext as SyncrohApplication

/** Runs [command] as adb's shell does, and returns what it prints. */
fun shell(command: String): String {
    val output = InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand(command)
    return ParcelFileDescriptor.AutoCloseInputStream(output).bufferedReader().use { it.readText() }
}

fun allowFiles() {
    shell("appops set --uid ${testedApp.packageName} MANAGE_EXTERNAL_STORAGE allow")
    assertTrue("access to all files", Environment.isExternalStorageManager())
}

fun allowNotifications() {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        shell("pm grant ${testedApp.packageName} android.permission.POST_NOTIFICATIONS")
    }
}

/** Makes [app] a phone that was never set up, whose engine uses neither relays nor discovery. */
fun startOver(app: SyncrohApplication) {
    val home = File(app.noBackupFilesDir, "syncroh")
    app.settings.change { it.copy(switchedOn = false, setUp = false, joined = false) }
    home.deleteRecursively()
    Syncer.vaultFile(app).delete()
    home.mkdirs()
    File(home, "syncroh.toml").writeText(
        """
        [device]
        name = "phone"
        key_backend = "keychain"
        [ui]
        address = "127.0.0.1:0"
        [network]
        relays = "none"
        """.trimIndent(),
    )
    app.syncer.checkAccess()
}

suspend fun eventually(check: () -> Boolean) {
    while (!check()) delay(200)
}

/** A program that `native.py tests` built; it runs as the app, with the app's rights. */
fun program(name: String, vararg arguments: String): ProcessBuilder {
    val tests = InstrumentationRegistry.getInstrumentation().context
    val file = File(tests.applicationInfo.nativeLibraryDir, "lib${name}_exe.so")
    return ProcessBuilder(file.path, *arguments).redirectErrorStream(true)
}

/** A directory of the phone's shared storage, removed by [use]. */
class SharedDirectory(name: String) : AutoCloseable {
    val file = File(Environment.getExternalStorageDirectory(), "syncroh-test-$name").apply {
        deleteRecursively()
        check(mkdirs())
    }

    override fun close() {
        file.deleteRecursively()
    }
}
