// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh

import android.app.NotificationManager
import io.github.saanuregh.syncroh.engine.Health
import java.io.File
import kotlin.time.Duration.Companion.minutes
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The app's own engine and service with a computer of the cluster, which here is the `syncroh`
 * command running on the phone. Neither leaves the phone: relays and discovery are off.
 */
class SyncTest {
    private val app = testedApp
    private lateinit var phoneFiles: SharedDirectory
    private val computer = Computer(File(app.cacheDir, "computer"))

    @Before
    fun prepare() {
        allowFiles()
        allowNotifications()
        phoneFiles = SharedDirectory("phone")
        startOver(app)
        computer.start()
    }

    @After
    fun clean() {
        app.settings.change { it.copy(switchedOn = false) }
        computer.close()
        phoneFiles.close()
    }

    @Test
    fun joinsSyncsBothWaysAndComesBackAsTheSameDevice() = runBlocking {
        withTimeout(3.minutes) {
            app.syncer.needed {
                joinAndSync()
            }
            // Nothing needs the engine now, and the switch is off.
            app.syncer.state.first { it is EngineState.Waiting }
            computer.write("docs/while-away.txt", "sent later")

            app.settings.change { it.copy(setUp = true, switchedOn = true, run = it.run.copy(onlyWifi = false, allowMetered = true)) }
            SyncService.ensure(app)
            app.syncer.state.first { it is EngineState.Running }
            eventually { File(phoneFiles.file, "docs/while-away.txt").exists() }
            assertEquals("the same device, once", 2, computer.run("device", "list").lines().count { "phone" in it || "computer" in it })
            val notifications = app.getSystemService(NotificationManager::class.java)
            assertNotNull(notifications.activeNotifications.find { it.id == Notes.STATUS_ID })

            app.settings.change { it.copy(switchedOn = false) }
            app.syncer.state.first { it is EngineState.Waiting }
            eventually { "SyncService" !in shell("dumpsys activity services ${app.packageName}") }
        }
    }

    private suspend fun joinAndSync() {
        val running = app.syncer.state.first { it is EngineState.Running || it is EngineState.Failed }
        assertTrue("$running", running is EngineState.Running)
        app.joining.join(computer.invite("phone", "docs"))
        app.settings.choices.first { it.joined }
        assertEquals(JoinState.Idle(), app.joining.state.first { it is JoinState.Idle })
        app.syncer.overview.first { it != null && "docs" in it.offered }

        computer.write("docs/from-computer.txt", "hello phone")
        val folder = File(phoneFiles.file, "docs")
        app.syncer.withEngine { it.addFolder("docs", folder.path) }
        eventually { File(folder, "from-computer.txt").takeIf(File::exists)?.readText() == "hello phone" }

        File(folder, "from-phone.txt").writeText("hello computer")
        eventually { computer.read("docs/from-phone.txt") == "hello computer" }
        File(folder, "from-computer.txt").appendText(", changed")
        eventually { computer.read("docs/from-computer.txt") == "hello phone, changed" }
        File(folder, "from-computer.txt").delete()
        eventually { computer.read("docs/from-computer.txt") == null }
        assertTrue("awake while files move", keepsThePhoneAwake())
        app.syncer.overview.first { it?.state?.health == Health.SYNCED }
        eventually { !keepsThePhoneAwake() }
    }

    private fun keepsThePhoneAwake() =
        shell("dumpsys power").lines().any { "PARTIAL_WAKE_LOCK" in it && "syncroh:sync" in it }
}
