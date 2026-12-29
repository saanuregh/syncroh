// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh.ui

import android.graphics.Bitmap
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.ComposeTestRule
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performTextInput
import androidx.test.platform.app.InstrumentationRegistry
import io.github.saanuregh.syncroh.Choices
import io.github.saanuregh.syncroh.EngineState
import io.github.saanuregh.syncroh.JoinState
import io.github.saanuregh.syncroh.engine.FolderOverview
import io.github.saanuregh.syncroh.engine.Health
import io.github.saanuregh.syncroh.engine.Need
import io.github.saanuregh.syncroh.engine.NeedKind
import io.github.saanuregh.syncroh.engine.Overview
import io.github.saanuregh.syncroh.engine.SyncState
import io.github.saanuregh.syncroh.engine.defaultRunSettings
import io.github.saanuregh.syncroh.statusOf
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

private const val STORAGE = "/storage/emulated/0"

/**
 * The screens with made-up states. Each is saved as a picture in both themes when the tests run
 * with `additionalTestOutputDir`, which Gradle sets.
 */
class ScreensTest {
    @get:Rule
    val rule = createComposeRule()

    private var dark by mutableStateOf(false)
    private var shown by mutableStateOf<@Composable () -> Unit>({})
    private val clicked = mutableListOf<String>()

    private fun show(name: String, screen: @Composable () -> Unit) {
        shown = screen
        for (theme in listOf(false, true)) {
            dark = theme
            rule.picture(if (theme) "$name-dark" else name)
        }
    }

    private fun begin() = rule.setContent { SyncrohTheme(dark) { shown() } }

    private fun home(state: EngineState?, overview: Overview?): @Composable () -> Unit = {
        HomeScreen(
            status = state?.let { statusOf(it, overview) } ?: statusOf(overview!!),
            overview = overview,
            running = state == null,
            actions = HomeActions(
                syncNow = { clicked += "sync" },
                setPaused = { clicked += "pause $it" },
                openFolder = { clicked += "open $it" },
                addFolder = { clicked += "add $it" },
                manage = { clicked += "manage" },
                settings = { clicked += "settings" },
            ),
        )
    }

    @Test
    fun home() {
        begin()
        val synced = overview(
            Health.SYNCED,
            "all synced",
            listOf(folder("Camera", Health.SYNCED, "synced"), folder("notes", Health.SYNCED, "synced")),
        )
        show("home-synced", home(null, synced))
        rule.onNodeWithText("2 of 3 devices online").assertExists()
        rule.onNodeWithText("notes").performClick()
        rule.onNodeWithText("Sync now").performClick()
        rule.onNodeWithText("Pause syncing").performClick()
        assertEquals(listOf("open notes", "sync", "pause true"), clicked)

        val busy = listOf(folder("Camera", Health.FETCHING, "fetching 12"), folder("notes", Health.SYNCED, "synced"))
        show("home-syncing", home(null, overview(Health.FETCHING, "syncing · 12 files", busy)))
        show("home-paused", home(null, synced.copy(paused = true, state = state(Health.PAUSED, "paused"))))
        rule.onNodeWithText("Sync now").assertIsNotEnabled()
        rule.onNodeWithText("Continue syncing").assertIsEnabled()

        val held = Need("folder-notes", NeedKind.FOLDER, "notes", "24 files were deleted here. They are not deleted elsewhere until you say so.")
        val needy = synced.copy(
            state = state(Health.NEEDS_YOU, "1 needs you"),
            folders = listOf(folder("Camera", Health.SYNCED, "synced"), folder("notes", Health.NEEDS_YOU, "deletes held")),
            needs = listOf(held),
        )
        show("home-needs-you", home(null, needy))
        clicked.clear()
        rule.onNodeWithText(held.text).performClick()
        assertEquals(listOf("manage"), clicked)

        show("home-failed", home(null, overview(Health.FAILED, "1 folder failed", listOf(folder("notes", Health.FAILED, "failed")))))
        show("home-offline", home(null, overview(Health.OFFLINE, "no device online", synced.folders).copy(othersOnline = 0u)))
        show("home-waiting", home(EngineState.Waiting("Waiting for Wi-Fi."), synced))
        rule.onNodeWithText("Waiting for Wi-Fi").assertExists()
        show("home-start-failed", home(EngineState.Failed("cannot read the device key: its Keystore key is gone"), null))
        show("home-empty", home(null, overview(Health.SYNCED, "all synced", emptyList())))
        show("home-offered", home(null, overview(Health.SYNCED, "all synced", synced.folders).copy(offered = listOf("Music", "A folder with quite a long name for a phone"))))
    }

    @Test
    fun setup() {
        begin()
        val actions = SetupActions({ clicked += "files" }, {}, {}, {}, { clicked += "done" })
        show("setup") { SetupContent(Allowed(files = false, notifications = false, localNetwork = false, battery = false), actions) }
        rule.onNodeWithText("Allow files to continue").assertIsNotEnabled()
        show("setup-some") { SetupContent(Allowed(files = true, notifications = true, localNetwork = false, battery = false), actions) }
        rule.onNodeWithText("Continue").performClick()
        assertEquals(listOf("done"), clicked)
    }

    @Test
    fun join() {
        begin()
        fun screen(state: JoinState): @Composable () -> Unit = {
            JoinScreen(state, null, { clicked += "join $it" }, { clicked += "confirm $it" }, { clicked += "cancel" })
        }
        show("join", screen(JoinState.Idle()))
        show("join-failed", screen(JoinState.Idle("the inviting device did not answer; is the invite still open?")))
        show("join-working", screen(JoinState.Working))
        shown = screen(JoinState.Idle())
        rule.onNodeWithText("Type the 12 words").performClick()
        rule.onNodeWithText("The 12 words of the invite").performTextInput("one two three")
        rule.onNodeWithText("3 of 12 words").assertIsNotEnabled()
        show("join-words", screen(JoinState.Idle()))
        rule.onNodeWithText("one two three").performTextInput(" four five six seven eight nine ten eleven twelve ")
        val root = "sha384:" + "0123456789abcdef".repeat(6)
        show("join-confirm", screen(JoinState.Confirm(root, "nas")))
        rule.onNodeWithText("They are the same").performClick()
        assertEquals(listOf("confirm $root"), clicked)
    }

    @Test
    fun foldersAndSettings() {
        begin()
        show("add-folder") { AddFolderScreen("Music", STORAGE, {}, { clicked += it }) }
        rule.onNodeWithText("Add folder").performClick()
        assertEquals(listOf("$STORAGE/Music"), clicked)
        show("add-folder-refused") { AddFolderScreen("Android", STORAGE, {}, {}) }
        rule.onNodeWithText("Add folder").assertIsNotEnabled()
        clicked.clear()
        show("folder") { FolderScreen(folder("notes", Health.SYNCED, "synced"), {}, {}, { clicked += "remove" }) }
        rule.onNodeWithText("Stop syncing on this phone").performClick()
        rule.picture("folder-remove-dark")
        assertEquals(emptyList<String>(), clicked)
        rule.onNodeWithText("Stop syncing").performClick()
        assertEquals(listOf("remove"), clicked)

        var choices by mutableStateOf(Choices(switchedOn = true, defaultRunSettings(), setUp = true, joined = true))
        show("settings") { SettingsScreen(choices, { choices = it(choices) }, {}, {}) }
        rule.onNodeWithText("Only on Wi-Fi").performClick()
        rule.waitForIdle()
        assertEquals(false, choices.run.onlyWifi)
        choices = choices.copy(switchedOn = false)
        show("settings-off") { SettingsScreen(choices, { choices = it(choices) }, {}, {}) }
        rule.onNodeWithText("Only while charging").assertIsNotEnabled()
    }

    private fun state(health: Health, label: String) = SyncState(health, label, "Synced as far as this phone knows.")

    private fun folder(id: String, health: Health, label: String) = FolderOverview(id, "$STORAGE/Documents/$id", state(health, label))

    private fun overview(health: Health, label: String, folders: List<FolderOverview>) = Overview(
        device = "pixel-9",
        state = state(health, label),
        paused = false,
        others = 3u,
        othersOnline = 2u,
        folders = folders,
        offered = emptyList(),
        needs = emptyList(),
    )
}

/** [savePicture], once the screen has settled. */
fun ComposeTestRule.picture(name: String) {
    waitForIdle()
    savePicture(name)
}

/** Saves the whole screen, if the tests were started to save pictures. */
fun savePicture(name: String) {
    val directory = InstrumentationRegistry.getArguments().getString("additionalTestOutputDir") ?: return
    // The system shows a frame a little after the app has drawn it.
    Thread.sleep(300)
    val screen = InstrumentationRegistry.getInstrumentation().uiAutomation.takeScreenshot()
    File(directory).mkdirs()
    File(directory, "$name.png").outputStream().use { screen.compress(Bitmap.CompressFormat.PNG, 100, it) }
}
