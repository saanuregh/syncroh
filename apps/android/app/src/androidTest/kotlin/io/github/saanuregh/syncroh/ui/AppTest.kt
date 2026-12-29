// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.view.View
import android.view.ViewGroup
import android.webkit.WebView
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.lifecycle.Lifecycle
import io.github.saanuregh.syncroh.Computer
import io.github.saanuregh.syncroh.EngineState
import io.github.saanuregh.syncroh.MainActivity
import io.github.saanuregh.syncroh.SharedDirectory
import io.github.saanuregh.syncroh.allowFiles
import io.github.saanuregh.syncroh.allowNotifications
import io.github.saanuregh.syncroh.startOver
import io.github.saanuregh.syncroh.testedApp
import java.io.File
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.BeforeClass
import org.junit.Rule
import org.junit.Test

private const val SOON = 60_000L

/** The whole app used by hand: from the first start to a synced folder and the web page. */
@OptIn(ExperimentalTestApi::class)
class AppTest {
    @get:Rule
    val rule = createAndroidComposeRule<MainActivity>()

    private val computer = Computer(File(testedApp.cacheDir, "computer"))
    private lateinit var phoneFiles: SharedDirectory

    @Before
    fun prepare() {
        phoneFiles = SharedDirectory("app")
        computer.start()
    }

    @After
    fun clean() {
        savePicture("app-end")
        testedApp.settings.change { it.copy(switchedOn = false) }
        computer.close()
        phoneFiles.close()
    }

    @Test
    fun aNewPhoneJoinsAndSyncsAFolder() {
        computer.write("docs/hello.txt", "hello phone")
        val clipboard = testedApp.getSystemService(ClipboardManager::class.java)
        rule.waitUntilExactlyOneExists(hasText("Continue"), SOON)
        rule.picture("app-setup")
        rule.onNodeWithText("Continue").performClick()

        val link = computer.invite("phone", "docs")
        rule.runOnUiThread { clipboard.setPrimaryClip(ClipData.newPlainText("invite", "nothing")) }
        rule.onNodeWithText("Paste the link").performClick()
        rule.onNodeWithText("Copy the invite link first", substring = true).assertExists()
        rule.runOnUiThread { clipboard.setPrimaryClip(ClipData.newPlainText("invite", link)) }
        rule.onNodeWithText("Paste the link").performClick()

        rule.waitUntilExactlyOneExists(hasText("Add"), SOON)
        rule.picture("app-offered")
        rule.onNodeWithText("Add").performClick()
        val folder = File(phoneFiles.file, "docs")
        rule.onNodeWithText("Folder on this phone").performTextReplacement(folder.path)
        rule.onNodeWithText("Add folder").performClick()
        rule.waitUntilExactlyOneExists(hasText("synced"), SOON)
        assertEquals("hello phone", File(folder, "hello.txt").readText())
        rule.picture("app-home")

        rule.onNodeWithContentDescription("Settings").performClick()
        rule.onNodeWithText("Manage devices, conflicts and trash").performScrollTo().performClick()
        rule.waitUntilExactlyOneExists(hasText("Done"), SOON)
        rule.waitUntil("the web page shows the folder", SOON) { webPageShows("Shared with") }
        rule.picture("app-manage")

        // In the background only the settings decide, also with the page left open.
        testedApp.settings.change { it.copy(switchedOn = false) }
        rule.activityRule.scenario.moveToState(Lifecycle.State.CREATED)
        rule.waitUntil("the engine stops", SOON) { testedApp.syncer.state.value is EngineState.Waiting }
        rule.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
        rule.waitUntil("the web page is back", SOON) {
            testedApp.syncer.state.value is EngineState.Running && webPageShows("Shared with")
        }
        rule.onNodeWithText("Done").performClick()
        rule.onNodeWithContentDescription("Back").performClick()
        rule.onNodeWithText("Sync now").assertExists()
    }

    private fun webPageShows(text: String): Boolean {
        val answer = CompletableFuture<String>()
        rule.runOnUiThread {
            val page = webView(rule.activity.window.decorView)
            if (page == null) answer.complete("") else page.evaluateJavascript("document.body.innerText", answer::complete)
        }
        return text in answer.get(10, TimeUnit.SECONDS)
    }

    private fun webView(view: View): WebView? = when (view) {
        is WebView -> view
        is ViewGroup -> (0 until view.childCount).firstNotNullOfOrNull { webView(view.getChildAt(it)) }
        else -> null
    }

    companion object {
        /** Before the rule opens the app, which looks at these as it opens. */
        @BeforeClass
        @JvmStatic
        fun allow() {
            allowFiles()
            allowNotifications()
            startOver(testedApp)
        }
    }
}
