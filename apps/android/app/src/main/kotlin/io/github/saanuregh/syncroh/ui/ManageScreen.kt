// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh.ui

import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.webkit.CookieManager
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.net.toUri
import androidx.lifecycle.compose.LifecycleStartEffect
import io.github.saanuregh.syncroh.Syncer
import io.github.saanuregh.syncroh.engine.SyncApp
import io.github.saanuregh.syncroh.messageOf
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.launch

/** A page works until its [engine] stops. */
private class OpenPage(val engine: SyncApp, val url: String)

/** The engine's web UI, signed in with a link that works once. */
@Composable
fun ManageScreen(syncer: Syncer, onBack: () -> Unit) {
    var page by remember { mutableStateOf<OpenPage?>(null) }
    var problem by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    // The page needs the engine for as long as it is on the screen, and not when the user leaves
    // the app with it open.
    LifecycleStartEffect(syncer) {
        val using = scope.launch {
            problem = null
            try {
                syncer.withEngine {
                    if (page?.engine !== it) page = OpenPage(it, it.webUiUrl())
                    awaitCancellation()
                }
            } catch (error: Exception) {
                problem = messageOf(error)
                page = null
            }
        }
        onStopOrDispose { using.cancel() }
    }
    val url = page?.url
    val said = problem
    when {
        url != null -> key(url) { WebPage(url, onBack) }
        said != null -> Page("Manage", onBack) {
            Block { Line("The page could not be opened", detail = said) }
            OutlinedButton(onBack, Modifier.wideButton()) { Text("Back") }
        }
        else -> Page("Manage", onBack) {}
    }
}

@Composable
private fun WebPage(url: String, onBack: () -> Unit) {
    var view by remember { mutableStateOf<WebView?>(null) }
    BackHandler { view?.takeIf { it.canGoBack() }?.goBack() ?: onBack() }
    Box(Modifier.fillMaxSize().safeDrawingPadding()) {
        AndroidView(
            factory = { context -> webView(context, url.toUri()).also { view = it } },
            modifier = Modifier.fillMaxSize(),
            onRelease = {
                // Signs this page out here; the engine forgets the session by itself.
                CookieManager.getInstance().removeAllCookies(null)
                it.destroy()
            },
        )
        OutlinedButton(
            onBack,
            Modifier.align(Alignment.BottomEnd).padding(12.dp),
            colors = ButtonDefaults.outlinedButtonColors(
                containerColor = MaterialTheme.colorScheme.surfaceContainerHigh,
            ),
        ) { Text("Done") }
        SnackbarHost(LocalMessages.current, Modifier.align(Alignment.BottomCenter))
    }
}

@SuppressLint("SetJavaScriptEnabled") // Only the engine's own pages load, and they allow no other script.
private fun webView(context: Context, url: Uri) = WebView(context).apply {
    settings.javaScriptEnabled = true
    settings.allowFileAccess = false
    settings.allowContentAccess = false
    webViewClient = object : WebViewClient() {
        override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
            val asked = request.url
            if (asked.scheme == url.scheme && asked.authority == url.authority) return false
            if (asked.scheme == "https") {
                try {
                    context.startActivity(Intent(Intent.ACTION_VIEW, asked))
                } catch (_: ActivityNotFoundException) {
                    // Without a browser the link does nothing.
                }
            }
            return true
        }
    }
    setBackgroundColor(Color.TRANSPARENT)
    loadUrl(url.toString())
}
