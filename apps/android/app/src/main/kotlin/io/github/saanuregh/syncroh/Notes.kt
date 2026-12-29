// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.annotation.DrawableRes
import io.github.saanuregh.syncroh.engine.Health
import io.github.saanuregh.syncroh.engine.Overview

/** The app's notifications: the one Android wants for the service, and what needs the user. */
class Notes(private val context: Context) {
    private val manager = context.getSystemService(NotificationManager::class.java)

    init {
        manager.createNotificationChannels(
            listOf(
                NotificationChannel(STATUS, "Syncing in the background", NotificationManager.IMPORTANCE_LOW)
                    .apply { setShowBadge(false) },
                NotificationChannel(NEEDS, "Something needs you", NotificationManager.IMPORTANCE_DEFAULT),
            ),
        )
    }

    fun status(status: Status): Notification {
        val stop = Intent(context, SyncService::class.java).setAction(SyncService.SWITCH_OFF)
        val stopPending =
            PendingIntent.getService(context, 0, stop, PendingIntent.FLAG_IMMUTABLE)
        return Notification.Builder(context, STATUS)
            .setSmallIcon(status.icon)
            .setContentTitle(status.title)
            .setContentText(status.detail)
            .setContentIntent(open(MainActivity.HOME))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setCategory(Notification.CATEGORY_SERVICE)
            .addAction(Notification.Action.Builder(null, "Switch off", stopPending).build())
            .build()
    }

    fun showStatus(notification: Notification) = manager.notify(STATUS_ID, notification)

    fun needsYou(title: String, text: String) {
        val note = Notification.Builder(context, NEEDS)
            .setSmallIcon(R.drawable.ic_needs_you)
            .setContentTitle(title)
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setContentIntent(open(MainActivity.MANAGE))
            .setAutoCancel(true)
            .build()
        manager.notify(NEEDS_ID, note)
    }

    fun nothingNeedsYou() = manager.cancel(NEEDS_ID)

    /** Android refused to start the service, which it does only while the app is not open. */
    fun notRunning() {
        val text = "Android did not let it start in the background. Open syncroh to start it, and " +
            "remove its battery limits in the settings."
        val note = Notification.Builder(context, NEEDS)
            .setSmallIcon(R.drawable.ic_needs_you)
            .setContentTitle("syncroh is not running")
            .setContentText(text)
            .setStyle(Notification.BigTextStyle().bigText(text))
            .setContentIntent(open(MainActivity.HOME))
            .setOnlyAlertOnce(true)
            .setAutoCancel(true)
            .build()
        manager.notify(NOT_RUNNING_ID, note)
    }

    fun runs() = manager.cancel(NOT_RUNNING_ID)

    private fun open(screen: String): PendingIntent {
        val intent = Intent(context, MainActivity::class.java).setAction(screen)
        return PendingIntent.getActivity(context, 0, intent, PendingIntent.FLAG_IMMUTABLE)
    }

    companion object {
        private const val STATUS = "status"
        private const val NEEDS = "needs"
        const val STATUS_ID = 1
        private const val NEEDS_ID = 2
        private const val NOT_RUNNING_ID = 3
    }
}

/** The state in a title, a line and an icon, for the home screen, the notification and the tile. */
data class Status(
    val title: String,
    val detail: String?,
    @param:DrawableRes val icon: Int,
    val tone: Tone,
)

enum class Tone { GOOD, BUSY, QUIET, NEEDS_YOU, BROKEN }

fun statusOf(state: EngineState, overview: Overview?): Status = when (state) {
    is EngineState.Waiting -> Status(state.text.removeSuffix("."), null, R.drawable.ic_paused, Tone.QUIET)
    EngineState.NoFilesAccess ->
        Status("No access to files", "Allow it in the app to sync.", R.drawable.ic_needs_you, Tone.NEEDS_YOU)
    is EngineState.Failed -> Status("Could not start", state.message, R.drawable.ic_broken, Tone.BROKEN)
    is EngineState.Running if overview != null -> statusOf(overview)
    EngineState.Starting, is EngineState.Running ->
        Status("Starting", null, R.drawable.ic_syncing, Tone.BUSY)
}

fun statusOf(overview: Overview): Status {
    val (icon, tone) = lookOf(overview.state.health)
    val detail = if (overview.others == 0u) {
        overview.state.detail
    } else {
        "${overview.othersOnline} of ${overview.others} devices online"
    }
    return Status(overview.state.label.replaceFirstChar(Char::uppercase), detail, icon, tone)
}

fun lookOf(health: Health): Pair<Int, Tone> = when (health) {
    Health.FAILED, Health.STOPPED -> R.drawable.ic_broken to Tone.BROKEN
    Health.NEEDS_YOU, Health.NOT_IN_CLUSTER -> R.drawable.ic_needs_you to Tone.NEEDS_YOU
    Health.PAUSED -> R.drawable.ic_paused to Tone.QUIET
    Health.WAITING_TO_JOIN, Health.OFFLINE -> R.drawable.ic_off to Tone.QUIET
    Health.FETCHING, Health.SYNCING -> R.drawable.ic_syncing to Tone.BUSY
    Health.SYNCED -> R.drawable.ic_synced to Tone.GOOD
}
