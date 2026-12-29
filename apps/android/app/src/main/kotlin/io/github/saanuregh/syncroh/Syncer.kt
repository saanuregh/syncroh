// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Environment
import android.os.PowerManager
import android.provider.Settings.Global
import android.util.Log
import io.github.saanuregh.syncroh.engine.AppException
import io.github.saanuregh.syncroh.engine.DeviceConditions
import io.github.saanuregh.syncroh.engine.Health
import io.github.saanuregh.syncroh.engine.Overview
import io.github.saanuregh.syncroh.engine.OverviewListener
import io.github.saanuregh.syncroh.engine.RunDecision
import io.github.saanuregh.syncroh.engine.StartOptions
import io.github.saanuregh.syncroh.engine.SyncApp
import io.github.saanuregh.syncroh.engine.runDecision
import io.github.saanuregh.syncroh.engine.suggestedDeviceName
import java.io.File
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.filter
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.merge
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/** What the engine does now. */
sealed interface EngineState {
    /** Stopped until a condition of the phone or the user changes; [text] says which. */
    data class Waiting(val text: String) : EngineState

    /** Stopped because the user has not given access to files, or took it back. */
    data object NoFilesAccess : EngineState

    data object Starting : EngineState

    data class Running(val app: SyncApp) : EngineState

    /** It did not start; it is tried again. */
    data class Failed(val message: String) : EngineState
}

/**
 * Runs the engine whenever the phone and the user's choices allow it. There is one for the whole
 * process; [SyncService] only keeps the process alive.
 */
class Syncer(
    private val context: Context,
    private val settings: Settings,
    private val scope: CoroutineScope,
    private val notes: Notes,
) {
    private sealed interface Wish {
        data class Run(val localNetwork: Boolean) : Wish
        data class Wait(val text: String) : Wish
        data object NoFilesAccess : Wish
    }

    private val engine = MutableStateFlow<EngineState>(EngineState.Starting)
    val state: StateFlow<EngineState> = engine.asStateFlow()

    private val lastOverview = MutableStateFlow<Overview?>(null)

    /** The engine's last word, which stays when it stops. */
    val overview: StateFlow<Overview?> = lastOverview.asStateFlow()

    /** What to show now, outside of a screen. */
    val status: Status get() = statusOf(state.value, overview.value)

    private val access = MutableStateFlow(readAccess())
    val filesAccess: StateFlow<Boolean> = access.map { it.files }
        .stateIn(scope, SharingStarted.Eagerly, access.value.files)

    /** How many screens and actions need the engine whatever the conditions are. */
    private val needs = MutableStateFlow(0)

    /** Keeps one, so that it counts also when it comes just before the wait for it. */
    private val retries = Channel<Unit>(Channel.CONFLATED)

    /** Whether files move now, to or from this phone. */
    private val busy = MutableStateFlow(false)

    private val network = networkStates(context)
        .stateIn(scope, SharingStarted.Eagerly, NetworkState.NONE)

    private val wifi = context.getSystemService(WifiManager::class.java)
        .createMulticastLock("syncroh").apply { setReferenceCounted(false) }
    private val awake = context.getSystemService(PowerManager::class.java)
        .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "syncroh:sync")
        .apply { setReferenceCounted(false) }

    fun start() {
        scope.launch {
            val wishes = combine(
                network,
                powerStates(context),
                settings.choices,
                needs,
                access,
                ::wish,
            ).distinctUntilChanged().stateIn(this)
            while (true) {
                val wish = wishes.value
                val changed = wishes.filter { it != wish }.map {}
                val settled = follow(wish) { changed.first() }
                withTimeoutOrNull(if (settled) Duration.INFINITE else RETRY_EVERY) {
                    merge(changed, retries.receiveAsFlow()).first()
                }
            }
        }
        scope.launch {
            network.map { it.id }.distinctUntilChanged().drop(1).collect {
                (engine.value as? EngineState.Running)?.app?.networkChanged()
            }
        }
        scope.launch { busy.collectLatest(::keepAwake) }
    }

    /** Without this the processor sleeps between packets once the screen is off. */
    private suspend fun keepAwake(busy: Boolean) {
        if (busy) {
            while (true) {
                awake.acquire(LONGEST_AWAKE.inWholeMilliseconds)
                delay(LONGEST_AWAKE - 1.minutes)
            }
        }
        delay(BEFORE_SLEEP)
        awake.release()
    }

    /** Looks again at what the user allowed, which no broadcast tells. */
    fun checkAccess() {
        access.value = readAccess()
    }

    /** Runs [work] with the engine, which starts for it if it does not run. */
    suspend fun <T> withEngine(work: suspend (SyncApp) -> T): T = needed {
        if (engine.value is EngineState.Failed) {
            retries.trySend(Unit)
            engine.first { it !is EngineState.Failed }
        }
        when (val now = engine.first { it !is EngineState.Starting && it !is EngineState.Waiting }) {
            is EngineState.Running -> work(now.app)
            is EngineState.Failed -> throw AppException.Failed(now.message)
            else -> throw AppException.Failed("syncroh has no access to files on this phone")
        }
    }

    /** Keeps the engine running, whatever the conditions are, until [work] is done. */
    suspend fun <T> needed(work: suspend () -> T): T {
        needs.update { it + 1 }
        try {
            return work()
        } finally {
            needs.update { it - 1 }
        }
    }

    private fun wish(
        network: NetworkState,
        power: PowerState,
        choices: Choices,
        needs: Int,
        access: Access,
    ): Wish {
        // Without access Android still lists the files this app made, the folder marker among
        // them. The engine would take every other file for deleted.
        if (!access.files) return Wish.NoFilesAccess
        val conditions = DeviceConditions(
            network = network.kind,
            metered = network.metered,
            charging = power.charging,
            batterySaver = power.batterySaver,
            switchedOn = choices.switchedOn && choices.setUp,
            neededNow = needs > 0,
        )
        return when (val decision = runDecision(conditions, choices.run)) {
            is RunDecision.Run -> Wish.Run(access.localNetwork)
            is RunDecision.Wait -> Wish.Wait(decision.text)
        }
    }

    /** What the engine was last started for. */
    private var followed: Wish.Run? = null

    /** Does what [wish] says; false when that failed and is worth another try. */
    private suspend fun follow(wish: Wish, changed: suspend () -> Unit): Boolean {
        when (wish) {
            is Wish.Run -> {
                if (engine.value is EngineState.Running) {
                    if (wish == followed) return true
                    stopEngine(EngineState.Starting)
                }
                followed = wish
                return startEngine(wish)
            }
            is Wish.Wait -> {
                // Wi-Fi often comes back at once, as when the phone changes access points.
                val back = engine.value is EngineState.Running &&
                    withTimeoutOrNull(BEFORE_STOP) { changed() } != null
                if (!back) stopEngine(EngineState.Waiting(wish.text))
            }
            Wish.NoFilesAccess -> stopEngine(EngineState.NoFilesAccess)
        }
        return true
    }

    private suspend fun startEngine(wish: Wish.Run): Boolean {
        engine.value = EngineState.Starting
        if (wish.localNetwork) wifi.acquire()
        val home = File(context.noBackupFilesDir, "syncroh").path
        val options = StartOptions(
            deviceName = suggestedDeviceName(phoneName()),
            configDir = home,
            stateDir = home,
            folderBase = null,
            watchFiles = true,
            localDiscovery = wish.localNetwork,
        )
        return try {
            val app = SyncApp.start(options, KeystoreVault(vaultFile(context)), listener)
            engine.value = EngineState.Running(app)
            true
        } catch (error: AppException) {
            Log.e(TAG, "the engine did not start", error)
            wifi.release()
            engine.value = EngineState.Failed(messageOf(error))
            false
        }
    }

    private suspend fun stopEngine(next: EngineState) {
        val running = engine.value as? EngineState.Running
        engine.value = next
        if (running == null) return
        try {
            withContext(NonCancellable) { running.app.stop() }
        } catch (error: AppException) {
            Log.e(TAG, "the engine did not stop cleanly", error)
        } finally {
            running.app.close()
            wifi.release()
            busy.value = false
        }
    }

    private val listener = object : OverviewListener {
        override fun changed(overview: Overview) {
            lastOverview.value = overview
            settings.change { it.copy(joined = overview.state.health != Health.NOT_IN_CLUSTER) }
            if (overview.needs.isEmpty()) notes.nothingNeedsYou()
        }

        override fun busy(busy: Boolean) {
            this@Syncer.busy.value = busy
        }

        override fun needsYou(title: String, text: String) = notes.needsYou(title, text)
    }

    private data class Access(val files: Boolean, val localNetwork: Boolean)

    private fun readAccess() = Access(
        files = Environment.isExternalStorageManager(),
        localNetwork = hasLocalNetwork(context),
    )

    private fun phoneName(): String =
        Global.getString(context.contentResolver, Global.DEVICE_NAME) ?: Build.MODEL

    companion object {
        private const val TAG = "syncroh"
        private val BEFORE_STOP = 5.seconds
        private val RETRY_EVERY = 1.minutes

        /** It is asked for again before that; this ends it if the app dies. */
        private val LONGEST_AWAKE = 5.minutes

        /** Between two files, or before the answer to what was just sent. */
        private val BEFORE_SLEEP = 10.seconds

        fun vaultFile(context: Context) = File(context.noBackupFilesDir, "device-key")

        /** Older versions of Android ask for no permission to use the local network. */
        fun hasLocalNetwork(context: Context): Boolean =
            Build.VERSION.SDK_INT < Build.VERSION_CODES.CINNAMON_BUN ||
                context.isGranted(Manifest.permission.ACCESS_LOCAL_NETWORK)
    }
}

fun Context.isGranted(permission: String): Boolean =
    checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED

/** The engine's own words for [error], which are made to be shown. */
fun messageOf(error: Throwable): String {
    if (error is CancellationException) throw error
    return (error.message ?: error.javaClass.simpleName).replaceFirstChar(Char::uppercase)
}
