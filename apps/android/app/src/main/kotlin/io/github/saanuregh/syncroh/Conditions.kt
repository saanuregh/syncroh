// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.PowerManager
import io.github.saanuregh.syncroh.engine.NetworkKind
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.conflate

/** The network the phone uses now. [id] tells two networks of one kind apart. */
data class NetworkState(val id: Long?, val kind: NetworkKind, val metered: Boolean) {
    companion object {
        val NONE = NetworkState(null, NetworkKind.NO_NETWORK, metered = false)
    }
}

data class PowerState(val charging: Boolean, val batterySaver: Boolean)

fun networkStates(context: Context): Flow<NetworkState> = callbackFlow {
    val manager = context.getSystemService(ConnectivityManager::class.java)
    val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
            val metered = !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            trySend(NetworkState(network.networkHandle, kindOf(capabilities), metered))
        }

        override fun onLost(network: Network) {
            trySend(NetworkState.NONE)
        }
    }
    // The callback says nothing while there is no network.
    trySend(NetworkState.NONE)
    manager.registerDefaultNetworkCallback(callback)
    awaitClose { manager.unregisterNetworkCallback(callback) }
}.conflate()

/** A VPN has the transports of the network below it too, where the system knows them. */
private fun kindOf(capabilities: NetworkCapabilities): NetworkKind = when {
    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> NetworkKind.CELLULAR
    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> NetworkKind.WIFI
    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> NetworkKind.ETHERNET
    else -> NetworkKind.OTHER
}

fun powerStates(context: Context): Flow<PowerState> = callbackFlow {
    val power = context.getSystemService(PowerManager::class.java)
    fun read(): PowerState {
        val battery = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val plugged = battery?.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) ?: 0
        return PowerState(charging = plugged != 0, batterySaver = power.isPowerSaveMode)
    }
    val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val now = read()
            // The battery's own broadcast can still have the old state here.
            trySend(
                when (intent.action) {
                    Intent.ACTION_POWER_CONNECTED -> now.copy(charging = true)
                    Intent.ACTION_POWER_DISCONNECTED -> now.copy(charging = false)
                    else -> now
                },
            )
        }
    }
    val changes = IntentFilter().apply {
        addAction(Intent.ACTION_POWER_CONNECTED)
        addAction(Intent.ACTION_POWER_DISCONNECTED)
        addAction(PowerManager.ACTION_POWER_SAVE_MODE_CHANGED)
    }
    context.registerReceiver(receiver, changes)
    trySend(read())
    awaitClose { context.unregisterReceiver(receiver) }
}.conflate()
