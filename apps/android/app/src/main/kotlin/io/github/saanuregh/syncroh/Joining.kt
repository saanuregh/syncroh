// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh

import io.github.saanuregh.syncroh.engine.JoinStep
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

sealed interface JoinState {
    /** Nothing under way; [error] says why the last try failed. */
    data class Idle(val error: String? = null) : JoinState
    data object Working : JoinState

    /** The user compares [root] with the screen of the device that made the invite. */
    data class Confirm(val root: String, val inviter: String) : JoinState
}

/** Joining a cluster, which goes on when the screen is turned or left. */
class Joining(private val syncer: Syncer, private val scope: CoroutineScope) {
    private val current = MutableStateFlow<JoinState>(JoinState.Idle())
    val state: StateFlow<JoinState> = current.asStateFlow()
    private var work: Job? = null

    fun join(linkOrWords: String) = take { syncer.withEngine { it.join(linkOrWords.trim()) } }

    fun confirm(root: String) = take { syncer.withEngine { it.confirmRoot(root) } }

    fun cancel() {
        current.value = JoinState.Idle()
    }

    private fun take(step: suspend () -> JoinStep) {
        if (work?.isActive == true) return
        current.value = JoinState.Working
        work = scope.launch {
            current.value = try {
                when (val done = step()) {
                    is JoinStep.Joined -> JoinState.Idle()
                    is JoinStep.ConfirmRoot -> JoinState.Confirm(done.root, done.inviter)
                }
            } catch (error: Exception) {
                JoinState.Idle(messageOf(error))
            }
        }
    }
}
