// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh

/**
 * The path of a folder picked in the system's picker, from its document id in the provider of the
 * phone's own storage: `primary:DCIM/Camera` or `1A2B-3C4D:Music` on a memory card.
 */
fun pathOfDocument(id: String, primary: String): String? {
    val volume = id.substringBefore(':', "")
    val below = id.substringAfter(':').trim('/')
    val root = when {
        volume == "primary" -> primary
        volume.matches(Regex(CARD)) -> "/storage/$volume"
        else -> return null
    }
    return if (below.isEmpty()) root else "$root/$below"
}

/** Why the engine must not sync [path], or null when it may. */
fun refusalOf(path: String, primary: String): String? {
    val storage = Regex("^(?:${Regex.escape(primary)}|/storage/$CARD)(?:/|$)")
    val root = storage.find(path) ?: return "Choose a folder below $primary."
    val parts = path.substring(root.range.last + 1).split('/').filter(String::isNotEmpty)
    return when {
        parts.isEmpty() -> "Choose a folder inside the storage, not all of it."
        parts.any { it == "." || it == ".." } -> "Write the whole path, without “.” or “..”."
        parts[0] == "Android" -> "Android keeps this folder for apps."
        else -> null
    }
}

/** How Android names a memory card. */
private const val CARD = "[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}"
