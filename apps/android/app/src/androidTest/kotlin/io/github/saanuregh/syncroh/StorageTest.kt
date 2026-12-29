// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh

import android.util.Log
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/** The engine's own storage tests, run on the phone's shared storage with the app's rights. */
class StorageTest {
    @Before
    fun allow() = allowFiles()

    @Test
    fun storage() = passes(
        "storage",
        // These make symlinks or look at exec bits, which this storage does not have.
        "memfs_and_localfs_agree",
        "replace_moves_old_to_trash",
        "symlink_component_cannot_escape",
    )

    @Test
    fun storageLimits() = passes(
        "storage_limits",
        // It expects the limits of a computer's disk.
        "folders_report_what_their_filesystem_cannot_store",
    )

    @Test
    fun storageRegressions() = passes(
        "storage_regressions",
        // These make symlinks, use file modes, or make two names that are one name here.
        "one_prepared_content_serves_several_replaces",
        "purge_continues_past_an_entry_it_cannot_remove",
        "replace_detects_concurrent_chmod",
        "scan_reports_unseen_paths_as_unknown",
        "scoped_scan_of_a_twin_directory_is_unknown",
        "watcher_ignores_symlinks_and_sees_marker_removal",
    )

    private fun passes(tests: String, vararg skipped: String) = SharedDirectory(tests).use { shared ->
        val skip = skipped.flatMap { listOf("--skip", it) }
        val running = program(tests, "--exact", *skip.toTypedArray()).apply {
            environment()["TMPDIR"] = shared.file.path
        }.start()
        val output = running.inputStream.bufferedReader().readText()
        running.waitFor()
        output.lines().forEach { Log.i("storage-test", it) }
        assertEquals(output, 0, running.exitValue())
        val passed = Regex("""(\d+) passed""").find(output)!!.groupValues[1].toInt()
        assertTrue("$passed tests ran", passed > 0)
    }
}
