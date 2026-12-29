// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

private const val PRIMARY = "/storage/emulated/0"

class FolderPathTest {
    @Test
    fun aPickedFolderHasAPath() {
        for ((id, path) in listOf(
            "primary:DCIM/Camera" to "$PRIMARY/DCIM/Camera",
            "primary:" to PRIMARY,
            "1A2B-3C4D:Music/a: b" to "/storage/1A2B-3C4D/Music/a: b",
            "home:notes" to null,
            "raw" to null,
        )) {
            assertEquals(id, path, pathOfDocument(id, PRIMARY))
        }
    }

    @Test
    fun onlyFoldersInsideTheStorageAreTaken() {
        for (path in listOf("$PRIMARY/DCIM/Camera", "$PRIMARY/notes/", "/storage/1A2B-3C4D/Music")) {
            assertNull(path, refusalOf(path, PRIMARY))
        }
        for (path in listOf(
            "", "notes", "/", "/data/x", "/storage", "/storage/emulated", PRIMARY, "$PRIMARY/", "${PRIMARY}1/x",
            "/storage/1A2B-3C4D/", "$PRIMARY/a/../b", "$PRIMARY/./b", "$PRIMARY/Android/data/x",
        )) {
            assertNotNull(path, refusalOf(path, PRIMARY))
        }
    }
}
