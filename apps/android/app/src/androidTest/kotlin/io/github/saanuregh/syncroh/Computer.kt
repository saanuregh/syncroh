// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package io.github.saanuregh.syncroh

import android.system.Os
import java.io.File
import java.util.concurrent.TimeUnit

/** A device of the cluster that runs the `syncroh` command. */
class Computer(private val home: File) : AutoCloseable {
    private val config = File(home, "syncroh.toml")
    private var daemon: Process? = null

    fun start() {
        home.deleteRecursively()
        check(File(home, "docs").mkdirs())
        config.writeText(
            """
            [device]
            name = "computer"
            key_backend = "file"
            [ui]
            enable = false
            [network]
            relays = "none"
            local_discovery = false
            """.trimIndent(),
        )
        // The words of an all-zero key, made for this test only.
        val words = File(home, "words").apply { writeText("abandon ".repeat(23) + "art\n") }
        Os.chmod(words.path, "600".toInt(8))
        run("init", "--words-file", words.path)
        daemon = syncroh("run").redirectOutput(File(home, "log")).start()
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
        while (syncroh("status").start().waitFor() != 0) {
            check(System.nanoTime() < deadline) { File(home, "log").readText() }
            Thread.sleep(100)
        }
        run("folder", "add", "docs", File(home, "docs").path)
    }

    fun invite(name: String, folder: String): String =
        run("device", "invite", name, "--folder", folder).lines()
            .first { it.startsWith("link:") }.substringAfter(':').trim()

    fun write(path: String, text: String) = File(home, path).writeText(text)

    fun read(path: String): String? = File(home, path).takeIf(File::exists)?.readText()

    fun run(vararg arguments: String): String {
        val running = syncroh(*arguments).start()
        val output = running.inputStream.bufferedReader().readText()
        check(running.waitFor() == 0) { "syncroh ${arguments.joinToString(" ")}: $output" }
        return output
    }

    private fun syncroh(vararg arguments: String) = program(
        "syncroh", "--config", config.path, "--state-dir", File(home, "state").path,
        "--socket", File(home, "run/api.sock").path, *arguments,
    )

    override fun close() {
        daemon?.destroy()
        daemon?.waitFor(10, TimeUnit.SECONDS)
        home.deleteRecursively()
    }
}
