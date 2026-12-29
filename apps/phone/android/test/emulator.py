#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
"""Runs a command against a throwaway, headless Android emulator.

    nix develop .#android-emulator-37 -c apps/phone/android/test/emulator.py COMMAND

The shell decides which Android it is.

The emulator, its disk and its adb server are the command's own: they use a temporary directory
and free ports, and are gone when the command ends. `ANDROID_SERIAL` and
`ANDROID_ADB_SERVER_PORT` in the command's environment name them, and `EMULATOR_CAMERA` the PNG file
its camera sees, for the command to write before it opens the camera. Needs /dev/kvm.
"""

import argparse
import contextlib
import os
import pathlib
import random
import socket
import subprocess
import sys
import tempfile
import time

BOOT_LIMIT_S = 240


def free_ports(count: int) -> int:
    """The first of `count` free ports, picked at random so that two runs do not take the same."""
    while True:
        # Above the ports that any other adb server searches for emulators.
        first = random.randrange(20000, 30000, 2)
        with contextlib.ExitStack() as opened:
            try:
                for port in range(first, first + count):
                    opened.enter_context(socket.socket()).bind(("127.0.0.1", port))
            except OSError:
                continue
        return first


def wait_for_boot(emulator: subprocess.Popen, env: dict[str, str], log: pathlib.Path) -> None:
    deadline = time.monotonic() + BOOT_LIMIT_S
    while time.monotonic() < deadline:
        if emulator.poll() is not None:
            break
        booted = subprocess.run(
            # Shared storage is mounted a little after the system says it has started.
            ["adb", "shell", "getprop sys.boot_completed; ls -d /storage/emulated/0/Android"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if booted.stdout.split() == ["1", "/storage/emulated/0/Android"]:
            return
        time.sleep(1)
    sys.exit(f"the emulator did not start:\n{log.read_text()[-3000:]}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", nargs=argparse.REMAINDER)
    options = parser.parse_args()
    command = options.command[1:] if options.command[:1] == ["--"] else options.command
    if not command:
        parser.error("give a command to run")

    with tempfile.TemporaryDirectory(prefix="syncroh-emulator-") as scratch:
        home = pathlib.Path(scratch)
        port = free_ports(2)
        env = os.environ | {
            "ANDROID_USER_HOME": scratch,
            "ANDROID_AVD_HOME": str(home / "avd"),
            "ANDROID_ADB_SERVER_PORT": str(free_ports(1)),
            "ANDROID_SERIAL": f"emulator-{port}",
            "EMULATOR_CAMERA": str(home / "camera.png"),
        }
        (home / "avd").mkdir()
        image = f"system-images;android-{os.environ['EMULATOR_API']};default;x86_64"
        subprocess.run(
            ["avdmanager", "--silent", "create", "avd", "--name", "test", "--package", image,
             "--device", "medium_phone"],
            env=env,
            input="no\n",
            text=True,
            check=True,
            stdout=subprocess.DEVNULL,
        )
        log = home / "emulator.log"
        with log.open("w") as output:
            emulator = subprocess.Popen(
                ["emulator", "-avd", "test", "-port", str(port), "-no-window", "-no-audio",
                 "-no-boot-anim", "-no-snapshot", "-no-metrics", "-gpu", "swiftshader_indirect",
                 "-memory", "3072", "-cores", "4", "-partition-size", "6144",
                 "-camera-back", f"imagefile:{env['EMULATOR_CAMERA']}"],
                env=env,
                stdout=output,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
            )
            try:
                wait_for_boot(emulator, env, log)
                return subprocess.run(command, env=env, check=False).returncode
            finally:
                emulator.terminate()
                try:
                    emulator.wait(30)
                except subprocess.TimeoutExpired:
                    emulator.kill()
                    emulator.wait()
                subprocess.run(["adb", "kill-server"], env=env, check=False, capture_output=True)


if __name__ == "__main__":
    sys.exit(main())
