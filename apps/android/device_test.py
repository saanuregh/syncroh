#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
"""Runs the instrumented tests on the device adb has, such as one of `emulator.py`.

Build first: gradlew :app:assembleDebug :app:assembleDebugAndroidTest. Arguments are test classes
below the app's package, such as `SyncTest` or `ui.ScreensTest`; without any, all tests run. Not
Gradle's `connectedDebugAndroidTest`, which succeeds without running a test when it does not find
an adb server that is not on the usual port. The app's data on the device is lost.
"""

import argparse
import pathlib
import re
import shutil
import subprocess
import sys

APP = "io.github.saanuregh.syncroh"
APKS = pathlib.Path(__file__).resolve().parent / "app/build/outputs/apk"
PICTURES = f"/sdcard/Android/media/{APP}/pictures"


def adb(*args: str, check: bool = True) -> str:
    done = subprocess.run(["adb", *args], check=False, capture_output=True, text=True)
    if check and done.returncode != 0:
        sys.exit(f"adb {' '.join(args)}: {done.stdout}{done.stderr}")
    return done.stdout


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=pathlib.Path, help="save pictures of the screens and the log here")
    parser.add_argument("classes", nargs="*")
    options = parser.parse_args()

    adb("uninstall", APP, check=False)
    adb("install", "-t", str(APKS / "debug/app-debug.apk"))
    adb("install", "-t", "-r", str(APKS / "androidTest/debug/app-debug-androidTest.apk"))
    adb("logcat", "-c")
    arguments = []
    if options.classes:
        arguments += ["-e", "class", ",".join(f"{APP}.{name}" for name in options.classes)]
    if options.out:
        arguments += ["-e", "additionalTestOutputDir", PICTURES]
    runner = f"{APP}.test/androidx.test.runner.AndroidJUnitRunner"
    output = adb("shell", "am", "instrument", "-w", *arguments, runner)
    print(output)

    if options.out:
        shutil.rmtree(options.out, ignore_errors=True)
        options.out.mkdir(parents=True)
        adb("pull", PICTURES, str(options.out / "pictures"), check=False)
        (options.out / "logcat.txt").write_text(adb("logcat", "-d"))
    # `am instrument` ends with 0 whatever happened.
    passed = re.search(r"^OK \((\d+) tests?\)", output, re.MULTILINE)
    return 0 if passed and int(passed[1]) > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
