#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
"""Opens and leaves the app in an iPhone simulator of its own, and checks what only iOS can show.

    simulator_test.py syncroh.app [--out DIR]

`build.py package --target ios-simulator` makes the app. `--out` gets pictures of the screens and the
log. A simulator suspends no app, takes no camera picture and gives no time in the background, so
those need a phone.
"""

import argparse
import datetime
import json
import os
import pathlib
import re
import subprocess
import sys
import time

APP = "io.github.saanuregh.syncroh"
CONFIG = """[device]
name = "phone"
key_backend = "keychain"
[network]
relays = "none"
local_discovery = false
[ui]
address = "127.0.0.1:0"
"""


class Failed(Exception):
    """What the test expected and did not get."""


def simctl(*args: str) -> str:
    done = subprocess.run(["xcrun", "simctl", *args], check=False, capture_output=True, text=True, timeout=300)
    if done.returncode != 0:
        raise Failed(f"simctl {' '.join(args)}: {done.stdout}{done.stderr}")
    return done.stdout


# A slow computer shows the next app long after `simctl` returned, so times are those of the log.
IN_BACKGROUND = datetime.timedelta(seconds=30)


def eventually(what: str, look, limit: float = 120):
    deadline = time.monotonic() + limit
    while not (found := look()):
        if time.monotonic() > deadline:
            raise Failed(f"timed out waiting until {what}")
        time.sleep(0.5)
    return found


def new_simulator() -> str:
    known = json.loads(simctl("list", "--json", "devicetypes", "runtimes"))
    runtimes = [one for one in known["runtimes"] if one["isAvailable"] and one["platform"] == "iOS"]
    runtime = max(runtimes, key=lambda one: [int(part) for part in one["version"].split(".")])
    phones = [one for one in runtime["supportedDeviceTypes"] if one["productFamily"] == "iPhone"]
    return simctl("create", "syncroh-test", phones[-1]["identifier"], runtime["identifier"]).strip()


class Phone:
    def __init__(self, simulator: str, out: pathlib.Path | None) -> None:
        self.simulator, self.out = simulator, out
        container = simctl("get_app_container", simulator, APP, "data").strip()
        self.home = pathlib.Path(container) / "Library/Application Support/syncroh"

    def open(self) -> str:
        """The app's process."""
        return simctl("launch", self.simulator, APP).rsplit(":", 1)[1].strip()

    def leave(self) -> None:
        simctl("launch", self.simulator, "com.apple.Preferences")

    def end(self) -> None:
        simctl("terminate", self.simulator, APP)

    def log(self) -> str:
        return "".join(path.read_text() for path in sorted((self.home / "logs").glob("*")))

    def devices(self) -> list[str]:
        """The device that ran, for each start of the engine."""
        return re.findall(r"syncroh is running device=(\S+)", self.log())

    def times(self, message: str) -> list[datetime.datetime]:
        """When the app logged `message`."""
        return [datetime.datetime.fromisoformat(line.split()[0])
                for line in self.log().splitlines() if f": {message}" in line]

    def picture(self, name: str) -> None:
        if self.out:
            # The system shows a frame a little after the app has drawn it.
            time.sleep(2)
            simctl("io", self.simulator, "screenshot", str(self.out / f"{name}.png"))


def leave_and_return(phone: Phone, process: str, times: int) -> datetime.timedelta:
    """How long the engine held its files after the user left for the `times`th time."""
    phone.leave()
    left = eventually("iOS tells the app that the user left", lambda: phone.times("the user left syncroh")[times - 1 :])
    load = []

    def ended():
        if len(load) < 40:
            # Whether the app waits for its turn on the processor, or for a timer.
            state = subprocess.run(["ps", "-o", "pri=,stat=,time=", "-p", process], check=False, capture_output=True,
                                   text=True).stdout
            load.append(f"{os.getloadavg()[0]:.0f}/{' '.join(state.split())}")
        return phone.times("the turn has ended")[times - 1 :]

    held = eventually("the engine has let go of its files", ended)[0] - left[0]
    print(f"the engine held its files for {held.total_seconds():.1f} s after the user left", flush=True)
    print(f"load of {os.cpu_count()} processors / priority, state and time of the app: {', '.join(load[::4])}")
    if phone.open() != process:
        raise Failed("the app ended in the background")
    eventually("the engine starts again", lambda: len(phone.devices()) == times + 1)
    return held


def test(phone: Phone) -> None:
    phone.open()
    eventually("the app starts", lambda: (phone.home / "logs").exists())
    for theme in ("light", "dark"):
        simctl("ui", phone.simulator, "appearance", theme)
        phone.picture(f"setup-{theme}")
    if phone.devices():
        raise Failed("the engine ran before the user went on")
    phone.end()

    # As if the user had pressed `Continue`: simctl presses nothing.
    (phone.home / "syncroh").mkdir(exist_ok=True)
    (phone.home / "syncroh/syncroh.toml").write_text(CONFIG)
    (phone.home / "settings.toml").write_text("set_up = true\n")
    process = phone.open()
    eventually("the engine starts", phone.devices)
    phone.picture("join")
    slow = []
    for times in (1, 2):
        slow.append(leave_and_return(phone, process, times))
    phone.end()
    phone.open()
    eventually("the engine starts in a new process", lambda: len(phone.devices()) == 4)
    if max(slow) > IN_BACKGROUND:
        raise Failed("the engine held its files longer than iOS lets it")
    if len(set(phone.devices())) != 1:
        raise Failed(f"the phone did not keep its key: {phone.devices()}")
    if errors := re.findall(r"^.* ERROR .*$", phone.log(), re.MULTILINE):
        raise Failed("\n".join(errors))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("app", type=pathlib.Path)
    parser.add_argument("--out", type=pathlib.Path)
    options = parser.parse_args()
    if options.out:
        options.out.mkdir(parents=True, exist_ok=True)
    simulator = new_simulator()
    phone = None
    try:
        simctl("boot", simulator)
        simctl("bootstatus", simulator)
        simctl("install", simulator, str(options.app))
        phone = Phone(simulator, options.out)
        test(phone)
        print("ok")
        return 0
    except (Failed, subprocess.TimeoutExpired) as error:
        print(f"FAILED\n{error}")
        if phone:
            phone.picture("failed")
            print(phone.log()[-5000:])
        return 1
    finally:
        if phone and options.out:
            (options.out / "syncroh.log").write_text(phone.log())
        subprocess.run(["xcrun", "simctl", "shutdown", simulator], check=False, capture_output=True)
        simctl("delete", simulator)


if __name__ == "__main__":
    sys.exit(main())
