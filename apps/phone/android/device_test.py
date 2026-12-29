#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
"""Uses the app on an emulator as a user does, and checks what only a real Android can show.

    device_test.py --apk FILE --programs DIR [--out DIR]

`build.py` makes the package, for x86_64, and `test_programs.py` the programs; `emulator.py` starts
an emulator, whose system must allow `adb root`. The app's data on the device is lost. `--out` gets
pictures of the screens and the log.
"""

import argparse
import os
import pathlib
import re
import shlex
import shutil
import struct
import subprocess
import sys
import time
import zlib

APP = "io.github.saanuregh.syncroh"
HOME = f"/data/data/{APP}/no_backup"
PROGRAMS = "/data/local/tmp/syncroh-test"
COMPUTER = f"{PROGRAMS}/computer"
SHARED = "/sdcard/syncroh-test"
CONFIG = """[device]
name = "{name}"
key_backend = "{keys}"
[network]
relays = "none"
local_discovery = false
[ui]
address = "127.0.0.1:0"
"""
# The engine's own tests of its storage, without those that make symlinks, use file modes, look at
# exec bits, or make two names that are one name here: this storage has none of it.
STORAGE_TESTS = {
    "storage": ["memfs_and_localfs_agree", "replace_moves_old_to_trash", "symlink_component_cannot_escape"],
    "storage_limits": ["folders_report_what_their_filesystem_cannot_store"],
    "storage_regressions": [
        "one_prepared_content_serves_several_replaces",
        "purge_continues_past_an_entry_it_cannot_remove",
        "replace_detects_concurrent_chmod",
        "scan_reports_unseen_paths_as_unknown",
        "scoped_scan_of_a_twin_directory_is_unknown",
        "watcher_ignores_symlinks_and_sees_marker_removal",
    ],
}


class Failed(Exception):
    """What a test expected and did not get."""


def adb(*args: str, check: bool = True, **more) -> str:
    done = subprocess.run(["adb", *args], check=False, capture_output=True, text=True, timeout=180, **more)
    if check and done.returncode != 0:
        raise Failed(f"adb {' '.join(args)}: {done.stdout}{done.stderr}")
    return done.stdout


def shell(command: str, check: bool = True, **more) -> str:
    return adb("shell", command, check=check, **more)


def eventually(what: str, look, limit: float = 45):
    """Waits until `look` answers with something that counts as true, and returns it."""
    deadline = time.monotonic() + limit
    while not (found := look()):
        if time.monotonic() > deadline:
            raise Failed(f"timed out waiting until {what}")
        time.sleep(0.5)
    return found


def become_root() -> None:
    """The app's files are closed to everyone else."""
    def is_root() -> bool:
        if shell("id -u", check=False).strip() == "0":
            return True
        adb("root", check=False)
        adb("wait-for-device")
        return False
    eventually("the emulator allows adb root", is_root)


class Computer:
    """Another device of the cluster: the `syncroh` command, on the same phone."""

    def __init__(self) -> None:
        shell(f"rm -rf {COMPUTER}; mkdir -p {COMPUTER}/docs; chmod 700 {COMPUTER}")
        config = CONFIG.format(name="computer", keys="file")
        shell(f"cat > {COMPUTER}/syncroh.toml", input=config)
        # The words of an all-zero key, made for this test only.
        shell(f"cat > {COMPUTER}/words; chmod 600 {COMPUTER}/words", input="abandon " * 23 + "art\n")
        self.run("init", "--words-file", f"{COMPUTER}/words")
        self.start()
        self.run("folder", "add", "docs", f"{COMPUTER}/docs")

    def command(self, *args: str) -> str:
        paths = f"--config {COMPUTER}/syncroh.toml --state-dir {COMPUTER}/state --socket {COMPUTER}/api.sock"
        return f"{PROGRAMS}/syncroh {paths} {shlex.join(args)}"

    def run(self, *args: str) -> str:
        return shell(self.command(*args))

    def start(self) -> None:
        shell(f"nohup {self.command('run')} > {COMPUTER}/log 2>&1 &")
        eventually("the computer runs", lambda: "device computer" in shell(self.command("status"), check=False))

    def write(self, name: str, text: str) -> None:
        shell(f"cat > {COMPUTER}/docs/{name}", input=text)

    def read(self, name: str) -> str:
        return shell(f"cat {COMPUTER}/docs/{name}", check=False)

    def invite(self, name: str) -> str:
        """All that the terminal shows of a new invite."""
        return self.run("device", "invite", name, "--folder", "docs")


def link_of(invite: str) -> str:
    return re.search(r"^link:\s*(\S+)", invite, re.MULTILINE)[1]


def show_code(invite: str) -> None:
    """Holds the terminal with the invite's QR code in front of the camera."""
    halves = {" ": (0, 0), "▀": (1, 0), "▄": (0, 1), "█": (1, 1)}
    lines = [line for line in invite.splitlines() if set(line) & set("▀▄█")]
    width = max(map(len, lines))
    dots = [[halves[sign][half] for sign in line.ljust(width)] for line in lines for half in (0, 1)]
    # Black around the code. Of a 4:3 image the app gets the left part, upright and 9:16.
    high = width * 5 // 2
    wide = high * 4 // 3
    left, top = high * 9 // 32 - width // 2, (high - len(dots)) // 2
    rows = [[0] * wide for _ in range(high)]
    for y, row in enumerate(dots):
        rows[top + y][left : left + width] = row
    size = 8
    pixels = b"".join((b"\0" + bytes(255 * dot for dot in row for _ in range(size))) * size for row in rows)

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    header = struct.pack(">IIBBBBB", wide * size, high * size, 8, 0, 0, 0, 0)
    pathlib.Path(os.environ["EMULATOR_CAMERA"]).write_bytes(
        b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(pixels)) + chunk(b"IEND", b"")
    )


class Phone:
    """The app, seen from outside."""

    def __init__(self, out: pathlib.Path | None) -> None:
        self.out = out

    def open(self) -> None:
        shell(f"am start -W -n {APP}/com.longbridge.nsh.AppActivity")

    def leave(self) -> None:
        shell("input keyevent HOME")

    def screen(self) -> str:
        shell("uiautomator dump /sdcard/window.xml", check=False)
        return shell("cat /sdcard/window.xml", check=False)

    def find(self, text: str) -> tuple[int, int] | None:
        """The middle of the last thing on the screen that says `text`. The system writes some of its
        buttons in capitals, which differs between versions."""
        found = None
        for node in re.findall(r"<node [^>]*>", self.screen()):
            words = re.findall(r'(?:text|content-desc)="([^"]*)"', node)
            if text.lower() in (word.replace("&#10;", "\n").lower() for word in words):
                left, top, right, bottom = map(int, re.findall(r"\d+", re.search(r'bounds="([^"]*)"', node)[1]))
                found = ((left + right) // 2, (top + bottom) // 2)
        return found

    def see(self, text: str, limit: float = 45) -> tuple[int, int]:
        return eventually(f'the screen shows "{text}"', lambda: self.find(text), limit)

    def press(self, text: str) -> None:
        x, y = self.see(text)
        shell(f"input tap {x} {y}")

    def back(self) -> None:
        shell("input keyevent BACK")

    def picture(self, name: str) -> None:
        if self.out:
            # The system shows a frame a little after the app has drawn it.
            time.sleep(1)
            with (self.out / f"{name}.png").open("wb") as file:
                subprocess.run(["adb", "exec-out", "screencap", "-p"], check=True, stdout=file)

    def is_drawn(self) -> bool:
        """Whether there is more than a background below the header."""
        # Four bytes for each pixel, from the top; the second quarter is enough.
        screen = subprocess.run(["adb", "exec-out", "screencap"], check=True, capture_output=True).stdout
        quarter = len(screen) // 16 * 4
        return len({screen[at : at + 4] for at in range(quarter, 2 * quarter, 4)}) > 20

    def running(self) -> str:
        return shell(f"pidof {APP}", check=False).strip()

    def service(self) -> bool:
        return "isForeground=true" in shell(f"dumpsys activity services {APP}")

    def title(self) -> str:
        """The title of the service's notification."""
        notes = shell("dumpsys notification --noredact")
        records = [note for note in notes.split("NotificationRecord(") if f"pkg={APP}" in note]
        titles = [re.search(r"android\.title=\w+ \((.*)\)", note) for note in records if "channel=status" in note]
        return next((title[1] for title in titles if title), "")

    def expect_title(self, title: str) -> None:
        eventually(f'the notification says "{title}"', lambda: self.title() == title)

    def starts(self) -> int:
        """How often the engine has started since the app was installed."""
        return shell(f"cat {HOME}/logs/*", check=False).count("syncroh is running")

    def keeps_awake(self) -> bool:
        locks = shell("dumpsys power").splitlines()
        return any("PARTIAL_WAKE_LOCK" in line and "syncroh:sync" in line for line in locks)


def allow(permission: str, on: bool = True) -> None:
    shell(f"pm {'grant' if on else 'revoke'} {APP} android.permission.{permission}", check=False)


def allow_files(on: bool) -> None:
    shell(f"appops set --uid {APP} MANAGE_EXTERNAL_STORAGE {'allow' if on else 'deny'}")


def storage(_phone: Phone, _computer: Computer) -> None:
    """The engine keeps its promises on Android's shared storage."""
    shell(f"rm -rf {SHARED}; mkdir -p {SHARED}")
    for name, skipped in STORAGE_TESTS.items():
        skip = " ".join(f"--skip {test}" for test in skipped)
        output = shell(f"TMPDIR={SHARED} {PROGRAMS}/{name} --exact {skip} 2>&1; echo ended $?")
        passed = re.search(r"(\d+) passed", output)
        if not output.endswith("ended 0\n") or not passed or int(passed[1]) == 0:
            raise Failed(output)
    shell(f"rm -rf {SHARED}")


def first_start(phone: Phone, _computer: Computer) -> None:
    """A new user allows files, and nothing goes on before that."""
    phone.open()
    phone.see("Allow files to continue")
    phone.picture("setup")
    allow_files(True)
    for permission in ("POST_NOTIFICATIONS", "ACCESS_LOCAL_NETWORK"):
        allow(permission)
    # The user comes back from the settings.
    phone.leave()
    phone.open()
    phone.picture("setup-allowed")
    phone.press("Continue")
    phone.see("Join your devices")
    phone.picture("join")


def join_and_sync(phone: Phone, computer: Computer) -> None:
    """The phone joins and syncs a folder both ways on shared storage."""
    computer.write("hello.txt", "hello phone")
    phone.press("Type the 12 words")
    phone.press("The 12 words of the invite")
    shell(f"input text {shlex.quote(link_of(computer.invite("phone")))}")
    phone.press("Join")
    phone.see("Shared with this phone")
    phone.picture("offered")
    phone.press("Add docs")
    phone.see("Add folder")
    phone.picture("add-folder")
    phone.press("Add folder")
    phone.see("All synced")
    folder = "/sdcard/docs"
    eventually("the computer's file arrives", lambda: shell(f"cat {folder}/hello.txt", check=False) == "hello phone")
    shell(f"echo -n hello computer > {folder}/back.txt")
    eventually("the phone's file arrives", lambda: computer.read("back.txt") == "hello computer")
    computer.write("back.txt", "changed there")
    eventually("a change arrives", lambda: shell(f"cat {folder}/back.txt") == "changed there")
    if not phone.keeps_awake():
        raise Failed("the phone may sleep while files move")
    eventually("the phone may sleep again", lambda: not phone.keeps_awake())
    phone.picture("home")


def screens(phone: Phone, _computer: Computer) -> None:
    """Every other screen opens, in both themes."""
    for theme in ("light", "dark"):
        shell(f"cmd uimode night {'yes' if theme == 'dark' else 'no'}")
        phone.see("All synced")
        phone.picture(f"home-{theme}")
        phone.press("Settings")
        phone.see("When to sync")
        phone.picture(f"settings-{theme}")
        phone.back()
        phone.press("docs, synced")
        phone.see("Folder on this phone")
        phone.picture(f"folder-{theme}")
        phone.press("Stop syncing on this phone")
        phone.see("Stop syncing docs?")
        phone.picture(f"remove-{theme}")
        phone.press("Cancel")
        eventually("the question goes", lambda: not phone.find("Stop syncing docs?"))
        phone.back()
    phone.see("All synced")


def save_log(phone: Phone, _computer: Computer) -> None:
    """The log becomes a file where the user wants it."""
    shell("rm -f /sdcard/Download/syncroh-log*.zip")
    phone.press("Settings")
    phone.press("Save the log")
    phone.press("Save")
    names = eventually("the log is saved", lambda: shell("unzip -l /sdcard/Download/syncroh-log.zip", check=False))
    if "syncroh.log." not in names:
        raise Failed(names)
    phone.see("When to sync")
    phone.back()


def web_page(phone: Phone, _computer: Computer) -> None:
    """The web page opens signed in, and does not keep the engine running once the app is left."""
    phone.press("Settings")
    phone.press("Sync in the background")
    phone.press("Manage devices, conflicts and trash")
    phone.see("Proposals")
    eventually("the page is drawn", phone.is_drawn)
    phone.picture("manage")
    phone.leave()
    eventually("the service ends", lambda: not phone.service())
    log = f"cat {HOME}/logs/* | grep -E 'syncroh is running|stopping' | tail -1"
    eventually("the engine stops without a screen", lambda: "stopping" in shell(log))
    phone.open()
    phone.see("Proposals")
    phone.back()
    phone.press("Sync in the background")
    phone.back()
    phone.see("All synced")
    eventually("the service is back", phone.service)


def notification(phone: Phone, _computer: Computer) -> None:
    """The service's notification opens the app that is open already, and switches syncing off."""
    for _ in range(2):
        phone.leave()
        shell("cmd statusbar expand-notifications")
        phone.press("All synced")
        phone.see("docs, synced")
    activities = shell(f"dumpsys activity activities | grep -c 'Hist .*{APP}/'", check=False).strip()
    if activities != "1":
        raise Failed(f"the app is open {activities} times")
    shell("cmd statusbar expand-notifications")
    if not phone.find("Switch off"):
        phone.press("Expand")
    phone.press("Switch off")
    eventually("the service ends", lambda: not phone.service())
    shell("cmd statusbar collapse")


def tile(phone: Phone, _computer: Computer) -> None:
    """The tile switches syncing on and off."""
    name = f"{APP}/{APP}.SyncTile"
    shell(f"cmd statusbar add-tile {name}; cmd statusbar expand-settings")
    time.sleep(2)
    shell(f"cmd statusbar click-tile {name}")
    eventually("the service starts", phone.service)
    phone.expect_title("All synced")
    phone.picture("tile")
    shell(f"cmd statusbar click-tile {name}")
    eventually("the service ends", lambda: not phone.service())
    shell(f"cmd statusbar click-tile {name}")
    eventually("the service is back", phone.service)
    shell(f"cmd statusbar collapse; cmd statusbar remove-tile {name}")
    phone.expect_title("All synced")


def ended_by_android(phone: Phone, _computer: Computer) -> None:
    """Android ends the app without a screen and starts the service again, or not: it does not crash."""
    phone.leave()
    # After a while without a screen Android refuses to start services from there.
    time.sleep(15)
    shell(f"kill -9 {phone.running()}")
    eventually("it syncs again or says that it does not",
               lambda: phone.service() or "syncroh is not running" in shell("dumpsys notification --noredact"), 90)
    phone.open()
    eventually("the service is back", phone.service)
    phone.see("docs, synced")


def conditions(phone: Phone, _computer: Computer) -> None:
    """The engine waits while the user's rules say so, and goes on by itself."""
    phone.leave()
    phone.expect_title("All synced")
    shell("cmd battery unplug")
    # Android refuses until it has noticed that the charger is gone.
    eventually("battery saver is on",
               lambda: shell("cmd power set-mode 1; settings get global low_power").strip().endswith("1"))
    phone.expect_title("Waiting until battery saver is off")
    shell("cmd power set-mode 0; cmd battery reset")
    phone.expect_title("All synced")
    shell("svc wifi disable")
    phone.expect_title("Waiting for Wi-Fi")
    shell("svc data disable")
    phone.expect_title("Waiting for a network")
    shell("svc wifi enable; svc data enable")
    eventually("it syncs again", lambda: not phone.title().startswith("Waiting"), 90)


def same_device(phone: Phone, computer: Computer) -> None:
    """The phone keeps its key, and never makes a new one for a key it cannot read."""
    shell(f"am force-stop {APP}; mv {HOME}/device-key {HOME}/kept; mkdir {HOME}/device-key")
    phone.open()
    phone.see("Could not start")
    phone.picture("no-key")
    shell(f"am force-stop {APP}; rmdir {HOME}/device-key; mv {HOME}/kept {HOME}/device-key")
    phone.open()
    eventually("it starts again", lambda: not phone.find("Could not start") and phone.find("syncroh"))
    devices = computer.run("device", "list")
    if len(re.findall(r"\bphone\b", devices)) != 1:
        raise Failed(devices)


def access_revoked(phone: Phone, _computer: Computer) -> None:
    """Without access to files the engine does not run: Android would show it no files."""
    before, process = phone.starts(), phone.running()
    allow_files(False)
    eventually("Android ends the app", lambda: phone.running() != process)
    phone.open()
    phone.see("Allow files to continue")
    if phone.starts() != before:
        raise Failed("the engine started without access to files")
    allow_files(True)
    phone.leave()
    phone.open()
    eventually("the engine starts again", lambda: phone.starts() > before)


def reboot(phone: Phone, computer: Computer) -> None:
    """The app syncs after a restart of the phone without being opened, and then opens."""
    before = phone.starts()
    this_start = "cat /proc/sys/kernel/random/boot_id"
    old_start = shell(this_start)
    # As a user does it: `adb reboot` ends Android before it saves what was allowed just now.
    shell("svc power reboot", check=False)
    eventually("the phone restarts", lambda: shell(this_start, check=False) not in ("", old_start), 180)
    eventually("Android has started", lambda: shell("getprop sys.boot_completed", check=False).strip() == "1", 180)
    become_root()
    eventually("the engine starts by itself", lambda: phone.starts() > before, 90)
    if not phone.service():
        raise Failed("the engine runs without the service")
    process = phone.running()
    computer.start()
    phone.open()
    phone.see("docs, synced")
    if phone.running() != process:
        raise Failed("opening the app ended the one in the background")


def scan(phone: Phone, computer: Computer) -> None:
    """A new phone joins with the code in the computer's terminal, and syncs a folder it picks."""
    allow_files(False)
    shell(f"pm clear {APP}")
    configure()
    first_start(phone, computer)
    show_code(computer.invite("camera"))
    phone.press("Scan the code")
    phone.press("While using the app")
    phone.see("Shared with this phone")
    phone.press("Add docs")
    phone.press("Choose a folder")
    # A new one: the folders in the list do not answer `input tap` on API 30.
    phone.press("Create new folder")
    phone.see("OK")
    shell("input text picked")
    phone.press("OK")
    eventually("the folder opens", lambda: not phone.find("DCIM"))
    phone.press("Use this folder")
    phone.press("Allow")
    phone.see("/storage/emulated/0/picked")
    phone.press("Add folder")
    phone.see("All synced")
    eventually("the files arrive", lambda: shell("cat /sdcard/picked/hello.txt", check=False) == "hello phone")


TESTS = [
    storage, first_start, join_and_sync, screens, save_log, web_page, notification, tile,
    ended_by_android, conditions, same_device, access_revoked, reboot, scan,
]


def configure() -> None:
    # Both devices are on this phone: no relay and no discovery, only the invite's addresses.
    owner = shell(f"stat -c %u:%g /data/data/{APP}").strip()
    shell(f"mkdir -p {HOME}/syncroh; cat > {HOME}/syncroh/syncroh.toml", input=CONFIG.format(name="phone", keys="keychain"))
    shell(f"chown -R {owner} {HOME}; restorecon -R {HOME}")


def install(apk: pathlib.Path, programs: pathlib.Path) -> None:
    """Puts the app on the device as new, with the test's own programs."""
    become_root()
    # A slow emulator says that its own apps hang, over the app. The log below tells about ours.
    shell("settings put global hide_error_dialogs 1")
    # One from the start of Android may be there already.
    if Phone(None).find("System UI isn't responding"):
        Phone(None).press("Wait")
    adb("uninstall", APP, check=False)
    adb("install", str(apk))
    shell(f"rm -rf {PROGRAMS} /sdcard/docs /sdcard/picked; mkdir {PROGRAMS}")
    for program in programs.iterdir():
        adb("push", str(program), f"{PROGRAMS}/{program.name}")
    shell(f"chmod 755 {PROGRAMS}/*")
    configure()
    adb("logcat", "-c")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--apk", type=pathlib.Path, required=True)
    parser.add_argument("--programs", type=pathlib.Path, required=True)
    parser.add_argument("--out", type=pathlib.Path)
    options = parser.parse_args()
    if options.out:
        shutil.rmtree(options.out, ignore_errors=True)
        options.out.mkdir(parents=True)

    install(options.apk, options.programs)
    phone, failed = Phone(options.out), None
    try:
        computer = Computer()
        for test in TESTS:
            start = time.monotonic()
            print(f"{test.__name__} ... ", end="", flush=True)
            test(phone, computer)
            print(f"ok ({time.monotonic() - start:.0f} s)", flush=True)
    except (Failed, subprocess.TimeoutExpired) as error:
        failed = error
        print(f"FAILED\n{error}", flush=True)
        phone.picture("failed")
        texts = re.findall(r'(?:text|content-desc)="([^"]+)"', phone.screen())
        print("on the screen:", texts)
        print("the notification:", phone.title())
    log = adb("logcat", "-d")
    crashes = re.findall(r"^.*(?:FATAL EXCEPTION|panicked at|Fatal signal|ANR in).*(?:\n.*){0,12}", log, re.MULTILINE)
    crashes = [crash for crash in crashes if "syncroh" in crash]
    if crashes:
        print("crashed:\n" + "\n".join(crashes))
    if options.out:
        (options.out / "logcat.txt").write_text(log)
        (options.out / "syncroh.log").write_text(shell(f"cat {HOME}/logs/*", check=False))
    return 1 if failed or crashes else 0


if __name__ == "__main__":
    sys.exit(main())
