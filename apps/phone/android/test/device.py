# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
"""What the device tests are written with: the emulator, the app on it, and another device of the
cluster."""

import html
import os
import pathlib
import re
import shlex
import struct
import subprocess
import time
import zlib

APP = "io.github.saanuregh.syncroh"
HOME = f"/data/data/{APP}/no_backup"
PROGRAMS = "/data/local/tmp/syncroh-test"
COMPUTER = f"{PROGRAMS}/computer"
CONFIG = """[device]
name = "{name}"
key_backend = "{keys}"
[network]
relays = "none"
local_discovery = false
[ui]
address = "127.0.0.1:0"
"""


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

    def notifications(self) -> None:
        """Opens the list of notifications, and waits until it no longer moves."""
        shell("cmd statusbar expand-notifications")
        place = self.see("All synced")
        while (now := self.see("All synced")) != place:
            place = now

    def screen(self) -> str:
        shell("uiautomator dump /sdcard/window.xml", check=False)
        return shell("cat /sdcard/window.xml", check=False)

    def find(self, text: str) -> tuple[int, int] | None:
        """The middle of the last thing on the screen that says `text`. The system writes some of its
        buttons in capitals, which differs between versions."""
        found = None
        for node in re.findall(r"<node [^>]*>", self.screen()):
            words = re.findall(r'(?:text|content-desc)="([^"]*)"', node)
            if text.lower() in (html.unescape(word).lower() for word in words):
                left, top, right, bottom = map(int, re.findall(r"\d+", re.search(r'bounds="([^"]*)"', node)[1]))
                found = ((left + right) // 2, (top + bottom) // 2)
        return found

    def see(self, text: str, limit: float = 45) -> tuple[int, int]:
        return eventually(f'the screen shows "{text}"', lambda: self.find(text), limit)

    def press(self, text: str) -> None:
        x, y = self.see(text)
        shell(f"input tap {x} {y}")

    def type(self, text: str) -> None:
        # All keys of one `input text` carry the time it began, and Android drops keys older than
        # ten seconds: a slow emulator loses the end of a long text.
        for start in range(0, len(text), 30):
            shell(f"input text {shlex.quote(text[start : start + 30])}")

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

    def see_page(self, title: str) -> None:
        """Waits until the web page with this title is there and drawn. Its texts do not tell: after
        the app was left, Android sometimes lists none of them, though they are on the screen."""
        self.see(f"{title} · syncroh")
        eventually("the page is drawn", self.is_drawn)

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
