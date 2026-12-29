# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Installs, updates and uninstalls syncroh silently, with a daemon and a tray icon running.

    test_installer.py OLD NEW     two installers of different versions

It changes the user's registry, PATH and syncroh files, so it runs only on a CI machine, or on
Linux under Wine in the prefix that WINEPREFIX names. Wine has no Task Scheduler; put a stand-in
into the prefix as `system32/schtasks.exe`.
"""

import os
import re
import subprocess
import sys
import time
from pathlib import Path

APP_ID = "io.github.saanuregh.syncroh"
RUN = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
APPROVED = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
WORDS = "abandon " * 23 + "art"
UNINSTALL = rf"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\{APP_ID}"
PROGRAMS = ["syncroh.exe", "syncroh-background.exe", "syncroh-tray.exe"]
WINDOWS = os.name == "nt"


def run(*command, check=True, timeout=120):
    command = [str(part) for part in command]
    # Files, not pipes: a daemon or tray icon that stays would keep a pipe open.
    log = Path(os.environ.get("RUNNER_TEMP", "/tmp")) / f"installer-test-{os.getpid()}.log"
    with open(log, "w+b") as out:
        code = subprocess.run(
            ([] if WINDOWS else ["wine"]) + command,
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=subprocess.STDOUT,
            timeout=timeout,
        ).returncode
        out.seek(0)
        text = out.read().decode("utf-8", "replace").replace("\r\n", "\n")
    log.unlink()
    if check and code != 0:
        raise SystemExit(f"{command} failed with {code}:\n{text}")
    return text if check else (code, text)


def start(*command):
    return subprocess.Popen(
        ([] if WINDOWS else ["wine"]) + [str(part) for part in command],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def local(path):
    """A Windows path as this script opens it."""
    if WINDOWS:
        return Path(path)
    return Path(os.environ["WINEPREFIX"], "drive_c", *path.split("\\")[1:])


def registry(key, name):
    code, text = run("reg", "query", key, "/v", name, check=False)
    found = re.search(rf"^\s+{re.escape(name)}\s+(REG_\w+)\s+(.*)$", text, re.M | re.I)
    return (found[1], found[2].strip()) if code == 0 and found else None


def set_registry(key, name, kind, data):
    run("reg", "add", key, "/v", name, "/t", kind, "/d", data, "/f")


def wait(what, check, limit=60):
    end = time.monotonic() + limit
    while not check():
        if time.monotonic() > end:
            raise SystemExit(f"timed out: {what}")
        time.sleep(0.3)


def in_use(program):
    if not program.exists():
        return False
    if WINDOWS:
        try:
            with open(program, "r+b"):
                return False
        except PermissionError:
            return True
    return program.name in subprocess.run(
        ["ps", "-eo", "args"], capture_output=True, text=True, check=True
    ).stdout


def device_keys():
    """The device keys in the Credential Manager."""
    if WINDOWS:
        text = run("cmdkey", "/list")
    else:
        text = run("reg", "query", r"HKCU\Software\Wine\Credential Manager", "/s", check=False)[1]
    return set(re.findall(r"device-seed-[0-9a-f]+", text))


def step(text):
    print(f"-- {text}", flush=True)


def main(old, new):
    if WINDOWS and not os.environ.get("CI"):
        raise SystemExit("this changes your own syncroh; it runs only on a CI machine")
    if not WINDOWS and not os.environ.get("WINEPREFIX"):
        raise SystemExit("set WINEPREFIX to a throwaway prefix")

    data = run("cmd", "/c", "echo %LOCALAPPDATA%").strip().splitlines()[-1]
    roaming = run("cmd", "/c", "echo %APPDATA%").strip().splitlines()[-1]
    programs = rf"{data}\Programs\syncroh"
    cli, _, tray = (rf"{programs}\{name}" for name in PROGRAMS)
    files = [local(rf"{programs}\{name}") for name in [*PROGRAMS, "LICENSE", "uninstall.exe"]]
    menu = [
        local(rf"{roaming}\Microsoft\Windows\Start Menu\Programs\{name}.lnk")
        for name in ["syncroh", "syncroh tray icon"]
    ]
    config, state = rf"{data}\syncroh\config\syncroh.toml", rf"{data}\syncroh\data"
    photos = rf"{data}\syncroh-test-photos"
    assert not local(rf"{data}\syncroh").exists(), "there is a syncroh already"
    path_before = registry(r"HKCU\Environment", "Path")

    def path():
        return registry(r"HKCU\Environment", "Path")

    def uninstall(*options):
        run(rf"{programs}\uninstall.exe", "/S", *options)
        # It copies itself elsewhere and returns at once.
        wait("the uninstaller", lambda: not registry(UNINSTALL, "DisplayName"))
        wait("the program files to go", lambda: not any(file.exists() for file in files))
        assert not local(programs).exists()
        assert not any(link.exists() for link in menu)

    step("a plain install changes neither the login nor PATH")
    plain = r"%USERPROFILE%\bin;C:\tools"
    set_registry(r"HKCU\Environment", "Path", "REG_EXPAND_SZ", plain)
    run(old, "/S")
    assert all(file.exists() for file in files + menu)
    assert registry(RUN, f"{APP_ID}.tray") is None
    assert path() == ("REG_EXPAND_SZ", plain), path()
    version = registry(UNINSTALL, "DisplayVersion")[1]
    assert run(cli, "--version").strip().startswith("syncroh ")

    step("both choices")
    run(old, "/S", "/LOGIN", "/PATH")
    assert registry(RUN, f"{APP_ID}.tray") == ("REG_SZ", f'"{tray}"')
    assert path() == ("REG_EXPAND_SZ", rf"{plain};{programs}"), path()

    step("a folder, and the daemon as a logon task")
    local(photos).mkdir()
    local(photos).joinpath("one.txt").write_text("one")
    local(config).parent.mkdir(parents=True)
    local(config).write_text(
        '[device]\nname = "pc"\n'
        '[network]\nrelays = "none"\nlocal_discovery = false\n[ui]\nenable = false\n'
    )
    # Wine lets everyone read every file, and `init` refuses recovery words others can read.
    if WINDOWS:
        words = rf"{data}\syncroh-test-words"
        local(words).write_text(WORDS)
        run(cli, "init", "--words-file", words)
        local(words).unlink()
    code, text = run(cli, "service", "install", check=False)
    # A logon task runs only where the user is logged on, which not every CI machine offers.
    tasks = code == 0
    if not tasks:
        print(f"NOT TESTED: the daemon as a logon task: {text}")
    run(cli, "folder", "add", "photos", photos)
    if WINDOWS and tasks:
        run(cli, "sync")
        wait("the folder", lambda: "photos" in run(cli, "status"))

    step("an update with both running keeps the choices, and starts both again")
    custom = f'"{tray}" "--socket" "{state}\\api.sock"'
    set_registry(RUN, f"{APP_ID}.tray", "REG_SZ", custom)
    before = registry(RUN, f"{APP_ID}.tray")
    set_registry(APPROVED, f"{APP_ID}.tray", "REG_BINARY", "030000000000000000000000")
    start(tray)
    wait("the tray icon", lambda: in_use(local(tray)))
    run(new, "/S")
    assert registry(UNINSTALL, "DisplayVersion")[1] != version
    assert registry(RUN, f"{APP_ID}.tray") == before
    assert registry(APPROVED, f"{APP_ID}.tray")[1].startswith("03")
    assert path() == ("REG_EXPAND_SZ", rf"{plain};{programs}"), path()
    assert not tasks or "pc" in run(cli, "status")
    wait("the tray icon again", lambda: in_use(local(tray)))

    step("a daemon started by hand is never ended; the installer gives up")
    run(cli, "service", "uninstall")
    run(tray, "--quit")
    wait("the tray icon to quit", lambda: not in_use(local(tray)))
    by_hand = start(cli, "run")
    wait("the daemon", lambda: run(cli, "status", check=False)[0] == 0)
    code, _ = run(old, "/S", check=False)
    assert code == 2, code
    assert registry(UNINSTALL, "DisplayVersion")[1] != version
    assert "pc" in run(cli, "status")
    assert by_hand.poll() is None
    by_hand.kill()
    wait("the daemon to end", lambda: run(cli, "status", check=False)[0] != 0)

    step("uninstalling keeps folders, config, keys and state")
    if tasks:
        run(cli, "service", "install")
    start(tray)
    wait("the tray icon", lambda: in_use(local(tray)))
    uninstall()
    assert registry(RUN, f"{APP_ID}.tray") is None
    assert registry(APPROVED, f"{APP_ID}.tray") is None
    assert path() == ("REG_EXPAND_SZ", plain), path()
    assert local(config).exists()
    assert local(rf"{state}\device.key").exists() or len(device_keys()) == 1
    assert local(photos).joinpath("one.txt").read_text() == "one"

    step("a PATH too long for the installer, and another program's login entry, are left alone")
    long = ";".join(rf"C:\tools\{n:040}" for n in range(30))
    set_registry(r"HKCU\Environment", "Path", "REG_EXPAND_SZ", long)
    set_registry(RUN, f"{APP_ID}.tray", "REG_SZ", r"C:\other.exe")
    run(new, "/S", "/LOGIN", "/PATH")
    assert path() == ("REG_EXPAND_SZ", long)
    assert registry(RUN, f"{APP_ID}.tray")[1] == r"C:\other.exe"

    step("uninstalling with /PURGE deletes everything but the folders, even one it has a link to")
    run("cmd", "/c", "mklink", "/J", rf"{state}\logs\link", photos)
    uninstall("/PURGE")
    wait("the settings to go", lambda: not local(rf"{data}\syncroh").exists())
    wait("the device key to go", lambda: not device_keys())
    assert path() == ("REG_EXPAND_SZ", long)
    assert registry(RUN, f"{APP_ID}.tray")[1] == r"C:\other.exe"
    assert local(photos).joinpath("one.txt").read_text() == "one"

    run("reg", "delete", RUN, "/v", f"{APP_ID}.tray", "/f")
    if path_before:
        set_registry(r"HKCU\Environment", "Path", *path_before)
    print("the installer test passed")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    main(sys.argv[1], sys.argv[2])
