#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Opens `Syncroh.app` against a throwaway daemon and checks that it stays, for CI on macOS.

    packaging/macos/test_app.py Syncroh.app
"""

import subprocess
import sys
import tempfile
import time
from pathlib import Path

WORDS = "abandon " * 23 + "art"
CONFIG = """\
[device]
name = "mac"
key_backend = "file"
[network]
relays = "none"
local_discovery = false
[ui]
enable = false
"""


def wait(what, check, limit=30):
    end = time.monotonic() + limit
    while not (found := check()):
        if time.monotonic() > end:
            raise SystemExit(f"timed out: {what}")
        time.sleep(0.2)
    return found


def main(app: Path) -> None:
    programs = app.resolve() / "Contents/MacOS"
    # Not $TMPDIR: a socket's path may have at most 103 bytes on macOS.
    with tempfile.TemporaryDirectory(dir="/tmp", ignore_cleanup_errors=True) as name:
        directory = Path(name).resolve()
        config, state = directory / "syncroh.toml", directory / "state"
        paths = ["--config", config, "--state-dir", state, "--socket", directory / "api.sock"]
        config.write_text(CONFIG)
        words = directory / "words"
        words.write_text(WORDS)
        words.chmod(0o600)

        def cli(*args):
            command = [programs / "syncroh", *paths, *args]
            return subprocess.run(command, capture_output=True, text=True)

        def start_daemon():
            daemon = subprocess.Popen([programs / "syncroh", *paths, "run"])
            wait("the daemon", lambda: cli("status").returncode == 0)
            return daemon

        def tray():
            command = ["pgrep", "-f", str(programs / "syncroh-tray")]
            return subprocess.run(command, capture_output=True, text=True).stdout.split()

        def stays(when):
            for _ in range(10):
                time.sleep(1)
                if tray() != pid:
                    raise SystemExit(f"the app ended {when}")
            print(f"the app stays {when}")

        made = cli("init", "--words-file", words)
        if made.returncode != 0:
            raise SystemExit(f"init failed: {made.stderr}")
        daemon = start_daemon()
        try:
            errors = directory / "errors"
            errors.touch()
            opened = ["open", "-n", app.resolve(), "--stderr", errors, "--args", *paths]
            subprocess.run(opened, check=True)
            pid = wait("the app", tray)
            stays("while the daemon runs")
            daemon.terminate()
            daemon.wait(timeout=30)
            stays("without the daemon")
            daemon = start_daemon()
            stays("once the daemon is back")
        finally:
            print(errors.read_text())
            subprocess.run(["pkill", "-f", str(programs / "syncroh-tray")])
            daemon.kill()


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.platform != "darwin":
        raise SystemExit(__doc__)
    main(Path(sys.argv[1]))
