#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
"""Builds what `device_test.py` runs beside the app on an emulator: the engine's own storage
tests, and the `syncroh` command, which is another device of the cluster.

    nix develop .#android -c apps/phone/android/test/test_programs.py target/phone/programs
"""

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[4]
STORAGE_TESTS = ["storage", "storage_limits", "storage_regressions"]
# Emulators on CI and on most computers.
ABI, TARGET, MIN_SDK = "x86_64", "x86_64-linux-android", "30"


def ndk(out: pathlib.Path, *args: str) -> None:
    # Without symbols, which make these files ten times as large. Flags of the user's own cargo
    # config, such as another linker, are for their computer.
    env = {"RUSTFLAGS": ""} | os.environ | {"CARGO_PROFILE_DEV_STRIP": "symbols"}
    # Cargo starts a runner with the path of each program, and this one only copies it.
    runner = json.dumps([sys.executable, __file__, "--take", str(out)])
    take = ["--config", f"target.{TARGET}.runner={runner}"]
    subprocess.run(["cargo", "ndk", "-t", ABI, "-P", MIN_SDK, args[0], "--locked", *take, *args[1:]],
                   cwd=ROOT, env=env, check=True)


def main() -> None:
    if sys.argv[1] == "--take":
        out, program = map(pathlib.Path, sys.argv[2:4])
        shutil.copyfile(program, out / re.sub("-[0-9a-f]{16}$", "", program.name))
        return
    out = pathlib.Path(sys.argv[1]).absolute()
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    ndk(out, "test", "-p", "syncroh-node", *(part for name in STORAGE_TESTS for part in ("--test", name)))
    ndk(out, "run", "-p", "syncroh", "--bin", "syncroh")


if __name__ == "__main__":
    main()
