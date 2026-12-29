#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
"""Builds the Rust parts of the Android app; Gradle calls it.

library   the engine library for each ABI, as <out>/<abi>/libsyncroh_mobile.so
bindings  its Kotlin bindings
tests     the engine's own storage tests and the `syncroh` command, for the instrumented tests.
          Android runs programs only from an app's library directory, and only as lib*.so.
"""

import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
MIN_SDK = "30"
STORAGE_TESTS = ["storage", "storage_limits", "storage_regressions"]
TARGETS = {"arm64-v8a": "aarch64-linux-android", "x86_64": "x86_64-linux-android"}


def cargo(*args: str) -> None:
    subprocess.run(["cargo", *args], cwd=ROOT, check=True)


def ndk(abi: str, *args: str) -> None:
    """[`cargo`] for a phone, without symbols, which make these files ten times as large."""
    strip = {"CARGO_PROFILE_DEV_STRIP": "symbols", "CARGO_PROFILE_RELEASE_STRIP": "symbols"}
    # Flags of the user's own cargo config, such as another linker, are for their computer.
    env = {"RUSTFLAGS": ""} | os.environ | strip
    subprocess.run(["cargo", "ndk", "-t", abi, "-P", MIN_SDK, *args], cwd=ROOT, env=env, check=True)


def target_dir() -> pathlib.Path:
    metadata = subprocess.run(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version=1"],
        cwd=ROOT,
        check=True,
        stdout=subprocess.PIPE,
    )
    return pathlib.Path(json.loads(metadata.stdout)["target_directory"])


def install(source: pathlib.Path, target: pathlib.Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)


def library(abis: list[str], out: pathlib.Path) -> None:
    for abi in abis:
        ndk(abi, "build", "--locked", "--release", "-p", "syncroh-mobile", "--lib")
        built = target_dir() / TARGETS[abi] / "release" / "libsyncroh_mobile.so"
        install(built, out / abi / built.name)


def bindings(out: pathlib.Path) -> None:
    cargo("build", "--locked", "-p", "syncroh-mobile", "--features", "bindgen")
    [built] = [path for end in ("so", "dylib") if (path := target_dir() / f"debug/libsyncroh_mobile.{end}").exists()]
    cargo("run", "--locked", "-p", "syncroh-mobile", "--features", "bindgen", "--bin", "uniffi-bindgen", "--",
          "generate", "--language", "kotlin", "--no-format", "--out-dir", str(out), str(built))


def tests(abis: list[str], out: pathlib.Path) -> None:
    wanted = [part for name in STORAGE_TESTS for part in ("--test", name)]
    for abi in abis:
        # Cargo starts a runner with the path of each program, and this one only copies it.
        runner = json.dumps([sys.executable, __file__, "take", "--out", str(out / abi)])
        take = ["--config", f"target.{TARGETS[abi]}.runner={runner}"]
        ndk(abi, "test", "--locked", *take, "-p", "syncroh-node", *wanted)
        ndk(abi, "run", "--locked", *take, "-p", "syncroh", "--bin", "syncroh")


def take(program: pathlib.Path, out: pathlib.Path) -> None:
    name = re.sub("-[0-9a-f]{16}$", "", program.name)
    install(program, out / f"lib{name}_exe.so")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("what", choices=["library", "bindings", "tests", "take"])
    parser.add_argument("--abi", action="append", default=[], choices=list(TARGETS))
    parser.add_argument("--out", type=lambda path: pathlib.Path(path).absolute(), required=True)
    parser.add_argument("program", nargs="?", type=pathlib.Path, help=argparse.SUPPRESS)
    options = parser.parse_args()
    if options.what == "take":
        take(options.program, options.out)
        return
    if options.out.exists():
        shutil.rmtree(options.out)
    options.out.mkdir(parents=True)
    match options.what:
        case "library":
            library(options.abi, options.out)
        case "bindings":
            bindings(options.out)
        case "tests":
            tests(options.abi, options.out)


if __name__ == "__main__":
    main()
