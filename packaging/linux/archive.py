#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Packs the built programs for Linux into a tarball that is laid out like `~/.local`.

    packaging/linux/archive.py --bin-dir target/release --name syncroh-0.1.0-x86_64-linux --out dist

It refuses a program that needs a glibc newer than 2.28, the one of RHEL 8 and Debian 10, or a
library that a plain system may not have. `readelf` must be in PATH.
"""

import argparse
import re
import subprocess
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
APP_ID = "io.github.saanuregh.syncroh"
PROGRAMS = ["syncroh", "syncroh-tray"]
NEWEST_GLIBC = (2, 28)
LIBRARIES = re.compile(r"(lib(c|m|dl|rt|pthread|gcc_s)|ld-linux[\w-]*)\.so\.\d+")


def check(program: Path) -> None:
    def readelf(option: str) -> str:
        command = ["readelf", "--wide", option, str(program)]
        return subprocess.run(command, check=True, capture_output=True, text=True).stdout

    versions = re.findall(r"\bGLIBC_(\d+)\.(\d+)", readelf("--version-info"))
    newest = max((int(major), int(minor)) for major, minor in versions)
    if newest > NEWEST_GLIBC:
        raise SystemExit(f"{program} needs glibc {newest[0]}.{newest[1]}")
    for library in re.findall(r"\(NEEDED\).*\[(.+)\]", readelf("--dynamic")):
        if not LIBRARIES.fullmatch(library):
            raise SystemExit(f"{program} needs {library}")


def pack(bin_dir: Path, name: str, out: Path) -> Path:
    files = {f"bin/{program}": bin_dir / program for program in PROGRAMS}
    files[f"share/applications/{APP_ID}.desktop"] = HERE / f"{APP_ID}.desktop"
    files[f"share/icons/hicolor/scalable/apps/{APP_ID}.svg"] = HERE / f"{APP_ID}.svg"
    files["share/doc/syncroh/LICENSE"] = ROOT / "LICENSE"
    files["share/doc/syncroh/README.md"] = ROOT / "README.md"

    def anonymous(entry: tarfile.TarInfo) -> tarfile.TarInfo:
        entry.uid = entry.gid = 0
        entry.uname = entry.gname = ""
        entry.mode = 0o755 if "/bin/" in entry.name else 0o644
        return entry

    out.mkdir(parents=True, exist_ok=True)
    archive = out / f"{name}.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        for path, source in files.items():
            tar.add(source, f"{name}/{path}", filter=anonymous)
    return archive


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Pack the built programs for Linux")
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    for program in PROGRAMS:
        check(args.bin_dir / program)
    print(pack(args.bin_dir, args.name, args.out))
