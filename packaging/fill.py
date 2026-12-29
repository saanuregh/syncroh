#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Fills a release's version and checksums into the Homebrew and winget templates.

    packaging/fill.py --version 0.1.0 --sums SHA256SUMS --out dist packaging/homebrew

`@VERSION@` becomes the version and `@SHA256:<file name>@` the checksum of that file in `--sums`,
which has the format of `sha256sum`. It only writes the files below `--out`; publishing them is up to
you.
"""

import argparse
import re
import shutil
from pathlib import Path


def checksums(text: str) -> dict[str, str]:
    lines = (line.split(maxsplit=1) for line in text.splitlines() if line.strip())
    return {name.strip().lstrip("*"): digest for digest, name in lines}


def fill(text: str, version: str, sums: dict[str, str]) -> str:
    text = text.replace("@VERSION@", version)

    def checksum(found: re.Match) -> str:
        if found[1] not in sums:
            raise SystemExit(f"no checksum for {found[1]}")
        return sums[found[1]]

    return re.sub(r"@SHA256:([^@]+)@", checksum, text)


def main() -> None:
    parser = argparse.ArgumentParser(description="Fill a release into packaging templates")
    parser.add_argument("--version", required=True)
    parser.add_argument("--sums", type=Path, required=True, help="output of sha256sum")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("templates", type=Path, nargs="+", help="directories of templates")
    args = parser.parse_args()
    sums = checksums(args.sums.read_text())
    for directory in args.templates:
        for template in sorted(directory.iterdir()):
            target = args.out / directory.name / template.name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(fill(template.read_text(), args.version, sums))
            shutil.copymode(template, target)
            print(target)


if __name__ == "__main__":
    main()
