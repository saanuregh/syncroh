#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Puts the built programs into `Syncroh.app`. Without `--sign` it runs on any system.

    nix build .#icons
    packaging/macos/bundle.py --bin-dir target/release --icon result/syncroh.icns --out dist
"""

import argparse
import plistlib
import shutil
import subprocess
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
# The tray icon runs the `syncroh` beside it.
PROGRAMS = ["syncroh-tray", "syncroh"]


def bundle(bin_dir: Path, icon: Path, out: Path) -> Path:
    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]
    version = workspace["package"]["version"]
    info = plistlib.loads((HERE / "Info.plist").read_bytes())
    # Apple allows only numbers here, so 1.2.0-rc.1 becomes 1.2.0.
    info["CFBundleShortVersionString"] = info["CFBundleVersion"] = version.split("-")[0]

    app = out / "Syncroh.app"
    if app.exists():
        shutil.rmtree(app)
    contents = app / "Contents"
    for name in PROGRAMS:
        target = contents / "MacOS" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(bin_dir / name, target)
        target.chmod(0o755)
    resources = contents / "Resources"
    resources.mkdir()
    shutil.copyfile(icon, resources / f"{info['CFBundleIconFile']}.icns")
    shutil.copyfile(ROOT / "LICENSE", resources / "LICENSE")
    (contents / "Info.plist").write_bytes(plistlib.dumps(info))
    return app


def sign(app: Path) -> None:
    """Signs without an identity: Macs with an Apple chip run nothing unsigned. Signing with an
    Apple account and notarizing replace it here once there is an account."""
    for part in [app / "Contents/MacOS/syncroh", app]:
        subprocess.run(["codesign", "--force", "-s", "-", part], check=True)
    subprocess.run(["codesign", "--verify", "--deep", "--strict", app], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Put the built programs into Syncroh.app")
    parser.add_argument("--bin-dir", type=Path, required=True, help="has syncroh and syncroh-tray")
    parser.add_argument("--icon", type=Path, required=True, help="syncroh.icns")
    parser.add_argument("--out", type=Path, required=True, help="gets Syncroh.app")
    parser.add_argument("--sign", action="store_true", help="sign without an identity, on macOS")
    args = parser.parse_args()
    app = bundle(args.bin_dir, args.icon, args.out)
    if args.sign:
        sign(app)
    print(app)
