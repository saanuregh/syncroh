#!/usr/bin/env python3
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
"""Builds the phone app with NSH, and before that its part that is written for Android alone.

    nix develop .#android -c apps/phone/build.py package --target android --abi arm64-v8a
    apps/phone/build.py package --target ios-simulator

iOS needs a Mac with Xcode, Rust with the target `aarch64-apple-ios-sim` (or `aarch64-apple-ios` for
a phone), and `nsh` of `nix build .#nsh`. The arguments are those of `nsh`, which runs in this directory. Its output goes to `.nsh/out`.
"""

import os
import pathlib
import re
import shutil
import subprocess
import sys
import tomllib
import zipfile

from android.too_new import too_new

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
OUT = ROOT / "target" / "phone"
ANDROID = HERE / "android"
# The app runs on Android 11 and later, whose own Java library has all of this.
JAVA = "11"


def java_classes(sdk: pathlib.Path, zxing: pathlib.Path) -> pathlib.Path:
    """Compiles `android/java` into a jar."""
    # The newest platform, for the names of the newest permissions and versions.
    platforms = sorted((sdk / "platforms").iterdir(), key=lambda path: path.name)
    stubs, classes, jar = OUT / "stubs", OUT / "classes", OUT / "classes.jar"
    for directory in (stubs, classes):
        shutil.rmtree(directory, ignore_errors=True)
        directory.mkdir(parents=True)

    def compile_java(source: pathlib.Path, into: pathlib.Path, *libraries: pathlib.Path) -> None:
        path = os.pathsep.join(map(str, [platforms[-1] / "android.jar", *libraries]))
        files = sorted(map(str, source.rglob("*.java")))
        subprocess.run(
            ["javac", "--release", JAVA, "-Xlint:all,-options,-classfile,-serial", "-Werror",
             "-classpath", path, "-d", into, *files],
            check=True,
        )

    compile_java(ANDROID / "stubs", stubs)
    compile_java(ANDROID / "java", classes, stubs, zxing)
    subprocess.run(["jar", "--create", "--file", jar, "-C", classes, "."], check=True)
    if problems := too_new(platforms[-1], jar, classes):
        sys.exit("\n".join(problems))
    return jar


def android_part() -> None:
    """Packs `android/` as the library `Cargo.toml` names, which `nsh` adds to the app."""
    zxing = pathlib.Path(os.environ["ZXING_JAR"])
    jar = java_classes(pathlib.Path(os.environ["ANDROID_HOME"]), zxing)
    resources = sorted(path for path in (ANDROID / "res").rglob("*") if path.is_file())
    # `nsh` numbers the resources; the names are all it reads here.
    names = "".join(f"int {path.parent.name} {path.stem} 0x0\n" for path in resources)
    # Files of the Nix store are older than a zip file can say.
    with zipfile.ZipFile(OUT / "android-part.aar", "w", strict_timestamps=False) as library:
        library.write(ANDROID / "AndroidManifest.xml", "AndroidManifest.xml")
        library.write(jar, "classes.jar")
        library.write(zxing, "libs/zxing.jar")
        library.writestr("R.txt", names)
        for path in resources:
            library.write(path, path.relative_to(ANDROID))


def whole_icon() -> str:
    return (ROOT / "packaging/linux/io.github.saanuregh.syncroh.svg").read_text()


def ios_icon() -> None:
    """Draws the app's icon to its edges, which iOS rounds."""
    whole, plain = re.subn(r"<rect [^>]*/>", '<rect width="128" height="128" fill="#2a51c7"/>', whole_icon())
    assert plain == 1, "the icon is drawn in another way now"
    (OUT / "icon-ios.svg").write_text(whole)


def android_icon() -> None:
    """Draws the app's icon without its background, which Android makes in the shape it wants."""
    whole = whole_icon()
    # Android cuts off everything outside the middle two thirds.
    layer, wider = re.subn(r'viewBox="0 0 128 128"', 'viewBox="-25 -25 178 178"', whole)
    layer, plain = re.subn(r"<rect [^>]*/>", "", layer)
    assert (wider, plain) == (1, 1), "the icon is drawn in another way now"
    drawing = OUT / "icon.svg"
    drawing.write_text(layer)
    subprocess.run(["resvg", "-w", "432", "-h", "432", drawing, OUT / "icon.png"], check=True)


def forget_old_versions() -> None:
    """`nsh` builds in a workspace it makes, whose lock file starts as a copy of ours and stays so."""
    for lock in (HERE / ".nsh").glob("rust*/Cargo.lock"):
        lock.unlink()


def check_versions(target: str) -> None:
    """`nsh` does not say when its workspace has other versions than ours, so this looks."""
    system, triple = ("ios", "aarch64-apple-ios") if target.startswith("ios") else ("android", "aarch64-linux-android")
    ours = {(package["name"], package["version"])
            for package in tomllib.loads((ROOT / "Cargo.lock").read_text())["package"]}
    # What starts an iOS app, which only the finished app has.
    ours |= {("nsh-ios-app", version) for name, version in ours if name == "nsh-platform-ios"}
    [workspace] = [path.parent for path in (HERE / ".nsh").glob("rust*/Cargo.lock")]
    tree = subprocess.run(
        ["cargo", "tree", "--locked", "--package", f"nsh-app-syncroh-phone-app-rust-{system}", "--edges", "normal,build",
         "--target", triple, "--prefix", "none", "--format", "{p}"],
        cwd=workspace, check=True, capture_output=True, text=True,
    ).stdout
    built = {(name, version.removeprefix("v")) for name, version, *_ in map(str.split, filter(None, tree.splitlines()))}
    others = sorted(f"{name} {version}" for name, version in built - ours if not name.startswith("nsh-app-"))
    if others:
        sys.exit(f"not the versions of Cargo.lock: {', '.join(others)}")


def version() -> list[str]:
    """The version of `Cargo.toml`, and a number that grows with it, which Android compares."""
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    major, minor, patch = map(int, version.split("-")[0].split("."))
    return ["--app-version", version, "--build", str(major * 10000 + minor * 100 + patch)]


def main() -> int:
    arguments = sys.argv[1:]
    target = arguments[arguments.index("--target") + 1] if "--target" in arguments else "android"
    OUT.mkdir(parents=True, exist_ok=True)
    ios_icon()
    if target == "android":
        android_part()
        android_icon()
    forget_old_versions()
    if arguments[:1] == ["package"]:
        arguments += version()
    env = dict(os.environ)
    if target == "android":
        # The pinned compiler itself: a wrapper around Cargo may not know Android's linker.
        env["PATH"] = os.pathsep.join([env["RUST_BIN"], env["PATH"]])
    done = subprocess.run(["nsh", *arguments], cwd=HERE, env=env, check=False).returncode
    if done == 0 and arguments[:1] == ["package"]:
        check_versions(target)
    return done


if __name__ == "__main__":
    sys.exit(main())
