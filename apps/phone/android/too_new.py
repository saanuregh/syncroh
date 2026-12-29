# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
"""Finds what the app's Java uses that its oldest Android does not have, which the compiler accepts
and the phone answers with a crash. The Android SDK has the table of what came when."""

import pathlib
import re
import subprocess
import xml.etree.ElementTree as ElementTree

OLDEST = 30
# Used only after a look at the version.
GUARDED = {"android/app/ForegroundServiceStartNotAllowedException"}


def too_new(platform: pathlib.Path, jar: pathlib.Path, classes: pathlib.Path) -> list[str]:
    table = {
        entry.get("name"): entry
        for entry in ElementTree.parse(platform / "data" / "api-versions.xml").getroot().iter("class")
    }

    def since(name: str, member: str) -> int | None:
        """The version that brought it; nothing for what is not Android's."""
        entry = table.get(name)
        if entry is None:
            return None
        # A version may have a minor part, as in 36.1.
        own = int(entry.get("since", "1").split(".")[0])
        if not member:
            return own
        found = []
        for child in entry:
            if child.tag in ("method", "field") and child.get("name") == member:
                return max(own, int(child.get("since", "1").split(".")[0]))
            if child.tag in ("extends", "implements"):
                found.append(since(child.get("name"), member))
        return min((version for version in found if version), default=None)

    names = [str(path.relative_to(classes))[: -len(".class")] for path in classes.rglob("*.class")]
    constants = subprocess.run(
        ["javap", "-v", "-p", "-classpath", jar, *names], check=True, capture_output=True, text=True,
    ).stdout
    problems = set()
    for kind, used in re.findall(r"= (Methodref|InterfaceMethodref|Fieldref|Class) +\S+ +// +(\S+)", constants):
        name, _, member = (used, "", "") if kind == "Class" else used.partition(".")
        # The table writes a method as `name(parameters)answer`, and a field as its name.
        member = re.sub(":.*", "", member) if kind == "Fieldref" else member.replace(":", "", 1).replace('"', "")
        version = since(name.strip('"'), member)
        if version and version > OLDEST and name not in GUARDED:
            problems.add(f"{used} is there only from Android API {version} on")
    return sorted(problems)
