# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

"""Stands in for the desktop around the tray icon, on the session D-Bus of a test.

Never run it on a real desktop: it takes the names of the panel and the notification server.

    tray_host.py watcher             the panel's StatusNotifierWatcher
    tray_host.py notifications FILE  a notification server that appends each one to FILE
    tray_host.py show                print the icon's tooltip and menu
    tray_host.py press LABEL         choose a line of the menu
    tray_host.py double-click        left-click the icon twice at once

In the output of `show`, a disabled line is in parentheses, a check box starts with `[x]` or
`[ ]`, and `---` is a separator. Labels keep the `__` that shows as one `_`.
"""

import asyncio
import sys

from dbus_next import Message, MessageType, Variant
from dbus_next.aio import MessageBus
from dbus_next.constants import PropertyAccess
from dbus_next.service import ServiceInterface, dbus_property, method, signal

WATCHER = "org.kde.StatusNotifierWatcher"
ITEM = "org.kde.StatusNotifierItem"
MENU = "com.canonical.dbusmenu"


class Watcher(ServiceInterface):
    def __init__(self):
        super().__init__(WATCHER)
        self.items = []

    @method()
    def RegisterStatusNotifierItem(self, service: "s"):
        self.items = [service]

    @method()
    def RegisterStatusNotifierHost(self, service: "s"):
        pass

    @dbus_property(access=PropertyAccess.READ)
    def RegisteredStatusNotifierItems(self) -> "as":
        return self.items

    @dbus_property(access=PropertyAccess.READ)
    def IsStatusNotifierHostRegistered(self) -> "b":
        return True

    @dbus_property(access=PropertyAccess.READ)
    def ProtocolVersion(self) -> "i":
        return 0

    @signal()
    def StatusNotifierItemRegistered(self) -> "s":
        return ""


class Notifications(ServiceInterface):
    def __init__(self, file):
        super().__init__("org.freedesktop.Notifications")
        self.file = file
        self.count = 0

    @method()
    def GetCapabilities(self) -> "as":
        return ["body", "body-markup"]

    @method()
    def GetServerInformation(self) -> "ssss":
        return ["test", "syncroh", "1", "1.2"]

    @method()
    def Notify(
        self,
        app: "s",
        replaces: "u",
        icon: "s",
        summary: "s",
        body: "s",
        actions: "as",
        hints: "a{sv}",
        timeout: "i",
    ) -> "u":
        self.count += 1
        with open(self.file, "a") as out:
            print(f"{summary}: {body}", file=out)
        return self.count


async def serve(bus, path, interface, name):
    bus.export(path, interface)
    await bus.request_name(name)
    await asyncio.get_running_loop().create_future()


async def call(bus, name, path, interface, member, signature="", body=()):
    reply = await bus.call(
        Message(
            destination=name,
            path=path,
            interface=interface,
            member=member,
            signature=signature,
            body=list(body),
        )
    )
    if member == "Event" and reply.error_name == "org.freedesktop.DBus.Error.NoReply":
        # The line was "Quit tray icon", and the program was gone before it could answer.
        return []
    if reply.message_type == MessageType.ERROR:
        sys.exit(f"{member}: {reply.error_name}: {reply.body}")
    return reply.body


async def prop(bus, name, path, interface, key):
    body = await call(
        bus, name, path, "org.freedesktop.DBus.Properties", "Get", "ss", [interface, key]
    )
    return body[0].value


async def item(bus):
    items = await prop(
        bus, WATCHER, "/StatusNotifierWatcher", WATCHER, "RegisteredStatusNotifierItems"
    )
    if not items:
        sys.exit("no tray icon has registered")
    return items[0], await prop(bus, items[0], "/StatusNotifierItem", ITEM, "Menu")


async def lines(bus, name, menu):
    """The menu's lines as (id, properties, depth)."""
    _, root = await call(bus, name, menu, MENU, "GetLayout", "iias", [0, -1, []])
    found = []

    def walk(node, depth):
        for child in node[2]:
            number, properties, _ = child.value
            found.append((number, {k: v.value for k, v in properties.items()}, depth))
            walk(child.value, depth + 1)

    walk(root, 0)
    return found


def text(properties):
    if properties.get("type") == "separator":
        return "---"
    label = properties.get("label", "")
    if "toggle-type" in properties:
        label = f"[{'x' if properties.get('toggle-state') == 1 else ' '}] {label}"
    return label if properties.get("enabled", True) else f"({label})"


async def main(command, *arguments):
    bus = await MessageBus().connect()
    if command == "watcher":
        await serve(bus, "/StatusNotifierWatcher", Watcher(), WATCHER)
    if command == "notifications":
        name = "org.freedesktop.Notifications"
        await serve(bus, "/org/freedesktop/Notifications", Notifications(*arguments), name)
    name, menu = await item(bus)
    if command == "double-click":
        for _ in range(2):
            await call(bus, name, "/StatusNotifierItem", ITEM, "Activate", "ii", [0, 0])
    elif command == "show":
        tooltip = await prop(bus, name, "/StatusNotifierItem", ITEM, "ToolTip")
        icons = await prop(bus, name, "/StatusNotifierItem", ITEM, "IconPixmap")
        print(f"{tooltip[2]}: {' / '.join(tooltip[3].splitlines())}")
        print(f"icon: {', '.join(f'{icon[0]}x{icon[1]}' for icon in icons)}")
        for _, properties, depth in await lines(bus, name, menu):
            print("  " * depth + text(properties))
    elif command == "press":
        for number, properties, _ in await lines(bus, name, menu):
            if properties.get("label") == arguments[0] and properties.get("enabled", True):
                event = [number, "clicked", Variant("i", 0), 0]
                await call(bus, name, menu, MENU, "Event", "isvu", event)
                return
        sys.exit(f"the menu has no line {arguments[0]!r} to choose")
    else:
        sys.exit(f"unknown command {command}")


asyncio.run(main(*sys.argv[1:]))
