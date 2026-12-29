# `tray-host`, which plays the panel and the notification server in the VM checks.
{ pkgs }:
pkgs.writeShellScriptBin "tray-host" ''
  exec ${pkgs.python3.withPackages (ps: [ ps.dbus-next ])}/bin/python3 \
    ${../crates/syncroh-tray/tests/tray_host.py} "$@"
''
