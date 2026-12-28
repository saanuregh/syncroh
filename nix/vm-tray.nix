# The tray icon against a real daemon under the real systemd, in alice's session. A script
# plays the panel and the notification server (`crates/syncroh-tray/tests/tray_host.py`), and a
# fake `xdg-open` writes down what it was asked to open.
{
  pkgs,
  package,
  tray,
}:
let
  inherit (import ./test-identities.nix { inherit (pkgs) lib; }) words;
  host = pkgs.writeShellScriptBin "tray-host" ''
    exec ${pkgs.python3.withPackages (ps: [ ps.dbus-next ])}/bin/python3 \
      ${../crates/syncroh-tray/tests/tray_host.py} "$@"
  '';
  opener = pkgs.writeShellScriptBin "xdg-open" ''
    echo "$1" >>"$HOME/opened"
  '';
in
pkgs.testers.runNixOSTest {
  name = "syncroh-tray";

  nodes.machine = {
    users.users.alice = {
      isNormalUser = true;
      linger = true;
    };
    environment.systemPackages = [
      host
      opener
      pkgs.desktop-file-utils
    ];
  };

  testScript = ''
    import shlex
    from collections.abc import Callable
    from datetime import timedelta

    AUTOSTART = "/home/alice/.config/autostart/io.github.saanuregh.syncroh.tray.desktop"


    def alice(command: str) -> str:
        command = (
            'export XDG_RUNTIME_DIR="/run/user/$(id -u)";'
            'export DBUS_SESSION_BUS_ADDRESS="unix:path=$XDG_RUNTIME_DIR/bus";'
            f'export PATH="$HOME/.local/bin:$PATH"; {command}'
        )
        return f"su - alice -c {shlex.quote(command)}"


    def start(unit: str, command: str) -> None:
        machine.succeed(
            alice(f"systemd-run --user --unit={unit} --setenv=PATH=\"$PATH\" {command}")
        )


    def show() -> str:
        return machine.succeed(alice("tray-host show"))


    def wait_for(wanted: Callable[[str], bool], what: str) -> str:
        last = ""

        def check(_) -> bool:
            nonlocal last
            status, last = machine.execute(alice("tray-host show 2>&1"))
            return status == 0 and wanted(last)

        try:
            retry(check, timeout=timedelta(seconds=60))
        except Exception:
            print(last)
            print(machine.succeed("journalctl -b --no-pager -n 60"))
            raise Exception(f"the tray never showed {what}")
        print(last)
        return last


    def press(label: str) -> None:
        machine.succeed(alice(f"tray-host press {shlex.quote(label)}"))


    machine.wait_for_unit("user@1000.service")
    machine.succeed(
        alice("install -D -m 755 -t ~/.local/bin ${package}/bin/syncroh ${tray}/bin/syncroh-tray"),
        alice("mkdir -p ~/photos ~/my_notes ~/.config/syncroh"),
        alice("echo '${words}' >~/words; chmod 600 ~/words"),
        alice(
            "printf '[device]\\nname = \"laptop\"\\nkey_backend = \"file\"\\n"
            "[network]\\nrelays = \"none\"\\nlocal_discovery = false\\n'"
            " >~/.config/syncroh/syncroh.toml"
        ),
        alice("syncroh init --words-file ~/words"),
        alice("syncroh service install"),
        alice("syncroh folder add photos ~/photos"),
        alice("syncroh folder add my_notes ~/my_notes"),
        alice("syncroh sync"),
    )
    start("notifications", "tray-host notifications /home/alice/notes")

    with subtest("without a panel it waits, and appears once there is one"):
        start("tray", "syncroh-tray")
        machine.sleep(3)
        machine.succeed(alice("systemctl --user is-active tray"))
        start("panel", "tray-host watcher")
        shown = wait_for(lambda menu: "\nmy__notes — synced\n" in menu, "the synced folders")
        assert shown == (
            "syncroh: All synced / Every folder is synced and nothing waits.\n"
            "icon: 48x48\n"
            "(All synced)\n---\nmy__notes — synced\nphotos — synced\n---\n"
            "Sync now\nPause syncing\n---\n"
            "Open syncroh\n[ ] Start at login\nQuit tray icon\n"
        ), shown

    with subtest("it comes back with a new panel"):
        machine.succeed(alice("systemctl --user stop panel"))
        start("panel", "tray-host watcher")
        wait_for(lambda menu: "All synced" in menu, "the menu in the new panel")

    with subtest("only one runs"):
        out = machine.succeed(alice("syncroh-tray 2>&1"))
        assert "already running" in out, out

    with subtest("pause and continue"):
        press("Pause syncing")
        shown = wait_for(lambda menu: "\nContinue syncing\n" in menu, "Continue syncing")
        assert "\n(Sync now)\n" in shown, shown
        assert "(Paused)" in shown and "photos — paused" in shown, shown
        assert "paused" in machine.succeed(alice("syncroh status"))
        press("Continue syncing")
        wait_for(lambda menu: "(All synced)" in menu, "that syncing goes on")
        press("Sync now")

    with subtest("a folder and the web UI open"):
        press("my__notes — synced")
        machine.wait_until_succeeds("grep -x /home/alice/my_notes /home/alice/opened")
        press("Open syncroh")
        machine.wait_until_succeeds("grep -c ui-login.html /home/alice/opened | grep -x 1")
        machine.succeed(alice("tray-host double-click"))
        machine.sleep(2)
        machine.succeed("grep -c ui-login.html /home/alice/opened | grep -x 2")
        machine.succeed(alice("syncroh-tray --open"))
        machine.succeed("grep -c ui-login.html /home/alice/opened | grep -x 3")

    with subtest("start at login"):
        press("Start at login")
        wait_for(lambda menu: "[x] Start at login" in menu, "the tick")
        machine.succeed(f"desktop-file-validate {AUTOSTART}")
        machine.succeed(f"grep 'Exec=\"/home/alice/.local/bin/syncroh-tray\"' {AUTOSTART}")
        press("Start at login")
        wait_for(lambda menu: "[ ] Start at login" in menu, "no tick")
        machine.fail(f"test -e {AUTOSTART}")
        machine.succeed(alice(f"ln -s /etc/hostname {AUTOSTART}"))
        press("Sync now")
        wait_for(lambda menu: "Start at login" not in menu, "a menu without the line")

    with subtest("the daemon stops and starts from the menu"):
        machine.succeed(alice("syncroh service stop"))
        shown = wait_for(lambda menu: "Start syncroh" in menu, "Start syncroh")
        assert shown.endswith(
            "(syncroh is not running)\n---\nStart syncroh\nQuit tray icon\n"
        ), shown
        press("Start syncroh")
        wait_for(lambda menu: "(All synced)" in menu, "the daemon again")

    with subtest("a service that is not installed gets installed"):
        machine.succeed(alice("syncroh service uninstall"))
        wait_for(lambda menu: "Start syncroh" in menu, "Start syncroh")
        press("Start syncroh")
        wait_for(lambda menu: "(All synced)" in menu, "the daemon again")
        assert "installed: yes" in machine.succeed(alice("syncroh service status"))

    with subtest("a failed start says why"):
        machine.succeed(alice("syncroh service uninstall"))
        machine.succeed(alice("mv ~/.config/syncroh/syncroh.toml ~/kept.toml"))
        wait_for(lambda menu: "Start syncroh" in menu, "Start syncroh")
        machine.fail("test -e /home/alice/notes")
        press("Start syncroh")
        machine.wait_until_succeeds("test -s /home/alice/notes")
        notes = machine.succeed("cat /home/alice/notes")
        assert notes.startswith("Could not start syncroh: The daemon cannot start with"), notes
        machine.succeed(alice("mv ~/kept.toml ~/.config/syncroh/syncroh.toml"))
        press("Start syncroh")
        wait_for(lambda menu: "(All synced)" in menu, "the daemon again")

    with subtest("a folder that needs the user is told once"):
        machine.succeed("rm /home/alice/notes; rm -r /home/alice/photos/.syncroh")
        # It scans, finds the marker gone, and fails for that reason.
        machine.fail(alice("syncroh sync"))
        shown = wait_for(lambda menu: "\n1 need you\n" in menu, "that something needs the user")
        assert "photos — paused · no marker" in shown, shown
        machine.succeed(alice("systemctl --user restart syncroh"))
        machine.sleep(5)
        wait_for(lambda menu: "\n1 need you\n" in menu, "the need after a restart")
        notes = machine.succeed("cat /home/alice/notes")
        assert notes.startswith("photos needs you: ") and notes.count("\n") == 1, notes

    with subtest("quitting the icon leaves the daemon running"):
        press("Quit tray icon")
        machine.wait_until_fails(alice("systemctl --user is-active tray"))
        assert "laptop" in machine.succeed(alice("syncroh status"))
        machine.fail(alice("systemctl --user is-failed tray"))

    with subtest("without a tray, a failure to open the web UI is a notification"):
        machine.succeed(alice("syncroh service stop"))
        machine.fail(alice("syncroh-tray --open"))
        notes = machine.succeed("cat /home/alice/notes")
        assert "Could not open syncroh: No syncroh daemon answers" in notes, notes
  '';
}
