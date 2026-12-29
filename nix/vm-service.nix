# `syncroh service` against the real systemd: alice, who lingers, runs a copy of the binary from
# her home directory, because `install` refuses one in the Nix store. The daemon answers after
# `install`, after a reboot and after `stop` and `start`; a unit made by someone else is left
# alone; `uninstall` keeps the state; paths full of quoting traps reach the daemon unchanged.
{ pkgs, package }:
let
  inherit (import ./test-identities.nix { inherit (pkgs) lib; }) root;
  config = pkgs.writeText "syncroh.toml" ''
    [device]
    name = "laptop"
    key_backend = "file"

    [cluster]
    root = "${root}"

    [network]
    relays = "none"
    local_discovery = false
  '';
  foreignUnit = pkgs.writeText "syncroh.service" ''
    [Service]
    ExecStart=${pkgs.coreutils}/bin/sleep infinity
  '';
in
pkgs.testers.runNixOSTest {
  name = "syncroh-service";

  nodes.machine.users.users.alice = {
    isNormalUser = true;
    linger = true;
  };

  testScript = ''
    import shlex

    UNIT = "/home/alice/.config/systemd/user/syncroh.service"
    KEY = "/home/alice/.local/share/syncroh/device.key"


    def alice(command: str) -> str:
        command = f'export XDG_RUNTIME_DIR="/run/user/$(id -u)"; {command}'
        return f"su - alice -c {shlex.quote(command)}"


    def syncroh(arguments: str) -> str:
        out = machine.succeed(alice(f"~/.local/bin/syncroh {arguments} 2>&1"))
        print(out)
        return out


    def refused(command: str, reason: str) -> None:
        out = machine.fail(alice(f"{command} 2>&1"))
        assert reason in out, out


    # Started at boot because alice lingers; `wait_for_unit` cannot ask it anything before.
    machine.wait_for_unit("user@1000.service")
    machine.succeed(
        alice("install -D -m 755 ${package}/bin/syncroh ~/.local/bin/syncroh"),
        alice("install -D -m 600 ${config} ~/.config/syncroh/syncroh.toml"),
    )

    with subtest("a program in the Nix store is refused"):
        refused("${package}/bin/syncroh service install", "Home Manager module")
        machine.fail(f"test -e {UNIT}")

    with subtest("install starts the daemon"):
        assert "installed: no" in syncroh("service status")
        syncroh("service install")
        assert "laptop" in syncroh("status")
        out = syncroh("service status")
        assert UNIT in out and "running: yes" in out, out
        # systemd reports what it cannot parse as warnings, not as a failure.
        out = machine.succeed(alice(f"systemd-analyze --user verify {UNIT} 2>&1"))
        assert "syncroh.service" not in out, out

    with subtest("reload reaches the daemon"):
        machine.succeed(alice("systemctl --user reload syncroh.service"))
        machine.wait_until_succeeds("journalctl -b _COMM=syncroh | grep 'reloaded syncroh.toml'")
        assert "running: yes" in syncroh("service status")

    with subtest("the daemon runs again after a reboot"):
        machine.shutdown()
        machine.start()
        machine.wait_for_unit("user@1000.service")
        machine.wait_for_unit("syncroh.service", "alice")
        assert "laptop" in syncroh("status")

    with subtest("stop, start, and install over the running daemon"):
        syncroh("service stop")
        assert "running: no (inactive)" in syncroh("service status")
        refused("~/.local/bin/syncroh status", "syncroh run")
        syncroh("service start")
        before = syncroh("service status")
        syncroh("service install")
        after = syncroh("service status")
        assert "running: yes" in after and before != after, after

    with subtest("uninstall keeps the state"):
        syncroh("service uninstall")
        machine.fail(f"test -e {UNIT}")
        machine.succeed(f"test -s {KEY}")
        out = syncroh("service status")
        assert "installed: no" in out and "running: no" in out, out
        out = machine.succeed(alice("ls -R ~/.config/systemd/user"))
        assert "syncroh" not in out, out

    with subtest("a deleted unit file does not hide the daemon that still runs"):
        for reload in ["true", "systemctl --user daemon-reload"]:
            syncroh("service install")
            pid = machine.succeed(alice("systemctl --user show --property=MainPID --value syncroh")).strip()
            machine.succeed(f"rm {UNIT}", alice(reload))
            out = syncroh("service status")
            assert "installed: yes" in out and f"pid {pid}" in out, out
            syncroh("service uninstall")
            machine.fail(f"kill -0 {pid}")
            assert "installed: no" in syncroh("service status")

    with subtest("paths are quoted for systemd"):
        # The program's own path may not hold quotes or backslashes; any other path may.
        machine.succeed(
            alice(
                """
                mkdir -p "$HOME/50% \\$HOME %h" "$HOME/a \\"b\\" 'c' \\\\n \\''${HOME} %h ü;"
                cp ~/.local/bin/syncroh "$HOME/50% \\$HOME %h/syncroh"
                cd "$HOME/a \\"b\\" 'c' \\\\n \\''${HOME} %h ü;"
                cp ~/.config/syncroh/syncroh.toml .
                "$HOME/50% \\$HOME %h/syncroh" --config syncroh.toml --state-dir state service install
                test -s state/device.key
                pid=$(systemctl --user show --property=MainPID --value syncroh.service)
                printf '%s\\0' "$HOME/50% \\$HOME %h/syncroh" run \\
                  --config "$PWD/syncroh.toml" --state-dir "$PWD/state" >expected
                cmp expected "/proc/$pid/cmdline"
                """
            )
        )
        syncroh("service uninstall")

    with subtest("a unit made by someone else is left alone"):
        machine.succeed(alice(f"ln -s ${foreignUnit} {UNIT}"))
        for verb in ["install", "uninstall"]:
            refused(f"~/.local/bin/syncroh service {verb}", f"Home Manager or NixOS (services.syncroh) in {UNIT}")
        machine.succeed(f"test -L {UNIT} && rm {UNIT}")
        machine.succeed("install -D -m 644 ${foreignUnit} /run/systemd/user/syncroh.service")
        refused("~/.local/bin/syncroh service install", "/run/systemd/user/syncroh.service")
        assert "/run/systemd/user/syncroh.service" in syncroh("service status")
        machine.fail(f"test -e {UNIT}")
  '';
}
