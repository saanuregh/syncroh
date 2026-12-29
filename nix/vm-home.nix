# The Home Manager module on a NixOS machine: alice's user daemon starts at boot through
# lingering, and `syncroh status` as alice reaches it over `$XDG_RUNTIME_DIR/syncroh/api.sock`.
# The VM has no keychain, so the key lives in alice's state directory. The tray icon starts and
# stops with a graphical session, which a target stands in for.
{
  pkgs,
  homeManager,
  module,
}:
let
  inherit (import ./test-identities.nix { inherit (pkgs) lib; }) root;
  # Stays, as a browser does that was not running yet.
  browser = pkgs.writeShellScriptBin "fake-browser" ''
    echo "$1" >>"$HOME/opened"
    exec sleep infinity
  '';
in
pkgs.testers.runNixOSTest {
  name = "syncroh-home";

  nodes.machine = {
    imports = [ homeManager ];
    users.users.alice = {
      isNormalUser = true;
      linger = true;
    };
    environment.systemPackages = [
      browser
      (import ./tray-host.nix { inherit pkgs; })
    ];
    # The user manager takes this from a real session.
    systemd.user.settings.Manager.DefaultEnvironment =
      "PATH=/run/current-system/sw/bin BROWSER=fake-browser";
    systemd.user.targets.fake-session = {
      bindsTo = [ "graphical-session.target" ];
      before = [ "graphical-session.target" ];
    };
    home-manager.users.alice = {
      imports = [ module ];
      home.stateVersion = "26.11";
      services.syncroh = {
        enable = true;
        deviceName = "laptop";
        clusterRoot = root;
        keyBackend = "file";
        tray.enable = true;
        network = {
          relays = "none";
          localDiscovery = false;
        };
      };
    };
  };

  testScript = ''
    def alice(command: str) -> str:
        runtime = "XDG_RUNTIME_DIR=/run/user/1000"
        bus = "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus"
        return f"su - alice -c 'export {runtime} {bus}; {command}'"


    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("syncroh.service", "alice")
    out = machine.succeed(alice("syncroh status"))
    print(out)
    assert "laptop" in out, out
    machine.succeed("su - alice -c 'test -s ~/.local/share/syncroh/device.key'")

    with subtest("the tray icon runs with the graphical session"):
        machine.fail(alice("systemctl --user is-active syncroh-tray"))
        machine.succeed(
            alice("systemd-run --user --unit=panel tray-host watcher"),
            alice("systemctl --user start fake-session.target"),
        )
        machine.wait_for_unit("syncroh-tray.service", "alice")
        shown = machine.wait_until_succeeds(alice("tray-host show"), timeout=60)
        print(shown)
        assert "Open syncroh" in shown, shown
        # The Home Manager unit starts it, so it must not offer to do that itself.
        assert "Start at login" not in shown, shown

    with subtest("it finds syncroh and xdg-open, and what they opened survives its restart"):
        machine.succeed(alice('tray-host press "Open syncroh"'))
        machine.wait_until_succeeds("grep ui-login.html /home/alice/opened", timeout=60)
        browser = machine.succeed("pgrep -u alice -x sleep").strip()
        assert "syncroh-tray.service" in machine.succeed(f"cat /proc/{browser}/cgroup")
        machine.succeed(alice("systemctl --user restart syncroh-tray"))
        machine.wait_until_succeeds(alice("tray-host show"), timeout=60)
        machine.succeed(f"kill -0 {browser}")

    with subtest("it ends with the session, and the daemon stays"):
        machine.succeed(alice("systemctl --user stop graphical-session.target"))
        machine.wait_until_fails(alice("systemctl --user is-active syncroh-tray"), timeout=60)
        machine.succeed(alice("syncroh status"))
  '';
}
