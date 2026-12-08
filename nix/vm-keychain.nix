# The OS keychain backend with gnome-keyring's Secret Service. Normal users run the daemon in
# a session D-Bus (`dbus-run-session`) with the login keyring unlocked from stdin.
# - alice: `key_backend` unset (`auto`) puts a new key in the keychain and none in the state
#   directory; restarts, and `device key` without the daemon, find the same key; without the
#   keychain the daemon refuses to start instead of making a new key.
# - bob: a key made with `key_backend = "file"` moves with `device key store-in-keychain` once
#   the config says `auto`, keeps its fingerprint, and the state directory's key file goes.
{ pkgs, module }:
let
  inherit (import ./test-identities.nix { inherit (pkgs) lib; }) root;

  # Runs its arguments in a new session D-Bus once gnome-keyring serves the Secret Service
  # there, with the login keyring unlocked (created at first use with this password).
  inSession = pkgs.writeShellScript "in-keychain-session" ''
    exec ${pkgs.dbus}/bin/dbus-run-session -- ${pkgs.bash}/bin/bash -euo pipefail -c '
      printf %s test-password | ${pkgs.gnome-keyring}/bin/gnome-keyring-daemon \
        --foreground --unlock --components=secrets >/dev/null &
      keyring=$!
      for _ in $(seq 300); do
        ${pkgs.dbus}/bin/dbus-send --session --print-reply --dest=org.freedesktop.DBus \
          /org/freedesktop/DBus org.freedesktop.DBus.NameHasOwner string:org.freedesktop.secrets \
          | grep -q "boolean true" && break
        sleep 0.1
      done
      status=0
      "$@" || status=$?
      kill "$keyring"
      wait "$keyring" || true
      exit "$status"' in-keychain-session "$@"
  '';

  # Starts the daemon, waits for its API, runs the shell command $1, and stops the daemon.
  withDaemon = pkgs.writeShellScript "with-syncroh-daemon" ''
    set -euo pipefail
    syncroh run 2>>"$HOME/daemon.log" &
    daemon=$!
    for _ in $(seq 300); do
      syncroh status >/dev/null 2>&1 && break
      kill -0 "$daemon"
      sleep 0.2
    done
    status=0
    ${pkgs.bash}/bin/bash -euo pipefail -c "$1" || status=$?
    kill "$daemon"
    wait "$daemon" || true
    exit "$status"
  '';
in
pkgs.testers.runNixOSTest {
  name = "syncroh-keychain";

  nodes.machine =
    { config, ... }:
    {
      imports = [ module ];
      users.users = {
        alice.isNormalUser = true;
        bob.isNormalUser = true;
      };
      environment.systemPackages = [
        config.services.syncroh.package
        pkgs.gnome-keyring
      ];
    };

  testScript = ''
    import shlex

    def config(user, name, extra=""):
        text = (
            f'[device]\nname = "{name}"\n{extra}\n'
            '[cluster]\nroot = "${root}"\n\n'
            '[network]\nrelays = "none"\nlocal_discovery = false\n'
        )
        machine.succeed(
            f"su - {user} -c 'mkdir -p ~/.config/syncroh && cat > ~/.config/syncroh/syncroh.toml'"
            f" <<'EOF'\n{text}EOF"
        )

    def as_user(user, command, check=True):
        run = machine.succeed if check else machine.fail
        return run(f"su - {user} -c {shlex.quote(command)}")

    def with_daemon(user, command):
        return as_user(user, f"${inSession} ${withDaemon} {shlex.quote(command)}")

    def read(user, name):
        return as_user(user, f"cat ~/{name}")

    state_key = "~/.local/share/syncroh/device.key"

    machine.wait_for_unit("multi-user.target")

    with subtest("auto puts a new key in the keychain"):
        config("alice", "laptop")
        with_daemon("alice", "syncroh status > ~/run1.status; syncroh device key > ~/run1.key")
        out = read("alice", "run1.status")
        assert "(key: OS keychain)" in out, out
        as_user("alice", f"test -d ~/.local/share/syncroh && test ! -e {state_key}")
        first = read("alice", "run1.key")
        assert "fingerprint = \"sha384:" in first, first

    with subtest("a restart keeps the fingerprint"):
        with_daemon("alice", "syncroh status > ~/run2.status; syncroh device key > ~/run2.key")
        assert "(key: OS keychain)" in read("alice", "run2.status")
        assert read("alice", "run2.key") == first
        as_user("alice", f"test ! -e {state_key}")

    with subtest("device key without the daemon reads the keychain"):
        as_user("alice", "${inSession} syncroh device key > ~/run3.key")
        assert read("alice", "run3.key") == first

    with subtest("without the keychain the daemon refuses to start"):
        out = as_user(
            "alice",
            "DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent timeout 60 syncroh run 2>&1",
            check=False,
        )
        assert "the OS keychain is not available" in out, out
        as_user("alice", f"test ! -e {state_key}")

    with subtest("a file key moves with store-in-keychain"):
        config("bob", "desk", 'key_backend = "file"')
        with_daemon(
            "bob",
            "syncroh status > ~/file.status; syncroh device key > ~/file.key;"
            " ! syncroh device key store-in-keychain 2> ~/refused.err",
        )
        assert "(key: file in the state directory)" in read("bob", "file.status")
        assert 'key_backend = "file"' in read("bob", "refused.err")
        as_user("bob", f"test -s {state_key}")
        before = read("bob", "file.key")

        config("bob", "desk")
        with_daemon(
            "bob",
            "syncroh status > ~/auto.status; syncroh device key store-in-keychain > ~/moved;"
            " syncroh status > ~/moved.status; syncroh device key > ~/moved.key",
        )
        assert "(key: file in the state directory)" in read("bob", "auto.status")
        moved = read("bob", "moved")
        assert "now in the OS keychain" in moved, moved
        assert "(key: OS keychain)" in read("bob", "moved.status")
        assert read("bob", "moved.key") == before
        as_user("bob", f"test ! -e {state_key}")

        with_daemon("bob", "syncroh status > ~/restart.status; syncroh device key > ~/restart.key")
        assert "(key: OS keychain)" in read("bob", "restart.status")
        assert read("bob", "restart.key") == before
  '';
}
