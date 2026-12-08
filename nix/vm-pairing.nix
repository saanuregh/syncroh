# Pairing with relays off: node1 (NixOS module) creates the cluster and invites node2; node2 runs
# the plain binary with a writable config and no cluster, joins with the link, enrolls, and a
# file syncs both ways. The link carries the addresses of node1's temporary invite endpoint,
# which binds a random UDP port, so node1's firewall opens the ephemeral port range besides the
# sync port. The fixed test identities are in test-identities.nix.
{
  pkgs,
  module,
  package,
}:
let
  inherit (import ./test-identities.nix { inherit (pkgs) lib; }) root words devices;
  port = 4100;
  # node2's own paths; the wrapper passes them to every command.
  joinDir = "/var/lib/syncroh-join";
  joinSocket = "/run/syncroh-join/api.sock";
  joinArgs = "--config ${joinDir}/syncroh.toml --state-dir ${joinDir}/state --socket ${joinSocket}";
in
pkgs.testers.runNixOSTest {
  name = "syncroh-pairing";

  nodes = {
    node1 =
      { lib, ... }:
      {
        imports = [ module ];
        environment.etc."syncroh-test/device-key" = {
          text = "syncroh-device-seed 1\n${lib.strings.replicate 32 devices.node1.seed}\n";
          mode = "0600";
          user = "syncroh";
          group = "syncroh";
        };
        networking.firewall = {
          enable = true;
          # The invite's temporary endpoint takes a free port from the kernel's ephemeral
          # range (net.ipv4.ip_local_port_range); with relays on, hole punching reaches it.
          allowedUDPPortRanges = [
            {
              from = 32768;
              to = 60999;
            }
          ];
        };
        services.syncroh = {
          enable = true;
          deviceName = "node1";
          clusterRoot = root;
          keyFile = "/etc/syncroh-test/device-key";
          keyFileViaCredential = false;
          folders.shared.path = "/srv/shared";
          network = {
            relays = "none";
            localDiscovery = false;
            inherit port;
          };
          openFirewall = true;
        };
      };

    node2 =
      { lib, ... }:
      {
        environment.etc."syncroh-test/device-key" = {
          text = "syncroh-device-seed 1\n${lib.strings.replicate 32 devices.node2.seed}\n";
          mode = "0600";
        };
        environment.etc."syncroh-test/syncroh.toml".text = ''
          [device]
          name = "node2"
          key_file = "/etc/syncroh-test/device-key"

          [network]
          relays = "none"
          local_discovery = false
          port = ${toString port}
        '';
        environment.systemPackages = [
          (pkgs.writeShellScriptBin "syncroh" ''exec ${package}/bin/syncroh ${joinArgs} "$@"'')
        ];
        networking.firewall.enable = true;
        systemd.services.syncroh-join = {
          wantedBy = [ "multi-user.target" ];
          wants = [ "network-online.target" ];
          after = [ "network-online.target" ];
          # A writable copy: joining writes the cluster root and the inviter's address.
          preStart = ''
            install -d -m 700 ${joinDir} /srv/shared
            [ -e ${joinDir}/syncroh.toml ] || install -m 600 /etc/syncroh-test/syncroh.toml ${joinDir}/syncroh.toml
          '';
          serviceConfig = {
            Type = "notify";
            ExecStart = "${package}/bin/syncroh ${joinArgs} run";
            RuntimeDirectory = "syncroh-join";
            RuntimeDirectoryMode = "0700";
          };
        };
      };
  };

  testScript = ''
    import shlex

    def expect_file(machine, name, text):
        check = f"test \"$(cat /srv/shared/{name})\" = {shlex.quote(text)}"
        machine.wait_until_succeeds(check, timeout=180)

    start_all()
    node1.wait_for_unit("syncroh.service", timeout=120)
    node2.wait_for_unit("syncroh-join.service", timeout=120)

    with subtest("node2 runs in no cluster"):
        out = node2.succeed("syncroh status")
        assert "not in a cluster" in out, out

    with subtest("node1 creates the cluster"):
        node1.succeed("systemctl stop syncroh")
        node1.succeed(
            "printf '%s\\n' '${words}' > /run/syncroh-words",
            "chown syncroh:syncroh /run/syncroh-words",
            "chmod 600 /run/syncroh-words",
        )
        out = node1.succeed("syncroh init --words-file /run/syncroh-words")
        assert "root ${root}" in out, out
        node1.succeed("rm /run/syncroh-words", "systemctl start syncroh")
        node1.wait_for_unit("syncroh.service", timeout=120)

    with subtest("node1 invites node2, which joins with the link"):
        invite = node1.succeed("syncroh device invite node2 --folder shared")
        print(invite)
        link = next(line for line in invite.splitlines() if line.startswith("link:")).split()[1]
        rows = [line for line in invite.splitlines() if line.startswith(("words:", "       "))]
        typed = " ".join(" ".join(rows).replace("words:", "").split())
        assert len(typed.split()) == 12, rows
        joined = node2.succeed(f"syncroh device join {shlex.quote(link)}")
        assert "joined the cluster with root ${root}" in joined, joined
        assert "${root}" in node2.succeed("cat ${joinDir}/syncroh.toml")
        node2.succeed("syncroh folder add shared /srv/shared")
        node2.wait_until_succeeds(
            "syncroh status | grep -q 'peers: node1'", timeout=180
        )
        assert "node2" in node1.succeed("syncroh device list")

    with subtest("a file syncs both ways"):
        node1.succeed(
            "runuser -u syncroh -- sh -c 'printf %s hello-from-node1 > /srv/shared/from-node1.txt'"
        )
        expect_file(node2, "from-node1.txt", "hello-from-node1")
        node2.succeed("printf %s hello-from-node2 > /srv/shared/from-node2.txt")
        expect_file(node1, "from-node2.txt", "hello-from-node2")

    with subtest("no invite secret reaches the logs"):
        secret = link.split("s=")[1].split("&")[0]
        for machine, unit in ((node1, "syncroh"), (node2, "syncroh-join")):
            logs = machine.succeed(f"journalctl -u {unit} --no-pager -o cat")
            for needle in (link, secret, secret.upper(), typed):
                assert needle not in logs, f"{unit} logged {needle!r}"
        print(node1.succeed("journalctl -u syncroh --no-pager -o cat | grep -iE 'invite|join|enroll' || true"))
        print(node2.succeed("journalctl -u syncroh-join --no-pager -o cat | grep -iE 'invite|join|enroll' || true"))
  '';
}
