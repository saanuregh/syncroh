# Two headless nodes enroll through cluster.toml and sync a folder both ways, with the NixOS
# firewall on and `openFirewall = false`. A third node checks what `openFirewall` opens.
#
# Fixed test identities (never use them outside this test):
# - recovery words: the BIP39 vector for 32 zero bytes ("abandon" x23, "art");
# - device seeds: 32 bytes of 0x11 (node1) and 0x22 (node2).
# The root fingerprint and EndpointIds below were derived from them with `syncroh init` and
# `syncroh device key`.
{ pkgs, module }:
let
  root = "sha384:d5eb1cf51c860721be1b92216a36b82426e9523d2916475e9da85ab149695468710cd09f36ce647f8beaf39d6c10bfdb";
  port = 4100;
  devices = {
    node1 = {
      seed = "11";
      fingerprint = "sha384:4a4fa381cbddf49dec751575e2f15e905c02f43db19c0c5857a7a0e9a2c183b13fa892b9c3316467e379d76f3ec8c472";
      endpoint = "fb12149ec7bcb88a44f43ed1fbfdc1a44d470980f4f604bd2e210f40cb852f59";
    };
    node2 = {
      seed = "22";
      fingerprint = "sha384:78b4ff163ca4b4b9e39d40202d1957e23b24e353c477f02c0a3d165f31261281ad9753fa591b94a56c121e0bb34298f8";
      endpoint = "7194b63ac24a4b6df294cd08b640b849e07c10aaa93f2c07c6e06df55c206cdf";
    };
  };
  words = pkgs.lib.concatStringsSep " " (pkgs.lib.replicate 23 "abandon" ++ [ "art" ]);

  syncrohNode =
    name: peer: viaCredential:
    { nodes, lib, ... }:
    {
      imports = [ module ];
      environment.etc."syncroh-test/device-key" = {
        text = "syncroh-device-seed 1\n${lib.strings.replicate 32 devices.${name}.seed}\n";
        mode = "0600";
        # Through a credential the key stays root's; read directly it must be the daemon's.
        user = if viaCredential then "root" else "syncroh";
        group = if viaCredential then "root" else "syncroh";
      };
      environment.systemPackages = [
        pkgs.socat
        pkgs.conntrack-tools
      ];
      networking.firewall.enable = true;
      services.syncroh = {
        enable = true;
        deviceName = name;
        clusterRoot = root;
        keyFile = "/etc/syncroh-test/device-key";
        keyFileViaCredential = viaCredential;
        folders.shared.path = "/srv/shared";
        network = {
          relays = "none";
          localDiscovery = true;
          inherit port;
          addresses.${devices.${peer}.endpoint} = [
            "${nodes.${peer}.networking.primaryIPAddress}:${toString port}"
          ];
        };
        openFirewall = false;
      };
    };
in
pkgs.testers.runNixOSTest {
  name = "syncroh-two-nodes";

  nodes = {
    node1 = syncrohNode "node1" "node2" false;
    node2 = syncrohNode "node2" "node1" true;
    opened =
      { ... }:
      {
        imports = [ module ];
        environment.systemPackages = [ pkgs.socat ];
        networking.firewall.enable = true;
        services.syncroh = {
          enable = true;
          clusterRoot = root;
          network = {
            relays = "none";
            inherit port;
          };
          openFirewall = true;
        };
      };
  };

  testScript =
    { nodes, ... }:
    let
      ip = name: nodes.${name}.networking.primaryIPAddress;
    in
    ''
      import shlex

      def cli(machine, args, check=True):
          command = "syncroh " + args
          return machine.succeed(command) if check else machine.fail(command)

      def write(machine, name, text):
          machine.succeed(
              "runuser -u syncroh -- sh -c " + shlex.quote(f"printf %s {shlex.quote(text)} > /srv/shared/{name}")
          )

      def expect_file(machine, name, text):
          check = f"test \"$(cat /srv/shared/{name})\" = {shlex.quote(text)}"
          machine.wait_until_succeeds(check, timeout=180)

      start_all()

      with subtest("daemons report ready with owner-only directories"):
          for machine in (node1, node2, opened):
              machine.wait_for_unit("syncroh.service", timeout=120)
              state = machine.succeed("systemctl show -P ActiveState,SubState,Type syncroh").split()
              assert state == ["active", "running", "notify"], state
              assert machine.succeed("stat -c '%a %U' /run/syncroh").strip() == "700 syncroh"
              assert machine.succeed("stat -c '%a %U' /var/lib/syncroh").strip() == "700 syncroh"
              assert machine.succeed("stat -c '%a %U' /run/syncroh/api.sock").strip() == "600 syncroh"
          for machine in (node1, node2):
              assert machine.succeed("stat -c '%a %U' /srv/shared").strip() == "750 syncroh"
              # Unenrolled, no folder runs yet, and only the daemon makes markers.
              machine.succeed("test ! -e /srv/shared/.syncroh")
              assert "/srv/shared" in machine.succeed("systemctl show -P RequiresMountsFor syncroh")
          print(node1.succeed("systemd-analyze security syncroh.service | tail -1"))

      with subtest("tmpfiles keeps an existing folder's owner and mode"):
          node1.succeed("chmod 770 /srv/shared", "systemd-tmpfiles --create")
          assert node1.succeed("stat -c '%a %U' /srv/shared").strip() == "770 syncroh"
          node1.succeed("chmod 750 /srv/shared")

      with subtest("config is managed and the CLI needs the service user"):
          node1.succeed("test ! -w /etc/syncroh/syncroh.toml")
          out = node1.fail("syncroh folder add other /srv/other 2>&1")
          assert "managed declaratively" in out, out
          # Root itself is refused by the daemon; the wrapper switches to the service user.
          node1.fail("${nodes.node1.services.syncroh.package}/bin/syncroh --system status")
          # The wrapper also works for the service user itself.
          node1.succeed("runuser -u syncroh -- syncroh status")

      with subtest("node2 reads its root-owned key through a systemd credential"):
          assert node2.succeed("stat -c '%a %U' /etc/syncroh-test/device-key").strip() == "600 root"
          assert "device-key" in node2.succeed("systemctl cat syncroh | grep LoadCredential")
          assert "/run/credentials/syncroh.service/device-key" in node2.succeed("cat /etc/syncroh/syncroh.toml")

      with subtest("a key created in the state directory without keyFile"):
          assert opened.succeed("stat -c '%a %U' /var/lib/syncroh/device.key").strip() == "600 syncroh"

      with subtest("node1 creates the cluster"):
          node1.succeed("systemctl stop syncroh")
          node1.succeed(
              "printf '%s\\n' '${words}' > /run/syncroh-words",
              "chown syncroh:syncroh /run/syncroh-words",
              "chmod 600 /run/syncroh-words",
          )
          out = cli(node1, "init --words-file /run/syncroh-words")
          assert "root ${root}" in out, out
          node1.succeed("rm /run/syncroh-words", "systemctl start syncroh")
          node1.wait_for_unit("syncroh.service", timeout=120)

      with subtest("node2 enrolls through cluster.toml"):
          entry = cli(node2, "device key")
          assert '${devices.node2.fingerprint}' in entry, entry
          assert '${devices.node2.endpoint}' in entry, entry
          node1.succeed("install -d -m 700 -o syncroh -g syncroh /tmp/spec")
          cli(node1, "cluster export /tmp/spec")
          node1.succeed(
              "cat >> /tmp/spec/cluster.toml <<'EOF'\n"
              + entry
              + "\n[[folder]]\nid = \"shared\"\ndevices = [\"node1\", \"node2\"]\nEOF"
          )
          print(cli(node1, "cluster diff /tmp/spec"))
          print(cli(node1, "cluster apply /tmp/spec"))

      with subtest("enrollment and first sync through both firewalls"):
          # node2 is unenrolled and dials node1's configured address itself, so each side's
          # outbound packets open its own stateful firewall; no port is open.
          write(node1, "from-node1.txt", "hello from node1")
          expect_file(node2, "from-node1.txt", "hello from node1")
          for machine in (node1, node2):
              assert machine.succeed("stat -c '%a %U' /srv/shared/.syncroh").strip() == "700 syncroh"
              machine.succeed("test -s /srv/shared/.syncroh/identity")

      with subtest("after a restart both sides dial and punch through on their own"):
          for machine in (node1, node2):
              machine.succeed("systemctl stop syncroh", "conntrack -F")
          for machine in (node1, node2):
              machine.succeed("systemctl start syncroh")
          write(node2, "from-node2.txt", "hello from node2")
          expect_file(node1, "from-node2.txt", "hello from node2")
          write(node1, "again.txt", "and back")
          expect_file(node2, "again.txt", "and back")
          print(cli(node2, "status"))

      with subtest("a folder with saved state refuses a directory it is not bound to"):
          # An empty directory with a bare marker, as an unmounted disk's mount point could
          # have: restoring the saved index there would delete every file on node1.
          node2.succeed(
              "systemctl stop syncroh",
              "mv /srv/shared /srv/shared.real",
              "install -d -m 750 -o syncroh -g syncroh /srv/shared /srv/shared/.syncroh",
              "systemctl start syncroh",
          )
          node2.wait_for_unit("syncroh.service", timeout=120)
          node2.wait_until_succeeds("syncroh status | grep -q 'identity does not name this folder'", timeout=60)
          node1.sleep(5)
          for name in ("from-node1.txt", "from-node2.txt", "again.txt"):
              node1.succeed(f"test -s /srv/shared/{name}")
          node2.succeed(
              "systemctl stop syncroh",
              "rm -r /srv/shared",
              "mv /srv/shared.real /srv/shared",
              "systemctl start syncroh",
          )
          node2.wait_for_unit("syncroh.service", timeout=120)
          write(node1, "bound.txt", "bound again")
          expect_file(node2, "bound.txt", "bound again")

      with subtest("closed firewall drops UDP to mDNS and the sync port"):
          # Both daemons stop and node1 forgets the session's conntrack state, so only new,
          # unsolicited datagrams arrive.
          node2.succeed("systemctl stop syncroh")
          node1.succeed("systemctl stop syncroh", "conntrack -F")
          for udp_port in (5353, ${toString port}):
              node1.succeed(f"systemd-run --unit=probe-{udp_port} socat -u UDP4-RECV:{udp_port} OPEN:/tmp/probe-{udp_port},creat,append")
              node1.wait_until_succeeds(f"ss -uln | grep -q ':{udp_port} '")
          for _ in range(5):
              for udp_port in (5353, ${toString port}):
                  node2.succeed(f"echo probe | socat -u - UDP4-SENDTO:${ip "node1"}:{udp_port}")
          node1.sleep(2)
          for udp_port in (5353, ${toString port}):
              node1.succeed(f"systemctl is-active probe-{udp_port}")
              node1.succeed(f"test ! -s /tmp/probe-{udp_port}")

      with subtest("openFirewall opens mDNS and the sync port"):
          opened.succeed("systemctl stop syncroh")
          for udp_port in (5353, ${toString port}):
              opened.succeed(f"systemd-run --unit=probe-{udp_port} socat -u UDP4-RECV:{udp_port} OPEN:/tmp/probe-{udp_port},creat,append")
              opened.wait_until_succeeds(f"ss -uln | grep -q ':{udp_port} '")
              for _ in range(30):
                  node2.succeed(f"echo probe | socat -u - UDP4-SENDTO:${ip "opened"}:{udp_port}")
                  if opened.execute(f"grep -q probe /tmp/probe-{udp_port}")[0] == 0:
                      break
                  opened.sleep(1)
              opened.succeed(f"grep -q probe /tmp/probe-{udp_port}")
    '';
}
