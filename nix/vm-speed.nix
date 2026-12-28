# Multi-peer fetch on three NixOS VMs: node1 and node2 hold a file and each sends at most 40
# Mbit/s; node3 fetches it once from node1 alone and once from both. Two holders must take well
# under the time of one. Then node2 and node3, both without a new file, fetch it from node1 at the
# same time: they share its pieces, so node1 must send far less than two copies. Then each holder
# sends at most 0.8 Mbit/s, so each of its block streams carries a 1 MiB frame in about 40 s,
# longer than the 30 s a stream may stay silent: the fetch must still finish. The fixed test
# identities are in test-identities.nix; node3's identity is made at runtime, since only node3
# dials and the others learn it on enrollment.
{ pkgs, module }:
let
  inherit (import ./test-identities.nix { inherit (pkgs) lib; }) root words devices;
  port = 4100;
  mib = 120;

  node =
    name: peers:
    { nodes, lib, ... }:
    {
      imports = [ module ];
      virtualisation = {
        diskSize = 2048;
        memorySize = 1536;
      };
      environment.etc = lib.optionalAttrs (devices ? ${name}) {
        "syncroh-test/device-key" = {
          text = "syncroh-device-seed 1\n${lib.strings.replicate 32 devices.${name}.seed}\n";
          mode = "0600";
          user = "syncroh";
          group = "syncroh";
        };
      };
      environment.systemPackages = [ pkgs.iproute2 ];
      networking.firewall.enable = true;
      services.syncroh = {
        enable = true;
        deviceName = name;
        clusterRoot = root;
        keyFile = lib.mkIf (devices ? ${name}) "/etc/syncroh-test/device-key";
        keyFileViaCredential = false;
        folders.shared.path = "/srv/shared";
        # Only node3 knows the others' addresses, so their firewalls must accept its dials.
        openFirewall = true;
        network = {
          relays = "none";
          localDiscovery = false;
          inherit port;
          addresses = lib.listToAttrs (
            map (peer: {
              name = devices.${peer}.endpoint;
              value = [ "${nodes.${peer}.networking.primaryIPAddress}:${toString port}" ];
            }) peers
          );
        };
      };
    };
in
pkgs.testers.runNixOSTest {
  name = "syncroh-speed";

  nodes = {
    node1 = node "node1" [ "node2" ];
    node2 = node "node2" [ "node1" ];
    node3 = node "node3" [
      "node1"
      "node2"
    ];
  };

  testScript = ''
    import shlex
    import time

    def cli(machine, args):
        return machine.succeed("syncroh " + args + " 2>&1")

    def as_syncroh(machine, command):
        machine.succeed("runuser -u syncroh -- sh -c " + shlex.quote(command))

    def big_file(machine, name, size=${toString mib}):
        as_syncroh(machine, f"head -c {size}M /dev/urandom > /srv/shared/.{name}.tmp && mv /srv/shared/.{name}.tmp /srv/shared/{name}")

    def cap(rate):
        for machine in (node1, node2):
            machine.succeed(f"tc qdisc replace dev eth1 root tbf rate {rate} burst 64kb latency 400ms")

    def wait_same(source, target, name, timeout):
        want = source.succeed(f"sha256sum /srv/shared/{name}").split()[0]
        target.wait_until_succeeds(f"sha256sum /srv/shared/{name} | grep -q {want}", timeout=timeout)

    def sent(machine):
        return int(machine.succeed("cat /sys/class/net/eth1/statistics/tx_bytes"))

    def timed_fetch(name):
        node3.succeed("systemctl start syncroh")
        started = time.monotonic()
        wait_same(node1, node3, name, timeout=600)
        return time.monotonic() - started

    start_all()
    for machine in (node1, node2, node3):
        machine.wait_for_unit("syncroh.service", timeout=120)

    with subtest("node1 creates the cluster; node2 and node3 enroll"):
        node1.succeed("systemctl stop syncroh")
        node1.succeed(
            "printf '%s\\n' '${words}' > /run/syncroh-words",
            "chown syncroh:syncroh /run/syncroh-words",
            "chmod 600 /run/syncroh-words",
        )
        cli(node1, "init --words-file /run/syncroh-words")
        node1.succeed("rm /run/syncroh-words", "systemctl start syncroh")
        node1.wait_for_unit("syncroh.service", timeout=120)
        entries = cli(node2, "device key") + "\n" + cli(node3, "device key")
        node1.succeed("install -d -m 700 -o syncroh -g syncroh /tmp/spec")
        cli(node1, "cluster export /tmp/spec")
        node1.succeed("cat >> /tmp/spec/cluster.toml <<'EOF'\n" + entries + "\nEOF")
        cli(node1, "cluster apply /tmp/spec")
        for machine in (node2, node3):
            machine.wait_until_succeeds("! syncroh status | grep -q 'waiting for enrollment'", timeout=120)
        cli(node1, "folder share shared node2")
        cli(node1, "folder share shared node3")
        as_syncroh(node1, "echo hello > /srv/shared/hello.txt")
        for machine in (node2, node3):
            wait_same(node1, machine, "hello.txt", timeout=180)

    cap("40mbit")

    with subtest("one holder"):
        node2.succeed("systemctl stop syncroh")
        node3.succeed("systemctl stop syncroh")
        big_file(node1, "one.bin")
        node1.sleep(5)
        one = timed_fetch("one.bin")

    with subtest("two holders"):
        node3.succeed("systemctl stop syncroh")
        node2.succeed("systemctl start syncroh")
        big_file(node1, "two.bin")
        for name in ("one.bin", "two.bin"):
            wait_same(node1, node2, name, timeout=600)
        two = timed_fetch("two.bin")

    print(f"bench vm_speed one_holder={one:.1f}s two_holders={two:.1f}s ratio={two / one:.2f}")
    assert two < 0.8 * one, f"two holders took {two:.1f}s, one took {one:.1f}s"

    with subtest("two receivers share what one holder sends"):
        for machine in (node2, node3):
            machine.succeed("systemctl stop syncroh")
        big_file(node1, "shared.bin")
        node1.sleep(5)
        before = sent(node1)
        started = time.monotonic()
        for machine in (node2, node3):
            machine.succeed("systemctl start --no-block syncroh")
        for machine in (node2, node3):
            wait_same(node1, machine, "shared.bin", timeout=600)
        took = time.monotonic() - started
        copies = (sent(node1) - before) / (${toString mib} * 1024 * 1024)

    print(f"bench vm_speed two_receivers={took:.1f}s copies_sent={copies:.2f}")
    assert copies < 1.6, f"the holder sent {copies:.2f} copies to two receivers"

    with subtest("slow links: a block stream may take longer than 30 s per frame"):
        node3.succeed("systemctl stop syncroh")
        big_file(node1, "slow.bin", 16)
        wait_same(node1, node2, "slow.bin", timeout=300)
        cap("800kbit")
        slow = timed_fetch("slow.bin")
        print(f"bench vm_speed slow_links={slow:.1f}s")
  '';
}
