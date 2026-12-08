# The two-machine trial on two NixOS VMs: a poor, lossy link; edits on both sides of a cut
# link; a VM paused mid-transfer, as a laptop sleeps; a power cut mid-transfer; a mass delete
# held by the delete guard, rejected locally and then on the receiving side; a root rotation
# with both nodes still pinned to the old root; and a send-only node that overrides. The fixed
# test identities are in test-identities.nix.
{ pkgs, module }:
let
  inherit (import ./test-identities.nix { inherit (pkgs) lib; }) root words devices;
  port = 4100;

  node =
    name: peer:
    { nodes, lib, ... }:
    {
      imports = [ module ];
      virtualisation = {
        diskSize = 3072;
        memorySize = 1536;
      };
      environment.etc."syncroh-test/device-key" = {
        text = "syncroh-device-seed 1\n${lib.strings.replicate 32 devices.${name}.seed}\n";
        mode = "0600";
        user = "syncroh";
        group = "syncroh";
      };
      environment.systemPackages = [ pkgs.iproute2 ];
      networking.firewall.enable = true;
      services.syncroh = {
        enable = true;
        deviceName = name;
        clusterRoot = root;
        keyFile = "/etc/syncroh-test/device-key";
        keyFileViaCredential = false;
        folders.shared.path = "/srv/shared";
        network = {
          relays = "none";
          localDiscovery = false;
          inherit port;
          addresses.${devices.${peer}.endpoint} = [
            "${nodes.${peer}.networking.primaryIPAddress}:${toString port}"
          ];
        };
      };
    };
in
pkgs.testers.runNixOSTest {
  name = "syncroh-trial";

  nodes = {
    node1 = node "node1" "node2";
    node2 = node "node2" "node1";
  };

  testScript = ''
    import hashlib
    import shlex

    def cli(machine, args):
        return machine.succeed("syncroh " + args + " 2>&1")

    def as_syncroh(machine, command):
        machine.succeed("runuser -u syncroh -- sh -c " + shlex.quote(command))

    def write(machine, name, text):
        as_syncroh(machine, f"printf %s {shlex.quote(text)} > /srv/shared/{name}")

    def expect_file(machine, name, text, timeout=180):
        machine.wait_until_succeeds(f"test \"$(cat /srv/shared/{name})\" = {shlex.quote(text)}", timeout=timeout)

    def sha(machine, name):
        return machine.succeed(f"sha256sum /srv/shared/{name}").split()[0]

    def expect_same(name, timeout=300):
        want = sha(node1, name)
        node2.wait_until_succeeds(f"sha256sum /srv/shared/{name} | grep -q {want}", timeout=timeout)

    def big_file(machine, name, mib):
        as_syncroh(machine, f"head -c {mib}M /dev/urandom > /srv/shared/.{name}.tmp && mv /srv/shared/.{name}.tmp /srv/shared/{name}")

    def wait_mid_transfer(machine, mib):
        machine.wait_until_succeeds(f"find /srv/shared/.syncroh/tmp -name 'part-*' -size +{mib}M | grep -q .", timeout=120)

    def shape(machine, rule):
        machine.succeed(f"tc qdisc replace dev eth1 root {rule}")

    def unshape(machine):
        machine.succeed("tc qdisc del dev eth1 root || true")

    def folder_state(machine):
        return cli(machine, "folder list")

    def count(machine, pattern):
        return int(machine.succeed(f"ls /srv/shared | grep -c {shlex.quote(pattern)} || true").strip())

    def delete_batch(machine):
        # One rename is one watcher event, so a single scan counts all 150 deletes. A `rm -r`
        # can reach the guard in two scans, and it lets a first part under its threshold
        # through (decision 55), which the steps below do not expect.
        machine.succeed("mv --no-copy /srv/shared/batch /srv/batch.deleted && rm -r /srv/batch.deleted")

    start_all()
    for machine in (node1, node2):
        machine.wait_for_unit("syncroh.service", timeout=120)

    with subtest("node1 creates the cluster and node2 enrolls"):
        node1.succeed("systemctl stop syncroh")
        node1.succeed(
            "printf '%s\\n' '${words}' > /run/syncroh-words",
            "chown syncroh:syncroh /run/syncroh-words",
            "chmod 600 /run/syncroh-words",
        )
        cli(node1, "init --words-file /run/syncroh-words")
        node1.succeed("rm /run/syncroh-words", "systemctl start syncroh")
        node1.wait_for_unit("syncroh.service", timeout=120)
        entry = cli(node2, "device key")
        node1.succeed("install -d -m 700 -o syncroh -g syncroh /tmp/spec")
        cli(node1, "cluster export /tmp/spec")
        node1.succeed("cat >> /tmp/spec/cluster.toml <<'EOF'\n" + entry + "\nEOF")
        cli(node1, "cluster diff /tmp/spec")
        cli(node1, "cluster apply /tmp/spec")
        node2.wait_until_succeeds("! syncroh status | grep -q 'waiting for enrollment'", timeout=120)
        # The folder is new to the spec and both devices hold it.
        print(cli(node1, "folder share shared node2"))
        write(node1, "hello.txt", "hello")
        expect_file(node2, "hello.txt", "hello")

    with subtest("a 20 MiB file over a poor link: 60 ms round trip, 2% loss each way"):
        # Any loss-based congestion control is slow here (5% loss with jitter managed about
        # 70 KB/s), so the file is small enough to finish well within the timeout.
        for machine in (node1, node2):
            shape(machine, "netem delay 30ms loss 2%")
        big_file(node1, "lossy.bin", 20)
        expect_same("lossy.bin", timeout=600)
        for machine in (node1, node2):
            unshape(machine)

    with subtest("edits on both sides of a cut link become a conflict copy"):
        write(node1, "notes.txt", "v1")
        expect_file(node2, "notes.txt", "v1")
        node2.block()
        write(node1, "notes.txt", "node1 offline edit")
        node1.sleep(2)
        write(node2, "notes.txt", "node2 offline edit")
        node2.sleep(3)
        node2.unblock()
        for machine in (node1, node2):
            machine.wait_until_succeeds("ls /srv/shared | grep -q 'notes.syncroh-conflict'", timeout=180)
        texts = set()
        for machine in (node1, node2):
            texts.add(machine.succeed("cat /srv/shared/notes.txt"))
            texts.add(machine.succeed("cat /srv/shared/notes.syncroh-conflict-*"))
        assert texts == {"node1 offline edit", "node2 offline edit"}, texts
        assert "conflicts=1" in folder_state(node1), folder_state(node1)

    with subtest("a VM paused mid-transfer, like a sleeping laptop, finishes after it wakes"):
        shape(node1, "tbf rate 40mbit burst 64kb latency 400ms")
        big_file(node1, "sleep.bin", 150)
        wait_mid_transfer(node2, 10)
        node2.send_monitor_command("stop")
        node1.sleep(45)
        node2.send_monitor_command("cont")
        expect_same("sleep.bin")
        unshape(node1)

    with subtest("a power cut mid-transfer, then the file arrives whole"):
        shape(node1, "tbf rate 40mbit burst 64kb latency 400ms")
        big_file(node1, "power.bin", 150)
        wait_mid_transfer(node2, 10)
        node2.crash()
        node2.start()
        node2.wait_for_unit("syncroh.service", timeout=180)
        expect_same("power.bin")
        unshape(node1)
        assert "folder shared running" in folder_state(node2), folder_state(node2)

    with subtest("a mass delete pauses node1; folder reject brings the files back"):
        as_syncroh(node1, "mkdir -p /srv/shared/batch && for i in $(seq 1 150); do echo $i > /srv/shared/batch/f$i.txt; done")
        node2.wait_until_succeeds("test $(ls /srv/shared/batch | wc -l) -eq 150", timeout=180)
        delete_batch(node1)
        node1.wait_until_succeeds("syncroh folder list | grep -q 'paused: the delete guard holds local deletes'", timeout=120)
        out = node1.fail("syncroh sync 2>&1")
        assert "not synced: folder shared paused" in out, out
        assert "folder reject shared" in cli(node1, "status -v")
        cli(node1, "folder reject shared")
        node1.wait_until_succeeds("test $(ls /srv/shared/batch | wc -l) -eq 150", timeout=180)
        node1.wait_until_succeeds("syncroh folder list | grep -q 'folder shared running'", timeout=60)
        node2.succeed("test $(ls /srv/shared/batch | wc -l) -eq 150")

    with subtest("a confirmed mass delete pauses node2; its folder reject sends the files back"):
        # node1 scans the files the reject wrote back about a second after the last one; a
        # delete during that scan would reach the guard in two parts.
        node1.sleep(3)
        delete_batch(node1)
        node1.wait_until_succeeds("syncroh folder list | grep -q paused", timeout=120)
        cli(node1, "folder resume shared")
        node2.wait_until_succeeds("syncroh folder list | grep -q 'paused: the delete guard holds incoming deletes'", timeout=120)
        node2.succeed("test $(ls /srv/shared/batch | wc -l) -eq 150")
        cli(node2, "folder reject shared")
        node1.wait_until_succeeds("test $(ls /srv/shared/batch | wc -l) -eq 150", timeout=180)
        for machine in (node1, node2):
            machine.wait_until_succeeds("syncroh folder list | grep -q 'folder shared running'", timeout=60)

    with subtest("root rotation: old pins keep syncing and warn"):
        # The BIP39 vector for 32 bytes of 0x80, only for this test.
        new_words = " ".join(["letter", "advice", "cage", "absurd", "amount", "doctor", "acoustic", "avoid"] * 3)
        new_words = new_words.rsplit(" ", 1)[0] + " bless"
        node1.succeed(
            "printf '%s\\n' '${words}' > /run/syncroh-words",
            f"printf '%s\\n' '{new_words}' > /run/syncroh-new-words",
            "chown syncroh:syncroh /run/syncroh-words /run/syncroh-new-words",
            "chmod 600 /run/syncroh-words /run/syncroh-new-words",
        )
        out = cli(node1, "root rotate --words-file /run/syncroh-words --new-words-file /run/syncroh-new-words")
        print(out)
        node1.succeed("rm /run/syncroh-words /run/syncroh-new-words")
        for machine in (node1, node2):
            machine.wait_until_succeeds("syncroh status | grep -q 'root rotated'", timeout=120)
        write(node1, "after-rotation.txt", "still syncing")
        expect_file(node2, "after-rotation.txt", "still syncing")

    with subtest("a send-only node keeps its version until it overrides"):
        node1.succeed("rm -rf /tmp/spec2 && install -d -m 700 -o syncroh -g syncroh /tmp/spec2")
        cli(node1, "cluster export /tmp/spec2")
        node1.succeed("sed -i '/^id = \"shared\"/a send_only = [\"node2\"]' /tmp/spec2/cluster.toml")
        cli(node1, "cluster diff /tmp/spec2")
        cli(node1, "cluster apply /tmp/spec2")
        head = node1.succeed("syncroh cluster status | head -1").strip()
        node2.wait_until_succeeds(f"test \"$(syncroh cluster status | head -1)\" = '{head}'", timeout=120)
        write(node2, "camera.txt", "from the send-only node")
        expect_file(node1, "camera.txt", "from the send-only node")
        node2.sleep(5)
        write(node1, "from-node1.txt", "not applied on node2")
        node2.wait_until_succeeds("syncroh folder list | grep -q 'out-of-sync='", timeout=120)
        node2.succeed("test ! -e /srv/shared/from-node1.txt")
        cli(node2, "folder override shared")
        node1.wait_until_succeeds("test ! -e /srv/shared/from-node1.txt", timeout=120)
        node2.wait_until_succeeds("! syncroh folder list | grep -q 'out-of-sync='", timeout=120)

    with subtest("both folders end identical"):
        listing = "cd /srv/shared && find . -path ./.syncroh -prune -o -type f -print0 | sort -z | xargs -0 sha256sum"
        digest = hashlib.sha256(node1.succeed(listing).encode()).hexdigest()
        node2.wait_until_succeeds(f"test \"$({listing} | sha256sum | cut -c1-64)\" = {digest}", timeout=120)
        print(cli(node1, "status -v"))
        print(cli(node2, "status -v"))
  '';
}
