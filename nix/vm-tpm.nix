# TPM-sealed device keys (decisions 17, 48, 57) with the virtual TPM (swtpm). `sealed` first
# runs with a plain key file (test seed 0x11), then switches to `tpm.enable`: the key is sealed,
# keeps its fingerprint, and the plain file goes after the first sealed start. Then `keyFile`
# names another key (specialisation `other`): the sealed key stays in use and that file is kept.
# `fresh` seals a new key on first boot. The fixed test identities are in test-identities.nix.
{ pkgs, module }:
let
  inherit (import ./test-identities.nix { inherit (pkgs) lib; }) root devices;
  plainKey = "/var/lib/syncroh-test/device-key";
  otherKey = "/var/lib/syncroh-test/other-key";
  sealedKey = "/var/lib/syncroh-key/device-key.cred";

  common = {
    imports = [ module ];
    virtualisation.tpm.enable = true;
    services.syncroh = {
      enable = true;
      clusterRoot = root;
      network.relays = "none";
      network.localDiscovery = false;
    };
  };
in
pkgs.testers.runNixOSTest {
  name = "syncroh-tpm";

  nodes = {
    sealed =
      { lib, ... }:
      {
        imports = [ common ];
        # The existing plain key, written once like a secret manager would, root's and 0600.
        systemd.services.syncroh-test-key = {
          wantedBy = [ "multi-user.target" ];
          before = [
            "syncroh.service"
            "syncroh-keyseal.service"
          ];
          requiredBy = [ "syncroh.service" ];
          unitConfig.ConditionPathExists = "!/var/lib/syncroh-test/written";
          serviceConfig.Type = "oneshot";
          script = ''
            install -d -m 700 /var/lib/syncroh-test
            (umask 077; printf 'syncroh-device-seed 1\n%s\n' ${lib.strings.replicate 32 devices.node1.seed} > ${plainKey})
            touch /var/lib/syncroh-test/written
          '';
        };
        services.syncroh = {
          deviceName = "node1";
          keyFile = plainKey;
        };
        specialisation.tpm.configuration.services.syncroh.tpm.enable = true;
        specialisation.other.configuration.services.syncroh = {
          tpm.enable = true;
          keyFile = lib.mkForce otherKey;
        };
      };
    fresh = {
      imports = [ common ];
      services.syncroh = {
        deviceName = "fresh";
        tpm.enable = true;
      };
    };
  };

  testScript =
    { nodes, ... }:
    ''
      # `status` shows the fingerprint's first 16 hex digits.
      node1 = "${devices.node1.fingerprint}"[:23]

      def status(machine):
          return machine.succeed("syncroh status")

      start_all()

      with subtest("sealed first runs with the plain key file"):
          sealed.wait_for_unit("syncroh.service", timeout=120)
          out = status(sealed)
          assert f"{node1} (key: device.key_file)" in out, out
          sealed.succeed("test ! -e ${sealedKey}")

      with subtest("enabling tpm seals the same key and removes the plain file"):
          sealed.succeed("/run/current-system/specialisation/tpm/bin/switch-to-configuration test")
          sealed.wait_for_unit("syncroh.service", timeout=120)
          out = status(sealed)
          assert f"{node1} (key: TPM2-sealed systemd credential)" in out, out
          sealed.succeed("test ! -e ${plainKey}")
          assert sealed.succeed("stat -c '%a %U' /var/lib/syncroh-key").strip() == "700 root"
          assert sealed.succeed("stat -c '%U' ${sealedKey}").strip() == "root"
          sealed.succeed("journalctl -u syncroh | grep -q 'device key backend changed'")
          sealed.succeed("journalctl -u syncroh | grep -q 'removed the plain device key'")
          assert "key_backend = \"tpm\"" in sealed.succeed("cat /etc/syncroh/syncroh.toml")

      with subtest("a restart keeps the identity"):
          sealed.succeed("systemctl restart syncroh")
          sealed.wait_for_unit("syncroh.service", timeout=120)
          out = status(sealed)
          assert f"{node1} (key: TPM2-sealed systemd credential)" in out, out

      with subtest("a key file that is not the sealed key is kept"):
          sealed.succeed(
              "(umask 077; printf 'syncroh-device-seed 1\\n%s\\n' ${pkgs.lib.strings.replicate 32 devices.node2.seed} > ${otherKey})"
          )
          sealed.succeed("/run/booted-system/specialisation/other/bin/switch-to-configuration test")
          sealed.succeed("systemctl restart syncroh")
          sealed.wait_for_unit("syncroh.service", timeout=120)
          out = status(sealed)
          assert f"{node1} (key: TPM2-sealed systemd credential)" in out, out
          sealed.succeed("test -s ${otherKey}")
          sealed.wait_until_succeeds(
              "journalctl -u syncroh | grep -q 'kept the plain device key ${otherKey}'", timeout=30
          )
          assert sealed.succeed("stat -c '%a %U' /var/lib/syncroh-key/device-key.sha384").strip() == "600 root"
          sealed.succeed("/run/booted-system/specialisation/tpm/bin/switch-to-configuration test")
          sealed.succeed("rm ${otherKey}")

      with subtest("device key without a daemon asks for the daemon"):
          sealed.succeed("systemctl stop syncroh")
          out = sealed.fail("syncroh device key 2>&1")
          assert "start the daemon" in out, out

      with subtest("the daemon outside its unit names the sealing unit"):
          # The unit's user and directories, but no credential.
          out = sealed.fail(
              "systemd-run --wait --pipe -p User=syncroh -p Group=syncroh"
              " -p RuntimeDirectory=syncroh -p RuntimeDirectoryMode=0700 -p StateDirectory=syncroh"
              " ${pkgs.lib.getExe' nodes.sealed.services.syncroh.package "syncroh"} --system run 2>&1"
          )
          assert "TPM-sealed device key is missing" in out, out
          assert "syncroh-keyseal.service" in out, out

      with subtest("a lost sealed key is a hard error, not a new key"):
          sealed.succeed("rm ${sealedKey}", "systemctl stop syncroh-keyseal")
          sealed.fail("systemctl start syncroh")
          sealed.succeed("journalctl -u syncroh-keyseal | grep -q 'no sealed key at ${sealedKey}'")
          sealed.succeed("test ! -e ${sealedKey}")

      with subtest("fresh seals a new key and keeps no plain copy"):
          fresh.wait_for_unit("syncroh.service", timeout=120)
          out = status(fresh)
          assert "(key: TPM2-sealed systemd credential)" in out, out
          fresh.succeed("test -s ${sealedKey}", "test ! -e /var/lib/syncroh/device.key")
          fresh.succeed("test -z \"$(ls /run | grep syncroh-keyseal)\"")
          fingerprint = fresh.succeed("journalctl -u syncroh-keyseal | grep -o 'sha384:[0-9a-f]*' | head -1").strip()
          assert fingerprint and fingerprint[:23] in out, (fingerprint, out)
          fresh.succeed("systemctl restart syncroh")
          fresh.wait_for_unit("syncroh.service", timeout=120)
          assert fingerprint[:23] in status(fresh)
    '';
}
