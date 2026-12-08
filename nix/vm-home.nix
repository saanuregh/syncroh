# The Home Manager module on a NixOS machine: alice's user daemon starts at boot through
# lingering, and `syncroh status` as alice reaches it over `$XDG_RUNTIME_DIR/syncroh/api.sock`.
# The VM has no keychain, so the key lives in alice's state directory.
{
  pkgs,
  homeManager,
  module,
}:
let
  inherit (import ./test-identities.nix { inherit (pkgs) lib; }) root;
in
pkgs.testers.runNixOSTest {
  name = "syncroh-home";

  nodes.machine = {
    imports = [ homeManager ];
    users.users.alice = {
      isNormalUser = true;
      linger = true;
    };
    home-manager.users.alice = {
      imports = [ module ];
      home.stateVersion = "26.11";
      services.syncroh = {
        enable = true;
        deviceName = "laptop";
        clusterRoot = root;
        keyBackend = "file";
        network = {
          relays = "none";
          localDiscovery = false;
        };
      };
    };
  };

  testScript = ''
    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("syncroh.service", "alice")
    out = machine.succeed("su - alice -c 'XDG_RUNTIME_DIR=/run/user/$(id -u) syncroh status'")
    print(out)
    assert "laptop" in out, out
    machine.succeed("su - alice -c 'test -s ~/.local/share/syncroh/device.key'")
  '';
}
