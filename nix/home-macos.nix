# The Home Manager module on macOS. Nothing of it can run here, so this evaluates a configuration
# and compares the launchd agents and the config file with what `syncroh service` and the tray use.
{
  pkgs,
  nixpkgs,
  home-manager,
  module,
}:
let
  inherit (pkgs) lib;
  inherit (import ./test-identities.nix { inherit lib; }) root;

  home =
    (home-manager.lib.homeManagerConfiguration {
      pkgs = import nixpkgs { system = "aarch64-darwin"; };
      modules = [
        module
        {
          home = {
            username = "alice";
            homeDirectory = "/Users/alice";
            stateVersion = "26.11";
          };
          services.syncroh = {
            enable = true;
            deviceName = "laptop";
            clusterRoot = root;
            tray.enable = true;
          };
        }
      ];
    }).config;

  agents = lib.mapAttrs (_: agent: lib.filterAttrs (_: value: value != null) agent.config) {
    inherit (home.launchd.agents) syncroh syncroh-tray;
  };
  support = "Library/Application Support/syncroh";
  cfg = home.services.syncroh;
  exits = lib.filterAttrs (_: value: value != null);

  expected = {
    syncroh = {
      Label = "io.github.saanuregh.syncroh.daemon";
      ProgramArguments = [
        "${cfg.package}/bin/syncroh"
        "run"
        "--log-dir"
        "/Users/alice/${support}/logs"
      ];
      RunAtLoad = true;
      KeepAlive.SuccessfulExit = false;
      ProcessType = "Background";
      Umask = 63;
    };
    syncroh-tray = {
      Label = "io.github.saanuregh.syncroh.tray";
      ProgramArguments = [ "${cfg.tray.package}/bin/syncroh-tray" ];
      RunAtLoad = true;
      KeepAlive.SuccessfulExit = false;
      LimitLoadToSessionType = "Aqua";
      EnvironmentVariables.PATH = "${cfg.package}/bin:/usr/bin:/bin:/usr/sbin:/sbin";
    };
  };
  actual = lib.mapAttrs (_: agent: agent // { KeepAlive = exits agent.KeepAlive; }) agents;
in
assert lib.assertMsg (
  actual == expected
) "launchd agents: ${builtins.toJSON actual}, expected ${builtins.toJSON expected}";
assert home.home.file ? "${support}/syncroh.toml";
assert !(home.systemd.user.services ? syncroh);
# Evaluates everything, with the module system's own checks.
assert lib.isString home.home.activationPackage.drvPath;
pkgs.runCommand "syncroh-home-macos" { } "touch $out"
