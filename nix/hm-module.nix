# Home Manager module `services.syncroh`: one user daemon (`syncroh run`, systemd user unit)
# with a generated, read-only syncroh.toml in `~/.config/syncroh`. A read-only config is
# managed: CLI commands that would edit it refuse, so folders and network settings change here
# only. Linux only for now; a macOS launchd agent comes later.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.syncroh;

  shared = import ./options.nix {
    inherit lib pkgs;
    systemService = false;
  };

  settings = shared.settings cfg (
    lib.optionalAttrs (cfg.keyBackend != null) { key_backend = cfg.keyBackend; }
    // lib.optionalAttrs (cfg.keyFile != null) { key_file = cfg.keyFile; }
  );

  configFile = shared.generate settings;
in
{
  options.services.syncroh = shared.options;

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = pkgs.stdenv.hostPlatform.isLinux;
        message = "services.syncroh in Home Manager runs a systemd user service, so it needs Linux; a macOS launchd agent comes later.";
      }
    ];

    home.packages = [ cfg.package ];

    xdg.configFile."syncroh/syncroh.toml".source = configFile;

    systemd.user.services.syncroh = {
      Unit = {
        Description = "syncroh file sync";
        # The daemon re-reads syncroh.toml on change and SIGHUP; the cluster root, the key
        # file and network settings take effect only after a restart.
        X-Reload-Triggers = [ configFile ];
        X-Restart-Triggers = [ (shared.restartTrigger settings) ];
      };
      Service = {
        Type = "notify";
        NotifyAccess = "main";
        ExecStart = "${lib.getExe' cfg.package "syncroh"} run";
        ExecReload = "${pkgs.coreutils}/bin/kill -HUP $MAINPID";
        Restart = "on-failure";
        RestartSec = 5;
        UMask = "0077";
      };
      Install.WantedBy = [ "default.target" ];
    };
  };
}
