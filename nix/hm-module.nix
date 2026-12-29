# Home Manager module `services.syncroh`: one user daemon (`syncroh run`, a systemd user unit or a
# launchd agent) with a generated, read-only syncroh.toml, and the tray icon. A read-only config is
# managed: CLI commands that would edit it refuse, so folders and network settings change here
# only.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.syncroh;
  inherit (pkgs.stdenv.hostPlatform) isDarwin isLinux;

  shared = import ./options.nix {
    inherit lib pkgs;
    systemService = false;
  };

  settings = shared.settings cfg (
    lib.optionalAttrs (cfg.keyBackend != null) { key_backend = cfg.keyBackend; }
    // lib.optionalAttrs (cfg.keyFile != null) { key_file = cfg.keyFile; }
  );

  configFile = shared.generate settings;

  # The daemon's config and state directory on macOS (crates/syncroh-node/src/paths.rs).
  macosDir = "Library/Application Support/syncroh";

  # The labels and settings of `syncroh service install` and of the tray's "Start at login", so
  # `syncroh service status` finds the agent and neither makes a second one.
  agent = name: command: extra: {
    enable = true;
    config = {
      Label = "io.github.saanuregh.syncroh.${name}";
      ProgramArguments = command;
      RunAtLoad = true;
      KeepAlive.SuccessfulExit = false;
    }
    // extra;
  };

  # The tray runs `syncroh` and `xdg-open`, which starts the browser from the session's PATH.
  tray = pkgs.writeShellScript "syncroh-tray" ''
    export PATH="${lib.makeBinPath [ cfg.package ]}''${PATH:+:$PATH}:${
      lib.makeBinPath [ pkgs.xdg-utils ]
    }"
    exec ${lib.getExe' cfg.tray.package "syncroh-tray"}
  '';
in
{
  options.services.syncroh = shared.options // {
    tray = {
      enable = lib.mkEnableOption "the syncroh tray icon in the graphical session";
      package = lib.mkOption {
        type = lib.types.package;
        description = "The syncroh-tray package, of the same version as `package`.";
      };
    };
  };

  config = lib.mkIf cfg.enable (
    lib.mkMerge [
      {
        home.packages = [ cfg.package ] ++ lib.optional cfg.tray.enable cfg.tray.package;
      }

      (lib.mkIf isLinux {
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

        systemd.user.services.syncroh-tray = lib.mkIf cfg.tray.enable {
          Unit = {
            Description = "syncroh tray icon";
            After = [ "graphical-session.target" ];
            PartOf = [ "graphical-session.target" ];
          };
          Service = {
            ExecStart = "${tray}";
            Restart = "on-failure";
            RestartSec = 5;
            # The browser or file manager it opened may run in this unit.
            KillMode = "process";
          };
          Install.WantedBy = [ "graphical-session.target" ];
        };
      })

      (lib.mkIf isDarwin {
        home.file."${macosDir}/syncroh.toml".source = configFile;

        launchd.agents.syncroh =
          agent "daemon"
            [
              (lib.getExe' cfg.package "syncroh")
              "run"
              "--log-dir"
              "${config.home.homeDirectory}/${macosDir}/logs"
            ]
            {
              ProcessType = "Background";
              Umask = 63; # 077, which a plist holds as a decimal number
            }
          // {
            # The daemon re-reads the rest of syncroh.toml by itself when it changes.
            restartTriggers = [ (shared.restartTrigger settings) ];
          };

        launchd.agents.syncroh-tray = lib.mkIf cfg.tray.enable (
          agent "tray" [ (lib.getExe' cfg.tray.package "syncroh-tray") ] {
            LimitLoadToSessionType = "Aqua";
            EnvironmentVariables.PATH = "${lib.makeBinPath [ cfg.package ]}:/usr/bin:/bin:/usr/sbin:/sbin";
          }
        );
      })
    ]
  );
}
