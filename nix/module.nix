# NixOS module `services.syncroh`: one system daemon (`syncroh --system run`) with a generated,
# read-only syncroh.toml. A read-only config is managed: CLI commands that would edit it refuse,
# so folders and network settings change here only. The daemon answers its own user only (root
# included), so the `syncroh` command installed here runs the CLI as that user with `--system`.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.syncroh;
  inherit (lib) mkOption types;

  credentialPath = "/run/credentials/syncroh.service/device-key";
  keyFileSetting = if cfg.keyFileViaCredential then credentialPath else cfg.keyFile;

  # `syncroh` for admins: the daemon only answers its own user, so run as that user with the
  # system paths. Root switches with runuser; the service user runs it directly.
  adminWrapper = pkgs.writeShellScriptBin "syncroh" ''
    real=${lib.getExe' cfg.package "syncroh"}
    if [ "$(${pkgs.coreutils}/bin/id -un)" = ${lib.escapeShellArg cfg.user} ]; then
      exec "$real" --system "$@"
    fi
    if [ "$(${pkgs.coreutils}/bin/id -u)" != 0 ]; then
      echo "syncroh: run as root (sudo syncroh ...) or as ${cfg.user}" >&2
      exit 1
    fi
    exec ${pkgs.util-linux}/bin/runuser -u ${lib.escapeShellArg cfg.user} -- "$real" --system "$@"
  '';

  dropNulls = lib.filterAttrs (_: value: value != null);

  folderSettings = lib.mapAttrsToList (
    id: folder:
    dropNulls {
      inherit id;
      inherit (folder) path ignore;
      trash_days = folder.trashDays;
      mtime_tolerance_s = folder.mtimeToleranceS;
      delete_guard =
        let
          guard = dropNulls {
            inherit (folder.deleteGuard) percent;
            min_files = folder.deleteGuard.minFiles;
            window_s = folder.deleteGuard.windowS;
          };
        in
        if guard == { } then null else guard;
    }
  ) cfg.folders;

  networkSettings = {
    inherit (cfg.network) relays port;
    local_discovery = cfg.network.localDiscovery;
  }
  // lib.optionalAttrs (cfg.network.addresses != { }) { inherit (cfg.network) addresses; };

  settings = lib.recursiveUpdate {
    device = {
      name = cfg.deviceName;
    }
    // lib.optionalAttrs (cfg.keyFile != null) { key_file = keyFileSetting; };
    cluster = {
      root = cfg.clusterRoot;
    }
    // lib.optionalAttrs (cfg.clusterId != null) { id = cfg.clusterId; };
    network = networkSettings;
    folder = folderSettings;
  } cfg.extraSettings;

  configFile = (pkgs.formats.toml { }).generate "syncroh.toml" settings;

  folderPaths = lib.mapAttrsToList (_: folder: folder.path) cfg.folders;
  isUnder = prefix: path: path == prefix || lib.hasPrefix "${prefix}/" path;
  folderInHome = lib.any (
    path: lib.any (prefix: isUnder prefix path) [
      "/home"
      "/root"
      "/run/user"
    ]
  ) folderPaths;

  folderType = types.submodule {
    options = {
      path = mkOption {
        type = types.path;
        description = ''
          Absolute path of the folder on this device. A missing directory is created owned by
          the service user with mode 0750; an existing one keeps its owner and mode, and the
          service user must be able to read and write it. The daemon starts only once every
          folder's file system is mounted, and makes the `.syncroh` marker itself the first
          time the folder runs. A folder that synced before stops when the directory's
          `.syncroh/identity` is missing or names another folder, as after a restore without
          it; `sudo syncroh folder rebind <id>` binds it again once the files are in place.
        '';
      };
      ignore = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "Gitignore-style patterns left unsynced on this device.";
      };
      trashDays = mkOption {
        type = types.nullOr types.ints.unsigned;
        default = null;
        description = "Days replaced and deleted files stay in `.syncroh/trash`; null keeps the daemon default.";
      };
      mtimeToleranceS = mkOption {
        type = types.nullOr types.ints.unsigned;
        default = null;
        description = "Seconds of modification-time difference treated as equal; null keeps the daemon default.";
      };
      deleteGuard = {
        percent = mkOption {
          type = types.nullOr (types.ints.between 1 100);
          default = null;
          description = "Pause when a scan deletes this share of the folder's files; null keeps the default.";
        };
        minFiles = mkOption {
          type = types.nullOr types.ints.unsigned;
          default = null;
          description = "Pause only when the deletes also number more than this many files; null keeps the default.";
        };
        windowS = mkOption {
          type = types.nullOr types.ints.unsigned;
          default = null;
          description = "Seconds over which deletes are counted; null keeps the default.";
        };
      };
    };
  };
in
{
  options.services.syncroh = {
    enable = lib.mkEnableOption "syncroh, post-quantum peer-to-peer file sync";

    package = mkOption {
      type = types.package;
      description = "The syncroh package.";
    };

    user = mkOption {
      type = types.str;
      default = "syncroh";
      description = "User the daemon runs as; created when left at the default.";
    };

    group = mkOption {
      type = types.str;
      default = "syncroh";
      description = "Group the daemon runs as; created when left at the default.";
    };

    deviceName = mkOption {
      type = types.strMatching "[A-Za-z0-9._-]{1,64}";
      default = config.networking.hostName;
      defaultText = lib.literalExpression "config.networking.hostName";
      description = "This device's name in the cluster spec.";
    };

    clusterRoot = mkOption {
      type = types.strMatching "sha384:[0-9a-f]{96}";
      description = ''
        The cluster root fingerprint, printed by `syncroh init`. To create a cluster on this
        machine, run `syncroh --system init --words-file <file>` as the service user with the
        daemon stopped; the words must belong to this root.
      '';
    };

    clusterId = mkOption {
      type = types.nullOr (types.strMatching "sha384:[0-9a-f]{96}");
      default = null;
      description = ''
        The cluster ID: the genesis root fingerprint, which `syncroh init` printed as the first
        root and which never changes. Needed only to enroll a new device after `syncroh root
        rotate`, when `clusterRoot` is the rotated root; otherwise the ID is `clusterRoot`
        before enrollment and the log's genesis root after it, which this must match.
      '';
    };

    keyFile = mkOption {
      type = types.nullOr (types.strMatching "/.+");
      default = null;
      example = "/run/agenix/syncroh-key";
      description = ''
        Absolute path of a device key written by `syncroh device keygen`, for example from sops
        or agenix, with mode 0600. It must not be a Nix path, which would copy it into the
        world-readable store. See `keyFileViaCredential` for who must own it. When null, the daemon creates a key in its state directory on
        first start. The key backend is recorded at first start; switching between the two
        later is refused.
      '';
    };

    keyFileViaCredential = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Pass `keyFile` to the daemon as a systemd credential (`LoadCredential`), so the file
        may stay owned by root, as sops-nix and agenix create it by default. The credential
        exists only while the service runs, so `syncroh init` with the service stopped needs
        `--config` pointing at a copy of syncroh.toml whose `key_file` names a copy of the key
        owned by the service user. When false, the daemon reads `keyFile` directly, and it
        must be owned by the service user.
      '';
    };

    folders = mkOption {
      type = types.attrsOf folderType;
      default = { };
      example = lib.literalExpression ''{ photos.path = "/srv/photos"; }'';
      description = "Folders on this device, by folder id. The cluster spec decides who shares them.";
    };

    network = {
      relays = mkOption {
        type = types.either (types.enum [
          "n0"
          "none"
        ]) (types.nonEmptyListOf types.str);
        default = "n0";
        description = ''
          `"n0"` for the public relays and discovery, a list of relay URLs, or `"none"` for
          no relays and no n0 discovery (devices found by mDNS or `addresses`).
        '';
      };
      localDiscovery = mkOption {
        type = types.bool;
        default = true;
        description = "Find devices on the local network by mDNS.";
      };
      port = mkOption {
        type = types.port;
        default = 0;
        description = "UDP port for QUIC; 0 picks one at start. Set a fixed port to use `openFirewall`.";
      };
      addresses = mkOption {
        type = types.attrsOf (types.listOf types.str);
        default = { };
        example = {
          "7194b63ac24a4b6df294cd08b640b849e07c10aaa93f2c07c6e06df55c206cdf" = [ "192.168.1.20:4100" ];
        };
        description = "Fixed `ip:port` addresses of other devices, by EndpointId (64 hex digits).";
      };
    };

    openFirewall = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Open `network.port` (UDP) and mDNS (UDP 5353) for direct connections and discovery on
        the local network. Not needed for NAT traversal through relays.
      '';
    };

    extraSettings = mkOption {
      type = (pkgs.formats.toml { }).type;
      default = { };
      description = "Merged over the generated syncroh.toml, for settings without an option.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = !cfg.openFirewall || cfg.network.port != 0;
        message = "services.syncroh.openFirewall needs a fixed services.syncroh.network.port.";
      }
    ];

    environment.etc."syncroh/syncroh.toml".source = configFile;
    environment.systemPackages = [ adminWrapper ];

    users.users = lib.mkIf (cfg.user == "syncroh") {
      syncroh = {
        isSystemUser = true;
        group = cfg.group;
        description = "syncroh daemon";
      };
    };
    users.groups = lib.mkIf (cfg.group == "syncroh") { syncroh = { }; };

    # The ":" prefixes apply owner and mode only when the directory is created, so an
    # existing folder keeps its own. No marker here: the daemon makes it only for a folder
    # with no saved state, so a bare mount point never looks like a folder whose files all
    # went away.
    systemd.tmpfiles.settings."10-syncroh" = lib.listToAttrs (
      map (path: {
        name = path;
        value.d = {
          user = ":${cfg.user}";
          group = ":${cfg.group}";
          mode = ":0750";
        };
      }) folderPaths
    );

    networking.firewall = lib.mkIf cfg.openFirewall {
      allowedUDPPorts = [
        cfg.network.port
        5353
      ];
    };

    systemd.services.syncroh = {
      description = "syncroh file sync";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      unitConfig.RequiresMountsFor = lib.mkIf (folderPaths != [ ]) folderPaths;
      # The daemon re-reads syncroh.toml on change and SIGHUP; the cluster root, the key file
      # and network settings take effect only after a restart.
      reloadTriggers = [ configFile ];
      restartTriggers = [
        (builtins.toJSON {
          inherit (settings) cluster;
          network = settings.network or { };
          key_file = settings.device.key_file or null;
        })
      ];
      serviceConfig = {
        Type = "notify";
        NotifyAccess = "main";
        ExecStart = "${lib.getExe' cfg.package "syncroh"} --system run";
        ExecReload = "${pkgs.coreutils}/bin/kill -HUP $MAINPID";
        Restart = "on-failure";
        RestartSec = 5;
        User = cfg.user;
        Group = cfg.group;
        StateDirectory = "syncroh";
        StateDirectoryMode = "0700";
        RuntimeDirectory = "syncroh";
        RuntimeDirectoryMode = "0700";
        LoadCredential = lib.optional (
          cfg.keyFile != null && cfg.keyFileViaCredential
        ) "device-key:${cfg.keyFile}";
        UMask = "0077";

        ProtectSystem = "strict";
        ProtectHome = if folderInHome then "read-only" else true;
        ReadWritePaths = folderPaths;
        PrivateTmp = true;
        PrivateDevices = true;
        NoNewPrivileges = true;
        CapabilityBoundingSet = "";
        AmbientCapabilities = "";
        RestrictAddressFamilies = [
          "AF_UNIX"
          "AF_INET"
          "AF_INET6"
          "AF_NETLINK"
        ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        ProtectClock = true;
        ProtectControlGroups = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectProc = "invisible";
        RemoveIPC = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [
          "@system-service"
          "~@privileged"
          "~@resources"
        ];
      };
    };
  };
}
