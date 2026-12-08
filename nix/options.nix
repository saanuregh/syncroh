# Options shared by the NixOS module (`module.nix`, one system daemon) and the Home Manager
# module (`hm-module.nix`, one user daemon), and the syncroh.toml they generate. `systemService`
# picks the wording that differs between the two.
{
  lib,
  pkgs,
  systemService,
}:
let
  inherit (lib) mkOption types;

  toml = pkgs.formats.toml { };

  dropNulls = lib.filterAttrs (_: value: value != null);

  # The daemon's `[ui] address` default (crates/syncroh-node/src/config/ui.rs).
  defaultUiAddress = "127.0.0.1:7317";

  folderType = types.submodule {
    options = {
      path = mkOption {
        type = types.path;
        description =
          if systemService then
            ''
              Absolute path of the folder on this device. A missing directory is created owned by
              the service user with mode 0750; an existing one keeps its owner and mode, and the
              service user must be able to read and write it. The daemon starts only once every
              folder's file system is mounted, and makes the `.syncroh` marker itself the first
              time the folder runs. A folder that synced before stops when the directory's
              `.syncroh/identity` is missing or names another folder, as after a restore without
              it; `sudo syncroh folder rebind <id>` binds it again once the files are in place.
            ''
          else
            ''
              Absolute path of the folder on this device, which this user must be able to read
              and write. The daemon makes the `.syncroh` marker itself the first time the folder
              runs. A folder that synced before stops when the directory's `.syncroh/identity`
              is missing or names another folder, as after a restore without it;
              `syncroh folder rebind <id>` binds it again once the files are in place.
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
  options = {
    enable = lib.mkEnableOption "syncroh, post-quantum peer-to-peer file sync";

    package = mkOption {
      type = types.package;
      description = "The syncroh package.";
    };

    deviceName = mkOption {
      type = types.strMatching "[A-Za-z0-9._-]{1,64}";
      description = "This device's name in the cluster spec.";
    };

    clusterRoot = mkOption {
      type = types.strMatching "sha384:[0-9a-f]{96}";
      description =
        if systemService then
          ''
            The cluster root fingerprint, printed by `syncroh init`. To create a cluster on this
            machine, run `syncroh --system init --words-file <file>` as the service user with the
            daemon stopped; the words must belong to this root.
          ''
        else
          ''
            The cluster root fingerprint, printed by `syncroh init`. To create a cluster as this
            user, run `syncroh init --words-file <file>` with the daemon stopped; the words must
            belong to this root.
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
      description =
        if systemService then
          ''
            Absolute path of a device key written by `syncroh device keygen`, for example from sops
            or agenix, with mode 0600. It must not be a Nix path, which would copy it into the
            world-readable store. See `keyFileViaCredential` for who must own it. When null, the
            daemon creates a key in its state directory on first start. The key backend is recorded
            at first start and never switched silently; for a system service the only switch is
            sealing this same key with `tpm.enable` (the OS keychain needs a desktop session).
          ''
        else
          ''
            Absolute path of a device key written by `syncroh device keygen`, owned by this user
            with mode 0600. It must not be a Nix path, which would copy it into the
            world-readable store. When null, `keyBackend` decides where the daemon keeps the key.
          '';
    };

    keyBackend = mkOption {
      type = types.nullOr (
        types.enum [
          "auto"
          "file"
          "keychain"
        ]
      );
      default = null;
      description = ''
        `device.key_backend` in syncroh.toml: `"keychain"` keeps the device key in the OS
        keychain, `"file"` in `keyFile` or the state directory, and `"auto"` uses `keyFile`
        when set, else the backend recorded at first start, which is the keychain when one was
        available and the state directory otherwise. Null leaves it out, which the daemon
        reads as `"auto"`.${lib.optionalString systemService " A system service has no keychain; use `tpm.enable` for a TPM-sealed key."}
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
        description =
          "UDP port for QUIC; 0 picks one at start."
          + lib.optionalString systemService " Set a fixed port to use `openFirewall`.";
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

    ui = {
      enable = mkOption {
        type = types.bool;
        default = true;
        description =
          if systemService then
            ''
              Serve the web UI on `ui.address`, on this machine only. Get a one-time login link
              with `sudo -u syncroh syncroh --system ui --print`; any local user can reach the
              port, but only a login link opens a session.
            ''
          else
            ''
              Serve the web UI on `ui.address`, on this machine only. `syncroh ui` opens it with a
              one-time login link.
            '';
      };
      address = mkOption {
        type = types.str;
        # The user daemon gets its own default port so it can run beside the system daemon.
        default = if systemService then defaultUiAddress else "127.0.0.1:7318";
        example = "127.0.0.1:7319";
        description = ''
          Loopback `ip:port` of the web UI; the daemon refuses any other address. Give each
          daemon on one machine its own port: the NixOS module defaults to port 7317 and the
          Home Manager module to 7318, so the system and a user daemon can run side by side.
        '';
      };
    };

    extraSettings = mkOption {
      type = toml.type;
      default = { };
      description = "Merged over the generated syncroh.toml, for settings without an option.";
    };
  };

  # The syncroh.toml settings for `cfg`; `device` is merged into `[device]`, for the key
  # settings that differ between a system and a user daemon.
  settings =
    cfg: device:
    let
      # Written only when it differs from the daemon's defaults.
      ui =
        lib.optionalAttrs (!cfg.ui.enable) { enable = false; }
        // lib.optionalAttrs (cfg.ui.address != defaultUiAddress) { inherit (cfg.ui) address; };
    in
    lib.recursiveUpdate (
      {
        device = {
          name = cfg.deviceName;
        }
        // device;
        cluster = {
          root = cfg.clusterRoot;
        }
        // lib.optionalAttrs (cfg.clusterId != null) { id = cfg.clusterId; };
        network = {
          inherit (cfg.network) relays port;
          local_discovery = cfg.network.localDiscovery;
        }
        // lib.optionalAttrs (cfg.network.addresses != { }) { inherit (cfg.network) addresses; };
        folder = lib.mapAttrsToList (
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
      }
      // lib.optionalAttrs (ui != { }) { inherit ui; }
    ) cfg.extraSettings;

  generate = toml.generate "syncroh.toml";

  # Settings that take effect only after a restart (the daemon reloads the rest on SIGHUP).
  restartTrigger =
    settings:
    builtins.toJSON (
      {
        inherit (settings) cluster;
        network = settings.network or { };
        key_file = settings.device.key_file or null;
        key_backend = settings.device.key_backend or null;
      }
      # Only when set, so the triggers of configs without `[ui]` stay as they were.
      // lib.optionalAttrs (settings ? ui) { inherit (settings) ui; }
    );
}
