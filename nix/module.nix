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

  # The TPM-sealed key (decisions 48, 57): root seals it once, systemd decrypts it for the
  # daemon at each start (`LoadCredentialEncrypted=`).
  sealedKeyDir = "/var/lib/syncroh-key";
  sealedKey = "${sealedKeyDir}/device-key.cred";
  # The SHA-384 of the key file that was sealed, so the plain file is deleted only while it
  # still holds that key. A digest of a 256-bit secret reveals nothing about it.
  sealedDigest = "${sealedKeyDir}/device-key.sha384";

  # Seals `keyFile`, or a new key on a device that has never run, unless a sealed key exists.
  # Never makes a new key for a device with saved state: that would be a new identity.
  sealScript = pkgs.writeShellScript "syncroh-keyseal" ''
    set -eu
    PATH=${lib.makeBinPath [ pkgs.coreutils ]}
    if [ -e ${sealedKey} ]; then
      exit 0
    fi
    install -d -m 0700 -o root -g root ${sealedKeyDir}
    work=$(mktemp -d /run/syncroh-keyseal.XXXXXX)
    trap 'rm -rf "$work"' EXIT
    ${
      if cfg.keyFile != null then
        ''
          plain=${lib.escapeShellArg cfg.keyFile}
          if [ ! -e "$plain" ]; then
            echo "syncroh-keyseal: no sealed key at ${sealedKey} and no key at $plain to seal;" \
              "restore the sealed file, or re-add this device as a new device" >&2
            exit 1
          fi
          # Written before the sealed key, so a sealed key always has its digest.
          sha384sum < "$plain" | cut -d ' ' -f 1 > ${sealedDigest}.new
          sync ${sealedDigest}.new
          mv ${sealedDigest}.new ${sealedDigest}
        ''
      else
        ''
          if [ -e /var/lib/syncroh/index.redb ]; then
            echo "syncroh-keyseal: no sealed key at ${sealedKey}, but /var/lib/syncroh has state;" \
              "a new key would be a new identity. Restore the sealed file, or re-add this" \
              "device as a new device after moving /var/lib/syncroh away" >&2
            exit 1
          fi
          plain="$work/device-key"
          ${lib.getExe' cfg.package "syncroh"} --system device keygen --name ${lib.escapeShellArg cfg.deviceName} "$plain"
        ''
    }
    ${pkgs.systemd}/bin/systemd-creds encrypt --with-key=tpm2 --name=device-key \
      ${
        lib.optionalString (
          cfg.tpm.pcrs != [ ]
        ) "--tpm2-pcrs=${lib.concatMapStringsSep "+" toString cfg.tpm.pcrs}"
      } "$plain" ${sealedKey}.new
    sync ${sealedKey}.new
    mv ${sealedKey}.new ${sealedKey}
    sync ${sealedKeyDir}
  '';

  # Runs after the daemon reported ready, so the sealed key has loaded and matched the
  # recorded fingerprint; only then is the plain copy deleted (decision 17), and only while it
  # is the key that was sealed: `keyFile` may since name another key, which the TPM does not
  # hold.
  removePlainKey = pkgs.writeShellScript "syncroh-remove-plain-key" ''
    PATH=${lib.makeBinPath [ pkgs.coreutils ]}
    plain=${lib.escapeShellArg cfg.keyFile}
    if [ ! -e "$plain" ]; then
      exit 0
    fi
    sealed=$(cat ${sealedDigest} 2>/dev/null || true)
    found=$(sha384sum < "$plain" | cut -d ' ' -f 1)
    if [ -z "$sealed" ] || [ "$found" != "$sealed" ]; then
      echo "warning: kept the plain device key $plain: it is not the key sealed in" \
        "${sealedKey} (its SHA-384 does not match ${sealedDigest}); syncroh uses the sealed" \
        "key. Delete $plain yourself if it is a copy you no longer need" >&2
      exit 0
    fi
    rm -f -- "$plain" \
      && echo "removed the plain device key $plain; the TPM-sealed copy is in use" \
      || echo "warning: could not remove the plain device key $plain" >&2
  '';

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

  shared = import ./options.nix {
    inherit lib pkgs;
    systemService = true;
  };

  settings = shared.settings cfg (
    lib.optionalAttrs (cfg.tpm.enable) { key_backend = "tpm"; }
    // lib.optionalAttrs (!cfg.tpm.enable && cfg.keyBackend != null) { key_backend = cfg.keyBackend; }
    // lib.optionalAttrs (cfg.keyFile != null && !cfg.tpm.enable) { key_file = keyFileSetting; }
  );

  configFile = shared.generate settings;

  folderPaths = lib.mapAttrsToList (_: folder: folder.path) cfg.folders;
  isUnder = prefix: path: path == prefix || lib.hasPrefix "${prefix}/" path;
  folderInHome = lib.any (
    path: lib.any (prefix: isUnder prefix path) [
      "/home"
      "/root"
      "/run/user"
    ]
  ) folderPaths;
in
{
  options.services.syncroh = shared.options // {
    deviceName = shared.options.deviceName // {
      default = config.networking.hostName;
      defaultText = lib.literalExpression "config.networking.hostName";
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

    tpm = {
      enable = mkOption {
        type = types.bool;
        default = false;
        description = ''
          Keep the device key sealed to this machine's TPM2 as a systemd credential
          (`systemd-creds encrypt --with-key=tpm2`). Before the daemon's first start,
          `syncroh-keyseal.service` seals `keyFile`, or a new key when `keyFile` is null, into
          `${sealedKey}`; with `keyFile` set, that file is deleted after the daemon's first
          start with the sealed key, and older copies may remain in backups. Turning this on
          for a device that already ran with `keyFile` keeps its identity; a device that kept
          its key in the state directory (no `keyFile`) cannot switch. A lost TPM or sealed
          file means re-adding the device as a new device: there is no backup.
          `keyFileViaCredential` does not apply.
        '';
      };
      pcrs = mkOption {
        type = types.listOf (types.ints.between 0 23);
        default = [ ];
        example = [ 7 ];
        description = ''
          TPM PCRs the sealed key is bound to (`--tpm2-pcrs`); empty binds to the TPM only.
          Binding to PCRs that change with firmware or boot updates makes the key unreadable
          after such an update. Changing this does not reseal an existing key.
        '';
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
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = !cfg.openFirewall || cfg.network.port != 0;
        message = "services.syncroh.openFirewall needs a fixed services.syncroh.network.port.";
      }
      {
        assertion = !cfg.tpm.enable || cfg.keyFile == null || !lib.hasPrefix "/run/credentials/" cfg.keyFile;
        message = ''
          services.syncroh.tpm.enable seals keyFile as root before the daemon starts, so keyFile
          must name the plain key file itself, not a credential inside a running service.
        '';
      }
      {
        assertion =
          !cfg.tpm.enable
          || !(cfg.extraSettings ? device && cfg.extraSettings.device ? key_file);
        message = "services.syncroh.tpm.enable reads the sealed key; do not set device.key_file in extraSettings.";
      }
      {
        assertion = !cfg.tpm.enable || cfg.keyBackend == null;
        message = "services.syncroh.tpm.enable sets the key backend; leave services.syncroh.keyBackend null.";
      }
      {
        assertion = cfg.keyBackend != "keychain";
        message = "services.syncroh.keyBackend = \"keychain\" needs a login session's keychain, which a system service does not have; use \"file\" or tpm.enable.";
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

    systemd.services.syncroh-keyseal = lib.mkIf cfg.tpm.enable {
      description = "Seal the syncroh device key to the TPM";
      before = [ "syncroh.service" ];
      requiredBy = [ "syncroh.service" ];
      after = [ "tpm2.target" ];
      wants = [ "tpm2.target" ];
      unitConfig.RequiresMountsFor = [ sealedKeyDir ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = sealScript;
        UMask = "0077";
        PrivateNetwork = true;
      };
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
      restartTriggers = [ (shared.restartTrigger settings) ];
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
          cfg.keyFile != null && cfg.keyFileViaCredential && !cfg.tpm.enable
        ) "device-key:${cfg.keyFile}";
        LoadCredentialEncrypted = lib.optional cfg.tpm.enable "device-key:${sealedKey}";
        # "+": as root, outside the sandbox, so it may delete a root-owned key file.
        ExecStartPost = lib.optional (cfg.tpm.enable && cfg.keyFile != null) "+${removePlainKey}";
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
