{
  description = "syncroh, post-quantum peer-to-peer file sync over iroh.";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    crane.url = "github:ipetkov/crane";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    home-manager = {
      url = "github:nix-community/home-manager/84b10ba48b25ae0e8a87867684e5f025f550db58";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      crane,
      rust-overlay,
      home-manager,
      ...
    }:
    let
      # The VM checks and the cross and Android shells need Linux.
      linuxSystems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      # nixpkgs no longer supports Macs with an Intel processor.
      allSystems = linuxSystems ++ [ "aarch64-darwin" ];
      forSystems =
        systems: f:
        nixpkgs.lib.genAttrs systems (
          system:
          f (
            import nixpkgs {
              inherit system;
              overlays = [ rust-overlay.overlays.default ];
            }
          )
        );
      forAllSystems = forSystems allSystems;
      setup =
        pkgs:
        let
          toolchain = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
          craneLib = (crane.mkLib pkgs).overrideToolchain toolchain;
          commonArgs = {
            pname = "syncroh";
            # The Cargo sources, plus the web UI's script and stylesheet, which the node crate
            # embeds with include_str!.
            src = pkgs.lib.fileset.toSource {
              root = ./.;
              fileset = pkgs.lib.fileset.unions [
                (craneLib.fileset.commonCargoSources ./.)
                ./crates/syncroh-node/src/ui/assets
              ];
            };
            strictDeps = true;
          };
          cargoArtifacts = craneLib.buildDepsOnly commonArgs;
          cross =
            let
              crossToolchain = toolchain.override {
                targets = [
                  "aarch64-apple-darwin"
                  "x86_64-apple-darwin"
                  "aarch64-apple-ios"
                  "x86_64-pc-windows-gnu"
                ];
              };
              # Rust target -> zig target for the C code in build scripts.
              zigTargets = {
                "aarch64-apple-darwin" = "aarch64-macos";
                "x86_64-apple-darwin" = "x86_64-macos";
                # zig has no headers for iOS, and those for macOS are enough to check.
                "aarch64-apple-ios" = "aarch64-macos";
                "x86_64-pc-windows-gnu" = "x86_64-windows-gnu";
              };
              # Objective-C needs Apple's SDK, which zig does not have. The shell only checks and
              # never links, so an empty file stands in for the one a notification crate compiles.
              emptySource = pkgs.writeText "empty.c" "";
              # Asked where that SDK is when C code is built for iOS; `zig-cc.sh` drops the answer.
              xcrun = pkgs.writeShellScriptBin "xcrun" "echo /no-sdk";
              wrapper =
                mode: rustTarget:
                pkgs.writeShellScript "zig-${mode}-${rustTarget}" ''
                  args=()
                  for arg in "$@"; do
                    case "$arg" in
                      *.m) args+=(${emptySource}) ;;
                      *) args+=("$arg") ;;
                    esac
                  done
                  exec ${pkgs.bash}/bin/bash ${./nix/zig-cc.sh} ${mode} ${zigTargets.${rustTarget}} "''${args[@]}"
                '';
              crossEnv = pkgs.lib.concatMapAttrs (
                rustTarget: _:
                let
                  u = builtins.replaceStrings [ "-" ] [ "_" ] rustTarget;
                in
                {
                  "CC_${u}" = "${wrapper "cc" rustTarget}";
                  "CXX_${u}" = "${wrapper "c++" rustTarget}";
                  "AR_${u}" = "${wrapper "ar" rustTarget}";
                  # aws-lc-sys builds with -Werror and zig warns about _FORTIFY_SOURCE.
                  "CFLAGS_${u}" = "-Wno-error";
                  "CXXFLAGS_${u}" = "-Wno-error";
                }
              ) zigTargets;
            in
            {
              shell = pkgs.mkShell (
                crossEnv
                // {
                  packages = [
                    crossToolchain
                    pkgs.zig
                    xcrun
                  ];
                }
              );
            };
          android =
            let
              # The SDK is unfree; it is used only by this shell and by CI, never shipped.
              sdkPkgs = import nixpkgs {
                inherit (pkgs.stdenv.hostPlatform) system;
                config = {
                  allowUnfree = true;
                  android_sdk.accept_license = true;
                };
              };
              versions = {
                buildToolsVersions = [ "37.0.0" ];
                includeNDK = true;
              };
              nsh = pkgs.callPackage ./nix/nsh.nix { };
              # Reads QR codes in the phone app.
              zxing = pkgs.fetchurl {
                url = "https://repo1.maven.org/maven2/com/google/zxing/core/3.6.0/core-3.6.0.jar";
                hash = "sha256-efNe3f6dcrOgyEMkpxLW/UwUJj40z/FcsqsfP61uU5I=";
              };
              androidToolchain = toolchain.override {
                targets = [
                  "aarch64-linux-android"
                  "x86_64-linux-android"
                ];
              };
              shell =
                sdk:
                let
                  root = "${sdk.androidsdk}/libexec/android-sdk";
                in
                pkgs.mkShell {
                  packages = [
                    androidToolchain
                    pkgs.cargo-ndk
                    nsh
                    pkgs.jdk21_headless
                    pkgs.python3
                    pkgs.resvg
                    sdk.androidsdk
                  ];
                  ANDROID_HOME = root;
                  ANDROID_NDK_HOME = "${root}/ndk/${sdk.ndk-bundle.version}";
                  JAVA_HOME = pkgs.jdk21_headless.home;
                  RUST_BIN = "${androidToolchain}/bin";
                  ZXING_JAR = zxing;
                };
            in
            {
              build = shell (
                sdkPkgs.androidenv.composeAndroidPackages (versions // { platformVersions = [ "37.2" ]; })
              );
              # The oldest Android the app runs on, one in between, and the newest. One shell each,
              # because a system image takes gigabytes.
              emulators =
                pkgs.lib.mapAttrs'
                  (name: api: {
                    name = "android-emulator-${name}";
                    value =
                      (shell (
                        sdkPkgs.androidenv.composeAndroidPackages (
                          versions
                          // {
                            platformVersions = [
                              api
                              "37.2"
                            ];
                            includeEmulator = true;
                            includeSystemImages = true;
                            systemImageTypes = [ "default" ];
                            abiVersions = [ "x86_64" ];
                          }
                        )
                      )).overrideAttrs
                        { EMULATOR_API = api; };
                  })
                  {
                    "30" = "30";
                    "36" = "36";
                    "37" = "37.0";
                  };
            };
        in
        {
          inherit toolchain cross android;
          syncroh = craneLib.buildPackage (
            commonArgs
            // {
              inherit cargoArtifacts;
              cargoExtraArgs = "--locked -p syncroh";
              doCheck = false;
            }
          );
          syncroh-tray = craneLib.buildPackage (
            commonArgs
            // {
              pname = "syncroh-tray";
              inherit cargoArtifacts;
              cargoExtraArgs = "--locked -p syncroh-tray";
              doCheck = false;
              postInstall = pkgs.lib.optionalString pkgs.stdenv.hostPlatform.isLinux ''
                install -D -m 644 -t $out/share/applications ${./packaging/linux}/*.desktop
                install -D -m 644 -t $out/share/icons/hicolor/scalable/apps ${./packaging/linux}/*.svg
              '';
            }
          );
        };
    in
    {
      packages = forAllSystems (
        pkgs:
        let
          s = setup pkgs;
        in
        {
          syncroh = s.syncroh;
          syncroh-tray = s.syncroh-tray;
          icons = pkgs.callPackage ./nix/icons.nix { };
          windows-resources = pkgs.callPackage ./nix/windows-resources.nix {
            icons = self.packages.${pkgs.stdenv.hostPlatform.system}.icons;
            inherit ((pkgs.lib.importTOML ./Cargo.toml).workspace.package) version;
          };
          default = s.syncroh;
        }
        # Builds the phone app for iOS; for Android the shell `android` has it.
        // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isDarwin {
          nsh = pkgs.callPackage ./nix/nsh.nix { };
        }
      );

      apps = forAllSystems (
        pkgs:
        let
          # Runs the cargo on the caller's PATH (the toolchain pinned in rust-toolchain.toml), so a
          # cargo wrapper such as a shared build cache keeps working.
          sweep = pkgs.writeShellApplication {
            name = "sim-sweep";
            text = ''
              if [ ! -f crates/syncroh-core/tests/sim/main.rs ]; then
                echo "run this from the syncroh checkout" >&2
                exit 1
              fi
              export PROPTEST_CASES="''${PROPTEST_CASES:-16384}"
              failed=()
              for seed in default 1 7 77 99 31337 424242; do
                echo "sim sweep: seed $seed, $PROPTEST_CASES cases"
                if [ "$seed" = default ]; then
                  run=(env -u PROPTEST_RNG_SEED)
                else
                  run=(env PROPTEST_RNG_SEED="$seed")
                fi
                if ! "''${run[@]}" cargo test --locked --release -p syncroh-core --test sim; then
                  echo "sim sweep: seed $seed failed" >&2
                  failed+=("$seed")
                fi
              done
              if [ "''${#failed[@]}" -gt 0 ]; then
                echo "sim sweep failed at seeds: ''${failed[*]}" >&2
                exit 1
              fi
              echo "sim sweep passed"
            '';
          };
        in
        {
          sim-sweep = {
            type = "app";
            program = "${sweep}/bin/sim-sweep";
            meta.description = "Run the simulator at 16384 cases on fixed seeds";
          };
        }
      );

      nixosModules = {
        syncroh =
          { lib, pkgs, ... }:
          {
            imports = [ ./nix/module.nix ];
            services.syncroh.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.syncroh;
          };
        default = self.nixosModules.syncroh;
      };

      homeManagerModules = {
        syncroh =
          { lib, pkgs, ... }:
          {
            imports = [ ./nix/hm-module.nix ];
            services.syncroh = {
              package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.syncroh;
              tray.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.syncroh-tray;
            };
          };
        default = self.homeManagerModules.syncroh;
      };

      formatter = forAllSystems (pkgs: pkgs.nixfmt);

      checks = forSystems linuxSystems (pkgs: {
        syncroh-two-nodes = import ./nix/vm-test.nix {
          inherit pkgs;
          module = self.nixosModules.syncroh;
        };
        syncroh-trial = import ./nix/vm-trial.nix {
          inherit pkgs;
          module = self.nixosModules.syncroh;
        };
        syncroh-tpm = import ./nix/vm-tpm.nix {
          inherit pkgs;
          module = self.nixosModules.syncroh;
        };
        syncroh-keychain = import ./nix/vm-keychain.nix {
          inherit pkgs;
          module = self.nixosModules.syncroh;
        };
        syncroh-pairing = import ./nix/vm-pairing.nix {
          inherit pkgs;
          module = self.nixosModules.syncroh;
          package = self.packages.${pkgs.stdenv.hostPlatform.system}.syncroh;
        };
        syncroh-speed = import ./nix/vm-speed.nix {
          inherit pkgs;
          module = self.nixosModules.syncroh;
        };
        syncroh-home = import ./nix/vm-home.nix {
          inherit pkgs;
          homeManager = home-manager.nixosModules.home-manager;
          module = self.homeManagerModules.syncroh;
        };
        syncroh-home-macos = import ./nix/home-macos.nix {
          inherit pkgs nixpkgs home-manager;
          module = self.homeManagerModules.syncroh;
        };
        syncroh-service = import ./nix/vm-service.nix {
          inherit pkgs;
          package = self.packages.${pkgs.stdenv.hostPlatform.system}.syncroh;
        };
        syncroh-tray = import ./nix/vm-tray.nix {
          inherit pkgs;
          package = self.packages.${pkgs.stdenv.hostPlatform.system}.syncroh;
          tray = self.packages.${pkgs.stdenv.hostPlatform.system}.syncroh-tray;
        };
      });

      devShells = forAllSystems (
        pkgs:
        let
          s = setup pkgs;
        in
        {
          default = pkgs.mkShell {
            packages = [ s.toolchain ];
          };
        }
        // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          cross = s.cross.shell;
          android = s.android.build;
        }
        // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux s.android.emulators
      );
    };
}
