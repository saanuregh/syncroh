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
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems =
        f:
        nixpkgs.lib.genAttrs systems (
          system:
          f (
            import nixpkgs {
              inherit system;
              overlays = [ rust-overlay.overlays.default ];
            }
          )
        );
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
                  "x86_64-pc-windows-gnu"
                ];
              };
              # Rust target -> zig target for the C code in build scripts.
              zigTargets = {
                "aarch64-apple-darwin" = "aarch64-macos";
                "x86_64-apple-darwin" = "x86_64-macos";
                "x86_64-pc-windows-gnu" = "x86_64-windows-gnu";
              };
              # Objective-C needs Apple's SDK, which zig does not have. The shell only checks and
              # never links, so an empty file stands in for the one a notification crate compiles.
              emptySource = pkgs.writeText "empty.c" "";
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
              sdk = sdkPkgs.androidenv.composeAndroidPackages { includeNDK = true; };
              ndk = "${sdk.ndk-bundle}/libexec/android-sdk/ndk-bundle";
            in
            pkgs.mkShell {
              packages = [
                (toolchain.override {
                  targets = [
                    "aarch64-linux-android"
                    "x86_64-linux-android"
                  ];
                })
                pkgs.cargo-ndk
              ];
              ANDROID_NDK_HOME = ndk;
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
              postInstall = ''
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
          default = s.syncroh;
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
            services.syncroh.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.syncroh;
          };
        default = self.homeManagerModules.syncroh;
      };

      formatter = forAllSystems (pkgs: pkgs.nixfmt);

      checks = forAllSystems (pkgs: {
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
          cross = s.cross.shell;
          android = s.android;
        }
      );
    };
}
