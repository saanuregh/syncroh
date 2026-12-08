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
            src = craneLib.cleanCargoSource ./.;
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
                  "x86_64-pc-windows-msvc"
                ];
              };
              # Rust target -> zig target for the C code in build scripts.
              zigTargets = {
                "aarch64-apple-darwin" = "aarch64-macos";
                "x86_64-apple-darwin" = "x86_64-macos";
                "x86_64-pc-windows-gnu" = "x86_64-windows-gnu";
              };
              wrapper =
                mode: rustTarget:
                pkgs.writeShellScript "zig-${mode}-${rustTarget}" ''
                  exec ${pkgs.bash}/bin/bash ${./nix/zig-cc.sh} ${mode} ${zigTargets.${rustTarget}} "$@"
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
              exports = pkgs.lib.concatStrings (
                pkgs.lib.mapAttrsToList (name: value: "export ${name}=${pkgs.lib.escapeShellArg value}\n") crossEnv
              );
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
              check = pkgs.writeShellApplication {
                name = "cross-check";
                runtimeInputs = [
                  crossToolchain
                  pkgs.zig
                  pkgs.stdenv.cc
                ];
                text = exports + ''
                  if [ ! -f crates/syncroh/Cargo.toml ]; then
                    echo "run this from the syncroh checkout" >&2
                    exit 1
                  fi
                  export RUSTFLAGS="-D warnings"
                  failed=0
                  results=()
                  for target in aarch64-apple-darwin x86_64-pc-windows-gnu; do
                    echo "cross check: $target"
                    if cargo check --locked --workspace --all-targets --target "$target"; then
                      results+=("$target: OK")
                    else
                      results+=("$target: FAILED")
                      failed=1
                    fi
                  done
                  printf 'cross check %s\n' "''${results[@]}"
                  exit "$failed"
                '';
              };
            };
        in
        {
          inherit toolchain cross;
          syncroh = craneLib.buildPackage (
            commonArgs
            // {
              inherit cargoArtifacts;
              cargoExtraArgs = "--locked -p syncroh";
              doCheck = false;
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
          default = s.syncroh;
        }
      );

      apps = forAllSystems (
        pkgs:
        let
          sweep = pkgs.writeShellApplication {
            name = "sim-sweep";
            runtimeInputs = [
              (setup pkgs).toolchain
              pkgs.stdenv.cc
            ];
            text = ''
              if [ ! -f crates/syncroh-core/tests/sim/main.rs ]; then
                echo "run this from the syncroh checkout" >&2
                exit 1
              fi
              export PROPTEST_CASES="''${PROPTEST_CASES:-16384}"
              for seed in default 1 7 77 99 31337 424242; do
                echo "sim sweep: seed $seed, $PROPTEST_CASES cases"
                if [ "$seed" = default ]; then
                  run=(env -u PROPTEST_RNG_SEED)
                else
                  run=(env PROPTEST_RNG_SEED="$seed")
                fi
                if ! "''${run[@]}" cargo test --locked --release -p syncroh-core --test sim; then
                  echo "sim sweep failed at seed $seed" >&2
                  exit 1
                fi
              done
              echo "sim sweep passed"
            '';
          };
        in
        {
          cross-check = {
            type = "app";
            program = "${(setup pkgs).cross.check}/bin/cross-check";
            meta.description = "Check the workspace for macOS and Windows with zig as the C compiler";
          };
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
            services.syncroh.package =
              lib.mkDefault
                self.packages.${pkgs.stdenv.hostPlatform.system}.syncroh;
          };
        default = self.nixosModules.syncroh;
      };

      homeManagerModules = {
        syncroh =
          { lib, pkgs, ... }:
          {
            imports = [ ./nix/hm-module.nix ];
            services.syncroh.package =
              lib.mkDefault
                self.packages.${pkgs.stdenv.hostPlatform.system}.syncroh;
          };
        default = self.homeManagerModules.syncroh;
      };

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
        syncroh-home = import ./nix/vm-home.nix {
          inherit pkgs;
          homeManager = home-manager.nixosModules.home-manager;
          module = self.homeManagerModules.syncroh;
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
        }
      );
    };
}
