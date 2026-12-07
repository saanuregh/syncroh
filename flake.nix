{
  description = "syncroh, post-quantum peer-to-peer file sync over iroh.";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    crane.url = "github:ipetkov/crane";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      crane,
      rust-overlay,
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
        in
        {
          inherit toolchain;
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
      );
    };
}
