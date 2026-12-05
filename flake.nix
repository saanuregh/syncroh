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
