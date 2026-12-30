{
  description = "Fastwarden, a native desktop client for Bitwarden-compatible servers";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    # gpui 0.3 needs a newer stable compiler than nixpkgs ships.
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      rust-overlay,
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
      rust = pkgs: pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
    in
    {
      packages = forAllSystems (pkgs: rec {
        fastwarden = pkgs.callPackage ./packaging/nix/package.nix {
          rustPlatform = pkgs.makeRustPlatform {
            cargo = rust pkgs;
            rustc = rust pkgs;
          };
          rustToolchain = rust pkgs;
        };
        default = fastwarden;
      });

      homeModules.default =
        { pkgs, lib, ... }:
        {
          imports = [ ./packaging/nix/hm-module.nix ];
          programs.fastwarden.package =
            lib.mkDefault
              self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        };

      # `programs.fastwarden.systemUnlock = true` installs the polkit policy.
      nixosModules.default = ./packaging/nix/nixos-module.nix;

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            (rust pkgs)
            pkg-config
            cmake
            wayland
            libxkbcommon
            libxcb
            vulkan-loader
            fontconfig
            freetype
            dbus
            udev

            # Checks against a real server, in a headless compositor.
            vaultwarden
            sway-unwrapped
            grim
            wtype
            wl-clipboard
            foot
            imagemagick
            openssh
            python3
            sqlite
            jq
          ];
          LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath (
            with pkgs;
            [
              wayland
              vulkan-loader
              libxkbcommon
              fontconfig
              freetype
              libGL
            ]
          );
        };
      });
    };
}
