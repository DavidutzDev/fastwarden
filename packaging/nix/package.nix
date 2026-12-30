# Call it with a `rustPlatform` made from the toolchain in rust-toolchain.toml:
# nixpkgs may ship an older compiler than gpui needs.
{
  lib,
  rustPlatform,
  removeReferencesTo,
  # What `rustPlatform` was made with.
  rustToolchain,
  pkg-config,
  cmake,
  fontconfig,
  freetype,
  glibc,
  libGL,
  libxkbcommon,
  udev,
  vulkan-loader,
  sqlite,
  wayland,
}:

let
  root = ../..;
  common = {
    version = (lib.importTOML (root + "/Cargo.toml")).workspace.package.version;
    src = lib.fileset.toSource {
      inherit root;
      fileset = lib.fileset.unions [
        (root + "/Cargo.toml")
        (root + "/Cargo.lock")
        (root + "/LICENSE")
        (root + "/assets")
        (root + "/crates")
        (root + "/packaging")
      ];
    };
    cargoLock.lockFile = root + "/Cargo.lock";
    # The tests start compositors, buses and ssh servers.
    doCheck = false;
    # Messages of the standard library name its source files, which would keep the
    # whole compiler installed.
    disallowedReferences = [ rustToolchain ];
  };
  forgetToolchain = "remove-references-to -t ${rustToolchain}";

  # Static, because browsers in a Flatpak run a copy without access to the store.
  proxy = rustPlatform.buildRustPackage (
    common
    // {
      pname = "fastwarden-browser-proxy";
      cargoBuildFlags = [
        "-p"
        "fastwarden-browser-proxy"
      ];
      nativeBuildInputs = [ removeReferencesTo ];
      buildInputs = [ glibc.static ];
      postFixup = "${forgetToolchain} $out/bin/fastwarden-browser-proxy";
      env.RUSTFLAGS = "-C target-feature=+crt-static";
      meta.mainProgram = "fastwarden-browser-proxy";
    }
  );

  # Opened while running, so the linker does not record them.
  runtimeLibraries = [
    libGL
    libxkbcommon
    vulkan-loader
    wayland
  ];
in
rustPlatform.buildRustPackage (
  common
  // {
    pname = "fastwarden";
    cargoBuildFlags = [
      "-p"
      "fastwarden"
    ];

    nativeBuildInputs = [
      pkg-config
      cmake
      removeReferencesTo
    ];
    buildInputs = [
      fontconfig
      freetype
      sqlite
      udev
    ]
    ++ runtimeLibraries;

    # cargoSetupHook asks for a system copy of aws-lc. The crate brings the
    # version it was tested with.
    preBuild = "export AWS_LC_SYS_USE_SYSTEM=0";

    postInstall = ''
      PROGRAM= PROXY=${lib.getExe proxy} PREFIX=$out bash packaging/install.sh
    '';

    postFixup = ''
      ${forgetToolchain} $out/bin/fastwarden
      patchelf --add-rpath ${lib.makeLibraryPath runtimeLibraries} $out/bin/fastwarden
    '';

    passthru = { inherit proxy; };

    meta = {
      description = "Native desktop client for Bitwarden-compatible servers";
      license = lib.licenses.mpl20;
      platforms = lib.platforms.linux;
      mainProgram = "fastwarden";
    };
  }
)
