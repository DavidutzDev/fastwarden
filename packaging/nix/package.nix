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
      install -Dm755 ${lib.getExe proxy} $out/libexec/fastwarden/fastwarden-browser-proxy
      install -Dm644 packaging/fastwarden.service -t $out/lib/systemd/user
      substituteInPlace $out/lib/systemd/user/fastwarden.service \
        --replace-fail "ExecStart=fastwarden" "ExecStart=$out/bin/fastwarden"
      install -Dm644 packaging/org.fastwarden.Fastwarden.desktop -t $out/share/applications
      install -Dm644 packaging/org.fastwarden.Fastwarden.metainfo.xml -t $out/share/metainfo
      install -Dm644 packaging/polkit/org.fastwarden.Fastwarden.policy -t $out/share/polkit-1/actions
      install -Dm644 assets/logo/org.fastwarden.Fastwarden.svg -t $out/share/icons/hicolor/scalable/apps
      install -Dm644 assets/logo/*-symbolic.svg -t $out/share/icons/hicolor/symbolic/apps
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
