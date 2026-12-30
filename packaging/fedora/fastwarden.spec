# packaging/package.sh fedora builds it from the repository.
# The release profile strips the programs.
%global debug_package %{nil}
# C code in the crates does not link with GCC's LTO.
%global _lto_cflags %{nil}

Name:           fastwarden
Version:        0.1.0
Release:        1%{?dist}
Summary:        Native client for Bitwarden-compatible servers
License:        MPL-2.0
URL:            https://github.com/DavidutzDev/fastwarden
Source0:        %{url}/archive/v%{version}/%{name}-%{version}.tar.gz
ExclusiveArch:  x86_64 aarch64

BuildRequires:  cmake
BuildRequires:  gcc
BuildRequires:  gcc-c++
BuildRequires:  glibc-static
BuildRequires:  rustup
BuildRequires:  pkgconfig(fontconfig)
BuildRequires:  pkgconfig(freetype2)
BuildRequires:  pkgconfig(wayland-client)
BuildRequires:  pkgconfig(xkbcommon)
BuildRequires:  systemd-rpm-macros

# Opened while running, so rpm does not find them.
Requires:       fontconfig
Requires:       libglvnd-egl
Requires:       libwayland-client
Requires:       libwayland-egl
Requires:       vulkan-loader
Recommends:     gnome-keyring
Recommends:     mesa-vulkan-drivers
Recommends:     polkit
Recommends:     xdg-desktop-portal

%description
Fastwarden opens the vault of a Bitwarden or Vaultwarden account on the desktop,
and keeps an encrypted copy that also opens offline. It serves the SSH keys in
the vault to ssh and git, and unlocks the official Bitwarden browser extension.

Bitwarden, Inc. does not make or endorse it.

%prep
%autosetup

%build
# Fedora's package only brings the installer.
export PATH="$HOME/.cargo/bin:$PATH"
command -v cargo >/dev/null || rustup-init -y --profile minimal --default-toolchain none
packaging/compile.sh

%install
DESTDIR=%{buildroot} PREFIX=%{_prefix} LIBEXECDIR=%{_libexecdir} packaging/install.sh

%files
%license %{_datadir}/licenses/%{name}/
%{_bindir}/fastwarden
%{_libexecdir}/fastwarden/
%{_userunitdir}/fastwarden.service
%{_datadir}/applications/org.fastwarden.Fastwarden.desktop
%{_metainfodir}/org.fastwarden.Fastwarden.metainfo.xml
%{_datadir}/polkit-1/actions/org.fastwarden.Fastwarden.policy
%{_datadir}/icons/hicolor/*/apps/org.fastwarden.Fastwarden*.svg

%changelog
* Wed Dec 30 2026 David Gheghea <david.gheghea@unxwares.com> - 0.1.0-1
- First version
