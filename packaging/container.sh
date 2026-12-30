#!/usr/bin/env bash
# packaging/container.sh debian|arch|fedora [IMAGE]   builds that package in a
# container, into dist/. Needs docker, or podman with ENGINE=podman. IMAGE picks another release,
# such as ubuntu:26.04: a package needs a system at least as new as where it was built.
set -euo pipefail
cd "$(dirname "$0")/.."
kind=${1:?usage: container.sh debian|arch|fedora [IMAGE]}
case $kind in
debian) image=debian:13 setup='apt-get update && apt-get install -y git ca-certificates &&
    apt-get build-dep -y ./packaging' ;;
arch) image=archlinux:base-devel setup='pacman -Syu --noconfirm git &&
    (. packaging/arch/PKGBUILD && pacman -S --noconfirm --needed "${depends[@]}" "${makedepends[@]}")' ;;
fedora) image=fedora:latest setup='dnf install -y git-core rpm-build dnf-plugins-core &&
    dnf builddep -y packaging/fedora/fastwarden.spec' ;;
*) echo "unknown package: $kind" >&2; exit 2 ;;
esac
mkdir -p dist
# The repository is read-only in there, and only the package comes back.
exec "${ENGINE:-docker}" run --rm -v "$PWD:/repository:ro" -v "$PWD/dist:/dist" \
    -e KIND="$kind" -e SETUP="$setup" -e OWNER="$(id -u):$(id -g)" "${2:-$image}" bash -euc '
    git_setup() { git config --system --add safe.directory "*"; }
    cd /repository; eval "$SETUP"; git_setup
    # makepkg refuses to run as root.
    useradd -m builder
    su builder -c "git clone -q /repository ~/fastwarden && cd ~/fastwarden && packaging/package.sh $KIND"
    install -m644 -o "${OWNER%:*}" -g "${OWNER#*:}" ~builder/fastwarden/dist/* /dist'
