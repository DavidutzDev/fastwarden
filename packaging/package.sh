#!/usr/bin/env bash
# packaging/package.sh debian|arch|fedora   builds the package of the distribution
# it runs on, from the last commit, into dist/. container.sh does the same on any
# distribution.
set -euo pipefail
cd "$(dirname "$0")/.."
kind=${1:?usage: package.sh debian|arch|fedora}
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)
dist=$PWD/dist
work=$(mktemp -d "${TMPDIR:-/tmp}/fastwarden-$kind.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir -p "$dist"

same_version() { # FILE PATTERN
    grep -q "$2" "$1" || { echo "$1 is not at version $version" >&2; exit 1; }
}
archive() { git archive --format=tar.gz --prefix="fastwarden-$version/" -o "$1" HEAD; }

case $kind in
debian)
    same_version packaging/debian/changelog "^fastwarden ($version-"
    archive "$work/source.tar.gz"
    tar -xf "$work/source.tar.gz" -C "$work"
    cd "$work/fastwarden-$version"
    cp -r packaging/debian debian
    dpkg-buildpackage --build=binary --no-sign
    cp "$work"/fastwarden_*.deb "$dist"
    ;;
arch)
    same_version packaging/arch/PKGBUILD "^pkgver=$version$"
    archive "$work/fastwarden-$version.tar.gz"
    cp packaging/arch/PKGBUILD "$work"
    cd "$work"
    # The archive comes from here and not from the internet, so it has no sum.
    sed -i -e "s|^source=.*|source=('fastwarden-$version.tar.gz')|" \
        -e "s|^sha256sums=.*|sha256sums=('SKIP')|" PKGBUILD
    PKGDEST=$dist makepkg --force
    ;;
fedora)
    same_version packaging/fedora/fastwarden.spec "^Version: *$version$"
    archive "$work/fastwarden-$version.tar.gz"
    rpmbuild -bb --define "_topdir $work/rpm" --define "_sourcedir $work" \
        packaging/fedora/fastwarden.spec
    cp "$work"/rpm/RPMS/*/*.rpm "$dist"
    ;;
*)
    echo "unknown package: $kind" >&2
    exit 2
    ;;
esac
ls -l "$dist"
