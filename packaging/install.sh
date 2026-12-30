#!/usr/bin/env bash
# packaging/install.sh   installs what compile.sh built, and every file around it.
# All packages use it, so a new file is added here only.
#
#   DESTDIR      put in front of every path, for packages
#   PREFIX       /usr/local
#   LIBEXECDIR   $PREFIX/libexec
#   LICENSEDIR   $PREFIX/share/licenses/fastwarden
#   PROGRAM      the program, or empty if something else installs it
#   PROXY        the program that browsers start
set -euo pipefail
cd "$(dirname "$0")/.."
target=${CARGO_TARGET_DIR:-target}/release
prefix=${PREFIX:-/usr/local}
root=${DESTDIR:-}$prefix
program=${PROGRAM-$target/fastwarden}

[ -z "$program" ] || install -Dm755 "$program" "$root/bin/fastwarden"
install -Dm755 "${PROXY:-$target/fastwarden-browser-proxy}" \
    "${DESTDIR:-}${LIBEXECDIR:-$prefix/libexec}/fastwarden/fastwarden-browser-proxy"

install -d "$root/lib/systemd/user"
sed "s|^ExecStart=fastwarden|ExecStart=$prefix/bin/fastwarden|" packaging/fastwarden.service \
    >"$root/lib/systemd/user/fastwarden.service"
chmod 644 "$root/lib/systemd/user/fastwarden.service"

share=$root/share
install -Dm644 packaging/org.fastwarden.Fastwarden.desktop -t "$share/applications"
install -Dm644 packaging/org.fastwarden.Fastwarden.metainfo.xml -t "$share/metainfo"
install -Dm644 packaging/polkit/org.fastwarden.Fastwarden.policy -t "$share/polkit-1/actions"
install -Dm644 assets/logo/org.fastwarden.Fastwarden.svg -t "$share/icons/hicolor/scalable/apps"
install -Dm644 assets/logo/*-symbolic.svg -t "$share/icons/hicolor/symbolic/apps"
install -Dm644 LICENSE assets/licenses.txt \
    -t "${DESTDIR:-}${LICENSEDIR:-$prefix/share/licenses/fastwarden}"
