#!/usr/bin/env bash
# packaging/compile.sh   builds the two programs that install.sh installs.
# Needs the Rust version in rust-toolchain.toml. rustup fetches it by itself.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$PWD/target}
cargo build --release --locked -p fastwarden

# Static, because browsers in a Flatpak run a copy of it, without the system's
# libraries. The target has to be named, or the flag also reaches build scripts.
host=$(rustc -vV | sed -n 's/^host: //p')
RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=+crt-static" \
    cargo build --release --locked -p fastwarden-browser-proxy --target "$host"
install -Dm755 "$CARGO_TARGET_DIR/$host/release/fastwarden-browser-proxy" \
    "$CARGO_TARGET_DIR/release/fastwarden-browser-proxy"
