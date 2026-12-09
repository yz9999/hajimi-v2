#!/usr/bin/env bash
# Hajimi Desktop — local multi-arch release builder (macOS / Linux host)
# - macOS 14.0+ : Intel (x86_64) + Apple Silicon (arm64) + Universal .dmg
# - Linux       : host arch (.deb & Portable .tar.gz)
# Windows builds: run scripts/build-windows-release.ps1 on Windows.
#
# Artifacts are written to ./release-installer
# Set SKIP_TESTS=1 to skip the test suite.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"
VERSION="$(grep -m1 -E '^version[[:space:]]*=' core/Cargo.toml | cut -d'"' -f2)"
export VERSION

if ! command -v cargo >/dev/null 2>&1; then
  echo "ERROR: Rust 'cargo' toolchain not found. Install via: https://rustup.rs"
  exit 1
fi

if [[ "${SKIP_TESTS:-0}" != "1" ]]; then
  echo "==> [1/3] Running test suites (core / daemon / native-gui)..."
  cargo test --manifest-path core/Cargo.toml --workspace
  cargo test --manifest-path daemon/Cargo.toml --workspace
  cargo test --manifest-path native-gui/Cargo.toml
fi

HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"

case "$HOST_OS" in
  Darwin)
    echo "==> [2/3] Building macOS 14.0+ arm64 + x86_64 (v${VERSION})..."
    export MACOSX_DEPLOYMENT_TARGET="14.0"
    rustup target add aarch64-apple-darwin x86_64-apple-darwin
    for T in aarch64-apple-darwin x86_64-apple-darwin; do
      cargo build --manifest-path daemon/Cargo.toml --bin hajimi-daemon --release --target "$T"
      cargo build --manifest-path native-gui/Cargo.toml --release --target "$T"
    done
    bash scripts/ci/package-macos.sh
    ;;
  Linux)
    if [[ "$HOST_ARCH" == "aarch64" || "$HOST_ARCH" == "arm64" ]]; then
      DEB_ARCH="arm64"; ARCH_LBL="arm64"
    else
      DEB_ARCH="amd64"; ARCH_LBL="x64"
    fi
    echo "==> [2/3] Building Linux ${ARCH_LBL} (v${VERSION})..."
    cargo build --manifest-path core/Cargo.toml --bin hajimi-core --release
    cargo build --manifest-path daemon/Cargo.toml --bin hajimi-daemon --release
    cargo build --manifest-path native-gui/Cargo.toml --release
    if command -v dpkg-deb >/dev/null 2>&1; then
      bash scripts/ci/package-linux.sh "$DEB_ARCH" "$ARCH_LBL"
    else
      echo "dpkg-deb not found; skipping .deb packaging. Binaries are in */target/release."
    fi
    ;;
  *)
    echo "Unsupported host OS: $HOST_OS (use scripts/build-windows-release.ps1 on Windows)"
    exit 1
    ;;
esac

echo "==> [3/3] Artifacts ready in ${ROOT_DIR}/release-installer"
