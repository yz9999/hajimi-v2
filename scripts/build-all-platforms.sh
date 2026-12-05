#!/usr/bin/env bash
# Hajimi Desktop v0.9.4 — Turn-Key Multi-Arch Release Builder
# - macOS 14.0+ : Intel (x86_64) + Apple Silicon (arm64) + Universal .dmg
# - Linux       : x64 (amd64) + arm64 (.deb & Portable .tar.gz)
# - Windows     : x64 + arm64 cross-build via cargo-zigbuild when CROSS_WINDOWS=1
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="0.9.4"
DIST_DIR="$ROOT_DIR/dist-v${VERSION}"

mkdir -p "$DIST_DIR"

if ! command -v cargo >/dev/null 2>&1; then
  echo "ERROR: Rust 'cargo' toolchain not found. Install via: https://rustup.rs"
  exit 1
fi

echo "==> [1/3] Running Pure-Rust 19-Protocol Workspace Unit & Wire-Vector Tests..."
(cd "$ROOT_DIR/core" && cargo test --workspace --release)
(cd "$ROOT_DIR/daemon" && cargo test --workspace)

HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"

case "$HOST_OS" in
  Darwin)
    echo "==> [2/3] Building macOS 14.0+ Intel (x86_64) + Apple Silicon (arm64) + Universal..."
    export MACOSX_DEPLOYMENT_TARGET="14.0"
    export CMAKE_OSX_DEPLOYMENT_TARGET="14.0"
    rustup target add aarch64-apple-darwin x86_64-apple-darwin

    (cd "$ROOT_DIR/daemon" && cargo build --release --target aarch64-apple-darwin && cargo build --release --target x86_64-apple-darwin)
    (cd "$ROOT_DIR/native-gui" && cargo build --release --target aarch64-apple-darwin && cargo build --release --target x86_64-apple-darwin)

    UNI_DIR="$DIST_DIR/universal-tmp"
    mkdir -p "$UNI_DIR"
    lipo -create \
      "$ROOT_DIR/native-gui/target/aarch64-apple-darwin/release/Hajimi-Desktop" \
      "$ROOT_DIR/native-gui/target/x86_64-apple-darwin/release/Hajimi-Desktop" \
      -output "$UNI_DIR/Hajimi-Desktop"
    lipo -create \
      "$ROOT_DIR/daemon/target/aarch64-apple-darwin/release/hajimi-daemon" \
      "$ROOT_DIR/daemon/target/x86_64-apple-darwin/release/hajimi-daemon" \
      -output "$UNI_DIR/hajimi-daemon"

    build_mac_dmg() {
      local VARIANT="$1"
      local GUI_BIN="$2"
      local DAEMON_BIN="$3"
      local STAGE="$DIST_DIR/dmg-${VARIANT}"
      mkdir -p "$STAGE/Hajimi.app/Contents/MacOS" "$STAGE/Hajimi.app/Contents/Resources"
      cp "$GUI_BIN" "$STAGE/Hajimi.app/Contents/MacOS/Hajimi-Desktop"
      cp "$DAEMON_BIN" "$STAGE/Hajimi.app/Contents/MacOS/hajimi-daemon"
      chmod +x "$STAGE/Hajimi.app/Contents/MacOS/"*
      cp "$ROOT_DIR/ui/assets/images/hajimi_logo.png" "$STAGE/Hajimi.app/Contents/Resources/hajimi_logo.png"
      cat << PLIST > "$STAGE/Hajimi.app/Contents/Info.plist"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>Hajimi-Desktop</string>
  <key>CFBundleIdentifier</key><string>com.yz9999.hajimi.desktop</string>
  <key>CFBundleName</key><string>Hajimi Desktop</string>
  <key>CFBundleDisplayName</key><string>哈基米 Hajimi</string>
  <key>CFBundleVersion</key><string>${VERSION}</string>
  <key>CFBundleShortVersionString</key><string>${VERSION}</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
      codesign --force --deep --sign - "$STAGE/Hajimi.app"
      ln -sf /Applications "$STAGE/Applications"
      hdiutil create -volname "Hajimi Desktop v${VERSION} (${VARIANT})" \
        -srcfolder "$STAGE" -ov -format UDZO \
        "$DIST_DIR/Hajimi-Desktop-v${VERSION}-macOS-14+-${VARIANT}.dmg"
      rm -rf "$STAGE"
    }

    build_mac_dmg "Universal" "$UNI_DIR/Hajimi-Desktop" "$UNI_DIR/hajimi-daemon"
    build_mac_dmg "arm64" "$ROOT_DIR/native-gui/target/aarch64-apple-darwin/release/Hajimi-Desktop" "$ROOT_DIR/daemon/target/aarch64-apple-darwin/release/hajimi-daemon"
    build_mac_dmg "intel-x64" "$ROOT_DIR/native-gui/target/x86_64-apple-darwin/release/Hajimi-Desktop" "$ROOT_DIR/daemon/target/x86_64-apple-darwin/release/hajimi-daemon"
    rm -rf "$UNI_DIR"
    ;;

  Linux)
    if [[ "$HOST_ARCH" == "aarch64" || "$HOST_ARCH" == "arm64" ]]; then
      ARCH_LBL="arm64"
      DEB_ARCH="arm64"
    else
      ARCH_LBL="x64"
      DEB_ARCH="amd64"
    fi
    echo "==> [2/3] Building Native Linux ${ARCH_LBL} (${DEB_ARCH})..."
    (cd "$ROOT_DIR/core" && cargo build --release --workspace)
    (cd "$ROOT_DIR/daemon" && cargo build --release --workspace)
    (cd "$ROOT_DIR/native-gui" && cargo build --release)

    PORT_NAME="Hajimi-Desktop-v${VERSION}-Linux-${ARCH_LBL}"
    mkdir -p "$DIST_DIR/$PORT_NAME"
    cp "$ROOT_DIR/native-gui/target/release/Hajimi-Desktop" "$DIST_DIR/$PORT_NAME/"
    cp "$ROOT_DIR/daemon/target/release/hajimi-daemon" "$DIST_DIR/$PORT_NAME/"
    cp "$ROOT_DIR/core/target/release/hajimi-core" "$DIST_DIR/$PORT_NAME/"
    cp "$ROOT_DIR/hajimi.example.conf" "$DIST_DIR/$PORT_NAME/hajimi.conf"
    tar -czf "$DIST_DIR/${PORT_NAME}-Portable.tar.gz" -C "$DIST_DIR" "$PORT_NAME"
    rm -rf "$DIST_DIR/$PORT_NAME"

    if command -v dpkg-deb >/dev/null 2>&1; then
      DEB_ROOT="$DIST_DIR/hajimi-desktop_${VERSION}_${DEB_ARCH}"
      mkdir -p "$DEB_ROOT/DEBIAN" "$DEB_ROOT/usr/bin" "$DEB_ROOT/usr/share/applications" "$DEB_ROOT/usr/share/pixmaps"
      cp "$ROOT_DIR/native-gui/target/release/Hajimi-Desktop" "$DEB_ROOT/usr/bin/hajimi-desktop"
      cp "$ROOT_DIR/daemon/target/release/hajimi-daemon" "$DEB_ROOT/usr/bin/hajimi-daemon"
      cp "$ROOT_DIR/core/target/release/hajimi-core" "$DEB_ROOT/usr/bin/hajimi-core"
      chmod 0755 "$DEB_ROOT/usr/bin/"*
      cp "$ROOT_DIR/ui/assets/images/tray_icon.png" "$DEB_ROOT/usr/share/pixmaps/hajimi-desktop.png"
      cat << CTL > "$DEB_ROOT/DEBIAN/control"
Package: hajimi-desktop
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Depends: libc6 (>= 2.31), libgl1, libx11-6, libxcursor1, libxi6, libxrandr2, libxkbcommon-x11-0
Maintainer: yz9999 <dev@hajimi.local>
Description: Hajimi Desktop v${VERSION} (${ARCH_LBL}) - Pure-Rust 19-Protocol Native Proxy Client
CTL
      dpkg-deb --build --root-owner-group "$DEB_ROOT" "$DIST_DIR/hajimi-desktop_${VERSION}_${DEB_ARCH}.deb"
      rm -rf "$DEB_ROOT"
    fi
    ;;
esac

echo "==> [3/3] Artifacts ready in ${DIST_DIR}:"
ls -lh "$DIST_DIR"
