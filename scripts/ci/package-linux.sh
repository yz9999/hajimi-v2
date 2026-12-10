#!/usr/bin/env bash
# Package Linux build outputs into .deb + portable .tar.gz
# Usage: scripts/ci/package-linux.sh <deb-arch: amd64|arm64> <label: x64|arm64>
# Requires: VERSION env (falls back to core/Cargo.toml), binaries already built in */target/release
set -euo pipefail

DEB_ARCH="${1:?deb arch required}"
ARCH_LBL="${2:?arch label required}"
ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

VERSION="${VERSION:-$(grep -m1 -E '^version[[:space:]]*=' core/Cargo.toml | cut -d'"' -f2)}"
PKG_NAME="hajimi-desktop_${VERSION}_${DEB_ARCH}"
PORT_NAME="Hajimi-Desktop-v${VERSION}-Linux-${ARCH_LBL}"
OUT="release-installer"

rm -rf "deb/${PKG_NAME}" "portable/${PORT_NAME}"
mkdir -p "$OUT" "portable/${PORT_NAME}"

DEB="deb/${PKG_NAME}"
mkdir -p "$DEB/DEBIAN" "$DEB/usr/bin" "$DEB/usr/share/applications" \
         "$DEB/usr/share/pixmaps" \
         "$DEB/usr/share/icons/hicolor/256x256/apps" \
         "$DEB/usr/share/icons/hicolor/64x64/apps" \
         "$DEB/usr/share/polkit-1/actions" \
         "$DEB/lib/udev/rules.d"

install -m 0755 native-gui/target/release/Hajimi-Desktop "$DEB/usr/bin/hajimi-desktop"
install -m 0755 daemon/target/release/hajimi-daemon      "$DEB/usr/bin/hajimi-daemon"
install -m 0755 core/target/release/hajimi-core          "$DEB/usr/bin/hajimi-core"
install -m 0644 ui/assets/images/hajimi_logo.png         "$DEB/usr/share/pixmaps/hajimi-desktop.png"
install -m 0644 ui/assets/images/hajimi_logo.png         "$DEB/usr/share/icons/hicolor/256x256/apps/hajimi-desktop.png"
install -m 0644 ui/assets/images/tray_icon.png           "$DEB/usr/share/icons/hicolor/64x64/apps/hajimi-desktop.png"
install -m 0644 daemon/packaging/linux/org.yz9999.hajimi.policy "$DEB/usr/share/polkit-1/actions/org.yz9999.hajimi.policy"
install -m 0644 daemon/packaging/linux/99-hajimi-tun.rules      "$DEB/lib/udev/rules.d/99-hajimi-tun.rules"

cat > "$DEB/usr/share/applications/hajimi-desktop.desktop" << DESKTOP
[Desktop Entry]
Name=Hajimi Desktop
Comment=Pure-Rust Cross-Platform Proxy Client (v${VERSION})
Exec=/usr/bin/hajimi-desktop
Icon=hajimi-desktop
StartupWMClass=hajimi-desktop
Terminal=false
Type=Application
Categories=Network;Security;
DESKTOP

cat > "$DEB/DEBIAN/control" << CTL
Package: hajimi-desktop
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Depends: libc6 (>= 2.31), libgl1, libx11-6, libxcursor1, libxi6, libxrandr2, libxkbcommon-x11-0
Maintainer: yz9999 <dev@hajimi.local>
Description: Hajimi Desktop v${VERSION} (${ARCH_LBL}) - Pure-Rust Native Proxy Client
CTL

# No systemd unit is shipped here: `hajimi-daemon --install-service` (triggered by the
# desktop app via Polkit on first TUN use) writes and enables the unit itself.
cat > "$DEB/DEBIAN/postinst" << 'POSTINST'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  if systemctl is-enabled hajimi-daemon.service >/dev/null 2>&1 && [ -x /usr/bin/hajimi-daemon ]; then
    /usr/bin/hajimi-daemon --install-service >/dev/null 2>&1 || true
  fi
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
fi
exit 0
POSTINST
cat > "$DEB/DEBIAN/prerm" << 'PRERM'
#!/bin/sh
set -e
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop hajimi-daemon.service >/dev/null 2>&1 || true
    systemctl disable hajimi-daemon.service >/dev/null 2>&1 || true
  fi
  if [ -x /usr/bin/hajimi-daemon ]; then
    /usr/bin/hajimi-daemon --uninstall-service >/dev/null 2>&1 || true
  fi
elif [ "$1" = "upgrade" ]; then
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop hajimi-daemon.service >/dev/null 2>&1 || true
  fi
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
fi
exit 0
PRERM
chmod 0755 "$DEB/DEBIAN/postinst" "$DEB/DEBIAN/prerm"

dpkg-deb --build --root-owner-group "$DEB" "$OUT/${PKG_NAME}.deb"

cp native-gui/target/release/Hajimi-Desktop "portable/${PORT_NAME}/"
cp daemon/target/release/hajimi-daemon      "portable/${PORT_NAME}/"
cp core/target/release/hajimi-core          "portable/${PORT_NAME}/"
cp ui/assets/images/hajimi_logo.png         "portable/${PORT_NAME}/hajimi-desktop.png"
cat > "portable/${PORT_NAME}/hajimi-desktop.desktop" << PORT_DESKTOP
[Desktop Entry]
Name=Hajimi Desktop
Comment=Pure-Rust Cross-Platform Proxy Client (v${VERSION})
Exec=./Hajimi-Desktop
Icon=hajimi-desktop
StartupWMClass=hajimi-desktop
Terminal=false
Type=Application
Categories=Network;Security;
PORT_DESKTOP
cp hajimi.example.conf                      "portable/${PORT_NAME}/hajimi.conf"
cp LICENSE THIRD_PARTY_NOTICES.txt          "portable/${PORT_NAME}/" 2>/dev/null || true
tar -czf "$OUT/${PORT_NAME}-Portable.tar.gz" -C portable "${PORT_NAME}"

(cd "$OUT" && sha256sum ./*.deb ./*.tar.gz > "SHA256SUMS-linux-${ARCH_LBL}.txt")
echo "Linux ${ARCH_LBL} artifacts:"; ls -lh "$OUT"
