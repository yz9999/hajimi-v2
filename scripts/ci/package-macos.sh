#!/usr/bin/env bash
# Package macOS .app bundles into .dmg images (Universal / arm64 / Intel).
# Expects binaries built for aarch64-apple-darwin and x86_64-apple-darwin.
# Optional env:
#   VERSION                  defaults to core/Cargo.toml version
#   MACOS_SIGN_IDENTITY      e.g. "Developer ID Application: Name (TEAMID)"; default "-" (ad-hoc)
#   MACOS_NOTARY_PROFILE     notarytool keychain profile; when set, dmg is notarized & stapled
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

VERSION="${VERSION:-$(grep -m1 -E '^version[[:space:]]*=' core/Cargo.toml | cut -d'"' -f2)}"
SIGN_ID="${MACOS_SIGN_IDENTITY:--}"
BUNDLE_ID="com.yz9999.hajimi.desktop"
OUT="release-installer"
mkdir -p "$OUT" universal-bins

# Generate genuine multi-resolution Retina AppIcon.icns from 256x256 hajimi_logo.png
ICONSET_DIR="universal-bins/AppIcon.iconset"
ICNS_OUT="universal-bins/AppIcon.icns"
rm -rf "$ICONSET_DIR" "$ICNS_OUT"
mkdir -p "$ICONSET_DIR"
for SZ in 16 32 128 256 512; do
  SZ2=$((SZ * 2))
  sips -s format png -z "$SZ"  "$SZ"  ui/assets/images/hajimi_logo.png --out "${ICONSET_DIR}/icon_${SZ}x${SZ}.png" >/dev/null
  sips -s format png -z "$SZ2" "$SZ2" ui/assets/images/hajimi_logo.png --out "${ICONSET_DIR}/icon_${SZ}x${SZ}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET_DIR" -o "$ICNS_OUT"

package_dmg() {
  local VARIANT="$1" GUI_BIN="$2" DAEMON_BIN="$3"
  local STAGE="dmg-${VARIANT}"
  local APP="${STAGE}/Hajimi.app"
  rm -rf "$STAGE"
  mkdir -p "${APP}/Contents/MacOS" "${APP}/Contents/Resources"
  install -m 0755 "${GUI_BIN}"    "${APP}/Contents/MacOS/Hajimi-Desktop"
  install -m 0755 "${DAEMON_BIN}" "${APP}/Contents/MacOS/hajimi-daemon"
  install -m 0644 "${ICNS_OUT}"   "${APP}/Contents/Resources/AppIcon.icns"
  cp ui/assets/images/hajimi_logo.png "${APP}/Contents/Resources/hajimi_logo.png"
  cat > "${APP}/Contents/Info.plist" << PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>Hajimi-Desktop</string>
  <key>CFBundleIdentifier</key><string>${BUNDLE_ID}</string>
  <key>CFBundleName</key><string>Hajimi Desktop</string>
  <key>CFBundleDisplayName</key><string>哈基米 Hajimi</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundleIconName</key><string>AppIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleVersion</key><string>${VERSION}</string>
  <key>CFBundleShortVersionString</key><string>${VERSION}</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
  # Sign inner executables first, then the bundle (no --deep: deprecated for signing).
  local SIGN_OPTS=(--force --timestamp=none --sign "${SIGN_ID}")
  if [[ "${SIGN_ID}" != "-" ]]; then SIGN_OPTS=(--force --options runtime --timestamp --sign "${SIGN_ID}"); fi
  codesign "${SIGN_OPTS[@]}" "${APP}/Contents/MacOS/hajimi-daemon"
  codesign "${SIGN_OPTS[@]}" "${APP}/Contents/MacOS/Hajimi-Desktop"
  codesign "${SIGN_OPTS[@]}" "${APP}"
  codesign --verify --strict --verbose=2 "${APP}"

  ln -s /Applications "${STAGE}/Applications"
  local DMG="${OUT}/Hajimi-Desktop-v${VERSION}-macOS-14+-${VARIANT}.dmg"
  hdiutil create -volname "Hajimi Desktop v${VERSION} (${VARIANT})" \
    -srcfolder "${STAGE}" -ov -format UDZO "${DMG}"

  if [[ -n "${MACOS_NOTARY_PROFILE:-}" && "${SIGN_ID}" != "-" ]]; then
    codesign --force --sign "${SIGN_ID}" "${DMG}"
    xcrun notarytool submit "${DMG}" --keychain-profile "${MACOS_NOTARY_PROFILE}" --wait
    xcrun stapler staple "${DMG}"
  fi
}

A_GUI=native-gui/target/aarch64-apple-darwin/release/Hajimi-Desktop
X_GUI=native-gui/target/x86_64-apple-darwin/release/Hajimi-Desktop
A_DMN=daemon/target/aarch64-apple-darwin/release/hajimi-daemon
X_DMN=daemon/target/x86_64-apple-darwin/release/hajimi-daemon

lipo -create "$A_GUI" "$X_GUI" -output universal-bins/Hajimi-Desktop
lipo -create "$A_DMN" "$X_DMN" -output universal-bins/hajimi-daemon

package_dmg "Universal" universal-bins/Hajimi-Desktop universal-bins/hajimi-daemon
package_dmg "arm64"     "$A_GUI" "$A_DMN"
package_dmg "intel-x64" "$X_GUI" "$X_DMN"

(cd "$OUT" && shasum -a 256 ./*.dmg > SHA256SUMS-macos-14plus.txt)
ls -lh "$OUT"
