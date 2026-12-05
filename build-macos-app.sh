#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/native-gui"
cargo build --release
APP_DIR="../Hajimi.app/Contents"
mkdir -p "$APP_DIR/MacOS" "$APP_DIR/Resources"
cp ../target/release/Hajimi-Desktop "$APP_DIR/MacOS/Hajimi-Desktop" 2>/dev/null || cp target/release/Hajimi-Desktop "$APP_DIR/MacOS/Hajimi-Desktop"
cat << 'PLIST' > "$APP_DIR/Info.plist"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key><string>Hajimi-Desktop</string>
    <key>CFBundleIdentifier</key><string>dev.hajimi.desktop</string>
    <key>CFBundleName</key><string>Hajimi</string>
    <key>CFBundleShortVersionString</key><string>0.9.4</string>
    <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
echo "Built macOS Hajimi.app v0.9.4 successfully!"
