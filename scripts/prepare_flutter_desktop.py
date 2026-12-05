#!/usr/bin/env python3
import re
import subprocess
import sys
from pathlib import Path

ENTITLEMENTS_XML = '''<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.app-sandbox</key>
    <false/>
    <key>com.apple.security.cs.allow-jit</key>
    <true/>
    <key>com.apple.security.network.client</key>
    <true/>
    <key>com.apple.security.network.server</key>
    <true/>
</dict>
</plist>
'''

def patch_linux_cmake(cmake_file: Path) -> None:
    if not cmake_file.exists():
        return
    txt = cmake_file.read_text(encoding="utf-8")
    flag = "-Wno-error=deprecated-declarations"
    if flag not in txt:
        txt = txt.replace(
            "target_compile_options(${TARGET} PRIVATE -Wall -Werror)",
            "target_compile_options(${TARGET} PRIVATE -Wall -Werror -Wno-error=deprecated-declarations)",
        )
        cmake_file.write_text(txt, encoding="utf-8")
        print("[prepare] Patched Linux CMakeLists.txt with -Wno-error=deprecated-declarations")

def patch_macos_deployment_target(macos_dir: Path) -> None:
    if not macos_dir.exists():
        return
    podfile = macos_dir / "Podfile"
    if podfile.exists():
        ptxt = podfile.read_text(encoding="utf-8")
        ptxt = re.sub(r"platform\s+:osx,\s*['\"]10\.\d+['\"]", "platform :osx, '11.0'", ptxt)
        podfile.write_text(ptxt, encoding="utf-8")
    pbx = macos_dir / "Runner.xcodeproj/project.pbxproj"
    if pbx.exists():
        btxt = pbx.read_text(encoding="utf-8")
        btxt = re.sub(r"MACOSX_DEPLOYMENT_TARGET\s*=\s*10\.\d+;", "MACOSX_DEPLOYMENT_TARGET = 11.0;", btxt)
        pbx.write_text(btxt, encoding="utf-8")
    for ent_name in ["DebugProfile.entitlements", "Release.entitlements"]:
        ent = macos_dir / "Runner" / ent_name
        if ent.parent.exists():
            ent.write_text(ENTITLEMENTS_XML, encoding="utf-8")
    print("[prepare] Patched macOS deployment target (11.0) and entitlements")

def main() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    ui_dir = repo_root / "ui"

    if "--self-test-patches" in sys.argv:
        tmp = Path(sys.argv[sys.argv.index("--self-test-patches") + 1])
        patch_linux_cmake(tmp / "linux/CMakeLists.txt")
        patch_macos_deployment_target(tmp / "macos")
        return

    flutter_bin = "flutter.bat" if sys.platform.startswith("win") else "flutter"

    # Backup authored files so `flutter create` can never overwrite them
    saved_files = {}
    for rel in [
        "pubspec.yaml",
        "lib/main.dart",
        "test/widget_test.dart",
    ]:
        fp = ui_dir / rel
        if fp.exists():
            saved_files[fp] = fp.read_bytes()

    need_create = not (
        (ui_dir / "windows/runner/main.cpp").exists()
        and (ui_dir / "linux/CMakeLists.txt").exists()
        and (ui_dir / "macos/Runner.xcodeproj/project.pbxproj").exists()
    )
    if need_create:
        subprocess.run(
            [
                flutter_bin,
                "create",
                "--platforms=windows,macos,linux",
                "--org",
                "org.yz9999",
                "--project-name",
                "hajimi_desktop_ui",
                ".",
            ],
            cwd=str(ui_dir),
            check=True,
        )
        for fp, raw in saved_files.items():
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_bytes(raw)

    patch_linux_cmake(ui_dir / "linux/CMakeLists.txt")
    patch_macos_deployment_target(ui_dir / "macos")

if __name__ == "__main__":
    main()
