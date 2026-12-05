#!/usr/bin/env python3
"""Builds Debian/Ubuntu `.deb` installer (`hajimi-desktop_0.5.1_amd64.deb`)
for the Unified 3-OS Hajimi GPU Desktop Client (`Hajimi-Desktop` + `hajimi-daemon` + `libhajimi_core.so`).
"""
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STAGE = ROOT / "native-gui" / "target" / "deb_stage" / "hajimi-desktop_0.5.1_amd64"


def write_exec(path: Path, content: str, mode: int = 0o755) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    os.chmod(path, mode)


def main() -> int:
    gui_bin = ROOT / "native-gui" / "target" / "release" / "Hajimi-Desktop"
    core_so = ROOT / "core" / "target" / "release" / "libhajimi_core.so"
    daemon_bin = ROOT / "daemon" / "target" / "release" / "hajimi-daemon"
    out_dir = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else (ROOT / "native-gui" / "target")
    out_dir.mkdir(parents=True, exist_ok=True)

    for req in [gui_bin, core_so, daemon_bin]:
        if not req.is_file():
            raise SystemExit(f"Missing required binary: {req}")

    if STAGE.exists():
        shutil.rmtree(STAGE)

    opt_app = STAGE / "opt" / "hajimi-desktop"
    (opt_app / "lib").mkdir(parents=True, exist_ok=True)
    shutil.copy2(gui_bin, opt_app / "Hajimi-Desktop")
    subprocess.run(["strip", "--strip-debug", str(opt_app / "Hajimi-Desktop")], check=False)
    os.chmod(opt_app / "Hajimi-Desktop", 0o755)
    shutil.copy2(core_so, opt_app / "lib" / "libhajimi_core.so")
    shutil.copy2(daemon_bin, opt_app / "hajimi-daemon")
    os.chmod(opt_app / "hajimi-daemon", 0o755)
    shutil.copy2(ROOT / "hajimi.example.conf", opt_app / "hajimi.conf")

    usr_lib_dir = STAGE / "usr" / "lib" / "hajimi-desktop"
    usr_lib_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(daemon_bin, usr_lib_dir / "hajimi-daemon")
    os.chmod(usr_lib_dir / "hajimi-daemon", 0o755)

    usr_local_bin = STAGE / "usr" / "local" / "bin"
    usr_local_bin.mkdir(parents=True, exist_ok=True)
    shutil.copy2(daemon_bin, usr_local_bin / "hajimi-daemon")
    os.chmod(usr_local_bin / "hajimi-daemon", 0o755)

    write_exec(
        STAGE / "usr" / "bin" / "hajimi-desktop",
        "#!/bin/sh\nexec /opt/hajimi-desktop/Hajimi-Desktop \"$@\"\n",
        0o755,
    )

    polkit_src = ROOT / "daemon" / "packaging" / "linux" / "org.yz9999.hajimi.policy"
    if polkit_src.is_file():
        polkit_dst = STAGE / "usr" / "share" / "polkit-1" / "actions" / "org.yz9999.hajimi.policy"
        polkit_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(polkit_src, polkit_dst)

    unit_src = ROOT / "daemon" / "packaging" / "linux" / "hajimi-daemon.service"
    if unit_src.is_file():
        unit_dst = STAGE / "lib" / "systemd" / "system" / "hajimi-daemon.service"
        unit_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(unit_src, unit_dst)

    icon_src = ROOT / "ui" / "assets" / "images" / "hajimi_logo.png"
    if icon_src.is_file():
        icon_dst = STAGE / "usr" / "share" / "icons" / "hicolor" / "256x256" / "apps" / "hajimi-desktop.png"
        icon_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(icon_src, icon_dst)

    write_exec(
        STAGE / "usr" / "share" / "applications" / "hajimi-desktop.desktop",
        """[Desktop Entry]
Name=Hajimi Desktop (哈基米)
Comment=Pure-Rust 18-Protocol Unified Cross-Platform Client
Exec=/usr/bin/hajimi-desktop
Icon=hajimi-desktop
Terminal=false
Type=Application
Categories=Network;Security;
""",
        0o644,
    )

    write_exec(
        STAGE / "DEBIAN" / "control",
        """Package: hajimi-desktop
Version: 0.5.1
Section: net
Priority: optional
Architecture: amd64
Depends: libgl1, libx11-6, libxkbcommon-x11-0, policykit-1
Maintainer: Hajimi Open Source <noreply@hajimi.dev>
Description: Hajimi Unified Cross-Platform GPU Desktop Client (Pure-Rust 18-Protocol Stack)
 Unified OpenGL/EGL native desktop client across Windows, macOS, and Linux with
 18 pure-Rust proxy protocols, REALITY + FIPS-203 ML-KEM-768, and TUN support.
""",
        0o644,
    )

    os.chmod(STAGE / "DEBIAN", stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
    deb_out = out_dir / "hajimi-desktop_0.5.1_amd64.deb"
    subprocess.check_call(["dpkg-deb", "--build", "--root-owner-group", str(STAGE), str(deb_out)])
    print(f"Built Debian installer: {deb_out} ({deb_out.stat().st_size / (1024*1024):.2f} MiB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
