//! Built-in Cross-Platform Service Self-Installer (`--install-service` / `--uninstall-service`).
//! Enables one-click GUI privilege elevation from Flutter Desktop (`Verb RunAs` / `osascript` / `pkexec`)
//! so users never have to run terminal commands manually after compiling or extracting.

use std::env;
use std::fs;
use std::path::Path;
#[cfg(any(target_os = "windows", target_os = "linux"))]
use std::path::PathBuf;
use std::process::Command;

pub fn install_service() -> Result<(), String> {
    let self_exe = env::current_exe().map_err(|e| format!("failed to locate current executable: {e}"))?;

    #[cfg(target_os = "windows")]
    {
        return install_windows_service(&self_exe);
    }
    #[cfg(target_os = "macos")]
    {
        return install_macos_launchd_helper(&self_exe);
    }
    #[cfg(target_os = "linux")]
    {
        return install_linux_systemd_polkit(&self_exe);
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = self_exe;
        Err("service self-install not supported on this OS".to_string())
    }
}

pub fn uninstall_service() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("sc.exe").args(["stop", "HajimiPrivilegeService"]).status();
        let _ = Command::new("sc.exe").args(["delete", "HajimiPrivilegeService"]).status();
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        let plist = "/Library/LaunchDaemons/com.yz9999.hajimi.helper.plist";
        let _ = Command::new("launchctl").args(["bootout", "system", plist]).status();
        let _ = fs::remove_file(plist);
        let _ = fs::remove_file("/Library/PrivilegedHelperTools/com.yz9999.hajimi.helper");
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("systemctl").args(["disable", "--now", "hajimi-daemon.service"]).status();
        let _ = fs::remove_file("/etc/systemd/system/hajimi-daemon.service");
        let _ = fs::remove_file("/usr/share/polkit-1/actions/org.yz9999.hajimi.policy");
        let _ = Command::new("systemctl").arg("daemon-reload").status();
        return Ok(());
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        Ok(())
    }
}

#[cfg(target_os = "windows")]
const EMBEDDED_WINTUN_DLL: &[u8] = include_bytes!("../../../assets/windows/wintun.dll");

#[cfg(target_os = "windows")]
fn install_windows_service(self_exe: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let prog_files = env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
    let dst_dir = PathBuf::from(prog_files).join("Hajimi");
    fs::create_dir_all(&dst_dir).map_err(|e| format!("failed to create {dst_dir:?}: {e}"))?;

    let _ = Command::new("sc.exe")
        .args(["stop", "HajimiPrivilegeService"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    std::thread::sleep(std::time::Duration::from_millis(400));

    let dst_exe = dst_dir.join("hajimi-daemon.exe");
    if self_exe != dst_exe {
        let _ = fs::copy(self_exe, &dst_exe);
    }
    let dst_wintun = dst_dir.join("wintun.dll");
    let needs_write = fs::metadata(&dst_wintun)
        .map(|m| m.len() != (EMBEDDED_WINTUN_DLL.len() as u64))
        .unwrap_or(true);
    if needs_write {
        fs::write(&dst_wintun, EMBEDDED_WINTUN_DLL)
            .map_err(|e| format!("failed to write embedded wintun.dll: {e}"))?;
    }

    let _ = Command::new("sc.exe")
        .args(["delete", "HajimiPrivilegeService"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    std::thread::sleep(std::time::Duration::from_millis(300));

    let dst_exe_str = dst_exe.to_string_lossy().into_owned();
    let st = Command::new("sc.exe")
        .args([
            "create",
            "HajimiPrivilegeService",
            "binPath=",
            &dst_exe_str,
            "start=",
            "auto",
            "DisplayName=",
            "Hajimi Privilege & Wintun Service",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| e.to_string())?;
    if !st.success() {
        return Err("sc.exe create HajimiPrivilegeService failed (requires Administrator)".to_string());
    }
    let _ = Command::new("sc.exe")
        .args(["failure", "HajimiPrivilegeService", "reset=", "60", "actions=", "restart/2000"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    let start_st = Command::new("sc.exe")
        .args(["start", "HajimiPrivilegeService"])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| e.to_string())?;
    if !start_st.success() {
        return Err("sc.exe start HajimiPrivilegeService failed".to_string());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn install_macos_launchd_helper(self_exe: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    let helper_dir = Path::new("/Library/PrivilegedHelperTools");
    fs::create_dir_all(helper_dir).map_err(|e| format!("mkdir {helper_dir:?} failed: {e}"))?;
    let dst_bin = helper_dir.join("com.yz9999.hajimi.helper");
    fs::copy(self_exe, &dst_bin).map_err(|e| format!("copy helper failed: {e}"))?;
    let _ = fs::set_permissions(&dst_bin, fs::Permissions::from_mode(0o755));

    let plist_path = "/Library/LaunchDaemons/com.yz9999.hajimi.helper.plist";
    let plist_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.yz9999.hajimi.helper</string>
    <key>ProgramArguments</key>
    <array>
        <string>/Library/PrivilegedHelperTools/com.yz9999.hajimi.helper</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/var/log/hajimi-helper.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/hajimi-helper.err.log</string>
</dict>
</plist>
"#;
    fs::write(plist_path, plist_xml).map_err(|e| format!("write LaunchDaemon plist failed: {e}"))?;
    let _ = fs::set_permissions(plist_path, fs::Permissions::from_mode(0o644));

    let _ = Command::new("launchctl").args(["bootout", "system", plist_path]).status();
    let st = Command::new("launchctl")
        .args(["bootstrap", "system", plist_path])
        .status()
        .map_err(|e| e.to_string())?;
    if !st.success() {
        let _ = Command::new("launchctl").args(["load", "-w", plist_path]).status();
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn install_linux_systemd_polkit(self_exe: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    let dst_bin = PathBuf::from("/usr/local/bin/hajimi-daemon");
    if self_exe != dst_bin {
        fs::create_dir_all("/usr/local/bin").map_err(|e| e.to_string())?;
        fs::copy(self_exe, &dst_bin).map_err(|e| format!("failed to install /usr/local/bin/hajimi-daemon: {e}"))?;
        let _ = fs::set_permissions(&dst_bin, fs::Permissions::from_mode(0o755));
    }

    let polkit_dir = Path::new("/usr/share/polkit-1/actions");
    if polkit_dir.is_dir() || fs::create_dir_all(polkit_dir).is_ok() {
        let policy_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <vendor>Hajimi Desktop</vendor>
  <action id="org.yz9999.hajimi.manage-network">
    <description>Manage Hajimi virtual TUN interface and system proxy</description>
    <message>Authentication is required to configure Hajimi network routing and TUN adapter</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin_keep</allow_active>
    </defaults>
  </action>
</policyconfig>
"#;
        let _ = fs::write(polkit_dir.join("org.yz9999.hajimi.policy"), policy_xml);
    }

    let unit_text = r#"[Unit]
Description=Hajimi Cross-Platform Privileged Network Helper Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/hajimi-daemon
Restart=on-failure
RestartSec=2s
RuntimeDirectory=hajimi
RuntimeDirectoryMode=0755
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
"#;
    fs::write("/etc/systemd/system/hajimi-daemon.service", unit_text)
        .map_err(|e| format!("failed to write systemd unit: {e}"))?;

    let _ = Command::new("systemctl").arg("daemon-reload").status();
    let st = Command::new("systemctl")
        .args(["enable", "--now", "hajimi-daemon.service"])
        .status()
        .map_err(|e| e.to_string())?;
    if !st.success() {
        return Err("systemctl enable --now hajimi-daemon.service failed".to_string());
    }
    Ok(())
}
