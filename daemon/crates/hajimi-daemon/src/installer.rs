//! Built-in Cross-Platform Service Self-Installer (`--install-service` / `--uninstall-service`).

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
use crate::journal::ensure_not_symlink_or_reparse;
use std::env;
#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
use std::fs;
#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
use std::path::Path;
#[cfg(any(target_os = "windows", target_os = "linux", test))]
use std::path::PathBuf;
#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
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
        let sc_exe = windows_system32_exe("sc.exe");
        let _ = Command::new(&sc_exe).args(["stop", "HajimiPrivilegeService"]).status();
        let _ = Command::new(&sc_exe).args(["delete", "HajimiPrivilegeService"]).status();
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
        let _ = fs::remove_file("/usr/lib/hajimi/hajimi-daemon");
        let _ = fs::remove_file("/usr/local/bin/hajimi-daemon");
        let _ = Command::new("systemctl").arg("daemon-reload").status();
        return Ok(());
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        Ok(())
    }
}

/// Validates that a candidate Windows Program Files path is an explicit drive-qualified directory
/// (`X:\...`) without relative components, quotes, NUL bytes, or bare drive roots.
#[cfg(any(target_os = "windows", test))]
fn sanitize_program_files_candidate(candidate: Option<&str>) -> Option<PathBuf> {
    let raw = candidate?.trim();
    if raw.is_empty() || raw.contains('\0') || raw.contains('"') {
        return None;
    }
    let mut norm = raw.replace('/', "\\");
    if let Some(stripped) = norm.strip_prefix(r"\\?\") {
        norm = stripped.to_string();
    }
    while norm.ends_with('\\') {
        norm.pop();
    }
    let b = norm.as_bytes();
    if b.len() < 4 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return None;
    }
    if norm[3..]
        .split('\\')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return None;
    }
    Some(PathBuf::from(norm))
}

#[cfg(target_os = "windows")]
fn query_known_folder_program_files() -> Option<String> {
    use std::ffi::c_void;

    #[repr(C)]
    struct KnownFolderGuid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[link(name = "shell32")]
    extern "system" {
        fn SHGetKnownFolderPath(
            rfid: *const KnownFolderGuid,
            dw_flags: u32,
            h_token: *mut c_void,
            ppsz_path: *mut *mut u16,
        ) -> i32;
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(pv: *mut c_void);
    }

    // FOLDERID_ProgramFiles = {905e63b6-c1bf-494e-b29c-65b732d3d21a}
    const FOLDERID_PROGRAM_FILES: KnownFolderGuid = KnownFolderGuid {
        data1: 0x905E_63B6,
        data2: 0xC1BF,
        data3: 0x494E,
        data4: [0xB2, 0x9C, 0x65, 0xB7, 0x32, 0xD3, 0xD2, 0x1A],
    };

    unsafe {
        let mut raw: *mut u16 = std::ptr::null_mut();
        let hr = SHGetKnownFolderPath(
            &FOLDERID_PROGRAM_FILES,
            0,
            std::ptr::null_mut(),
            &mut raw,
        );
        let out = if hr == 0 && !raw.is_null() {
            let mut len = 0usize;
            while *raw.add(len) != 0 {
                len += 1;
            }
            Some(String::from_utf16_lossy(std::slice::from_raw_parts(raw, len)))
        } else {
            None
        };
        if !raw.is_null() {
            CoTaskMemFree(raw as *mut c_void);
        }
        out
    }
}

#[cfg(target_os = "windows")]
fn resolve_windows_program_files() -> PathBuf {
    if let Some(p) = sanitize_program_files_candidate(query_known_folder_program_files().as_deref()) {
        return p;
    }
    for var in ["ProgramW6432", "ProgramFiles"] {
        if let Ok(val) = env::var(var) {
            if let Some(p) = sanitize_program_files_candidate(Some(&val)) {
                if p.to_string_lossy()
                    .to_ascii_lowercase()
                    .ends_with(r"\program files")
                {
                    return p;
                }
            }
        }
    }
    PathBuf::from(r"C:\Program Files")
}

#[cfg(target_os = "windows")]
fn windows_system32_exe(bin_name: &str) -> PathBuf {
    env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("System32")
        .join(bin_name)
}

#[cfg(target_os = "windows")]
const EMBEDDED_WINTUN_DLL: &[u8] = include_bytes!("../../../assets/windows/wintun.dll");

#[cfg(target_os = "windows")]
fn install_windows_service(self_exe: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let sc_exe = windows_system32_exe("sc.exe");
    let icacls_exe = windows_system32_exe("icacls.exe");

    let prog_files = resolve_windows_program_files();
    ensure_not_symlink_or_reparse(&prog_files)
        .map_err(|e| format!("rejected ProgramFiles directory {}: {e}", prog_files.display()))?;

    let dst_dir = prog_files.join("Hajimi");
    ensure_not_symlink_or_reparse(&dst_dir)
        .map_err(|e| format!("rejected install directory {}: {e}", dst_dir.display()))?;
    fs::create_dir_all(&dst_dir).map_err(|e| format!("failed to create {dst_dir:?}: {e}"))?;
    ensure_not_symlink_or_reparse(&dst_dir)
        .map_err(|e| format!("rejected install directory {}: {e}", dst_dir.display()))?;

    // Pre-create journal directory as Administrator and strip inherited BUILTIN\Users write ACLs
    // using language-independent well-known SIDs (LocalSystem = S-1-5-18, Administrators = S-1-5-32-544).
    let journal_dir = Path::new(r"C:\ProgramData\Hajimi");
    ensure_not_symlink_or_reparse(journal_dir)
        .map_err(|e| format!("rejected ProgramData\\Hajimi {}: {e}", journal_dir.display()))?;
    let _ = fs::create_dir_all(journal_dir);
    ensure_not_symlink_or_reparse(journal_dir)
        .map_err(|e| format!("rejected ProgramData\\Hajimi {}: {e}", journal_dir.display()))?;
    let _ = Command::new(&icacls_exe)
        .args([
            r"C:\ProgramData\Hajimi",
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .status();

    let _ = Command::new(&sc_exe)
        .args(["stop", "HajimiPrivilegeService"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    std::thread::sleep(std::time::Duration::from_millis(400));

    let dst_exe = dst_dir.join("hajimi-daemon.exe");
    ensure_not_symlink_or_reparse(&dst_exe)
        .map_err(|e| format!("rejected target binary {}: {e}", dst_exe.display()))?;
    let same_exe = match (fs::canonicalize(self_exe), fs::canonicalize(&dst_exe)) {
        (Ok(a), Ok(b)) => a == b,
        _ => self_exe == dst_exe,
    };
    if !same_exe {
        fs::copy(self_exe, &dst_exe)
            .map_err(|e| format!("failed to copy daemon binary to {}: {e}", dst_exe.display()))?;
    }

    let dst_wintun = dst_dir.join("wintun.dll");
    ensure_not_symlink_or_reparse(&dst_wintun)
        .map_err(|e| format!("rejected wintun.dll target {}: {e}", dst_wintun.display()))?;
    // D6: compare full DLL bytes rather than file length alone.
    let needs_write = match fs::read(&dst_wintun) {
        Ok(existing) => existing.as_slice() != EMBEDDED_WINTUN_DLL,
        Err(_) => true,
    };
    if needs_write {
        fs::write(&dst_wintun, EMBEDDED_WINTUN_DLL)
            .map_err(|e| format!("failed to write embedded wintun.dll: {e}"))?;
    }

    let _ = Command::new(&sc_exe)
        .args(["delete", "HajimiPrivilegeService"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    std::thread::sleep(std::time::Duration::from_millis(300));

    let dst_exe_str = dst_exe.to_string_lossy().into_owned();
    if dst_exe_str.contains('"') {
        return Err(format!("invalid quote character in service path: {dst_exe_str}"));
    }
    // D6: quote service `binPath=` to eliminate Unquoted Service Path privilege escalation (CWE-428).
    let quoted_bin_path = format!("\"{dst_exe_str}\"");
    let st = Command::new(&sc_exe)
        .args([
            "create",
            "HajimiPrivilegeService",
            "binPath=",
            &quoted_bin_path,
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
    let _ = Command::new(&sc_exe)
        .args(["failure", "HajimiPrivilegeService", "reset=", "60", "actions=", "restart/2000"])
        .creation_flags(CREATE_NO_WINDOW)
        .status();
    let start_st = Command::new(&sc_exe)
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
const MACOS_LAUNCHD_PLIST: &str =
    include_str!("../../../packaging/macos/com.yz9999.hajimi.helper.plist");

#[cfg(target_os = "macos")]
fn install_macos_launchd_helper(self_exe: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    let helper_dir = Path::new("/Library/PrivilegedHelperTools");
    ensure_not_symlink_or_reparse(helper_dir)
        .map_err(|e| format!("rejected {helper_dir:?}: {e}"))?;
    fs::create_dir_all(helper_dir).map_err(|e| format!("mkdir {helper_dir:?} failed: {e}"))?;
    let dst_bin = helper_dir.join("com.yz9999.hajimi.helper");
    ensure_not_symlink_or_reparse(&dst_bin)
        .map_err(|e| format!("rejected helper path {}: {e}", dst_bin.display()))?;

    let same_exe = match (fs::canonicalize(self_exe), fs::canonicalize(&dst_bin)) {
        (Ok(a), Ok(b)) => a == b,
        _ => self_exe == dst_bin,
    };
    if !same_exe {
        let tmp_bin = helper_dir.join("com.yz9999.hajimi.helper.new");
        ensure_not_symlink_or_reparse(&tmp_bin)
            .map_err(|e| format!("rejected staging path {}: {e}", tmp_bin.display()))?;
        fs::copy(self_exe, &tmp_bin).map_err(|e| format!("copy helper failed: {e}"))?;
        fs::set_permissions(&tmp_bin, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod helper failed: {e}"))?;
        fs::rename(&tmp_bin, &dst_bin).map_err(|e| format!("install helper rename failed: {e}"))?;
    }

    let plist_path = "/Library/LaunchDaemons/com.yz9999.hajimi.helper.plist";
    ensure_not_symlink_or_reparse(Path::new(plist_path))
        .map_err(|e| format!("rejected LaunchDaemon plist {plist_path}: {e}"))?;
    fs::write(plist_path, MACOS_LAUNCHD_PLIST)
        .map_err(|e| format!("write LaunchDaemon plist failed: {e}"))?;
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
const LINUX_SYSTEMD_UNIT: &str =
    include_str!("../../../packaging/linux/hajimi-daemon.service");
#[cfg(target_os = "linux")]
const LINUX_POLKIT_POLICY: &str =
    include_str!("../../../packaging/linux/org.yz9999.hajimi.policy");

#[cfg(target_os = "linux")]
fn install_linux_systemd_polkit(self_exe: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    // D9: install to `/usr/lib/hajimi/hajimi-daemon` matching `packaging/linux/hajimi-daemon.service`.
    let dst_dir = Path::new("/usr/lib/hajimi");
    ensure_not_symlink_or_reparse(dst_dir)
        .map_err(|e| format!("rejected /usr/lib/hajimi: {e}"))?;
    fs::create_dir_all(dst_dir).map_err(|e| format!("failed to create /usr/lib/hajimi: {e}"))?;
    let _ = fs::set_permissions(dst_dir, fs::Permissions::from_mode(0o755));

    let dst_bin = PathBuf::from("/usr/lib/hajimi/hajimi-daemon");
    ensure_not_symlink_or_reparse(&dst_bin)
        .map_err(|e| format!("rejected {}: {e}", dst_bin.display()))?;
    let same_exe = match (fs::canonicalize(self_exe), fs::canonicalize(&dst_bin)) {
        (Ok(a), Ok(b)) => a == b,
        _ => self_exe == dst_bin,
    };
    if !same_exe {
        let tmp_bin = dst_dir.join("hajimi-daemon.new");
        ensure_not_symlink_or_reparse(&tmp_bin)
            .map_err(|e| format!("rejected {}: {e}", tmp_bin.display()))?;
        fs::copy(self_exe, &tmp_bin)
            .map_err(|e| format!("failed to copy daemon to {}: {e}", tmp_bin.display()))?;
        fs::set_permissions(&tmp_bin, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("failed to chmod {}: {e}", tmp_bin.display()))?;
        fs::rename(&tmp_bin, &dst_bin)
            .map_err(|e| format!("failed to install {}: {e}", dst_bin.display()))?;
    }

    let state_dir = Path::new("/var/lib/hajimi");
    ensure_not_symlink_or_reparse(state_dir)
        .map_err(|e| format!("rejected /var/lib/hajimi: {e}"))?;
    let _ = fs::create_dir_all(state_dir);
    let _ = fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700));

    let polkit_dir = Path::new("/usr/share/polkit-1/actions");
    if polkit_dir.is_dir() || fs::create_dir_all(polkit_dir).is_ok() {
        let policy_path = polkit_dir.join("org.yz9999.hajimi.policy");
        ensure_not_symlink_or_reparse(&policy_path)
            .map_err(|e| format!("rejected {}: {e}", policy_path.display()))?;
        fs::write(&policy_path, LINUX_POLKIT_POLICY)
            .map_err(|e| format!("failed to write Polkit policy: {e}"))?;
        let _ = fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o644));
    }

    let unit_path = Path::new("/etc/systemd/system/hajimi-daemon.service");
    ensure_not_symlink_or_reparse(unit_path)
        .map_err(|e| format!("rejected {}: {e}", unit_path.display()))?;
    fs::write(unit_path, LINUX_SYSTEMD_UNIT)
        .map_err(|e| format!("failed to write systemd unit: {e}"))?;
    let _ = fs::set_permissions(unit_path, fs::Permissions::from_mode(0o644));

    let _ = Command::new("systemctl").arg("daemon-reload").status();
    let st = Command::new("systemctl")
        .args(["enable", "--now", "hajimi-daemon.service"])
        .status()
        .map_err(|e| e.to_string())?;
    if !st.success() {
        return Err("systemctl enable --now hajimi-daemon.service failed".to_string());
    }
    let _ = Command::new("systemctl")
        .args(["restart", "hajimi-daemon.service"])
        .status();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_windows_program_files_paths() {
        assert_eq!(
            sanitize_program_files_candidate(Some(r"C:\Program Files")),
            Some(PathBuf::from(r"C:\Program Files"))
        );
        assert_eq!(
            sanitize_program_files_candidate(Some(r"D:\Program Files\")),
            Some(PathBuf::from(r"D:\Program Files"))
        );
        assert_eq!(sanitize_program_files_candidate(None), None);
        assert_eq!(sanitize_program_files_candidate(Some("")), None);
        assert_eq!(sanitize_program_files_candidate(Some(r"..\Users\evil")), None);
        assert_eq!(sanitize_program_files_candidate(Some(r"C:relative\dir")), None);
        assert_eq!(sanitize_program_files_candidate(Some(r"C:\")), None);
        assert_eq!(
            sanitize_program_files_candidate(Some(r"C:\Program Files\..\Users")),
            None
        );
        assert_eq!(
            sanitize_program_files_candidate(Some("C:\\Program Files\"evil")),
            None
        );
    }
}
