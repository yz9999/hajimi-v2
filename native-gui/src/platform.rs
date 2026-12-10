//! Cross-Platform Native OS Integration (`v1.0.4`):
//! - Native Open/Save File Dialogs (`GetOpenFileNameW` / `GetSaveFileNameW` on Windows, `osascript` on macOS, `zenity`/`kdialog` on Linux)
//! - System HTTP/HTTPS Proxy Configuration (`HKCU\...\Internet Settings`, `networksetup`, `gsettings`/`kwriteconfig`)
//! - Bundled WHQL `wintun.dll` Offline Extraction & Three-Platform One-Click Elevation (`ShellExecuteW("runas")` / `pkexec` / `osascript`)

use hajimi_core::RuntimeEngine;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::{env, fs, io};

// NOTE (P0-3): the `embed-win-bundle` feature used to `include_bytes!` the daemon executable and
// extract it into the user-writable `%LOCALAPPDATA%\Hajimi` directory. Nothing ever executed that
// copy and a user-writable privileged binary is a hijack vector, so the embedding was removed. The
// feature flag is kept (and still validated in build.rs) so existing build scripts keep working.

#[cfg(windows)]
const EMBEDDED_WINTUN_DLL: &[u8] = include_bytes!("../../daemon/assets/windows/wintun.dll");

/// Platform-native primary shortcut modifier prefix:
/// - macOS (`aarch64-apple-darwin` / `x86_64-apple-darwin`): `"⌘ "`
/// - Windows & Linux: `"Ctrl+"`
#[cfg(target_os = "macos")]
pub const SHORTCUT_MOD_PREFIX: &str = "⌘ ";
#[cfg(not(target_os = "macos"))]
pub const SHORTCUT_MOD_PREFIX: &str = "Ctrl+";

#[inline]
pub fn shortcut_label(key: &str) -> String {
    format!("{SHORTCUT_MOD_PREFIX}{key}")
}

#[inline]
pub fn is_primary_shortcut_mod(m: &eframe::egui::Modifiers) -> bool {
    #[cfg(target_os = "macos")]
    {
        m.mac_cmd || m.command
    }
    #[cfg(not(target_os = "macos"))]
    {
        m.ctrl || m.command
    }
}

/// Per-user data directory (`%LOCALAPPDATA%\Hajimi`, `~/Library/Application Support/Hajimi`,
/// `~/.config/Hajimi`).
///
/// Security (audit 4.1): never falls back to the shared, world-writable temp directory. If no
/// home/appdata variable is available, the directory next to the running executable is used
/// instead. On Unix the directory is created / tightened to `0700` because it stores node
/// credentials and subscription tokens.
pub fn app_data_dir() -> PathBuf {
    let non_empty_abs = |v: std::ffi::OsString| -> Option<PathBuf> {
        let p = PathBuf::from(v);
        if p.as_os_str().is_empty() || !p.is_absolute() {
            None
        } else {
            Some(p)
        }
    };
    let base = env::var_os("LOCALAPPDATA")
        .and_then(non_empty_abs)
        .or_else(|| {
            env::var_os("HOME").and_then(non_empty_abs).map(|h| {
                if cfg!(target_os = "macos") {
                    h.join("Library/Application Support")
                } else {
                    h.join(".config")
                }
            })
        })
        .or_else(|| {
            env::current_exe()
                .ok()
                .and_then(|exe| exe.parent().map(Path::to_path_buf))
        })
        .unwrap_or_else(|| PathBuf::from("."));
    let dir = base.join("Hajimi");
    let _ = create_private_dir_all(&dir);
    dir
}

/// `fs::create_dir_all` + (Unix) restrict the leaf directory to the owner (`0700`).
pub fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Validates that a subscription/profile filename is a single safe directory entry with zero
/// path traversal (`..`, `/`, `\`, `:`, control characters, or Windows reserved device names) (SEC-H04).
pub fn sanitize_safe_profile_filename(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 180 || trimmed == "." || trimmed == ".." {
        return None;
    }
    if trimmed.contains(['/', '\\', ':', '\0']) || trimmed.chars().any(|c| c.is_control()) {
        return None;
    }
    let stem_upper = trimmed
        .split('.')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_uppercase();
    if matches!(
        stem_upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return None;
    }
    let mut comps = Path::new(trimmed).components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(_)), None) => Some(trimmed.to_string()),
        _ => None,
    }
}

/// Atomically replaces `path` with `bytes`.
///
/// The data is written to a temporary sibling file (same directory, so the final `rename` never
/// crosses file systems), flushed to disk and then renamed over the target. On Unix the file is
/// created with mode `0600` (configs contain node credentials). `std::fs::rename` replaces an
/// existing destination on all supported platforms (`MoveFileExW(MOVEFILE_REPLACE_EXISTING)` on
/// Windows). On failure the temporary file is removed and the original target stays untouched.
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    let file_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "target path has no file name"))?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut tmp_name = file_name.to_os_string();
    tmp_name.push(format!(".{}.{seq}.tmp", std::process::id()));
    let tmp_path = path.with_file_name(tmp_name);

    let res = (|| -> io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            // `mode()` only applies on creation; a stale tmp file may already exist.
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

#[cfg(windows)]
#[repr(C)]
struct WinOpenSaveFileNameW {
    l_struct_size: u32,
    hwnd_owner: *mut std::ffi::c_void,
    h_instance: *mut std::ffi::c_void,
    lpstr_filter: *const u16,
    lpstr_custom_filter: *mut u16,
    n_max_cust_filter: u32,
    n_filter_index: u32,
    lpstr_file: *mut u16,
    n_max_file: u32,
    lpstr_file_title: *mut u16,
    n_max_file_title: u32,
    lpstr_initial_dir: *const u16,
    lpstr_title: *const u16,
    flags: u32,
    n_file_offset: u16,
    n_file_extension: u16,
    lpstr_def_ext: *const u16,
    l_cust_data: isize,
    lpfn_hook: *const std::ffi::c_void,
    lp_template_name: *const u16,
    pv_reserved: *mut std::ffi::c_void,
    dw_reserved: u32,
    flags_ex: u32,
}

/// RAII guard that initializes a single-threaded COM apartment for the current thread (needed by
/// the common file dialogs when they run on a worker thread) and balances it on drop. If COM was
/// already initialized in a different mode (`RPC_E_CHANGED_MODE`, negative HRESULT) nothing is
/// uninitialized.
#[cfg(windows)]
struct ComApartmentGuard(bool);

#[cfg(windows)]
impl ComApartmentGuard {
    fn init() -> Self {
        #[link(name = "ole32")]
        extern "system" {
            fn CoInitializeEx(pv_reserved: *mut std::ffi::c_void, dw_co_init: u32) -> i32;
        }
        const COINIT_APARTMENTTHREADED: u32 = 0x2;
        const COINIT_DISABLE_OLE1DDE: u32 = 0x4;
        let hr = unsafe {
            CoInitializeEx(
                std::ptr::null_mut(),
                COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE,
            )
        };
        Self(hr >= 0)
    }
}

#[cfg(windows)]
impl Drop for ComApartmentGuard {
    fn drop(&mut self) {
        #[link(name = "ole32")]
        extern "system" {
            fn CoUninitialize();
        }
        if self.0 {
            unsafe { CoUninitialize() };
        }
    }
}

#[cfg(windows)]
pub fn pick_local_subscription_file() -> Option<PathBuf> {
    use std::ptr::{null, null_mut};

    #[link(name = "comdlg32")]
    extern "system" {
        fn GetOpenFileNameW(lpofn: *mut WinOpenSaveFileNameW) -> i32;
    }

    // Dialogs are now shown from a background thread (keeps the egui UI thread responsive).
    let _com = ComApartmentGuard::init();
    let filter_str = "订阅与配置文件 (*.yaml;*.yml;*.conf;*.txt;*.json;*.jsonc)\0*.yaml;*.yml;*.conf;*.txt;*.json;*.jsonc\0所有文件 (*.*)\0*.*\0\0";
    let filter_w: Vec<u16> = filter_str.encode_utf16().collect();
    let title_w: Vec<u16> = "选择要导入的本地订阅或配置文件\0".encode_utf16().collect();
    let mut file_buf = vec![0u16; 4096];

    let mut ofn = WinOpenSaveFileNameW {
        l_struct_size: std::mem::size_of::<WinOpenSaveFileNameW>() as u32,
        hwnd_owner: null_mut(),
        h_instance: null_mut(),
        lpstr_filter: filter_w.as_ptr(),
        lpstr_custom_filter: null_mut(),
        n_max_cust_filter: 0,
        n_filter_index: 1,
        lpstr_file: file_buf.as_mut_ptr(),
        n_max_file: file_buf.len() as u32,
        lpstr_file_title: null_mut(),
        n_max_file_title: 0,
        lpstr_initial_dir: null(),
        lpstr_title: title_w.as_ptr(),
        flags: 0x0000_1000 | 0x0000_0800 | 0x0000_0008,
        n_file_offset: 0,
        n_file_extension: 0,
        lpstr_def_ext: null(),
        l_cust_data: 0,
        lpfn_hook: null(),
        lp_template_name: null(),
        pv_reserved: null_mut(),
        dw_reserved: 0,
        flags_ex: 0,
    };

    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if ok != 0 {
        let end = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
        if end > 0 {
            return Some(PathBuf::from(String::from_utf16_lossy(&file_buf[..end])));
        }
    }
    None
}

#[cfg(windows)]
pub fn save_log_file_dialog(default_filename: &str) -> Option<PathBuf> {
    use std::ptr::{null, null_mut};

    #[link(name = "comdlg32")]
    extern "system" {
        fn GetSaveFileNameW(lpofn: *mut WinOpenSaveFileNameW) -> i32;
    }

    let _com = ComApartmentGuard::init();
    let filter_str = "日志文件 (*.log;*.txt)\0*.log;*.txt\0所有文件 (*.*)\0*.*\0\0";
    let filter_w: Vec<u16> = filter_str.encode_utf16().collect();
    let title_w: Vec<u16> = "导出 Hajimi 内核日志\0".encode_utf16().collect();
    let def_ext_w: Vec<u16> = "log\0".encode_utf16().collect();
    let mut file_buf = vec![0u16; 4096];
    for (idx, ch) in default_filename.encode_utf16().take(4000).enumerate() {
        file_buf[idx] = ch;
    }

    let mut ofn = WinOpenSaveFileNameW {
        l_struct_size: std::mem::size_of::<WinOpenSaveFileNameW>() as u32,
        hwnd_owner: null_mut(),
        h_instance: null_mut(),
        lpstr_filter: filter_w.as_ptr(),
        lpstr_custom_filter: null_mut(),
        n_max_cust_filter: 0,
        n_filter_index: 1,
        lpstr_file: file_buf.as_mut_ptr(),
        n_max_file: file_buf.len() as u32,
        lpstr_file_title: null_mut(),
        n_max_file_title: 0,
        lpstr_initial_dir: null(),
        lpstr_title: title_w.as_ptr(),
        flags: 0x0000_0002 | 0x0000_0800 | 0x0000_0008,
        n_file_offset: 0,
        n_file_extension: 0,
        lpstr_def_ext: def_ext_w.as_ptr(),
        l_cust_data: 0,
        lpfn_hook: null(),
        lp_template_name: null(),
        pv_reserved: null_mut(),
        dw_reserved: 0,
        flags_ex: 0,
    };

    let ok = unsafe { GetSaveFileNameW(&mut ofn) };
    if ok != 0 {
        let end = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
        if end > 0 {
            return Some(PathBuf::from(String::from_utf16_lossy(&file_buf[..end])));
        }
    }
    None
}

#[cfg(target_os = "macos")]
pub fn pick_local_subscription_file() -> Option<PathBuf> {
    let out = std::process::Command::new("osascript")
        .args([
            "-e",
            "POSIX path of (choose file with prompt \"选择本地订阅或配置文件 (.yaml / .conf / .txt / .json)\")",
        ])
        .output()
        .ok()?;
    if out.status.success() {
        let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    None
}

#[cfg(target_os = "macos")]
pub fn save_log_file_dialog(default_filename: &str) -> Option<PathBuf> {
    let clean_name: String = default_filename
        .chars()
        .filter(|c| !matches!(c, '\\' | '"' | '\n' | '\r' | '\0'))
        .collect();
    let script = format!(
        "POSIX path of (choose file name with prompt \"导出 Hajimi 内核日志\" default name \"{clean_name}\")"
    );
    let out = std::process::Command::new("osascript")
        .args(["-e", &script])
        .output()
        .ok()?;
    if out.status.success() {
        let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    None
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn pick_local_subscription_file() -> Option<PathBuf> {
    for (cmd, args) in [
        (
            "zenity",
            vec![
                "--file-selection",
                "--title=选择本地订阅或配置文件",
                "--file-filter=订阅与配置文件 | *.yaml *.yml *.conf *.txt *.json *.jsonc",
                "--file-filter=所有文件 | *",
            ],
        ),
        (
            "kdialog",
            vec!["--getopenfilename", ".", "*.yaml *.yml *.conf *.txt *.json *.jsonc"],
        ),
    ] {
        if let Ok(out) = std::process::Command::new(cmd).args(&args).output() {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !s.is_empty() {
                    return Some(PathBuf::from(s));
                }
            }
        }
    }
    None
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn save_log_file_dialog(default_filename: &str) -> Option<PathBuf> {
    let z_file = format!("--filename={default_filename}");
    if let Ok(out) = std::process::Command::new("zenity")
        .args([
            "--file-selection",
            "--save",
            "--confirm-overwrite",
            "--title=导出 Hajimi 内核日志",
            &z_file,
        ])
        .output()
    {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return Some(PathBuf::from(s));
            }
        } else if out.status.code() == Some(1) {
            return None;
        }
    }

    if let Ok(out) = std::process::Command::new("kdialog")
        .args(["--getsavefilename", default_filename, "*.log *.txt"])
        .output()
    {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return Some(PathBuf::from(s));
            }
        } else if out.status.code() == Some(1) {
            return None;
        }
    }

    let dir = env::var_os("HOME")
        .map(|h| PathBuf::from(h).join("Downloads"))
        .filter(|d| d.exists())
        .unwrap_or_else(|| app_data_dir().join("logs"));
    let _ = fs::create_dir_all(&dir);
    Some(dir.join(default_filename))
}

/// Releases the embedded (WHQL-signed) `wintun.dll` next to the running executable.
///
/// Security (P0-3):
/// - Nothing is written into the user-writable data directory any more; stale copies of
///   `wintun.dll` / `hajimi-daemon.exe` left there by older versions are removed (best effort).
///   The core loader only loads `wintun.dll` from `%ProgramFiles%\Hajimi` or the exe directory
///   and verifies its SHA-256.
/// - The "needs refresh" check compares the full file content instead of only the length.
///
/// Returns `Err` if the DLL is missing/outdated next to the exe and could not be written (e.g.
/// the exe lives in a read-only, admin-owned directory). Always `Ok` on non-Windows platforms.
pub fn extract_bundled_windows_binaries(data_dir: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        for stale in ["wintun.dll", "hajimi-daemon.exe"] {
            let p = data_dir.join(stale);
            if p.is_file() {
                let _ = fs::remove_file(&p);
            }
        }
        let exe = env::current_exe().map_err(|e| format!("无法定位当前程序路径: {e}"))?;
        let dir = exe
            .parent()
            .ok_or_else(|| "无法定位当前程序所在目录".to_string())?;
        let wt_adj = dir.join("wintun.dll");
        if !file_content_equals(&wt_adj, EMBEDDED_WINTUN_DLL) {
            write_private_atomic(&wt_adj, EMBEDDED_WINTUN_DLL)
                .map_err(|e| format!("释放 wintun.dll 到 {} 失败: {e}", wt_adj.display()))?;
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = data_dir;
        Ok(())
    }
}

/// `true` only if `path` exists and its full content is byte-identical to `expected`.
#[cfg(any(windows, test))]
fn file_content_equals(path: &Path, expected: &[u8]) -> bool {
    match fs::metadata(path) {
        // Cheap length pre-check before reading the whole file.
        Ok(m) if m.is_file() && m.len() == expected.len() as u64 => {
            fs::read(path).map(|b| b.as_slice() == expected).unwrap_or(false)
        }
        _ => false,
    }
}

pub fn try_activate_tun(engine: &Arc<RuntimeEngine>, data_dir: &Path) -> Result<String, String> {
    #[cfg(windows)]
    if let Err(e) = extract_bundled_windows_binaries(data_dir) {
        hajimi_core::klog!(engine, "WARN", "wintun.dll extraction skipped: {e}");
    }
    engine.start_tun_native(data_dir)
}

pub fn deactivate_tun(engine: &Arc<RuntimeEngine>) {
    engine.stop_tun_native();
}

/// Pure path-string allowlist check for privileged daemon binaries on Unix (P0-3).
/// Rejects relative paths, `.`/`..` traversal, NUL bytes, and any user-writable location
/// (such as `~/.config/Hajimi`, `~/Library/Application Support/Hajimi`, `~/Downloads`, `/tmp`).
#[cfg(any(not(windows), test))]
fn is_safe_unix_daemon_path_str(p: &str, is_macos: bool) -> bool {
    if !p.starts_with('/') || p.contains('\0') {
        return false;
    }
    if p.split('/').any(|seg| seg == "." || seg == "..") {
        return false;
    }
    const FIXED_ALLOWED: &[&str] = &[
        "/usr/bin/hajimi-daemon",
        "/usr/local/bin/hajimi-daemon",
        "/usr/lib/hajimi-desktop/hajimi-daemon",
        "/usr/lib/hajimi/hajimi-daemon",
    ];
    if FIXED_ALLOWED.contains(&p) {
        return true;
    }
    if is_macos {
        let mac_norm = p.strip_prefix("/System/Volumes/Data").unwrap_or(p);
        if mac_norm == "/Library/PrivilegedHelperTools/com.yz9999.hajimi.helper" {
            return true;
        }
        // Allow `<Bundle>.app/Contents/MacOS/hajimi-daemon` ONLY directly under `/Applications/`.
        if let Some(rest) = mac_norm.strip_prefix("/Applications/") {
            if let Some((bundle, tail)) = rest.split_once('/') {
                if bundle.len() > ".app".len()
                    && bundle.ends_with(".app")
                    && tail == "Contents/MacOS/hajimi-daemon"
                {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(not(windows))]
fn is_safe_unix_daemon_binary(path: &Path) -> Option<PathBuf> {
    let raw_s = path.to_str()?;
    if !is_safe_unix_daemon_path_str(raw_s, cfg!(target_os = "macos")) {
        return None;
    }
    let canon = fs::canonicalize(path).ok()?;
    let canon_s = canon.to_str()?;
    if !is_safe_unix_daemon_path_str(canon_s, cfg!(target_os = "macos")) {
        return None;
    }
    let meta = fs::metadata(&canon).ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        // Reject group-writable or world-writable binaries (`mode & 0o022 == 0`) and require execute bit.
        if (mode & 0o022) != 0 || (mode & 0o111) == 0 {
            return None;
        }
    }
    Some(canon)
}

#[cfg(not(windows))]
fn locate_unix_daemon_binary() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    #[cfg(target_os = "macos")]
    {
        if let Ok(exe) = env::current_exe() {
            let resolved_exe = fs::canonicalize(&exe).unwrap_or(exe);
            if let Some(dir) = resolved_exe.parent() {
                candidates.push(dir.join("hajimi-daemon"));
            }
        }
    }
    candidates.push(PathBuf::from("/usr/bin/hajimi-daemon"));
    candidates.push(PathBuf::from("/usr/local/bin/hajimi-daemon"));
    candidates.push(PathBuf::from("/usr/lib/hajimi-desktop/hajimi-daemon"));
    candidates.push(PathBuf::from("/usr/lib/hajimi/hajimi-daemon"));
    #[cfg(target_os = "macos")]
    candidates.push(PathBuf::from("/Library/PrivilegedHelperTools/com.yz9999.hajimi.helper"));

    candidates
        .into_iter()
        .find_map(|p| is_safe_unix_daemon_binary(&p))
}

#[cfg(not(windows))]
pub fn install_and_start_unix_service_blocking(_data_dir: &Path) -> Result<(), String> {
    let Some(daemon_bin) = locate_unix_daemon_binary() else {
        return Err(
            "未在受信任系统路径（/usr/bin、/usr/local/bin、/Applications/*.app）中找到安全的 hajimi-daemon 守护程序"
                .to_string(),
        );
    };
    let bin_str = daemon_bin
        .to_str()
        .ok_or_else(|| "hajimi-daemon 路径包含非 UTF-8 字符".to_string())?
        .to_owned();

    #[cfg(target_os = "macos")]
    {
        // Security (P0-3): pass the binary path via `on run argv` and shell-escape with AppleScript's
        // built-in `quoted form of`, avoiding string interpolation into AppleScript or `/bin/sh`.
        let out = std::process::Command::new("osascript")
            .args([
                "-e",
                "on run argv",
                "-e",
                "do shell script (quoted form of (item 1 of argv)) & \" --install-service\" with administrator privileges",
                "-e",
                "end run",
                &bin_str,
            ])
            .output()
            .map_err(|e| format!("调用 macOS 管理员授权弹窗失败: {e}"))?;
        if !out.status.success() {
            let err_s = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if err_s.is_empty() {
                "已取消或未通过 macOS 管理员密码验证".to_string()
            } else {
                format!("macOS 特权助手安装未完成: {err_s}")
            });
        }
    }

    #[cfg(target_os = "linux")]
    {
        let out = std::process::Command::new("pkexec")
            .args([&bin_str, "--install-service"])
            .output()
            .map_err(|e| format!("调用 Polkit pkexec 授权弹窗失败 ({e})，也可直接使用 sudo 运行程序"))?;
        if !out.status.success() {
            let err_s = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if err_s.is_empty() {
                "已取消或未通过 Polkit 管理员授权".to_string()
            } else {
                format!("守护服务安装失败: {err_s}")
            });
        }
    }

    let sock = if cfg!(target_os = "macos") {
        "/var/run/hajimi-helper.sock"
    } else {
        "/run/hajimi/helper.sock"
    };
    for _ in 0..50 {
        if Path::new(sock).exists() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Err(format!(
        "守护服务安装命令已执行，但等待 IPC 套接字 ({sock}) 就绪超时，请检查系统服务状态"
    ))
}

pub fn relaunch_self_elevated_for_tun(data_dir: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::ptr::null_mut;

        #[link(name = "shell32")]
        extern "system" {
            fn ShellExecuteW(
                hwnd: *mut c_void,
                lp_operation: *const u16,
                lp_file: *const u16,
                lp_parameters: *const u16,
                lp_directory: *const u16,
                n_show_cmd: i32,
            ) -> isize;
        }
        if let Ok(exe) = env::current_exe() {
            let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
            let op = wide("runas");
            let file = wide(&exe.to_string_lossy());
            let params = wide("--enable-tun");
            let cwd_p = exe.parent().unwrap_or(data_dir);
            let cwd = wide(&cwd_p.to_string_lossy());
            let ret = unsafe {
                ShellExecuteW(null_mut(), op.as_ptr(), file.as_ptr(), params.as_ptr(), cwd.as_ptr(), 1)
            };
            return ret > 32;
        }
        false
    }
    #[cfg(not(windows))]
    {
        let _ = data_dir;
        false
    }
}

/// Tracks whether the OS-level system proxy was enabled by THIS running session so an unexpected
/// panic can restore connectivity best-effort without clobbering user proxy settings that Hajimi
/// never touched (audit 4.1).
static SYS_PROXY_ACTIVE_BY_SESSION: AtomicBool = AtomicBool::new(false);
static SYS_PROXY_SEQ: AtomicU64 = AtomicU64::new(0);
static SYS_PROXY_APPLY_LOCK: Mutex<()> = Mutex::new(());

#[cfg(windows)]
fn apply_os_system_proxy(enabled: bool, http_port: u16) {
    use std::ffi::c_void;
    use std::ptr::null_mut;

    type Hkey = *mut c_void;
    const HKEY_CURRENT_USER: Hkey = 0x8000_0001usize as Hkey;
    const KEY_SET_VALUE: u32 = 0x0002;
    const REG_DWORD: u32 = 4;
    const REG_SZ: u32 = 1;
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    const INTERNET_OPTION_REFRESH: u32 = 37;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            h_key: Hkey,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut Hkey,
        ) -> i32;
        fn RegSetValueExW(
            h_key: Hkey,
            lp_value_name: *const u16,
            reserved: u32,
            dw_type: u32,
            lp_data: *const u8,
            cb_data: u32,
        ) -> i32;
        fn RegCloseKey(h_key: Hkey) -> i32;
    }
    #[link(name = "wininet")]
    extern "system" {
        fn InternetSetOptionW(
            h_internet: *mut c_void,
            dw_option: u32,
            lp_buffer: *mut c_void,
            dw_len: u32,
        ) -> i32;
    }

    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    unsafe {
        let subkey = wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        let mut hkey: Hkey = null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) == 0 {
            let en_name = wide("ProxyEnable");
            let en_val: u32 = if enabled { 1 } else { 0 };
            let set_ok = RegSetValueExW(
                hkey,
                en_name.as_ptr(),
                0,
                REG_DWORD,
                &en_val as *const u32 as *const u8,
                4,
            ) == 0;
            if enabled {
                let srv_name = wide("ProxyServer");
                let srv_val = wide(&format!("127.0.0.1:{http_port}"));
                let _ = RegSetValueExW(
                    hkey,
                    srv_name.as_ptr(),
                    0,
                    REG_SZ,
                    srv_val.as_ptr() as *const u8,
                    (srv_val.len() * 2) as u32,
                );
                let bypass_name = wide("ProxyOverride");
                let bypass_val = wide(
                    "localhost;127.*;[::1];10.*;169.254.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>",
                );
                let _ = RegSetValueExW(
                    hkey,
                    bypass_name.as_ptr(),
                    0,
                    REG_SZ,
                    bypass_val.as_ptr() as *const u8,
                    (bypass_val.len() * 2) as u32,
                );
            }
            let _ = RegCloseKey(hkey);
            if set_ok {
                SYS_PROXY_ACTIVE_BY_SESSION.store(enabled, Ordering::SeqCst);
            }
            let _ = InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null_mut(), 0);
            let _ = InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null_mut(), 0);
        }
    }
}

#[cfg(not(windows))]
fn apply_os_system_proxy(enabled: bool, http_port: u16) {
    #[cfg(target_os = "macos")]
    {
        let p_str = http_port.to_string();
        let services: Vec<String> = std::process::Command::new("/usr/sbin/networksetup")
            .arg("-listallnetworkservices")
            .output()
            .ok()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .skip(1)
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('*'))
                    .map(String::from)
                    .collect()
            })
            .filter(|v: &Vec<String>| !v.is_empty())
            .unwrap_or_else(|| vec!["Wi-Fi".to_string()]);

        let state = if enabled { "on" } else { "off" };
        let mut any_ok = false;
        for svc in &services {
            if enabled {
                let _ = std::process::Command::new("/usr/sbin/networksetup")
                    .args(["-setwebproxy", svc, "127.0.0.1", &p_str])
                    .status();
                let _ = std::process::Command::new("/usr/sbin/networksetup")
                    .args(["-setsecurewebproxy", svc, "127.0.0.1", &p_str])
                    .status();
                let _ = std::process::Command::new("/usr/sbin/networksetup")
                    .args([
                        "-setproxybypassdomains",
                        svc,
                        "127.0.0.1",
                        "::1",
                        "localhost",
                        "*.local",
                        "10.0.0.0/8",
                        "172.16.0.0/12",
                        "192.168.0.0/16",
                        "169.254.0.0/16",
                    ])
                    .status();
            }
            if std::process::Command::new("/usr/sbin/networksetup")
                .args(["-setwebproxystate", svc, state])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
            {
                any_ok = true;
            }
            if std::process::Command::new("/usr/sbin/networksetup")
                .args(["-setsecurewebproxystate", svc, state])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
            {
                any_ok = true;
            }
        }
        if !enabled || any_ok {
            SYS_PROXY_ACTIVE_BY_SESSION.store(enabled, Ordering::SeqCst);
        }
    }
    #[cfg(target_os = "linux")]
    {
        let p_str = http_port.to_string();
        if enabled {
            let mode_ok = std::process::Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "mode", "manual"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            for proto in ["http", "https"] {
                let schema = format!("org.gnome.system.proxy.{proto}");
                let _ = std::process::Command::new("gsettings")
                    .args(["set", &schema, "host", "127.0.0.1"])
                    .status();
                let _ = std::process::Command::new("gsettings")
                    .args(["set", &schema, "port", &p_str])
                    .status();
            }
            let _ = std::process::Command::new("gsettings")
                .args([
                    "set",
                    "org.gnome.system.proxy",
                    "ignore-hosts",
                    "['localhost', '127.0.0.0/8', '::1', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16']",
                ])
                .status();
            if mode_ok {
                SYS_PROXY_ACTIVE_BY_SESSION.store(true, Ordering::SeqCst);
            }
        } else {
            let _ = std::process::Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "mode", "none"])
                .status();
            SYS_PROXY_ACTIVE_BY_SESSION.store(false, Ordering::SeqCst);
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (enabled, http_port);
    }
}

const SYS_PROXY_CRASH_MARKER_FILE: &str = "system_proxy_active.json";

fn sync_system_proxy_crash_marker(enabled: bool, http_port: u16) {
    let marker = app_data_dir().join(SYS_PROXY_CRASH_MARKER_FILE);
    if enabled && SYS_PROXY_ACTIVE_BY_SESSION.load(Ordering::SeqCst) {
        let payload = format!("{{\"active\":true,\"http_port\":{http_port}}}\n");
        let _ = write_private_atomic(&marker, payload.as_bytes());
    } else if !enabled {
        let _ = fs::remove_file(&marker);
    }
}

/// REL-02: Recovers user internet connectivity on GUI startup if a previous Hajimi session was
/// forcefully terminated (`TerminateProcess` / `SIGKILL` / power loss) while system proxy was ON.
pub fn recover_orphaned_system_proxy_on_startup(data_dir: &Path) -> bool {
    let marker = data_dir.join(SYS_PROXY_CRASH_MARKER_FILE);
    if marker.is_file() {
        set_os_system_proxy(false, 0);
        let _ = fs::remove_file(&marker);
        true
    } else {
        false
    }
}

/// Synchronously applies the OS system proxy setting (serialized against any in-flight background
/// toggle via sequence number + mutex). Used on clean exit and before UAC relaunch.
pub fn set_os_system_proxy(enabled: bool, http_port: u16) {
    let seq = SYS_PROXY_SEQ.fetch_add(1, Ordering::SeqCst) + 1;
    let _guard = SYS_PROXY_APPLY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if SYS_PROXY_SEQ.load(Ordering::SeqCst) == seq {
        apply_os_system_proxy(enabled, http_port);
        sync_system_proxy_crash_marker(enabled, http_port);
    }
}

/// Non-blocking system proxy toggle for the egui render thread (audit 4.1).
/// Monotonic sequence numbering guarantees rapid ON/OFF clicks never apply out of order.
pub fn set_os_system_proxy_async(enabled: bool, http_port: u16) {
    let seq = SYS_PROXY_SEQ.fetch_add(1, Ordering::SeqCst) + 1;
    let _ = std::thread::Builder::new()
        .name("hajimi-sys-proxy".to_string())
        .spawn(move || {
            let _guard = SYS_PROXY_APPLY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            if SYS_PROXY_SEQ.load(Ordering::SeqCst) == seq {
                apply_os_system_proxy(enabled, http_port);
                sync_system_proxy_crash_marker(enabled, http_port);
            }
        });
}

/// Best-effort panic-hook cleanup: cancels any pending async enable and turns off the OS system
/// proxy if it was enabled by this session, using `try_lock` so a panic can never deadlock.
pub fn disable_system_proxy_if_active_best_effort() {
    SYS_PROXY_SEQ.fetch_add(1, Ordering::SeqCst);
    if SYS_PROXY_ACTIVE_BY_SESSION.swap(false, Ordering::SeqCst) {
        let _maybe_guard = SYS_PROXY_APPLY_LOCK.try_lock();
        apply_os_system_proxy(false, 0);
        sync_system_proxy_crash_marker(false, 0);
    }
}

static AUTOSTART_SEQ: AtomicU64 = AtomicU64::new(0);
static AUTOSTART_APPLY_LOCK: Mutex<()> = Mutex::new(());

#[cfg(windows)]
fn windows_system32_exe(exe_name: &str) -> PathBuf {
    let root = env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join(exe_name)
}

pub fn query_os_autostart_enabled() -> bool {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::ptr::null_mut;

        type Hkey = *mut c_void;
        const HKEY_CURRENT_USER: Hkey = 0x8000_0001usize as Hkey;
        const KEY_QUERY_VALUE: u32 = 0x0001;

        #[link(name = "advapi32")]
        extern "system" {
            fn RegOpenKeyExW(
                h_key: Hkey,
                lp_sub_key: *const u16,
                ul_options: u32,
                sam_desired: u32,
                phk_result: *mut Hkey,
            ) -> i32;
            fn RegQueryValueExW(
                h_key: Hkey,
                lp_value_name: *const u16,
                lp_reserved: *mut u32,
                lp_type: *mut u32,
                lp_data: *mut u8,
                lpcb_data: *mut u32,
            ) -> i32;
            fn RegCloseKey(h_key: Hkey) -> i32;
        }

        let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
        unsafe {
            let subkey = wide(r"Software\Microsoft\Windows\CurrentVersion\Run");
            let mut hkey: Hkey = null_mut();
            if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_QUERY_VALUE, &mut hkey) != 0 {
                return false;
            }
            let val_name = wide("HajimiDesktop");
            let mut cb_data: u32 = 0;
            let rc = RegQueryValueExW(
                hkey,
                val_name.as_ptr(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut cb_data,
            );
            let _ = RegCloseKey(hkey);
            rc == 0 && cb_data > 2
        }
    }
    #[cfg(target_os = "linux")]
    {
        let cfg_home = env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|h| PathBuf::from(h).join(".config"))
            });
        cfg_home
            .map(|c| c.join("autostart/hajimi-desktop.desktop").is_file())
            .unwrap_or(false)
    }
    #[cfg(target_os = "macos")]
    {
        env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| {
                PathBuf::from(h)
                    .join("Library/LaunchAgents/com.yz9999.hajimi.desktop.plist")
                    .is_file()
            })
            .unwrap_or(false)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        false
    }
}

#[cfg(windows)]
fn apply_os_autostart(enabled: bool) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let reg_exe = windows_system32_exe("reg.exe");
    if let Ok(exe) = env::current_exe() {
        if enabled {
            let _ = std::process::Command::new(&reg_exe)
                .args([
                    "add",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "/v",
                    "HajimiDesktop",
                    "/t",
                    "REG_SZ",
                    "/d",
                    &format!("\"{}\"", exe.display()),
                    "/f",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
        } else {
            let _ = std::process::Command::new(&reg_exe)
                .args([
                    "delete",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                    "/v",
                    "HajimiDesktop",
                    "/f",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
        }
    }
}

#[cfg(not(windows))]
fn apply_os_autostart(enabled: bool) {
    let Ok(exe) = env::current_exe() else { return };
    #[cfg(target_os = "linux")]
    {
        let cfg_home = env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|h| PathBuf::from(h).join(".config"))
            });
        let Some(cfg_home) = cfg_home else { return };
        let desktop_file = cfg_home.join("autostart/hajimi-desktop.desktop");
        if enabled {
            if let Some(parent) = desktop_file.parent() {
                let _ = create_private_dir_all(parent);
            }
            let body = format!(
                "[Desktop Entry]\nType=Application\nName=Hajimi Desktop\nExec=\"{}\"\nTerminal=false\nX-GNOME-Autostart-enabled=true\n",
                exe.display()
            );
            let _ = write_private_atomic(&desktop_file, body.as_bytes());
        } else if desktop_file.exists() {
            let _ = fs::remove_file(&desktop_file);
        }
    }
    #[cfg(target_os = "macos")]
    {
        let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()).map(PathBuf::from) else {
            return;
        };
        let plist_path = home.join("Library/LaunchAgents/com.yz9999.hajimi.desktop.plist");
        if enabled {
            if let Some(parent) = plist_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let exe_xml = exe
                .display()
                .to_string()
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;");
            let plist = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n  <key>Label</key><string>com.yz9999.hajimi.desktop</string>\n  <key>ProgramArguments</key><array><string>{exe_xml}</string></array>\n  <key>RunAtLoad</key><true/>\n</dict>\n</plist>\n"
            );
            let _ = write_private_atomic(&plist_path, plist.as_bytes());
        } else if plist_path.exists() {
            let _ = fs::remove_file(&plist_path);
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (enabled, exe);
    }
}

/// Non-blocking autostart toggle for the egui render thread (offloads `reg.exe` / disk I/O).
pub fn set_os_autostart_async(enabled: bool) {
    let seq = AUTOSTART_SEQ.fetch_add(1, Ordering::SeqCst) + 1;
    let _ = std::thread::Builder::new()
        .name("hajimi-autostart".to_string())
        .spawn(move || {
            let _guard = AUTOSTART_APPLY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            if AUTOSTART_SEQ.load(Ordering::SeqCst) == seq {
                apply_os_autostart(enabled);
            }
        });
}

/// Binds the embedded Win32 PE `RT_GROUP_ICON` (`ID = 1`) directly onto both the `HWND` (`WM_SETICON`)
/// and the `winit` window class (`GCLP_HICON` / `GCLP_HICONSM`) so frameless (`with_decorations(false)`)
/// windows always display the crisp multi-DPI application icon on the Windows 10/11 Taskbar & Alt+Tab.
pub fn ensure_windows_hwnd_class_icon_once() {
    #[cfg(all(windows, target_pointer_width = "64"))]
    {
        use std::ffi::c_void;
        static APPLIED: AtomicBool = AtomicBool::new(false);
        if APPLIED.load(Ordering::Acquire) {
            return;
        }

        #[repr(C)]
        struct IconPair {
            big: isize,
            small: isize,
            applied_any: bool,
        }

        #[link(name = "kernel32")]
        extern "system" {
            fn GetModuleHandleW(lp_module_name: *const u16) -> *mut c_void;
            fn GetCurrentThreadId() -> u32;
        }

        #[link(name = "user32")]
        extern "system" {
            fn GetSystemMetrics(n_index: i32) -> i32;
            fn LoadImageW(
                h_inst: *mut c_void,
                name: *const u16,
                type_: u32,
                cx: i32,
                cy: i32,
                fu_load: u32,
            ) -> isize;
            fn EnumThreadWindows(
                dw_thread_id: u32,
                lpfn: unsafe extern "system" fn(*mut c_void, isize) -> i32,
                l_param: isize,
            ) -> i32;
            fn IsWindowVisible(h_wnd: *mut c_void) -> i32;
            fn SendMessageW(h_wnd: *mut c_void, msg: u32, w_param: usize, l_param: isize) -> isize;
            fn SetClassLongPtrW(h_wnd: *mut c_void, n_index: i32, dw_new_long: isize) -> usize;
        }

        unsafe extern "system" fn apply_to_thread_hwnd(hwnd: *mut c_void, lparam: isize) -> i32 {
            if !hwnd.is_null() && IsWindowVisible(hwnd) != 0 {
                let pair = &mut *(lparam as *mut IconPair);
                const WM_SETICON: u32 = 0x0080;
                const GCLP_HICON: i32 = -14;
                const GCLP_HICONSM: i32 = -34;
                if pair.big != 0 {
                    let _ = SendMessageW(hwnd, WM_SETICON, 1, pair.big);
                    let _ = SetClassLongPtrW(hwnd, GCLP_HICON, pair.big);
                }
                if pair.small != 0 {
                    let _ = SendMessageW(hwnd, WM_SETICON, 0, pair.small);
                    let _ = SetClassLongPtrW(hwnd, GCLP_HICONSM, pair.small);
                }
                pair.applied_any = true;
            }
            1
        }

        unsafe {
            let hmod = GetModuleHandleW(std::ptr::null());
            if hmod.is_null() {
                return;
            }
            const IMAGE_ICON: u32 = 1;
            let cx_big = GetSystemMetrics(11).max(32);
            let cy_big = GetSystemMetrics(12).max(32);
            let cx_sm = GetSystemMetrics(49).max(16);
            let cy_sm = GetSystemMetrics(50).max(16);
            let h_big = LoadImageW(hmod, 1usize as *const u16, IMAGE_ICON, cx_big, cy_big, 0);
            let h_sm = LoadImageW(hmod, 1usize as *const u16, IMAGE_ICON, cx_sm, cy_sm, 0);
            if h_big == 0 && h_sm == 0 {
                APPLIED.store(true, Ordering::Release);
                return;
            }
            let mut pair = IconPair {
                big: h_big,
                small: h_sm,
                applied_any: false,
            };
            let _ = EnumThreadWindows(
                GetCurrentThreadId(),
                apply_to_thread_hwnd,
                (&mut pair as *mut IconPair) as isize,
            );
            if pair.applied_any {
                APPLIED.store(true, Ordering::Release);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_write_private_atomic_and_content_equality() {
        let dir = env::temp_dir().join(format!("hajimi_plat_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        create_private_dir_all(&dir).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let d_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(d_mode, 0o700);
        }

        let target = dir.join("hajimi.conf");
        write_private_atomic(&target, b"alpha-1234").unwrap();
        assert!(file_content_equals(&target, b"alpha-1234"));
        // Same byte length (10 bytes), different content -> must detect mismatch (P0-3).
        assert!(!file_content_equals(&target, b"alpha-9999"));

        write_private_atomic(&target, b"beta-updated-config").unwrap();
        assert!(file_content_equals(&target, b"beta-updated-config"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let f_mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(f_mode, 0o600);
        }

        // Ensure no leftover temporary files remain in the directory.
        let entries: Vec<_> = fs::read_dir(&dir).unwrap().flatten().collect();
        assert_eq!(entries.len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_safe_unix_daemon_path_allowlist() {
        for ok_linux in [
            "/usr/bin/hajimi-daemon",
            "/usr/local/bin/hajimi-daemon",
            "/usr/lib/hajimi-desktop/hajimi-daemon",
            "/usr/lib/hajimi/hajimi-daemon",
        ] {
            assert!(is_safe_unix_daemon_path_str(ok_linux, false), "should allow {ok_linux}");
            assert!(is_safe_unix_daemon_path_str(ok_linux, true), "should allow {ok_linux}");
        }

        assert!(is_safe_unix_daemon_path_str(
            "/Library/PrivilegedHelperTools/com.yz9999.hajimi.helper",
            true
        ));
        assert!(!is_safe_unix_daemon_path_str(
            "/Library/PrivilegedHelperTools/com.yz9999.hajimi.helper",
            false
        ));
        assert!(is_safe_unix_daemon_path_str(
            "/Applications/Hajimi.app/Contents/MacOS/hajimi-daemon",
            true
        ));
        assert!(is_safe_unix_daemon_path_str(
            "/System/Volumes/Data/Applications/Hajimi.app/Contents/MacOS/hajimi-daemon",
            true
        ));

        for rejected in [
            "hajimi-daemon",
            "/tmp/hajimi-daemon",
            "/home/user/.config/Hajimi/hajimi-daemon",
            "/Users/user/Library/Application Support/Hajimi/hajimi-daemon",
            "/Users/user/Downloads/Hajimi.app/Contents/MacOS/hajimi-daemon",
            "/Applications/Hajimi.app/Contents/MacOS/../hajimi-daemon",
            "/Applications/Subdir/Hajimi.app/Contents/MacOS/hajimi-daemon",
            "/usr/bin/../tmp/hajimi-daemon",
        ] {
            assert!(!is_safe_unix_daemon_path_str(rejected, false), "must reject {rejected}");
            assert!(!is_safe_unix_daemon_path_str(rejected, true), "must reject {rejected}");
        }
    }

    #[test]
    fn test_inactive_session_proxy_panic_cleanup_is_noop() {
        assert!(!SYS_PROXY_ACTIVE_BY_SESSION.load(Ordering::SeqCst));
        // When session never enabled system proxy, best-effort cleanup must not touch OS settings.
        disable_system_proxy_if_active_best_effort();
        assert!(!SYS_PROXY_ACTIVE_BY_SESSION.load(Ordering::SeqCst));
    }

    #[test]
    fn test_sanitize_safe_profile_filename_blocks_traversal_and_device_names() {
        assert_eq!(
            sanitize_safe_profile_filename("my_sub-2026.yaml").as_deref(),
            Some("my_sub-2026.yaml")
        );
        assert_eq!(
            sanitize_safe_profile_filename("机场订阅_VIP.conf").as_deref(),
            Some("机场订阅_VIP.conf")
        );

        for bad in [
            "",
            ".",
            "..",
            "../hajimi.conf",
            r"..\hajimi.conf",
            "sub/evil.yaml",
            r"C:\Windows\System32\drivers\etc\hosts",
            "/etc/passwd",
            "CON.yaml",
            "nul.txt",
            "COM1.conf",
            "bad\0name.yaml",
            "bad\nname.yaml",
        ] {
            assert!(
                sanitize_safe_profile_filename(bad).is_none(),
                "must reject unsafe profile filename: {bad:?}"
            );
        }
    }
}
