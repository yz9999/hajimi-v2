//! Cross-Platform Native OS Integration (`v0.9.4`):
//! - Native Open/Save File Dialogs (`GetOpenFileNameW` / `GetSaveFileNameW` on Windows, `osascript` on macOS, `zenity`/`kdialog` on Linux)
//! - System HTTP/HTTPS Proxy Configuration (`HKCU\...\Internet Settings`, `networksetup`, `gsettings`/`kwriteconfig`)
//! - Bundled WHQL `wintun.dll` Offline Extraction & Three-Platform One-Click Elevation (`ShellExecuteW("runas")` / `pkexec` / `osascript`)

use hajimi_core::RuntimeEngine;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::{env, fs};

#[cfg(all(windows, feature = "embed-win-bundle"))]
const ACTUAL_DAEMON_EXE: &[u8] = include_bytes!(env!("HAJIMI_WIN_DAEMON_EXE"));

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

pub fn app_data_dir() -> PathBuf {
    let base = env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| {
            if cfg!(target_os = "macos") {
                env::var_os("HOME").map(|h| PathBuf::from(h).join("Library/Application Support"))
            } else {
                env::var_os("HOME").map(|h| PathBuf::from(h).join(".config"))
            }
        })
        .unwrap_or_else(env::temp_dir);
    let dir = base.join("Hajimi");
    let _ = fs::create_dir_all(&dir);
    dir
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

#[cfg(windows)]
pub fn pick_local_subscription_file() -> Option<PathBuf> {
    use std::ptr::{null, null_mut};

    #[link(name = "comdlg32")]
    extern "system" {
        fn GetOpenFileNameW(lpofn: *mut WinOpenSaveFileNameW) -> i32;
    }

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
    let script = format!(
        "POSIX path of (choose file name with prompt \"导出 Hajimi 内核日志\" default name \"{}\")",
        default_filename.replace('"', "")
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

pub fn extract_bundled_windows_binaries(data_dir: &Path) {
    #[cfg(windows)]
    {
        let needs_refresh = |p: &Path| -> bool {
            match fs::metadata(p) {
                Ok(m) => m.len() != (EMBEDDED_WINTUN_DLL.len() as u64),
                Err(_) => true,
            }
        };
        let wt_data = data_dir.join("wintun.dll");
        if needs_refresh(&wt_data) {
            let _ = fs::write(&wt_data, EMBEDDED_WINTUN_DLL);
        }
        if let Ok(exe) = env::current_exe() {
            if let Some(dir) = exe.parent() {
                let wt_adj = dir.join("wintun.dll");
                if needs_refresh(&wt_adj) {
                    let _ = fs::write(&wt_adj, EMBEDDED_WINTUN_DLL);
                }
            }
        }
    }
    #[cfg(all(windows, feature = "embed-win-bundle"))]
    {
        let daemon_dst = data_dir.join("hajimi-daemon.exe");
        let needs_daemon = fs::metadata(&daemon_dst)
            .map(|m| m.len() != (ACTUAL_DAEMON_EXE.len() as u64))
            .unwrap_or(true);
        if needs_daemon {
            let _ = fs::write(&daemon_dst, ACTUAL_DAEMON_EXE);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = data_dir;
    }
}

pub fn try_activate_tun(engine: &Arc<RuntimeEngine>, data_dir: &Path) -> Result<String, String> {
    #[cfg(windows)]
    extract_bundled_windows_binaries(data_dir);
    engine.start_tun_native(data_dir)
}

pub fn deactivate_tun(engine: &Arc<RuntimeEngine>) {
    engine.stop_tun_native();
}

#[cfg(not(windows))]
fn locate_unix_daemon_binary(data_dir: &Path) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("hajimi-daemon"));
        }
    }
    candidates.push(data_dir.join("hajimi-daemon"));
    candidates.push(PathBuf::from("/usr/bin/hajimi-daemon"));
    candidates.push(PathBuf::from("/usr/local/bin/hajimi-daemon"));
    candidates.push(PathBuf::from("/usr/lib/hajimi-desktop/hajimi-daemon"));
    #[cfg(target_os = "macos")]
    candidates.push(PathBuf::from("/Library/PrivilegedHelperTools/com.yz9999.hajimi.helper"));

    candidates.into_iter().find(|p| p.is_file())
}

#[cfg(not(windows))]
pub fn install_and_start_unix_service_blocking(data_dir: &Path) -> Result<(), String> {
    let Some(daemon_bin) = locate_unix_daemon_binary(data_dir) else {
        return Err("未找到同目录或系统路径下的 hajimi-daemon 守护程序".to_string());
    };
    let bin_str = daemon_bin.to_string_lossy().into_owned();

    #[cfg(target_os = "macos")]
    {
        let escaped = bin_str.replace('\\', "\\\\").replace('"', "\\\"");
        let script = format!(
            "do shell script \"\\\"{escaped}\\\" --install-service\" with administrator privileges"
        );
        let out = std::process::Command::new("osascript")
            .args(["-e", &script])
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
    for _ in 0..30 {
        if Path::new(sock).exists() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Ok(())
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

#[cfg(windows)]
pub fn set_os_system_proxy(enabled: bool, http_port: u16) {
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
            let _ = RegSetValueExW(
                hkey,
                en_name.as_ptr(),
                0,
                REG_DWORD,
                &en_val as *const u32 as *const u8,
                4,
            );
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
                let bypass_val = wide("localhost;127.*;10.*;172.16.*;192.168.*;<local>");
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
            let _ = InternetSetOptionW(null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, null_mut(), 0);
            let _ = InternetSetOptionW(null_mut(), INTERNET_OPTION_REFRESH, null_mut(), 0);
        }
    }
}

#[cfg(not(windows))]
pub fn set_os_system_proxy(enabled: bool, http_port: u16) {
    let p_str = http_port.to_string();
    #[cfg(target_os = "macos")]
    {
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
        for svc in &services {
            if enabled {
                let _ = std::process::Command::new("/usr/sbin/networksetup")
                    .args(["-setwebproxy", svc, "127.0.0.1", &p_str])
                    .status();
                let _ = std::process::Command::new("/usr/sbin/networksetup")
                    .args(["-setsecurewebproxy", svc, "127.0.0.1", &p_str])
                    .status();
            }
            let _ = std::process::Command::new("/usr/sbin/networksetup")
                .args(["-setwebproxystate", svc, state])
                .status();
            let _ = std::process::Command::new("/usr/sbin/networksetup")
                .args(["-setsecurewebproxystate", svc, state])
                .status();
        }
    }
    #[cfg(target_os = "linux")]
    {
        if enabled {
            let _ = std::process::Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "mode", "manual"])
                .status();
            for proto in ["http", "https"] {
                let schema = format!("org.gnome.system.proxy.{proto}");
                let _ = std::process::Command::new("gsettings")
                    .args(["set", &schema, "host", "127.0.0.1"])
                    .status();
                let _ = std::process::Command::new("gsettings")
                    .args(["set", &schema, "port", &p_str])
                    .status();
            }
        } else {
            let _ = std::process::Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "mode", "none"])
                .status();
        }
    }
}

#[cfg(windows)]
pub fn set_os_autostart(enabled: bool) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    if let Ok(exe) = env::current_exe() {
        if enabled {
            let _ = std::process::Command::new("reg.exe")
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
            let _ = std::process::Command::new("reg.exe")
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
pub fn set_os_autostart(enabled: bool) {
    let Ok(exe) = env::current_exe() else { return };
    #[cfg(target_os = "linux")]
    {
        let cfg_home = env::var("XDG_CONFIG_HOME").unwrap_or_else(|_| {
            let h = env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
            format!("{h}/.config")
        });
        let desktop_file = PathBuf::from(cfg_home).join("autostart/hajimi-desktop.desktop");
        if enabled {
            if let Some(parent) = desktop_file.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let body = format!(
                "[Desktop Entry]\nType=Application\nName=Hajimi Desktop\nExec=\"{}\"\nTerminal=false\nX-GNOME-Autostart-enabled=true\n",
                exe.display()
            );
            let _ = fs::write(&desktop_file, body);
        } else if desktop_file.exists() {
            let _ = fs::remove_file(&desktop_file);
        }
    }
    #[cfg(target_os = "macos")]
    {
        let home = env::var("HOME").unwrap_or_else(|_| "/Users/Shared".to_string());
        let plist_path = PathBuf::from(home).join("Library/LaunchAgents/com.yz9999.hajimi.desktop.plist");
        if enabled {
            if let Some(parent) = plist_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let plist = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n  <key>Label</key><string>com.yz9999.hajimi.desktop</string>\n  <key>ProgramArguments</key><array><string>{}</string></array>\n  <key>RunAtLoad</key><true/>\n</dict>\n</plist>\n",
                exe.display()
            );
            let _ = fs::write(&plist_path, plist);
        } else if plist_path.exists() {
            let _ = fs::remove_file(&plist_path);
        }
    }
}
