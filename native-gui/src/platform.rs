//! Cross-Platform Native OS Integration (`v0.9.4`):
//! - Native Open/Save File Dialogs (`GetOpenFileNameW` / `GetSaveFileNameW` on Windows, `osascript` on macOS, `zenity`/`kdialog` on Linux)
//! - System HTTP/HTTPS Proxy Configuration (`HKCU\...\Internet Settings`, `networksetup`, `gsettings`)
//! - Bundled WHQL `wintun.dll` Offline Extraction & UAC `ShellExecuteW("runas")` One-Click Elevation

use hajimi_core::RuntimeEngine;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::{env, fs};

#[cfg(all(windows, feature = "embed-win-bundle"))]
const EMBEDDED_DAEMON_EXE: &[u8] = include_bytes!("../../daemon/assets/windows/wintun.dll");
#[cfg(all(windows, feature = "embed-win-bundle"))]
const ACTUAL_DAEMON_EXE: &[u8] = include_bytes!(env!("HAJIMI_WIN_DAEMON_EXE"));

#[cfg(windows)]
const EMBEDDED_WINTUN_DLL: &[u8] = include_bytes!("../../daemon/assets/windows/wintun.dll");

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
        // OFN_OVERWRITEPROMPT (0x2) | OFN_PATHMUSTEXIST (0x800) | OFN_NOCHANGEDIR (0x8)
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
            // User explicitly cancelled zenity dialog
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

    // Fallback when neither zenity nor kdialog is installed on Linux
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
        let _ = EMBEDDED_DAEMON_EXE;
        let daemon_dst = data_dir.join("hajimi-daemon.exe");
        let _ = fs::write(&daemon_dst, ACTUAL_DAEMON_EXE);
    }
    #[cfg(not(windows))]
    {
        let _ = data_dir;
    }
}

pub fn try_activate_tun(engine: &Arc<RuntimeEngine>, data_dir: &Path) -> Result<String, String> {
    #[cfg(windows)]
    {
        extract_bundled_windows_binaries(data_dir);
        return engine.start_tun_native(data_dir);
    }
    #[cfg(not(windows))]
    {
        let _ = engine;
        let _ = data_dir;
        let sock = if cfg!(target_os = "macos") {
            "/var/run/hajimi-helper.sock"
        } else {
            "/run/hajimi/helper.sock"
        };
        if !Path::new(sock).exists() {
            return Err(format!("特权守护服务尚未运行 ({sock})，请点击下方按钮一键授权安装"));
        }
        Ok("已通过 Unix 特权守护服务激活 TUN 虚拟网卡".to_string())
    }
}

pub fn deactivate_tun(engine: &Arc<RuntimeEngine>) {
    engine.stop_tun_native();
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
        install_privilege_service_elevated(data_dir);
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
        let state = if enabled { "on" } else { "off" };
        if enabled {
            let _ = std::process::Command::new("networksetup")
                .args(["-setwebproxy", "Wi-Fi", "127.0.0.1", &p_str])
                .status();
            let _ = std::process::Command::new("networksetup")
                .args(["-setsecurewebproxy", "Wi-Fi", "127.0.0.1", &p_str])
                .status();
        }
        let _ = std::process::Command::new("networksetup")
            .args(["-setwebproxystate", "Wi-Fi", state])
            .status();
        let _ = std::process::Command::new("networksetup")
            .args(["-setsecurewebproxystate", "Wi-Fi", state])
            .status();
    }
    #[cfg(target_os = "linux")]
    {
        if enabled {
            let _ = std::process::Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "mode", "manual"])
                .status();
            let _ = std::process::Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.http", "host", "127.0.0.1"])
                .status();
            let _ = std::process::Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.http", "port", &p_str])
                .status();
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
pub fn set_os_autostart(_enabled: bool) {}

#[cfg(windows)]
#[allow(dead_code)]
pub fn install_privilege_service_elevated(data_dir: &Path) {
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
    extract_bundled_windows_binaries(data_dir);
    let daemon_exe = data_dir.join("hajimi-daemon.exe");
    if daemon_exe.exists() {
        let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
        let op = wide("runas");
        let file = wide(&daemon_exe.to_string_lossy());
        let params = wide("--install-service");
        let cwd = wide(&data_dir.to_string_lossy());
        unsafe {
            let _ = ShellExecuteW(null_mut(), op.as_ptr(), file.as_ptr(), params.as_ptr(), cwd.as_ptr(), 0);
        }
    }
}

#[cfg(not(windows))]
pub fn install_privilege_service_elevated(_data_dir: &Path) {
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("pkexec")
            .args(["/usr/lib/hajimi-desktop/hajimi-daemon", "--install-service"])
            .spawn();
    }
}
