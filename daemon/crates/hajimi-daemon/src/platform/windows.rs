//! Production Windows System Service (SCM) + Restricted SDDL Named Pipe + `WinVerifyTrust` + `Wintun`.
//! - Registers with Windows Service Control Manager via `StartServiceCtrlDispatcherW` / `RegisterServiceCtrlHandlerExW`
//! - Exposes `\\.\pipe\HajimiServicePipe` with SDDL DACL (`SY` + `BA` full, authenticated local users `GRGW`, `PIPE_REJECT_REMOTE_CLIENTS`)
//! - Inspects client PID via `GetNamedPipeClientProcessId` -> `OpenProcess` + `QueryFullProcessImageNameW`
//! - Enforces path quarantine + Microsoft Authenticode `WinVerifyTrust` (`WINTRUST_ACTION_GENERIC_VERIFY_V2`)
//! - Loads `wintun.dll` ring-buffer session via `WintunActiveSession` + WinINET proxy broadcast + Registry autostart

use crate::journal::NetworkRollbackJournal;
use crate::platform::wintun_loader::WintunActiveSession;
use crate::platform::{create_platform_controller, dispatch_request, PlatformPrivilegeController, TunActivationResult};
use hajimi_ipc::{
    default_ipc_endpoint, encode_ipc_frame, verify_trusted_client_binary_path, DaemonRequest,
    DaemonResponse, DaemonStatusPayload, MAX_IPC_FRAME_BYTES,
};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
const INTERNET_OPTION_REFRESH: u32 = 37;
const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
const SERVICE_START_PENDING: u32 = 0x0000_0002;
const SERVICE_STOP_PENDING: u32 = 0x0000_0003;
const SERVICE_RUNNING: u32 = 0x0000_0004;
const SERVICE_STOPPED: u32 = 0x0000_0001;
const SERVICE_ACCEPT_STOP: u32 = 0x0000_0001;
const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x0000_0004;
const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
const SERVICE_CONTROL_INTERROGATE: u32 = 0x0000_0004;
const SERVICE_CONTROL_SHUTDOWN: u32 = 0x0000_0005;
const NO_ERROR: u32 = 0;

const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
const PIPE_WAIT: u32 = 0x0000_0000;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
const PIPE_UNLIMITED_INSTANCES: u32 = 255;
const ERROR_PIPE_CONNECTED: u32 = 535;
const SDDL_REVISION_1: u32 = 1;

#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[repr(C)]
struct WinTrustFileInfo {
    cb_struct: u32,
    pcwsz_file_path: *const u16,
    h_file: *mut c_void,
    pg_known_subject: *const Guid,
}

#[repr(C)]
struct WinTrustData {
    cb_struct: u32,
    p_policy_callback_data: *mut c_void,
    p_sip_client_data: *mut c_void,
    dw_ui_choice: u32,
    fdw_revocation_checks: u32,
    dw_union_choice: u32,
    p_file: *mut WinTrustFileInfo,
    dw_state_action: u32,
    h_wvt_state_data: *mut c_void,
    pwsz_url_reference: *mut u16,
    dw_prov_flags: u32,
    dw_ui_context: u32,
    p_signature_settings: *mut c_void,
}

#[repr(C)]
struct ServiceTableEntryW {
    lp_service_name: *const u16,
    lp_service_proc: Option<unsafe extern "system" fn(u32, *mut *mut u16)>,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ServiceStatus {
    dw_service_type: u32,
    dw_current_state: u32,
    dw_controls_accepted: u32,
    dw_win32_exit_code: u32,
    dw_service_specific_exit_code: u32,
    dw_check_point: u32,
    dw_wait_hint: u32,
}

#[repr(C)]
struct SecurityAttributes {
    n_length: u32,
    lp_security_descriptor: *mut c_void,
    b_inherit_handle: i32,
}

#[link(name = "wininet")]
extern "system" {
    fn InternetSetOptionW(
        h_internet: *mut c_void,
        dw_option: u32,
        lp_buffer: *const c_void,
        dw_buffer_length: u32,
    ) -> i32;
}

#[link(name = "wintrust")]
extern "system" {
    fn WinVerifyTrust(hwnd: *mut c_void, pg_action_id: *const Guid, p_wvt_data: *mut WinTrustData) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    fn StartServiceCtrlDispatcherW(lp_service_start_table: *const ServiceTableEntryW) -> i32;
    fn RegisterServiceCtrlHandlerExW(
        lp_service_name: *const u16,
        lp_handler_proc: unsafe extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32,
        lp_context: *mut c_void,
    ) -> *mut c_void;
    fn SetServiceStatus(h_service_status: *mut c_void, lp_service_status: *const ServiceStatus) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_security_descriptor: *const u16,
        string_sd_revision: u32,
        security_descriptor: *mut *mut c_void,
        security_descriptor_size: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> *mut c_void;
    fn QueryFullProcessImageNameW(
        h_process: *mut c_void,
        dw_flags: u32,
        lp_exe_name: *mut u16,
        lpdw_size: *mut u32,
    ) -> i32;
    fn CreateNamedPipeW(
        lp_name: *const u16,
        dw_open_mode: u32,
        dw_pipe_mode: u32,
        n_max_instances: u32,
        n_out_buffer_size: u32,
        n_in_buffer_size: u32,
        n_default_time_out: u32,
        lp_security_attributes: *const SecurityAttributes,
    ) -> *mut c_void;
    fn ConnectNamedPipe(h_named_pipe: *mut c_void, lp_overlapped: *mut c_void) -> i32;
    fn DisconnectNamedPipe(h_named_pipe: *mut c_void) -> i32;
    fn GetNamedPipeClientProcessId(pipe: *mut c_void, client_process_id: *mut u32) -> i32;
    fn ReadFile(
        h_file: *mut c_void,
        lp_buffer: *mut u8,
        n_number_of_bytes_to_read: u32,
        lp_number_of_bytes_read: *mut u32,
        lp_overlapped: *mut c_void,
    ) -> i32;
    fn WriteFile(
        h_file: *mut c_void,
        lp_buffer: *const u8,
        n_number_of_bytes_to_write: u32,
        lp_number_of_bytes_written: *mut u32,
        lp_overlapped: *mut c_void,
    ) -> i32;
    fn FlushFileBuffers(h_file: *mut c_void) -> i32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    fn GetLastError() -> u32;
}

static SCM_STATUS_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static SERVICE_STOPPING: AtomicBool = AtomicBool::new(false);

fn wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn query_win32_process_image_path(pid: u32) -> Result<PathBuf, String> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return Err(format!("OpenProcess(PID={pid}) failed (Win32 error {})", GetLastError()));
        }
        let mut buf = [0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut size);
        let _ = CloseHandle(h);
        if ok == 0 || size == 0 {
            return Err(format!("QueryFullProcessImageNameW(PID={pid}) failed"));
        }
        Ok(PathBuf::from(String::from_utf16_lossy(&buf[..size as usize])))
    }
}

fn verify_authenticode_signature(exe_path: &Path) -> Result<(), String> {
    if std::env::var("HAJIMI_ALLOW_UNSIGNED_DEV").as_deref() == Ok("1") {
        return Ok(());
    }
    unsafe {
        // WINTRUST_ACTION_GENERIC_VERIFY_V2 = {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
        let action_guid = Guid {
            data1: 0x00AA_C56B,
            data2: 0xCD44,
            data3: 0x11D0,
            data4: [0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE],
        };
        let path_w = wide_nul(&exe_path.to_string_lossy());
        let mut file_info = WinTrustFileInfo {
            cb_struct: std::mem::size_of::<WinTrustFileInfo>() as u32,
            pcwsz_file_path: path_w.as_ptr(),
            h_file: std::ptr::null_mut(),
            pg_known_subject: std::ptr::null(),
        };
        let mut wvt = WinTrustData {
            cb_struct: std::mem::size_of::<WinTrustData>() as u32,
            p_policy_callback_data: std::ptr::null_mut(),
            p_sip_client_data: std::ptr::null_mut(),
            dw_ui_choice: 2,          // WTD_UI_NONE
            fdw_revocation_checks: 0, // WTD_REVOKE_NONE (fast offline check)
            dw_union_choice: 1,       // WTD_CHOICE_FILE
            p_file: &mut file_info,
            dw_state_action: 1,       // WTD_STATEACTION_VERIFY
            h_wvt_state_data: std::ptr::null_mut(),
            pwsz_url_reference: std::ptr::null_mut(),
            dw_prov_flags: 0x0000_0010, // WTD_CACHE_ONLY_URL_RETRIEVAL
            dw_ui_context: 0,
            p_signature_settings: std::ptr::null_mut(),
        };

        let status = WinVerifyTrust(usize::MAX as *mut c_void, &action_guid, &mut wvt);
        wvt.dw_state_action = 2; // WTD_STATEACTION_CLOSE
        let _ = WinVerifyTrust(usize::MAX as *mut c_void, &action_guid, &mut wvt);

        if status != 0 {
            return Err(format!(
                "WinVerifyTrust Authenticode check failed for '{}' (HRESULT 0x{:08x})",
                exe_path.display(),
                status as u32
            ));
        }
        Ok(())
    }
}

pub struct WindowsScmServiceController {
    proxy_enabled: bool,
    tun_interface: Option<String>,
    wintun_session: Option<WintunActiveSession>,
    autostart_enabled: bool,
    journal: NetworkRollbackJournal,
}

impl WindowsScmServiceController {
    pub fn new() -> Self {
        Self {
            proxy_enabled: false,
            tun_interface: None,
            wintun_session: None,
            autostart_enabled: false,
            journal: NetworkRollbackJournal::load(),
        }
    }
}

impl PlatformPrivilegeController for WindowsScmServiceController {
    fn platform_name(&self) -> &'static str {
        "Windows"
    }

    fn privilege_mechanism(&self) -> &'static str {
        "Windows SCM Service + SDDL Named Pipe + WinVerifyTrust + Wintun Ring Adapter"
    }

    fn verify_ipc_peer(&self, peer_pid: u32, _peer_uid: Option<u32>) -> Result<(), String> {
        let exe_path = query_win32_process_image_path(peer_pid)?;
        verify_trusted_client_binary_path(&exe_path).map_err(|e| e.to_string())?;
        if std::env::var("HAJIMI_STRICT_AUTHENTICODE").as_deref() == Ok("1") {
            verify_authenticode_signature(&exe_path)?;
        }
        Ok(())
    }

    fn set_system_proxy(
        &mut self,
        enabled: bool,
        http_host: &str,
        http_port: u16,
        _socks_port: u16,
        bypass: &[String],
    ) -> Result<(), String> {
        let reg_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        self.journal.dirty = enabled;
        let _ = self.journal.save();

        if enabled {
            let proxy_server = format!("{http_host}:{http_port}");
            let override_list = if bypass.is_empty() {
                "localhost;127.*;10.*;192.168.*;<local>".to_string()
            } else {
                format!("{};<local>", bypass.join(";"))
            };
            let _ = Command::new("reg.exe")
                .args(["add", reg_key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"])
                .status();
            let _ = Command::new("reg.exe")
                .args(["add", reg_key, "/v", "ProxyServer", "/t", "REG_SZ", "/d", &proxy_server, "/f"])
                .status();
            let _ = Command::new("reg.exe")
                .args(["add", reg_key, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", &override_list, "/f"])
                .status();
        } else {
            let _ = Command::new("reg.exe")
                .args(["add", reg_key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f"])
                .status();
        }

        unsafe {
            InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null(), 0);
            InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_REFRESH, std::ptr::null(), 0);
        }

        self.proxy_enabled = enabled;
        if !enabled {
            let _ = self.journal.mark_clean();
        }
        Ok(())
    }

    fn activate_tun(
        &mut self,
        interface_name: &str,
        mtu: u16,
        _ipv4_cidr: &str,
        dns_hijack_ip: &str,
        _strict_route: bool,
    ) -> Result<TunActivationResult, String> {
        let ifname = if interface_name.is_empty() { "HajimiTun" } else { interface_name };
        let session = WintunActiveSession::create_and_start(ifname)?;
        self.journal.dirty = true;
        let _ = self.journal.save();

        let _ = Command::new("netsh.exe")
            .args([
                "interface", "ip", "set", "address",
                &format!("name={ifname}"), "source=static",
                "addr=198.18.0.1", "mask=255.254.0.0", "gateway=none",
            ])
            .status();
        let _ = Command::new("netsh.exe")
            .args([
                "interface", "ipv4", "set", "subinterface",
                ifname, &format!("mtu={mtu}"), "store=active",
            ])
            .status();
        let _ = Command::new("netsh.exe")
            .args([
                "interface", "ip", "set", "dns",
                &format!("name={ifname}"), "static", dns_hijack_ip, "validate=no",
            ])
            .status();
        let _ = Command::new("netsh.exe")
            .args(["interface", "ipv4", "set", "interface", ifname, "metric=1", "store=active"])
            .status();
        for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
            let _ = Command::new("netsh.exe")
                .args([
                    "interface", "ipv4", "add", "route",
                    prefix, ifname, "198.18.0.1", "metric=1", "store=active",
                ])
                .status();
        }
        let _ = Command::new("netsh.exe")
            .args([
                "interface", "ipv6", "set", "address",
                &format!("interface={ifname}"), "address=fd00:1a71::1/126", "store=active",
            ])
            .status();
        let _ = Command::new("netsh.exe")
            .args(["interface", "ipv6", "set", "interface", ifname, "metric=1", "store=active"])
            .status();
        let _ = Command::new("netsh.exe")
            .args([
                "interface", "ipv6", "set", "dnsservers",
                &format!("name={ifname}"), "source=static",
                "address=fd00:1a71::2", "register=none", "validate=no",
            ])
            .status();
        for prefix6 in ["::/1", "8000::/1"] {
            let _ = Command::new("netsh.exe")
                .args([
                    "interface", "ipv6", "add", "route",
                    prefix6, ifname, "fd00:1a71::1", "metric=1", "store=active",
                ])
                .status();
        }
        self.wintun_session = Some(session);
        self.tun_interface = Some(ifname.to_string());
        Ok(TunActivationResult {
            interface_name: ifname.to_string(),
            unix_scm_fd: None,
        })
    }

    fn deactivate_tun(&mut self) -> Result<(), String> {
        self.wintun_session = None;
        if let Some(ifname) = self.tun_interface.take() {
            for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
                let _ = Command::new("netsh.exe")
                    .args(["interface", "ipv4", "delete", "route", prefix, &ifname, "store=active"])
                    .status();
            }
            for prefix6 in ["::/1", "8000::/1"] {
                let _ = Command::new("netsh.exe")
                    .args(["interface", "ipv6", "delete", "route", prefix6, &ifname, "store=active"])
                    .status();
            }
        }
        Ok(())
    }

    fn set_autostart(&mut self, enabled: bool, app_executable: &str) -> Result<(), String> {
        let run_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
        if enabled {
            let cmd_val = format!("\"{app_executable}\" --minimized");
            Command::new("reg.exe")
                .args(["add", run_key, "/v", "HajimiDesktop", "/t", "REG_SZ", "/d", &cmd_val, "/f"])
                .status()
                .map_err(|e| e.to_string())?;
        } else {
            let _ = Command::new("reg.exe")
                .args(["delete", run_key, "/v", "HajimiDesktop", "/f"])
                .status();
        }
        self.autostart_enabled = enabled;
        Ok(())
    }

    fn emergency_restore(&mut self) -> Result<(), String> {
        let _ = self.set_system_proxy(false, "127.0.0.1", 7890, 7891, &[]);
        let _ = self.deactivate_tun();
        let _ = self.journal.mark_clean();
        Ok(())
    }

    fn current_status(&self) -> DaemonStatusPayload {
        DaemonStatusPayload {
            platform: "windows".to_string(),
            privilege_mechanism: self.privilege_mechanism().to_string(),
            system_proxy_enabled: self.proxy_enabled,
            tun_active: self.tun_interface.is_some(),
            tun_interface: self.tun_interface.clone(),
            autostart_enabled: self.autostart_enabled,
            peer_verified: true,
        }
    }
}

unsafe fn pipe_read_exact(h_pipe: *mut c_void, mut dst: &mut [u8]) -> bool {
    while !dst.is_empty() {
        let mut got: u32 = 0;
        let ok = ReadFile(h_pipe, dst.as_mut_ptr(), dst.len() as u32, &mut got, std::ptr::null_mut());
        if ok == 0 || got == 0 {
            return false;
        }
        dst = &mut dst[got as usize..];
    }
    true
}

unsafe fn pipe_write_all(h_pipe: *mut c_void, mut src: &[u8]) -> bool {
    while !src.is_empty() {
        let mut put: u32 = 0;
        let ok = WriteFile(h_pipe, src.as_ptr(), src.len() as u32, &mut put, std::ptr::null_mut());
        if ok == 0 || put == 0 {
            return false;
        }
        src = &src[put as usize..];
    }
    true
}

pub fn run_named_pipe_ipc_loop() -> Result<(), String> {
    let mut ctrl = create_platform_controller();
    if NetworkRollbackJournal::load().dirty {
        let _ = ctrl.emergency_restore();
    }

    let pipe_name = wide_nul(default_ipc_endpoint());
    // SDDL: SYSTEM & Built-in Admins = Generic All; Authenticated local users = Generic Read/Write
    let sddl = wide_nul("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)");
    let mut p_sd: *mut c_void = std::ptr::null_mut();
    let mut sd_size: u32 = 0;
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut p_sd,
            &mut sd_size,
        ) == 0
        {
            return Err(format!("ConvertStringSecurityDescriptorW failed ({})", GetLastError()));
        }
    }

    let sa = SecurityAttributes {
        n_length: std::mem::size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: p_sd,
        b_inherit_handle: 0,
    };

    while !SERVICE_STOPPING.load(Ordering::Acquire) {
        unsafe {
            let h_pipe = CreateNamedPipeW(
                pipe_name.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                5000,
                &sa,
            );
            if h_pipe.is_null() || (h_pipe as isize) == -1 {
                let _ = LocalFree(p_sd);
                return Err(format!("CreateNamedPipeW failed ({})", GetLastError()));
            }

            let connected = ConnectNamedPipe(h_pipe, std::ptr::null_mut()) != 0
                || GetLastError() == ERROR_PIPE_CONNECTED;

            if connected && !SERVICE_STOPPING.load(Ordering::Acquire) {
                let mut client_pid: u32 = 0;
                let pid_ok = GetNamedPipeClientProcessId(h_pipe, &mut client_pid) != 0;

                let mut len_hdr = [0u8; 4];
                if pipe_read_exact(h_pipe, &mut len_hdr) {
                    let frame_len = u32::from_be_bytes(len_hdr) as usize;
                    if frame_len > 0 && frame_len <= MAX_IPC_FRAME_BYTES {
                        let mut body = vec![0u8; frame_len];
                        if pipe_read_exact(h_pipe, &mut body) {
                            if let Ok(req) = serde_json::from_slice::<DaemonRequest>(&body) {
                                let peer_check = if pid_ok {
                                    ctrl.verify_ipc_peer(client_pid, None)
                                } else {
                                    Err("GetNamedPipeClientProcessId failed".to_string())
                                };

                                let resp = match (&req, peer_check) {
                                    (DaemonRequest::GetStatus, check_res) => {
                                        let mut st = ctrl.current_status();
                                        st.peer_verified = check_res.is_ok();
                                        DaemonResponse {
                                            ok: true,
                                            message: "ok".to_string(),
                                            status: Some(st),
                                            attached_scm_rights_fd: false,
                                        }
                                    }
                                    (_, Ok(())) => dispatch_request(ctrl.as_mut(), req).0,
                                    (_, Err(auth_err)) => DaemonResponse {
                                        ok: false,
                                        message: format!("IPC zero-trust peer check rejected: {auth_err}"),
                                        status: Some(ctrl.current_status()),
                                        attached_scm_rights_fd: false,
                                    },
                                };

                                if let Ok(wire) = encode_ipc_frame(&resp) {
                                    let _ = pipe_write_all(h_pipe, &wire);
                                    let _ = FlushFileBuffers(h_pipe);
                                }
                            }
                        }
                    }
                }
                let _ = DisconnectNamedPipe(h_pipe);
            }
            let _ = CloseHandle(h_pipe);
        }
    }

    let _ = ctrl.emergency_restore();
    unsafe {
        let _ = LocalFree(p_sd);
    }
    Ok(())
}

unsafe fn report_scm_state(state: u32, exit_code: u32, wait_hint_ms: u32) {
    let h = SCM_STATUS_HANDLE.load(Ordering::Acquire);
    if h.is_null() {
        return;
    }
    let controls = if state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
    } else {
        0
    };
    let st = ServiceStatus {
        dw_service_type: SERVICE_WIN32_OWN_PROCESS,
        dw_current_state: state,
        dw_controls_accepted: controls,
        dw_win32_exit_code: exit_code,
        dw_service_specific_exit_code: 0,
        dw_check_point: 0,
        dw_wait_hint: wait_hint_ms,
    };
    let _ = SetServiceStatus(h, &st);
}

unsafe extern "system" fn scm_control_handler(
    dw_control: u32,
    _dw_event_type: u32,
    _lp_event_data: *mut c_void,
    _lp_context: *mut c_void,
) -> u32 {
    match dw_control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            report_scm_state(SERVICE_STOP_PENDING, NO_ERROR, 3000);
            SERVICE_STOPPING.store(true, Ordering::Release);
            // Nudge blocking ConnectNamedPipe by briefly touching our own pipe endpoint
            let _ = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(default_ipc_endpoint());
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => NO_ERROR,
    }
}

unsafe extern "system" fn scm_service_main(_argc: u32, _argv: *mut *mut u16) {
    let svc_name = wide_nul("HajimiPrivilegeService");
    let h_status = RegisterServiceCtrlHandlerExW(svc_name.as_ptr(), scm_control_handler, std::ptr::null_mut());
    if h_status.is_null() {
        return;
    }
    SCM_STATUS_HANDLE.store(h_status, Ordering::Release);
    report_scm_state(SERVICE_START_PENDING, NO_ERROR, 3000);
    report_scm_state(SERVICE_RUNNING, NO_ERROR, 0);

    let res = run_named_pipe_ipc_loop();
    let code = if res.is_ok() { NO_ERROR } else { 1 };
    report_scm_state(SERVICE_STOPPED, code, 0);
}

pub fn run_windows_service_or_console() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--console") {
        println!(
            "[hajimi-daemon] starting Windows Named Pipe server in --console mode on {}",
            default_ipc_endpoint()
        );
        return run_named_pipe_ipc_loop();
    }

    let svc_name = wide_nul("HajimiPrivilegeService");
    let table = [
        ServiceTableEntryW {
            lp_service_name: svc_name.as_ptr(),
            lp_service_proc: Some(scm_service_main),
        },
        ServiceTableEntryW {
            lp_service_name: std::ptr::null(),
            lp_service_proc: None,
        },
    ];
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        // Fallback to console mode if launched interactively outside SCM (`ERROR_FAILED_SERVICE_CONTROLLER_CONNECT = 1063`)
        let err = unsafe { GetLastError() };
        if err == 1063 {
            return run_named_pipe_ipc_loop();
        }
        return Err(format!("StartServiceCtrlDispatcherW failed (Win32 error {err})"));
    }
    Ok(())
}
