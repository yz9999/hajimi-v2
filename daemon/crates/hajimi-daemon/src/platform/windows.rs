//! Production Windows System Service (SCM) + Restricted SDDL Named Pipe + `WinVerifyTrust`.
//! - Registers with Windows Service Control Manager via `StartServiceCtrlDispatcherW` / `RegisterServiceCtrlHandlerExW`
//! - Exposes `\\.\pipe\HajimiServicePipe` with hardened SDDL DACL (`SY` + `BA` full, authenticated local users `0x0012019b`
//!   without `FILE_CREATE_PIPE_INSTANCE`, `FILE_FLAG_FIRST_PIPE_INSTANCE` on initial pipe, `PIPE_REJECT_REMOTE_CLIENTS`)
//! - Inspects client PID via `GetNamedPipeClientProcessId` -> `OpenProcess` + `QueryFullProcessImageNameW`
//! - Enforces Program Files allowlist + optional compile-time Authenticode `WinVerifyTrust` (`WINTRUST_ACTION_GENERIC_VERIFY_V2`)

use crate::journal::{ensure_not_symlink_or_reparse, NetworkRollbackJournal};
use crate::platform::{create_platform_controller, dispatch_request, PlatformPrivilegeController, TunActivationResult};
use crate::validate::validate_interface_name;
use hajimi_ipc::{
    default_ipc_endpoint, encode_ipc_frame, is_trusted_windows_install_path,
    windows_trusted_install_roots, DaemonRequest, DaemonResponse, DaemonStatusPayload,
    MAX_IPC_FRAME_BYTES,
};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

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
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
const PIPE_WAIT: u32 = 0x0000_0000;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
const ERROR_PIPE_CONNECTED: u32 = 535;
const ERROR_IO_PENDING: u32 = 997;
const WAIT_OBJECT_0: u32 = 0;
const INFINITE: u32 = 0xFFFF_FFFF;
const PIPE_IO_TIMEOUT_MS: u64 = 5_000;
const SDDL_REVISION_1: u32 = 1;

/// Hardened Named Pipe DACL (D1):
/// - `SY` (LocalSystem) & `BA` (Built-in Administrators): `GA` (Generic All)
/// - `AU` (Authenticated Users): `0x0012019b` = `SYNCHRONIZE | READ_CONTROL | FILE_WRITE_ATTRIBUTES |
///   FILE_READ_ATTRIBUTES | FILE_WRITE_EA | FILE_READ_EA | FILE_WRITE_DATA | FILE_READ_DATA`
///   (explicitly omits `0x0004 = FILE_CREATE_PIPE_INSTANCE` so unprivileged processes cannot squat pipe instances).
const PIPE_SDDL_DACL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;AU)";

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

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    h_event: *mut c_void,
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
    fn CreateEventW(
        lp_event_attributes: *const SecurityAttributes,
        b_manual_reset: i32,
        b_initial_state: i32,
        lp_name: *const u16,
    ) -> *mut c_void;
    fn SetEvent(h_event: *mut c_void) -> i32;
    fn ResetEvent(h_event: *mut c_void) -> i32;
    fn WaitForMultipleObjects(
        n_count: u32,
        lp_handles: *const *mut c_void,
        b_wait_all: i32,
        dw_milliseconds: u32,
    ) -> u32;
    fn GetOverlappedResult(
        h_file: *mut c_void,
        lp_overlapped: *mut Overlapped,
        lp_number_of_bytes_transferred: *mut u32,
        b_wait: i32,
    ) -> i32;
    fn CancelIoEx(h_file: *mut c_void, lp_overlapped: *mut Overlapped) -> i32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    fn GetLastError() -> u32;
}

static SCM_STATUS_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static SERVICE_STOP_EVENT: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static SERVICE_STOPPING: AtomicBool = AtomicBool::new(false);

fn system32_netsh_path() -> PathBuf {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("System32")
        .join("netsh.exe")
}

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
            dw_prov_flags: 0x0000_0010, // WTD_REVOCATION_CHECK_NONE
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
    tun_interface: Option<String>,
    journal: NetworkRollbackJournal,
}

impl WindowsScmServiceController {
    pub fn new() -> Self {
        Self {
            tun_interface: None,
            journal: NetworkRollbackJournal::load(),
        }
    }
}

impl PlatformPrivilegeController for WindowsScmServiceController {
    fn platform_name(&self) -> &'static str {
        "Windows"
    }

    fn privilege_mechanism(&self) -> &'static str {
        "Windows SCM Service + Hardened SDDL Named Pipe + ProgramFiles Allowlist + WinVerifyTrust"
    }

    fn verify_ipc_peer(&self, peer_pid: u32, _peer_uid: Option<u32>) -> Result<(), String> {
        #[cfg(debug_assertions)]
        if std::env::var("HAJIMI_ALLOW_UNSIGNED_DEV").as_deref() == Ok("1") {
            return Ok(());
        }

        let exe_path = query_win32_process_image_path(peer_pid)?;
        ensure_not_symlink_or_reparse(&exe_path)
            .map_err(|e| format!("rejected client executable {}: {e}", exe_path.display()))?;
        if let Some(parent) = exe_path.parent() {
            ensure_not_symlink_or_reparse(parent)
                .map_err(|e| format!("rejected client parent directory {}: {e}", parent.display()))?;
        }

        let Some(exe_str) = exe_path.to_str() else {
            return Err(format!("non-UTF-8 client executable path: {}", exe_path.display()));
        };
        let mut roots = windows_trusted_install_roots();
        // Also allow daemon's own install directory when `hajimi-daemon.exe` itself resides under Program Files.
        if let Ok(self_exe) = std::env::current_exe() {
            if let Some(self_str) = self_exe.to_str() {
                if is_trusted_windows_install_path(self_str, &roots) {
                    if let Some(dir_str) = self_exe.parent().and_then(|p| p.to_str()) {
                        roots.push(dir_str.to_string());
                    }
                }
            }
        }
        if !is_trusted_windows_install_path(exe_str, &roots) {
            return Err(format!(
                "Fail-closed path guard rejected untrusted client executable path: {}",
                exe_path.display()
            ));
        }

        if option_env!("HAJIMI_REQUIRE_AUTHENTICODE") == Some("1") {
            verify_authenticode_signature(&exe_path)?;
        }
        Ok(())
    }

    fn activate_tun(
        &mut self,
        _interface_name: &str,
        _mtu: u16,
        _ipv4_cidr: &str,
        _dns_hijack_ip: &str,
        _strict_route: bool,
    ) -> Result<TunActivationResult, String> {
        // D5: Windows Wintun L3 ring packet pump lives in `hajimi-core-api`; activating split routes
        // inside `hajimi-daemon` without a ring consumer blackholes host traffic.
        Err(
            "refused: Windows TUN data plane runs in-process via validated Wintun session; daemon-side route-only activation is disabled"
                .to_string(),
        )
    }

    fn deactivate_tun(&mut self) -> Result<(), String> {
        if let Some(ifname) = self
            .tun_interface
            .take()
            .or_else(|| self.journal.mutated_interface.take())
        {
            if !ifname.is_empty() && validate_interface_name(&ifname).is_ok() {
                let netsh = system32_netsh_path();
                for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
                    let _ = Command::new(&netsh)
                        .args(["interface", "ipv4", "delete", "route", prefix, &ifname, "store=active"])
                        .status();
                }
                for prefix6 in ["::/1", "8000::/1"] {
                    let _ = Command::new(&netsh)
                        .args(["interface", "ipv6", "delete", "route", prefix6, &ifname, "store=active"])
                        .status();
                }
            }
        }
        let _ = self.journal.mark_clean();
        Ok(())
    }

    fn emergency_restore(&mut self) -> Result<(), String> {
        let _ = self.deactivate_tun();
        let _ = self.journal.mark_clean();
        Ok(())
    }

    fn current_status(&self) -> DaemonStatusPayload {
        DaemonStatusPayload {
            platform: "windows".to_string(),
            privilege_mechanism: self.privilege_mechanism().to_string(),
            system_proxy_enabled: false,
            tun_active: self.tun_interface.is_some(),
            tun_interface: self.tun_interface.clone(),
            autostart_enabled: false,
            peer_verified: true,
        }
    }
}

unsafe fn pipe_read_exact_timed(
    h_pipe: *mut c_void,
    h_io_ev: *mut c_void,
    h_stop_ev: *mut c_void,
    mut dst: &mut [u8],
    deadline: std::time::Instant,
) -> bool {
    while !dst.is_empty() {
        let now = std::time::Instant::now();
        if now >= deadline || SERVICE_STOPPING.load(Ordering::Acquire) {
            return false;
        }
        let rem_ms = deadline.saturating_duration_since(now).as_millis().clamp(1, PIPE_IO_TIMEOUT_MS as u128) as u32;
        let _ = ResetEvent(h_io_ev);
        let mut ov: Overlapped = std::mem::zeroed();
        ov.h_event = h_io_ev;
        let mut got: u32 = 0;
        let ok = ReadFile(
            h_pipe,
            dst.as_mut_ptr(),
            dst.len() as u32,
            &mut got,
            &mut ov as *mut Overlapped as *mut c_void,
        );
        if ok == 0 {
            if GetLastError() != ERROR_IO_PENDING {
                return false;
            }
            let handles = [h_io_ev, h_stop_ev];
            let w = WaitForMultipleObjects(2, handles.as_ptr(), 0, rem_ms);
            if w != WAIT_OBJECT_0 {
                let _ = CancelIoEx(h_pipe, &mut ov);
                let _ = GetOverlappedResult(h_pipe, &mut ov, &mut got, 1);
                return false;
            }
            if GetOverlappedResult(h_pipe, &mut ov, &mut got, 0) == 0 {
                return false;
            }
        }
        if got == 0 {
            return false;
        }
        dst = &mut dst[got as usize..];
    }
    true
}

unsafe fn pipe_write_all_timed(
    h_pipe: *mut c_void,
    h_io_ev: *mut c_void,
    h_stop_ev: *mut c_void,
    mut src: &[u8],
    deadline: std::time::Instant,
) -> bool {
    while !src.is_empty() {
        let now = std::time::Instant::now();
        if now >= deadline || SERVICE_STOPPING.load(Ordering::Acquire) {
            return false;
        }
        let rem_ms = deadline.saturating_duration_since(now).as_millis().clamp(1, PIPE_IO_TIMEOUT_MS as u128) as u32;
        let _ = ResetEvent(h_io_ev);
        let mut ov: Overlapped = std::mem::zeroed();
        ov.h_event = h_io_ev;
        let mut put: u32 = 0;
        let ok = WriteFile(
            h_pipe,
            src.as_ptr(),
            src.len() as u32,
            &mut put,
            &mut ov as *mut Overlapped as *mut c_void,
        );
        if ok == 0 {
            if GetLastError() != ERROR_IO_PENDING {
                return false;
            }
            let handles = [h_io_ev, h_stop_ev];
            let w = WaitForMultipleObjects(2, handles.as_ptr(), 0, rem_ms);
            if w != WAIT_OBJECT_0 {
                let _ = CancelIoEx(h_pipe, &mut ov);
                let _ = GetOverlappedResult(h_pipe, &mut ov, &mut put, 1);
                return false;
            }
            if GetOverlappedResult(h_pipe, &mut ov, &mut put, 0) == 0 {
                return false;
            }
        }
        if put == 0 {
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
    let sddl = wide_nul(PIPE_SDDL_DACL);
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

    unsafe {
        let h_stop_ev = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
        let h_io_ev = CreateEventW(std::ptr::null(), 1, 0, std::ptr::null());
        if h_stop_ev.is_null() || h_io_ev.is_null() {
            if !h_stop_ev.is_null() {
                let _ = CloseHandle(h_stop_ev);
            }
            if !h_io_ev.is_null() {
                let _ = CloseHandle(h_io_ev);
            }
            let _ = LocalFree(p_sd);
            return Err("CreateEventW failed for Named Pipe server".to_string());
        }
        SERVICE_STOP_EVENT.store(h_stop_ev, Ordering::Release);
        if SERVICE_STOPPING.load(Ordering::Acquire) {
            let _ = SetEvent(h_stop_ev);
        }

        // Keep ONE persistent pipe instance alive for the entire service lifetime (`n_max_instances = 1`
        // + `FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED`), recycling via `DisconnectNamedPipe`.
        // This eliminates any close/recreate window where an unprivileged process could squat the pipe name.
        let h_pipe = CreateNamedPipeW(
            pipe_name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            65536,
            65536,
            5000,
            &sa,
        );
        if h_pipe.is_null() || (h_pipe as isize) == -1 {
            SERVICE_STOP_EVENT.store(std::ptr::null_mut(), Ordering::Release);
            let _ = CloseHandle(h_io_ev);
            let _ = CloseHandle(h_stop_ev);
            let _ = LocalFree(p_sd);
            return Err(format!("CreateNamedPipeW failed ({})", GetLastError()));
        }

        while !SERVICE_STOPPING.load(Ordering::Acquire) {
            let _ = ResetEvent(h_io_ev);
            let mut ov: Overlapped = std::mem::zeroed();
            ov.h_event = h_io_ev;
            let raw_conn = ConnectNamedPipe(h_pipe, &mut ov as *mut Overlapped as *mut c_void);
            let connected = if raw_conn != 0 {
                true
            } else {
                match GetLastError() {
                    ERROR_PIPE_CONNECTED => true,
                    ERROR_IO_PENDING => {
                        let handles = [h_io_ev, h_stop_ev];
                        let w = WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE);
                        if w == WAIT_OBJECT_0 {
                            let mut transferred: u32 = 0;
                            GetOverlappedResult(h_pipe, &mut ov, &mut transferred, 0) != 0
                        } else {
                            let mut dummy: u32 = 0;
                            let _ = CancelIoEx(h_pipe, &mut ov);
                            let _ = GetOverlappedResult(h_pipe, &mut ov, &mut dummy, 1);
                            break;
                        }
                    }
                    _ => {
                        let _ = DisconnectNamedPipe(h_pipe);
                        std::thread::sleep(std::time::Duration::from_millis(25));
                        false
                    }
                }
            };

            if connected && !SERVICE_STOPPING.load(Ordering::Acquire) {
                let mut client_pid: u32 = 0;
                let pid_ok = GetNamedPipeClientProcessId(h_pipe, &mut client_pid) != 0;
                let deadline = std::time::Instant::now() + std::time::Duration::from_millis(PIPE_IO_TIMEOUT_MS);

                let mut len_hdr = [0u8; 4];
                if pipe_read_exact_timed(h_pipe, h_io_ev, h_stop_ev, &mut len_hdr, deadline) {
                    let frame_len = u32::from_be_bytes(len_hdr) as usize;
                    if frame_len > 0 && frame_len <= MAX_IPC_FRAME_BYTES {
                        let mut body = vec![0u8; frame_len];
                        if pipe_read_exact_timed(h_pipe, h_io_ev, h_stop_ev, &mut body, deadline) {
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
                                    let write_deadline = std::time::Instant::now()
                                        + std::time::Duration::from_millis(PIPE_IO_TIMEOUT_MS);
                                    let _ = pipe_write_all_timed(
                                        h_pipe,
                                        h_io_ev,
                                        h_stop_ev,
                                        &wire,
                                        write_deadline,
                                    );
                                    let _ = FlushFileBuffers(h_pipe);
                                }
                            }
                        }
                    }
                }
                let _ = DisconnectNamedPipe(h_pipe);
            }
        }

        SERVICE_STOP_EVENT.store(std::ptr::null_mut(), Ordering::Release);
        let _ = CloseHandle(h_pipe);
        let _ = CloseHandle(h_io_ev);
        let _ = CloseHandle(h_stop_ev);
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
            let ev = SERVICE_STOP_EVENT.load(Ordering::Acquire);
            if !ev.is_null() {
                let _ = SetEvent(ev);
            }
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
