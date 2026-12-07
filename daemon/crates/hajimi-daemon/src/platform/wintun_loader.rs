//! Safe Win32 Dynamic Loader & Session Wrapper for `wintun.dll` L3 Ring-Buffer Virtual Adapter.
//! Hardened against Win32 Error 2 (`ERROR_FILE_NOT_FOUND` on stale `SuggestedInstanceId` / missing `%WINDIR%\Temp`).

use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr::{null, null_mut};

const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x0000_0008;
const LOAD_LIBRARY_SEARCH_APPLICATION_DIR: u32 = 0x0000_0200;
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
const COINIT_MULTITHREADED: u32 = 0x0;
const WINTUN_RING_CAPACITY: u32 = 0x0040_0000; // 4 MiB ring buffer

type FnCreateAdapter = unsafe extern "system" fn(*const u16, *const u16, *const [u8; 16]) -> *mut c_void;
type FnOpenAdapter = unsafe extern "system" fn(*const u16) -> *mut c_void;
type FnCloseAdapter = unsafe extern "system" fn(*mut c_void);
type FnDeleteDriver = unsafe extern "system" fn() -> i32;
type FnStartSession = unsafe extern "system" fn(*mut c_void, u32) -> *mut c_void;
type FnEndSession = unsafe extern "system" fn(*mut c_void);
type FnGetReadWaitEvent = unsafe extern "system" fn(*mut c_void) -> *mut c_void;
type FnReceivePacket = unsafe extern "system" fn(*mut c_void, *mut u32) -> *mut u8;
type FnReleaseReceivePacket = unsafe extern "system" fn(*mut c_void, *const u8);
type FnAllocateSendPacket = unsafe extern "system" fn(*mut c_void, u32) -> *mut u8;
type FnSendPacket = unsafe extern "system" fn(*mut c_void, *const u8);

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryExW(lp_lib_file_name: *const u16, h_file: *mut c_void, dw_flags: u32) -> *mut c_void;
    fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
    fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
    fn GetLastError() -> u32;
}

#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: u32) -> i32;
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn ensure_windows_temp_dir() {
    let windir = std::env::var("SystemRoot")
        .or_else(|_| std::env::var("WINDIR"))
        .unwrap_or_else(|_| r"C:\Windows".to_string());
    let _ = std::fs::create_dir_all(PathBuf::from(windir).join("Temp"));
}

pub struct WintunActiveSession {
    h_module: *mut c_void,
    adapter: *mut c_void,
    session: *mut c_void,
    fn_close_adapter: FnCloseAdapter,
    fn_end_session: FnEndSession,
    pub fn_read_wait_event: FnGetReadWaitEvent,
    fn_recv_pkt: FnReceivePacket,
    fn_release_recv_pkt: FnReleaseReceivePacket,
    fn_alloc_send_pkt: FnAllocateSendPacket,
    fn_send_pkt: FnSendPacket,
}

unsafe impl Send for WintunActiveSession {}
unsafe impl Sync for WintunActiveSession {}

impl WintunActiveSession {
    pub fn create_and_start(adapter_name: &str) -> Result<Self, String> {
        ensure_windows_temp_dir();
        unsafe {
            let _ = CoInitializeEx(null_mut(), COINIT_MULTITHREADED);

            let mut h_mod = null_mut();
            if let Ok(exe) = std::env::current_exe() {
                if let Some(dir) = exe.parent() {
                    let candidate = dir.join("wintun.dll");
                    if candidate.is_file() {
                        let cw = to_wide_nul(&candidate.to_string_lossy());
                        h_mod = LoadLibraryExW(cw.as_ptr(), null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH);
                    }
                }
            }
            if h_mod.is_null() {
                let dll_w = to_wide_nul("wintun.dll");
                h_mod = LoadLibraryExW(
                    dll_w.as_ptr(),
                    null_mut(),
                    LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
                );
            }
            if h_mod.is_null() {
                return Err(format!("LoadLibraryExW(wintun.dll) failed (Win32 error {})", GetLastError()));
            }

            macro_rules! sym {
                ($name:literal, $ty:ty) => {{
                    let p = GetProcAddress(h_mod, concat!($name, "\0").as_ptr());
                    if p.is_null() {
                        let _ = FreeLibrary(h_mod);
                        return Err(format!("missing symbol {} in wintun.dll", $name));
                    }
                    std::mem::transmute::<*const c_void, $ty>(p)
                }};
            }

            let fn_create: FnCreateAdapter = sym!("WintunCreateAdapter", FnCreateAdapter);
            let fn_open: FnOpenAdapter = sym!("WintunOpenAdapter", FnOpenAdapter);
            let fn_close_adapter: FnCloseAdapter = sym!("WintunCloseAdapter", FnCloseAdapter);
            let fn_start_session: FnStartSession = sym!("WintunStartSession", FnStartSession);
            let fn_end_session: FnEndSession = sym!("WintunEndSession", FnEndSession);
            let fn_read_wait_event: FnGetReadWaitEvent = sym!("WintunGetReadWaitEvent", FnGetReadWaitEvent);
            let fn_recv_pkt: FnReceivePacket = sym!("WintunReceivePacket", FnReceivePacket);
            let fn_release_recv_pkt: FnReleaseReceivePacket = sym!("WintunReleaseReceivePacket", FnReleaseReceivePacket);
            let fn_alloc_send_pkt: FnAllocateSendPacket = sym!("WintunAllocateSendPacket", FnAllocateSendPacket);
            let fn_send_pkt: FnSendPacket = sym!("WintunSendPacket", FnSendPacket);
            let fn_del_drv_ptr = GetProcAddress(h_mod, b"WintunDeleteDriver\0".as_ptr());

            let name_w = to_wide_nul(adapter_name);
            let tunnel_w = to_wide_nul("Wintun");

            // Close any orphaned adapter instance before creating a clean adapter with a fresh random GUID
            let stale = fn_open(name_w.as_ptr());
            if !stale.is_null() {
                fn_close_adapter(stale);
                std::thread::sleep(std::time::Duration::from_millis(120));
            }

            let mut adapter = fn_create(name_w.as_ptr(), tunnel_w.as_ptr(), null());
            if adapter.is_null() {
                if !fn_del_drv_ptr.is_null() {
                    let fn_del_drv: FnDeleteDriver = std::mem::transmute(fn_del_drv_ptr);
                    let _ = fn_del_drv();
                }
                std::thread::sleep(std::time::Duration::from_millis(300));
                let alt_w = to_wide_nul(&format!("{adapter_name}0"));
                adapter = fn_create(alt_w.as_ptr(), tunnel_w.as_ptr(), null());
            }
            if adapter.is_null() {
                let err = GetLastError();
                let _ = FreeLibrary(h_mod);
                return Err(format!("WintunCreateAdapter({adapter_name}) failed (Win32 error {err})"));
            }

            let session = fn_start_session(adapter, WINTUN_RING_CAPACITY);
            if session.is_null() {
                let err = GetLastError();
                fn_close_adapter(adapter);
                let _ = FreeLibrary(h_mod);
                return Err(format!("WintunStartSession failed (Win32 error {err})"));
            }

            Ok(Self {
                h_module: h_mod,
                adapter,
                session,
                fn_close_adapter,
                fn_end_session,
                fn_read_wait_event,
                fn_recv_pkt,
                fn_release_recv_pkt,
                fn_alloc_send_pkt,
                fn_send_pkt,
            })
        }
    }

    #[allow(dead_code)]
    pub fn read_wait_event_handle(&self) -> *mut c_void {
        unsafe { (self.fn_read_wait_event)(self.session) }
    }

    #[allow(dead_code)]
    pub fn try_recv_l3_packet(&self) -> Option<Vec<u8>> {
        unsafe {
            let mut pkt_size: u32 = 0;
            let ptr = (self.fn_recv_pkt)(self.session, &mut pkt_size);
            if ptr.is_null() || pkt_size == 0 {
                return None;
            }
            let out = std::slice::from_raw_parts(ptr, pkt_size as usize).to_vec();
            (self.fn_release_recv_pkt)(self.session, ptr);
            Some(out)
        }
    }

    #[allow(dead_code)]
    pub fn send_l3_packet(&self, l3_frame: &[u8]) -> Result<(), String> {
        if l3_frame.is_empty() {
            return Ok(());
        }
        unsafe {
            let ptr = (self.fn_alloc_send_pkt)(self.session, l3_frame.len() as u32);
            if ptr.is_null() {
                return Err("Wintun ring buffer full".to_string());
            }
            std::ptr::copy_nonoverlapping(l3_frame.as_ptr(), ptr, l3_frame.len());
            (self.fn_send_pkt)(self.session, ptr);
            Ok(())
        }
    }
}

impl Drop for WintunActiveSession {
    fn drop(&mut self) {
        unsafe {
            if !self.session.is_null() {
                (self.fn_end_session)(self.session);
                self.session = null_mut();
            }
            if !self.adapter.is_null() {
                (self.fn_close_adapter)(self.adapter);
                self.adapter = null_mut();
            }
            if !self.h_module.is_null() {
                let _ = FreeLibrary(self.h_module);
                self.h_module = null_mut();
            }
        }
    }
}
