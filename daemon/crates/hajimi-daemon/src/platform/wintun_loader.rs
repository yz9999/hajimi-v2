//! Safe Win32 Dynamic Loader & Session Wrapper for `wintun.dll` L3 Ring-Buffer Virtual Adapter.
//! Retained for future daemon-hosted Wintun ring pump integration (see audit D5 / Appendix B).
#![allow(dead_code)]

use hajimi_ipc::{is_trusted_windows_install_path, windows_trusted_install_roots};
use std::ffi::c_void;
use std::path::PathBuf;
use std::ptr::{null, null_mut};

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

fn expected_wintun_sha256_hex() -> Option<&'static str> {
    #[cfg(target_arch = "x86_64")]
    {
        Some("e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce")
    }
    #[cfg(target_arch = "aarch64")]
    {
        Some("f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80")
    }
    #[cfg(target_arch = "x86")]
    {
        Some("d694fa46ab4cfebcb2632d094c7aa97278eef2f8052438621766d863ae98a931")
    }
    #[cfg(target_arch = "arm")]
    {
        Some("daad267411ecdc70a0535e274d2c3e9da3d0084bdac7662cb8424dd4a031b4d9")
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "x86",
        target_arch = "arm"
    )))]
    {
        None
    }
}

/// Self-contained FIPS 180-4 SHA-256 digest (zero external crate dependencies for `hajimi-daemon`).
fn sha256_hex_lower(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        for byte in word.to_be_bytes() {
            use std::fmt::Write;
            let _ = write!(&mut out, "{byte:02x}");
        }
    }
    out
}

impl WintunActiveSession {
    pub fn create_and_start(adapter_name: &str) -> Result<Self, String> {
        use std::io::Read;
        use std::os::windows::fs::OpenOptionsExt;

        ensure_windows_temp_dir();
        unsafe {
            let _ = CoInitializeEx(null_mut(), COINIT_MULTITHREADED);

            let roots = windows_trusted_install_roots();
            let expected_hash = expected_wintun_sha256_hex()
                .ok_or_else(|| "unsupported CPU architecture for pinned wintun.dll SHA-256".to_string())?;
            let mut h_mod = null_mut();
            let mut _dll_lock_guard: Option<std::fs::File> = None;
            if let Ok(exe) = std::env::current_exe() {
                if let Some(dir) = exe.parent() {
                    let candidate = dir.join("wintun.dll");
                    if let Some(cs) = candidate.to_str() {
                        if candidate.is_file() && is_trusted_windows_install_path(cs, &roots) {
                            // SEC-C05: Hold a `FILE_SHARE_READ`-only handle across SHA-256 verification and
                            // `LoadLibraryExW` so no process can modify or swap `wintun.dll` in between!
                            let mut locked_file = std::fs::OpenOptions::new()
                                .read(true)
                                .share_mode(0x0000_0001)
                                .open(&candidate)
                                .map_err(|e| format!("failed to lock trusted wintun.dll for verification: {e}"))?;
                            let mut dll_bytes = Vec::with_capacity(1024 * 1024);
                            locked_file
                                .read_to_end(&mut dll_bytes)
                                .map_err(|e| format!("failed to read locked wintun.dll: {e}"))?;
                            let actual_hash = sha256_hex_lower(&dll_bytes);
                            if actual_hash != expected_hash {
                                return Err(format!(
                                    "wintun.dll SHA-256 mismatch (expected {expected_hash}, got {actual_hash})"
                                ));
                            }
                            let cw = to_wide_nul(cs);
                            h_mod = LoadLibraryExW(cw.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
                            _dll_lock_guard = Some(locked_file);
                        }
                    }
                }
            }
            if h_mod.is_null() {
                return Err(format!(
                    "LoadLibraryExW(trusted ProgramFiles wintun.dll) failed (Win32 error {})",
                    GetLastError()
                ));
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

    pub fn read_wait_event_handle(&self) -> *mut c_void {
        unsafe { (self.fn_read_wait_event)(self.session) }
    }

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
