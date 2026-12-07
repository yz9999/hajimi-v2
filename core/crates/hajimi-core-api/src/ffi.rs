use crate::RuntimeEngine;
use std::ffi::CStr;
use std::os::raw::c_char;
use std::sync::{Arc, OnceLock};

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct HajimiTelemetrySnapshot {
    pub uplink_bytes_per_sec: u64,
    pub downlink_bytes_per_sec: u64,
    pub total_uplink_bytes: u64,
    pub total_downlink_bytes: u64,
    pub active_tcp_sessions: u32,
    pub active_udp_flows: u32,
    pub runtime_state: u32,
    pub pqc_active_sessions: u32,
}

static GLOBAL_ENGINE: OnceLock<Arc<RuntimeEngine>> = OnceLock::new();

fn engine() -> &'static Arc<RuntimeEngine> {
    GLOBAL_ENGINE.get_or_init(RuntimeEngine::new)
}

#[no_mangle]
pub unsafe extern "C" fn hajimi_core_init(config_text: *const c_char) -> i32 {
    if config_text.is_null() {
        return -1;
    }
    let c_str = unsafe { CStr::from_ptr(config_text) };
    let Ok(text) = c_str.to_str() else {
        return -2;
    };
    if engine().load_config(text).is_ok() { 0 } else { -3 }
}

#[no_mangle]
pub extern "C" fn hajimi_core_start() -> i32 {
    if engine().start().is_ok() { 0 } else { -1 }
}

#[no_mangle]
pub extern "C" fn hajimi_core_attach_tun_fd(os_tun_handle: i64, mtu: u16) -> i32 {
    engine().attach_tun_handle(os_tun_handle, mtu);
    0
}

#[no_mangle]
pub unsafe extern "C" fn hajimi_core_reload_config(config_text: *const c_char) -> i32 {
    if config_text.is_null() {
        return -1;
    }
    let c_str = unsafe { CStr::from_ptr(config_text) };
    let Ok(text) = c_str.to_str() else {
        return -2;
    };
    if engine().reload(text).is_ok() { 0 } else { -3 }
}

#[no_mangle]
pub unsafe extern "C" fn hajimi_core_poll_telemetry(out_snapshot: *mut HajimiTelemetrySnapshot) -> i32 {
    if out_snapshot.is_null() {
        return -1;
    }
    unsafe {
        *out_snapshot = engine().snapshot();
    }
    0
}

#[no_mangle]
pub extern "C" fn hajimi_core_set_log_enabled(enabled: i32) -> i32 {
    engine().set_core_log_enabled(enabled != 0);
    0
}

#[no_mangle]
pub extern "C" fn hajimi_core_is_log_enabled() -> i32 {
    if engine().is_core_log_enabled() { 1 } else { 0 }
}

#[no_mangle]
pub extern "C" fn hajimi_core_stop() -> i32 {
    engine().stop();
    0
}


#[no_mangle]
pub unsafe extern "C" fn hajimi_core_activate_tun_via_unix_ipc(
    sock_path: *const c_char,
    if_name: *const c_char,
    mtu: u16,
) -> i32 {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::io::AsRawFd;
        use std::os::unix::net::UnixStream;

        if sock_path.is_null() || if_name.is_null() {
            return -1;
        }
        let Ok(spath) = (unsafe { CStr::from_ptr(sock_path) }).to_str() else { return -2 };
        let Ok(iname) = (unsafe { CStr::from_ptr(if_name) }).to_str() else { return -2 };

        let Ok(mut stream) = UnixStream::connect(spath) else { return -3 };
        let req = serde_json::json!({
            "method": "activate_tun",
            "params": {
                "interface_name": iname,
                "mtu": mtu,
                "ipv4_cidr": "198.18.0.1/15",
                "dns_hijack_ip": "198.18.0.2",
                "strict_route": false
            }
        });
        let body = serde_json::to_vec(&req).unwrap_or_default();
        let mut frame = Vec::with_capacity(4 + body.len());
        frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
        frame.extend_from_slice(&body);
        if stream.write_all(&frame).is_err() {
            return -4;
        }

        // Receive JSON reply + SCM_RIGHTS ancillary TUN file descriptor
        unsafe {
            let mut rbuf = [0u8; 4096];
            let mut iov = libc::iovec {
                iov_base: rbuf.as_mut_ptr() as *mut libc::c_void,
                iov_len: rbuf.len(),
            };
            let cmsg_space = libc::CMSG_SPACE(std::mem::size_of::<i32>() as u32) as usize;
            let mut cmsg_buf = vec![0u8; cmsg_space];
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov as *mut libc::iovec;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = cmsg_space as _;

            let n = libc::recvmsg(stream.as_raw_fd(), &mut msg, 0);
            if n <= 4 {
                return -5;
            }
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if !cmsg.is_null()
                && (*cmsg).cmsg_level == libc::SOL_SOCKET
                && (*cmsg).cmsg_type == libc::SCM_RIGHTS
            {
                let passed_fd = std::ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const i32);
                engine().attach_tun_handle(passed_fd as i64, mtu);
                libc::close(passed_fd);
                return 0;
            }
        }
        -6
    }
    #[cfg(not(unix))]
    {
        let _ = (sock_path, if_name, mtu);
        -99
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn test_ffi_lifecycle_and_struct_size() {
        assert_eq!(std::mem::size_of::<HajimiTelemetrySnapshot>(), 48);
        let cfg = CString::new("[General]\nhttp-port = 0\nsocks-port = 0\nhttp-api = 127.0.0.1:0\n[Rule]\nFINAL, DIRECT\n").unwrap();
        assert_eq!(unsafe { hajimi_core_init(cfg.as_ptr()) }, 0);
        assert_eq!(hajimi_core_start(), 0);
        let mut snap = HajimiTelemetrySnapshot::default();
        assert_eq!(unsafe { hajimi_core_poll_telemetry(&mut snap as *mut _) }, 0);
        assert_eq!(snap.runtime_state, 2);
        assert_eq!(hajimi_core_stop(), 0);
    }
}
