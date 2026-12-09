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

/// C4: catches any Rust panic at the C-ABI boundary so unwinding never crosses `extern "C"`.
#[inline]
fn ffi_guard_i32<F: FnOnce() -> i32>(f: F) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(-100)
}

#[no_mangle]
pub unsafe extern "C" fn hajimi_core_init(config_text: *const c_char) -> i32 {
    ffi_guard_i32(|| {
        if config_text.is_null() {
            return -1;
        }
        let c_str = unsafe { CStr::from_ptr(config_text) };
        let Ok(text) = c_str.to_str() else {
            return -2;
        };
        if engine().load_config(text).is_ok() { 0 } else { -3 }
    })
}

#[no_mangle]
pub extern "C" fn hajimi_core_start() -> i32 {
    ffi_guard_i32(|| if engine().start().is_ok() { 0 } else { -1 })
}

#[no_mangle]
pub extern "C" fn hajimi_core_attach_tun_fd(os_tun_handle: i64, mtu: u16) -> i32 {
    ffi_guard_i32(|| match engine().try_attach_tun_handle(os_tun_handle, mtu) {
        Ok(()) => 0,
        Err(_) => -1,
    })
}

#[no_mangle]
pub unsafe extern "C" fn hajimi_core_reload_config(config_text: *const c_char) -> i32 {
    ffi_guard_i32(|| {
        if config_text.is_null() {
            return -1;
        }
        let c_str = unsafe { CStr::from_ptr(config_text) };
        let Ok(text) = c_str.to_str() else {
            return -2;
        };
        if engine().reload(text).is_ok() { 0 } else { -3 }
    })
}

#[no_mangle]
pub unsafe extern "C" fn hajimi_core_poll_telemetry(out_snapshot: *mut HajimiTelemetrySnapshot) -> i32 {
    ffi_guard_i32(|| {
        if out_snapshot.is_null() {
            return -1;
        }
        let snap = engine().snapshot();
        unsafe {
            *out_snapshot = snap;
        }
        0
    })
}

#[no_mangle]
pub extern "C" fn hajimi_core_set_log_enabled(enabled: i32) -> i32 {
    ffi_guard_i32(|| {
        engine().set_core_log_enabled(enabled != 0);
        0
    })
}

#[no_mangle]
pub extern "C" fn hajimi_core_is_log_enabled() -> i32 {
    ffi_guard_i32(|| if engine().is_core_log_enabled() { 1 } else { 0 })
}

#[no_mangle]
pub extern "C" fn hajimi_core_stop() -> i32 {
    ffi_guard_i32(|| {
        engine().stop();
        0
    })
}


#[no_mangle]
pub unsafe extern "C" fn hajimi_core_activate_tun_via_unix_ipc(
    sock_path: *const c_char,
    if_name: *const c_char,
    mtu: u16,
) -> i32 {
    ffi_guard_i32(|| {
        #[cfg(unix)]
        {
            use std::io::{Read, Write};
            use std::os::unix::io::AsRawFd;
            use std::os::unix::net::UnixStream;
            use std::time::Duration;

            if sock_path.is_null() || if_name.is_null() || mtu == 0 {
                return -1;
            }
            let Ok(spath) = (unsafe { CStr::from_ptr(sock_path) }).to_str() else { return -2 };
            let Ok(iname) = (unsafe { CStr::from_ptr(if_name) }).to_str() else { return -2 };

            let Ok(mut stream) = UnixStream::connect(spath) else { return -3 };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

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
            let mut rbuf = [0u8; 8192];
            let mut passed_fd_opt: Option<i32> = None;
            let n_first = unsafe {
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
                if n <= 0 {
                    return -5;
                }
                let ctrunc = (msg.msg_flags & libc::MSG_CTRUNC) != 0;
                let cmsg = libc::CMSG_FIRSTHDR(&msg);
                if !cmsg.is_null()
                    && (*cmsg).cmsg_level == libc::SOL_SOCKET
                    && (*cmsg).cmsg_type == libc::SCM_RIGHTS
                    && ((*cmsg).cmsg_len as usize)
                        >= (libc::CMSG_LEN(std::mem::size_of::<i32>() as u32) as usize)
                {
                    let fd = std::ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const i32);
                    if fd >= 0 {
                        if ctrunc {
                            libc::close(fd);
                        } else {
                            passed_fd_opt = Some(fd);
                        }
                    }
                }
                if ctrunc {
                    return -6;
                }
                n as usize
            };

            let close_opt_fd = |fd_opt: Option<i32>| {
                if let Some(fd) = fd_opt {
                    unsafe {
                        libc::close(fd);
                    }
                }
            };

            let mut acc = rbuf[..n_first].to_vec();
            while acc.len() < 4 {
                let mut b = [0u8; 4];
                match stream.read(&mut b) {
                    Ok(k) if k > 0 => acc.extend_from_slice(&b[..k]),
                    _ => {
                        close_opt_fd(passed_fd_opt);
                        return -5;
                    }
                }
            }
            let resp_len = u32::from_be_bytes([acc[0], acc[1], acc[2], acc[3]]) as usize;
            if resp_len == 0 || resp_len > 65536 {
                close_opt_fd(passed_fd_opt);
                return -5;
            }
            while acc.len() < 4 + resp_len {
                let mut chunk = vec![0u8; (4 + resp_len - acc.len()).min(4096)];
                match stream.read(&mut chunk) {
                    Ok(k) if k > 0 => acc.extend_from_slice(&chunk[..k]),
                    _ => {
                        close_opt_fd(passed_fd_opt);
                        return -5;
                    }
                }
            }

            let Ok(resp_val) = serde_json::from_slice::<serde_json::Value>(&acc[4..4 + resp_len]) else {
                close_opt_fd(passed_fd_opt);
                return -7;
            };
            if !resp_val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                close_opt_fd(passed_fd_opt);
                return -8;
            }
            let Some(passed_fd) = passed_fd_opt else {
                return -6;
            };
            let attach_res = engine().try_attach_tun_handle(passed_fd as i64, mtu);
            unsafe {
                libc::close(passed_fd);
            }
            if attach_res.is_ok() { 0 } else { -9 }
        }
        #[cfg(not(unix))]
        {
            let _ = (sock_path, if_name, mtu);
            -99
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn test_ffi_lifecycle_error_codes_panic_guard_and_struct_size() {
        assert_eq!(std::mem::size_of::<HajimiTelemetrySnapshot>(), 48);
        assert_eq!(ffi_guard_i32(|| panic!("simulated panic across FFI")), -100);
        assert_eq!(unsafe { hajimi_core_init(std::ptr::null()) }, -1);
        assert_eq!(unsafe { hajimi_core_reload_config(std::ptr::null()) }, -1);
        assert_eq!(unsafe { hajimi_core_poll_telemetry(std::ptr::null_mut()) }, -1);
        assert_eq!(hajimi_core_attach_tun_fd(-1, 1500), -1);
        assert_eq!(hajimi_core_attach_tun_fd(3, 0), -1);

        let cfg = CString::new("[General]\nhttp-port = 0\nsocks-port = 0\nhttp-api = 127.0.0.1:0\n[Rule]\nFINAL, DIRECT\n").unwrap();
        assert_eq!(unsafe { hajimi_core_init(cfg.as_ptr()) }, 0);
        assert_eq!(hajimi_core_start(), 0);
        let mut snap = HajimiTelemetrySnapshot::default();
        assert_eq!(unsafe { hajimi_core_poll_telemetry(&mut snap as *mut _) }, 0);
        assert_eq!(snap.runtime_state, 2);

        // Calling stop from inside a Tokio runtime thread must not panic!
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            assert_eq!(hajimi_core_stop(), 0);
        });
    }

    #[cfg(unix)]
    #[test]
    fn test_ffi_unix_scm_rights_rejects_daemon_ok_false() {
        use std::io::Read;
        use std::os::unix::io::AsRawFd;
        use std::os::unix::net::UnixListener;

        let sock_path = std::env::temp_dir().join(format!("hajimi_ffi_test_{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();

        let srv = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req_hdr = [0u8; 4];
            stream.read_exact(&mut req_hdr).unwrap();
            let req_len = u32::from_be_bytes(req_hdr) as usize;
            let mut req_body = vec![0u8; req_len];
            stream.read_exact(&mut req_body).unwrap();

            let mut pipe_fds = [0i32; 2];
            assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);

            let resp_json = br#"{"ok":false,"message":"unauthorized peer"}"#;
            let mut wire = Vec::with_capacity(4 + resp_json.len());
            wire.extend_from_slice(&(resp_json.len() as u32).to_be_bytes());
            wire.extend_from_slice(resp_json);

            unsafe {
                let mut iov = libc::iovec {
                    iov_base: wire.as_mut_ptr() as *mut libc::c_void,
                    iov_len: wire.len(),
                };
                let cmsg_space = libc::CMSG_SPACE(std::mem::size_of::<i32>() as u32) as usize;
                let mut cmsg_buf = vec![0u8; cmsg_space];
                let mut msg: libc::msghdr = std::mem::zeroed();
                msg.msg_iov = &mut iov as *mut libc::iovec;
                msg.msg_iovlen = 1;
                msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
                msg.msg_controllen = cmsg_space as _;

                let cmsg = libc::CMSG_FIRSTHDR(&msg);
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<i32>() as u32) as _;
                std::ptr::write_unaligned(libc::CMSG_DATA(cmsg) as *mut i32, pipe_fds[0]);

                let sent = libc::sendmsg(stream.as_raw_fd(), &msg, 0);
                assert!(sent > 0);
                libc::close(pipe_fds[0]);
                libc::close(pipe_fds[1]);
            }
        });

        let c_sock = CString::new(sock_path.to_str().unwrap()).unwrap();
        let c_if = CString::new("hajimi0").unwrap();
        let rc = unsafe { hajimi_core_activate_tun_via_unix_ipc(c_sock.as_ptr(), c_if.as_ptr(), 1500) };
        assert_eq!(rc, -8, "must reject fd when DaemonResponse.ok is false");
        srv.join().unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }
}
