use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;

pub const MAX_IPC_FRAME_BYTES: usize = 64 * 1024;

pub fn default_ipc_endpoint() -> &'static str {
    if cfg!(target_os = "windows") {
        r"\\.\pipe\HajimiServicePipe"
    } else if cfg!(target_os = "macos") {
        "/var/run/hajimi-helper.sock"
    } else {
        "/run/hajimi/helper.sock"
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum DaemonRequest {
    GetStatus,
    SetSystemProxy {
        enabled: bool,
        http_host: String,
        http_port: u16,
        socks_port: u16,
        bypass_domains: Vec<String>,
    },
    ActivateTun {
        interface_name: String,
        mtu: u16,
        ipv4_cidr: String,
        dns_hijack_ip: String,
        strict_route: bool,
    },
    DeactivateTun,
    SetAutoStart {
        enabled: bool,
        app_executable: String,
    },
    EmergencyRestoreNetwork,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatusPayload {
    pub platform: String,
    pub privilege_mechanism: String,
    pub system_proxy_enabled: bool,
    pub tun_active: bool,
    pub tun_interface: Option<String>,
    pub autostart_enabled: bool,
    pub peer_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonResponse {
    pub ok: bool,
    pub message: String,
    pub status: Option<DaemonStatusPayload>,
    pub attached_scm_rights_fd: bool,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum IpcSecurityError {
    #[error("IPC frame size {0} exceeds 64 KiB safety limit")]
    FrameTooLarge(usize),
    #[error("Fail-closed path guard rejected untrusted client executable path: {0}")]
    UntrustedClientBinaryPath(String),
    #[error("Client signature / ownership verification failed: {0}")]
    SignatureVerificationFailed(String),
}

pub fn encode_ipc_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, String> {
    let body = serde_json::to_vec(msg).map_err(|e| e.to_string())?;
    if body.len() > MAX_IPC_FRAME_BYTES {
        return Err(format!("IPC frame exceeds {MAX_IPC_FRAME_BYTES} bytes"));
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn verify_trusted_client_binary_path(canonical_exe_path: &Path) -> Result<(), IpcSecurityError> {
    let s = canonical_exe_path.to_string_lossy();
    let lower = s.to_ascii_lowercase();
    if lower.ends_with(" (deleted)") || s.is_empty() {
        return Err(IpcSecurityError::UntrustedClientBinaryPath(s.into_owned()));
    }
    let forbidden_prefixes = [
        "/tmp/",
        "/private/tmp/",
        "/var/tmp/",
        "/private/var/tmp/",
        "/dev/shm/",
        "/run/user/",
        r"c:\windows\temp\",
    ];
    for bad in &forbidden_prefixes {
        if lower.starts_with(bad) {
            return Err(IpcSecurityError::UntrustedClientBinaryPath(s.into_owned()));
        }
    }
    for bad_seg in [
        r"\appdata\local\temp\",
        "/.local/share/trash/",
    ] {
        if lower.contains(bad_seg) {
            return Err(IpcSecurityError::UntrustedClientBinaryPath(s.into_owned()));
        }
    }
    Ok(())
}

#[cfg(unix)]
pub mod scm_rights {
    use std::io;
    use std::os::unix::io::RawFd;

    pub fn send_fd_with_payload(sock_fd: RawFd, payload: &[u8], tun_fd: RawFd) -> io::Result<()> {
        unsafe {
            let mut iov = libc::iovec {
                iov_base: payload.as_ptr() as *mut libc::c_void,
                iov_len: payload.len(),
            };
            let cmsg_space = libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as usize;
            let mut cmsg_buf = vec![0u8; cmsg_space];

            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov as *mut libc::iovec;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = cmsg_space as _;

            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if cmsg.is_null() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "CMSG_FIRSTHDR null"));
            }
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(cmsg) as *mut RawFd, tun_fd);

            if libc::sendmsg(sock_fd, &msg, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }

    pub fn recv_fd_with_payload(sock_fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, Option<RawFd>)> {
        unsafe {
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr() as *mut libc::c_void,
                iov_len: buf.len(),
            };
            let cmsg_space = libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as usize;
            let mut cmsg_buf = vec![0u8; cmsg_space];

            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov as *mut libc::iovec;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = cmsg_space as _;

            let n = libc::recvmsg(sock_fd, &mut msg, 0);
            if n < 0 {
                return Err(io::Error::last_os_error());
            }

            let mut received_fd = None;
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if !cmsg.is_null()
                && (*cmsg).cmsg_level == libc::SOL_SOCKET
                && (*cmsg).cmsg_type == libc::SCM_RIGHTS
            {
                let fd = std::ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const RawFd);
                received_fd = Some(fd);
            }
            Ok((n as usize, received_fd))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_path_quarantine() {
        assert!(verify_trusted_client_binary_path(&PathBuf::from("/tmp/evil-client")).is_err());
        assert!(verify_trusted_client_binary_path(&PathBuf::from("/Applications/Hajimi.app/Contents/MacOS/hajimi")).is_ok());
        assert!(verify_trusted_client_binary_path(&PathBuf::from(r"C:\Users\云龙\Downloads\Hajimi-Desktop\Hajimi-Desktop.exe")).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn test_scm_rights_fd_roundtrip() {
        use std::io::{Read, Write};
        use std::os::unix::io::{AsRawFd, FromRawFd};
        use std::os::unix::net::UnixStream;

        let (sock_a, sock_b) = UnixStream::pair().expect("socketpair");
        let (pipe_r, mut pipe_w) = UnixStream::pair().expect("payload fd pair");
        pipe_w.write_all(b"utun-ok").unwrap();

        scm_rights::send_fd_with_payload(sock_a.as_raw_fd(), b"HELLO", pipe_r.as_raw_fd()).unwrap();
        let mut recv_buf = [0u8; 16];
        let (n, passed_fd) = scm_rights::recv_fd_with_payload(sock_b.as_raw_fd(), &mut recv_buf).unwrap();
        assert_eq!(&recv_buf[..n], b"HELLO");
        let raw_fd = passed_fd.expect("expected SCM_RIGHTS fd");
        let mut dup_stream = unsafe { UnixStream::from_raw_fd(raw_fd) };
        let mut check = [0u8; 7];
        dup_stream.read_exact(&mut check).unwrap();
        assert_eq!(&check, b"utun-ok");
        let _ = pipe_r.as_raw_fd();
    }
}
