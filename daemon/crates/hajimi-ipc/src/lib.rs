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

/// Unix-style path sanity: absolute, no `.`/`..` components, no NUL bytes.
fn unix_path_is_clean_absolute(p: &str) -> bool {
    p.starts_with('/')
        && !p.contains('\0')
        && !p.split('/').any(|seg| seg == ".." || seg == ".")
}

/// Linux allowlist of administrator-only install locations for the Hajimi client/daemon binaries.
/// Restricts `/usr/bin/` and `/usr/local/bin/` strictly to `hajimi*` binaries (blocking LOLBins
/// such as `/usr/bin/python3` or `/usr/bin/socat`), plus `/usr/lib/hajimi*/<exe>` and `/opt/hajimi*/<exe>`.
pub fn is_trusted_linux_install_path(p: &str) -> bool {
    if !unix_path_is_clean_absolute(p) || p.ends_with(" (deleted)") {
        return false;
    }
    for pre in ["/usr/bin/", "/usr/local/bin/"] {
        if let Some(exe) = p.strip_prefix(pre) {
            if !exe.is_empty()
                && !exe.contains('/')
                && exe.to_ascii_lowercase().starts_with("hajimi")
            {
                return true;
            }
        }
    }
    // `/usr/lib/hajimi*/<...>` and `/opt/hajimi*/<...>`
    for root in ["/usr/lib/", "/opt/"] {
        if let Some(rest) = p.strip_prefix(root) {
            if let Some((top, tail)) = rest.split_once('/') {
                if top.to_ascii_lowercase().starts_with("hajimi") && !tail.is_empty() {
                    return true;
                }
            }
        }
    }
    false
}

/// For `/Applications/<Name>.app/Contents/MacOS/<exe>` returns `Some("/Applications/<Name>.app")`.
pub fn macos_app_bundle_root(p: &str) -> Option<&str> {
    if !unix_path_is_clean_absolute(p) {
        return None;
    }
    const APPS: &str = "/Applications/";
    let rest = p.strip_prefix(APPS)?;
    let (bundle, tail) = rest.split_once('/')?;
    if bundle.len() <= ".app".len() || !bundle.ends_with(".app") {
        return None;
    }
    let exe = tail.strip_prefix("Contents/MacOS/")?;
    if exe.is_empty() || exe.contains('/') {
        return None;
    }
    Some(&p[..APPS.len() + bundle.len()])
}

/// macOS allowlist: `/Applications/Hajimi*.app/Contents/MacOS/Hajimi*` or
/// `/Library/PrivilegedHelperTools/*hajimi*` (rejecting unrelated third-party `.app` bundles).
pub fn is_trusted_macos_install_path(p: &str) -> bool {
    if let Some(bundle_root) = macos_app_bundle_root(p) {
        let bundle_name = bundle_root.strip_prefix("/Applications/").unwrap_or("");
        let exe_name = p.rsplit_once('/').map(|(_, e)| e).unwrap_or("");
        return bundle_name.to_ascii_lowercase().starts_with("hajimi")
            && exe_name.to_ascii_lowercase().starts_with("hajimi");
    }
    match p.strip_prefix("/Library/PrivilegedHelperTools/") {
        Some(name) => {
            unix_path_is_clean_absolute(p)
                && !name.is_empty()
                && !name.contains('/')
                && name.to_ascii_lowercase().contains("hajimi")
        }
        None => false,
    }
}

/// Windows allowlist: executable must live under a Hajimi subdirectory of one of `trusted_roots`
/// (Program Files dirs), or directly inside a `trusted_roots` entry that is already a `Hajimi*` folder.
/// Comparison is ASCII case-insensitive; `/` is normalized to `\`; `\\?\` prefix is stripped.
pub fn is_trusted_windows_install_path(p: &str, trusted_roots: &[String]) -> bool {
    let mut norm = p.replace('/', "\\").to_ascii_lowercase();
    if let Some(stripped) = norm.strip_prefix(r"\\?\") {
        norm = stripped.to_string();
    }
    if norm.contains('\0') || norm.split('\\').any(|seg| seg == ".." || seg == ".") {
        return false;
    }
    trusted_roots.iter().any(|root| {
        let mut r = root.replace('/', "\\").to_ascii_lowercase();
        while r.ends_with('\\') {
            r.pop();
        }
        // Require at least `X:\something` (explicit drive letter + `:\` + subdir, no `.`/`..`).
        let rb = r.as_bytes();
        if rb.len() < 4
            || !rb[0].is_ascii_alphabetic()
            || rb[1] != b':'
            || rb[2] != b'\\'
            || r.contains('\0')
            || r.split('\\').any(|seg| seg == ".." || seg == ".")
        {
            return false;
        }
        let root_leaf = r.rsplit_once('\\').map(|(_, leaf)| leaf).unwrap_or("");
        let root_is_hajimi = root_leaf.starts_with("hajimi");
        match norm.strip_prefix(r.as_str()) {
            Some(rest) if rest.starts_with('\\') && rest.len() > 1 => {
                let inner = &rest[1..];
                if root_is_hajimi {
                    !inner.is_empty()
                } else {
                    match inner.split_once('\\') {
                        Some((subdir, tail)) => subdir.starts_with("hajimi") && !tail.is_empty(),
                        None => false,
                    }
                }
            }
            _ => false,
        }
    })
}

/// Program Files roots as seen by the (SYSTEM) service process plus the stock defaults.
/// Machine-level environment of a SYSTEM service can only be changed by administrators.
pub fn windows_trusted_install_roots() -> Vec<String> {
    let mut roots = Vec::new();
    for var in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"] {
        if let Ok(v) = std::env::var(var) {
            if !v.trim().is_empty() {
                roots.push(v);
            }
        }
    }
    roots.push(r"C:\Program Files".to_string());
    roots.push(r"C:\Program Files (x86)".to_string());
    roots
}

/// Fail-closed **allowlist** path guard for the IPC peer executable (replaces the former blacklist).
pub fn verify_trusted_client_binary_path(canonical_exe_path: &Path) -> Result<(), IpcSecurityError> {
    let lossy = canonical_exe_path.to_string_lossy().into_owned();
    let Some(s) = canonical_exe_path.to_str() else {
        return Err(IpcSecurityError::UntrustedClientBinaryPath(lossy));
    };
    let trusted = if cfg!(target_os = "windows") {
        is_trusted_windows_install_path(s, &windows_trusted_install_roots())
    } else if cfg!(target_os = "macos") {
        is_trusted_macos_install_path(s)
    } else {
        is_trusted_linux_install_path(s)
    };
    if trusted {
        Ok(())
    } else {
        Err(IpcSecurityError::UntrustedClientBinaryPath(lossy))
    }
}

/// Unix ownership guard: file/dir must be owned by root (or `extra_trusted_uid`)
/// and must not be group- or world-writable (`mode & 0o022 == 0`).
#[cfg(unix)]
pub fn verify_unix_trusted_owner(
    meta: &std::fs::Metadata,
    extra_trusted_uid: Option<u32>,
) -> Result<(), IpcSecurityError> {
    use std::os::unix::fs::MetadataExt;
    let owner = meta.uid();
    if owner != 0 && extra_trusted_uid != Some(owner) {
        return Err(IpcSecurityError::SignatureVerificationFailed(format!(
            "client binary owned by uid {owner}, expected root"
        )));
    }
    let mode = meta.mode();
    if (mode & 0o022) != 0 {
        return Err(IpcSecurityError::SignatureVerificationFailed(format!(
            "client binary / directory is group- or world-writable (mode {:o})",
            mode & 0o7777
        )));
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

            // Collect every passed fd: keep the first one, close any surplus descriptors.
            let mut received_fd: Option<RawFd> = None;
            let mut surplus_fds: Vec<RawFd> = Vec::new();
            let hdr_len = libc::CMSG_LEN(0) as usize;
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                    let total_len = (*cmsg).cmsg_len as usize;
                    let count = total_len.saturating_sub(hdr_len) / std::mem::size_of::<RawFd>();
                    let data = libc::CMSG_DATA(cmsg) as *const RawFd;
                    for i in 0..count {
                        let fd = std::ptr::read_unaligned(data.add(i));
                        if fd >= 0 {
                            if received_fd.is_none() {
                                received_fd = Some(fd);
                            } else {
                                surplus_fds.push(fd);
                            }
                        }
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
            for fd in surplus_fds {
                libc::close(fd);
            }
            // D10: a truncated control message means fds may have been silently dropped – fail closed.
            if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
                if let Some(fd) = received_fd {
                    libc::close(fd);
                }
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SCM_RIGHTS control message truncated (MSG_CTRUNC)",
                ));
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
        // Allowlist semantics: temp dirs, home dirs and Downloads are all rejected on every OS.
        assert!(verify_trusted_client_binary_path(&PathBuf::from("/tmp/evil-client")).is_err());
        assert!(verify_trusted_client_binary_path(&PathBuf::from("/home/u/Downloads/Hajimi-Desktop")).is_err());
        assert!(verify_trusted_client_binary_path(&PathBuf::from(
            r"C:\Users\云龙\Downloads\Hajimi-Desktop\Hajimi-Desktop.exe"
        ))
        .is_err());
    }

    #[test]
    fn test_linux_allowlist() {
        assert!(is_trusted_linux_install_path("/usr/bin/hajimi-desktop"));
        assert!(is_trusted_linux_install_path("/opt/hajimi-desktop/Hajimi-Desktop"));
        assert!(is_trusted_linux_install_path("/usr/lib/hajimi-desktop/Hajimi-Desktop"));
        assert!(is_trusted_linux_install_path("/usr/lib/hajimi/Hajimi-Desktop"));
        assert!(is_trusted_linux_install_path("/usr/lib/hajimi-v2/Hajimi-Desktop"));
        assert!(is_trusted_linux_install_path("/usr/local/bin/hajimi-core"));
        assert!(!is_trusted_linux_install_path("/usr/bin/"));
        assert!(!is_trusted_linux_install_path("/usr/bin/../../tmp/x"));
        assert!(!is_trusted_linux_install_path("/usr/lib/evil/hajimi"));
        assert!(!is_trusted_linux_install_path("/usr/lib/hajimi"));
        assert!(!is_trusted_linux_install_path("/opt/evil/hajimi"));
        assert!(!is_trusted_linux_install_path("/opt/hajimi-desktop"));
        assert!(!is_trusted_linux_install_path("/home/u/.local/bin/hajimi"));
        assert!(!is_trusted_linux_install_path("/usr/bin/hajimi (deleted)"));
        assert!(!is_trusted_linux_install_path("usr/bin/hajimi"));
        // SEC-C03: LOLBins in /usr/bin or /usr/local/bin must NOT pass peer binary validation.
        assert!(!is_trusted_linux_install_path("/usr/bin/python3"));
        assert!(!is_trusted_linux_install_path("/usr/bin/socat"));
        assert!(!is_trusted_linux_install_path("/usr/local/bin/node"));
    }

    #[test]
    fn test_macos_allowlist() {
        assert_eq!(
            macos_app_bundle_root("/Applications/Hajimi.app/Contents/MacOS/Hajimi-Desktop"),
            Some("/Applications/Hajimi.app")
        );
        assert!(is_trusted_macos_install_path("/Applications/Hajimi Desktop.app/Contents/MacOS/hajimi"));
        assert!(is_trusted_macos_install_path("/Library/PrivilegedHelperTools/com.yz9999.hajimi.helper"));
        assert!(!is_trusted_macos_install_path("/Applications/.app/Contents/MacOS/x"));
        assert!(!is_trusted_macos_install_path("/Applications/Hajimi.app/Contents/Resources/x"));
        assert!(!is_trusted_macos_install_path("/Applications/Hajimi.app/Contents/MacOS/sub/x"));
        assert!(!is_trusted_macos_install_path("/Applications/Hajimi.app/Contents/MacOS/../../../../tmp/x"));
        assert!(!is_trusted_macos_install_path("/Users/u/Applications/Hajimi.app/Contents/MacOS/x"));
        assert!(!is_trusted_macos_install_path("/Library/PrivilegedHelperTools/sub/x"));
        // SEC-C03: Non-Hajimi bundles in /Applications must be rejected.
        assert!(!is_trusted_macos_install_path("/Applications/Visual Studio Code.app/Contents/MacOS/Electron"));
        assert!(!is_trusted_macos_install_path("/Library/PrivilegedHelperTools/com.other.helper"));
    }

    #[test]
    fn test_windows_allowlist() {
        let roots = vec![r"C:\Program Files".to_string(), r"C:\Program Files (x86)\".to_string()];
        assert!(is_trusted_windows_install_path(r"C:\Program Files\Hajimi\Hajimi-Desktop.exe", &roots));
        assert!(is_trusted_windows_install_path(r"c:\program files (x86)\Hajimi\x.exe", &roots));
        assert!(is_trusted_windows_install_path(r"\\?\C:\Program Files\Hajimi\x.exe", &roots));
        assert!(!is_trusted_windows_install_path(r"C:\Program Files Evil\x.exe", &roots));
        assert!(!is_trusted_windows_install_path(r"C:\Program Files\..\Users\x.exe", &roots));
        assert!(!is_trusted_windows_install_path(r"C:\Users\u\Downloads\x.exe", &roots));
        assert!(!is_trusted_windows_install_path(r"C:\Program Files", &roots));
        assert!(!is_trusted_windows_install_path(r"C:\x.exe", &[r"C:\".to_string()]));
        assert!(!is_trusted_windows_install_path(r"C:foo\x.exe", &[r"C:foo".to_string()]));
        assert!(!is_trusted_windows_install_path(r"C:\Users\x.exe", &[r"C:\Program Files\..\Users".to_string()]));
        // SEC-C03: Non-Hajimi apps under Program Files must NOT pass peer binary validation.
        assert!(!is_trusted_windows_install_path(r"C:\Program Files\Git\bin\bash.exe", &roots));
        assert!(!is_trusted_windows_install_path(r"C:\Program Files\Python312\python.exe", &roots));
    }

    #[cfg(unix)]
    #[test]
    fn test_unix_owner_and_mode_guard() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let p = std::env::temp_dir().join(format!("hajimi-ipc-owner-test-{}", std::process::id()));
        std::fs::write(&p, b"x").unwrap();
        let my_uid = std::fs::metadata(&p).unwrap().uid();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let meta = std::fs::metadata(&p).unwrap();
        assert!(verify_unix_trusted_owner(&meta, Some(my_uid)).is_ok());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
        let meta = std::fs::metadata(&p).unwrap();
        assert!(verify_unix_trusted_owner(&meta, Some(my_uid)).is_err());
        let _ = std::fs::remove_file(&p);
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
