mod installer;
mod journal;
mod platform;
mod validate;

#[cfg(unix)]
use crate::journal::NetworkRollbackJournal;
#[cfg(unix)]
use crate::platform::{create_platform_controller, dispatch_request, PlatformPrivilegeController};
#[cfg(unix)]
use hajimi_ipc::{
    default_ipc_endpoint, encode_ipc_frame, DaemonRequest, DaemonResponse, MAX_IPC_FRAME_BYTES,
};

#[cfg(unix)]
const IPC_SOCKET_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
#[cfg(unix)]
const MAX_ACTIVE_UNIX_IPC_CLIENTS: usize = 16;

#[cfg(unix)]
struct ActiveClientSlotGuard(std::sync::Arc<std::sync::atomic::AtomicUsize>);

#[cfg(unix)]
impl Drop for ActiveClientSlotGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// D7: Only dedicated Hajimi runtime subdirectories may be created and chmod'd (`0o755`).
/// System directories such as `/var/run`, `/run`, or `/tmp` must NEVER have their permissions altered.
#[cfg(any(unix, test))]
fn should_manage_socket_parent_dir(parent: &std::path::Path) -> bool {
    parent == std::path::Path::new("/run/hajimi")
        || parent == std::path::Path::new("/var/run/hajimi")
}

#[cfg(target_os = "linux")]
fn inspect_unix_peer_credentials(fd: std::os::unix::io::RawFd) -> Result<(u32, u32), String> {
    unsafe {
        let mut cred: libc::ucred = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        if libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        ) != 0
        {
            return Err(format!("getsockopt(SO_PEERCRED) failed: {}", std::io::Error::last_os_error()));
        }
        Ok((cred.pid as u32, cred.uid as u32))
    }
}

#[cfg(target_os = "macos")]
fn inspect_unix_peer_credentials(fd: std::os::unix::io::RawFd) -> Result<(u32, u32), String> {
    unsafe {
        const SOL_LOCAL: libc::c_int = 0;
        const LOCAL_PEERPID: libc::c_int = 0x002;
        let mut pid: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        if libc::getsockopt(
            fd,
            SOL_LOCAL,
            LOCAL_PEERPID,
            &mut pid as *mut libc::pid_t as *mut libc::c_void,
            &mut len,
        ) != 0
        {
            return Err(format!("getsockopt(LOCAL_PEERPID) failed: {}", std::io::Error::last_os_error()));
        }
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        if libc::getpeereid(fd, &mut uid, &mut gid) != 0 {
            return Err(format!("getpeereid failed: {}", std::io::Error::last_os_error()));
        }
        Ok((pid as u32, uid as u32))
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn inspect_unix_peer_credentials(_fd: std::os::unix::io::RawFd) -> Result<(u32, u32), String> {
    Err("unsupported Unix variant for peer credential inspection".to_string())
}

#[cfg(unix)]
pub fn handle_single_unix_client(
    mut stream: std::os::unix::net::UnixStream,
    ctrl: &std::sync::RwLock<Box<dyn PlatformPrivilegeController>>,
) {
    use std::io::{Read, Write};
    use std::os::unix::io::AsRawFd;

    let _ = stream.set_read_timeout(Some(IPC_SOCKET_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IPC_SOCKET_IO_TIMEOUT));

    let peer_creds = inspect_unix_peer_credentials(stream.as_raw_fd());
    let mut len_buf = [0u8; 4];
    if stream.read_exact(&mut len_buf).is_err() {
        return;
    }
    let frame_len = u32::from_be_bytes(len_buf) as usize;
    if frame_len == 0 || frame_len > MAX_IPC_FRAME_BYTES {
        return;
    }
    let mut body = vec![0u8; frame_len];
    if stream.read_exact(&mut body).is_err() {
        return;
    }
    let Ok(req) = serde_json::from_slice::<DaemonRequest>(&body) else {
        return;
    };

    let peer_check = peer_creds.and_then(|(pid, uid)| {
        let guard = ctrl.read().unwrap_or_else(|e| e.into_inner());
        guard.verify_ipc_peer(pid, Some(uid))
    });

    let (resp, maybe_tun_fd) = match req {
        DaemonRequest::GetStatus => {
            let guard = ctrl.read().unwrap_or_else(|e| e.into_inner());
            let mut st = guard.current_status();
            st.peer_verified = peer_check.is_ok();
            (
                DaemonResponse {
                    ok: true,
                    message: "ok".to_string(),
                    status: Some(st),
                    attached_scm_rights_fd: false,
                },
                None,
            )
        }
        other_req => match peer_check {
            Ok(()) => {
                let mut guard = ctrl.write().unwrap_or_else(|e| e.into_inner());
                dispatch_request(guard.as_mut(), other_req)
            }
            Err(auth_err) => {
                let guard = ctrl.read().unwrap_or_else(|e| e.into_inner());
                (
                    DaemonResponse {
                        ok: false,
                        message: format!("IPC zero-trust peer check rejected: {auth_err}"),
                        status: Some(guard.current_status()),
                        attached_scm_rights_fd: false,
                    },
                    None,
                )
            }
        },
    };

    let Ok(wire) = encode_ipc_frame(&resp) else { return };
    if let Some(tun_fd) = maybe_tun_fd {
        let _ = hajimi_ipc::scm_rights::send_fd_with_payload(stream.as_raw_fd(), &wire, tun_fd);
        unsafe {
            libc::close(tun_fd);
        }
    } else {
        let _ = stream.write_all(&wire);
    }
}

#[cfg(unix)]
fn run_unix_ipc_loop(sock_path: &str) -> std::io::Result<()> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::net::UnixListener;
    use std::path::Path;

    if let Some(parent) = Path::new(sock_path).parent() {
        if should_manage_socket_parent_dir(parent) {
            crate::journal::ensure_not_symlink_or_reparse(parent)?;
            std::fs::create_dir_all(parent)?;
            crate::journal::ensure_not_symlink_or_reparse(parent)?;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755))?;
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(sock_path) {
        if meta.file_type().is_socket() {
            let _ = std::fs::remove_file(sock_path);
        } else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("refusing to unlink non-socket path at {sock_path}"),
            ));
        }
    }
    let listener = UnixListener::bind(sock_path)?;
    // Allow unprivileged desktop GUI user to connect; kernel SO_PEERCRED / LOCAL_PEERPID enforces peer check!
    let _ = std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o666));

    let mut init_ctrl = create_platform_controller();
    if NetworkRollbackJournal::load().dirty {
        eprintln!("[hajimi-daemon] detected dirty rollback journal from unclean shutdown; restoring network...");
        let _ = init_ctrl.emergency_restore();
    }

    println!(
        "[hajimi-daemon] listening on {} ({})",
        sock_path,
        init_ctrl.privilege_mechanism()
    );

    let ctrl = std::sync::Arc::new(std::sync::RwLock::new(init_ctrl));
    let active_clients = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

    for stream_res in listener.incoming() {
        let Ok(stream) = stream_res else {
            continue;
        };
        let acquired = active_clients
            .fetch_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
                |cur| {
                    if cur < MAX_ACTIVE_UNIX_IPC_CLIENTS {
                        Some(cur + 1)
                    } else {
                        None
                    }
                },
            )
            .is_ok();
        if !acquired {
            drop(stream);
            continue;
        }
        let slot_guard = ActiveClientSlotGuard(std::sync::Arc::clone(&active_clients));
        let ctrl_clone = std::sync::Arc::clone(&ctrl);
        let _ = std::thread::Builder::new()
            .name("hajimi-ipc".to_string())
            .spawn(move || {
                let _slot = slot_guard;
                handle_single_unix_client(stream, &ctrl_clone);
            });
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--install-service") {
        match crate::installer::install_service() {
            Ok(()) => {
                println!("[hajimi-daemon] privilege service installed and started cleanly.");
                return;
            }
            Err(e) => {
                eprintln!("[hajimi-daemon] --install-service failed: {e}");
                std::process::exit(1);
            }
        }
    }
    if args.iter().any(|a| a == "--uninstall-service") {
        let _ = crate::installer::uninstall_service();
        println!("[hajimi-daemon] privilege service uninstalled.");
        return;
    }
    #[cfg(unix)]
    {
        let sock_override = std::env::var("HAJIMI_IPC_SOCK").ok();
        let sock = sock_override.as_deref().unwrap_or_else(|| default_ipc_endpoint());
        if let Err(e) = run_unix_ipc_loop(sock) {
            eprintln!("[hajimi-daemon] fatal Unix IPC error: {e}");
            std::process::exit(1);
        }
    }
    #[cfg(windows)]
    {
        if let Err(e) = crate::platform::windows::run_windows_service_or_console() {
            eprintln!("[hajimi-daemon] fatal Windows Service error: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod common_tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn socket_parent_chmod_guard_never_touches_system_run_dirs() {
        assert!(should_manage_socket_parent_dir(Path::new("/run/hajimi")));
        assert!(should_manage_socket_parent_dir(Path::new("/var/run/hajimi")));
        assert!(!should_manage_socket_parent_dir(Path::new("/var/run")));
        assert!(!should_manage_socket_parent_dir(Path::new("/run")));
        assert!(!should_manage_socket_parent_dir(Path::new("/tmp")));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, RwLock};

    #[test]
    fn test_unix_peer_credentials_and_ipc_status_roundtrip() {
        let (mut client, server) = UnixStream::pair().unwrap();
        let (pid, _uid) = inspect_unix_peer_credentials(server.as_raw_fd()).unwrap();
        assert_eq!(pid, std::process::id());

        let ctrl = Arc::new(RwLock::new(create_platform_controller()));
        let ctrl_server = Arc::clone(&ctrl);
        let handle = std::thread::spawn(move || {
            handle_single_unix_client(server, &ctrl_server);
        });

        let req_wire = encode_ipc_frame(&DaemonRequest::GetStatus).unwrap();
        client.write_all(&req_wire).unwrap();

        let mut hdr = [0u8; 4];
        client.read_exact(&mut hdr).unwrap();
        let len = u32::from_be_bytes(hdr) as usize;
        let mut body = vec![0u8; len];
        client.read_exact(&mut body).unwrap();
        let resp: DaemonResponse = serde_json::from_slice(&body).unwrap();
        assert!(resp.ok);
        assert!(resp.status.is_some());
        handle.join().unwrap();
    }

    #[test]
    fn test_idle_connection_does_not_block_concurrent_client() {
        let (idle_client, idle_server) = UnixStream::pair().unwrap();
        let (mut active_client, active_server) = UnixStream::pair().unwrap();
        let ctrl = Arc::new(RwLock::new(create_platform_controller()));

        let ctrl_idle = Arc::clone(&ctrl);
        let idle_handle = std::thread::spawn(move || {
            handle_single_unix_client(idle_server, &ctrl_idle);
        });

        let ctrl_active = Arc::clone(&ctrl);
        let active_handle = std::thread::spawn(move || {
            handle_single_unix_client(active_server, &ctrl_active);
        });

        let req_wire = encode_ipc_frame(&DaemonRequest::GetStatus).unwrap();
        active_client.write_all(&req_wire).unwrap();

        let mut hdr = [0u8; 4];
        active_client.read_exact(&mut hdr).unwrap();
        let len = u32::from_be_bytes(hdr) as usize;
        let mut body = vec![0u8; len];
        active_client.read_exact(&mut body).unwrap();
        let resp: DaemonResponse = serde_json::from_slice(&body).unwrap();
        assert!(resp.ok);
        active_handle.join().unwrap();

        drop(idle_client);
        idle_handle.join().unwrap();
    }
}
