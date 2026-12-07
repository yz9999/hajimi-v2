mod installer;
mod journal;
mod platform;

#[cfg(unix)]
use crate::journal::NetworkRollbackJournal;
#[cfg(unix)]
use crate::platform::{create_platform_controller, dispatch_request, PlatformPrivilegeController};
#[cfg(unix)]
use hajimi_ipc::{
    default_ipc_endpoint, encode_ipc_frame, DaemonRequest, DaemonResponse, MAX_IPC_FRAME_BYTES,
};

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
    ctrl: &mut dyn PlatformPrivilegeController,
) {
    use std::io::{Read, Write};
    use std::os::unix::io::AsRawFd;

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

    let peer_check = peer_creds.and_then(|(pid, uid)| ctrl.verify_ipc_peer(pid, Some(uid)));
    let (resp, maybe_tun_fd) = match (&req, peer_check) {
        (DaemonRequest::GetStatus, check_res) => {
            let mut st = ctrl.current_status();
            st.peer_verified = check_res.is_ok();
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
        (_, Ok(())) => dispatch_request(ctrl, req),
        (_, Err(auth_err)) => (
            DaemonResponse {
                ok: false,
                message: format!("IPC zero-trust peer check rejected: {auth_err}"),
                status: Some(ctrl.current_status()),
                attached_scm_rights_fd: false,
            },
            None,
        ),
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
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::path::Path;

    if let Some(parent) = Path::new(sock_path).parent() {
        let _ = std::fs::create_dir_all(parent);
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755));
    }
    let _ = std::fs::remove_file(sock_path);
    let listener = UnixListener::bind(sock_path)?;
    // Allow unprivileged desktop GUI user to connect; kernel SO_PEERCRED / LOCAL_PEERPID enforces peer check!
    let _ = std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o666));

    let mut ctrl = create_platform_controller();
    if NetworkRollbackJournal::load().dirty {
        eprintln!("[hajimi-daemon] detected dirty rollback journal from unclean shutdown; restoring network...");
        let _ = ctrl.emergency_restore();
    }

    println!(
        "[hajimi-daemon] listening on {} ({})",
        sock_path,
        ctrl.privilege_mechanism()
    );

    for stream_res in listener.incoming() {
        if let Ok(stream) = stream_res {
            handle_single_unix_client(stream, ctrl.as_mut());
        }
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn test_unix_peer_credentials_and_ipc_status_roundtrip() {
        let (mut client, server) = UnixStream::pair().unwrap();
        let (pid, _uid) = inspect_unix_peer_credentials(server.as_raw_fd()).unwrap();
        assert_eq!(pid, std::process::id());

        let handle = std::thread::spawn(move || {
            let mut ctrl = create_platform_controller();
            handle_single_unix_client(server, ctrl.as_mut());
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
}
