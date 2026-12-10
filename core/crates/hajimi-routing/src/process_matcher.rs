//! Real Cross-Platform `PROCESS-NAME` & Owning PID Local Socket Resolver for Windows, macOS, and Linux.
//! Returns `(owning_pid, exe_name)` so `RuntimeEngine` can both evaluate `PROCESS-NAME` rules AND
//! detect/bypass self-originated sockets (`owning_pid == std::process::id()`) under TUN mode!
//!
//! Performance Hardening (v0.8.1):
//! - Fast `(is_tcp, local_port)` TTL cache (`3s`, bounded to 2048 entries)
//! - Persistent `pid -> exe_name` TTL cache (`60s`, bounded to 1024 entries)
//! - Real `250ms` table snapshot caches across ALL THREE platforms:
//!   - Windows: `GetExtendedTcpTable` / `GetExtendedUdpTable` (IPv4 + IPv6)
//!   - Linux: batched `/proc/net/{tcp,tcp6,udp,udp6}` + `/proc/<pid>/fd` inode-to-PID map
//!   - macOS: native `libproc` (`proc_listpids` + `proc_pidinfo(PROC_PIDLISTFDS)` + `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)`)
//!     eliminating synchronous `/usr/sbin/lsof` subprocess forks on Tokio worker threads!

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

struct SocketOwnerCache {
    port_cache: HashMap<(bool, u16), (Instant, Option<(u32, String)>)>,
    pid_name_cache: HashMap<u32, (Instant, String)>,
    tcp_snap: Option<(Instant, HashMap<u16, u32>)>,
    udp_snap: Option<(Instant, HashMap<u16, u32>)>,
}

fn owner_cache() -> &'static Mutex<SocketOwnerCache> {
    static CACHE: OnceLock<Mutex<SocketOwnerCache>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(SocketOwnerCache {
            port_cache: HashMap::with_capacity(512),
            pid_name_cache: HashMap::with_capacity(256),
            tcp_snap: None,
            udp_snap: None,
        })
    })
}

/// Serializes OS socket-table refreshes so concurrent Tokio worker threads never stampede
/// `/proc/*/fd`, `proc_pidfdinfo`, or `GetExtendedTcpTable` when the 250ms snapshot expires.
fn snap_refresh_lock() -> &'static Mutex<()> {
    static REFRESH_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    REFRESH_LOCK.get_or_init(|| Mutex::new(()))
}

pub fn resolve_local_socket_owner(local_addr: SocketAddr, is_tcp: bool) -> Option<(u32, String)> {
    let port = local_addr.port();
    if port == 0 {
        return None;
    }
    let now = Instant::now();
    {
        let mut g = owner_cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some((ts, cached)) = g.port_cache.get(&(is_tcp, port)) {
            let ttl = if cached.is_some() {
                Duration::from_secs(3)
            } else {
                Duration::from_millis(150)
            };
            if now.duration_since(*ts) < ttl {
                return cached.clone();
            }
        }
        if g.port_cache.len() > 2048 {
            g.port_cache.retain(|_, (ts, v)| {
                let ttl = if v.is_some() {
                    Duration::from_secs(3)
                } else {
                    Duration::from_millis(150)
                };
                now.duration_since(*ts) < ttl
            });
        }
    }

    let resolved = resolve_local_socket_owner_uncached(local_addr, is_tcp);
    owner_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .port_cache
        .insert((is_tcp, port), (now, resolved.clone()));
    resolved
}

fn resolve_local_socket_owner_uncached(local_addr: SocketAddr, is_tcp: bool) -> Option<(u32, String)> {
    #[cfg(target_os = "linux")]
    {
        resolve_linux_procfs(local_addr, is_tcp)
    }
    #[cfg(target_os = "macos")]
    {
        resolve_macos_socket_owner(local_addr, is_tcp)
    }
    #[cfg(target_os = "windows")]
    {
        resolve_windows_iphlpapi(local_addr, is_tcp)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (local_addr, is_tcp);
        None
    }
}

pub fn resolve_local_socket_process_name(local_addr: SocketAddr, is_tcp: bool) -> Option<String> {
    resolve_local_socket_owner(local_addr, is_tcp).map(|(_, name)| name)
}

#[cfg(target_os = "linux")]
fn resolve_linux_procfs(local_addr: SocketAddr, is_tcp: bool) -> Option<(u32, String)> {
    let target_port = local_addr.port();
    let now = Instant::now();

    let cached_pid = {
        let cache = owner_cache().lock().unwrap_or_else(|e| e.into_inner());
        let snap = if is_tcp { &cache.tcp_snap } else { &cache.udp_snap };
        snap.as_ref()
            .filter(|(ts, _)| now.duration_since(*ts) < Duration::from_millis(250))
            .and_then(|(_, map)| map.get(&target_port).copied())
    };

    let pid = if let Some(p) = cached_pid {
        p
    } else {
        let _singleflight = snap_refresh_lock().lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        {
            let cache = owner_cache().lock().unwrap_or_else(|e| e.into_inner());
            let snap = if is_tcp { &cache.tcp_snap } else { &cache.udp_snap };
            if let Some((_, map)) = snap
                .as_ref()
                .filter(|(ts, _)| now.duration_since(*ts) < Duration::from_millis(250))
            {
                if let Some(&p) = map.get(&target_port) {
                    drop(cache);
                    drop(_singleflight);
                    return Some((p, cached_linux_pid_name(p)));
                }
            }
        }
        let tables: &[&str] = if is_tcp {
            &["/proc/net/tcp", "/proc/net/tcp6"]
        } else {
            &["/proc/net/udp", "/proc/net/udp6"]
        };
        let mut inode_to_port: HashMap<u64, u16> = HashMap::with_capacity(256);
        for &tbl in tables {
            if let Ok(content) = std::fs::read_to_string(tbl) {
                for line in content.lines().skip(1) {
                    let mut it = line.split_whitespace();
                    let _slot = it.next();
                    let Some(local_ep) = it.next() else { continue };
                    let Some((_, port_hex)) = local_ep.rsplit_once(':') else { continue };
                    let Ok(p) = u16::from_str_radix(port_hex, 16) else { continue };
                    let Some(inode_s) = it.nth(7) else { continue };
                    if let Ok(ino) = inode_s.parse::<u64>() {
                        if ino != 0 {
                            inode_to_port.insert(ino, p);
                        }
                    }
                }
            }
        }
        let mut port_to_pid: HashMap<u16, u32> = HashMap::with_capacity(inode_to_port.len());
        if !inode_to_port.is_empty() {
            // Fast-path: check self PID first for instant anti-loop detection
            let self_pid = std::process::id();
            scan_pid_fds_into_map(self_pid, &inode_to_port, &mut port_to_pid);
            if !port_to_pid.contains_key(&target_port) {
                if let Ok(entries) = std::fs::read_dir("/proc") {
                    for entry in entries.flatten() {
                        if let Some(s) = entry.file_name().to_str() {
                            if let Ok(p) = s.parse::<u32>() {
                                if p != self_pid {
                                    scan_pid_fds_into_map(p, &inode_to_port, &mut port_to_pid);
                                }
                            }
                        }
                    }
                }
            }
        }
        let found = port_to_pid.get(&target_port).copied();
        let mut cache = owner_cache().lock().unwrap_or_else(|e| e.into_inner());
        if is_tcp {
            cache.tcp_snap = Some((now, port_to_pid));
        } else {
            cache.udp_snap = Some((now, port_to_pid));
        }
        found?
    };

    Some((pid, cached_linux_pid_name(pid)))
}

#[cfg(target_os = "linux")]
fn scan_pid_fds_into_map(pid: u32, inode_to_port: &HashMap<u64, u16>, port_to_pid: &mut HashMap<u16, u32>) {
    let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return;
    };
    for fd in fds.flatten() {
        if let Ok(link) = std::fs::read_link(fd.path()) {
            if let Some(s) = link.to_str() {
                if let Some(rest) = s.strip_prefix("socket:[") {
                    if let Some(num_s) = rest.strip_suffix(']') {
                        if let Ok(ino) = num_s.parse::<u64>() {
                            if let Some(&port) = inode_to_port.get(&ino) {
                                port_to_pid.insert(port, pid);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn cached_linux_pid_name(pid: u32) -> String {
    let now = Instant::now();
    {
        let g = owner_cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some((ts, name)) = g.pid_name_cache.get(&pid) {
            if now.duration_since(*ts) < Duration::from_secs(60) {
                return name.clone();
            }
        }
    }
    let name = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .or_else(|| {
            std::fs::read_to_string(format!("/proc/{pid}/comm"))
                .ok()
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_else(|| format!("PID-{pid}"));
    let mut g = owner_cache().lock().unwrap_or_else(|e| e.into_inner());
    if g.pid_name_cache.len() > 1024 {
        g.pid_name_cache.retain(|_, (ts, _)| now.duration_since(*ts) < Duration::from_secs(60));
    }
    g.pid_name_cache.insert(pid, (now, name.clone()));
    name
}

#[cfg(target_os = "macos")]
fn resolve_macos_socket_owner(local_addr: SocketAddr, is_tcp: bool) -> Option<(u32, String)> {
    use std::ffi::c_void;

    const PROC_ALL_PIDS: u32 = 1;
    const PROC_PIDLISTFDS: i32 = 1;
    const PROX_FDTYPE_SOCKET: u32 = 2;
    const PROC_PIDFDSOCKETINFO: i32 = 3;
    const SOCKINFO_IN: i32 = 1;
    const SOCKINFO_TCP: i32 = 2;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ProcFdInfo {
        proc_fd: i32,
        proc_fdtype: u32,
    }

    extern "C" {
        fn proc_listpids(kind: u32, typeinfo: u32, buffer: *mut c_void, buffersize: i32) -> i32;
        fn proc_pidinfo(pid: i32, flavor: i32, arg: u64, buffer: *mut c_void, buffersize: i32) -> i32;
        fn proc_pidfdinfo(pid: i32, fd: i32, flavor: i32, buffer: *mut c_void, buffersize: i32) -> i32;
        fn proc_pidpath(pid: i32, buffer: *mut c_void, buffersize: u32) -> i32;
    }

    let target_port = local_addr.port();
    let now = Instant::now();

    // 1. Check 250ms snapshot cache first (zero syscalls during connection bursts!)
    let cached_pid = {
        let cache = owner_cache().lock().unwrap_or_else(|e| e.into_inner());
        let snap = if is_tcp { &cache.tcp_snap } else { &cache.udp_snap };
        snap.as_ref()
            .filter(|(ts, _)| now.duration_since(*ts) < Duration::from_millis(250))
            .and_then(|(_, m)| m.get(&target_port).copied())
    };

    let pid = if let Some(p) = cached_pid {
        p
    } else {
        let _singleflight = snap_refresh_lock().lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let recheck_pid = {
            let cache = owner_cache().lock().unwrap_or_else(|e| e.into_inner());
            let snap = if is_tcp { &cache.tcp_snap } else { &cache.udp_snap };
            snap.as_ref()
                .filter(|(ts, _)| now.duration_since(*ts) < Duration::from_millis(250))
                .and_then(|(_, m)| m.get(&target_port).copied())
        };
        if let Some(p) = recheck_pid {
            p
        } else {
            // Scan self PID first, then active user processes via native libproc (zero shell/lsof!)
            let mut port_map: HashMap<u16, u32> = HashMap::with_capacity(256);
            unsafe {
                let mut pids = vec![0i32; 4096];
                let bytes = proc_listpids(
                    PROC_ALL_PIDS,
                    0,
                    pids.as_mut_ptr() as *mut c_void,
                    (pids.len() * 4) as i32,
                );
                let count = (bytes.max(0) as usize) / 4;
                let self_pid = std::process::id() as i32;

                let scan_one_pid = |p: i32, out: &mut HashMap<u16, u32>| {
                    if p <= 0 {
                        return;
                    }
                    let needed = proc_pidinfo(p, PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0);
                    if needed <= 0 {
                        return;
                    }
                    let elem_sz = std::mem::size_of::<ProcFdInfo>();
                    let cap = ((needed as usize) / elem_sz + 32).clamp(64, 16_384);
                    let mut fds = vec![ProcFdInfo { proc_fd: 0, proc_fdtype: 0 }; cap];
                    let fd_bytes = proc_pidinfo(
                        p,
                        PROC_PIDLISTFDS,
                        0,
                        fds.as_mut_ptr() as *mut c_void,
                        (fds.len() * elem_sz) as i32,
                    );
                    if fd_bytes <= 0 {
                        return;
                    }
                    let n_fds = (fd_bytes as usize) / elem_sz;
                    // XNU `socket_fdinfo` is 792 bytes on 64-bit Darwin (`proc_fileinfo` 24B + `socket_info` 768B).
                    // Within `socket_info`: `soi_kind` (i32) is at offset 24 + 136 = 160;
                    // `soi_proto.pri_in.insi_lport` (big-endian int / u16 in low 16 bits of i32) is at offset 24 + 144 + 4 = 172!
                    let mut sbuf = [0u8; 1024];
                    for fd_item in &fds[..n_fds.min(fds.len())] {
                        if fd_item.proc_fdtype != PROX_FDTYPE_SOCKET {
                            continue;
                        }
                        let got = proc_pidfdinfo(
                            p,
                            fd_item.proc_fd,
                            PROC_PIDFDSOCKETINFO,
                            sbuf.as_mut_ptr() as *mut c_void,
                            792,
                        );
                        if got >= 264 {
                            let soi_kind = i32::from_ne_bytes([sbuf[160], sbuf[161], sbuf[162], sbuf[163]]);
                            let kind_matches = if is_tcp {
                                soi_kind == SOCKINFO_TCP
                            } else {
                                soi_kind == SOCKINFO_IN
                            };
                            if kind_matches {
                                let lport_raw = i32::from_ne_bytes([sbuf[172], sbuf[173], sbuf[174], sbuf[175]]);
                                let port_host = u16::from_be((lport_raw & 0xffff) as u16);
                                if port_host != 0 {
                                    out.insert(port_host, p as u32);
                                }
                            }
                        }
                    }
                };

                scan_one_pid(self_pid, &mut port_map);
                if !port_map.contains_key(&target_port) {
                    for &p in &pids[..count.min(pids.len())] {
                        if p != self_pid {
                            scan_one_pid(p, &mut port_map);
                        }
                    }
                }
            }
            let found = port_map.get(&target_port).copied();
            let mut cache = owner_cache().lock().unwrap_or_else(|e| e.into_inner());
            if is_tcp {
                cache.tcp_snap = Some((now, port_map));
            } else {
                cache.udp_snap = Some((now, port_map));
            }
            found?
        }
    };

    {
        let cache = owner_cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some((ts, name)) = cache.pid_name_cache.get(&pid) {
            if now.duration_since(*ts) < Duration::from_secs(60) {
                return Some((pid, name.clone()));
            }
        }
    }

    let mut buf = [0u8; 4096];
    let n = unsafe { proc_pidpath(pid as i32, buf.as_mut_ptr() as *mut c_void, buf.len() as u32) };
    let resolved = if n > 0 {
        let full = String::from_utf8_lossy(&buf[..n as usize]);
        std::path::Path::new(full.as_ref())
            .file_name()
            .map(|f| f.to_string_lossy().into_owned())
            .unwrap_or_else(|| format!("PID-{pid}"))
    } else {
        format!("PID-{pid}")
    };
    let mut cache = owner_cache().lock().unwrap_or_else(|e| e.into_inner());
    if cache.pid_name_cache.len() > 1024 {
        cache.pid_name_cache.retain(|_, (ts, _)| now.duration_since(*ts) < Duration::from_secs(60));
    }
    cache.pid_name_cache.insert(pid, (now, resolved.clone()));
    Some((pid, resolved))
}

#[cfg(target_os = "windows")]
fn resolve_windows_iphlpapi(local_addr: SocketAddr, is_tcp: bool) -> Option<(u32, String)> {
    use std::ffi::c_void;
    const AF_INET_WIN: u32 = 2;
    const AF_INET6_WIN: u32 = 23;
    const TCP_TABLE_OWNER_PID_ALL: i32 = 5;
    const UDP_TABLE_OWNER_PID: i32 = 1;

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            p_tcp_table: *mut c_void,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: i32,
            reserved: u32,
        ) -> u32;
        fn GetExtendedUdpTable(
            p_udp_table: *mut c_void,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: i32,
            reserved: u32,
        ) -> u32;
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
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    let target_port = local_addr.port();
    let now = Instant::now();

    let maybe_pid = {
        let cache = owner_cache().lock().unwrap_or_else(|e| e.into_inner());
        let snap_ref = if is_tcp { &cache.tcp_snap } else { &cache.udp_snap };
        snap_ref
            .as_ref()
            .filter(|(ts, _)| now.duration_since(*ts) < Duration::from_millis(250))
            .and_then(|(_, map)| map.get(&target_port).copied())
    };

    let pid = if let Some(p) = maybe_pid {
        p
    } else {
        let _singleflight = snap_refresh_lock().lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let recheck_pid = {
            let cache = owner_cache().lock().unwrap_or_else(|e| e.into_inner());
            let snap_ref = if is_tcp { &cache.tcp_snap } else { &cache.udp_snap };
            snap_ref
                .as_ref()
                .filter(|(ts, _)| now.duration_since(*ts) < Duration::from_millis(250))
                .and_then(|(_, map)| map.get(&target_port).copied())
        };
        if let Some(p) = recheck_pid {
            p
        } else {
            let mut new_map = HashMap::with_capacity(512);
            unsafe {
                if is_tcp {
                    // IPv4 MIB_TCPTABLE_OWNER_PID (6 u32s per row)
                    let mut size: u32 = 0;
                    let _ = GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, AF_INET_WIN, TCP_TABLE_OWNER_PID_ALL, 0);
                    if size >= 4 {
                        let mut buf = vec![0u32; ((size as usize) + 3) / 4 + 64];
                        size = (buf.len() * 4) as u32;
                        if GetExtendedTcpTable(buf.as_mut_ptr() as *mut c_void, &mut size, 0, AF_INET_WIN, TCP_TABLE_OWNER_PID_ALL, 0) == 0 {
                            let num_entries = buf[0] as usize;
                            for i in 0..num_entries {
                                let base = 1 + i * 6;
                                if base + 5 >= buf.len() {
                                    break;
                                }
                                let port_host = u16::from_be((buf[base + 2] & 0xffff) as u16);
                                new_map.insert(port_host, buf[base + 5]);
                            }
                        }
                    }
                    // IPv6 MIB_TCP6TABLE_OWNER_PID (14 u32s per row: local6[4], scope, lport, rem6[4], rscope, rport, state, pid)
                    let mut size6: u32 = 0;
                    let _ = GetExtendedTcpTable(std::ptr::null_mut(), &mut size6, 0, AF_INET6_WIN, TCP_TABLE_OWNER_PID_ALL, 0);
                    if size6 >= 4 {
                        let mut buf6 = vec![0u32; ((size6 as usize) + 3) / 4 + 64];
                        size6 = (buf6.len() * 4) as u32;
                        if GetExtendedTcpTable(buf6.as_mut_ptr() as *mut c_void, &mut size6, 0, AF_INET6_WIN, TCP_TABLE_OWNER_PID_ALL, 0) == 0 {
                            let num_entries = buf6[0] as usize;
                            for i in 0..num_entries {
                                let base = 1 + i * 14;
                                if base + 13 >= buf6.len() {
                                    break;
                                }
                                let port_host = u16::from_be((buf6[base + 5] & 0xffff) as u16);
                                new_map.insert(port_host, buf6[base + 13]);
                            }
                        }
                    }
                } else {
                    // IPv4 MIB_UDPTABLE_OWNER_PID (3 u32s per row)
                    let mut size: u32 = 0;
                    let _ = GetExtendedUdpTable(std::ptr::null_mut(), &mut size, 0, AF_INET_WIN, UDP_TABLE_OWNER_PID, 0);
                    if size >= 4 {
                        let mut buf = vec![0u32; ((size as usize) + 3) / 4 + 64];
                        size = (buf.len() * 4) as u32;
                        if GetExtendedUdpTable(buf.as_mut_ptr() as *mut c_void, &mut size, 0, AF_INET_WIN, UDP_TABLE_OWNER_PID, 0) == 0 {
                            let num_entries = buf[0] as usize;
                            for i in 0..num_entries {
                                let base = 1 + i * 3;
                                if base + 2 >= buf.len() {
                                    break;
                                }
                                let port_host = u16::from_be((buf[base + 1] & 0xffff) as u16);
                                new_map.insert(port_host, buf[base + 2]);
                            }
                        }
                    }
                    // IPv6 MIB_UDP6TABLE_OWNER_PID (7 u32s per row: local6[4], scope, lport, pid)
                    let mut size6: u32 = 0;
                    let _ = GetExtendedUdpTable(std::ptr::null_mut(), &mut size6, 0, AF_INET6_WIN, UDP_TABLE_OWNER_PID, 0);
                    if size6 >= 4 {
                        let mut buf6 = vec![0u32; ((size6 as usize) + 3) / 4 + 64];
                        size6 = (buf6.len() * 4) as u32;
                        if GetExtendedUdpTable(buf6.as_mut_ptr() as *mut c_void, &mut size6, 0, AF_INET6_WIN, UDP_TABLE_OWNER_PID, 0) == 0 {
                            let num_entries = buf6[0] as usize;
                            for i in 0..num_entries {
                                let base = 1 + i * 7;
                                if base + 6 >= buf6.len() {
                                    break;
                                }
                                let port_host = u16::from_be((buf6[base + 5] & 0xffff) as u16);
                                new_map.insert(port_host, buf6[base + 6]);
                            }
                        }
                    }
                }
            }
            let found = new_map.get(&target_port).copied();
            let mut cache = owner_cache().lock().unwrap_or_else(|e| e.into_inner());
            if is_tcp {
                cache.tcp_snap = Some((now, new_map));
            } else {
                cache.udp_snap = Some((now, new_map));
            }
            found?
        }
    };

    if pid == std::process::id() {
        return Some((pid, "Hajimi-Desktop.exe".to_string()));
    }
    {
        let cache = owner_cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some((ts, name)) = cache.pid_name_cache.get(&pid) {
            if now.duration_since(*ts) < Duration::from_secs(60) {
                return Some((pid, name.clone()));
            }
        }
    }
    let name = unsafe {
        pid_to_win32_exe_name(pid, OpenProcess, QueryFullProcessImageNameW, CloseHandle)
            .unwrap_or_else(|| format!("PID-{pid}"))
    };
    {
        let mut cache = owner_cache().lock().unwrap_or_else(|e| e.into_inner());
        if cache.pid_name_cache.len() > 1024 {
            cache.pid_name_cache.retain(|_, (ts, _)| now.duration_since(*ts) < Duration::from_secs(60));
        }
        cache.pid_name_cache.insert(pid, (now, name.clone()));
    }
    Some((pid, name))
}

#[cfg(target_os = "windows")]
unsafe fn pid_to_win32_exe_name(
    pid: u32,
    open_fn: unsafe extern "system" fn(u32, i32, u32) -> *mut std::ffi::c_void,
    query_fn: unsafe extern "system" fn(*mut std::ffi::c_void, u32, *mut u16, *mut u32) -> i32,
    close_fn: unsafe extern "system" fn(*mut std::ffi::c_void) -> i32,
) -> Option<String> {
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    let h = open_fn(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
    if h.is_null() {
        return None;
    }
    let mut wbuf = [0u16; 1024];
    let mut len = wbuf.len() as u32;
    let ok = query_fn(h, 0, wbuf.as_mut_ptr(), &mut len);
    let _ = close_fn(h);
    if ok == 0 || len == 0 {
        return None;
    }
    let full = String::from_utf16_lossy(&wbuf[..len as usize]);
    full.rsplit(['\\', '/']).next().map(|s| s.to_string())
}
