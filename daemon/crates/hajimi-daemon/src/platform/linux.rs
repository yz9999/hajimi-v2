//! Linux `systemd` + Polkit Least-Privilege Controller
//! - Runs under hardened `hajimi-daemon.service`
//! - Verifies client via `SO_PEERCRED` + `/proc/<pid>/exe` allowlist & root ownership + Polkit `pkcheck`
//! - Opens `/dev/net/tun` (`IFF_TUN | IFF_NO_PI`), configures both physical source IP bypass rule (`priority 8990`)
//!   AND `fwmark 0x1a71` bypass (`priority 8995`) before policy routing table `2026` (`priority 9000`)
//!   so BOTH unprivileged (`SCM_RIGHTS`) and privileged `Hajimi-Desktop` sockets never loop into `hajimi0`!

use crate::journal::NetworkRollbackJournal;
use crate::platform::{PlatformPrivilegeController, TunActivationResult};
use crate::validate::validate_interface_name;
use hajimi_ipc::{verify_trusted_client_binary_path, verify_unix_trusted_owner, DaemonStatusPayload};
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::Command;

/// Extracts field 22 (`starttime` in clock ticks) from `/proc/<pid>/stat` so `pkcheck --process`
/// binds authorization to `(pid, start_time, uid)` rather than a recyclable PID alone.
fn parse_proc_stat_starttime(stat_line: &str) -> Option<u64> {
    let close_paren = stat_line.rfind(')')?;
    let rest = stat_line.get(close_paren + 1..)?.trim_start();
    // After `(comm)`, whitespace-separated fields start at field 3 (`state`); field 22 is index 19.
    rest.split_whitespace().nth(19)?.parse::<u64>().ok()
}

fn read_proc_start_time(pid: u32) -> Option<u64> {
    let content = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat_starttime(&content)
}

fn delete_matching_ip_rules(args: &[&str]) {
    for _ in 0..16 {
        let deleted = Command::new("ip")
            .args(args)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !deleted {
            break;
        }
    }
}

pub struct LinuxSystemdPolkitController {
    tun_interface: Option<String>,
    phys_bypass_ipv4: Option<Ipv4Addr>,
    journal: NetworkRollbackJournal,
}

impl LinuxSystemdPolkitController {
    pub fn new() -> Self {
        Self {
            tun_interface: None,
            phys_bypass_ipv4: None,
            journal: NetworkRollbackJournal::load(),
        }
    }

    #[cfg(target_os = "linux")]
    fn detect_physical_ipv4() -> Option<Ipv4Addr> {
        use std::net::{SocketAddr, UdpSocket};
        for probe in ["223.5.5.5:53", "119.29.29.29:53", "1.1.1.1:53", "8.8.8.8:53"] {
            if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
                if sock.connect(probe).is_ok() {
                    if let Ok(SocketAddr::V4(sa)) = sock.local_addr() {
                        let ip = *sa.ip();
                        let o = ip.octets();
                        if !ip.is_unspecified()
                            && !ip.is_loopback()
                            && !(o[0] == 198 && (o[1] == 18 || o[1] == 19))
                        {
                            return Some(ip);
                        }
                    }
                }
            }
        }
        None
    }

    #[cfg(target_os = "linux")]
    fn open_linux_tun(ifname: &str) -> Result<(i32, String), String> {
        unsafe {
            const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
            const IFF_TUN: libc::c_short = 0x0001;
            const IFF_NO_PI: libc::c_short = 0x1000;

            #[repr(C)]
            struct IfReq {
                ifr_name: [u8; 16],
                ifr_flags: libc::c_short,
                _pad: [u8; 22],
            }

            let fd = libc::open(b"/dev/net/tun\0".as_ptr() as *const libc::c_char, libc::O_RDWR | libc::O_CLOEXEC);
            if fd < 0 {
                return Err(format!("open(/dev/net/tun) failed: {}", std::io::Error::last_os_error()));
            }

            let mut ifr = IfReq {
                ifr_name: [0u8; 16],
                ifr_flags: IFF_TUN | IFF_NO_PI,
                _pad: [0u8; 22],
            };
            let name_bytes = ifname.as_bytes();
            let copy_len = name_bytes.len().min(15);
            ifr.ifr_name[..copy_len].copy_from_slice(&name_bytes[..copy_len]);

            if libc::ioctl(fd, TUNSETIFF as libc::Ioctl, &mut ifr as *mut IfReq) < 0 {
                let err = std::io::Error::last_os_error();
                libc::close(fd);
                return Err(format!("ioctl(TUNSETIFF) failed: {err}"));
            }
            let nul = ifr.ifr_name.iter().position(|&b| b == 0).unwrap_or(16);
            let actual_name = String::from_utf8_lossy(&ifr.ifr_name[..nul]).into_owned();
            Ok((fd, actual_name))
        }
    }
}

impl PlatformPrivilegeController for LinuxSystemdPolkitController {
    fn platform_name(&self) -> &'static str {
        "Linux"
    }

    fn privilege_mechanism(&self) -> &'static str {
        "systemd Hardened Service (CAP_NET_ADMIN) + SO_PEERCRED + Polkit + /dev/net/tun SCM_RIGHTS"
    }

    fn verify_ipc_peer(&self, peer_pid: u32, peer_uid: Option<u32>) -> Result<(), String> {
        #[cfg(debug_assertions)]
        if std::env::var("HAJIMI_ALLOW_UNSIGNED_DEV").as_deref() == Ok("1") {
            return Ok(());
        }

        let exe_link = fs::read_link(format!("/proc/{peer_pid}/exe"))
            .map_err(|e| format!("failed to resolve /proc/{peer_pid}/exe: {e}"))?;
        verify_trusted_client_binary_path(&exe_link).map_err(|e| e.to_string())?;

        let exe_meta = fs::metadata(&exe_link)
            .map_err(|e| format!("failed to stat client binary {}: {e}", exe_link.display()))?;
        verify_unix_trusted_owner(&exe_meta, None).map_err(|e| e.to_string())?;
        if let Some(parent) = exe_link.parent() {
            let dir_meta = fs::metadata(parent)
                .map_err(|e| format!("failed to stat client parent dir {}: {e}", parent.display()))?;
            verify_unix_trusted_owner(&dir_meta, None).map_err(|e| e.to_string())?;
        }

        let Some(uid) = peer_uid else {
            return Err("missing SO_PEERCRED UID on Linux IPC socket".to_string());
        };
        if uid == 0 {
            return Ok(());
        }

        let Some(start_ticks) = read_proc_start_time(peer_pid) else {
            return Err(format!(
                "failed to read /proc/{peer_pid}/stat starttime; refusing PID-only Polkit check"
            ));
        };
        let proc_arg = format!("{peer_pid},{start_ticks},{uid}");
        let pkcheck_bin = if Path::new("/usr/bin/pkcheck").is_file() {
            "/usr/bin/pkcheck"
        } else {
            "pkcheck"
        };
        match Command::new(pkcheck_bin)
            .args([
                "--action-id",
                "org.yz9999.hajimi.manage-network",
                "--process",
                &proc_arg,
                "--allow-user-interaction",
            ])
            .status()
        {
            Ok(st) if st.success() => Ok(()),
            Ok(_) => Err("Polkit authorization denied for org.yz9999.hajimi.manage-network".to_string()),
            Err(e) => Err(format!("Polkit pkcheck unavailable ({e})")),
        }
    }

    fn activate_tun(
        &mut self,
        interface_name: &str,
        mtu: u16,
        ipv4_cidr: &str,
        dns_hijack_ip: &str,
        _strict_route: bool,
    ) -> Result<TunActivationResult, String> {
        let req_name = if interface_name.is_empty() { "hajimi0" } else { interface_name };
        #[cfg(target_os = "linux")]
        {
            let _ = self.deactivate_tun();
            let phys_v4 = Self::detect_physical_ipv4();
            let (fd, actual_if) = Self::open_linux_tun(req_name)?;
            self.journal.dirty = true;
            self.journal.mutated_interface = Some(actual_if.clone());
            self.journal.phys_bypass_ipv4 = phys_v4.map(|v| v.to_string());
            let _ = self.journal.save();

            let cidr = if ipv4_cidr.is_empty() { "198.18.0.1/15" } else { ipv4_cidr };
            let _ = Command::new("ip").args(["addr", "replace", cidr, "dev", &actual_if]).status();
            let _ = Command::new("ip")
                .args(["link", "set", "dev", &actual_if, "mtu", &mtu.to_string(), "up"])
                .status();

            // Preserve explicit LAN/subnet routes in `main` (prefixlen > 0) before TUN default route,
            // and use dedicated non-ephemeral source port range `28672-29695` (`0x7000..0x73ff`, below
            // Linux's `32768-60999` ephemeral range) + `fwmark 0x1a71` for both IPv4 & IPv6 so:
            //  1) Browser WebRTC / normal apps bound to `phys_v4` NO LONGER bypass TUN (`from <phys_v4>` leak closed!)
            //  2) Unprivileged (`SCM_RIGHTS`) IPv6 & IPv4 outbound proxy/DNS sockets bypass TUN cleanly without `CAP_NET_ADMIN`.
            let _ = Command::new("ip")
                .args(["rule", "add", "lookup", "main", "suppress_prefixlength", "0", "priority", "8988"])
                .status();
            let sport_v4_ok = Command::new("ip")
                .args(["rule", "add", "sport", "28672-29695", "lookup", "main", "priority", "8990"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !sport_v4_ok {
                if let Some(v4) = phys_v4 {
                    let src = format!("{v4}/32");
                    let _ = Command::new("ip")
                        .args(["rule", "add", "from", &src, "lookup", "main", "priority", "8990"])
                        .status();
                    self.phys_bypass_ipv4 = Some(v4);
                }
            }
            let _ = Command::new("ip")
                .args(["rule", "add", "fwmark", "0x1a71", "lookup", "main", "priority", "8995"])
                .status();
            let _ = Command::new("ip")
                .args(["route", "replace", "default", "dev", &actual_if, "table", "2026"])
                .status();
            let _ = Command::new("ip")
                .args(["rule", "add", "not", "fwmark", "0x1a71", "lookup", "2026", "priority", "9000"])
                .status();
            let _ = Command::new("ip").args(["-6", "addr", "replace", "fd00:1a71::1/126", "dev", &actual_if]).status();
            let _ = Command::new("ip").args(["-6", "route", "replace", "default", "dev", &actual_if, "table", "2026"]).status();
            let _ = Command::new("ip")
                .args(["-6", "rule", "add", "lookup", "main", "suppress_prefixlength", "0", "priority", "8988"])
                .status();
            let _ = Command::new("ip")
                .args(["-6", "rule", "add", "sport", "28672-29695", "lookup", "main", "priority", "8990"])
                .status();
            let _ = Command::new("ip").args(["-6", "rule", "add", "fwmark", "0x1a71", "lookup", "main", "priority", "8995"]).status();
            let _ = Command::new("ip").args(["-6", "rule", "add", "not", "fwmark", "0x1a71", "lookup", "2026", "priority", "9000"]).status();
            if dns_hijack_ip.contains(':') {
                let _ = Command::new("resolvectl").args(["dns", &actual_if, dns_hijack_ip]).status();
            } else {
                let _ = Command::new("resolvectl").args(["dns", &actual_if, dns_hijack_ip, "fd00:1a71::2"]).status();
            }
            let _ = Command::new("resolvectl").args(["domain", &actual_if, "~."]).status();

            self.tun_interface = Some(actual_if.clone());
            Ok(TunActivationResult {
                interface_name: actual_if,
                unix_scm_fd: Some(fd),
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (req_name, mtu, ipv4_cidr, dns_hijack_ip);
            Err("Linux /dev/net/tun is only supported on Linux hosts".to_string())
        }
    }

    fn deactivate_tun(&mut self) -> Result<(), String> {
        // D8: match explicit Hajimi `fwmark 0x1a71` / `lookup 2026` / `from <phys_v4>/32` selectors
        // instead of deleting arbitrary rules owned by other networking tools at priority 8990/8995/9000.
        delete_matching_ip_rules(&["rule", "del", "not", "fwmark", "0x1a71", "lookup", "2026", "priority", "9000"]);
        delete_matching_ip_rules(&["rule", "del", "fwmark", "0x1a71", "lookup", "main", "priority", "8995"]);
        delete_matching_ip_rules(&["rule", "del", "sport", "28672-29695", "lookup", "main", "priority", "8990"]);
        delete_matching_ip_rules(&["rule", "del", "lookup", "main", "suppress_prefixlength", "0", "priority", "8988"]);
        let bypass_v4 = self.phys_bypass_ipv4.take().or_else(|| {
            self.journal
                .phys_bypass_ipv4
                .take()
                .and_then(|s| s.parse::<Ipv4Addr>().ok())
        });
        if let Some(v4) = bypass_v4 {
            let src = format!("{v4}/32");
            delete_matching_ip_rules(&["rule", "del", "from", &src, "lookup", "main", "priority", "8990"]);
        }
        let _ = Command::new("ip").args(["route", "flush", "table", "2026"]).status();

        delete_matching_ip_rules(&["-6", "rule", "del", "not", "fwmark", "0x1a71", "lookup", "2026", "priority", "9000"]);
        delete_matching_ip_rules(&["-6", "rule", "del", "fwmark", "0x1a71", "lookup", "main", "priority", "8995"]);
        delete_matching_ip_rules(&["-6", "rule", "del", "sport", "28672-29695", "lookup", "main", "priority", "8990"]);
        delete_matching_ip_rules(&["-6", "rule", "del", "lookup", "main", "suppress_prefixlength", "0", "priority", "8988"]);
        let _ = Command::new("ip").args(["-6", "route", "flush", "table", "2026"]).status();

        if let Some(ifname) = self
            .tun_interface
            .take()
            .or_else(|| self.journal.mutated_interface.take())
        {
            if !ifname.is_empty() && validate_interface_name(&ifname).is_ok() {
                let _ = Command::new("ip").args(["link", "del", "dev", &ifname]).status();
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
            platform: "linux".to_string(),
            privilege_mechanism: self.privilege_mechanism().to_string(),
            system_proxy_enabled: false,
            tun_active: self.tun_interface.is_some(),
            tun_interface: self.tun_interface.clone(),
            autostart_enabled: false,
            peer_verified: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_starttime_with_spaces_and_parens_in_comm() {
        let sample = "4242 (Hajimi (Desktop) v2) S 1 4242 4242 0 -1 4194304 120 0 1 0 15 4 0 0 20 0 5 0 987654321 1048576 256";
        assert_eq!(parse_proc_stat_starttime(sample), Some(987654321));
        assert_eq!(parse_proc_stat_starttime("malformed"), None);
    }
}
