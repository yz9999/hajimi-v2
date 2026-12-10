//! Production macOS Privileged Helper (`launchd` / `SMAppService.daemon`)
//! - Direct `libproc` `proc_pidpath` peer binary resolution + allowlist path & permission verification
//! - Console owner / root UID verification + `/usr/bin/codesign --verify --strict` signature check
//! - Kernel `utun` (`PF_SYSTEM` / `SYSPROTO_CONTROL` / `com.apple.net.utun_control`) creation + `SCM_RIGHTS` FD handoff
//! - Complete 9-CIDR IPv4 split routes (`1/8 .. 128/1` + `198.18.0.0/15`) preserving physical default gateway for `IP_BOUND_IF`

use crate::journal::NetworkRollbackJournal;
use crate::platform::{PlatformPrivilegeController, TunActivationResult};
use crate::validate::validate_interface_name;
use hajimi_ipc::DaemonStatusPayload;
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;

const MACOS_SPLIT_ROUTES: &[&str] = &[
    "1.0.0.0/8",
    "2.0.0.0/7",
    "4.0.0.0/6",
    "8.0.0.0/5",
    "16.0.0.0/4",
    "32.0.0.0/3",
    "64.0.0.0/2",
    "128.0.0.0/1",
    "198.18.0.0/15",
];

fn cidr_to_addr_and_netmask(ipv4_cidr: &str) -> (String, String) {
    if let Some((addr_s, prefix_s)) = ipv4_cidr.split_once('/') {
        if let (Ok(addr), Ok(prefix)) = (addr_s.parse::<Ipv4Addr>(), prefix_s.parse::<u8>()) {
            if (1..=32).contains(&prefix) {
                let mask = Ipv4Addr::from(!0u32 << (32 - prefix));
                return (addr.to_string(), mask.to_string());
            }
        }
    }
    ("198.18.0.1".to_string(), "255.254.0.0".to_string())
}

#[cfg(target_os = "macos")]
mod darwin_security_ffi {
    use hajimi_ipc::macos_app_bundle_root;
    use std::ffi::c_void;
    use std::fs;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    #[link(name = "System", kind = "dylib")]
    extern "C" {
        fn proc_pidpath(pid: i32, buffer: *mut c_void, buffersize: u32) -> i32;
    }

    pub fn resolve_darwin_pid_path(pid: u32) -> Result<PathBuf, String> {
        let mut buf = [0u8; 4096];
        let n = unsafe { proc_pidpath(pid as i32, buf.as_mut_ptr() as *mut c_void, buf.len() as u32) };
        if n <= 0 {
            return Err(format!("proc_pidpath(pid={pid}) failed"));
        }
        Ok(PathBuf::from(String::from_utf8_lossy(&buf[..n as usize]).into_owned()))
    }

    pub fn verify_darwin_console_owner_or_root(peer_uid: Option<u32>) -> Result<(), String> {
        let Some(uid) = peer_uid else {
            return Err("missing peer UID on macOS IPC socket".to_string());
        };
        if uid == 0 {
            return Ok(());
        }
        if let Ok(meta) = fs::metadata("/dev/console") {
            if meta.uid() == uid {
                return Ok(());
            }
        }
        Err(format!(
            "unauthorized macOS peer UID {uid} (must be root or active /dev/console owner)"
        ))
    }

    pub fn verify_darwin_binary_and_codesign(exe_path: &Path) -> Result<(), String> {
        let exe_meta = fs::symlink_metadata(exe_path)
            .map_err(|e| format!("failed to stat client binary {}: {e}", exe_path.display()))?;
        if exe_meta.file_type().is_symlink() {
            return Err(format!("refusing symlink client binary {}", exe_path.display()));
        }
        if (exe_meta.mode() & 0o022) != 0 {
            return Err(format!(
                "client binary {} is group- or world-writable (mode {:o})",
                exe_path.display(),
                exe_meta.mode() & 0o7777
            ));
        }
        if exe_path.starts_with("/Library/PrivilegedHelperTools") && exe_meta.uid() != 0 {
            return Err(format!(
                "privileged helper {} owned by uid {}, expected root",
                exe_path.display(),
                exe_meta.uid()
            ));
        }
        if let Some(parent) = exe_path.parent() {
            let pmeta = fs::symlink_metadata(parent)
                .map_err(|e| format!("failed to stat client parent dir {}: {e}", parent.display()))?;
            if pmeta.file_type().is_symlink() || (pmeta.mode() & 0o002) != 0 {
                return Err(format!(
                    "client parent directory {} is a symlink or world-writable",
                    parent.display()
                ));
            }
        }

        let exe_str = exe_path
            .to_str()
            .ok_or_else(|| "non-UTF-8 macOS client executable path".to_string())?;
        let sign_target = macos_app_bundle_root(exe_str).unwrap_or(exe_str);
        if sign_target != exe_str {
            let bmeta = fs::symlink_metadata(sign_target)
                .map_err(|e| format!("failed to stat app bundle {sign_target}: {e}"))?;
            if bmeta.file_type().is_symlink() || (bmeta.mode() & 0o002) != 0 {
                return Err(format!("app bundle {sign_target} is a symlink or world-writable"));
            }
        }

        let out = Command::new("/usr/bin/codesign")
            .args(["--verify", "--strict", sign_target])
            .output()
            .map_err(|e| format!("failed to invoke /usr/bin/codesign: {e}"))?;
        if !out.status.success() {
            let detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!(
                "codesign verification failed for '{sign_target}': {detail}"
            ));
        }

        // Verify signed Mach-O / bundle Identifier (and optional Apple Developer Team ID)
        // so renamed third-party signed apps (e.g. Electron/VSCode) cannot impersonate Hajimi.
        let info_out = Command::new("/usr/bin/codesign")
            .args(["-dv", "--verbose=2", sign_target])
            .output()
            .map_err(|e| format!("failed to query codesign metadata: {e}"))?;
        let meta_stderr = String::from_utf8_lossy(&info_out.stderr);
        let signed_id = meta_stderr
            .lines()
            .find_map(|l| l.strip_prefix("Identifier="))
            .map(str::trim)
            .unwrap_or("");
        let id_low = signed_id.to_ascii_lowercase();
        if !id_low.starts_with("com.yz9999.hajimi") && !id_low.starts_with("hajimi") {
            return Err(format!(
                "codesign Identifier mismatch for '{sign_target}': got '{signed_id}', expected 'com.yz9999.hajimi*'"
            ));
        }
        if let Some(expected_team) = option_env!("HAJIMI_APPLE_TEAM_ID") {
            let expected_team = expected_team.trim();
            if !expected_team.is_empty() {
                let actual_team = meta_stderr
                    .lines()
                    .find_map(|l| l.strip_prefix("TeamIdentifier="))
                    .map(str::trim)
                    .unwrap_or("");
                if actual_team != expected_team {
                    return Err(format!(
                        "codesign TeamIdentifier mismatch for '{sign_target}': got '{actual_team}', expected '{expected_team}'"
                    ));
                }
            }
        }
        Ok(())
    }
}

pub struct MacOsLaunchdHelper {
    tun_interface: Option<String>,
    journal: NetworkRollbackJournal,
}

impl MacOsLaunchdHelper {
    pub fn new() -> Self {
        Self {
            tun_interface: None,
            journal: NetworkRollbackJournal::load(),
        }
    }

    fn list_active_network_services() -> Vec<String> {
        let Ok(out) = Command::new("/usr/sbin/networksetup")
            .arg("-listallnetworkservices")
            .output()
        else {
            return vec!["Wi-Fi".to_string()];
        };
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .skip(1)
            .filter(|l| !l.trim().is_empty() && !l.starts_with('*'))
            .map(|l| l.trim().to_string())
            .collect()
    }

    #[cfg(target_os = "macos")]
    fn snapshot_service_dns_entry(svc: &str) -> String {
        let Ok(out) = Command::new("/usr/sbin/networksetup")
            .args(["-getdnsservers", svc])
            .output()
        else {
            return format!("{svc}\tEmpty");
        };
        let ips: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter_map(|line| line.parse::<IpAddr>().ok())
            .filter(|ip| match ip {
                IpAddr::V4(v4) => {
                    let o = v4.octets();
                    !(o[0] == 198 && (o[1] & 0xFE) == 18)
                }
                IpAddr::V6(v6) => {
                    let s = v6.segments();
                    !(s[0] == 0xfd00 && s[1] == 0x1a71 && s[2] == 0 && s[3] == 0)
                }
            })
            .map(|ip| ip.to_string())
            .collect();
        if ips.is_empty() {
            format!("{svc}\tEmpty")
        } else {
            format!("{svc}\t{}", ips.join(","))
        }
    }

    #[cfg(target_os = "macos")]
    fn open_kernel_utun() -> Result<(i32, String), String> {
        use std::ffi::c_void;
        unsafe {
            const PF_SYSTEM: i32 = 32;
            const SYSPROTO_CONTROL: i32 = 2;
            const AF_SYS_CONTROL: u16 = 2;
            const UTUN_OPT_IFNAME: i32 = 2;
            const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03;

            #[repr(C)]
            struct CtlInfo {
                ctl_id: u32,
                ctl_name: [u8; 96],
            }

            #[repr(C)]
            struct SockaddrCtl {
                sc_len: u8,
                sc_family: u8,
                ss_sysaddr: u16,
                sc_id: u32,
                sc_unit: u32,
                sc_reserved: [u32; 5],
            }

            let fd = libc::socket(PF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL);
            if fd < 0 {
                return Err(format!("socket(PF_SYSTEM) failed: {}", std::io::Error::last_os_error()));
            }
            let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);

            let mut info = CtlInfo {
                ctl_id: 0,
                ctl_name: [0u8; 96],
            };
            let name = b"com.apple.net.utun_control";
            info.ctl_name[..name.len()].copy_from_slice(name);

            if libc::ioctl(fd, CTLIOCGINFO, &mut info as *mut CtlInfo) < 0 {
                let err = std::io::Error::last_os_error();
                libc::close(fd);
                return Err(format!("ioctl(CTLIOCGINFO) failed: {err}"));
            }

            let addr = SockaddrCtl {
                sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
                sc_family: 32u8,
                ss_sysaddr: AF_SYS_CONTROL,
                sc_id: info.ctl_id,
                sc_unit: 0,
                sc_reserved: [0; 5],
            };

            if libc::connect(
                fd,
                &addr as *const SockaddrCtl as *const libc::sockaddr,
                std::mem::size_of::<SockaddrCtl>() as u32,
            ) < 0
            {
                let err = std::io::Error::last_os_error();
                libc::close(fd);
                return Err(format!("connect(utun_control) failed: {err}"));
            }

            let mut ifname_buf = [0u8; 32];
            let mut ifname_len: libc::socklen_t = ifname_buf.len() as u32;
            if libc::getsockopt(
                fd,
                SYSPROTO_CONTROL,
                UTUN_OPT_IFNAME,
                ifname_buf.as_mut_ptr() as *mut c_void,
                &mut ifname_len,
            ) < 0
            {
                libc::close(fd);
                return Err("getsockopt(UTUN_OPT_IFNAME) failed".to_string());
            }
            let nul_pos = ifname_buf.iter().position(|&b| b == 0).unwrap_or(ifname_len as usize);
            let ifname = String::from_utf8_lossy(&ifname_buf[..nul_pos]).into_owned();
            Ok((fd, ifname))
        }
    }
}

impl PlatformPrivilegeController for MacOsLaunchdHelper {
    fn platform_name(&self) -> &'static str {
        "macOS"
    }

    fn privilege_mechanism(&self) -> &'static str {
        "launchd Privileged Helper (LOCAL_PEERPID + Console Owner + codesign + utun SCM_RIGHTS)"
    }

    fn verify_ipc_peer(&self, peer_pid: u32, peer_uid: Option<u32>) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            #[cfg(debug_assertions)]
            if std::env::var("HAJIMI_ALLOW_UNSIGNED_DEV").as_deref() == Ok("1") {
                return Ok(());
            }

            let exe_path = darwin_security_ffi::resolve_darwin_pid_path(peer_pid)?;
            hajimi_ipc::verify_trusted_client_binary_path(&exe_path).map_err(|e| e.to_string())?;
            darwin_security_ffi::verify_darwin_console_owner_or_root(peer_uid)?;
            darwin_security_ffi::verify_darwin_binary_and_codesign(&exe_path)?;
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (peer_pid, peer_uid);
            Err("macOS peer check is only supported on Darwin".to_string())
        }
    }

    fn activate_tun(
        &mut self,
        _interface_name: &str,
        mtu: u16,
        ipv4_cidr: &str,
        dns_hijack_ip: &str,
        _strict_route: bool,
    ) -> Result<TunActivationResult, String> {
        #[cfg(target_os = "macos")]
        {
            if self.tun_interface.is_some() || self.journal.dirty {
                let _ = self.deactivate_tun();
            }
            let services = Self::list_active_network_services();
            let dns_snapshot: Vec<String> = services
                .iter()
                .map(|svc| Self::snapshot_service_dns_entry(svc))
                .collect();

            let (fd, utun_name) = Self::open_kernel_utun()?;
            self.journal.dirty = true;
            self.journal.mutated_interface = Some(utun_name.clone());
            self.journal.previous_dns_servers = dns_snapshot;
            let _ = self.journal.save();

            let (tun_addr, tun_mask) = cidr_to_addr_and_netmask(ipv4_cidr);
            let _ = Command::new("/sbin/ifconfig")
                .args([
                    &utun_name,
                    "inet",
                    &tun_addr,
                    &tun_addr,
                    "netmask",
                    &tun_mask,
                    "mtu",
                    &mtu.to_string(),
                    "up",
                ])
                .status();
            let _ = Command::new("/sbin/ifconfig")
                .args([&utun_name, "inet6", "fd00:1a71::1", "prefixlen", "126", "up"])
                .status();
            for &net in MACOS_SPLIT_ROUTES {
                let _ = Command::new("/sbin/route")
                    .args(["-n", "add", "-net", net, "-interface", &utun_name])
                    .status();
            }
            for net6 in ["::/1", "8000::/1"] {
                let _ = Command::new("/sbin/route")
                    .args(["-n", "add", "-inet6", net6, "-interface", &utun_name])
                    .status();
            }
            for svc in services {
                if dns_hijack_ip.contains(':') {
                    let _ = Command::new("/usr/sbin/networksetup")
                        .args(["-setdnsservers", &svc, dns_hijack_ip])
                        .status();
                } else {
                    let _ = Command::new("/usr/sbin/networksetup")
                        .args(["-setdnsservers", &svc, dns_hijack_ip, "fd00:1a71::2"])
                        .status();
                }
            }
            self.tun_interface = Some(utun_name.clone());
            Ok(TunActivationResult {
                interface_name: utun_name,
                unix_scm_fd: Some(fd),
            })
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (mtu, ipv4_cidr, dns_hijack_ip);
            Err("macOS utun is only supported on Darwin hosts".to_string())
        }
    }

    fn deactivate_tun(&mut self) -> Result<(), String> {
        if let Some(utun_name) = self
            .tun_interface
            .take()
            .or_else(|| self.journal.mutated_interface.take())
        {
            if !utun_name.is_empty() && validate_interface_name(&utun_name).is_ok() {
                for &net in MACOS_SPLIT_ROUTES {
                    let _ = Command::new("/sbin/route")
                        .args(["-n", "delete", "-net", net, "-interface", &utun_name])
                        .status();
                }
                for net6 in ["::/1", "8000::/1"] {
                    let _ = Command::new("/sbin/route")
                        .args(["-n", "delete", "-inet6", net6, "-interface", &utun_name])
                        .status();
                }
            }
        }
        if !self.journal.previous_dns_servers.is_empty() {
            let saved = std::mem::take(&mut self.journal.previous_dns_servers);
            for entry in saved {
                if let Some((svc, csv)) = entry.split_once('\t') {
                    let valid_ips: Vec<&str> = csv
                        .split(',')
                        .filter(|s| *s != "Empty" && s.parse::<IpAddr>().is_ok())
                        .collect();
                    if valid_ips.is_empty() {
                        let _ = Command::new("/usr/sbin/networksetup")
                            .args(["-setdnsservers", svc, "Empty"])
                            .status();
                    } else {
                        let mut cmd = Command::new("/usr/sbin/networksetup");
                        cmd.args(["-setdnsservers", svc]);
                        cmd.args(&valid_ips);
                        let _ = cmd.status();
                    }
                }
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
            platform: "macos".to_string(),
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
    fn converts_cidr_to_addr_and_netmask() {
        assert_eq!(
            cidr_to_addr_and_netmask("198.18.0.1/15"),
            ("198.18.0.1".to_string(), "255.254.0.0".to_string())
        );
        assert_eq!(
            cidr_to_addr_and_netmask("198.18.0.1/24"),
            ("198.18.0.1".to_string(), "255.255.255.0".to_string())
        );
    }
}
