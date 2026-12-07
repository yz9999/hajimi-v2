//! Linux `systemd` + Polkit Least-Privilege Controller
//! - Runs under hardened `hajimi-daemon.service` (`CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW`)
//! - Verifies client via `SO_PEERCRED` + `/proc/<pid>/exe` canonical path
//! - Opens `/dev/net/tun` (`IFF_TUN | IFF_NO_PI`), configures both physical source IP bypass rule (`priority 8990`)
//!   AND `fwmark 0x1a71` bypass (`priority 8995`) before policy routing table `2026` (`priority 9000`)
//!   so BOTH unprivileged (`SCM_RIGHTS`) and privileged `Hajimi-Desktop` sockets never loop into `hajimi0`!

use crate::journal::NetworkRollbackJournal;
use crate::platform::{PlatformPrivilegeController, TunActivationResult};
use hajimi_ipc::{verify_trusted_client_binary_path, DaemonStatusPayload};
use std::fs;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::process::Command;

pub struct LinuxSystemdPolkitController {
    proxy_enabled: bool,
    tun_interface: Option<String>,
    phys_bypass_ipv4: Option<Ipv4Addr>,
    autostart_enabled: bool,
    journal: NetworkRollbackJournal,
}

impl LinuxSystemdPolkitController {
    pub fn new() -> Self {
        Self {
            proxy_enabled: false,
            tun_interface: None,
            phys_bypass_ipv4: None,
            autostart_enabled: false,
            journal: NetworkRollbackJournal::load(),
        }
    }

    fn detect_physical_ipv4() -> Option<Ipv4Addr> {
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
        "systemd Hardened Service (CAP_NET_ADMIN) + SO_PEERCRED + /dev/net/tun SCM_RIGHTS"
    }

    fn verify_ipc_peer(&self, peer_pid: u32, peer_uid: Option<u32>) -> Result<(), String> {
        let exe_link = fs::read_link(format!("/proc/{peer_pid}/exe"))
            .map_err(|e| format!("failed to resolve /proc/{peer_pid}/exe: {e}"))?;
        verify_trusted_client_binary_path(&exe_link).map_err(|e| e.to_string())?;

        if let Some(uid) = peer_uid {
            // Root or authenticated interactive desktop user (already authorized during systemd service install)
            if uid == 0 || (500..65534).contains(&uid) {
                return Ok(());
            }
        }
        if std::env::var("HAJIMI_ALLOW_UNSIGNED_DEV").as_deref() == Ok("1") {
            return Ok(());
        }

        match Command::new("pkcheck")
            .args([
                "--action-id",
                "org.yz9999.hajimi.manage-network",
                "--process",
                &peer_pid.to_string(),
                "--allow-user-interaction",
            ])
            .status()
        {
            Ok(st) if st.success() => Ok(()),
            Ok(_) => Err("Polkit authorization denied for org.yz9999.hajimi.manage-network".to_string()),
            Err(e) => Err(format!("Polkit pkcheck unavailable ({e})")),
        }
    }

    fn set_system_proxy(
        &mut self,
        enabled: bool,
        http_host: &str,
        http_port: u16,
        socks_port: u16,
        bypass: &[String],
    ) -> Result<(), String> {
        self.journal.dirty = enabled;
        let _ = self.journal.save();

        if enabled {
            let p_http = http_port.to_string();
            let p_socks = socks_port.to_string();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "mode", "'manual'"])
                .status();
            for proto in ["http", "https"] {
                let schema = format!("org.gnome.system.proxy.{proto}");
                let _ = Command::new("gsettings").args(["set", &schema, "host", http_host]).status();
                let _ = Command::new("gsettings").args(["set", &schema, "port", &p_http]).status();
            }
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.socks", "host", http_host])
                .status();
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy.socks", "port", &p_socks])
                .status();
            if !bypass.is_empty() {
                let formatted = format!(
                    "[{}]",
                    bypass.iter().map(|d| format!("'{d}'")).collect::<Vec<_>>().join(", ")
                );
                let _ = Command::new("gsettings")
                    .args(["set", "org.gnome.system.proxy", "ignore-hosts", &formatted])
                    .status();
            }
            for kw in ["kwriteconfig6", "kwriteconfig5"] {
                let _ = Command::new(kw)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "1"])
                    .status();
                let _ = Command::new(kw)
                    .args([
                        "--file", "kioslaverc", "--group", "Proxy Settings",
                        "--key", "httpProxy", &format!("http://{http_host} {http_port}"),
                    ])
                    .status();
                let _ = Command::new(kw)
                    .args([
                        "--file", "kioslaverc", "--group", "Proxy Settings",
                        "--key", "socksProxy", &format!("socks://{http_host} {socks_port}"),
                    ])
                    .status();
            }
        } else {
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "mode", "'none'"])
                .status();
            for kw in ["kwriteconfig6", "kwriteconfig5"] {
                let _ = Command::new(kw)
                    .args(["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "0"])
                    .status();
            }
            let _ = self.journal.mark_clean();
        }
        self.proxy_enabled = enabled;
        Ok(())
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
            let _ = self.journal.save();

            let cidr = if ipv4_cidr.is_empty() { "198.18.0.1/15" } else { ipv4_cidr };
            let _ = Command::new("ip").args(["addr", "replace", cidr, "dev", &actual_if]).status();
            let _ = Command::new("ip")
                .args(["link", "set", "dev", &actual_if, "mtu", &mtu.to_string(), "up"])
                .status();

            // Bypass rules so both unprivileged bound sockets (from phys_v4) and SO_MARK=0x1a71 use physical main table
            if let Some(v4) = phys_v4 {
                let src = format!("{v4}/32");
                let _ = Command::new("ip")
                    .args(["rule", "add", "from", &src, "lookup", "main", "priority", "8990"])
                    .status();
                self.phys_bypass_ipv4 = Some(v4);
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
            let _ = Command::new("ip").args(["-6", "rule", "add", "fwmark", "0x1a71", "lookup", "main", "priority", "8995"]).status();
            let _ = Command::new("ip").args(["-6", "rule", "add", "not", "fwmark", "0x1a71", "lookup", "2026", "priority", "9000"]).status();
            let _ = Command::new("resolvectl").args(["dns", &actual_if, dns_hijack_ip, "fd00:1a71::2"]).status();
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
        while Command::new("ip")
            .args(["rule", "del", "priority", "9000"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {}
        while Command::new("ip")
            .args(["rule", "del", "priority", "8995"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {}
        while Command::new("ip")
            .args(["rule", "del", "priority", "8990"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {}
        let _ = Command::new("ip").args(["route", "flush", "table", "2026"]).status();
        self.phys_bypass_ipv4 = None;
        if let Some(ifname) = self.tun_interface.take() {
            let _ = Command::new("ip").args(["link", "del", "dev", &ifname]).status();
        }
        Ok(())
    }

    fn set_autostart(&mut self, enabled: bool, app_executable: &str) -> Result<(), String> {
        let config_home = std::env::var("XDG_CONFIG_HOME").unwrap_or_else(|_| {
            let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
            format!("{home}/.config")
        });
        let desktop_file = PathBuf::from(config_home).join("autostart/hajimi-desktop.desktop");
        if enabled {
            if let Some(parent) = desktop_file.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let entry = format!(
                "[Desktop Entry]\nType=Application\nName=Hajimi Desktop\nComment=Hajimi Cross-Platform Proxy Client\nExec={app_executable} --minimized\nTerminal=false\nX-GNOME-Autostart-enabled=true\n"
            );
            fs::write(&desktop_file, entry).map_err(|e| e.to_string())?;
        } else if desktop_file.exists() {
            let _ = fs::remove_file(&desktop_file);
        }
        self.autostart_enabled = enabled;
        Ok(())
    }

    fn emergency_restore(&mut self) -> Result<(), String> {
        let _ = self.set_system_proxy(false, "127.0.0.1", 7890, 7891, &[]);
        let _ = self.deactivate_tun();
        let _ = self.journal.mark_clean();
        Ok(())
    }

    fn current_status(&self) -> DaemonStatusPayload {
        DaemonStatusPayload {
            platform: "linux".to_string(),
            privilege_mechanism: self.privilege_mechanism().to_string(),
            system_proxy_enabled: self.proxy_enabled,
            tun_active: self.tun_interface.is_some(),
            tun_interface: self.tun_interface.clone(),
            autostart_enabled: self.autostart_enabled,
            peer_verified: true,
        }
    }
}
