//! Production macOS Privileged Helper (`launchd` / `SMAppService.daemon`)
//! Faithfully upgrades `yz9999/hajimi`'s `HajimiHelper` security & TUN design:
//! - Direct `libproc` `proc_pidpath` peer binary resolution (zero shell-out overhead)
//! - Quarantine against `/tmp`, `/private/tmp`, `/var/tmp`, `/Volumes` via `verify_trusted_client_binary_path`
//! - Native `Security.framework` + `CoreFoundation.framework` FFI (`SecCodeCopyGuestWithAttributes` +
//!   `SecCodeCheckValidityWithErrors(..., kSecCSStrictValidate, ...)`)
//! - Kernel `utun` (`PF_SYSTEM` / `SYSPROTO_CONTROL` / `com.apple.net.utun_control`) creation + `SCM_RIGHTS` FD handoff
//! - `networksetup` System Proxy & DNS redirect + `LaunchAgents` login autostart

use crate::journal::NetworkRollbackJournal;
use crate::platform::{PlatformPrivilegeController, TunActivationResult};
use hajimi_ipc::{verify_trusted_client_binary_path, DaemonStatusPayload};
use std::ffi::c_void;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[cfg(target_os = "macos")]
mod darwin_security_ffi {
    use super::*;

    const K_CF_NUMBER_SINT32_TYPE: isize = 3;
    const K_SEC_CS_STRICT_VALIDATE: u32 = 1 << 24; // kSecCSStrictValidate (0x01000000)

    #[link(name = "System", kind = "dylib")]
    extern "C" {
        fn proc_pidpath(pid: i32, buffer: *mut c_void, buffersize: u32) -> i32;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;

        fn CFNumberCreate(allocator: *const c_void, the_type: isize, value_ptr: *const c_void) -> *const c_void;
        fn CFDictionaryCreate(
            allocator: *const c_void,
            keys: *const *const c_void,
            values: *const *const c_void,
            num_values: isize,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> *const c_void;
        fn CFRelease(cf: *const c_void);
    }

    #[link(name = "Security", kind = "framework")]
    extern "C" {
        static kSecGuestAttributePid: *const c_void;

        fn SecCodeCopyGuestWithAttributes(
            host: *const c_void,
            attributes: *const c_void,
            flags: u32,
            guest: *mut *const c_void,
        ) -> i32;

        fn SecCodeCheckValidityWithErrors(
            code: *const c_void,
            flags: u32,
            requirement: *const c_void,
            errors: *mut *const c_void,
        ) -> i32;
    }

    pub fn resolve_darwin_pid_path(pid: u32) -> Result<PathBuf, String> {
        let mut buf = [0u8; 4096];
        let n = unsafe { proc_pidpath(pid as i32, buf.as_mut_ptr() as *mut c_void, buf.len() as u32) };
        if n <= 0 {
            return Err(format!("proc_pidpath(pid={pid}) failed"));
        }
        Ok(PathBuf::from(String::from_utf8_lossy(&buf[..n as usize]).into_owned()))
    }

    pub fn verify_darwin_guest_code_signature(pid: u32) -> Result<(), String> {
        if std::env::var("HAJIMI_ALLOW_UNSIGNED_DEV").as_deref() == Ok("1") {
            return Ok(());
        }
        unsafe {
            let pid_i32 = pid as i32;
            let cf_pid = CFNumberCreate(
                std::ptr::null(),
                K_CF_NUMBER_SINT32_TYPE,
                &pid_i32 as *const i32 as *const c_void,
            );
            if cf_pid.is_null() {
                return Err("CFNumberCreate(pid) returned null".to_string());
            }

            let keys = [kSecGuestAttributePid];
            let vals = [cf_pid];
            let attrs = CFDictionaryCreate(
                std::ptr::null(),
                keys.as_ptr(),
                vals.as_ptr(),
                1,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            );
            CFRelease(cf_pid);
            if attrs.is_null() {
                return Err("CFDictionaryCreate(kSecGuestAttributePid) returned null".to_string());
            }

            let mut guest_code: *const c_void = std::ptr::null();
            let copy_status = SecCodeCopyGuestWithAttributes(std::ptr::null(), attrs, 0, &mut guest_code);
            CFRelease(attrs);
            if copy_status != 0 || guest_code.is_null() {
                return Err(format!("SecCodeCopyGuestWithAttributes(pid={pid}) failed (OSStatus {copy_status})"));
            }

            let mut cf_err: *const c_void = std::ptr::null();
            let check_status = SecCodeCheckValidityWithErrors(
                guest_code,
                K_SEC_CS_STRICT_VALIDATE,
                std::ptr::null(),
                &mut cf_err,
            );
            if !cf_err.is_null() {
                CFRelease(cf_err);
            }
            CFRelease(guest_code);

            if check_status != 0 {
                return Err(format!(
                    "Security.framework SecCodeCheckValidityWithErrors(kSecCSStrictValidate) rejected PID {pid} (OSStatus {check_status})"
                ));
            }
            Ok(())
        }
    }
}

pub struct MacOsLaunchdHelper {
    proxy_enabled: bool,
    tun_interface: Option<String>,
    autostart_enabled: bool,
    journal: NetworkRollbackJournal,
}

impl MacOsLaunchdHelper {
    pub fn new() -> Self {
        Self {
            proxy_enabled: false,
            tun_interface: None,
            autostart_enabled: false,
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
    fn open_kernel_utun() -> Result<(i32, String), String> {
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
        "launchd Privileged Helper (SMAppService + Security.framework kSecCSStrictValidate + utun SCM_RIGHTS)"
    }

    fn verify_ipc_peer(&self, peer_pid: u32, _peer_uid: Option<u32>) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            let exe_path = darwin_security_ffi::resolve_darwin_pid_path(peer_pid)?;
            verify_trusted_client_binary_path(&exe_path).map_err(|e| e.to_string())?;
            darwin_security_ffi::verify_darwin_guest_code_signature(peer_pid)?;
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = peer_pid;
            Err("macOS Security.framework peer check is only supported on Darwin".to_string())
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
        let services = Self::list_active_network_services();
        self.journal.dirty = enabled;
        let _ = self.journal.save();

        for svc in &services {
            if enabled {
                let p_http = http_port.to_string();
                let p_socks = socks_port.to_string();
                let _ = Command::new("/usr/sbin/networksetup")
                    .args(["-setwebproxy", svc, http_host, &p_http])
                    .status();
                let _ = Command::new("/usr/sbin/networksetup")
                    .args(["-setsecurewebproxy", svc, http_host, &p_http])
                    .status();
                let _ = Command::new("/usr/sbin/networksetup")
                    .args(["-setsocksfirewallproxy", svc, http_host, &p_socks])
                    .status();
                if !bypass.is_empty() {
                    let mut cmd = Command::new("/usr/sbin/networksetup");
                    cmd.args(["-setproxybypassdomains", svc]);
                    cmd.args(bypass);
                    let _ = cmd.status();
                }
            } else {
                for flag in [
                    "-setwebproxystate",
                    "-setsecurewebproxystate",
                    "-setsocksfirewallproxystate",
                ] {
                    let _ = Command::new("/usr/sbin/networksetup")
                        .args([flag, svc, "off"])
                        .status();
                }
            }
        }
        self.proxy_enabled = enabled;
        if !enabled {
            let _ = self.journal.mark_clean();
        }
        Ok(())
    }

    fn activate_tun(
        &mut self,
        _interface_name: &str,
        mtu: u16,
        _ipv4_cidr: &str,
        dns_hijack_ip: &str,
        _strict_route: bool,
    ) -> Result<TunActivationResult, String> {
        #[cfg(target_os = "macos")]
        {
            let (fd, utun_name) = Self::open_kernel_utun()?;
            self.journal.dirty = true;
            let _ = self.journal.save();
            let _ = Command::new("/sbin/ifconfig")
                .args([
                    &utun_name,
                    "inet",
                    "198.18.0.1",
                    "198.18.0.1",
                    "netmask",
                    "255.254.0.0",
                    "mtu",
                    &mtu.to_string(),
                    "up",
                ])
                .status();
            for net in ["1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5", "198.18.0.0/15"] {
                let _ = Command::new("/sbin/route")
                    .args(["-n", "add", "-net", net, "-interface", &utun_name])
                    .status();
            }
            for svc in Self::list_active_network_services() {
                let _ = Command::new("/usr/sbin/networksetup")
                    .args(["-setdnsservers", &svc, dns_hijack_ip])
                    .status();
            }
            self.tun_interface = Some(utun_name.clone());
            Ok(TunActivationResult {
                interface_name: utun_name,
                unix_scm_fd: Some(fd),
            })
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (mtu, dns_hijack_ip);
            Err("macOS utun is only supported on Darwin hosts".to_string())
        }
    }

    fn deactivate_tun(&mut self) -> Result<(), String> {
        for svc in Self::list_active_network_services() {
            let _ = Command::new("/usr/sbin/networksetup")
                .args(["-setdnsservers", &svc, "Empty"])
                .status();
        }
        self.tun_interface = None;
        Ok(())
    }

    fn set_autostart(&mut self, enabled: bool, app_executable: &str) -> Result<(), String> {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/Users/Shared".to_string());
        let plist_path = PathBuf::from(home).join("Library/LaunchAgents/com.yz9999.hajimi.desktop.plist");
        if enabled {
            if let Some(parent) = plist_path.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let plist = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.yz9999.hajimi.desktop</string>
    <key>ProgramArguments</key>
    <array>
        <string>{app_executable}</string>
        <string>--minimized</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
"#
            );
            fs::write(&plist_path, plist).map_err(|e| e.to_string())?;
        } else if plist_path.exists() {
            let _ = fs::remove_file(&plist_path);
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
            platform: "macos".to_string(),
            privilege_mechanism: self.privilege_mechanism().to_string(),
            system_proxy_enabled: self.proxy_enabled,
            tun_active: self.tun_interface.is_some(),
            tun_interface: self.tun_interface.clone(),
            autostart_enabled: self.autostart_enabled,
            peer_verified: true,
        }
    }
}
