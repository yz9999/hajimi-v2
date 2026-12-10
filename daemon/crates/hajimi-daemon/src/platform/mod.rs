use crate::validate::validate_activate_tun;
use hajimi_ipc::{DaemonRequest, DaemonResponse, DaemonStatusPayload};

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "windows")]
pub mod windows;
#[cfg(target_os = "windows")]
pub mod wintun_loader;

pub struct TunActivationResult {
    pub interface_name: String,
    pub unix_scm_fd: Option<i32>,
}

#[allow(dead_code)]
pub trait PlatformPrivilegeController: Send + Sync {
    fn platform_name(&self) -> &'static str;
    fn privilege_mechanism(&self) -> &'static str;
    fn verify_ipc_peer(&self, peer_pid: u32, peer_uid: Option<u32>) -> Result<(), String>;
    fn activate_tun(
        &mut self,
        interface_name: &str,
        mtu: u16,
        ipv4_cidr: &str,
        dns_hijack_ip: &str,
        strict_route: bool,
    ) -> Result<TunActivationResult, String>;
    fn deactivate_tun(&mut self) -> Result<(), String>;
    fn emergency_restore(&mut self) -> Result<(), String>;
    fn current_status(&self) -> DaemonStatusPayload;
}

pub fn create_platform_controller() -> Box<dyn PlatformPrivilegeController> {
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::MacOsLaunchdHelper::new())
    }
    #[cfg(target_os = "windows")]
    {
        Box::new(windows::WindowsScmServiceController::new())
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        Box::new(linux::LinuxSystemdPolkitController::new())
    }
}

pub fn dispatch_request(
    ctrl: &mut dyn PlatformPrivilegeController,
    req: DaemonRequest,
) -> (DaemonResponse, Option<i32>) {
    match req {
        DaemonRequest::GetStatus => (
            DaemonResponse {
                ok: true,
                message: "ok".to_string(),
                status: Some(ctrl.current_status()),
                attached_scm_rights_fd: false,
            },
            None,
        ),
        DaemonRequest::SetSystemProxy { .. } => (
            DaemonResponse {
                ok: false,
                message: "refused: user-session system proxy is managed by unprivileged Hajimi-Desktop client"
                    .to_string(),
                status: Some(ctrl.current_status()),
                attached_scm_rights_fd: false,
            },
            None,
        ),
        DaemonRequest::ActivateTun {
            interface_name,
            mtu,
            ipv4_cidr,
            dns_hijack_ip,
            strict_route,
        } => match validate_activate_tun(&interface_name, mtu, &ipv4_cidr, &dns_hijack_ip) {
            Ok(valid) => match ctrl.activate_tun(
                &valid.interface_name,
                valid.mtu,
                &valid.ipv4_cidr,
                &valid.dns_hijack_ip,
                strict_route,
            ) {
                Ok(res) => (
                    DaemonResponse {
                        ok: true,
                        message: format!("TUN {} activated", res.interface_name),
                        status: Some(ctrl.current_status()),
                        attached_scm_rights_fd: res.unix_scm_fd.is_some(),
                    },
                    res.unix_scm_fd,
                ),
                Err(e) => (
                    DaemonResponse {
                        ok: false,
                        message: e,
                        status: Some(ctrl.current_status()),
                        attached_scm_rights_fd: false,
                    },
                    None,
                ),
            },
            Err(validation_err) => (
                DaemonResponse {
                    ok: false,
                    message: format!("invalid ActivateTun parameters: {validation_err}"),
                    status: Some(ctrl.current_status()),
                    attached_scm_rights_fd: false,
                },
                None,
            ),
        },
        DaemonRequest::DeactivateTun => match ctrl.deactivate_tun() {
            Ok(()) => (
                DaemonResponse {
                    ok: true,
                    message: "TUN deactivated".to_string(),
                    status: Some(ctrl.current_status()),
                    attached_scm_rights_fd: false,
                },
                None,
            ),
            Err(e) => (
                DaemonResponse {
                    ok: false,
                    message: e,
                    status: Some(ctrl.current_status()),
                    attached_scm_rights_fd: false,
                },
                None,
            ),
        },
        DaemonRequest::SetAutoStart { .. } => (
            DaemonResponse {
                ok: false,
                message: "refused: user-session login autostart is managed by unprivileged Hajimi-Desktop client"
                    .to_string(),
                status: Some(ctrl.current_status()),
                attached_scm_rights_fd: false,
            },
            None,
        ),
        DaemonRequest::EmergencyRestoreNetwork => match ctrl.emergency_restore() {
            Ok(()) => (
                DaemonResponse {
                    ok: true,
                    message: "network proxy & DNS restored from journal".to_string(),
                    status: Some(ctrl.current_status()),
                    attached_scm_rights_fd: false,
                },
                None,
            ),
            Err(e) => (
                DaemonResponse {
                    ok: false,
                    message: e,
                    status: Some(ctrl.current_status()),
                    attached_scm_rights_fd: false,
                },
                None,
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockCtrl {
        activate_calls: usize,
        last_mtu: u16,
    }

    impl PlatformPrivilegeController for MockCtrl {
        fn platform_name(&self) -> &'static str {
            "mock"
        }
        fn privilege_mechanism(&self) -> &'static str {
            "mock"
        }
        fn verify_ipc_peer(&self, _peer_pid: u32, _peer_uid: Option<u32>) -> Result<(), String> {
            Ok(())
        }
        fn activate_tun(
            &mut self,
            interface_name: &str,
            mtu: u16,
            _ipv4_cidr: &str,
            _dns_hijack_ip: &str,
            _strict_route: bool,
        ) -> Result<TunActivationResult, String> {
            self.activate_calls += 1;
            self.last_mtu = mtu;
            Ok(TunActivationResult {
                interface_name: if interface_name.is_empty() {
                    "hajimi0".to_string()
                } else {
                    interface_name.to_string()
                },
                unix_scm_fd: None,
            })
        }
        fn deactivate_tun(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn emergency_restore(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn current_status(&self) -> DaemonStatusPayload {
            DaemonStatusPayload {
                platform: "mock".to_string(),
                privilege_mechanism: "mock".to_string(),
                system_proxy_enabled: false,
                tun_active: self.activate_calls > 0,
                tun_interface: None,
                autostart_enabled: false,
                peer_verified: true,
            }
        }
    }

    #[test]
    fn refuses_user_session_proxy_and_autostart() {
        let mut ctrl = MockCtrl {
            activate_calls: 0,
            last_mtu: 0,
        };
        let (r1, _) = dispatch_request(
            &mut ctrl,
            DaemonRequest::SetSystemProxy {
                enabled: true,
                http_host: "127.0.0.1".to_string(),
                http_port: 7890,
                socks_port: 7891,
                bypass_domains: vec![],
            },
        );
        assert!(!r1.ok);

        let (r2, _) = dispatch_request(
            &mut ctrl,
            DaemonRequest::SetAutoStart {
                enabled: true,
                app_executable: "/tmp/evil".to_string(),
            },
        );
        assert!(!r2.ok);
    }

    #[test]
    fn rejects_invalid_activate_tun_before_controller() {
        let mut ctrl = MockCtrl {
            activate_calls: 0,
            last_mtu: 0,
        };
        for bad_req in [
            DaemonRequest::ActivateTun {
                interface_name: "Ethernet".to_string(),
                mtu: 1500,
                ipv4_cidr: "198.18.0.1/15".to_string(),
                dns_hijack_ip: "198.18.0.2".to_string(),
                strict_route: false,
            },
            DaemonRequest::ActivateTun {
                interface_name: "HajimiTun".to_string(),
                mtu: 1500,
                ipv4_cidr: "10.0.0.1/24".to_string(),
                dns_hijack_ip: "198.18.0.2".to_string(),
                strict_route: false,
            },
            DaemonRequest::ActivateTun {
                interface_name: "HajimiTun".to_string(),
                mtu: 1500,
                ipv4_cidr: "198.18.0.1/15".to_string(),
                dns_hijack_ip: "8.8.8.8".to_string(),
                strict_route: false,
            },
        ] {
            let (resp, fd) = dispatch_request(&mut ctrl, bad_req);
            assert!(!resp.ok);
            assert!(fd.is_none());
            assert_eq!(ctrl.activate_calls, 0);
        }

        let (ok_resp, _) = dispatch_request(
            &mut ctrl,
            DaemonRequest::ActivateTun {
                interface_name: "HajimiTun".to_string(),
                mtu: 100,
                ipv4_cidr: "198.18.0.1/15".to_string(),
                dns_hijack_ip: "198.18.0.2".to_string(),
                strict_route: false,
            },
        );
        assert!(ok_resp.ok);
        assert_eq!(ctrl.activate_calls, 1);
        assert_eq!(ctrl.last_mtu, 576);
    }
}
