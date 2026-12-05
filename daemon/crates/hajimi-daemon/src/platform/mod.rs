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
    fn set_system_proxy(
        &mut self,
        enabled: bool,
        http_host: &str,
        http_port: u16,
        socks_port: u16,
        bypass: &[String],
    ) -> Result<(), String>;
    fn activate_tun(
        &mut self,
        interface_name: &str,
        mtu: u16,
        ipv4_cidr: &str,
        dns_hijack_ip: &str,
        strict_route: bool,
    ) -> Result<TunActivationResult, String>;
    fn deactivate_tun(&mut self) -> Result<(), String>;
    fn set_autostart(&mut self, enabled: bool, app_executable: &str) -> Result<(), String>;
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
        DaemonRequest::SetSystemProxy {
            enabled,
            http_host,
            http_port,
            socks_port,
            bypass_domains,
        } => match ctrl.set_system_proxy(enabled, &http_host, http_port, socks_port, &bypass_domains) {
            Ok(()) => (
                DaemonResponse {
                    ok: true,
                    message: format!("system proxy set to {enabled}"),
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
        DaemonRequest::ActivateTun {
            interface_name,
            mtu,
            ipv4_cidr,
            dns_hijack_ip,
            strict_route,
        } => match ctrl.activate_tun(&interface_name, mtu, &ipv4_cidr, &dns_hijack_ip, strict_route) {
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
        DaemonRequest::SetAutoStart {
            enabled,
            app_executable,
        } => match ctrl.set_autostart(enabled, &app_executable) {
            Ok(()) => (
                DaemonResponse {
                    ok: true,
                    message: format!("boot autostart set to {enabled}"),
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
