//! P0-2: strict validation of privileged IPC parameters.
//!
//! Everything that reaches `ip` / `resolvectl` / `networksetup` / `netsh` / `TUNSETIFF` must pass
//! through here first. Only the Hajimi fake-IP ranges are accepted:
//! - IPv4 `198.18.0.0/15`
//! - IPv6 `fd00:1a71::/64`

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const DEFAULT_TUN_CIDR: &str = "198.18.0.1/15";
pub const DEFAULT_DNS_HIJACK_IP: &str = "198.18.0.2";
pub const DEFAULT_MTU: u16 = 1500;
pub const MIN_MTU: u16 = 576;
pub const MAX_MTU: u16 = 9000;

/// Normalized, validated `ActivateTun` parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTunParams {
    /// May be empty: the platform controller then picks its own default name.
    pub interface_name: String,
    pub mtu: u16,
    pub ipv4_cidr: String,
    pub dns_hijack_ip: String,
}

fn in_fake_ip_v4_range(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 198 && (o[1] & 0xFE) == 18
}

fn in_fake_ip_v6_range(ip: &Ipv6Addr) -> bool {
    let s = ip.segments();
    s[0] == 0xfd00 && s[1] == 0x1a71 && s[2] == 0 && s[3] == 0
}

/// `^(hajimi|Hajimi|utun|tun)[A-Za-z0-9]{0,8}$` (Windows: only `Hajimi`/`hajimi` so that a physical
/// adapter such as `Ethernet` / `Wi-Fi` can never be targeted). Empty = platform default.
pub fn validate_interface_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Ok(());
    }
    let prefixes: &[&str] = if cfg!(target_os = "windows") {
        &["Hajimi", "hajimi"]
    } else {
        &["hajimi", "Hajimi", "utun", "tun"]
    };
    for pre in prefixes {
        if let Some(rest) = name.strip_prefix(pre) {
            if rest.len() <= 8 && rest.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Ok(());
            }
        }
    }
    Err(format!("rejected interface_name {name:?}: must match (hajimi|utun|tun)[A-Za-z0-9]{{0,8}}"))
}

/// Accepts `a.b.c.d/p` with the address inside `198.18.0.0/15` and `15 <= p <= 30`.
/// Empty input selects [`DEFAULT_TUN_CIDR`]. Returns the normalized string.
pub fn validate_ipv4_cidr(cidr: &str) -> Result<String, String> {
    let cidr = cidr.trim();
    let cidr = if cidr.is_empty() { DEFAULT_TUN_CIDR } else { cidr };
    let (addr_s, prefix_s) = cidr
        .split_once('/')
        .ok_or_else(|| format!("rejected ipv4_cidr {cidr:?}: missing /prefix"))?;
    let addr: Ipv4Addr = addr_s
        .parse()
        .map_err(|_| format!("rejected ipv4_cidr {cidr:?}: invalid IPv4 address"))?;
    let prefix: u8 = prefix_s
        .parse()
        .map_err(|_| format!("rejected ipv4_cidr {cidr:?}: invalid prefix length"))?;
    if !(15..=30).contains(&prefix) {
        return Err(format!("rejected ipv4_cidr {cidr:?}: prefix must be within 15..=30"));
    }
    if !in_fake_ip_v4_range(addr) {
        return Err(format!("rejected ipv4_cidr {cidr:?}: address must be inside 198.18.0.0/15"));
    }
    Ok(format!("{addr}/{prefix}"))
}

/// Accepts an IP inside `198.18.0.0/15` or `fd00:1a71::/64`. Empty selects [`DEFAULT_DNS_HIJACK_IP`].
pub fn validate_dns_hijack_ip(dns: &str) -> Result<String, String> {
    let dns = dns.trim();
    let dns = if dns.is_empty() { DEFAULT_DNS_HIJACK_IP } else { dns };
    let ip: IpAddr = dns
        .parse()
        .map_err(|_| format!("rejected dns_hijack_ip {dns:?}: not an IP address"))?;
    let ok = match ip {
        IpAddr::V4(v4) => in_fake_ip_v4_range(v4),
        IpAddr::V6(v6) => in_fake_ip_v6_range(&v6),
    };
    if !ok {
        return Err(format!(
            "rejected dns_hijack_ip {dns:?}: must be inside 198.18.0.0/15 or fd00:1a71::/64"
        ));
    }
    Ok(ip.to_string())
}

/// `0` selects the default MTU; everything else is clamped into `576..=9000`.
pub fn clamp_mtu(mtu: u16) -> u16 {
    if mtu == 0 {
        DEFAULT_MTU
    } else {
        mtu.clamp(MIN_MTU, MAX_MTU)
    }
}

pub fn validate_activate_tun(
    interface_name: &str,
    mtu: u16,
    ipv4_cidr: &str,
    dns_hijack_ip: &str,
) -> Result<ValidatedTunParams, String> {
    validate_interface_name(interface_name)?;
    Ok(ValidatedTunParams {
        interface_name: interface_name.to_string(),
        mtu: clamp_mtu(mtu),
        ipv4_cidr: validate_ipv4_cidr(ipv4_cidr)?,
        dns_hijack_ip: validate_dns_hijack_ip(dns_hijack_ip)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_names() {
        assert!(validate_interface_name("").is_ok());
        assert!(validate_interface_name("HajimiTun").is_ok());
        assert!(validate_interface_name("HajimiTun0").is_ok());
        assert!(validate_interface_name("Ethernet").is_err());
        assert!(validate_interface_name("Wi-Fi").is_err());
        assert!(validate_interface_name("hajimi0;rm").is_err());
        assert!(validate_interface_name("hajimi%d").is_err());
        assert!(validate_interface_name("hajimi123456789").is_err());
        if cfg!(target_os = "windows") {
            assert!(validate_interface_name("utun").is_err());
        } else {
            assert!(validate_interface_name("hajimi0").is_ok());
            assert!(validate_interface_name("utun").is_ok());
            assert!(validate_interface_name("utun7").is_ok());
            assert!(validate_interface_name("eth0").is_err());
        }
    }

    #[test]
    fn cidr_and_dns() {
        assert_eq!(validate_ipv4_cidr("").unwrap(), "198.18.0.1/15");
        assert_eq!(validate_ipv4_cidr("198.18.0.1/15").unwrap(), "198.18.0.1/15");
        assert_eq!(validate_ipv4_cidr("198.19.255.1/30").unwrap(), "198.19.255.1/30");
        assert!(validate_ipv4_cidr("198.20.0.1/15").is_err());
        assert!(validate_ipv4_cidr("10.0.0.1/24").is_err());
        assert!(validate_ipv4_cidr("198.18.0.1/8").is_err());
        assert!(validate_ipv4_cidr("198.18.0.1/31").is_err());
        assert!(validate_ipv4_cidr("198.18.0.1").is_err());
        assert!(validate_ipv4_cidr("198.18.0.1/15 dev eth0").is_err());

        assert_eq!(validate_dns_hijack_ip("").unwrap(), "198.18.0.2");
        assert_eq!(validate_dns_hijack_ip("198.18.0.2").unwrap(), "198.18.0.2");
        assert_eq!(validate_dns_hijack_ip("fd00:1a71::2").unwrap(), "fd00:1a71::2");
        assert!(validate_dns_hijack_ip("8.8.8.8").is_err());
        assert!(validate_dns_hijack_ip("fd00:1a72::2").is_err());
        assert!(validate_dns_hijack_ip("198.18.0.2 fd00::1").is_err());
    }

    #[test]
    fn mtu_clamp() {
        assert_eq!(clamp_mtu(0), 1500);
        assert_eq!(clamp_mtu(100), 576);
        assert_eq!(clamp_mtu(1500), 1500);
        assert_eq!(clamp_mtu(65000), 9000);
    }

    #[test]
    fn full_request_from_core_client() {
        // Exactly what core/crates/hajimi-core-api (tun_pump.rs / ffi.rs) sends.
        let ifname = if cfg!(target_os = "windows") { "HajimiTun" } else { "hajimi0" };
        let v = validate_activate_tun(ifname, 1500, "198.18.0.1/15", "198.18.0.2").unwrap();
        assert_eq!(v.interface_name, ifname);
        assert_eq!(v.mtu, 1500);
        assert_eq!(v.ipv4_cidr, "198.18.0.1/15");
        assert_eq!(v.dns_hijack_ip, "198.18.0.2");
    }
}
