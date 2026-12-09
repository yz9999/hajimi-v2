use std::net::{IpAddr, Ipv4Addr};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum InboundValidationError {
    #[error("RFC 1929 credential field empty or exceeds 255-byte wire bound")]
    InvalidRfc1929Length,
    #[error("Target address {0} blocked by anti-reflection private/CGNAT/mapped-IPv6 policy")]
    ReflectionTargetBlocked(IpAddr),
}

pub fn validate_rfc1929_credentials(username: &[u8], password: &[u8]) -> Result<(), InboundValidationError> {
    if username.is_empty() || username.len() > 255 || password.is_empty() || password.len() > 255 {
        return Err(InboundValidationError::InvalidRfc1929Length);
    }
    Ok(())
}

pub fn is_disallowed_reflection_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_v4(v4),
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return true;
            }
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_disallowed_v4(mapped_v4);
            }
            let seg0 = v6.segments()[0];
            (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

fn is_disallowed_v4(v4: Ipv4Addr) -> bool {
    let oct = v4.octets();
    let is_cgnat = oct[0] == 100 && (oct[1] & 0b1100_0000) == 64;
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_unspecified()
        || is_cgnat
}

pub fn verify_inbound_target(ip: IpAddr, block_local_reflection: bool) -> Result<(), InboundValidationError> {
    if block_local_reflection && is_disallowed_reflection_ip(ip) {
        return Err(InboundValidationError::ReflectionTargetBlocked(ip));
    }
    Ok(())
}

/// Anti-reflection check for *domain* targets (P0-5): rejects `localhost`,
/// `*.localhost`, IP literals that map to a disallowed address, and
/// all-numeric "hostnames" (`2130706433`, `0x7f.1`, `127.1`) that many resolvers
/// interpret as IPv4 literals. Names that need DNS (e.g. `*.nip.io`) can only be
/// checked after resolution and are not covered here.
pub fn is_disallowed_reflection_domain(domain: &str) -> bool {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() || d == "localhost" || d.ends_with(".localhost") {
        return true;
    }
    let bare = d.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return is_disallowed_reflection_ip(ip);
    }
    // A real DNS name never consists solely of numeric labels (TLDs are alphabetic).
    d.split('.').all(|label| {
        let digits = label.strip_prefix("0x").unwrap_or(label);
        let is_hex = label.starts_with("0x");
        !digits.is_empty()
            && digits
                .chars()
                .all(|c| if is_hex { c.is_ascii_hexdigit() } else { c.is_ascii_digit() })
    })
}

pub fn verify_inbound_domain(domain: &str, block_local_reflection: bool) -> Result<(), InboundValidationError> {
    if block_local_reflection && is_disallowed_reflection_domain(domain) {
        return Err(InboundValidationError::ReflectionTargetBlocked(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_reflection_domain_policy() {
        for bad in ["localhost", "LOCALHOST.", "foo.localhost", "127.0.0.1", "[::1]", "10.0.0.1", "2130706433", "0x7f.1", "127.1"] {
            assert!(is_disallowed_reflection_domain(bad), "{bad} must be blocked");
        }
        for ok in ["example.com", "cafe.be", "1.example", "8.8.8.8", "www.youtube.com"] {
            assert!(!is_disallowed_reflection_domain(ok), "{ok} must be allowed");
        }
        assert!(verify_inbound_domain("localhost", false).is_ok());
        assert!(verify_inbound_domain("localhost", true).is_err());
    }
}
