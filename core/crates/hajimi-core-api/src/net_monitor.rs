//! Captive Portal Detector & Host Physical Network Change Monitor (`CaptivePortalDetector.swift` + `EnhancedNetworkChangeGate.swift`).
//! - Probes `http://captive.apple.com/hotspot-detect.html` directly over protected physical socket (`SO_MARK = 0x1a71`)
//!   to detect hotel/airport/campus Wi-Fi login portals (`302 Location:`, `511`, or hijacked `200` HTML).
//! - Detects host primary egress IP transitions across Wi-Fi / Ethernet handoffs and triggers clean DNS & QUIC epoch resets.

use hajimi_protocol::carriers::{dial_protected_tcp, dial_protected_udp};
use serde::Serialize;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const DEFAULT_PORTAL_PROBE_URL: &str = "http://captive.apple.com/hotspot-detect.html";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", content = "portal_url", rename_all = "snake_case")]
pub enum CaptivePortalOutcome {
    Clear,
    PortalRequired(String),
    Unreachable,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetworkEnvironmentSnapshot {
    pub primary_egress_ip: Option<String>,
    pub network_epoch: u64,
    pub captive_portal: CaptivePortalOutcome,
}

impl Default for NetworkEnvironmentSnapshot {
    fn default() -> Self {
        Self {
            primary_egress_ip: None,
            network_epoch: 1,
            captive_portal: CaptivePortalOutcome::Clear,
        }
    }
}

/// Pure HTTP response classifier matching `CaptivePortalDetector.swift` lines 112–176 verbatim.
pub fn classify_captive_http_response(data: &[u8]) -> CaptivePortalOutcome {
    let slice = &data[..data.len().min(16384)];
    let text = String::from_utf8_lossy(slice);
    let (hdr_block, body_block) = if let Some(idx) = text.find("\r\n\r\n") {
        (&text[..idx], &text[idx + 4..])
    } else if let Some(idx) = text.find("\n\n") {
        (&text[..idx], &text[idx + 2..])
    } else {
        (text.as_ref(), "")
    };

    let mut lines = hdr_block.lines().map(|l| l.trim()).filter(|l| !l.is_empty());
    let Some(status_line) = lines.next() else {
        return CaptivePortalOutcome::Unreachable;
    };
    if !status_line.to_ascii_uppercase().starts_with("HTTP/1.") {
        return CaptivePortalOutcome::Unreachable;
    }
    let Some(code_str) = status_line.split_whitespace().nth(1) else {
        return CaptivePortalOutcome::Unreachable;
    };
    let Ok(status_code) = code_str.parse::<u16>() else {
        return CaptivePortalOutcome::Unreachable;
    };

    if (300..=399).contains(&status_code) {
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("location") {
                    let loc = v.trim();
                    if loc.starts_with("http://") || loc.starts_with("https://") {
                        return CaptivePortalOutcome::PortalRequired(loc.to_string());
                    }
                }
            }
        }
        return CaptivePortalOutcome::PortalRequired(DEFAULT_PORTAL_PROBE_URL.to_string());
    }

    if status_code == 200 {
        let trimmed_body = body_block.trim();
        if body_block.contains("<TITLE>Success</TITLE>")
            || body_block.contains(">Success<")
            || trimmed_body == "Success"
        {
            return CaptivePortalOutcome::Clear;
        }
        if !trimmed_body.is_empty() {
            return CaptivePortalOutcome::PortalRequired(DEFAULT_PORTAL_PROBE_URL.to_string());
        }
    }

    if status_code == 511 {
        return CaptivePortalOutcome::PortalRequired(DEFAULT_PORTAL_PROBE_URL.to_string());
    }

    CaptivePortalOutcome::Unreachable
}

/// Probes `captive.apple.com:80` directly over the physical interface (`SO_MARK = 0x1a71` bypassing TUN).
pub async fn probe_captive_portal_live(fwmark: Option<u32>) -> CaptivePortalOutcome {
    if hajimi_dns::resolver::is_dns_tun_active() {
        return CaptivePortalOutcome::Clear;
    }
    let fut = async {
        let sa = tokio::net::lookup_host(("captive.apple.com", 80))
            .await
            .ok()?
            .find(|a| a.is_ipv4())?;
        let mut tcp = dial_protected_tcp(sa, fwmark).await.ok()?;
        let req = b"GET /hotspot-detect.html HTTP/1.1\r\nHost: captive.apple.com\r\nUser-Agent: CaptiveNetworkSupport-400.0.1 wispr\r\nConnection: close\r\n\r\n";
        tcp.write_all(req).await.ok()?;
        let mut buf = vec![0u8; 8192];
        let n = tcp.read(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        Some(classify_captive_http_response(&buf[..n]))
    };

    match tokio::time::timeout(Duration::from_millis(2500), fut).await {
        Ok(Some(out)) => out,
        _ => CaptivePortalOutcome::Unreachable,
    }
}

/// Determines the current OS primary physical egress IP without sending any packets on the wire
/// (kernel UDP route table lookup on a protected `SO_MARK` socket, with IPv6 fallback for IPv6-only networks).
pub async fn detect_primary_egress_ip(fwmark: Option<u32>) -> Option<IpAddr> {
    if let Ok(sock4) = dial_protected_udp(false, fwmark) {
        if let Ok(probe_dst4) = "1.1.1.1:80".parse::<SocketAddr>() {
            if sock4.connect(probe_dst4).await.is_ok() {
                if let Ok(local) = sock4.local_addr() {
                    if !local.ip().is_unspecified() && !local.ip().is_loopback() {
                        return Some(local.ip());
                    }
                }
            }
        }
    }
    if let Ok(sock6) = dial_protected_udp(true, fwmark) {
        if let Ok(probe_dst6) = "[2606:4700:4700::1111]:80".parse::<SocketAddr>() {
            if sock6.connect(probe_dst6).await.is_ok() {
                if let Ok(local) = sock6.local_addr() {
                    if !local.ip().is_unspecified() && !local.ip().is_loopback() {
                        return Some(local.ip());
                    }
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_captive_portal_classifier_matches_swift_selftests() {
        let ok_resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>";
        assert_eq!(classify_captive_http_response(ok_resp), CaptivePortalOutcome::Clear);

        let redir = b"HTTP/1.1 302 Found\r\nLocation: http://portal.hotel.example/login?mac=00\r\n\r\n";
        assert_eq!(
            classify_captive_http_response(redir),
            CaptivePortalOutcome::PortalRequired("http://portal.hotel.example/login?mac=00".to_string())
        );

        let hijack200 = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body>Please sign in to Wi-Fi</body></html>";
        assert_eq!(
            classify_captive_http_response(hijack200),
            CaptivePortalOutcome::PortalRequired(DEFAULT_PORTAL_PROBE_URL.to_string())
        );

        assert_eq!(classify_captive_http_response(b"NOT_HTTP\r\n\r\n"), CaptivePortalOutcome::Unreachable);
    }
}
