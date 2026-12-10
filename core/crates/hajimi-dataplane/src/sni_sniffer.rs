//! Zero-RTT Non-Destructive TLS `ClientHello` SNI & HTTP `Host` Sniffer (`v1.0.3`).
//! Solves browser built-in DoH / hardcoded-IP routing blindspots by extracting the target domain
//! from the first inbound application packet without consuming or altering stream bytes.

use std::net::IpAddr;

/// Extracts a valid DNS hostname from an initial TCP payload (`TLS ClientHello` SNI or `HTTP/1.1 Host:`).
/// Returns `None` if the payload is not TLS/HTTP, is truncated, or contains an IP literal instead of a domain.
pub fn sniff_domain_from_initial_payload(buf: &[u8]) -> Option<String> {
    if buf.len() < 16 {
        return None;
    }
    if buf[0] == 0x16 && buf[1] == 0x03 && (0x01..=0x04).contains(&buf[2]) {
        return sniff_tls_client_hello_sni(buf);
    }
    sniff_http_host_header(buf)
}

fn is_valid_sniffed_domain(s: &str) -> bool {
    let trimmed = s.trim().trim_end_matches('.');
    if trimmed.len() < 3 || trimmed.len() > 253 || !trimmed.contains('.') {
        return false;
    }
    if trimmed.parse::<IpAddr>().is_ok() {
        return false;
    }
    trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

fn sniff_tls_client_hello_sni(buf: &[u8]) -> Option<String> {
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let hs = &buf[5..buf.len().min(5 + rec_len)];
    if hs.len() < 42 || hs[0] != 0x01 {
        return None;
    }
    let ch_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let body = &hs[4..hs.len().min(4 + ch_len)];
    if body.len() < 38 {
        return None;
    }
    // Skip client_version (2B) + random (32B)
    let mut pos = 34usize;
    let sid_len = *body.get(pos)? as usize;
    pos += 1 + sid_len;

    if pos + 2 > body.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2 + cs_len;

    let comp_len = *body.get(pos)? as usize;
    pos += 1 + comp_len;

    if pos + 2 > body.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let ext_end = body.len().min(pos + ext_total);

    while pos + 4 <= ext_end {
        let etype = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let elen = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > ext_end {
            break;
        }
        // Extension 0x0000 = server_name
        if etype == 0x0000 && elen >= 5 {
            let ext_body = &body[pos..pos + elen];
            let list_len = u16::from_be_bytes([ext_body[0], ext_body[1]]) as usize;
            let mut lpos = 2usize;
            let lend = ext_body.len().min(2 + list_len);
            while lpos + 3 <= lend {
                let name_type = ext_body[lpos];
                let name_len = u16::from_be_bytes([ext_body[lpos + 1], ext_body[lpos + 2]]) as usize;
                lpos += 3;
                if lpos + name_len > lend {
                    break;
                }
                if name_type == 0x00 {
                    if let Ok(host) = std::str::from_utf8(&ext_body[lpos..lpos + name_len]) {
                        if is_valid_sniffed_domain(host) {
                            return Some(host.trim_end_matches('.').to_ascii_lowercase());
                        }
                    }
                }
                lpos += name_len;
            }
        }
        pos += elen;
    }
    None
}

fn sniff_http_host_header(buf: &[u8]) -> Option<String> {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
    ];
    if !METHODS.iter().any(|m| buf.starts_with(m)) {
        return None;
    }
    let cap = buf.len().min(4096);
    let window = &buf[..cap];
    let hdr_end = window
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .or_else(|| window.windows(2).position(|w| w == b"\n\n"))
        .unwrap_or(cap);
    let scan_slice = &window[..hdr_end];
    let text = std::str::from_utf8(scan_slice).ok()?;
    for line in text.lines().skip(1).take(24) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let raw_val = v.trim();
                let host_only = if raw_val.starts_with('[') {
                    return None;
                } else {
                    raw_val.split(':').next().unwrap_or(raw_val).trim()
                };
                if is_valid_sniffed_domain(host_only) {
                    return Some(host_only.trim_end_matches('.').to_ascii_lowercase());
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
    fn test_sniff_tls_sni_and_http_host() {
        let http = b"GET /v1/models HTTP/1.1\r\nHost: Api.OpenAI.com:443\r\nUser-Agent: curl\r\n\r\n";
        assert_eq!(
            sniff_domain_from_initial_payload(http).as_deref(),
            Some("api.openai.com")
        );

        // Minimal valid TLS 1.3 ClientHello carrying SNI `claude.ai`
        let host = b"claude.ai";
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&((3 + host.len()) as u16).to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        body.extend_from_slice(&[0x11u8; 32]);
        body.push(0); // sid_len = 0
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.extend_from_slice(&[1, 0]); // comp
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut rec = vec![0x16, 0x03, 0x01];
        let hs_len = 4 + body.len();
        rec.extend_from_slice(&(hs_len as u16).to_be_bytes());
        rec.push(0x01);
        rec.extend_from_slice(&[
            ((body.len() >> 16) & 0xff) as u8,
            ((body.len() >> 8) & 0xff) as u8,
            (body.len() & 0xff) as u8,
        ]);
        rec.extend_from_slice(&body);

        assert_eq!(
            sniff_domain_from_initial_payload(&rec).as_deref(),
            Some("claude.ai")
        );

        // HTTP POST with non-UTF8 binary body right after `\r\n\r\n` must still extract `Host` cleanly
        let mut post_bin = b"POST /v1/audio HTTP/1.1\r\nHost: api.openai.com\r\nContent-Type: application/octet-stream\r\n\r\n".to_vec();
        post_bin.extend_from_slice(&[0xff, 0xfe, 0x00, 0x80, 0x99]);
        assert_eq!(
            sniff_domain_from_initial_payload(&post_bin).as_deref(),
            Some("api.openai.com")
        );
    }
}
