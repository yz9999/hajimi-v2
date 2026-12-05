//! Remote `RULE-SET` Fetcher, Disk Cache & Background Hot-Reload Manager (`SurgeRuleSetManager.swift` port).
//! Supports Surge classic rule lists (`DOMAIN-SUFFIX,xxx`, `IP-CIDR,xxx`), domain-set lists (`.openai.com`),
//! and Clash YAML `payload:` rule-provider lists over protected `SO_MARK = 0x1a71` sockets.

use hajimi_protocol::carriers::{build_tls_connector, dial_protected_tcp};
use hajimi_routing::RuleSetCompiled;
use rustls_pki_types::ServerName;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub fn parse_ruleset_text(raw: &str) -> RuleSetCompiled {
    let mut compiled = RuleSetCompiled::new();
    for raw_line in raw.lines() {
        let mut line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") || line == "payload:" {
            continue;
        }
        if let Some(rest) = line.strip_prefix("- ") {
            line = rest.trim().trim_matches('\'').trim_matches('"');
        }
        if line.is_empty() {
            continue;
        }
        if let Some((kind_raw, arg_raw)) = line.split_once(',') {
            let k = kind_raw.trim().to_ascii_uppercase();
            let arg = arg_raw.split(',').next().unwrap_or("").trim();
            match k.as_str() {
                "DOMAIN" => compiled.add_domain(arg, false),
                "DOMAIN-SUFFIX" => compiled.add_domain(arg, true),
                "DOMAIN-KEYWORD" => compiled.add_keyword(arg),
                "IP-CIDR" | "IP-CIDR6" => {
                    if let Some((ip_s, p_s)) = arg.split_once('/') {
                        if let (Ok(net), Ok(plen)) = (ip_s.trim().parse(), p_s.trim().parse()) {
                            compiled.add_cidr(net, plen);
                        }
                    }
                }
                _ => {}
            }
        } else if let Some(stripped) = line.strip_prefix("+.") {
            compiled.add_domain(stripped, true);
        } else if let Some(stripped) = line.strip_prefix('.') {
            compiled.add_domain(stripped, true);
        } else if let Some((ip_s, p_s)) = line.split_once('/') {
            if let (Ok(net), Ok(plen)) = (ip_s.trim().parse(), p_s.trim().parse()) {
                compiled.add_cidr(net, plen);
            }
        } else if line.contains('.') && !line.contains(' ') {
            compiled.add_domain(line, false);
        }
    }
    compiled
}

pub fn ruleset_cache_path(key_or_url: &str) -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .unwrap_or_else(std::env::temp_dir)
        .join("hajimi")
        .join("rulesets");
    let _ = std::fs::create_dir_all(&base);
    let digest = blake3::hash(key_or_url.as_bytes()).to_hex();
    base.join(format!("{}.list", &digest[..24]))
}

pub async fn fetch_remote_ruleset(url: &str, fwmark: Option<u32>) -> io::Result<String> {
    let cache_file = ruleset_cache_path(url);
    match fetch_http_text(url, fwmark).await {
        Ok(body) if !body.trim().is_empty() => {
            let _ = std::fs::write(&cache_file, &body);
            Ok(body)
        }
        Err(e) => {
            if let Ok(cached) = std::fs::read_to_string(&cache_file) {
                return Ok(cached);
            }
            Err(e)
        }
        Ok(_) => Err(io::Error::new(io::ErrorKind::UnexpectedEof, "empty ruleset response")),
    }
}

async fn fetch_http_text(url: &str, fwmark: Option<u32>) -> io::Result<String> {
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "RULE-SET URL must start with http(s)://"));
    };
    let (host_port, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some((h, p)) = host_port.rsplit_once(':') {
        (h, p.parse::<u16>().unwrap_or(if is_https { 443 } else { 80 }))
    } else {
        (host_port, if is_https { 443 } else { 80 })
    };

    let is_loopback_host = matches!(
        host.trim_matches(['[', ']']).to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1"
    );
    if !is_https && !is_loopback_host {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "已拦截不安全的明文 http:// 远程订阅/规则源，请改用 https:// 以防中间人篡改",
        ));
    }

    let target_sa: SocketAddr = tokio::net::lookup_host((host, port))
        .await?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "DNS empty for RULE-SET host"))?;
    let tcp = dial_protected_tcp(target_sa, fwmark).await?;

    let req = format!(
        "GET {path_part} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: HajimiDesktop/0.8.1\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    const MAX_FETCH_BYTES: u64 = 16 * 1024 * 1024;
    let mut raw_resp = Vec::with_capacity(65536);
    if is_https {
        let connector = build_tls_connector(false, vec![b"http/1.1".to_vec()]);
        let sni = ServerName::try_from(host.to_string())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let mut tls = connector.connect(sni, tcp).await?;
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await?;
        (&mut tls).take(MAX_FETCH_BYTES).read_to_end(&mut raw_resp).await?;
    } else {
        let mut s = tcp;
        s.write_all(req.as_bytes()).await?;
        s.flush().await?;
        (&mut s).take(MAX_FETCH_BYTES).read_to_end(&mut raw_resp).await?;
    }

    let hdr_end = raw_resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP header separator"))?;
    let hdr_str = String::from_utf8_lossy(&raw_resp[..hdr_end]);
    let body_bytes = &raw_resp[hdr_end + 4..];
    if hdr_str.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        let decoded = decode_chunked_body(body_bytes);
        Ok(String::from_utf8_lossy(&decoded).into_owned())
    } else {
        Ok(String::from_utf8_lossy(body_bytes).into_owned())
    }
}

fn decode_chunked_body(mut src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len());
    while let Some(crlf) = src.windows(2).position(|w| w == b"\r\n") {
        let hex_line = String::from_utf8_lossy(&src[..crlf]);
        let hex_clean = hex_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(hex_clean, 16) else { break };
        if chunk_len == 0 {
            break;
        }
        let data_start = crlf + 2;
        if data_start + chunk_len > src.len() {
            break;
        }
        out.extend_from_slice(&src[data_start..data_start + chunk_len]);
        src = &src[(data_start + chunk_len + 2).min(src.len())..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_surge_and_clash_ruleset_formats() {
        let sample = r#"
# Surge & Clash mixed ruleset
payload:
  - '+.openai.com'
  - 'DOMAIN-SUFFIX,anthropic.com'
  - 'DOMAIN-KEYWORD,claude'
  - 'IP-CIDR,91.108.4.0/22,no-resolve'
.github.io
"#;
        let rs = parse_ruleset_text(sample);
        assert!(rs.matches(Some("api.openai.com"), None));
        assert!(rs.matches(Some("console.anthropic.com"), None));
        assert!(rs.matches(Some("my-claude-proxy.dev"), None));
        assert!(rs.matches(Some("pages.github.io"), None));
        assert!(rs.matches(None, Some("91.108.5.10".parse().unwrap())));
        assert!(!rs.matches(Some("baidu.com"), None));
    }
}
