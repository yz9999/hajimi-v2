//! Remote `RULE-SET` & Subscription HTTP/2 + HTTP/1.1 Fetcher, Decompressor & Disk Cache Manager.
//! Supports TLS ALPN `["h2", "http/1.1"]`, `gzip` / `deflate` / `br` decompression, up to 6 HTTP redirects,
//! Fake-IP (`198.18.0.0/15`) filtering with `DnsResolverEngine` real public IP resolution,
//! Surge classic rule lists, domain-set lists, and Clash YAML `payload:` rule-provider lists.

use bytes::Bytes;
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use hajimi_dns::resolver::{is_dns_tun_active, is_fake_ip_v4};
use hajimi_dns::{DnsResolverConfig, DnsResolverEngine};
use hajimi_protocol::carriers::{build_tls_connector, dial_protected_tcp, BoxedByteStream};
use hajimi_routing::RuleSetCompiled;
use rustls_pki_types::ServerName;
use std::future::Future;
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const MAX_HTTP_FETCH_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_HTTP_REDIRECTS: usize = 6;
pub const MAX_RULESET_ENTRIES: usize = 200_000;

fn contains_ctl_or_space(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

/// Redacts query parameters, fragments, and userinfo credentials before logging/returning a URL in errors.
pub fn redact_url_for_log(raw: &str) -> String {
    let trimmed = raw.trim();
    let no_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let (base, has_query) = match no_frag.split_once('?') {
        Some((b, _)) => (b, true),
        None => (no_frag, false),
    };
    let scrubbed = if let Some((scheme, rest)) = base.split_once("://") {
        let path_idx = rest.find('/').unwrap_or(rest.len());
        let auth = &rest[..path_idx];
        let tail = &rest[path_idx..];
        let clean_auth = auth.rsplit_once('@').map(|(_, hp)| hp).unwrap_or(auth);
        format!("{scheme}://{clean_auth}{tail}")
    } else {
        base.to_string()
    };
    if has_query {
        format!("{scrubbed}?<redacted>")
    } else {
        scrubbed
    }
}

pub const GEOIP_MMDB_URLS: &[&str] = &[
    "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/country.mmdb",
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/release/country.mmdb",
    "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/country.mmdb",
    "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country.mmdb",
    "https://raw.githubusercontent.com/Hackl0us/GeoIP2-CN/release/Country.mmdb",
];

pub const SUBSCRIPTION_USER_AGENTS: &[&str] = &[
    "clash.meta/v1.19.10",
    "ClashVerge/v2.2.3",
    "Surge/3379",
    "Shadowrocket/2260",
    "v2rayN/7.10",
];

#[derive(Debug, Clone)]
pub struct ParsedHttpUrl {
    pub is_https: bool,
    pub host: String,
    pub port: u16,
    pub authority: String,
    pub path_and_query: String,
    pub fragment: Option<String>,
}

impl ParsedHttpUrl {
    pub fn parse(raw: &str) -> io::Result<Self> {
        let trimmed = raw.trim();
        let (no_frag, fragment) = match trimmed.split_once('#') {
            Some((before, frag)) => (
                before.trim(),
                if frag.trim().is_empty() {
                    None
                } else {
                    Some(frag.trim().to_string())
                },
            ),
            None => (trimmed, None),
        };
        let (is_https, rest) = if let Some(r) = no_frag.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = no_frag.strip_prefix("http://") {
            (false, r)
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "URL must start with https:// or http://",
            ));
        };

        let (authority_raw, path_part) = match rest.find(['/', '?']) {
            Some(idx) => {
                if rest.as_bytes()[idx] == b'?' {
                    (&rest[..idx], format!("/{}", &rest[idx..]))
                } else {
                    (&rest[..idx], rest[idx..].to_string())
                }
            }
            None => (rest, "/".to_string()),
        };

        let authority_clean = authority_raw
            .rsplit_once('@')
            .map(|(_, hp)| hp)
            .unwrap_or(authority_raw)
            .trim();
        if authority_clean.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "URL missing host"));
        }

        let default_port = if is_https { 443 } else { 80 };
        let (host, port) = if authority_clean.starts_with('[') {
            if let Some((h, p_str)) = authority_clean.rsplit_once("]:") {
                let p = p_str
                    .parse::<u16>()
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid IPv6 port"))?;
                (h.trim_start_matches('[').to_string(), p)
            } else {
                (authority_clean.trim_matches(['[', ']']).to_string(), default_port)
            }
        } else if let Some((h, p_str)) = authority_clean.rsplit_once(':') {
            let p = p_str
                .parse::<u16>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid URL port"))?;
            (h.to_string(), p)
        } else {
            (authority_clean.to_string(), default_port)
        };

        if host.is_empty() || port == 0 || contains_ctl_or_space(&host) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid host or port"));
        }

        let host_fmt = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let authority = if port == default_port {
            host_fmt
        } else {
            format!("{host_fmt}:{port}")
        };
        let path_and_query = if path_part.is_empty() { "/".to_string() } else { path_part };
        // SEC-H06: reject CR/LF/NUL/whitespace in authority or request-target to prevent HTTP/1.1 header injection.
        if contains_ctl_or_space(&authority) || contains_ctl_or_space(&path_and_query) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "URL contains illegal whitespace or ASCII control characters",
            ));
        }

        Ok(Self {
            is_https,
            host,
            port,
            authority,
            path_and_query,
            fragment,
        })
    }

    pub fn is_loopback(&self) -> bool {
        let h = self.host.trim().trim_matches(['[', ']']);
        if h.eq_ignore_ascii_case("localhost") {
            return true;
        }
        h.parse::<IpAddr>()
            .map(crate::controller::is_loopback_peer)
            .unwrap_or(false)
    }

    pub fn resolve_redirect(&self, location: &str) -> io::Result<String> {
        let loc = location.trim();
        if loc.is_empty() || contains_ctl_or_space(loc) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid or empty redirect Location"));
        }
        if loc.starts_with("https://") || loc.starts_with("http://") {
            return Ok(loc.to_string());
        }
        let scheme = if self.is_https { "https" } else { "http" };
        if let Some(rest) = loc.strip_prefix("//") {
            return Ok(format!("{scheme}://{rest}"));
        }
        if loc.starts_with('/') {
            return Ok(format!("{scheme}://{}{loc}", self.authority));
        }
        let base_path = self.path_and_query.split('?').next().unwrap_or("/");
        let dir = match base_path.rfind('/') {
            Some(0) | None => "",
            Some(pos) => &base_path[..pos],
        };
        Ok(format!("{scheme}://{}{dir}/{loc}", self.authority))
    }
}

#[derive(Debug, Clone)]
pub struct RawHttpFetchResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub final_url: String,
}

impl RawHttpFetchResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k == &lower)
            .map(|(_, v)| v.as_str())
    }
}

/// Resolves a hostname to real non-Fake-IP (`!198.18.0.0/15`) addresses via `DnsResolverEngine`.
pub async fn resolve_real_public_ips(dns: &DnsResolverEngine, host: &str) -> io::Result<Vec<IpAddr>> {
    let clean = host.trim().trim_matches(['[', ']']);
    if let Ok(ip) = clean.parse::<IpAddr>() {
        if let IpAddr::V4(v4) = ip {
            if is_fake_ip_v4(IpAddr::V4(v4)) {
                if let Some(orig_dom) = dns.lookup_fake_ip_domain(v4) {
                    let ips: Vec<IpAddr> = dns
                        .resolve_host(&orig_dom)
                        .await
                        .map_err(|e| io::Error::new(io::ErrorKind::AddrNotAvailable, e))?
                        .into_iter()
                        .filter(|&x| !is_fake_ip_v4(x))
                        .collect();
                    if !ips.is_empty() {
                        return Ok(ips);
                    }
                }
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("filtered Fake-IP {v4} without real public address"),
                ));
            }
        }
        return Ok(vec![ip]);
    }

    if clean.eq_ignore_ascii_case("localhost") {
        return Ok(vec![IpAddr::from([127, 0, 0, 1])]);
    }

    if let Ok(resolved) = dns.resolve_host(clean).await {
        let real_ips: Vec<IpAddr> = resolved.into_iter().filter(|&ip| !is_fake_ip_v4(ip)).collect();
        if !real_ips.is_empty() {
            return Ok(real_ips);
        }
    }

    if !is_dns_tun_active() && !dns.strict_encrypted_active() {
        if let Ok(iter) = tokio::net::lookup_host((clean, 443)).await {
            let mut fallback_ips = Vec::new();
            for sa in iter {
                let ip = sa.ip();
                if !is_fake_ip_v4(ip) && !fallback_ips.contains(&ip) {
                    fallback_ips.push(ip);
                }
            }
            if !fallback_ips.is_empty() {
                return Ok(fallback_ips);
            }
        }
    }

    Err(io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        format!("unable to resolve real non-Fake-IP address for {clean}"),
    ))
}

/// C12 SSRF guard: rejects private (RFC1918 / ULA), link-local (`169.254.0.0/16` / `fe80::/10`),
/// CGNAT (`100.64.0.0/10`), Fake-IP/benchmark (`198.18.0.0/15`), multicast, broadcast/reserved,
/// and unspecified (`0.0.0.0/8`, `::`) target addresses. Loopback (`127.0.0.0/8`, `::1`,
/// `::ffff:127.0.0.0/104`) is rejected unless `allow_loopback` is explicitly true (only when the
/// initial URL itself explicitly specified a loopback host, never via DNS rebinding or redirects).
pub fn is_ssrf_forbidden_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                return !allow_loopback;
            }
            let o = v4.octets();
            v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        }
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_ssrf_forbidden_ip(IpAddr::V4(mapped_v4), allow_loopback);
            }
            if v6.is_loopback() {
                return !allow_loopback;
            }
            if v6.is_unspecified() || v6.is_multicast() {
                return true;
            }
            let segs = v6.segments();
            let seg0 = segs[0];
            // ULA (fc00::/7), link-local (fe80::/10), deprecated site-local (fec0::/10), documentation (2001:db8::/32)
            if (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80
                || (seg0 & 0xffc0) == 0xfec0
                || (seg0 == 0x2001 && segs[1] == 0x0db8)
            {
                return true;
            }
            // Deprecated IPv4-compatible `::a.b.c.d` (`::/96` other than `::` and `::1`)
            if segs[0..6] == [0, 0, 0, 0, 0, 0] {
                return true;
            }
            // RFC 6052 Well-Known NAT64 (`64:ff9b::/96`) & RFC 8215 Local-Use NAT64 (`64:ff9b:1::/48`)
            if seg0 == 0x0064 && segs[1] == 0xff9b {
                if segs[2] == 0x0001 {
                    return true;
                }
                if segs[2..6] == [0, 0, 0, 0] {
                    let emb = std::net::Ipv4Addr::new(
                        (segs[6] >> 8) as u8,
                        segs[6] as u8,
                        (segs[7] >> 8) as u8,
                        segs[7] as u8,
                    );
                    return is_ssrf_forbidden_ip(IpAddr::V4(emb), false);
                }
            }
            // RFC 3056 6to4 (`2002::/16`) embeds IPv4 in segments[1..3]
            if seg0 == 0x2002 {
                let emb = std::net::Ipv4Addr::new(
                    (segs[1] >> 8) as u8,
                    segs[1] as u8,
                    (segs[2] >> 8) as u8,
                    segs[2] as u8,
                );
                if is_ssrf_forbidden_ip(IpAddr::V4(emb), false) {
                    return true;
                }
            }
            // RFC 4380 Teredo (`2001:0000::/32`) XOR-obfuscates client IPv4 in segments[6..8]
            if seg0 == 0x2001 && segs[1] == 0x0000 {
                let hi = segs[6] ^ 0xffff;
                let lo = segs[7] ^ 0xffff;
                let emb = std::net::Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);
                if is_ssrf_forbidden_ip(IpAddr::V4(emb), false) {
                    return true;
                }
            }
            false
        }
    }
}

/// Resolves `parsed.host` and filters out any SSRF-forbidden target IPs (C12).
pub async fn resolve_safe_remote_fetch_ips(
    dns: &DnsResolverEngine,
    parsed: &ParsedHttpUrl,
    allow_loopback: bool,
) -> io::Result<Vec<IpAddr>> {
    let ips = resolve_real_public_ips(dns, &parsed.host).await?;
    let safe_ips: Vec<IpAddr> = ips
        .into_iter()
        .filter(|&ip| !is_ssrf_forbidden_ip(ip, allow_loopback))
        .collect();
    if safe_ips.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "SSRF guard blocked private/local target address for '{}'",
                parsed.host
            ),
        ));
    }
    Ok(safe_ips)
}

fn read_decompressed_bounded<R: Read>(reader: R, limit: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    reader.take((limit as u64).saturating_add(1)).read_to_end(&mut out)?;
    if out.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "decompressed payload exceeds safety limit",
        ));
    }
    Ok(out)
}

pub fn decompress_http_body(raw: &[u8], content_encoding: Option<&str>) -> io::Result<Vec<u8>> {
    decompress_http_body_with_limit(raw, content_encoding, MAX_HTTP_FETCH_BYTES)
}

pub fn decompress_http_body_with_limit(
    raw: &[u8],
    content_encoding: Option<&str>,
    limit: usize,
) -> io::Result<Vec<u8>> {
    let non_identity: Vec<String> = content_encoding
        .unwrap_or("")
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "identity")
        .collect();
    if non_identity.len() > 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "stacked Content-Encoding layers are rejected",
        ));
    }
    let enc = non_identity.first().map(|s| s.as_str()).unwrap_or("");

    if enc == "gzip" || enc == "x-gzip" || (enc.is_empty() && raw.starts_with(&[0x1f, 0x8b])) {
        return read_decompressed_bounded(GzDecoder::new(raw), limit);
    }

    if enc == "br" {
        return read_decompressed_bounded(brotli::Decompressor::new(raw, 4096), limit);
    }

    if enc == "deflate" {
        let mut out = Vec::new();
        match ZlibDecoder::new(raw)
            .take((limit as u64).saturating_add(1))
            .read_to_end(&mut out)
        {
            Ok(_) => {
                if out.len() > limit {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "decompressed payload exceeds safety limit",
                    ));
                }
                return Ok(out);
            }
            Err(_) => {
                return read_decompressed_bounded(DeflateDecoder::new(raw), limit);
            }
        }
    }

    if raw.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "decompressed payload exceeds safety limit",
        ));
    }
    Ok(raw.to_vec())
}

pub fn is_html_payload(content_type: Option<&str>, body_text: &str) -> bool {
    let trimmed = body_text.trim_start_matches('\u{feff}').trim_start();
    if trimmed.is_empty() {
        return false;
    }
    let head_sample: String = trimmed.chars().take(256).collect::<String>().to_ascii_lowercase();
    if head_sample.starts_with("<!doctype html")
        || head_sample.starts_with("<html")
        || head_sample.starts_with("<head")
        || head_sample.starts_with("<body")
        || head_sample.starts_with("<meta")
        || head_sample.starts_with("<title")
        || head_sample.starts_with("<script")
    {
        return true;
    }
    if let Some(ct) = content_type {
        if ct.to_ascii_lowercase().contains("text/html") && head_sample.starts_with('<') {
            return true;
        }
    }
    false
}

async fn exchange_http1_over_stream<S>(
    mut stream: S,
    parsed: &ParsedHttpUrl,
    user_agent: &str,
) -> io::Result<(u16, Vec<(String, String)>, Vec<u8>)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nAccept: */*\r\nAccept-Encoding: gzip, deflate, br\r\nConnection: close\r\n\r\n",
        parsed.path_and_query, parsed.authority
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut raw_resp = Vec::with_capacity(65536);
    (&mut stream)
        .take((MAX_HTTP_FETCH_BYTES as u64).saturating_add(1))
        .read_to_end(&mut raw_resp)
        .await?;
    if raw_resp.len() > MAX_HTTP_FETCH_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP/1.1 response exceeded 32 MiB limit",
        ));
    }

    let hdr_end = raw_resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP header separator"))?;
    let hdr_str = String::from_utf8_lossy(&raw_resp[..hdr_end]);
    let mut lines = hdr_str.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("invalid HTTP status line: {status_line}")))?;

    let mut headers = Vec::new();
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
            headers.push((key, val));
        }
    }

    let body_slice = &raw_resp[hdr_end + 4..];
    let raw_body = if is_chunked {
        decode_chunked_body(body_slice)?
    } else {
        body_slice.to_vec()
    };
    Ok((status, headers, raw_body))
}

pub async fn exchange_http_over_stream(
    stream: BoxedByteStream,
    parsed: &ParsedHttpUrl,
    user_agent: &str,
    skip_tls_verify: bool,
) -> io::Result<(u16, Vec<(String, String)>, Vec<u8>)> {
    if !parsed.is_https {
        return exchange_http1_over_stream(stream, parsed, user_agent).await;
    }

    let connector = build_tls_connector(skip_tls_verify, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let sni = ServerName::try_from(parsed.host.clone())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid TLS SNI '{}': {e}", parsed.host)))?;
    let tls = connector.connect(sni, stream).await?;

    let negotiated_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
    if negotiated_h2 {
        let (mut send_req, h2_conn) = h2::client::Builder::new()
            .initial_window_size(1_048_576)
            .initial_connection_window_size(2_097_152)
            .max_frame_size(1_048_576)
            .handshake::<_, Bytes>(tls)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("HTTP/2 handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        let full_uri = format!("https://{}{}", parsed.authority, parsed.path_and_query);
        let req = http::Request::builder()
            .method(http::Method::GET)
            .uri(&full_uri)
            .header(http::header::USER_AGENT, user_agent)
            .header(http::header::ACCEPT, "*/*")
            .header(http::header::ACCEPT_ENCODING, "gzip, deflate, br")
            .body(())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

        let (resp_fut, _send_stream) = send_req
            .send_request(req, true)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("HTTP/2 request send failed: {e}")))?;
        let resp = resp_fut
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("HTTP/2 response failed: {e}")))?;

        let status = resp.status().as_u16();
        let mut headers = Vec::with_capacity(resp.headers().len());
        for (k, v) in resp.headers() {
            if let Ok(vs) = v.to_str() {
                headers.push((k.as_str().to_ascii_lowercase(), vs.to_string()));
            }
        }

        let mut body_stream = resp.into_body();
        let mut raw_body = Vec::with_capacity(32768);
        while let Some(chunk_res) = body_stream.data().await {
            let chunk: Bytes = chunk_res
                .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("HTTP/2 body read failed: {e}")))?;
            let _ = body_stream.flow_control().release_capacity(chunk.len());
            if raw_body.len() + chunk.len() > MAX_HTTP_FETCH_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP/2 response exceeded 32 MiB limit",
                ));
            }
            raw_body.extend_from_slice(&chunk);
        }
        Ok((status, headers, raw_body))
    } else {
        exchange_http1_over_stream(tls, parsed, user_agent).await
    }
}

pub async fn fetch_url_with_redirects<F, Fut>(
    initial_url: &str,
    user_agent: &str,
    max_redirects: usize,
    allow_plain_http: bool,
    skip_tls_verify: bool,
    connect_stream: F,
) -> io::Result<RawHttpFetchResponse>
where
    F: Fn(ParsedHttpUrl) -> Fut,
    Fut: Future<Output = io::Result<BoxedByteStream>>,
{
    fetch_url_with_redirects_timeout(
        initial_url,
        user_agent,
        max_redirects,
        allow_plain_http,
        skip_tls_verify,
        Duration::from_secs(12),
        connect_stream,
    )
    .await
}

pub async fn fetch_url_with_redirects_timeout<F, Fut>(
    initial_url: &str,
    user_agent: &str,
    max_redirects: usize,
    allow_plain_http: bool,
    skip_tls_verify: bool,
    hop_timeout: Duration,
    connect_stream: F,
) -> io::Result<RawHttpFetchResponse>
where
    F: Fn(ParsedHttpUrl) -> Fut,
    Fut: Future<Output = io::Result<BoxedByteStream>>,
{
    let mut cur_url = initial_url.trim().to_string();
    let initial_is_loopback = ParsedHttpUrl::parse(&cur_url)?.is_loopback();
    for hop in 0..=max_redirects {
        let parsed = ParsedHttpUrl::parse(&cur_url)?;
        // C12 SSRF guard: reject redirects from a non-loopback origin to loopback, and reject
        // any IP literal that falls in private / link-local / multicast / unspecified ranges.
        if hop > 0 && !initial_is_loopback && parsed.is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SSRF guard blocked redirect from remote host to loopback target",
            ));
        }
        if let Ok(lit_ip) = parsed.host.trim().trim_matches(['[', ']']).parse::<IpAddr>() {
            if is_ssrf_forbidden_ip(lit_ip, initial_is_loopback) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("SSRF guard blocked private/local target IP {lit_ip}"),
                ));
            }
        }
        if !parsed.is_https && !(initial_is_loopback && parsed.is_loopback()) && !allow_plain_http {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "已拦截不安全的明文 http:// 远程订阅/规则源，请改用 https:// 以防中间人篡改",
            ));
        }

        let fut = async {
            let stream = connect_stream(parsed.clone()).await?;
            exchange_http_over_stream(stream, &parsed, user_agent, skip_tls_verify).await
        };
        let (status, headers, raw_body) = tokio::time::timeout(hop_timeout, fut).await.map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("HTTP request timed out ({})", redact_url_for_log(&cur_url)),
            )
        })??;

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if hop >= max_redirects {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    format!("HTTP redirects exceeded maximum ({max_redirects})"),
                ));
            }
            let loc = headers
                .iter()
                .find(|(k, _)| k == "location")
                .map(|(_, v)| v.as_str())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "HTTP 3xx missing Location header"))?;
            cur_url = parsed.resolve_redirect(loc)?;
            continue;
        }

        let content_enc = headers
            .iter()
            .find(|(k, _)| k == "content-encoding")
            .map(|(_, v)| v.as_str());
        let body = decompress_http_body(&raw_body, content_enc)?;
        return Ok(RawHttpFetchResponse {
            status,
            headers,
            body,
            final_url: cur_url,
        });
    }

    Err(io::Error::new(io::ErrorKind::Other, "HTTP redirect loop"))
}

pub fn parse_ruleset_text(raw: &str) -> RuleSetCompiled {
    let mut compiled = RuleSetCompiled::new();
    let mut count = 0usize;
    for raw_line in raw.lines() {
        if count >= MAX_RULESET_ENTRIES {
            break;
        }
        let mut line = crate::clash_yaml::strip_inline_rule_comment(raw_line);
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") || line.starts_with(';') || line == "payload:" {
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
                "DOMAIN" => {
                    compiled.add_domain(arg, false);
                    count += 1;
                }
                "DOMAIN-SUFFIX" => {
                    compiled.add_domain(arg, true);
                    count += 1;
                }
                "DOMAIN-KEYWORD" => {
                    compiled.add_keyword(arg);
                    count += 1;
                }
                "IP-CIDR" | "IP-CIDR6" => {
                    if let Some((ip_s, p_s)) = arg.split_once('/') {
                        if let (Ok(net), Ok(plen)) = (ip_s.trim().parse(), p_s.trim().parse()) {
                            compiled.add_cidr(net, plen);
                            count += 1;
                        }
                    }
                }
                _ => {}
            }
        } else if let Some(stripped) = line.strip_prefix("+.") {
            compiled.add_domain(stripped, true);
            count += 1;
        } else if let Some(stripped) = line.strip_prefix('.') {
            compiled.add_domain(stripped, true);
            count += 1;
        } else if let Some((ip_s, p_s)) = line.split_once('/') {
            if let (Ok(net), Ok(plen)) = (ip_s.trim().parse(), p_s.trim().parse()) {
                compiled.add_cidr(net, plen);
                count += 1;
            }
        } else if line.contains('.') && !line.contains(' ') {
            compiled.add_domain(line, false);
            count += 1;
        }
    }
    compiled.finalize();
    compiled
}

pub fn ruleset_cache_path(key_or_url: &str) -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .unwrap_or_else(std::env::temp_dir)
        .join("hajimi")
        .join("rulesets");
    if !base.is_dir() {
        let _ = std::fs::create_dir_all(&base);
    }
    let digest = blake3::hash(key_or_url.as_bytes()).to_hex();
    base.join(format!("{}.list", &digest[..24]))
}

pub fn load_cached_ruleset_compiled(key_or_url: &str) -> Option<RuleSetCompiled> {
    let p = ruleset_cache_path(key_or_url);
    let raw = std::fs::read_to_string(&p).ok()?;
    if raw.trim().is_empty() || is_html_payload(None, &raw) {
        return None;
    }
    Some(parse_ruleset_text(&raw))
}

pub async fn fetch_remote_ruleset_smart<F, Fut>(
    url: &str,
    dns: &DnsResolverEngine,
    fwmark: Option<u32>,
    dial_via_proxy: F,
) -> io::Result<String>
where
    F: Fn(ParsedHttpUrl) -> Fut,
    Fut: Future<Output = io::Result<BoxedByteStream>>,
{
    let cache_file = ruleset_cache_path(url);

    // 1. Fast direct attempt (bounded to 4.5s so blocked raw.githubusercontent.com falls back fast)
    let direct_fut = fetch_url_with_redirects(
        url,
        SUBSCRIPTION_USER_AGENTS[0],
        MAX_HTTP_REDIRECTS,
        false,
        false,
        |parsed| async move {
            let allow_lb = parsed.is_loopback();
            let ips = resolve_safe_remote_fetch_ips(dns, &parsed, allow_lb).await?;
            let mut last_err = io::Error::new(io::ErrorKind::AddrNotAvailable, "no IP reachable");
            for &ip in ips.iter().take(2) {
                match tokio::time::timeout(
                    Duration::from_millis(2200),
                    dial_protected_tcp(SocketAddr::new(ip, parsed.port), fwmark),
                )
                .await
                {
                    Ok(Ok(tcp)) => return Ok(Box::new(tcp) as BoxedByteStream),
                    Ok(Err(e)) => last_err = e,
                    Err(_) => last_err = io::Error::new(io::ErrorKind::TimedOut, "direct ruleset TCP connect timeout"),
                }
            }
            Err(last_err)
        },
    );

    if let Ok(Ok(resp)) = tokio::time::timeout(Duration::from_millis(4500), direct_fut).await {
        if (200..300).contains(&resp.status) {
            let text = String::from_utf8_lossy(&resp.body).into_owned();
            let ct = resp.header("content-type");
            if !text.trim().is_empty() && !is_html_payload(ct, &text) {
                let _ = std::fs::write(&cache_file, &text);
                return Ok(text);
            }
        }
    }

    // 2. Proxy-tunnel fallback (fetches raw.githubusercontent.com cleanly behind GFW)
    let proxy_res = fetch_url_with_redirects(
        url,
        SUBSCRIPTION_USER_AGENTS[0],
        MAX_HTTP_REDIRECTS,
        false,
        false,
        dial_via_proxy,
    )
    .await;

    if let Ok(resp) = proxy_res {
        if (200..300).contains(&resp.status) {
            let text = String::from_utf8_lossy(&resp.body).into_owned();
            let ct = resp.header("content-type");
            if !text.trim().is_empty() && !is_html_payload(ct, &text) {
                let _ = std::fs::write(&cache_file, &text);
                return Ok(text);
            }
        }
    }

    if let Ok(cached) = std::fs::read_to_string(&cache_file) {
        if !cached.trim().is_empty() && !is_html_payload(None, &cached) {
            return Ok(cached);
        }
    }

    Err(io::Error::new(
        io::ErrorKind::Other,
        format!("unable to fetch remote ruleset: {}", redact_url_for_log(url)),
    ))
}

pub async fn fetch_remote_ruleset_with_dns(
    url: &str,
    dns: &DnsResolverEngine,
    fwmark: Option<u32>,
) -> io::Result<String> {
    let cache_file = ruleset_cache_path(url);
    let res = fetch_url_with_redirects(
        url,
        SUBSCRIPTION_USER_AGENTS[0],
        MAX_HTTP_REDIRECTS,
        false,
        false,
        |parsed| async move {
            let allow_lb = parsed.is_loopback();
            let ips = resolve_safe_remote_fetch_ips(dns, &parsed, allow_lb).await?;
            let mut last_err = io::Error::new(io::ErrorKind::AddrNotAvailable, "no IP reachable");
            for &ip in ips.iter().take(3) {
                match dial_protected_tcp(SocketAddr::new(ip, parsed.port), fwmark).await {
                    Ok(tcp) => return Ok(Box::new(tcp) as BoxedByteStream),
                    Err(e) => last_err = e,
                }
            }
            Err(last_err)
        },
    )
    .await;

    match res {
        Ok(resp) if (200..300).contains(&resp.status) => {
            let text = String::from_utf8_lossy(&resp.body).into_owned();
            let ct = resp.header("content-type");
            if !text.trim().is_empty() && !is_html_payload(ct, &text) {
                let _ = std::fs::write(&cache_file, &text);
                return Ok(text);
            }
            if let Ok(cached) = std::fs::read_to_string(&cache_file) {
                return Ok(cached);
            }
            Err(io::Error::new(io::ErrorKind::InvalidData, "invalid or empty ruleset payload"))
        }
        Ok(resp) => {
            if let Ok(cached) = std::fs::read_to_string(&cache_file) {
                return Ok(cached);
            }
            Err(io::Error::new(
                io::ErrorKind::Other,
                format!("ruleset HTTP {}", resp.status),
            ))
        }
        Err(e) => {
            if let Ok(cached) = std::fs::read_to_string(&cache_file) {
                return Ok(cached);
            }
            Err(e)
        }
    }
}

pub async fn fetch_remote_ruleset(url: &str, fwmark: Option<u32>) -> io::Result<String> {
    let dns = DnsResolverEngine::new(DnsResolverConfig::default());
    fetch_remote_ruleset_with_dns(url, &dns, fwmark).await
}

/// SEC-C08: checked arithmetic + `MAX_HTTP_FETCH_BYTES` cap on HTTP/1.1 chunked Transfer-Encoding.
fn decode_chunked_body(mut src: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(src.len().min(65_536));
    while let Some(crlf) = src.windows(2).position(|w| w == b"\r\n") {
        let hex_line = String::from_utf8_lossy(&src[..crlf]);
        let hex_clean = hex_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_clean, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunked hex length"))?;
        if chunk_len == 0 {
            return Ok(out);
        }
        if chunk_len > MAX_HTTP_FETCH_BYTES
            || out
                .len()
                .checked_add(chunk_len)
                .map(|n| n > MAX_HTTP_FETCH_BYTES)
                .unwrap_or(true)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunked HTTP/1.1 body exceeds 32 MiB limit",
            ));
        }
        let Some(data_start) = crlf.checked_add(2) else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "chunk header offset overflow"));
        };
        let Some(data_end) = data_start.checked_add(chunk_len) else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "chunk length overflow"));
        };
        if data_end > src.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated HTTP/1.1 chunk"));
        }
        out.extend_from_slice(&src[data_start..data_end]);
        let Some(next_start) = data_end.checked_add(2) else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "chunk trailer offset overflow"));
        };
        if next_start > src.len() || &src[data_end..next_start] != b"\r\n" {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "missing CRLF after HTTP/1.1 chunk"));
        }
        src = &src[next_start..];
    }
    Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "unterminated HTTP/1.1 chunked transfer",
    ))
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

    #[test]
    fn test_parsed_http_url_and_decompression() {
        let u = ParsedHttpUrl::parse("https://sub.example.com/api/v1/liangxin?OwO=00000000000000000000000000000000#LiangXin")
            .unwrap();
        assert!(u.is_https);
        assert_eq!(u.host, "sub.example.com");
        assert_eq!(u.port, 443);
        assert_eq!(u.authority, "sub.example.com");
        assert_eq!(u.path_and_query, "/api/v1/liangxin?OwO=00000000000000000000000000000000");
        assert_eq!(u.fragment.as_deref(), Some("LiangXin"));
        assert!(is_html_payload(Some("text/html; charset=UTF-8"), "<!DOCTYPE html><html><body>403</body></html>"));
        assert!(!is_html_payload(Some("text/yaml"), "proxies:\n  - name: HK\n"));
    }

    #[test]
    fn test_decompression_rejects_payloads_exceeding_safety_limit() {
        use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
        use flate2::Compression;
        use std::io::Write;

        let plain = vec![b'A'; 2048];

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&plain).unwrap();
        let gz_bytes = gz.finish().unwrap();
        assert_eq!(
            decompress_http_body_with_limit(&gz_bytes, Some("gzip"), 2048).unwrap().len(),
            2048
        );
        let gz_err = decompress_http_body_with_limit(&gz_bytes, Some("gzip"), 1024).unwrap_err();
        assert!(gz_err.to_string().contains("decompressed payload exceeds safety limit"));

        let mut zl = ZlibEncoder::new(Vec::new(), Compression::default());
        zl.write_all(&plain).unwrap();
        let zl_bytes = zl.finish().unwrap();
        let zl_err = decompress_http_body_with_limit(&zl_bytes, Some("deflate"), 1024).unwrap_err();
        assert!(zl_err.to_string().contains("decompressed payload exceeds safety limit"));

        let mut df = DeflateEncoder::new(Vec::new(), Compression::default());
        df.write_all(&plain).unwrap();
        let df_bytes = df.finish().unwrap();
        let df_err = decompress_http_body_with_limit(&df_bytes, Some("deflate"), 1024).unwrap_err();
        assert!(df_err.to_string().contains("decompressed payload exceeds safety limit"));

        let mut br_bytes = Vec::new();
        {
            let mut br = brotli::CompressorWriter::new(&mut br_bytes, 4096, 4, 20);
            br.write_all(&plain).unwrap();
            br.flush().unwrap();
        }
        assert_eq!(
            decompress_http_body_with_limit(&br_bytes, Some("br"), 2048).unwrap().len(),
            2048
        );
        let br_err = decompress_http_body_with_limit(&br_bytes, Some("br"), 1024).unwrap_err();
        assert!(br_err.to_string().contains("decompressed payload exceeds safety limit"));
    }

    #[tokio::test]
    async fn test_ssrf_ip_classification_and_url_guard() {
        for blocked in [
            "10.0.0.1",
            "172.16.10.2",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "198.18.0.2",
            "0.0.0.0",
            "224.0.0.251",
            "255.255.255.255",
            "::",
            "fe80::1",
            "fd00::1",
            "ff02::1",
            "::ffff:169.254.169.254",
            "::ffff:192.168.1.1",
            "::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::1",
            "2002:7f00:0001::1",
            "fec0::1",
            "2001:db8::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(is_ssrf_forbidden_ip(ip, false), "{blocked} must be forbidden");
            assert!(
                is_ssrf_forbidden_ip(ip, true),
                "{blocked} must remain forbidden even when loopback is permitted"
            );
        }

        assert!(is_ssrf_forbidden_ip("127.0.0.1".parse().unwrap(), false));
        assert!(is_ssrf_forbidden_ip("::1".parse().unwrap(), false));
        assert!(!is_ssrf_forbidden_ip("127.0.0.1".parse().unwrap(), true));
        assert!(!is_ssrf_forbidden_ip("::1".parse().unwrap(), true));
        assert!(!is_ssrf_forbidden_ip("1.1.1.1".parse().unwrap(), false));
        assert!(!is_ssrf_forbidden_ip("2606:4700:4700::1111".parse().unwrap(), false));

        // Direct HTTPS URL targeting cloud metadata IP must be blocked before connect_stream runs
        let err = fetch_url_with_redirects(
            "https://169.254.169.254/latest/meta-data/",
            "test-ua",
            3,
            false,
            true,
            |_u| async { Err(io::Error::new(io::ErrorKind::Other, "should not connect")) },
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // SEC-C08: integer overflow chunk size (`ffff...`) must return Err instead of wrapping/panicking
        let malicious_chunk = b"ffffffffffffffff\r\nhello\r\n0\r\n\r\n";
        assert!(decode_chunked_body(malicious_chunk).is_err());
        assert_eq!(decode_chunked_body(b"5\r\nhello\r\n0\r\n\r\n").unwrap(), b"hello");

        // SEC-H06: CRLF / space injection in URL must be rejected, and query tokens redacted
        assert!(ParsedHttpUrl::parse("https://example.com/sub\r\nX-Injected: 1").is_err());
        assert!(ParsedHttpUrl::parse("https://example.com/sub path").is_err());
        assert_eq!(
            redact_url_for_log("https://user:pass@sub.example.com/api/v1?token=secret123#tag"),
            "https://sub.example.com/api/v1?<redacted>"
        );
    }
}
