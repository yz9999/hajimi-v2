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

        if host.is_empty() || port == 0 {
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

        Ok(Self {
            is_https,
            host,
            port,
            authority,
            path_and_query: if path_part.is_empty() { "/".to_string() } else { path_part },
            fragment,
        })
    }

    pub fn is_loopback(&self) -> bool {
        matches!(
            self.host.to_ascii_lowercase().as_str(),
            "127.0.0.1" | "localhost" | "::1"
        )
    }

    pub fn resolve_redirect(&self, location: &str) -> io::Result<String> {
        let loc = location.trim();
        if loc.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "empty redirect Location"));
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

    if !is_dns_tun_active() {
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

pub fn decompress_http_body(raw: &[u8], content_encoding: Option<&str>) -> io::Result<Vec<u8>> {
    let enc = content_encoding
        .unwrap_or("")
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    if enc == "gzip" || enc == "x-gzip" || (enc.is_empty() && raw.starts_with(&[0x1f, 0x8b])) {
        let mut out = Vec::new();
        GzDecoder::new(raw)
            .take(MAX_HTTP_FETCH_BYTES as u64)
            .read_to_end(&mut out)?;
        return Ok(out);
    }

    if enc == "br" {
        let mut out = Vec::new();
        brotli::Decompressor::new(raw, 4096)
            .take(MAX_HTTP_FETCH_BYTES as u64)
            .read_to_end(&mut out)?;
        return Ok(out);
    }

    if enc == "deflate" {
        let mut out = Vec::new();
        if ZlibDecoder::new(raw)
            .take(MAX_HTTP_FETCH_BYTES as u64)
            .read_to_end(&mut out)
            .is_ok()
        {
            return Ok(out);
        }
        out.clear();
        DeflateDecoder::new(raw)
            .take(MAX_HTTP_FETCH_BYTES as u64)
            .read_to_end(&mut out)?;
        return Ok(out);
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
        .take(MAX_HTTP_FETCH_BYTES as u64)
        .read_to_end(&mut raw_resp)
        .await?;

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
        decode_chunked_body(body_slice)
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
    for hop in 0..=max_redirects {
        let parsed = ParsedHttpUrl::parse(&cur_url)?;
        if !parsed.is_https && !parsed.is_loopback() && !allow_plain_http {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "已拦截不安全的明文 http:// 远程订阅/规则源，请改用 https:// 以防中间人篡改",
            ));
        }

        let fut = async {
            let stream = connect_stream(parsed.clone()).await?;
            exchange_http_over_stream(stream, &parsed, user_agent, skip_tls_verify).await
        };
        let (status, headers, raw_body) = tokio::time::timeout(hop_timeout, fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("HTTP request timed out ({cur_url})")))??;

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
    for raw_line in raw.lines() {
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
            let ips = resolve_real_public_ips(dns, &parsed.host).await?;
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
        format!("unable to fetch remote ruleset: {url}"),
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
            let ips = resolve_real_public_ips(dns, &parsed.host).await?;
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

    #[test]
    fn test_parsed_http_url_and_decompression() {
        let u = ParsedHttpUrl::parse("https://liangxin.xyz/api/v1/liangxin?OwO=fffd9c3997ec207415808ccdb9dcc832#LiangXin")
            .unwrap();
        assert!(u.is_https);
        assert_eq!(u.host, "liangxin.xyz");
        assert_eq!(u.port, 443);
        assert_eq!(u.authority, "liangxin.xyz");
        assert_eq!(u.path_and_query, "/api/v1/liangxin?OwO=fffd9c3997ec207415808ccdb9dcc832");
        assert_eq!(u.fragment.as_deref(), Some("LiangXin"));
        assert!(is_html_payload(Some("text/html; charset=UTF-8"), "<!DOCTYPE html><html><body>403</body></html>"));
        assert!(!is_html_payload(Some("text/yaml"), "proxies:\n  - name: HK\n"));
    }
}
