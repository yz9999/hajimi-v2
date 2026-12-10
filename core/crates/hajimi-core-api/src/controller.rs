//! Real Async `ExternalController` Loopback HTTP Server (`127.0.0.1:6171` + `/v1/*` Surge/Hajimi REST API).
//! Implements all routes from `yz9999/hajimi` (`Sources/HajimiCore/ExternalController.swift`):
//! - `GET/POST /v1/outbound`, `GET/POST /v1/outbound/global`
//! - `GET /v1/policies`, `GET /v1/policy_groups`, `GET/POST /v1/policy_groups/select`
//! - `POST /v1/policy_groups/test`, `GET /v1/policy_groups/test_results`
//! - `GET /v1/traffic`, `GET /v1/requests/active`, `GET /v1/requests/recent`, `POST /v1/requests/kill`
//! - `GET /v1/profiles/current`, `POST /v1/profiles/reload`, `POST /v1/subscriptions/import`
//! - `GET /v1/dns`, `POST /v1/dns/flush`, `GET /v1/logs`

use crate::RuntimeEngine;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};

/// Maximum accepted request body (C6): larger bodies are rejected with `413` instead of being truncated.
const MAX_BODY_BYTES: usize = 1_048_576;
/// Maximum accepted request header block.
const MAX_HEADER_BYTES: usize = 65_536;
/// Header + body read deadline to defeat slowloris-style connection hoarding (C6).
const READ_TIMEOUT: Duration = Duration::from_secs(3);
/// Default route execution deadline.
const SHORT_OP_TIMEOUT: Duration = Duration::from_secs(10);
/// Extended route execution deadline for remote network fetches & full-matrix latency tests.
const LONG_OP_TIMEOUT: Duration = Duration::from_secs(60);
/// Maximum number of concurrently served controller connections (C6).
const MAX_CONCURRENT_CONNS: usize = 32;

#[derive(Debug, PartialEq, Eq)]
pub enum ControllerAuthStatus {
    Allowed,
    ForbiddenQueryKeyLeak,
    UnauthorizedInvalidKey,
    ForbiddenDnsRebindingHost,
    ForbiddenCsrfOrigin,
    /// State-changing request without `Content-Type: application/json` (C7).
    UnsupportedMediaType,
}

/// Returns true when `ip` is a loopback address (including IPv4-mapped `::ffff:127.x.y.z`).
pub fn is_loopback_peer(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.to_ipv4_mapped().map(|m| m.is_loopback()).unwrap_or(false),
    }
}

/// P0-4: the controller must never listen beyond loopback. Non-loopback bind requests are
/// rewritten to `127.0.0.1:<same port>`. Returns `(effective_addr, was_rewritten)`.
pub fn enforce_loopback_bind(requested: SocketAddr) -> (SocketAddr, bool) {
    if is_loopback_peer(requested.ip()) {
        (requested, false)
    } else {
        (SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), requested.port()), true)
    }
}

/// Generates a 256-bit controller key from OS randomness, hex-encoded (64 chars).
/// Replaces the former predictable `blake3(pid + nanos)` derivation (P0-4).
fn generate_controller_key() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub struct ExternalControllerGuard {
    pub raw_key_str: String,
    expected_key: Vec<u8>,
    allowed_hosts: Vec<String>,
}

impl ExternalControllerGuard {
    pub fn new(bind_addr: &str, secret_key: &str) -> Self {
        let port = bind_addr
            .parse::<SocketAddr>()
            .map(|sa| sa.port().to_string())
            .unwrap_or_else(|_| {
                bind_addr
                    .rsplit_once(':')
                    .map(|(_, p)| p.to_string())
                    .unwrap_or_else(|| "6171".to_string())
            });
        let mut allowed_hosts = vec![
            format!("127.0.0.1:{port}"),
            format!("[::1]:{port}"),
            format!("localhost:{port}"),
        ];
        // A Host / Origin without an explicit port means port 80, so the port-less forms are only
        // valid when the controller really listens on port 80 (exact allowlist, C7).
        if port == "80" {
            allowed_hosts.push("127.0.0.1".to_string());
            allowed_hosts.push("localhost".to_string());
            allowed_hosts.push("[::1]".to_string());
        }
        let clean_key = secret_key.trim();
        Self {
            raw_key_str: clean_key.to_string(),
            expected_key: clean_key.as_bytes().to_vec(),
            allowed_hosts,
        }
    }

    /// Constant-time check for whether the request carries the configured `X-Key` header.
    pub fn has_valid_key(&self, headers: &HashMap<String, String>) -> bool {
        if self.expected_key.is_empty() {
            return true;
        }
        let provided = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("x-key"))
            .map(|(_, v)| v.as_bytes())
            .unwrap_or(&[]);
        provided.len() == self.expected_key.len() && provided.ct_eq(&self.expected_key).unwrap_u8() == 1
    }

    /// The `Host` header must be present, non-empty and match the allowlist exactly
    /// (DNS-rebinding protection; an empty/missing Host is rejected).
    pub fn host_allowed(&self, headers: &HashMap<String, String>) -> bool {
        let host = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.trim().to_ascii_lowercase())
            .unwrap_or_default();
        !host.is_empty() && self.allowed_hosts.iter().any(|h| h == &host)
    }

    /// Parses an `Origin` value (`scheme://host[:port]`) and compares the authority exactly against
    /// the allowlist. Replaces the old `starts_with("http://localhost")` check which also accepted
    /// `http://localhost.evil.com` (C7). `null` / opaque / non-http origins are rejected.
    pub fn origin_allowed(&self, origin: &str) -> bool {
        let o = origin.trim().to_ascii_lowercase();
        let Some(authority) = o.strip_prefix("http://") else {
            return false;
        };
        if authority.is_empty() || authority.contains(['/', '?', '#', '@', ' ']) {
            return false;
        }
        self.allowed_hosts.iter().any(|h| h == authority)
    }

    pub fn verify_request(
        &self,
        method: &str,
        raw_uri: &str,
        headers: &HashMap<String, String>,
    ) -> ControllerAuthStatus {
        if let Some((_, query)) = raw_uri.split_once('?') {
            for pair in query.split('&') {
                let k = pair.split('=').next().unwrap_or("");
                if k.eq_ignore_ascii_case("x-key") || k.eq_ignore_ascii_case("secret") {
                    return ControllerAuthStatus::ForbiddenQueryKeyLeak;
                }
            }
        }

        if !self.host_allowed(headers) {
            return ControllerAuthStatus::ForbiddenDnsRebindingHost;
        }

        if matches!(method.to_ascii_uppercase().as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
            if let Some((_, sfs)) = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("sec-fetch-site")) {
                let v = sfs.trim().to_ascii_lowercase();
                if v != "none" && v != "same-origin" {
                    return ControllerAuthStatus::ForbiddenCsrfOrigin;
                }
            }
            if let Some((_, origin)) = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("origin")) {
                if !origin.trim().is_empty() && !self.origin_allowed(origin) {
                    return ControllerAuthStatus::ForbiddenCsrfOrigin;
                }
            }
            // C7: a missing Content-Type is no longer treated as acceptable. Only
            // `application/json` (optionally with parameters such as `; charset=utf-8`) passes,
            // which also forces browsers into a CORS preflight for cross-origin requests.
            let ctype_ok = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .map(|(_, v)| {
                    v.split(';')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .eq_ignore_ascii_case("application/json")
                })
                .unwrap_or(false);
            if !ctype_ok {
                return ControllerAuthStatus::UnsupportedMediaType;
            }
        }

        if !self.has_valid_key(headers) {
            return ControllerAuthStatus::UnauthorizedInvalidKey;
        }

        ControllerAuthStatus::Allowed
    }
}

pub async fn spawn_controller_http_server(
    bind_sa: SocketAddr,
    secret_key: String,
    engine: Arc<RuntimeEngine>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<SocketAddr> {
    // P0-4: refuse to expose the controller on a non-loopback interface (e.g. an
    // `external-controller: 0.0.0.0:9090` smuggled in by a profile). Fall back to 127.0.0.1.
    let (bind_sa, rewritten) = enforce_loopback_bind(bind_sa);
    if rewritten {
        eprintln!("[hajimi] ExternalController: refusing non-loopback bind address, falling back to {bind_sa}");
        crate::klog!(
            engine,
            "WARN",
            "ExternalController refused non-loopback bind address; falling back to {bind_sa}"
        );
    }
    let listener = TcpListener::bind(bind_sa).await?;
    let local_sa = listener.local_addr()?;
    let effective_key = if secret_key.trim().is_empty() {
        generate_controller_key()
    } else {
        secret_key
    };
    let guard = Arc::new(ExternalControllerGuard::new(&local_sa.to_string(), &effective_key));
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                acc = listener.accept() => {
                    if let Ok((stream, peer)) = acc {
                        // Every route (including `GET /`, which embeds the key) is served to
                        // loopback peers only; the peer address comes from the socket, not headers.
                        if !is_loopback_peer(peer.ip()) {
                            drop(stream);
                            continue;
                        }
                        // Concurrency cap: excess connections are closed immediately (no queueing).
                        let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let g = guard.clone();
                        let eng = engine.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = serve_one_http_conn(stream, g, eng).await;
                        });
                    }
                }
            }
        }
    });

    Ok(local_sa)
}

async fn serve_one_http_conn(
    mut stream: TcpStream,
    guard: Arc<ExternalControllerGuard>,
    engine: Arc<RuntimeEngine>,
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let hdr_end = match tokio::time::timeout(READ_TIMEOUT, async {
        loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Ok::<Option<usize>, std::io::Error>(None);
            }
            let prev_len = buf.len();
            buf.extend_from_slice(&tmp[..n]);
            let scan_start = prev_len.saturating_sub(3);
            if let Some(rel) = buf[scan_start..].windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok(Some(scan_start + rel + 4));
            }
            if buf.len() > MAX_HEADER_BYTES {
                return Ok(Some(usize::MAX));
            }
        }
    })
    .await
    {
        Ok(Ok(Some(usize::MAX))) => {
            return write_json_resp(&mut stream, 431, json!({"error": "request header too large"})).await;
        }
        Ok(Ok(Some(pos))) => pos,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(e)) => return Err(e),
        Err(_) => return Ok(()),
    };

    let head = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("");
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method = parts[0].to_ascii_uppercase();
    let raw_uri = parts[1];

    let mut headers = HashMap::new();
    let mut content_len = 0usize;
    let mut bad_framing = false;
    for l in lines {
        if l.is_empty() {
            continue;
        }
        if let Some((k, v)) = l.split_once(':') {
            // RFC 9112 §5.1: reject whitespace inside field-name (or between field-name and colon)
            // to block HTTP request smuggling / ambiguous header normalization.
            if k.is_empty() || k.chars().any(|c| c.is_ascii_whitespace() || c.is_ascii_control()) {
                bad_framing = true;
                break;
            }
            let key = k.to_ascii_lowercase();
            let val = v.trim().to_string();
            if matches!(
                key.as_str(),
                "host"
                    | "content-length"
                    | "transfer-encoding"
                    | "origin"
                    | "sec-fetch-site"
                    | "content-type"
                    | "x-key"
            ) && headers.contains_key(&key)
            {
                bad_framing = true;
                break;
            }
            if key == "content-length" {
                match val.parse::<usize>() {
                    Ok(n) => content_len = n,
                    Err(_) => bad_framing = true,
                }
            } else if key == "transfer-encoding" {
                // Chunked bodies are not supported by this minimal server; reject explicitly
                // instead of silently treating the body as empty.
                bad_framing = true;
            }
            headers.insert(key, val);
        } else {
            bad_framing = true;
            break;
        }
    }

    if bad_framing {
        return write_json_resp(&mut stream, 400, json!({"error": "invalid or unsupported request framing"})).await;
    }
    // C6: oversized bodies are rejected with 413 instead of being truncated and parsed as `{}`.
    if content_len > MAX_BODY_BYTES {
        return write_json_resp(&mut stream, 413, json!({"error": "request body too large (max 1 MiB)"})).await;
    }
    let body_end = hdr_end + content_len;
    if buf.len() < body_end {
        match tokio::time::timeout(READ_TIMEOUT, async {
            while buf.len() < body_end {
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    return Ok::<bool, std::io::Error>(false);
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            Ok(true)
        })
        .await
        {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) | Err(_) => {
                return write_json_resp(&mut stream, 400, json!({"error": "incomplete request body"})).await;
            }
            Ok(Err(e)) => return Err(e),
        }
    }
    let body_slice = &buf[hdr_end..body_end];

    if method == "GET" && (raw_uri == "/" || raw_uri == "/index.html") {
        // Host must be present and exactly allow-listed (empty Host no longer passes).
        if !guard.host_allowed(&headers) {
            return write_json_resp(&mut stream, 403, json!({"error": "forbidden host"})).await;
        }
        if let Some((_, sfs)) = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("sec-fetch-site")) {
            let v = sfs.trim().to_ascii_lowercase();
            if v != "none" && v != "same-origin" {
                return write_json_resp(&mut stream, 403, json!({"error": "cross-site framing forbidden"})).await;
            }
        }
        // SEC-C01: Never expose `raw_key_str` to unauthenticated `GET /` requests!
        // Callers without a valid `X-Key` receive an empty bootstrap key and enter `X-Key` in WebUI.
        let bootstrap_key = if guard.has_valid_key(&headers) {
            guard.raw_key_str.as_str()
        } else {
            ""
        };
        let html = crate::webui::render_control_center_html(bootstrap_key);
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nX-Frame-Options: DENY\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            html.len()
        );
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(html.as_bytes()).await?;
        return stream.flush().await;
    }

    match guard.verify_request(&method, raw_uri, &headers) {
        ControllerAuthStatus::Allowed => {}
        ControllerAuthStatus::UnauthorizedInvalidKey => {
            return write_json_resp(&mut stream, 401, json!({"error": "invalid key"})).await;
        }
        ControllerAuthStatus::UnsupportedMediaType => {
            return write_json_resp(&mut stream, 415, json!({"error": "Content-Type must be application/json"})).await;
        }
        _ => {
            return write_json_resp(&mut stream, 403, json!({"error": "forbidden by controller security guard"})).await;
        }
    }

    let (path, query_str) = match raw_uri.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw_uri, ""),
    };
    // An empty body is treated as `{}` (e.g. `POST /v1/dns/flush`), but a non-empty body that is not
    // a valid JSON object is rejected with 400 instead of silently becoming `{}` (C6).
    let body_json: Value = if body_slice.iter().all(|b| b.is_ascii_whitespace()) {
        json!({})
    } else {
        match serde_json::from_slice::<Value>(body_slice) {
            Ok(v) if v.is_object() => v,
            _ => {
                return write_json_resp(&mut stream, 400, json!({"error": "invalid JSON body"})).await;
            }
        }
    };

    let op_timeout = match path {
        "/v1/subscriptions/import" | "/v1/rulesets/refresh" | "/v1/policy_groups/test" => LONG_OP_TIMEOUT,
        _ => SHORT_OP_TIMEOUT,
    };
    let (status, payload) = match tokio::time::timeout(op_timeout, dispatch_v1_route(&method, path, query_str, body_json, &engine)).await {
        Ok(res) => res,
        Err(_) => (504, json!({"error": "controller operation timed out"})),
    };
    write_json_resp(&mut stream, status, payload).await
}

async fn dispatch_v1_route(
    method: &str,
    path: &str,
    query: &str,
    body: Value,
    engine: &Arc<RuntimeEngine>,
) -> (u16, Value) {
    match (method, path) {
        ("GET", "/v1/outbound") => (200, json!({ "mode": engine.outbound_mode() })),
        ("POST", "/v1/outbound") => {
            if let Some(m) = body.get("mode").and_then(|v| v.as_str()) {
                engine.set_outbound_mode(m);
                (200, json!({ "mode": engine.outbound_mode() }))
            } else {
                (400, json!({ "error": "missing mode" }))
            }
        }
        ("GET", "/v1/outbound/global") => (200, json!({ "policy": engine.global_policy() })),
        ("POST", "/v1/outbound/global") => {
            if let Some(p) = body.get("policy").and_then(|v| v.as_str()) {
                engine.set_global_policy(p);
                (200, json!({ "policy": p }))
            } else {
                (400, json!({ "error": "missing policy" }))
            }
        }
        ("GET", "/v1/policies") | ("GET", "/proxies") => (200, engine.policies_json()),
        ("GET", "/v1/policy_groups") => (200, engine.policy_groups_json()),
        ("POST", "/v1/policy_groups/select") => {
            let g = body.get("group_name").and_then(|v| v.as_str()).unwrap_or("Proxy");
            let Some(p) = body
                .get("policy")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            else {
                return (400, json!({ "error": "missing policy" }));
            };
            if engine.select_group_policy(g, p) {
                (200, json!({ "group": g, "policy": p }))
            } else {
                (404, json!({ "error": "unknown group or policy" }))
            }
        }
        ("POST", "/v1/policy_groups/test") => {
            let results = engine.probe_all_nodes_latency().await;
            (200, json!({ "latencies_ms": results }))
        }
        ("GET", "/v1/policy_groups/test_results") => (200, json!({ "latencies_ms": engine.cached_latencies() })),
        ("GET", "/v1/traffic") => {
            let snap = engine.snapshot();
            (
                200,
                json!({
                    "up_bps": snap.uplink_bytes_per_sec,
                    "down_bps": snap.downlink_bytes_per_sec,
                    "in": snap.total_downlink_bytes,
                    "out": snap.total_uplink_bytes,
                    "connector": snap.active_tcp_sessions,
                    "state": snap.runtime_state,
                }),
            )
        }
        ("GET", "/v1/requests/active") => (200, json!({ "requests": engine.active_connections_json() })),
        ("GET", "/v1/requests/recent") => (200, json!({ "requests": engine.recent_connections_json() })),
        ("POST", "/v1/requests/kill") => {
            let Some(id) = body.get("id").and_then(|v| v.as_u64()) else {
                return (400, json!({ "error": "missing id" }));
            };
            if engine.kill_connection(id) {
                (200, json!({ "result": "killed" }))
            } else {
                (404, json!({ "error": "unknown connection id" }))
            }
        }
        ("GET", "/v1/profiles/current") => (200, engine.current_profile_json()),
        ("POST", "/v1/profiles/reload") => {
            if let Some(conf_text) = body.get("config_text").and_then(|v| v.as_str()) {
                match engine.reload(conf_text) {
                    Ok(()) => (200, json!({ "result": "reloaded" })),
                    Err(e) => (400, json!({ "error": e })),
                }
            } else {
                // C6: previously answered "reloaded" without doing anything.
                (400, json!({ "error": "missing config_text" }))
            }
        }
        ("POST", "/v1/subscriptions/import") => {
            if let Some(url) = body
                .get("url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                match engine.fetch_and_import_subscription(url).await {
                    Ok(res) => (
                        200,
                        json!({
                            "imported_nodes": res.proxy_count,
                            "rule_count": res.rule_count,
                            "format": res.format_label,
                            "suggested_filename": res.suggested_filename,
                            "user_agent": res.user_agent,
                            "via_proxy": res.via_proxy,
                        }),
                    ),
                    Err(e) => (502, json!({ "error": e })),
                }
            } else if let Some(raw) = body.get("content").and_then(|v| v.as_str()) {
                let count = engine.import_subscription_content(raw);
                (200, json!({ "imported_nodes": count }))
            } else {
                (400, json!({ "error": "missing url or content" }))
            }
        }
        ("POST", "/v1/dns/flush") => {
            engine.flush_dns();
            (200, json!({ "result": "flushed" }))
        }
        ("GET", "/v1/diagnostics/network") => {
            let snap = engine.network_environment_json();
            (200, snap)
        }
        ("POST", "/v1/rulesets/refresh") => {
            let loaded = engine.refresh_remote_rulesets_now().await;
            (200, json!({ "refreshed_rulesets": loaded }))
        }
        ("GET", "/v1/logs") => {
            let _ = query;
            let en = engine.is_core_log_enabled();
            (
                200,
                json!({
                    "enabled": en,
                    "logs": if en { engine.recent_logs() } else { Vec::new() },
                    "entries": if en { engine.structured_logs() } else { Vec::new() },
                    "clear_epoch": engine.log_clear_epoch(),
                    "revision": engine.log_revision(),
                }),
            )
        }
        ("POST", "/v1/logs/enabled") => {
            let Some(en) = body.get("enabled").and_then(|x| x.as_bool()) else {
                return (400, json!({ "error": "missing boolean 'enabled'" }));
            };
            engine.set_core_log_enabled(en);
            (200, json!({ "enabled": engine.is_core_log_enabled() }))
        }
        ("POST", "/v1/logs/clear") => {
            engine.clear_logs();
            (200, json!({ "result": "cleared" }))
        }
        _ => (404, json!({ "error": "unknown endpoint" })),
    }
}

async fn write_json_resp(stream: &mut TcpStream, status: u16, body: Value) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        504 => "Gateway Timeout",
        _ => "Error",
    };
    let bytes = serde_json::to_vec(&body).unwrap_or_default();
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_headers(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn test_loopback_peer_and_bind_enforcement() {
        assert!(is_loopback_peer("127.0.0.1".parse().unwrap()));
        assert!(is_loopback_peer("127.0.0.42".parse().unwrap()));
        assert!(is_loopback_peer("::1".parse().unwrap()));
        assert!(is_loopback_peer("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_loopback_peer("0.0.0.0".parse().unwrap()));
        assert!(!is_loopback_peer("192.168.1.10".parse().unwrap()));
        assert!(!is_loopback_peer("::ffff:10.0.0.1".parse().unwrap()));

        let (rewritten_sa, was_rewritten) = enforce_loopback_bind("0.0.0.0:9090".parse().unwrap());
        assert!(was_rewritten);
        assert_eq!(rewritten_sa, "127.0.0.1:9090".parse::<SocketAddr>().unwrap());

        let (kept_sa, kept_flag) = enforce_loopback_bind("[::1]:6171".parse().unwrap());
        assert!(!kept_flag);
        assert_eq!(kept_sa, "[::1]:6171".parse::<SocketAddr>().unwrap());

        let k1 = generate_controller_key();
        let k2 = generate_controller_key();
        assert_eq!(k1.len(), 64);
        assert_ne!(k1, k2);
    }

    #[test]
    fn test_verify_request_host_origin_csrf_content_type_and_key() {
        let guard = ExternalControllerGuard::new("127.0.0.1:6171", "top-secret-key");

        // Missing or empty Host rejected (DNS rebinding guard)
        assert_eq!(
            guard.verify_request("GET", "/v1/traffic", &make_headers(&[("x-key", "top-secret-key")])),
            ControllerAuthStatus::ForbiddenDnsRebindingHost
        );
        assert_eq!(
            guard.verify_request(
                "GET",
                "/v1/traffic",
                &make_headers(&[("host", ""), ("x-key", "top-secret-key")])
            ),
            ControllerAuthStatus::ForbiddenDnsRebindingHost
        );
        // Port-less Host on non-80 port rejected
        assert_eq!(
            guard.verify_request(
                "GET",
                "/v1/traffic",
                &make_headers(&[("host", "127.0.0.1"), ("x-key", "top-secret-key")])
            ),
            ControllerAuthStatus::ForbiddenDnsRebindingHost
        );

        // Query key leak rejected
        assert_eq!(
            guard.verify_request(
                "GET",
                "/v1/traffic?secret=top-secret-key",
                &make_headers(&[("host", "127.0.0.1:6171"), ("x-key", "top-secret-key")])
            ),
            ControllerAuthStatus::ForbiddenQueryKeyLeak
        );

        // Subdomain Origin bypass (`http://localhost.evil.com:6171`) and `null` Origin rejected (C7)
        for bad_origin in [
            "http://localhost.evil.com:6171",
            "http://127.0.0.1.evil.com:6171",
            "http://localhost:9999",
            "https://localhost:6171",
            "null",
        ] {
            let hdrs = make_headers(&[
                ("host", "127.0.0.1:6171"),
                ("origin", bad_origin),
                ("content-type", "application/json"),
                ("x-key", "top-secret-key"),
            ]);
            assert_eq!(
                guard.verify_request("POST", "/v1/outbound", &hdrs),
                ControllerAuthStatus::ForbiddenCsrfOrigin,
                "bad origin {bad_origin} must be rejected"
            );
        }

        // Cross-site Sec-Fetch-Site rejected
        assert_eq!(
            guard.verify_request(
                "POST",
                "/v1/outbound",
                &make_headers(&[
                    ("host", "127.0.0.1:6171"),
                    ("sec-fetch-site", "cross-site"),
                    ("content-type", "application/json"),
                    ("x-key", "top-secret-key"),
                ])
            ),
            ControllerAuthStatus::ForbiddenCsrfOrigin
        );

        // POST without Content-Type: application/json rejected (415)
        assert_eq!(
            guard.verify_request(
                "POST",
                "/v1/dns/flush",
                &make_headers(&[("host", "127.0.0.1:6171"), ("x-key", "top-secret-key")])
            ),
            ControllerAuthStatus::UnsupportedMediaType
        );

        // Wrong X-Key rejected
        assert_eq!(
            guard.verify_request(
                "POST",
                "/v1/dns/flush",
                &make_headers(&[
                    ("host", "127.0.0.1:6171"),
                    ("content-type", "application/json"),
                    ("x-key", "wrong-key"),
                ])
            ),
            ControllerAuthStatus::UnauthorizedInvalidKey
        );

        // Valid POST with exact Origin and Content-Type parameter passes
        assert_eq!(
            guard.verify_request(
                "POST",
                "/v1/outbound",
                &make_headers(&[
                    ("host", "localhost:6171"),
                    ("origin", "http://localhost:6171"),
                    ("sec-fetch-site", "same-origin"),
                    ("content-type", "application/json; charset=utf-8"),
                    ("x-key", "top-secret-key"),
                ])
            ),
            ControllerAuthStatus::Allowed
        );
    }

    #[tokio::test]
    async fn test_controller_server_413_400_415_and_xss_safe_root() {
        let eng = RuntimeEngine::new();
        let (tx, rx) = watch::channel(false);
        let xss_key = "</script><script>alert(1)</script>";
        // Request non-loopback 0.0.0.0:0 -> must automatically rewrite to 127.0.0.1:<ephemeral>
        let bound = spawn_controller_http_server(
            "0.0.0.0:0".parse().unwrap(),
            xss_key.to_string(),
            eng,
            rx,
        )
        .await
        .unwrap();
        assert!(bound.ip().is_loopback());

        let send_raw = |raw_req: String| async move {
            let mut s = TcpStream::connect(bound).await.unwrap();
            s.write_all(raw_req.as_bytes()).await.unwrap();
            let _ = s.shutdown().await;
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.unwrap();
            String::from_utf8_lossy(&resp).into_owned()
        };

        // 1. Oversized Content-Length (> 1 MiB) -> 413
        let r413 = send_raw(format!(
            "POST /v1/profiles/reload HTTP/1.1\r\nHost: {bound}\r\nContent-Type: application/json\r\nX-Key: {xss_key}\r\nContent-Length: 2000000\r\n\r\n"
        ))
        .await;
        assert!(r413.starts_with("HTTP/1.1 413 "), "expected 413, got: {r413}");

        // 2. Malformed JSON body -> 400
        let bad_body = "{not_valid_json";
        let r400 = send_raw(format!(
            "POST /v1/outbound HTTP/1.1\r\nHost: {bound}\r\nContent-Type: application/json\r\nX-Key: {xss_key}\r\nContent-Length: {}\r\n\r\n{bad_body}",
            bad_body.len()
        ))
        .await;
        assert!(r400.starts_with("HTTP/1.1 400 "), "expected 400, got: {r400}");

        // 3. Missing Content-Type on POST -> 415
        let r415 = send_raw(format!(
            "POST /v1/dns/flush HTTP/1.1\r\nHost: {bound}\r\nX-Key: {xss_key}\r\nContent-Length: 2\r\n\r\n{{}}"
        ))
        .await;
        assert!(r415.starts_with("HTTP/1.1 415 "), "expected 415, got: {r415}");

        // 4. GET / without Host -> 403; unauthenticated GET / -> 200 WITHOUT leaking secret key (SEC-C01)
        let r_no_host = send_raw("GET / HTTP/1.1\r\n\r\n".to_string()).await;
        assert!(r_no_host.starts_with("HTTP/1.1 403 "));

        let r_root_unauth = send_raw(format!("GET / HTTP/1.1\r\nHost: {bound}\r\n\r\n")).await;
        assert!(r_root_unauth.starts_with("HTTP/1.1 200 "));
        assert!(
            !r_root_unauth.contains("alert(1)"),
            "SEC-C01: unauthenticated GET / must never leak controller API_KEY"
        );
        assert!(r_root_unauth.contains("const API_KEY = \"\";"));

        // 5. Authenticated GET / with valid X-Key -> 200 with XSS-escaped key
        let r_root_auth = send_raw(format!(
            "GET / HTTP/1.1\r\nHost: {bound}\r\nX-Key: {xss_key}\r\n\r\n"
        ))
        .await;
        assert!(r_root_auth.starts_with("HTTP/1.1 200 "));
        assert!(!r_root_auth.contains("</script><script>alert(1)"));
        assert!(r_root_auth.contains("\\u003c/script\\u003e\\u003cscript\\u003ealert(1)\\u003c/script\\u003e"));

        // 6. Duplicate security-critical header rejected -> 400
        let r_dup = send_raw(format!(
            "GET /v1/traffic HTTP/1.1\r\nHost: {bound}\r\nX-Key: wrong\r\nX-Key: {xss_key}\r\n\r\n"
        ))
        .await;
        assert!(r_dup.starts_with("HTTP/1.1 400 "), "expected 400 on duplicate X-Key, got: {r_dup}");

        let _ = tx.send(true);
    }
}
