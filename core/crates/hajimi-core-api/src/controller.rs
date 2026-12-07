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
use std::net::SocketAddr;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

#[derive(Debug, PartialEq, Eq)]
pub enum ControllerAuthStatus {
    Allowed,
    ForbiddenQueryKeyLeak,
    UnauthorizedInvalidKey,
    ForbiddenDnsRebindingHost,
    ForbiddenCsrfOrigin,
}

pub struct ExternalControllerGuard {
    pub raw_key_str: String,
    expected_key: Vec<u8>,
    allowed_hosts: Vec<String>,
}

impl ExternalControllerGuard {
    pub fn new(bind_addr: &str, secret_key: &str) -> Self {
        let port = bind_addr.rsplit_once(':').map(|(_, p)| p).unwrap_or("6171");
        Self {
            raw_key_str: secret_key.to_string(),
            expected_key: secret_key.as_bytes().to_vec(),
            allowed_hosts: vec![
                format!("127.0.0.1:{port}"),
                format!("[::1]:{port}"),
                format!("localhost:{port}"),
                "127.0.0.1".to_string(),
                "localhost".to_string(),
                "[::1]".to_string(),
            ],
        }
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

        let host = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if !host.is_empty() && !self.allowed_hosts.iter().any(|h| h == &host) {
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
                let o = origin.trim().to_ascii_lowercase();
                if !o.is_empty() && !(o.starts_with("http://127.0.0.1") || o.starts_with("http://localhost") || o.starts_with("http://[::1]")) {
                    return ControllerAuthStatus::ForbiddenCsrfOrigin;
                }
            }
            let ctype_ok = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .map(|(_, v)| v.to_ascii_lowercase().starts_with("application/json"))
                .unwrap_or(true);
            if !ctype_ok {
                return ControllerAuthStatus::ForbiddenCsrfOrigin;
            }
        }

        if !self.expected_key.is_empty() {
            let provided = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("x-key"))
                .map(|(_, v)| v.as_bytes())
                .unwrap_or(&[]);
            if provided.len() != self.expected_key.len() || provided.ct_eq(&self.expected_key).unwrap_u8() != 1 {
                return ControllerAuthStatus::UnauthorizedInvalidKey;
            }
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
    let listener = TcpListener::bind(bind_sa).await?;
    let local_sa = listener.local_addr()?;
    let effective_key = if secret_key.trim().is_empty() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seed = format!("hajimi-ctrl-{}-{nanos}", std::process::id());
        blake3::hash(seed.as_bytes()).to_hex().as_str()[..32].to_string()
    } else {
        secret_key
    };
    let guard = Arc::new(ExternalControllerGuard::new(&local_sa.to_string(), &effective_key));

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                acc = listener.accept() => {
                    if let Ok((stream, _)) = acc {
                        let g = guard.clone();
                        let eng = engine.clone();
                        tokio::spawn(async move {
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
    let hdr_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if buf.len() > 65536 {
            return Ok(());
        }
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
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_len = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    while buf.len() < hdr_end + content_len && content_len <= 1_048_576 {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body_slice = &buf[hdr_end..(hdr_end + content_len).min(buf.len())];

    if method == "GET" && (raw_uri == "/" || raw_uri == "/index.html") {
        let host = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if !host.is_empty() && !guard.allowed_hosts.iter().any(|h| h == &host) {
            return write_json_resp(&mut stream, 403, json!({"error": "forbidden host"})).await;
        }
        if let Some((_, sfs)) = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("sec-fetch-site")) {
            let v = sfs.trim().to_ascii_lowercase();
            if v == "cross-site" {
                return write_json_resp(&mut stream, 403, json!({"error": "cross-site framing forbidden"})).await;
            }
        }
        let html = crate::webui::render_control_center_html(&guard.raw_key_str);
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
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
        _ => {
            return write_json_resp(&mut stream, 403, json!({"error": "forbidden by controller security guard"})).await;
        }
    }

    let (path, query_str) = match raw_uri.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw_uri, ""),
    };
    let body_json: Value = serde_json::from_slice(body_slice).unwrap_or_else(|_| json!({}));

    let (status, payload) = dispatch_v1_route(&method, path, query_str, body_json, &engine).await;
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
            let p = body.get("policy").and_then(|v| v.as_str()).unwrap_or("");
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
            let id = body.get("id").and_then(|v| v.as_u64()).unwrap_or(0);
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
                (200, json!({ "result": "reloaded" }))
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
            } else {
                let raw = body.get("content").and_then(|v| v.as_str()).unwrap_or("");
                let count = engine.import_subscription_content(raw);
                (200, json!({ "imported_nodes": count }))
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
