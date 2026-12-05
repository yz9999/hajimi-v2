//! Full Hajimi 18-Protocol Profile & Subscription Parser.
//! Supports BOTH Surge/Hajimi `.conf` (`[General]`, `[Proxy]`, `[Proxy Group]`, `[Rule]`)
//! AND Base64 / multi-line share URI subscriptions (`ss://`, `ssr://`, `vmess://`, `vless://`,
//! `trojan://`, `hy2://`, `hysteria://`, `tuic://`, `anytls://`, `snell://`, `wg://`, `socks5://`).

use base64::Engine;
use hajimi_protocol::pqc_tls::PqcPolicy;
use hajimi_protocol::quic_mux::{OutboundNodeSpec, OutboundProtocolKind, QuicVersionPolicy};
use hajimi_routing::{RoutingRule, RuleKind};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneralConfig {
    pub loglevel: String,
    pub socks_port: u16,
    pub http_port: u16,
    pub http_api: Option<String>,
    #[serde(skip)]
    pub http_api_key: Option<Zeroizing<String>>,
    pub dns_servers: Vec<String>,
    pub encrypted_dns_servers: Vec<String>,
    #[serde(default = "default_true_bool")]
    pub fake_ip_enabled: bool,
    #[serde(default)]
    pub ipv6_dns_enabled: bool,
    pub tun_enabled: bool,
    pub block_local_reflection: bool,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            loglevel: "info".to_string(),
            socks_port: 7891,
            http_port: 7890,
            http_api: Some("127.0.0.1:6171".to_string()),
            http_api_key: None,
            dns_servers: vec!["223.5.5.5".to_string(), "1.1.1.1".to_string()],
            encrypted_dns_servers: vec![
                "https://dns.cloudflare.com/dns-query".to_string(),
                "quic://dns.adguard-dns.com:853".to_string(),
            ],
            fake_ip_enabled: true,
            ipv6_dns_enabled: false,
            tun_enabled: false,
            block_local_reflection: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyGroupSpec {
    pub name: String,
    pub group_type: String,
    pub members: Vec<String>,
    #[serde(default)]
    pub test_url: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HajimiProfile {
    pub general: GeneralConfig,
    pub proxies: Vec<OutboundNodeSpec>,
    pub groups: HashMap<String, PolicyGroupSpec>,
    pub rules: Vec<RoutingRule>,
    #[serde(default)]
    pub rule_providers: HashMap<String, String>,
}

impl HajimiProfile {
    pub fn parse_conf(text: &str) -> Result<Self, String> {
        if crate::clash_yaml::looks_like_clash_yaml(text) {
            let (prof, _) = crate::clash_yaml::parse_clash_yaml_profile(text)?;
            return Ok(prof);
        }
        let mut profile = HajimiProfile::default();
        let mut section = "";
        let mut wg_sections: HashMap<String, BTreeMap<String, String>> = HashMap::new();

        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("//") || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = &line[1..line.len() - 1];
                continue;
            }
            match section {
                "General" => {
                    if let Some((k, v)) = line.split_once('=') {
                        let (key, val) = (k.trim(), v.trim());
                        match key {
                            "loglevel" => profile.general.loglevel = val.to_string(),
                            "socks-port" | "socks5-listen" | "socks-listen" => {
                                let port_str = val.rsplit_once(':').map(|(_, p)| p).unwrap_or(val).trim();
                                if let Ok(p) = port_str.parse::<u16>() {
                                    profile.general.socks_port = p;
                                }
                            }
                            "http-port" | "port" | "http-listen" => {
                                let port_str = val.rsplit_once(':').map(|(_, p)| p).unwrap_or(val).trim();
                                if let Ok(p) = port_str.parse::<u16>() {
                                    profile.general.http_port = p;
                                }
                            }
                            "http-api" => {
                                profile.general.http_api = if val.is_empty() { None } else { Some(val.to_string()) }
                            }
                            "http-api-key" => {
                                if !val.is_empty() {
                                    profile.general.http_api_key = Some(Zeroizing::new(val.to_string()));
                                }
                            }
                            "block-local-reflection" => {
                                profile.general.block_local_reflection = val.eq_ignore_ascii_case("true")
                            }
                            "dns-server" => {
                                profile.general.dns_servers = val
                                    .split(',')
                                    .map(|s| s.trim().to_string())
                                    .filter(|s| !s.is_empty())
                                    .collect();
                            }
                            "fake-ip" | "dns-fake-ip" => {
                                profile.general.fake_ip_enabled = !val.eq_ignore_ascii_case("false") && val != "0";
                            }
                            "ipv6" | "dns-ipv6" => {
                                profile.general.ipv6_dns_enabled = val.eq_ignore_ascii_case("true") || val == "1";
                            }
                            "encrypted-dns-server" => {
                                profile.general.encrypted_dns_servers = val
                                    .split(',')
                                    .map(|s| s.trim().to_string())
                                    .filter(|s| !s.is_empty())
                                    .collect();
                            }
                            _ => {}
                        }
                    }
                }
                "Proxy" => {
                    if let Some(node) = parse_surge_proxy_line(line)? {
                        profile.proxies.push(node);
                    }
                }
                "Proxy Group" => {
                    if let Some((gname, rhs)) = line.split_once('=') {
                        let parts: Vec<&str> = rhs.split(',').map(|s| s.trim()).collect();
                        if !parts.is_empty() {
                            let gtype = parts[0].to_ascii_lowercase();
                            let members: Vec<String> = parts[1..]
                                .iter()
                                .filter(|s| !s.contains('='))
                                .map(|s| (*s).to_string())
                                .collect();
                            let test_url = parts[1..]
                                .iter()
                                .find_map(|s| s.split_once('='))
                                .filter(|(k, _)| k.trim().eq_ignore_ascii_case("url"))
                                .map(|(_, v)| v.trim().to_string());
                            profile.groups.insert(
                                gname.trim().to_string(),
                                PolicyGroupSpec {
                                    name: gname.trim().to_string(),
                                    group_type: gtype,
                                    members,
                                    test_url,
                                },
                            );
                        }
                    }
                }
                "Rule" => {
                    if let Some(r) = crate::clash_yaml::parse_clash_or_surge_rule_line(line) {
                        profile.rules.push(r);
                        continue;
                    }
                    let parts: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
                    if parts.len() >= 2 {
                        match parts[0].to_ascii_uppercase().as_str() {
                            "DOMAIN" if parts.len() >= 3 => profile.rules.push(RoutingRule {
                                kind: RuleKind::Domain(parts[1].to_string()),
                                target_policy: parts[2].to_string(),
                            }),
                            "DOMAIN-SUFFIX" if parts.len() >= 3 => profile.rules.push(RoutingRule {
                                kind: RuleKind::DomainSuffix(parts[1].to_string()),
                                target_policy: parts[2].to_string(),
                            }),
                            "DOMAIN-KEYWORD" if parts.len() >= 3 => profile.rules.push(RoutingRule {
                                kind: RuleKind::DomainKeyword(parts[1].to_string()),
                                target_policy: parts[2].to_string(),
                            }),
                            "PROCESS-NAME" if parts.len() >= 3 => profile.rules.push(RoutingRule {
                                kind: RuleKind::ProcessName(parts[1].to_string()),
                                target_policy: parts[2].to_string(),
                            }),
                            "IP-CIDR" | "IP-CIDR6" if parts.len() >= 3 => {
                                if let Some((ip_s, pfx_s)) = parts[1].split_once('/') {
                                    if let (Ok(network), Ok(prefix_len)) = (ip_s.parse(), pfx_s.parse()) {
                                        profile.rules.push(RoutingRule {
                                            kind: RuleKind::IpCidr { network, prefix_len },
                                            target_policy: parts[2].to_string(),
                                        });
                                    }
                                }
                            }
                            "FINAL" => profile.rules.push(RoutingRule {
                                kind: RuleKind::Final,
                                target_policy: parts[1].to_string(),
                            }),
                            _ => {}
                        }
                    }
                }
                other_sec if other_sec.to_ascii_lowercase().starts_with("wireguard ") => {
                    let wg_name = other_sec[10..].trim().to_string();
                    let entry = wg_sections.entry(wg_name).or_default();
                    if let Some((k, v)) = line.split_once('=') {
                        let k_norm = k.trim().to_ascii_lowercase();
                        let v_trim = v.trim();
                        if k_norm == "peer" {
                            let inner = v_trim.trim_start_matches('(').trim_end_matches(')');
                            let mut items = Vec::new();
                            let mut cur = String::new();
                            let mut in_q = false;
                            for ch in inner.chars() {
                                if ch == '"' {
                                    in_q = !in_q;
                                    continue;
                                }
                                if ch == ',' && !in_q {
                                    items.push(cur.trim().to_string());
                                    cur.clear();
                                } else {
                                    cur.push(ch);
                                }
                            }
                            if !cur.trim().is_empty() {
                                items.push(cur.trim().to_string());
                            }
                            for pk_pv in &items {
                                if let Some((pk, pv)) = pk_pv.split_once('=') {
                                    let pk_n = pk.trim().to_ascii_lowercase();
                                    let pv_t = pv.trim();
                                    match pk_n.as_str() {
                                        "public-key" => { entry.insert("peer-public-key".to_string(), pv_t.to_string()); }
                                        "preshared-key" | "pre-shared-key" => { entry.insert("preshared-key".to_string(), pv_t.to_string()); }
                                        "endpoint" => { entry.insert("endpoint".to_string(), pv_t.to_string()); }
                                        _ => {}
                                    }
                                }
                            }
                        } else {
                            entry.insert(k_norm, v_trim.to_string());
                        }
                    }
                }
                _ => {}
            }
        }

        // Resolve Surge `[WireGuard <Name>]` section references (`section-name=WGTest`) onto WireGuard proxy nodes
        for node in &mut profile.proxies {
            if node.kind == OutboundProtocolKind::WireGuard {
                if let Some(sec_name) = node.extra.get("section-name").cloned() {
                    if let Some(wg_kv) = wg_sections.get(&sec_name) {
                        if let Some(ep) = wg_kv.get("endpoint") {
                            let ep_t = ep.trim();
                            if let Some((h, p_s)) = ep_t.strip_prefix('[').and_then(|s| s.rsplit_once("]:")) {
                                node.server = h.to_string();
                                if let Ok(p) = p_s.parse::<u16>() { node.port = p; }
                            } else if let Some((h, p_s)) = ep_t.rsplit_once(':') {
                                node.server = h.trim_matches(['[', ']']).to_string();
                                if let Ok(p) = p_s.parse::<u16>() { node.port = p; }
                            }
                        }
                        if let Some(pk) = wg_kv.get("private-key") {
                            node.credential = Some(pk.clone());
                            node.extra.insert("private-key".to_string(), pk.clone());
                        }
                        for (wk, wv) in wg_kv {
                            node.extra.entry(wk.clone()).or_insert_with(|| wv.clone());
                        }
                    }
                }
            }
        }

        if profile.groups.is_empty() && !profile.proxies.is_empty() {
            let mut members: Vec<String> = profile.proxies.iter().map(|p| p.name.clone()).collect();
            members.push("DIRECT".to_string());
            profile.groups.insert(
                "Proxy".to_string(),
                PolicyGroupSpec {
                    name: "Proxy".to_string(),
                    group_type: "select".to_string(),
                    members,
                    test_url: None,
                },
            );
        }
        Ok(profile)
    }

    pub fn parse_subscription_uris(raw: &str) -> Vec<OutboundNodeSpec> {
        let trimmed = raw.trim();
        if trimmed.starts_with('{') || trimmed.starts_with("//") || trimmed.starts_with("/*") {
            if let Some(qnode) = parse_qveil_jsonc_client_config(trimmed) {
                return vec![qnode];
            }
        }
        if crate::clash_yaml::looks_like_clash_yaml(trimmed) {
            if let Ok((prof, _)) = crate::clash_yaml::parse_clash_yaml_profile(trimmed) {
                if !prof.proxies.is_empty() {
                    return prof.proxies;
                }
            }
        }
        if !trimmed.contains("://") {
            let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
            if let Some(decoded_bytes) = decode_b64_flexible(&compact) {
                let decoded_str = String::from_utf8_lossy(&decoded_bytes);
                if crate::clash_yaml::looks_like_clash_yaml(&decoded_str) {
                    if let Ok((prof, _)) = crate::clash_yaml::parse_clash_yaml_profile(&decoded_str) {
                        if !prof.proxies.is_empty() {
                            return prof.proxies;
                        }
                    }
                }
            }
        }
        let decoded_cow = decode_b64_flexible(raw.trim())
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_else(|| raw.to_string());

        let mut out = Vec::new();
        for (idx, line) in decoded_cow.lines().enumerate() {
            let l = line.trim();
            if l.is_empty() {
                continue;
            }
            if let Some(node) = parse_single_share_uri(l, idx + 1) {
                out.push(node);
            }
        }
        out
    }
}

fn decode_b64_flexible(s: &str) -> Option<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(&clean)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&clean))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(&clean))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&clean))
        .ok()
}

fn blank_node(name: String, kind: OutboundProtocolKind, server: String, port: u16) -> OutboundNodeSpec {
    OutboundNodeSpec {
        name,
        kind,
        server,
        port,
        cipher: None,
        username: None,
        credential: None,
        uuid: None,
        tls: false,
        sni: None,
        skip_cert_verify: false,
        ws_path: None,
        pqc: PqcPolicy::Auto,
        quic_version: QuicVersionPolicy::Auto,
        quic_bit_greasing: true,
        dplpmtud_dontfrag: true,
        h2_ext_priority: true,
        extra: BTreeMap::new(),
    }
}

fn parse_surge_proxy_line(line: &str) -> Result<Option<OutboundNodeSpec>, String> {
    let Some((name, rhs)) = line.split_once('=') else {
        return Ok(None);
    };
    let parts: Vec<&str> = rhs.split(',').map(|s| s.trim()).collect();
    if parts.is_empty() {
        return Ok(None);
    }
    let proto_raw = parts[0].to_ascii_lowercase();
    if proto_raw == "direct" {
        return Ok(Some(blank_node(
            name.trim().to_string(),
            OutboundProtocolKind::Direct,
            "127.0.0.1".to_string(),
            0,
        )));
    }
    if (proto_raw == "wireguard" || proto_raw == "wg") && parts.len() >= 2 && parts[1].contains("section-name") {
        let mut node = blank_node(name.trim().to_string(), OutboundProtocolKind::WireGuard, "127.0.0.1".to_string(), 51820);
        for kv in &parts[1..] {
            if let Some((pk, pv)) = kv.split_once('=') {
                node.extra.insert(pk.trim().to_ascii_lowercase(), pv.trim().trim_matches('"').to_string());
            }
        }
        return Ok(Some(node));
    }
    if parts.len() < 3 {
        return Ok(None);
    }
    let kind = match proto_raw.as_str() {
        "qveil" => OutboundProtocolKind::QVeil,
        "hysteria2" | "hy2" => OutboundProtocolKind::Hysteria2,
        "hysteria" | "hy1" => OutboundProtocolKind::Hysteria,
        "tuic" | "tuic-v5" => OutboundProtocolKind::TuicV5,
        "trusttunnel" | "masque" => OutboundProtocolKind::TrustTunnelMasque,
        "vless" => OutboundProtocolKind::VlessRealityVision,
        "trojan" => OutboundProtocolKind::Trojan,
        "vmess" => OutboundProtocolKind::VmessAead,
        "ss2022" => OutboundProtocolKind::Shadowsocks2022,
        "ss" | "shadowsocks" => OutboundProtocolKind::ShadowsocksAead,
        "ssr" | "shadowsocksr" => OutboundProtocolKind::ShadowsocksR,
        "socks5" | "socks5-tls" => OutboundProtocolKind::Socks5Out,
        "http" | "https" => OutboundProtocolKind::HttpOut,
        "wireguard" | "wg" => OutboundProtocolKind::WireGuard,
        "ssh" => OutboundProtocolKind::SshV2,
        "snell" => OutboundProtocolKind::SnellV5,
        "anytls" => OutboundProtocolKind::AnyTls,
        "sudoku" => OutboundProtocolKind::Sudoku,
        "mieru" => OutboundProtocolKind::Mieru,
        _ => OutboundProtocolKind::Trojan,
    };
    let server = parts[1].trim_matches(['[', ']']).to_string();
    let port: u16 = parts[2].parse().map_err(|_| format!("invalid proxy port in '{line}'"))?;

    let mut node = blank_node(name.trim().to_string(), kind, server, port);
    node.tls = matches!(
        node.kind,
        OutboundProtocolKind::QVeil
            | OutboundProtocolKind::Trojan
            | OutboundProtocolKind::VlessRealityVision
            | OutboundProtocolKind::AnyTls
            | OutboundProtocolKind::TrustTunnelMasque
    ) || proto_raw == "https"
        || proto_raw == "socks5-tls";

    for kv in &parts[3..] {
        if let Some((pk, pv)) = kv.split_once('=') {
            let k = pk.trim().to_ascii_lowercase();
            let v = pv.trim().trim_matches('"');
            node.extra.insert(k.clone(), v.to_string());
            match k.as_str() {
                "encrypt-method" | "cipher" | "aead-method" => {
                    if v.starts_with("2022-blake3") {
                        node.kind = OutboundProtocolKind::Shadowsocks2022;
                    }
                    node.cipher = Some(v.to_string());
                }
                "password" | "psk" | "key" | "auth" | "auth-str" => {
                    node.credential = Some(v.to_string());
                }
                "username" | "user" => {
                    node.username = Some(v.to_string());
                    if matches!(
                        node.kind,
                        OutboundProtocolKind::VlessRealityVision
                            | OutboundProtocolKind::VmessAead
                            | OutboundProtocolKind::TuicV5
                    ) {
                        node.uuid = Some(v.to_string());
                        if node.credential.is_none() {
                            node.credential = Some(v.to_string());
                        }
                    }
                }
                "uuid" => {
                    node.uuid = Some(v.to_string());
                    if node.credential.is_none() {
                        node.credential = Some(v.to_string());
                    }
                }
                "tls" => node.tls = v.eq_ignore_ascii_case("true"),
                "sni" | "servername" => node.sni = Some(v.to_string()),
                "skip-cert-verify" => node.skip_cert_verify = v.eq_ignore_ascii_case("true"),
                "ws" if v.eq_ignore_ascii_case("true") => {
                    node.extra.insert("network".to_string(), "ws".to_string());
                    if node.ws_path.is_none() {
                        node.ws_path = Some("/".to_string());
                    }
                }
                "ws-path" => {
                    node.ws_path = Some(v.to_string());
                    node.extra.insert("network".to_string(), "ws".to_string());
                }
                "ws-headers" => {
                    for hp in v.split('|') {
                        if let Some((hk, hv)) = hp.split_once(':') {
                            if hk.trim().eq_ignore_ascii_case("host") {
                                node.extra.insert("ws-host".to_string(), hv.trim().to_string());
                            }
                        }
                    }
                }
                "grpc-service-name" => {
                    node.extra.insert("network".to_string(), "grpc".to_string());
                    node.extra.insert("path".to_string(), format!("/{v}/Tun"));
                }
                "pqc" => {
                    node.pqc = match v {
                        "true" => PqcPolicy::True,
                        "false" => PqcPolicy::False,
                        _ => PqcPolicy::Auto,
                    };
                }
                "quic-version" => {
                    node.quic_version = match v {
                        "1" => QuicVersionPolicy::V1,
                        "2" => QuicVersionPolicy::V2,
                        _ => QuicVersionPolicy::Auto,
                    };
                }
                _ => {}
            }
        }
    }
    Ok(Some(node))
}

fn parse_single_share_uri(uri: &str, seq: usize) -> Option<OutboundNodeSpec> {
    let (scheme_raw, rest) = uri.split_once("://")?;
    let scheme = scheme_raw.to_ascii_lowercase();

    // 0. `qveil://<pubKeyB64>@<host>[:port]?sni=...&sid=...&mode=auto&hop=...&hop_int=15-40#Tag`
    if scheme == "qveil" {
        return parse_qveil_share_uri(rest, seq);
    }

    // 0b. Official `sudoku://<base64url-json>` (`SUDOKU-ASCII/sudoku/internal/config/shortlink.go`)
    if scheme == "sudoku" && !rest.contains('@') {
        let (b64_part, frag_opt) = match rest.rsplit_once('#') {
            Some((m, t)) => (m.trim(), Some(percent_decode(t))),
            None => (rest.trim(), None),
        };
        if let Some(json_bytes) = decode_b64_flexible(b64_part) {
            if let Ok(v) = serde_json::from_slice::<Value>(&json_bytes) {
                let host = v.get("h")?.as_str()?.trim_matches(['[', ']']).to_string();
                let port = v.get("p")?.as_u64()? as u16;
                let key = v.get("k")?.as_str()?.to_string();
                let name = frag_opt
                    .filter(|s| !s.is_empty())
                    .or_else(|| v.get("n").and_then(|x| x.as_str()).filter(|s| !s.trim().is_empty()).map(|s| s.trim().to_string()))
                    .unwrap_or_else(|| format!("Sudoku-{seq}"));
                let mut n = blank_node(name, OutboundProtocolKind::Sudoku, host, port);
                n.credential = Some(key.clone());
                n.extra.insert("key".to_string(), key);
                let aead = v
                    .get("e")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("chacha20-poly1305");
                n.cipher = Some(aead.to_string());
                n.extra.insert("aead-method".to_string(), aead.to_string());
                if let Some(ascii) = v.get("a").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
                    let canon = match ascii {
                        "ascii" => "prefer_ascii",
                        "entropy" => "prefer_entropy",
                        other => other,
                    };
                    n.extra.insert("table-type".to_string(), canon.to_string());
                }
                if let Some(ct) = v.get("t").and_then(|x| x.as_str()).filter(|s| !s.trim().is_empty()) {
                    n.extra.insert("custom-table".to_string(), ct.trim().to_string());
                } else if let Some(first_ct) = v
                    .get("ts")
                    .and_then(|x| x.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.trim().is_empty())
                {
                    n.extra.insert("custom-table".to_string(), first_ct.trim().to_string());
                }
                let packed_down = v.get("x").and_then(|x| x.as_bool()).unwrap_or(false);
                n.extra.insert("enable-pure-downlink".to_string(), (!packed_down).to_string());
                let disable_hm = v.get("hd").and_then(|x| x.as_bool()).unwrap_or(false);
                n.extra.insert("disable-http-mask".to_string(), disable_hm.to_string());
                n.extra.insert("http-mask".to_string(), (!disable_hm).to_string());
                if let Some(hm) = v.get("hm").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
                    n.extra.insert("http-mask-mode".to_string(), hm.to_string());
                }
                n.tls = v.get("ht").and_then(|x| x.as_bool()).unwrap_or(false);
                if let Some(hh) = v.get("hh").and_then(|x| x.as_str()).filter(|s| !s.trim().is_empty()) {
                    n.sni = Some(hh.trim().to_string());
                    n.extra.insert("http-mask-host".to_string(), hh.trim().to_string());
                }
                return Some(n);
            }
        }
    }

    // 1. `vmess://<base64-json>` (V2RayN standard share format)
    if scheme == "vmess" && !rest.contains('@') {
        let json_bytes = decode_b64_flexible(rest)?;
        let v: Value = serde_json::from_slice(&json_bytes).ok()?;
        let server = v.get("add")?.as_str()?.to_string();
        let port: u16 = match v.get("port")? {
            Value::Number(n) => n.as_u64()? as u16,
            Value::String(s) => s.parse().ok()?,
            _ => return None,
        };
        let uuid = v.get("id")?.as_str()?.to_string();
        let ps = v
            .get("ps")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("VMess-{seq}"));
        let mut node = blank_node(ps, OutboundProtocolKind::VmessAead, server, port);
        node.uuid = Some(uuid.clone());
        node.credential = Some(uuid);
        node.cipher = v.get("scy").and_then(|x| x.as_str()).map(|s| s.to_string());
        node.tls = v.get("tls").and_then(|x| x.as_str()).map(|t| t == "tls").unwrap_or(false);
        node.sni = v.get("sni").or_else(|| v.get("host")).and_then(|x| x.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string());
        if let Some(net) = v.get("net").and_then(|x| x.as_str()) {
            node.extra.insert("network".to_string(), net.to_string());
            if net == "ws" {
                node.ws_path = Some(
                    v.get("path")
                        .and_then(|x| x.as_str())
                        .unwrap_or("/")
                        .to_string(),
                );
                if let Some(wh) = v.get("host").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
                    node.extra.insert("ws-host".to_string(), wh.to_string());
                }
            } else if net == "grpc" {
                if let Some(sn) = v
                    .get("path")
                    .or_else(|| v.get("serviceName"))
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                {
                    let formatted = if sn.contains('/') {
                        sn.to_string()
                    } else {
                        format!("/{sn}/Tun")
                    };
                    node.extra.insert("path".to_string(), formatted);
                }
            } else if let Some(p) = v.get("path").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
                node.extra.insert("path".to_string(), p.to_string());
            }
        }
        return Some(node);
    }

    // 2. `ssr://<base64(host:port:protocol:method:obfs:b64pass/?params)>`
    if scheme == "ssr" {
        let decoded = String::from_utf8(decode_b64_flexible(rest)?).ok()?;
        let (main_part, query_part) = decoded.split_once("/?").unwrap_or((&decoded, ""));
        let cols: Vec<&str> = main_part.split(':').collect();
        if cols.len() < 6 {
            return None;
        }
        let server = cols[0].to_string();
        let port: u16 = cols[1].parse().ok()?;
        let protocol = cols[2].to_string();
        let method = cols[3].to_string();
        let obfs = cols[4].to_string();
        let pwd = decode_b64_flexible(cols[5])
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_else(|| cols[5].to_string());

        let mut remarks = format!("SSR-{seq}");
        let mut extra = BTreeMap::new();
        extra.insert("protocol".to_string(), protocol);
        extra.insert("obfs".to_string(), obfs);
        for kv in query_part.split('&') {
            if let Some((k, v)) = kv.split_once('=') {
                let dec_v = decode_b64_flexible(v)
                    .and_then(|b| String::from_utf8(b).ok())
                    .unwrap_or_default();
                if k == "remarks" && !dec_v.is_empty() {
                    remarks = dec_v;
                } else if k == "obfsparam" && !dec_v.is_empty() {
                    extra.insert("obfs-param".to_string(), dec_v);
                }
            }
        }
        let mut node = blank_node(remarks, OutboundProtocolKind::ShadowsocksR, server, port);
        node.cipher = Some(method);
        node.credential = Some(pwd);
        node.extra = extra;
        return Some(node);
    }

    let (main_part, tag) = match rest.rsplit_once('#') {
        Some((m, t)) => (m, percent_decode(t)),
        None => (rest, format!("Node-{seq}")),
    };
    // Support legacy full-base64 `ss://<base64(method:password@host:port)>#tag`
    if scheme == "ss" && !main_part.contains('@') {
        let (b64_part, _) = main_part.split_once('?').unwrap_or((main_part, ""));
        if let Some(decoded) = decode_b64_flexible(b64_part).and_then(|b| String::from_utf8(b).ok()) {
            if let Some((mp, hp)) = decoded.rsplit_once('@') {
                if let (Some((method, pwd)), Some((srv, prt))) = (mp.split_once(':'), hp.rsplit_once(':')) {
                    if let Ok(port) = prt.parse::<u16>() {
                        let is_2022 = method.starts_with("2022-blake3");
                        let mut n = blank_node(
                            tag,
                            if is_2022 { OutboundProtocolKind::Shadowsocks2022 } else { OutboundProtocolKind::ShadowsocksAead },
                            srv.trim_matches(['[', ']']).to_string(),
                            port,
                        );
                        n.cipher = Some(method.to_string());
                        n.credential = Some(pwd.to_string());
                        return Some(n);
                    }
                }
            }
        }
    }
    let (authority_and_user, query_str) = match main_part.split_once('?') {
        Some((a, q)) => (a, q),
        None => (main_part, ""),
    };
    let (userinfo_raw, host_port_path) = authority_and_user.rsplit_once('@')?;
    let host_port = host_port_path.split('/').next()?;
    let (server_raw, port_str) = host_port.rsplit_once(':')?;
    let server = server_raw.trim_matches(['[', ']']);
    let port: u16 = port_str.parse().ok()?;

    let mut params = BTreeMap::new();
    for pair in query_str.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            params.insert(k.to_ascii_lowercase(), percent_decode(v));
        }
    }
    let sni = params.get("sni").or_else(|| params.get("peer")).cloned();
    let skip_cert_verify = params
        .get("insecure")
        .or_else(|| params.get("allowinsecure"))
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let ws_path = if params.get("type").map(|t| t == "ws").unwrap_or(false) {
        Some(params.get("path").cloned().unwrap_or_else(|| "/".to_string()))
    } else {
        None
    };

    match scheme.as_str() {
        "trojan" => {
            let mut n = blank_node(tag, OutboundProtocolKind::Trojan, server.to_string(), port);
            n.credential = Some(percent_decode(userinfo_raw));
            n.tls = true;
            n.sni = sni;
            n.skip_cert_verify = skip_cert_verify;
            n.ws_path = ws_path;
            n.extra = params;
            Some(n)
        }
        "vless" => {
            let mut n = blank_node(tag, OutboundProtocolKind::VlessRealityVision, server.to_string(), port);
            n.credential = Some(userinfo_raw.to_string());
            n.uuid = Some(userinfo_raw.to_string());
            n.tls = params.get("security").map(|s| s != "none").unwrap_or(true);
            n.sni = sni;
            n.skip_cert_verify = skip_cert_verify;
            n.ws_path = ws_path;
            if let Some(pbk) = params.get("pbk").cloned() {
                n.extra.insert("reality-public-key".to_string(), pbk);
            }
            if let Some(sid) = params.get("sid").cloned() {
                n.extra.insert("short-id".to_string(), sid);
            }
            if let Some(flow) = params.get("flow").cloned() {
                n.extra.insert("flow".to_string(), flow);
            }
            if let Some(net) = params.get("type").cloned() {
                n.extra.insert("network".to_string(), net);
            }
            if let Some(wh) = params.get("host").cloned() {
                n.extra.insert("ws-host".to_string(), wh);
            }
            if let Some(p) = params.get("path").cloned() {
                n.extra.insert("path".to_string(), p);
            }
            Some(n)
        }
        "hy2" | "hysteria2" => {
            let mut n = blank_node(tag, OutboundProtocolKind::Hysteria2, server.to_string(), port);
            n.credential = Some(percent_decode(userinfo_raw));
            n.tls = true;
            n.sni = sni;
            n.skip_cert_verify = skip_cert_verify;
            n.extra = params;
            Some(n)
        }
        "hysteria" | "hy1" => {
            let mut n = blank_node(tag, OutboundProtocolKind::Hysteria, server.to_string(), port);
            n.credential = params.get("auth").cloned().or_else(|| Some(percent_decode(userinfo_raw)));
            n.tls = true;
            n.sni = sni;
            n.skip_cert_verify = skip_cert_verify;
            if let Some(up_v) = params.get("upmbps").or_else(|| params.get("up")).cloned() {
                n.extra.insert("up".to_string(), up_v);
            }
            if let Some(down_v) = params.get("downmbps").or_else(|| params.get("down")).cloned() {
                n.extra.insert("down".to_string(), down_v);
            }
            if let Some(alpn_v) = params.get("alpn").cloned() {
                n.extra.insert("alpn".to_string(), alpn_v);
            }
            Some(n)
        }
        "tuic" => {
            let dec_ui = percent_decode(userinfo_raw);
            let (u, p) = dec_ui.split_once(':').unwrap_or((&dec_ui, ""));
            let mut n = blank_node(tag, OutboundProtocolKind::TuicV5, server.to_string(), port);
            n.uuid = Some(u.to_string());
            n.credential = Some(p.to_string());
            n.tls = true;
            n.sni = sni;
            n.skip_cert_verify = skip_cert_verify;
            if let Some(cc) = params.get("congestion_control").or_else(|| params.get("congestion-controller")).cloned() {
                n.extra.insert("congestion-controller".to_string(), cc);
            }
            if let Some(urm) = params.get("udp_relay_mode").or_else(|| params.get("udp-relay-mode")).cloned() {
                n.extra.insert("udp-relay-mode".to_string(), urm);
            }
            if let Some(alpn_v) = params.get("alpn").cloned() {
                n.extra.insert("alpn".to_string(), alpn_v);
            }
            Some(n)
        }
        "anytls" => {
            let mut n = blank_node(tag, OutboundProtocolKind::AnyTls, server.to_string(), port);
            n.credential = Some(percent_decode(userinfo_raw));
            n.tls = true;
            n.sni = sni;
            n.skip_cert_verify = skip_cert_verify;
            Some(n)
        }
        "snell" => {
            let mut n = blank_node(tag, OutboundProtocolKind::SnellV5, server.to_string(), port);
            n.credential = Some(percent_decode(userinfo_raw));
            n.extra = params;
            Some(n)
        }
        "wg" | "wireguard" => {
            let mut n = blank_node(tag, OutboundProtocolKind::WireGuard, server.to_string(), port);
            let priv_k = percent_decode(userinfo_raw);
            n.credential = Some(priv_k.clone());
            n.extra = params;
            n.extra.insert("private-key".to_string(), priv_k);
            Some(n)
        }
        "ss" | "ss2022" => {
            let decoded_ui = decode_b64_flexible(userinfo_raw)
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_else(|| percent_decode(userinfo_raw));
            let (method, pwd) = decoded_ui.split_once(':')?;
            let is_2022 = method.starts_with("2022-blake3");
            let mut n = blank_node(
                tag,
                if is_2022 {
                    OutboundProtocolKind::Shadowsocks2022
                } else {
                    OutboundProtocolKind::ShadowsocksAead
                },
                server.to_string(),
                port,
            );
            n.cipher = Some(method.to_string());
            n.credential = Some(pwd.to_string());
            Some(n)
        }
        "socks" | "socks5" | "socks5-tls" => {
            let (u, p) = userinfo_raw.split_once(':').unwrap_or((userinfo_raw, ""));
            let mut n = blank_node(tag, OutboundProtocolKind::Socks5Out, server.to_string(), port);
            if !u.is_empty() {
                n.username = Some(percent_decode(u));
                n.credential = Some(percent_decode(p));
            }
            n.tls = scheme == "socks5-tls" || params.get("tls").map(|v| v == "1" || v == "true").unwrap_or(false);
            n.sni = sni;
            n.skip_cert_verify = skip_cert_verify;
            Some(n)
        }
        "http" | "https" => {
            let (u, p) = userinfo_raw.split_once(':').unwrap_or((userinfo_raw, ""));
            let mut n = blank_node(tag, OutboundProtocolKind::HttpOut, server.to_string(), port);
            if !u.is_empty() {
                n.username = Some(percent_decode(u));
                n.credential = Some(percent_decode(p));
            }
            n.tls = scheme == "https";
            n.sni = sni;
            n.skip_cert_verify = skip_cert_verify;
            Some(n)
        }
        "ssh" => {
            let dec_ui = percent_decode(userinfo_raw);
            let (u, p) = dec_ui.split_once(':').unwrap_or((&dec_ui, ""));
            let mut n = blank_node(tag, OutboundProtocolKind::SshV2, server.to_string(), port);
            n.username = Some(u.to_string());
            n.credential = Some(p.to_string());
            n.extra = params;
            Some(n)
        }
        "mieru" | "mierus" => {
            let dec_ui = percent_decode(userinfo_raw);
            let (u, p) = dec_ui.split_once(':').unwrap_or((&dec_ui, ""));
            let mut n = blank_node(tag, OutboundProtocolKind::Mieru, server.to_string(), port);
            n.username = Some(u.to_string());
            n.credential = Some(p.to_string());
            n.extra = params;
            Some(n)
        }
        "sudoku" => {
            let key = percent_decode(userinfo_raw);
            let mut n = blank_node(tag, OutboundProtocolKind::Sudoku, server.to_string(), port);
            n.credential = Some(key.clone());
            n.cipher = params
                .get("aead-method")
                .or_else(|| params.get("cipher"))
                .cloned()
                .or_else(|| Some("chacha20-poly1305".to_string()));
            n.tls = params.get("tls").map(|v| v == "1" || v.eq_ignore_ascii_case("true")).unwrap_or(false);
            n.sni = sni;
            n.extra = params;
            n.extra.insert("key".to_string(), key);
            Some(n)
        }
        "trusttunnel" | "masque" => {
            let dec_ui = percent_decode(userinfo_raw);
            let (u, p) = dec_ui.split_once(':').unwrap_or((&dec_ui, ""));
            let mut n = blank_node(tag, OutboundProtocolKind::TrustTunnelMasque, server.to_string(), port);
            if !u.is_empty() {
                n.username = Some(u.to_string());
                n.credential = Some(p.to_string());
            }
            n.tls = true;
            n.sni = sni;
            n.skip_cert_verify = skip_cert_verify;
            n.extra = params;
            Some(n)
        }
        "vmess" => {
            let mut n = blank_node(tag, OutboundProtocolKind::VmessAead, server.to_string(), port);
            let uid = percent_decode(userinfo_raw);
            n.uuid = Some(uid.clone());
            n.credential = Some(uid);
            n.cipher = params.get("encryption").or_else(|| params.get("cipher")).cloned();
            n.tls = params.get("security").map(|s| s == "tls").unwrap_or(false);
            n.sni = sni;
            n.skip_cert_verify = skip_cert_verify;
            n.ws_path = ws_path;
            if let Some(net) = params.get("type").cloned() {
                n.extra.insert("network".to_string(), net);
            }
            if let Some(p) = params.get("path").or_else(|| params.get("servicename")).cloned() {
                n.extra.insert("path".to_string(), p);
            }
            Some(n)
        }
        _ => None,
    }
}


fn strip_jsonc_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut in_str = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if in_str {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if c == b'"' {
            in_str = true;
            out.push(c);
            i += 1;
            continue;
        }
        if c == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i += 2;
            continue;
        }
        out.push(c);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn parse_qveil_jsonc_client_config(raw: &str) -> Option<OutboundNodeSpec> {
    let clean = strip_jsonc_comments(raw);
    let v: Value = serde_json::from_str(&clean).ok()?;
    if let Some(uri) = v.get("uri").and_then(|x| x.as_str()).filter(|s| !s.trim().is_empty()) {
        if let Some(mut n) = parse_single_share_uri(uri.trim(), 1) {
            if let Some(mode) = v.get("transport_mode").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
                n.extra.insert("mode".to_string(), mode.to_string());
            }
            if let Some(hop) = v.get("hop_ports").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
                n.extra.insert("hop".to_string(), hop.to_string());
            }
            if let Some(tag) = v.get("tag").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
                n.name = tag.to_string();
            }
            return Some(n);
        }
    }
    let pk = v.get("public_key")?.as_str()?;
    let sid = v.get("short_id")?.as_str()?;
    let srv_full = v.get("server")?.as_str()?;
    let (host, port_s) = srv_full.rsplit_once(':')?;
    let port: u16 = port_s.parse().ok()?;
    let tag = v
        .get("tag")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("QVeil-PQ-H3")
        .to_string();
    let mut n = blank_node(tag, OutboundProtocolKind::QVeil, host.trim_matches(['[', ']']).to_string(), port);
    n.tls = true;
    n.pqc = PqcPolicy::True;
    n.credential = Some(pk.to_string());
    n.sni = Some(
        v.get("sni")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("www.cloudflare.com")
            .to_string(),
    );
    n.extra.insert("public-key".to_string(), pk.to_string());
    n.extra.insert("short-id".to_string(), sid.to_string());
    if let Some(mode) = v.get("transport_mode").and_then(|x| x.as_str()) {
        n.extra.insert("mode".to_string(), mode.to_string());
    }
    if let Some(hop) = v.get("hop_ports").and_then(|x| x.as_str()) {
        n.extra.insert("hop".to_string(), hop.to_string());
    }
    Some(n)
}

fn parse_qveil_share_uri(rest: &str, seq: usize) -> Option<OutboundNodeSpec> {
    let (main_part, tag_opt) = match rest.rsplit_once('#') {
        Some((m, t)) => {
            let dec = percent_decode(t);
            (m, if dec.is_empty() { None } else { Some(dec) })
        }
        None => (rest, None),
    };
    let (authority_and_user, query_str) = match main_part.split_once('?') {
        Some((a, q)) => (a, q),
        None => (main_part, ""),
    };
    let (pub_key_raw, host_port_path) = authority_and_user.rsplit_once('@')?;
    let pub_key = percent_decode(pub_key_raw);
    hajimi_protocol::qveil::decode_qveil_key32(&pub_key).ok()?;

    let host_port = host_port_path.split('/').next()?.trim();
    let (server, port): (String, u16) = if host_port.starts_with('[') {
        if let Some((h, p_s)) = host_port.rsplit_once("]:") {
            (h.trim_start_matches('[').to_string(), p_s.parse().ok()?)
        } else {
            (host_port.trim_matches(['[', ']']).to_string(), 38492)
        }
    } else if let Some((h, p_s)) = host_port.rsplit_once(':') {
        (h.to_string(), p_s.parse().ok()?)
    } else {
        (host_port.to_string(), 38492)
    };
    if server.is_empty() {
        return None;
    }

    let mut params = BTreeMap::new();
    for pair in query_str.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            params.insert(k.to_ascii_lowercase(), percent_decode(v));
        }
    }
    let sid = params.get("sid").or_else(|| params.get("short-id"))?.clone();
    hajimi_protocol::qveil::decode_qveil_short_id(&sid).ok()?;

    let sni = params
        .get("sni")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| "www.cloudflare.com".to_string());
    let mode = params
        .get("mode")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| "auto".to_string());
    let tag = tag_opt.unwrap_or_else(|| if seq <= 1 { "QVeil-PQ-H3".to_string() } else { format!("QVeil-PQ-H3-{seq}") });

    let mut n = blank_node(tag, OutboundProtocolKind::QVeil, server, port);
    n.tls = true;
    n.pqc = PqcPolicy::True;
    n.sni = Some(sni);
    n.credential = Some(pub_key.clone());
    n.extra = params;
    n.extra.insert("public-key".to_string(), pub_key);
    n.extra.insert("short-id".to_string(), sid);
    n.extra.insert("mode".to_string(), mode);
    Some(n)
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_all_18_protocols_and_vmess_ssr_uris() {
        let conf = r#"
[Proxy]
N1 = ss, 1.1.1.1, 8388, encrypt-method=aes-256-gcm, password=p
N2 = ss2022, 1.1.1.1, 8389, encrypt-method=2022-blake3-aes-256-gcm, password=p
N3 = ssr, 1.1.1.1, 8390, encrypt-method=aes-128-cfb, password=p, protocol=auth_aes128_md5, obfs=http_simple
N4 = vmess, 1.1.1.1, 443, username=00000000-0000-0000-0000-000000000001, cipher=chacha20-poly1305, chunk-masking=true
N5 = vless, 1.1.1.1, 443, uuid=00000000-0000-0000-0000-000000000002, flow=xtls-rprx-vision, reality-public-key=abcd
N6 = trojan, 1.1.1.1, 443, password=p
N7 = hysteria, 1.1.1.1, 443, auth-str=p
N8 = hysteria2, 1.1.1.1, 443, password=p
N9 = tuic, 1.1.1.1, 443, uuid=00000000-0000-0000-0000-000000000003, password=p
N10 = anytls, 1.1.1.1, 443, password=p
N11 = snell, 1.1.1.1, 8443, psk=p, version=4
N12 = trusttunnel, 1.1.1.1, 443, username=u, password=p
N13 = wireguard, 1.1.1.1, 51820, private-key=cHJpdg==, public-key=cHVi, ip=10.0.0.2/32
N14 = ssh, 1.1.1.1, 22, username=root, password=p, host-key=SHA256:abcd
N15 = mieru, 1.1.1.1, 8964, username=u, password=p
N16 = sudoku, 1.1.1.1, 8080, key=k, aead-method=chacha20-poly1305
N17 = socks5-tls, 1.1.1.1, 1080, username=u, password=p
N18 = https, 1.1.1.1, 8443, username=u, password=p
"#;
        let prof = HajimiProfile::parse_conf(conf).unwrap();
        assert_eq!(prof.proxies.len(), 18);

        let vmess_json = r#"{"v":"2","ps":"JP-VMess","add":"jp.hajimi.dev","port":"443","id":"00000000-0000-0000-0000-000000000009","scy":"aes-128-gcm","net":"ws","path":"/vm","tls":"tls"}"#;
        let vmess_uri = format!("vmess://{}", base64::engine::general_purpose::STANDARD.encode(vmess_json));
        let anytls_uri = "anytls://secret@any.hajimi.dev:443?sni=any.hajimi.dev#HK-AnyTLS";
        let nodes = HajimiProfile::parse_subscription_uris(&format!("{vmess_uri}\n{anytls_uri}"));
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].kind, OutboundProtocolKind::VmessAead);
        assert_eq!(nodes[1].kind, OutboundProtocolKind::AnyTls);
    }

    #[test]
    fn test_parse_qveil_share_uri_and_jsonc() {
        let pk = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x5Au8; 32]);
        let uri = format!(
            "qveil://{pk}@203.0.113.88:38492?sni=www.cloudflare.com&sid=0102030405060708&mode=auto&hop=25000-45000&hop_int=15-40&fec=auto#Tokyo-QVeil-PQ"
        );
        let nodes = HajimiProfile::parse_subscription_uris(&uri);
        assert_eq!(nodes.len(), 1);
        let n = &nodes[0];
        assert_eq!(n.kind, OutboundProtocolKind::QVeil);
        assert_eq!(n.name, "Tokyo-QVeil-PQ");
        assert_eq!(n.server, "203.0.113.88");
        assert_eq!(n.port, 38492);
        assert_eq!(n.sni.as_deref(), Some("www.cloudflare.com"));
        assert_eq!(n.opt("public-key"), Some(pk.as_str()));
        assert_eq!(n.opt("short-id"), Some("0102030405060708"));
        assert_eq!(n.opt("mode"), Some("auto"));
        assert_eq!(n.opt("hop"), Some("25000-45000"));
        assert_eq!(n.opt("hop_int"), Some("15-40"));

        // Also test JSONC QVeil client config file content
        let jsonc = format!(r#"
        // QVeil Client JSONC config
        {{
            "uri": "{uri}",
            "transport_mode": "tcp"
        }}
        "#);
        let jnodes = HajimiProfile::parse_subscription_uris(&jsonc);
        assert_eq!(jnodes.len(), 1);
        assert_eq!(jnodes[0].kind, OutboundProtocolKind::QVeil);
        assert_eq!(jnodes[0].opt("mode"), Some("tcp"));
    }

}

fn default_true_bool() -> bool { true }
