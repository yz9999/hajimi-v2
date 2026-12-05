//! Pure-Rust Clash / Clash.Meta YAML Subscription & Profile Parser (`ClashSubscription.swift` 1:1 port).
//! Supports indentation-driven block mappings/sequences, flow collections `{...}` / `[...]`,
//! unquoted bracketed proxy names (`[VIP] 🇭🇰 HK 01`), bounded recursion (`MAX_DEPTH = 64`),
//! `proxies:` across all 18 protocols, `proxy-groups:`, `rule-providers:`, and `rules:`.

use crate::config::{GeneralConfig, HajimiProfile, PolicyGroupSpec};
use hajimi_protocol::pqc_tls::PqcPolicy;
use hajimi_protocol::quic_mux::{OutboundNodeSpec, OutboundProtocolKind, QuicVersionPolicy};
use hajimi_routing::{RoutingRule, RuleKind};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

const MAX_YAML_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum YamlVal {
    Scalar(String),
    Mapping(Vec<(String, YamlVal)>),
    Sequence(Vec<YamlVal>),
}

impl YamlVal {
    pub fn get(&self, key: &str) -> Option<&YamlVal> {
        if let Self::Mapping(entries) = self {
            entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
        } else {
            None
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Scalar(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self, default: bool) -> bool {
        match self.as_str().map(|s| s.to_ascii_lowercase()) {
            Some(ref s) if s == "true" || s == "1" || s == "yes" => true,
            Some(ref s) if s == "false" || s == "0" || s == "no" => false,
            _ => default,
        }
    }

    pub fn as_u16(&self) -> Option<u16> {
        self.as_str()?.trim().parse().ok()
    }

    pub fn as_seq(&self) -> &[YamlVal] {
        match self {
            Self::Sequence(v) => v.as_slice(),
            _ => &[],
        }
    }
}

#[derive(Clone)]
struct YamlLine {
    indent: usize,
    text: String,
}

pub fn looks_like_clash_yaml(text: &str) -> bool {
    for raw in text.lines().take(120) {
        let t = raw.trim();
        if t.starts_with("proxies:") || t.starts_with("proxy-groups:") || t.starts_with("mixed-port:") {
            return true;
        }
    }
    false
}

pub fn parse_yaml_subset(text: &str) -> Result<YamlVal, String> {
    let lines = tokenize_yaml(text)?;
    if lines.is_empty() {
        return Ok(YamlVal::Mapping(Vec::new()));
    }
    let mut idx = 0usize;
    parse_block_value(&lines, &mut idx, lines[0].indent, 0)
}

fn tokenize_yaml(text: &str) -> Result<Vec<YamlLine>, String> {
    let mut out = Vec::new();
    for (line_no, raw) in text.lines().enumerate() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let stripped = strip_yaml_comment(line);
        let trimmed = stripped.trim();
        if trimmed.is_empty() || trimmed == "---" || trimmed == "..." {
            continue;
        }
        let mut indent = 0usize;
        for ch in stripped.chars() {
            if ch == ' ' {
                indent += 1;
            } else if ch == '\t' {
                return Err(format!("YAML line {} uses tab indentation", line_no + 1));
            } else {
                break;
            }
        }
        out.push(YamlLine {
            indent,
            text: trimmed.to_string(),
        });
    }
    Ok(out)
}

fn strip_yaml_comment(line: &str) -> String {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut prev_space = true;
    let mut out = String::with_capacity(line.len());
    for ch in line.chars() {
        if let Some(q) = quote {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' && q == '"' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            prev_space = false;
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            out.push(ch);
            prev_space = false;
            continue;
        }
        if ch == '#' && prev_space {
            break;
        }
        prev_space = ch == ' ';
        out.push(ch);
    }
    out
}

fn unquote_scalar(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2 && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\''))) {
        let inner = &t[1..t.len() - 1];
        if t.starts_with('"') {
            return inner.replace("\\\"", "\"").replace("\\\\", "\\");
        }
        return inner.replace("''", "'");
    }
    t.to_string()
}

fn split_yaml_key(s: &str) -> Option<(String, String)> {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let chars: Vec<char> = s.chars().collect();
    for i in 0..chars.len() {
        let ch = chars[i];
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' && q == '"' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            continue;
        }
        if ch == ':' && (i + 1 == chars.len() || chars[i + 1] == ' ') {
            let k: String = chars[..i].iter().collect();
            let v: String = chars[i + 1..].iter().collect();
            return Some((unquote_scalar(&k), v.trim().to_string()));
        }
    }
    None
}

fn is_flow_collection(s: &str) -> bool {
    let t = s.trim();
    if t.starts_with('{') && t.ends_with('}') {
        return true;
    }
    if t.starts_with('[') && t.ends_with(']') {
        // Distinguish `[a, b]` flow sequence from `[VIP] HK 01` scalar!
        let mut depth = 0i32;
        let mut quote: Option<char> = None;
        let chars: Vec<char> = t.chars().collect();
        for (idx, &ch) in chars.iter().enumerate() {
            if let Some(q) = quote {
                if ch == q {
                    quote = None;
                }
                continue;
            }
            if ch == '"' || ch == '\'' {
                quote = Some(ch);
                continue;
            }
            if ch == '[' {
                depth += 1;
            } else if ch == ']' {
                depth -= 1;
                if depth == 0 {
                    return idx + 1 == chars.len();
                }
            }
        }
    }
    false
}

fn split_flow_items(inner: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut depth_brace = 0i32;
    let mut depth_bracket = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in inner.chars() {
        if let Some(q) = quote {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' && q == '"' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            cur.push(ch);
            continue;
        }
        match ch {
            '{' => {
                depth_brace += 1;
                cur.push(ch);
            }
            '}' => {
                depth_brace -= 1;
                cur.push(ch);
            }
            '[' => {
                depth_bracket += 1;
                cur.push(ch);
            }
            ']' => {
                depth_bracket -= 1;
                cur.push(ch);
            }
            ',' if depth_brace == 0 && depth_bracket == 0 => {
                let t = cur.trim();
                if !t.is_empty() {
                    items.push(t.to_string());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        items.push(tail.to_string());
    }
    items
}

fn parse_flow_value(s: &str, depth: usize) -> Result<YamlVal, String> {
    if depth > MAX_YAML_DEPTH {
        return Err("YAML nesting depth exceeded 64".to_string());
    }
    let t = s.trim();
    if t.starts_with('{') && t.ends_with('}') {
        let inner = &t[1..t.len() - 1];
        let mut map = Vec::new();
        for part in split_flow_items(inner) {
            if let Some((k, v)) = split_yaml_key(&part) {
                map.push((k, parse_flow_value(&v, depth + 1)?));
            }
        }
        return Ok(YamlVal::Mapping(map));
    }
    if is_flow_collection(t) && t.starts_with('[') {
        let inner = &t[1..t.len() - 1];
        let mut seq = Vec::new();
        for part in split_flow_items(inner) {
            seq.push(parse_flow_value(&part, depth + 1)?);
        }
        return Ok(YamlVal::Sequence(seq));
    }
    Ok(YamlVal::Scalar(unquote_scalar(t)))
}

fn parse_block_value(lines: &[YamlLine], idx: &mut usize, min_indent: usize, depth: usize) -> Result<YamlVal, String> {
    if depth > MAX_YAML_DEPTH {
        return Err("YAML nesting depth exceeded 64".to_string());
    }
    if *idx >= lines.len() || lines[*idx].indent < min_indent {
        return Ok(YamlVal::Scalar(String::new()));
    }
    if lines[*idx].text == "-" || lines[*idx].text.starts_with("- ") {
        parse_block_seq(lines, idx, lines[*idx].indent, depth)
    } else {
        parse_block_map(lines, idx, lines[*idx].indent, depth)
    }
}

fn parse_block_seq(lines: &[YamlLine], idx: &mut usize, indent: usize, depth: usize) -> Result<YamlVal, String> {
    let mut seq = Vec::new();
    while *idx < lines.len() && lines[*idx].indent == indent && (lines[*idx].text == "-" || lines[*idx].text.starts_with("- ")) {
        let rest = if lines[*idx].text == "-" {
            ""
        } else {
            lines[*idx].text[2..].trim()
        };
        if rest.is_empty() {
            *idx += 1;
            seq.push(parse_block_value(lines, idx, indent + 1, depth + 1)?);
        } else if is_flow_collection(rest) {
            *idx += 1;
            seq.push(parse_flow_value(rest, depth + 1)?);
        } else if let Some((k, v)) = split_yaml_key(rest) {
            let mut entries = Vec::new();
            *idx += 1;
            if v.is_empty() {
                let child = parse_block_value(lines, idx, indent + 1, depth + 1)?;
                entries.push((k, child));
            } else {
                entries.push((k, parse_flow_value(&v, depth + 1)?));
            }
            while *idx < lines.len() && lines[*idx].indent > indent {
                let sub_indent = lines[*idx].indent;
                if lines[*idx].text == "-" || lines[*idx].text.starts_with("- ") {
                    break;
                }
                if let Some((sk, sv)) = split_yaml_key(&lines[*idx].text) {
                    *idx += 1;
                    if sv.is_empty() {
                        let child = parse_block_value(lines, idx, sub_indent + 1, depth + 1)?;
                        entries.push((sk, child));
                    } else {
                        entries.push((sk, parse_flow_value(&sv, depth + 1)?));
                    }
                } else {
                    *idx += 1;
                }
            }
            seq.push(YamlVal::Mapping(entries));
        } else {
            *idx += 1;
            seq.push(YamlVal::Scalar(unquote_scalar(rest)));
        }
    }
    Ok(YamlVal::Sequence(seq))
}

fn parse_block_map(lines: &[YamlLine], idx: &mut usize, indent: usize, depth: usize) -> Result<YamlVal, String> {
    let mut entries = Vec::new();
    while *idx < lines.len() && lines[*idx].indent == indent {
        if lines[*idx].text == "-" || lines[*idx].text.starts_with("- ") {
            break;
        }
        if let Some((k, v)) = split_yaml_key(&lines[*idx].text) {
            *idx += 1;
            if v.is_empty() {
                let child = parse_block_value(lines, idx, indent + 1, depth + 1)?;
                entries.push((k, child));
            } else {
                entries.push((k, parse_flow_value(&v, depth + 1)?));
            }
        } else {
            *idx += 1;
        }
    }
    Ok(YamlVal::Mapping(entries))
}

/// Converts a parsed Clash / Clash.Meta YAML document into `HajimiProfile` (plus any `rule-providers` URLs).
pub fn parse_clash_yaml_profile(text: &str) -> Result<(HajimiProfile, HashMap<String, String>), String> {
    let root = parse_yaml_subset(text)?;
    let mut prof = HajimiProfile {
        general: GeneralConfig::default(),
        proxies: Vec::new(),
        groups: HashMap::new(),
        rules: Vec::new(),
        rule_providers: HashMap::new(),
    };

    if let Some(mp) = root.get("mixed-port").and_then(|v| v.as_u16()) {
        prof.general.http_port = mp;
        prof.general.socks_port = mp.saturating_add(1);
    }
    if let Some(hp) = root.get("port").and_then(|v| v.as_u16()) {
        prof.general.http_port = hp;
    }
    if let Some(sp) = root.get("socks-port").and_then(|v| v.as_u16()) {
        prof.general.socks_port = sp;
    }
    if let Some(ec) = root.get("external-controller").and_then(|v| v.as_str()) {
        prof.general.http_api = Some(ec.to_string());
    }

    if let Some(iv6) = root.get("ipv6") {
        prof.general.ipv6_dns_enabled = iv6.as_bool(false);
    }
    if let Some(dns_val) = root.get("dns") {
        if let Some(iv6) = dns_val.get("ipv6") {
            prof.general.ipv6_dns_enabled = iv6.as_bool(prof.general.ipv6_dns_enabled);
        }
        if let Some(em) = dns_val.get("enhanced-mode").and_then(|v| v.as_str()) {
            prof.general.fake_ip_enabled = !em.eq_ignore_ascii_case("redir-host") && !em.eq_ignore_ascii_case("normal");
        }
        let mut plain_ns = Vec::new();
        let mut enc_ns = Vec::new();
        for key in ["nameserver", "fallback", "default-nameserver"] {
            if let Some(seq) = dns_val.get(key) {
                for item in seq.as_seq() {
                    if let Some(s) = item.as_str() {
                        let clean = s.split('#').next().unwrap_or(s).trim();
                        if clean.starts_with("https://") || clean.starts_with("tls://") || clean.starts_with("quic://") {
                            if !enc_ns.iter().any(|x| x == clean) {
                                enc_ns.push(clean.to_string());
                            }
                        } else if !clean.is_empty() && !plain_ns.iter().any(|x| x == clean) {
                            plain_ns.push(clean.to_string());
                        }
                    }
                }
            }
        }
        if !plain_ns.is_empty() {
            prof.general.dns_servers = plain_ns;
        }
        if !enc_ns.is_empty() {
            prof.general.encrypted_dns_servers = enc_ns;
        }
    }

    if let Some(proxies_val) = root.get("proxies") {
        for item in proxies_val.as_seq() {
            if let Some(node) = convert_clash_proxy_entry(item) {
                prof.proxies.push(node);
            }
        }
    }

    if let Some(groups_val) = root.get("proxy-groups") {
        for g in groups_val.as_seq() {
            let Some(name) = g.get("name").and_then(|v| v.as_str()) else { continue };
            let raw_type = g.get("type").and_then(|v| v.as_str()).unwrap_or("select").to_ascii_lowercase();
            let gtype = match raw_type.as_str() {
                "url-test" | "load-balance" | "fallback" => "ucb1".to_string(),
                _ => "select".to_string(),
            };
            let members: Vec<String> = g
                .get("proxies")
                .map(|s| s.as_seq().iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                .unwrap_or_default();
            if !members.is_empty() {
                let test_url = g.get("url").and_then(|v| v.as_str()).map(|s| s.to_string());
                prof.groups.insert(
                    name.to_string(),
                    PolicyGroupSpec {
                        name: name.to_string(),
                        group_type: gtype,
                        members,
                        test_url,
                    },
                );
            }
        }
    }

    if prof.groups.is_empty() && !prof.proxies.is_empty() {
        let mut names: Vec<String> = prof.proxies.iter().map(|n| n.name.clone()).collect();
        names.push("DIRECT".to_string());
        prof.groups.insert(
            "Proxy".to_string(),
            PolicyGroupSpec {
                name: "Proxy".to_string(),
                group_type: "select".to_string(),
                members: names,
                test_url: None,
            },
        );
    }

    let mut providers = HashMap::new();
    if let Some(rp_map) = root.get("rule-providers") {
        if let YamlVal::Mapping(entries) = rp_map {
            for (prov_name, spec) in entries {
                if let Some(url) = spec.get("url").and_then(|v| v.as_str()) {
                    providers.insert(prov_name.clone(), url.to_string());
                }
            }
        }
    }
    prof.rule_providers = providers.clone();

    if let Some(rules_val) = root.get("rules") {
        for r in rules_val.as_seq() {
            if let Some(line) = r.as_str() {
                if let Some(parsed_r) = parse_clash_or_surge_rule_line(line) {
                    prof.rules.push(parsed_r);
                }
            }
        }
    }

    if prof.rules.is_empty() {
        prof.rules.push(RoutingRule {
            kind: RuleKind::Final,
            target_policy: "Proxy".to_string(),
        });
    }

    Ok((prof, providers))
}

pub fn parse_clash_or_surge_rule_line(line: &str) -> Option<RoutingRule> {
    let cols: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
    if cols.len() < 2 {
        return None;
    }
    let rtype = cols[0].to_ascii_uppercase();
    if rtype == "FINAL" || rtype == "MATCH" {
        return Some(RoutingRule {
            kind: RuleKind::Final,
            target_policy: cols[1].to_string(),
        });
    }
    if cols.len() < 3 {
        return None;
    }
    let pat = cols[1];
    let policy = cols[2].to_string();
    let kind = match rtype.as_str() {
        "DOMAIN" => RuleKind::Domain(pat.to_string()),
        "DOMAIN-SUFFIX" => RuleKind::DomainSuffix(pat.to_string()),
        "DOMAIN-KEYWORD" => RuleKind::DomainKeyword(pat.to_string()),
        "PROCESS-NAME" => RuleKind::ProcessName(pat.to_string()),
        "GEOIP" => RuleKind::GeoIp(pat.to_ascii_uppercase()),
        "RULE-SET" => RuleKind::RuleSet(pat.to_string()),
        "DST-PORT" => RuleKind::DstPort(pat.parse().ok()?),
        "IP-CIDR" | "IP-CIDR6" => {
            let (ip_s, p_s) = pat.split_once('/')?;
            let net: IpAddr = ip_s.parse().ok()?;
            let plen: u8 = p_s.parse().ok()?;
            RuleKind::IpCidr {
                network: net,
                prefix_len: plen,
            }
        }
        _ => return None,
    };
    Some(RoutingRule {
        kind,
        target_policy: policy,
    })
}

fn convert_clash_proxy_entry(item: &YamlVal) -> Option<OutboundNodeSpec> {
    let name = item.get("name")?.as_str()?.to_string();
    let ptype = item.get("type")?.as_str()?.to_ascii_lowercase();
    let server = item.get("server")?.as_str()?.to_string();
    let port = item.get("port")?.as_u16()?;

    let kind = match ptype.as_str() {
        "ss" => {
            let c = item.get("cipher").and_then(|v| v.as_str()).unwrap_or("");
            if c.starts_with("2022-blake3") {
                OutboundProtocolKind::Shadowsocks2022
            } else {
                OutboundProtocolKind::ShadowsocksAead
            }
        }
        "ssr" => OutboundProtocolKind::ShadowsocksR,
        "vmess" => OutboundProtocolKind::VmessAead,
        "vless" => OutboundProtocolKind::VlessRealityVision,
        "trojan" => OutboundProtocolKind::Trojan,
        "hysteria" => OutboundProtocolKind::Hysteria,
        "qveil" => OutboundProtocolKind::QVeil,
        "hysteria2" => OutboundProtocolKind::Hysteria2,
        "tuic" => OutboundProtocolKind::TuicV5,
        "anytls" => OutboundProtocolKind::AnyTls,
        "snell" => OutboundProtocolKind::SnellV5,
        "trusttunnel" | "masque" => OutboundProtocolKind::TrustTunnelMasque,
        "wireguard" => OutboundProtocolKind::WireGuard,
        "ssh" => OutboundProtocolKind::SshV2,
        "mieru" => OutboundProtocolKind::Mieru,
        "sudoku" => OutboundProtocolKind::Sudoku,
        "socks5" => OutboundProtocolKind::Socks5Out,
        "http" => OutboundProtocolKind::HttpOut,
        _ => return None,
    };

    let mut extra = BTreeMap::new();
    let mut tls = matches!(
        kind,
        OutboundProtocolKind::QVeil
            | OutboundProtocolKind::Trojan
            | OutboundProtocolKind::VlessRealityVision
            | OutboundProtocolKind::Hysteria
            | OutboundProtocolKind::Hysteria2
            | OutboundProtocolKind::TuicV5
            | OutboundProtocolKind::AnyTls
            | OutboundProtocolKind::TrustTunnelMasque
    );
    if let Some(t) = item.get("tls") {
        tls = t.as_bool(tls);
    }

    let sni = item
        .get("sni")
        .or_else(|| item.get("servername"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let skip_cert_verify = item
        .get("skip-cert-verify")
        .map(|v| v.as_bool(false))
        .unwrap_or(false);

    if let Some(net) = item.get("network").and_then(|v| v.as_str()) {
        extra.insert("network".to_string(), net.to_string());
    }
    if let Some(flow) = item.get("flow").and_then(|v| v.as_str()) {
        extra.insert("flow".to_string(), flow.to_string());
    }
    if let Some(ropts) = item.get("reality-opts") {
        if let Some(pk) = ropts.get("public-key").and_then(|v| v.as_str()) {
            extra.insert("reality-public-key".to_string(), pk.to_string());
            tls = true;
        }
        if let Some(sid) = ropts.get("short-id").and_then(|v| v.as_str()) {
            extra.insert("short-id".to_string(), sid.to_string());
        }
    }
    let mut ws_path = None;
    if let Some(wsopts) = item.get("ws-opts") {
        if let Some(p) = wsopts.get("path").and_then(|v| v.as_str()) {
            ws_path = Some(p.to_string());
            extra.insert("path".to_string(), p.to_string());
        }
        if let Some(hdrs) = wsopts.get("headers") {
            if let Some(h) = hdrs.get("Host").or_else(|| hdrs.get("host")).and_then(|v| v.as_str()) {
                extra.insert("ws-host".to_string(), h.to_string());
            }
        }
    }
    if let Some(h2opts) = item.get("h2-opts") {
        if let Some(p) = h2opts.get("path") {
            let p_str = p.as_str().or_else(|| p.as_seq().first().and_then(|x| x.as_str()));
            if let Some(ps) = p_str {
                extra.insert("path".to_string(), ps.to_string());
            }
        }
    }
    if let Some(gopts) = item.get("grpc-opts") {
        if let Some(sn) = gopts.get("grpc-service-name").and_then(|v| v.as_str()) {
            extra.insert("path".to_string(), format!("/{sn}/Tun"));
        }
    }

    for k in [
        "private-key",
        "public-key",
        "preshared-key",
        "pre-shared-key",
        "ip",
        "ipv6",
        "self-ip-v6",
        "protocol",
        "obfs",
        "obfs-password",
        "obfs-param",
        "aead-method",
        "table-type",
        "custom-table",
        "enable-pure-downlink",
        "padding-min",
        "padding-max",
        "http-mask",
        "http-mask-mode",
        "http-mask-host",
        "disable-http-mask",
        "key",
        "host-key",
        "host-key-algorithms",
        "transport",
        "multiplexing",
        "mtu",
        "alpn",
        "congestion-controller",
        "udp-relay-mode",
        "reduce-rtt",
        "disable-sni",
        "heartbeat-interval",
        "reuse",
        "udp",
        "client-fingerprint",
        "up",
        "down",
        "version",
        "psk",
        "auth-str",
        "short-id",
        "sid",
        "mode",
        "transport-mode",
        "hop",
        "hop-ports",
        "hop_int",
        "hop-interval",
        "fec",
    ] {
        if let Some(raw_val) = item.get(k) {
            let val_opt = if let Some(s) = raw_val.as_str() {
                Some(s.to_string())
            } else {
                let seq = raw_val.as_seq();
                if !seq.is_empty() {
                    let sep = if k == "host-key" { ";" } else { "," };
                    let joined: Vec<&str> = seq.iter().filter_map(|x| x.as_str()).collect();
                    if !joined.is_empty() {
                        Some(joined.join(sep))
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            if let Some(v) = val_opt {
                let mapped = match k {
                    "public-key" if kind == OutboundProtocolKind::WireGuard => "peer-public-key",
                    "ip" if kind == OutboundProtocolKind::WireGuard => "self-ip",
                    "ipv6" if kind == OutboundProtocolKind::WireGuard => "self-ip-v6",
                    "udp" => "udp-relay",
                    other => other,
                };
                extra.insert(mapped.to_string(), v);
            }
        }
    }

    let uuid = item.get("uuid").and_then(|v| v.as_str()).map(|s| s.to_string());
    let username = item.get("username").and_then(|v| v.as_str()).map(|s| s.to_string());
    let credential = item
        .get("password")
        .or_else(|| item.get("psk"))
        .or_else(|| item.get("auth-str"))
        .or_else(|| item.get("token"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| uuid.clone());
    let cipher = item.get("cipher").and_then(|v| v.as_str()).map(|s| s.to_string());

    Some(OutboundNodeSpec {
        name,
        kind,
        server,
        port,
        cipher,
        username,
        credential,
        uuid,
        tls,
        sni,
        skip_cert_verify,
        ws_path,
        pqc: PqcPolicy::default(),
        quic_version: QuicVersionPolicy::default(),
        quic_bit_greasing: true,
        dplpmtud_dontfrag: true,
        h2_ext_priority: true,
        extra,
    })
}
