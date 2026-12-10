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
const MAX_YAML_LINES: usize = 500_000;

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
    let clean = text.trim_start_matches('\u{feff}').trim_start();
    if clean.is_empty() {
        return false;
    }
    let head_low: String = clean.chars().take(128).collect::<String>().to_ascii_lowercase();
    if head_low.starts_with("<!doctype") || head_low.starts_with("<html") {
        return false;
    }
    for raw in clean.lines().take(600) {
        let t = raw.trim();
        if t.starts_with("proxies:")
            || t.starts_with("proxy-groups:")
            || t.starts_with("mixed-port:")
            || t.starts_with("port:")
            || t.starts_with("socks-port:")
            || t.starts_with("allow-lan:")
            || t.starts_with("rules:")
        {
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
    for (line_no, raw_in) in text.lines().enumerate() {
        if line_no >= MAX_YAML_LINES {
            return Err(format!("YAML profile exceeds maximum line count ({MAX_YAML_LINES})"));
        }
        let raw = if line_no == 0 {
            raw_in.trim_start_matches('\u{feff}')
        } else {
            raw_in
        };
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
                indent += 2;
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
        group_order: Vec::new(),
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
    // P0-4 security hardening: intentionally ignore `external-controller` and `secret` from
    // imported Clash YAML documents so a remote subscription or untrusted profile can never
    // rebind `general.http_api` (e.g. to `0.0.0.0:9090`) or overwrite `general.http_api_key`.
    let _ = (root.get("external-controller"), root.get("secret"));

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
                "url-test" | "urltest" => "url-test".to_string(),
                "load-balance" | "loadbalance" => "load-balance".to_string(),
                "fallback" => "fallback".to_string(),
                "smart" | "ucb1" => "smart".to_string(),
                _ => "select".to_string(),
            };
            let mut members: Vec<String> = g
                .get("proxies")
                .map(|s| s.as_seq().iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                .unwrap_or_default();
            let include_all = g.get("include-all").map(|v| v.as_bool(false)).unwrap_or(false)
                || g.get("include-all-proxies").map(|v| v.as_bool(false)).unwrap_or(false);
            if include_all {
                for p in &prof.proxies {
                    if !members.iter().any(|m| m == &p.name) {
                        members.push(p.name.clone());
                    }
                }
            }
            if !members.is_empty() {
                let test_url = g.get("url").and_then(|v| v.as_str()).map(|s| s.to_string());
                let interval_secs = g
                    .get("interval")
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.trim().parse::<u32>().ok());
                let timeout_ms = g
                    .get("timeout")
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.trim().parse::<u32>().ok());
                let tolerance_ms = g
                    .get("tolerance")
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.trim().parse::<u32>().ok());
                let mut extra_params = BTreeMap::new();
                if include_all {
                    extra_params.insert("include-all-proxies".to_string(), "true".to_string());
                }
                for ek in ["strategy", "filter", "exclude-filter", "hidden", "lazy"] {
                    if let Some(ev) = g.get(ek).and_then(|v| v.as_str()) {
                        if !ev.trim().is_empty() {
                            extra_params.insert(ek.to_string(), ev.trim().to_string());
                        }
                    }
                }
                prof.insert_group_ordered(PolicyGroupSpec {
                    name: name.to_string(),
                    group_type: gtype,
                    members,
                    test_url,
                    interval_secs,
                    timeout_ms,
                    tolerance_ms,
                    extra_params,
                });
            }
        }
    }

    if prof.groups.is_empty() && !prof.proxies.is_empty() {
        let mut names: Vec<String> = prof.proxies.iter().map(|n| n.name.clone()).collect();
        names.push("DIRECT".to_string());
        prof.insert_group_ordered(PolicyGroupSpec::new_select("Proxy", names));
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
        prof.rules.push(RoutingRule::new(RuleKind::Final, "Proxy"));
    }

    Ok((prof, providers))
}

/// Strips inline `// ...` or `# ...` comments from a Surge/Clash rule line
/// while preserving URLs such as `https://...` or `http://...`.
pub fn strip_inline_rule_comment(raw: &str) -> &str {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' && !in_double {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_single && !in_double {
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                let prev_is_colon = i > 0 && bytes[i - 1] == b':';
                if !prev_is_colon {
                    return trimmed[..i].trim();
                }
            }
            if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
                return trimmed[..i].trim();
            }
        }
        i += 1;
    }
    trimmed
}

pub fn parse_clash_or_surge_rule_line(raw_line: &str) -> Option<RoutingRule> {
    let line = strip_inline_rule_comment(raw_line);
    if line.is_empty() || line.starts_with('#') || line.starts_with("//") || line.starts_with(';') {
        return None;
    }
    let cols: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
    if cols.len() < 2 {
        return None;
    }
    let rtype = cols[0].to_ascii_uppercase();
    if rtype == "FINAL" || rtype == "MATCH" {
        let pol = cols[1].trim();
        if pol.is_empty() {
            return None;
        }
        return Some(RoutingRule::new(RuleKind::Final, pol));
    }
    if cols.len() < 3 {
        return None;
    }
    let pat = cols[1].trim();
    let policy = cols[2].trim().to_string();
    if policy.is_empty() {
        return None;
    }
    let no_resolve = cols
        .iter()
        .skip(3)
        .any(|c| c.eq_ignore_ascii_case("no-resolve"));
    let kind = match rtype.as_str() {
        "DOMAIN" => RuleKind::Domain(pat.to_string()),
        "DOMAIN-SUFFIX" => RuleKind::DomainSuffix(pat.to_string()),
        "DOMAIN-KEYWORD" => RuleKind::DomainKeyword(pat.to_string()),
        "GEOSITE" => RuleKind::GeoSite(pat.to_string()),
        "PROCESS-NAME" => RuleKind::ProcessName(pat.to_string()),
        "PROCESS-PATH" => {
            let base = pat.rsplit(['/', '\\']).next().unwrap_or(pat).trim();
            if base.is_empty() {
                return None;
            }
            RuleKind::ProcessName(base.to_string())
        }
        "GEOIP" => RuleKind::GeoIp(pat.to_ascii_uppercase()),
        "RULE-SET" | "DOMAIN-SET" => RuleKind::RuleSet(pat.to_string()),
        "DST-PORT" | "DEST-PORT" => RuleKind::DstPort(pat.parse().ok()?),
        "NETWORK" | "PROTOCOL" => RuleKind::NetworkProto(pat.to_ascii_lowercase()),
        "IP-CIDR" | "IP-CIDR6" => {
            let (ip_s, p_s) = pat.split_once('/')?;
            let net: IpAddr = ip_s.trim().parse().ok()?;
            let plen: u8 = p_s.trim().parse().ok()?;
            RuleKind::IpCidr {
                network: net,
                prefix_len: plen,
            }
        }
        _ => return None,
    };
    Some(RoutingRule::with_no_resolve(kind, policy, no_resolve))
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
        "socks5" | "socks" | "socks4" | "socks4a" => OutboundProtocolKind::Socks5Out,
        "http" | "https" => OutboundProtocolKind::HttpOut,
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
        if let Some(ed) = wsopts.get("max-early-data").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
            extra.insert("max-early-data".to_string(), ed.to_string());
        }
        if let Some(ed_hdr) = wsopts.get("early-data-header-name").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
            extra.insert("early-data-header-name".to_string(), ed_hdr.trim().to_string());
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
            extra.insert("grpc-service-name".to_string(), sn.to_string());
            extra.insert("path".to_string(), format!("/{sn}/Tun"));
        }
    }
    if let Some(oopts) = item.get("obfs-opts") {
        if let Some(m) = oopts.get("mode").and_then(|v| v.as_str()) {
            extra.insert("obfs".to_string(), m.to_string());
        }
        if let Some(h) = oopts.get("host").and_then(|v| v.as_str()) {
            extra.insert("obfs-host".to_string(), h.to_string());
        }
        if let Some(u) = oopts.get("uri").or_else(|| oopts.get("path")).and_then(|v| v.as_str()) {
            extra.insert("obfs-uri".to_string(), u.to_string());
        }
    }
    if let Some(popts) = item.get("plugin-opts") {
        let plugin_name = item.get("plugin").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
        if plugin_name.is_empty() || plugin_name.contains("obfs") {
            if let Some(m) = popts.get("mode").and_then(|v| v.as_str()) {
                extra.insert("obfs".to_string(), m.to_string());
            }
            if let Some(h) = popts.get("host").and_then(|v| v.as_str()) {
                extra.insert("obfs-host".to_string(), h.to_string());
            }
        }
    }
    if ptype == "socks4" {
        extra.insert("socks-version".to_string(), "4".to_string());
    } else if ptype == "socks4a" {
        extra.insert("socks-version".to_string(), "4a".to_string());
    }
    if let Some(hmopts) = item.get("http-mask-options").or_else(|| item.get("httpmask")) {
        if let Some(dis) = hmopts.get("disable") {
            let d = dis.as_bool(false);
            extra.insert("disable-http-mask".to_string(), d.to_string());
            extra.insert("http-mask".to_string(), (!d).to_string());
        }
        if let Some(htls) = hmopts.get("tls") {
            if htls.as_bool(false) {
                tls = true;
            }
        }
        if let Some(m) = hmopts.get("mode").and_then(|v| v.as_str()) {
            extra.insert("http-mask-mode".to_string(), m.to_string());
        }
        if let Some(h) = hmopts.get("host").and_then(|v| v.as_str()) {
            extra.insert("http-mask-host".to_string(), h.to_string());
        }
        if let Some(pr) = hmopts.get("path-root").and_then(|v| v.as_str()) {
            extra.insert("http-mask-path-root".to_string(), pr.to_string());
        }
        if let Some(mux) = hmopts.get("multiplex").and_then(|v| v.as_str()) {
            extra.insert("http-mask-multiplex".to_string(), mux.to_string());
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
        "alterId",
        "alter-id",
        "aead",
        "vmess-aead",
        "token",
        "socks-version",
        "ports",
        "protocol",
        "protocol-param",
        "obfs",
        "obfs-host",
        "obfs-uri",
        "obfs-password",
        "obfs-param",
        "udp-port",
        "http-mask-path-root",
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
        "userkey",
        "user-key",
        "fallback-endpoints",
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
        "dns",
        "dns-server",
        "dialer-proxy",
        "underlying-proxy",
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
                    "pre-shared-key" if kind == OutboundProtocolKind::WireGuard => "preshared-key",
                    "dns" if kind == OutboundProtocolKind::WireGuard => "dns-server",
                    "ip" if kind == OutboundProtocolKind::WireGuard => "self-ip",
                    "ipv6" if kind == OutboundProtocolKind::WireGuard => "self-ip-v6",
                    "udp" => "udp-relay",
                    "dialer-proxy" => "underlying-proxy",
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
        .or_else(|| item.get("key"))
        .or_else(|| item.get("private-key"))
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

fn yaml_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

pub fn format_routing_rule_line(rule: &RoutingRule, use_surge_final: bool) -> String {
    let pol = rule.target_policy.trim();
    match &rule.kind {
        RuleKind::Domain(d) => format!("DOMAIN,{d},{pol}"),
        RuleKind::DomainSuffix(d) => format!("DOMAIN-SUFFIX,{d},{pol}"),
        RuleKind::DomainKeyword(d) => format!("DOMAIN-KEYWORD,{d},{pol}"),
        RuleKind::GeoSite(g) => format!("GEOSITE,{g},{pol}"),
        RuleKind::ProcessName(p) => format!("PROCESS-NAME,{p},{pol}"),
        RuleKind::IpCidr { network, prefix_len } => {
            let tag = if network.is_ipv6() { "IP-CIDR6" } else { "IP-CIDR" };
            if rule.no_resolve {
                format!("{tag},{network}/{prefix_len},{pol},no-resolve")
            } else {
                format!("{tag},{network}/{prefix_len},{pol}")
            }
        }
        RuleKind::GeoIp(c) => {
            if rule.no_resolve {
                format!("GEOIP,{c},{pol},no-resolve")
            } else {
                format!("GEOIP,{c},{pol}")
            }
        }
        RuleKind::RuleSet(rs) => format!("RULE-SET,{rs},{pol}"),
        RuleKind::DstPort(p) => format!("DST-PORT,{p},{pol}"),
        RuleKind::NetworkProto(np) => format!("NETWORK,{np},{pol}"),
        RuleKind::Final => {
            if use_surge_final {
                format!("FINAL,{pol}")
            } else {
                format!("MATCH,{pol}")
            }
        }
    }
}

fn append_yaml_alpn(out: &mut String, alpn_opt: Option<&str>) {
    let Some(raw) = alpn_opt.map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    let items: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(yaml_quote)
        .collect();
    if !items.is_empty() {
        out.push_str(&format!("    alpn: [{}]\n", items.join(", ")));
    }
}

fn append_yaml_carrier(out: &mut String, n: &OutboundNodeSpec) {
    let Some(net_raw) = n.opt("network").map(str::trim).filter(|s| !s.is_empty()) else {
        if let Some(ref wp) = n.ws_path {
            out.push_str("    network: ws\n    ws-opts:\n");
            out.push_str(&format!("      path: {}\n", yaml_quote(wp)));
            if let Some(wh) = n.opt("ws-host").filter(|s| !s.is_empty()) {
                out.push_str("      headers:\n");
                out.push_str(&format!("        Host: {}\n", yaml_quote(wh)));
            }
        }
        return;
    };
    let net = net_raw.to_ascii_lowercase();
    out.push_str(&format!("    network: {net}\n"));
    match net.as_str() {
        "ws" | "httpupgrade" => {
            let p = n.ws_path.as_deref().or_else(|| n.opt("path")).unwrap_or("/");
            out.push_str("    ws-opts:\n");
            out.push_str(&format!("      path: {}\n", yaml_quote(p)));
            if let Some(wh) = n.opt("ws-host").filter(|s| !s.is_empty()) {
                out.push_str("      headers:\n");
                out.push_str(&format!("        Host: {}\n", yaml_quote(wh)));
            }
            if let Some(ed) = n.opt("max-early-data").and_then(|s| s.trim().parse::<usize>().ok()).filter(|&v| v > 0) {
                out.push_str(&format!("      max-early-data: {ed}\n"));
            }
            if let Some(ed_hdr) = n.opt("early-data-header-name").filter(|s| !s.trim().is_empty()) {
                out.push_str(&format!("      early-data-header-name: {}\n", yaml_quote(ed_hdr.trim())));
            }
        }
        "grpc" => {
            let svc = n
                .opt("grpc-service-name")
                .or_else(|| n.opt("path"))
                .unwrap_or("grpc")
                .trim_start_matches('/')
                .trim_end_matches("/Tun");
            out.push_str("    grpc-opts:\n");
            out.push_str(&format!("      grpc-service-name: {}\n", yaml_quote(svc)));
        }
        "h2" => {
            let p = n.opt("path").or(n.ws_path.as_deref()).unwrap_or("/");
            out.push_str("    h2-opts:\n");
            out.push_str(&format!("      path: {}\n", yaml_quote(p)));
            if let Some(wh) = n.opt("ws-host").filter(|s| !s.is_empty()) {
                out.push_str(&format!("      host: [{}]\n", yaml_quote(wh)));
            }
        }
        _ => {}
    }
}

/// Exports a complete `HajimiProfile` into a valid, round-trippable Clash.Meta YAML document
/// preserving all 19 outbound protocols, `underlying-proxy` / `dialer-proxy` relay chains,
/// ordered `proxy-groups`, `dns` settings, `rule-providers`, and `rules`.
pub fn export_clash_yaml_profile(prof: &HajimiProfile) -> String {
    let mut y = String::with_capacity(4096);
    y.push_str(&format!("port: {}\n", prof.general.http_port));
    y.push_str(&format!("socks-port: {}\n", prof.general.socks_port));
    y.push_str("allow-lan: false\n");
    y.push_str("mode: rule\n");
    y.push_str(&format!(
        "log-level: {}\n",
        if prof.general.enable_core_log { "info" } else { "silent" }
    ));
    y.push_str(&format!("ipv6: {}\n\n", prof.general.ipv6_dns_enabled));

    y.push_str("dns:\n  enable: true\n");
    y.push_str(&format!("  ipv6: {}\n", prof.general.ipv6_dns_enabled));
    y.push_str(&format!(
        "  enhanced-mode: {}\n",
        if prof.general.fake_ip_enabled {
            "fake-ip"
        } else {
            "normal"
        }
    ));
    if !prof.general.encrypted_dns_servers.is_empty() || !prof.general.dns_servers.is_empty() {
        y.push_str("  nameserver:\n");
        for ns in prof
            .general
            .encrypted_dns_servers
            .iter()
            .chain(prof.general.dns_servers.iter())
        {
            if !ns.trim().is_empty() {
                y.push_str(&format!("    - {}\n", yaml_quote(ns.trim())));
            }
        }
    }
    y.push('\n');

    y.push_str("proxies:\n");
    for n in &prof.proxies {
        if matches!(n.kind, OutboundProtocolKind::Direct | OutboundProtocolKind::Reject) {
            continue;
        }
        let ptype = match n.kind {
            OutboundProtocolKind::QVeil => "qveil",
            OutboundProtocolKind::Hysteria => "hysteria",
            OutboundProtocolKind::Hysteria2 => "hysteria2",
            OutboundProtocolKind::TuicV5 => "tuic",
            OutboundProtocolKind::TrustTunnelMasque => "trusttunnel",
            OutboundProtocolKind::VlessRealityVision => "vless",
            OutboundProtocolKind::Trojan => "trojan",
            OutboundProtocolKind::VmessAead => "vmess",
            OutboundProtocolKind::Shadowsocks2022 | OutboundProtocolKind::ShadowsocksAead => "ss",
            OutboundProtocolKind::ShadowsocksR => "ssr",
            OutboundProtocolKind::Socks5Out => match n.opt("socks-version") {
                Some("4") => "socks4",
                Some("4a") | Some("4A") => "socks4a",
                _ => "socks5",
            },
            OutboundProtocolKind::HttpOut => "http",
            OutboundProtocolKind::WireGuard => "wireguard",
            OutboundProtocolKind::SshV2 => "ssh",
            OutboundProtocolKind::SnellV5 => "snell",
            OutboundProtocolKind::AnyTls => "anytls",
            OutboundProtocolKind::Sudoku => "sudoku",
            OutboundProtocolKind::Mieru => "mieru",
            OutboundProtocolKind::Direct | OutboundProtocolKind::Reject => continue,
        };
        y.push_str(&format!("  - name: {}\n", yaml_quote(&n.name)));
        y.push_str(&format!("    type: {ptype}\n"));
        y.push_str(&format!("    server: {}\n", yaml_quote(&n.server)));
        y.push_str(&format!("    port: {}\n", n.port));

        let udp_on = n.flag("udp-relay", true);
        match n.kind {
            OutboundProtocolKind::QVeil => {
                let pk = n
                    .opt("public-key")
                    .or_else(|| n.opt("pubkey"))
                    .or(n.credential.as_deref())
                    .unwrap_or("");
                y.push_str(&format!("    public-key: {}\n", yaml_quote(pk)));
                if let Some(sid) = n.opt("short-id").or_else(|| n.opt("sid")) {
                    y.push_str(&format!("    short-id: {}\n", yaml_quote(sid)));
                }
                if let Some(m) = n.opt("mode").or_else(|| n.opt("transport-mode")) {
                    y.push_str(&format!("    mode: {}\n", yaml_quote(m)));
                }
                if let Some(h) = n.opt("hop-ports").or_else(|| n.opt("hop")) {
                    y.push_str(&format!("    hop-ports: {}\n", yaml_quote(h)));
                }
                if let Some(hi) = n.opt("hop-interval").or_else(|| n.opt("hop_int")) {
                    y.push_str(&format!("    hop-interval: {}\n", yaml_quote(hi)));
                }
                if let Some(fec) = n.opt("fec") {
                    y.push_str(&format!("    fec: {}\n", yaml_quote(fec)));
                }
                y.push_str(&format!("    tls: {}\n", n.tls));
                if let Some(ref sni) = n.sni {
                    if !sni.is_empty() {
                        y.push_str(&format!("    sni: {}\n", yaml_quote(sni)));
                    }
                }
                if n.skip_cert_verify {
                    y.push_str("    skip-cert-verify: true\n");
                }
            }
            OutboundProtocolKind::VlessRealityVision => {
                let uid = n.uuid.as_deref().or(n.credential.as_deref()).unwrap_or("");
                y.push_str(&format!("    uuid: {}\n", yaml_quote(uid)));
                y.push_str(&format!("    udp: {udp_on}\n"));
                if let Some(fl) = n.opt("flow").filter(|s| !s.is_empty() && *s != "none") {
                    y.push_str(&format!("    flow: {}\n", yaml_quote(fl)));
                }
                if let Some(fp) = n.opt("client-fingerprint").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    client-fingerprint: {}\n", yaml_quote(fp)));
                }
                append_yaml_carrier(&mut y, n);
                y.push_str(&format!("    tls: {}\n", n.tls));
                if let Some(ref sni) = n.sni {
                    if !sni.is_empty() {
                        y.push_str(&format!("    servername: {}\n", yaml_quote(sni)));
                    }
                }
                if n.skip_cert_verify {
                    y.push_str("    skip-cert-verify: true\n");
                }
                append_yaml_alpn(&mut y, n.opt("alpn"));
                if let Some(rpk) = n
                    .opt("reality-public-key")
                    .or_else(|| n.opt("public-key"))
                    .filter(|s| !s.is_empty())
                {
                    y.push_str("    reality-opts:\n");
                    y.push_str(&format!("      public-key: {}\n", yaml_quote(rpk)));
                    if let Some(sid) = n.opt("short-id").or_else(|| n.opt("sid")).filter(|s| !s.is_empty()) {
                        y.push_str(&format!("      short-id: {}\n", yaml_quote(sid)));
                    }
                }
            }
            OutboundProtocolKind::VmessAead => {
                let uid = n.uuid.as_deref().or(n.credential.as_deref()).unwrap_or("");
                y.push_str(&format!("    uuid: {}\n", yaml_quote(uid)));
                let aid = n.opt("alterId").or_else(|| n.opt("alter-id")).unwrap_or("0");
                y.push_str(&format!("    alterId: {}\n", aid.parse::<u16>().unwrap_or(0)));
                y.push_str(&format!(
                    "    cipher: {}\n",
                    yaml_quote(n.cipher.as_deref().unwrap_or("auto"))
                ));
                if let Some(ae) = n.opt("aead").or_else(|| n.opt("vmess-aead")) {
                    y.push_str(&format!("    aead: {}\n", !ae.eq_ignore_ascii_case("false") && ae != "0"));
                }
                y.push_str(&format!("    udp: {udp_on}\n"));
                append_yaml_carrier(&mut y, n);
                y.push_str(&format!("    tls: {}\n", n.tls));
                if let Some(ref sni) = n.sni {
                    if !sni.is_empty() {
                        y.push_str(&format!("    servername: {}\n", yaml_quote(sni)));
                    }
                }
                if n.skip_cert_verify {
                    y.push_str("    skip-cert-verify: true\n");
                }
                append_yaml_alpn(&mut y, n.opt("alpn"));
            }
            OutboundProtocolKind::Trojan => {
                y.push_str(&format!(
                    "    password: {}\n",
                    yaml_quote(n.credential.as_deref().unwrap_or(""))
                ));
                y.push_str(&format!("    udp: {udp_on}\n"));
                append_yaml_carrier(&mut y, n);
                if let Some(ref sni) = n.sni {
                    if !sni.is_empty() {
                        y.push_str(&format!("    sni: {}\n", yaml_quote(sni)));
                    }
                }
                if n.skip_cert_verify {
                    y.push_str("    skip-cert-verify: true\n");
                }
                append_yaml_alpn(&mut y, n.opt("alpn"));
            }
            OutboundProtocolKind::ShadowsocksAead | OutboundProtocolKind::Shadowsocks2022 => {
                let def_c = if n.kind == OutboundProtocolKind::Shadowsocks2022 {
                    "2022-blake3-aes-128-gcm"
                } else {
                    "aes-128-gcm"
                };
                y.push_str(&format!(
                    "    cipher: {}\n",
                    yaml_quote(n.cipher.as_deref().unwrap_or(def_c))
                ));
                y.push_str(&format!(
                    "    password: {}\n",
                    yaml_quote(n.credential.as_deref().unwrap_or(""))
                ));
                y.push_str(&format!("    udp: {udp_on}\n"));
                if let Some(obfs) = n.opt("obfs").filter(|s| !s.is_empty() && *s != "none") {
                    y.push_str("    plugin: obfs\n    plugin-opts:\n");
                    y.push_str(&format!("      mode: {}\n", yaml_quote(obfs)));
                    if let Some(oh) = n.opt("obfs-host").filter(|s| !s.is_empty()) {
                        y.push_str(&format!("      host: {}\n", yaml_quote(oh)));
                    }
                }
            }
            OutboundProtocolKind::ShadowsocksR => {
                y.push_str(&format!(
                    "    cipher: {}\n",
                    yaml_quote(n.cipher.as_deref().unwrap_or("aes-128-cfb"))
                ));
                y.push_str(&format!(
                    "    password: {}\n",
                    yaml_quote(n.credential.as_deref().unwrap_or(""))
                ));
                y.push_str(&format!(
                    "    protocol: {}\n",
                    yaml_quote(n.opt("protocol").unwrap_or("origin"))
                ));
                if let Some(pp) = n.opt("protocol-param").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    protocol-param: {}\n", yaml_quote(pp)));
                }
                y.push_str(&format!(
                    "    obfs: {}\n",
                    yaml_quote(n.opt("obfs").unwrap_or("plain"))
                ));
                if let Some(op) = n.opt("obfs-param").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    obfs-param: {}\n", yaml_quote(op)));
                }
                y.push_str(&format!("    udp: {udp_on}\n"));
            }
            OutboundProtocolKind::Hysteria2 => {
                y.push_str(&format!(
                    "    password: {}\n",
                    yaml_quote(n.credential.as_deref().unwrap_or(""))
                ));
                if let Some(ref sni) = n.sni {
                    if !sni.is_empty() {
                        y.push_str(&format!("    sni: {}\n", yaml_quote(sni)));
                    }
                }
                y.push_str(&format!("    skip-cert-verify: {}\n", n.skip_cert_verify));
                if let Some(obfs) = n.opt("obfs").filter(|s| !s.is_empty() && *s != "none") {
                    y.push_str(&format!("    obfs: {}\n", yaml_quote(obfs)));
                }
                if let Some(opw) = n.opt("obfs-password").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    obfs-password: {}\n", yaml_quote(opw)));
                }
                if let Some(up) = n.opt("up").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    up: {}\n", yaml_quote(up)));
                }
                if let Some(dn) = n.opt("down").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    down: {}\n", yaml_quote(dn)));
                }
                if let Some(pts) = n.opt("ports").or_else(|| n.opt("hop-ports")).filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    ports: {}\n", yaml_quote(pts)));
                }
                append_yaml_alpn(&mut y, n.opt("alpn"));
            }
            OutboundProtocolKind::Hysteria => {
                let auth = n.opt("auth-str").or(n.credential.as_deref()).unwrap_or("");
                y.push_str(&format!("    auth-str: {}\n", yaml_quote(auth)));
                if let Some(pr) = n.opt("protocol").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    protocol: {}\n", yaml_quote(pr)));
                }
                if let Some(up) = n.opt("up").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    up: {}\n", yaml_quote(up)));
                }
                if let Some(dn) = n.opt("down").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    down: {}\n", yaml_quote(dn)));
                }
                if let Some(ref sni) = n.sni {
                    if !sni.is_empty() {
                        y.push_str(&format!("    sni: {}\n", yaml_quote(sni)));
                    }
                }
                y.push_str(&format!("    skip-cert-verify: {}\n", n.skip_cert_verify));
                if let Some(obfs) = n.opt("obfs").filter(|s| !s.is_empty() && *s != "none") {
                    y.push_str(&format!("    obfs: {}\n", yaml_quote(obfs)));
                }
                if let Some(pts) = n.opt("ports").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    ports: {}\n", yaml_quote(pts)));
                }
                append_yaml_alpn(&mut y, n.opt("alpn"));
            }
            OutboundProtocolKind::TuicV5 => {
                let ver = n.opt("version").unwrap_or("5");
                let uid = n.uuid.as_deref().unwrap_or("");
                if ver.trim_start_matches(['v', 'V']) == "4" || (uid.is_empty() && n.opt("token").is_some()) {
                    let tok = n.opt("token").or(n.credential.as_deref()).unwrap_or("");
                    y.push_str("    version: 4\n");
                    y.push_str(&format!("    token: {}\n", yaml_quote(tok)));
                } else {
                    y.push_str(&format!("    uuid: {}\n", yaml_quote(uid)));
                    y.push_str(&format!(
                        "    password: {}\n",
                        yaml_quote(n.credential.as_deref().unwrap_or(""))
                    ));
                }
                if let Some(ref sni) = n.sni {
                    if !sni.is_empty() {
                        y.push_str(&format!("    sni: {}\n", yaml_quote(sni)));
                    }
                }
                append_yaml_alpn(&mut y, n.opt("alpn").or(Some("h3")));
                if let Some(cc) = n.opt("congestion-controller").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    congestion-controller: {}\n", yaml_quote(cc)));
                }
                if let Some(um) = n.opt("udp-relay-mode").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    udp-relay-mode: {}\n", yaml_quote(um)));
                }
                if n.flag("reduce-rtt", false) {
                    y.push_str("    reduce-rtt: true\n");
                }
                if n.flag("disable-sni", false) {
                    y.push_str("    disable-sni: true\n");
                }
                y.push_str(&format!("    skip-cert-verify: {}\n", n.skip_cert_verify));
            }
            OutboundProtocolKind::AnyTls => {
                y.push_str(&format!(
                    "    password: {}\n",
                    yaml_quote(n.credential.as_deref().unwrap_or(""))
                ));
                if let Some(ref sni) = n.sni {
                    if !sni.is_empty() {
                        y.push_str(&format!("    sni: {}\n", yaml_quote(sni)));
                    }
                }
                y.push_str(&format!("    skip-cert-verify: {}\n", n.skip_cert_verify));
                y.push_str(&format!("    udp: {udp_on}\n"));
                if let Some(fp) = n.opt("client-fingerprint").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    client-fingerprint: {}\n", yaml_quote(fp)));
                }
                if let Some(ver) = n.opt("version").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    version: {}\n", ver.trim_start_matches(['v', 'V'])));
                }
                append_yaml_alpn(&mut y, n.opt("alpn"));
            }
            OutboundProtocolKind::SnellV5 => {
                let psk = n.opt("psk").or(n.credential.as_deref()).unwrap_or("");
                y.push_str(&format!("    psk: {}\n", yaml_quote(psk)));
                if !n.flag("snell-version-omitted", false) {
                    let ver = n.opt("version").unwrap_or("4").trim_start_matches(['v', 'V']);
                    y.push_str(&format!("    version: {}\n", ver.parse::<u8>().unwrap_or(4)));
                }
                y.push_str(&format!("    reuse: {}\n", n.flag("reuse", true)));
                if let Some(m) = n.opt("mode").filter(|s| !s.is_empty() && *s != "default") {
                    y.push_str(&format!("    mode: {}\n", yaml_quote(m)));
                }
                if let Some(uk) = n.opt("user-key").or_else(|| n.opt("userkey")).filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    user-key: {}\n", yaml_quote(uk)));
                }
                if let Some(up_p) = n.opt("udp-port").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    udp-port: {up_p}\n"));
                }
                if let Some(obfs) = n.opt("obfs").filter(|s| !s.is_empty() && *s != "none") {
                    y.push_str("    obfs-opts:\n");
                    y.push_str(&format!("      mode: {}\n", yaml_quote(obfs)));
                    if let Some(oh) = n.opt("obfs-host").filter(|s| !s.is_empty()) {
                        y.push_str(&format!("      host: {}\n", yaml_quote(oh)));
                    }
                    if let Some(ou) = n.opt("obfs-uri").filter(|s| !s.is_empty()) {
                        y.push_str(&format!("      uri: {}\n", yaml_quote(ou)));
                    }
                }
            }
            OutboundProtocolKind::TrustTunnelMasque => {
                if let Some(ref u) = n.username {
                    if !u.is_empty() {
                        y.push_str(&format!("    username: {}\n", yaml_quote(u)));
                    }
                }
                if let Some(ref pw) = n.credential {
                    if !pw.is_empty() {
                        y.push_str(&format!("    password: {}\n", yaml_quote(pw)));
                    }
                }
                if let Some(ref sni) = n.sni {
                    if !sni.is_empty() {
                        y.push_str(&format!("    sni: {}\n", yaml_quote(sni)));
                    }
                }
                if let Some(m) = n.opt("mode").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    mode: {}\n", yaml_quote(m)));
                }
                y.push_str(&format!("    skip-cert-verify: {}\n", n.skip_cert_verify));
                append_yaml_alpn(&mut y, n.opt("alpn"));
            }
            OutboundProtocolKind::WireGuard => {
                let priv_k = n.opt("private-key").or(n.credential.as_deref()).unwrap_or("");
                let pub_k = n.opt("peer-public-key").or_else(|| n.opt("public-key")).unwrap_or("");
                y.push_str(&format!("    private-key: {}\n", yaml_quote(priv_k)));
                y.push_str(&format!("    public-key: {}\n", yaml_quote(pub_k)));
                if let Some(psk) = n
                    .opt("preshared-key")
                    .or_else(|| n.opt("pre-shared-key"))
                    .filter(|s| !s.is_empty())
                {
                    y.push_str(&format!("    pre-shared-key: {}\n", yaml_quote(psk)));
                }
                let ip = n.opt("self-ip").or_else(|| n.opt("ip")).unwrap_or("10.66.66.2");
                y.push_str(&format!("    ip: {}\n", yaml_quote(ip)));
                if let Some(ip6) = n.opt("self-ip-v6").or_else(|| n.opt("ipv6")).filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    ipv6: {}\n", yaml_quote(ip6)));
                }
                if let Some(mtu) = n.opt("mtu").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    mtu: {}\n", mtu.parse::<u16>().unwrap_or(1420)));
                }
                if let Some(dns) = n.opt("dns-server").or_else(|| n.opt("dns")).filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    dns: {}\n", yaml_quote(dns)));
                }
                if let Some(fb) = n.opt("fallback-endpoints").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    fallback-endpoints: {}\n", yaml_quote(fb)));
                }
                y.push_str("    udp: true\n");
            }
            OutboundProtocolKind::SshV2 => {
                y.push_str(&format!(
                    "    username: {}\n",
                    yaml_quote(n.username.as_deref().unwrap_or("root"))
                ));
                let priv_k = n.opt("private-key").unwrap_or("");
                if !priv_k.is_empty() {
                    y.push_str(&format!("    private-key: {}\n", yaml_quote(priv_k)));
                }
                if let Some(ref pw) = n.credential {
                    if !pw.is_empty() && pw != priv_k {
                        y.push_str(&format!("    password: {}\n", yaml_quote(pw)));
                    }
                }
                if let Some(hk) = n.opt("host-key").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    host-key: {}\n", yaml_quote(hk)));
                }
                if n.skip_cert_verify {
                    y.push_str("    skip-cert-verify: true\n");
                }
            }
            OutboundProtocolKind::Mieru => {
                y.push_str(&format!(
                    "    transport: {}\n",
                    yaml_quote(n.opt("transport").unwrap_or("TCP"))
                ));
                y.push_str(&format!(
                    "    multiplexing: {}\n",
                    yaml_quote(n.opt("multiplexing").unwrap_or("MULTIPLEXING_LOW"))
                ));
                y.push_str(&format!(
                    "    username: {}\n",
                    yaml_quote(n.username.as_deref().unwrap_or(""))
                ));
                y.push_str(&format!(
                    "    password: {}\n",
                    yaml_quote(n.credential.as_deref().unwrap_or(""))
                ));
                if let Some(mtu) = n.opt("mtu").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    mtu: {}\n", mtu.parse::<u16>().unwrap_or(1400)));
                }
                if let Some(ver) = n.opt("version").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    version: {}\n", yaml_quote(ver)));
                }
            }
            OutboundProtocolKind::Sudoku => {
                let key = n.opt("key").or(n.credential.as_deref()).unwrap_or("");
                y.push_str(&format!("    key: {}\n", yaml_quote(key)));
                if let Some(ae) = n.opt("aead-method").or(n.cipher.as_deref()).filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    aead-method: {}\n", yaml_quote(ae)));
                }
                if let Some(tt) = n.opt("table-type").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    table-type: {}\n", yaml_quote(tt)));
                }
                if let Some(ct) = n.opt("custom-table").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    custom-table: {}\n", yaml_quote(ct)));
                }
                y.push_str(&format!(
                    "    enable-pure-downlink: {}\n",
                    n.flag("enable-pure-downlink", true)
                ));
                if let Some(pmin) = n.opt("padding-min").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    padding-min: {}\n", pmin.parse::<u8>().unwrap_or(5)));
                }
                if let Some(pmax) = n.opt("padding-max").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    padding-max: {}\n", pmax.parse::<u8>().unwrap_or(15)));
                }
                let dis_mask = n.flag("disable-http-mask", false) || !n.flag("http-mask", true);
                y.push_str(&format!("    http-mask: {}\n", !dis_mask));
                if dis_mask {
                    y.push_str("    disable-http-mask: true\n");
                }
                if let Some(mm) = n.opt("http-mask-mode").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    http-mask-mode: {}\n", yaml_quote(mm)));
                }
                if let Some(mh) = n.opt("http-mask-host").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    http-mask-host: {}\n", yaml_quote(mh)));
                }
                if let Some(mp) = n.opt("http-mask-path-root").filter(|s| !s.is_empty()) {
                    y.push_str(&format!("    http-mask-path-root: {}\n", yaml_quote(mp)));
                }
                if n.tls {
                    y.push_str("    tls: true\n");
                    if let Some(ref sni) = n.sni {
                        if !sni.is_empty() {
                            y.push_str(&format!("    sni: {}\n", yaml_quote(sni)));
                        }
                    }
                    if n.skip_cert_verify {
                        y.push_str("    skip-cert-verify: true\n");
                    }
                }
            }
            OutboundProtocolKind::Socks5Out => {
                if let Some(ref u) = n.username {
                    if !u.is_empty() {
                        y.push_str(&format!("    username: {}\n", yaml_quote(u)));
                    }
                }
                if let Some(ref pw) = n.credential {
                    if !pw.is_empty() {
                        y.push_str(&format!("    password: {}\n", yaml_quote(pw)));
                    }
                }
                y.push_str(&format!("    tls: {}\n", n.tls));
                if n.tls {
                    y.push_str(&format!("    skip-cert-verify: {}\n", n.skip_cert_verify));
                    if let Some(ref sni) = n.sni {
                        if !sni.is_empty() {
                            y.push_str(&format!("    sni: {}\n", yaml_quote(sni)));
                        }
                    }
                }
                y.push_str(&format!("    udp: {udp_on}\n"));
            }
            OutboundProtocolKind::HttpOut => {
                if let Some(ref u) = n.username {
                    if !u.is_empty() {
                        y.push_str(&format!("    username: {}\n", yaml_quote(u)));
                    }
                }
                if let Some(ref pw) = n.credential {
                    if !pw.is_empty() {
                        y.push_str(&format!("    password: {}\n", yaml_quote(pw)));
                    }
                }
                y.push_str(&format!("    tls: {}\n", n.tls));
                if n.tls {
                    y.push_str(&format!("    skip-cert-verify: {}\n", n.skip_cert_verify));
                    if let Some(ref sni) = n.sni {
                        if !sni.is_empty() {
                            y.push_str(&format!("    sni: {}\n", yaml_quote(sni)));
                        }
                    }
                }
            }
            OutboundProtocolKind::Direct | OutboundProtocolKind::Reject => {}
        }

        if let Some(relay) = n
            .opt("underlying-proxy")
            .or_else(|| n.opt("dialer-proxy"))
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("DIRECT"))
        {
            y.push_str(&format!("    dialer-proxy: {}\n", yaml_quote(relay)));
            y.push_str(&format!("    underlying-proxy: {}\n", yaml_quote(relay)));
        }
    }
    y.push('\n');

    let group_names = prof.ordered_group_names();
    if !group_names.is_empty() {
        y.push_str("proxy-groups:\n");
        for gname in group_names {
            let Some(g) = prof.groups.get(&gname) else {
                continue;
            };
            y.push_str(&format!("  - name: {}\n", yaml_quote(&g.name)));
            y.push_str(&format!("    type: {}\n", g.group_type));
            y.push_str("    proxies:\n");
            for m in &g.members {
                y.push_str(&format!("      - {}\n", yaml_quote(m)));
            }
            if let Some(ref u) = g.test_url {
                if !u.trim().is_empty() {
                    y.push_str(&format!("    url: {}\n", yaml_quote(u.trim())));
                }
            }
            if let Some(iv) = g.interval_secs {
                y.push_str(&format!("    interval: {iv}\n"));
            }
            if let Some(tm) = g.timeout_ms {
                y.push_str(&format!("    timeout: {tm}\n"));
            }
            if let Some(tol) = g.tolerance_ms {
                y.push_str(&format!("    tolerance: {tol}\n"));
            }
            for (ek, ev) in &g.extra_params {
                if ek == "include-all-proxies" {
                    continue;
                }
                y.push_str(&format!("    {ek}: {}\n", yaml_quote(ev)));
            }
        }
        y.push('\n');
    }

    if !prof.rule_providers.is_empty() {
        let mut sorted_rp: Vec<(&String, &String)> = prof.rule_providers.iter().collect();
        sorted_rp.sort_by_key(|(k, _)| *k);
        y.push_str("rule-providers:\n");
        for (name, url) in sorted_rp {
            y.push_str(&format!("  {}:\n", yaml_quote(name)));
            y.push_str("    type: http\n    behavior: classical\n");
            y.push_str(&format!("    url: {}\n", yaml_quote(url)));
            y.push_str("    interval: 86400\n");
        }
        y.push('\n');
    }

    y.push_str("rules:\n");
    if prof.rules.is_empty() {
        y.push_str("  - MATCH,Proxy\n");
    } else {
        for r in &prof.rules {
            y.push_str(&format!("  - {}\n", format_routing_rule_line(r, false)));
        }
    }
    y
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_clash_yaml_ignores_external_controller_and_secret() {
        let malicious_yaml = r#"
mixed-port: 7890
external-controller: 0.0.0.0:9090
secret: attacker-controlled-secret
proxies:
  - { name: "Test-SS", type: ss, server: 192.0.2.10, port: 8388, cipher: aes-128-gcm, password: "demo" }
rules:
  - MATCH,DIRECT
"#;
        let (prof, _) = parse_clash_yaml_profile(malicious_yaml).expect("valid Clash YAML");
        assert_eq!(
            prof.general.http_api.as_deref(),
            Some("127.0.0.1:6171"),
            "external-controller in Clash YAML must not hijack local http_api"
        );
        assert!(
            prof.general.http_api_key.is_none(),
            "secret in Clash YAML must not overwrite local http_api_key"
        );
        assert_eq!(prof.proxies.len(), 1);
    }

    #[test]
    fn test_clash_yaml_and_surge_conf_full_profile_export_roundtrip() {
        let src_yaml = r#"
port: 7890
socks-port: 7891
ipv6: true
dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  nameserver:
    - "https://dns.cloudflare.com/dns-query"
    - "223.5.5.5"
proxies:
  - name: "SG-VLESS-Transit"
    type: vless
    server: "198.51.100.10"
    port: 443
    uuid: "11111111-2222-3333-4444-555555555555"
    flow: "xtls-rprx-vision"
    tls: true
    servername: "www.microsoft.com"
    reality-opts:
      public-key: "FAKEkeyFAKEkeyFAKEkeyFAKEkeyFAKEkeyFAKEkeyA"
      short-id: "0123456789abcdef"
  - name: "US-SOCKS5-Chained"
    type: socks5
    server: "203.0.113.55"
    port: 1080
    username: "u1"
    password: "p1"
    tls: false
    dialer-proxy: "SG-VLESS-Transit"
    underlying-proxy: "SG-VLESS-Transit"
  - name: "JP-QVeil"
    type: qveil
    server: "192.0.2.88"
    port: 31403
    public-key: "FAKEkeyFAKEkeyFAKEkeyFAKEkeyFAKEkeyFAKEkeyA"
    short-id: "0102030405060708"
    mode: "auto"
    sni: "www.cloudflare.com"
proxy-groups:
  - name: "Proxy"
    type: select
    proxies:
      - "Auto-Fast"
      - "SG-VLESS-Transit"
      - "US-SOCKS5-Chained"
      - "JP-QVeil"
      - "DIRECT"
  - name: "Auto-Fast"
    type: url-test
    proxies:
      - "SG-VLESS-Transit"
      - "JP-QVeil"
    url: "http://cp.cloudflare.com/generate_204"
    interval: 300
    tolerance: 50
rule-providers:
  "reject-list":
    type: http
    behavior: classical
    url: "https://example.com/reject.yaml"
    interval: 86400
rules:
  - DOMAIN-SUFFIX,google.com,Proxy
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - RULE-SET,reject-list,REJECT
  - GEOIP,CN,DIRECT,no-resolve
  - MATCH,Proxy
"#;
        let (orig, _) = parse_clash_yaml_profile(src_yaml).expect("parse original yaml");
        let exported_yaml = export_clash_yaml_profile(&orig);
        let (reparsed_yaml, _) = parse_clash_yaml_profile(&exported_yaml).expect("reparse exported yaml");
        assert_eq!(reparsed_yaml.proxies.len(), 3);
        assert_eq!(reparsed_yaml.ordered_group_names(), vec!["Proxy", "Auto-Fast"]);
        assert_eq!(reparsed_yaml.rules.len(), 5);
        assert!(reparsed_yaml.general.ipv6_dns_enabled);
        let chained = reparsed_yaml.proxies.iter().find(|n| n.name == "US-SOCKS5-Chained").unwrap();
        assert_eq!(chained.opt("underlying-proxy"), Some("SG-VLESS-Transit"));

        let exported_conf = orig.export_surge_conf();
        let reparsed_conf = HajimiProfile::parse_conf(&exported_conf).expect("reparse exported conf");
        assert_eq!(reparsed_conf.proxies.len(), 3);
        assert_eq!(reparsed_conf.ordered_group_names(), vec!["Proxy", "Auto-Fast"]);
        assert_eq!(reparsed_conf.rules.len(), 5);
        let chained_c = reparsed_conf.proxies.iter().find(|n| n.name == "US-SOCKS5-Chained").unwrap();
        assert_eq!(chained_c.opt("underlying-proxy"), Some("SG-VLESS-Transit"));
    }
}
