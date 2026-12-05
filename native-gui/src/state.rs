//! Typed UI State & Adaptive Zero-Allocation Runtime Snapshot Cache (`v0.9.4`).
//! Tracks live Network Quality Index (`NQI`), EWMA P95 Jitter, `TrafficMorphMode`,
//! protocol security grading, and IPv4/IPv6 dual-stack pair keys.

use eframe::egui::Color32;
use hajimi_core::ffi::HajimiTelemetrySnapshot;
use hajimi_core::{is_placeholder_demo_server, ConnectionRecord, RuntimeEngine, TrafficMorphMode};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NavPage {
    Dashboard,
    Proxies,
    Profiles,
    Rules,
    Dns,
    Connections,
    Logs,
    Diagnostics,
    Settings,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NodeSecurityTier {
    PqcOrZeroTrust,
    VerifiedAead,
    SkipCertVerify,
    WeakOrUnverified,
}

#[derive(Clone)]
#[allow(dead_code)]
pub struct ProxyNodeItem {
    pub name: String,
    pub pair_key: String,
    pub proto_raw: String,
    pub proto_badge: &'static str,
    pub server: String,
    pub port: u16,
    pub latency_ms: Option<u32>,
    pub is_demo: bool,
    pub is_ipv6: bool,
    pub skip_cert_verify: bool,
    pub security_tier: NodeSecurityTier,
}

#[derive(Clone)]
#[allow(dead_code)]
pub struct PolicyGroupItem {
    pub name: String,
    pub group_type: String,
    pub selected: String,
    pub members: Vec<String>,
}

#[derive(Clone)]
pub struct RuleViewRow {
    pub kind: String,
    pub pattern: String,
    pub policy: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

#[derive(Clone)]
pub struct ParsedLogEntry {
    pub time_hms: String,
    pub level: LogLevel,
    pub message: String,
}

pub struct UiRuntimeCache {
    last_refresh: Instant,
    dirty: bool,
    pub snapshot: HajimiTelemetrySnapshot,
    pub outbound_mode: String,
    pub global_outbound: String,
    pub active_node_label: String,
    pub active_rtt_ms: u32,
    pub active_jitter_ms: u32,
    pub active_nqi: u8,
    pub morph_mode: TrafficMorphMode,
    pub only_demo_nodes: bool,
    pub proxies: Vec<ProxyNodeItem>,
    pub groups: Vec<PolicyGroupItem>,
    pub active_conns: Vec<ConnectionRecord>,
    pub recent_conns: Vec<ConnectionRecord>,
    pub logs: Vec<ParsedLogEntry>,
    pub cleared_log_count: usize,
}

impl UiRuntimeCache {
    pub fn new(engine: &RuntimeEngine) -> Self {
        let mut s = Self {
            last_refresh: Instant::now() - Duration::from_secs(10),
            dirty: true,
            snapshot: engine.snapshot(),
            outbound_mode: "rule".to_string(),
            global_outbound: "DIRECT".to_string(),
            active_node_label: "DIRECT".to_string(),
            active_rtt_ms: 0,
            active_jitter_ms: 0,
            active_nqi: 96,
            morph_mode: engine.traffic_morph_mode(),
            only_demo_nodes: true,
            proxies: Vec::new(),
            groups: Vec::new(),
            active_conns: Vec::new(),
            recent_conns: Vec::new(),
            logs: Vec::new(),
            cleared_log_count: 0,
        };
        s.refresh_now(engine);
        s
    }

    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    pub fn is_traffic_idle(&self) -> bool {
        self.snapshot.downlink_bytes_per_sec == 0 && self.snapshot.uplink_bytes_per_sec == 0
    }

    pub fn refresh_if_due(&mut self, engine: &RuntimeEngine, active_page: NavPage) {
        let idle = self.is_traffic_idle();
        let interval = match active_page {
            NavPage::Connections | NavPage::Logs => {
                if idle {
                    Duration::from_millis(900)
                } else {
                    Duration::from_millis(450)
                }
            }
            NavPage::Dashboard => {
                if idle {
                    Duration::from_millis(1200)
                } else {
                    Duration::from_millis(650)
                }
            }
            _ => Duration::from_millis(1500),
        };
        if self.dirty || self.last_refresh.elapsed() >= interval {
            self.refresh_now(engine);
        }
    }

    pub fn refresh_now(&mut self, engine: &RuntimeEngine) {
        self.dirty = false;
        self.last_refresh = Instant::now();
        self.snapshot = engine.snapshot();
        self.outbound_mode = engine.outbound_mode();
        self.global_outbound = engine.resolve_global_outbound();
        self.morph_mode = engine.traffic_morph_mode();

        let pval = engine.policies_json();
        let mut nodes = Vec::new();
        if let Some(arr) = pval.get("proxies").and_then(|v| v.as_array()) {
            nodes.reserve(arr.len());
            for item in arr {
                let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("Node").to_string();
                let proto_raw = item.get("protocol").and_then(|v| v.as_str()).unwrap_or("Trojan").to_string();
                let server = item.get("server").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let port = item.get("port").and_then(|v| v.as_u64()).unwrap_or(443) as u16;
                let latency_ms = item.get("latency_ms").and_then(|v| v.as_u64()).map(|n| n as u32);
                let tls = item.get("tls").and_then(|v| v.as_bool()).unwrap_or(false);
                let skip_cert_verify = item.get("skip_cert_verify").and_then(|v| v.as_bool()).unwrap_or(false);
                let has_reality = item.get("has_reality").and_then(|v| v.as_bool()).unwrap_or(false);
                let has_host_key = item.get("has_host_key").and_then(|v| v.as_bool()).unwrap_or(false);
                let pqc_str = item.get("pqc").and_then(|v| v.as_str()).unwrap_or("disabled");

                let is_demo = is_placeholder_demo_server(&server);
                let is_ipv6 = server.trim_matches(['[', ']']).contains(':')
                    || name.to_ascii_uppercase().contains("IPV6");
                let proto_badge = short_protocol_badge(&proto_raw);
                let security_tier = classify_security_tier(
                    proto_badge,
                    tls,
                    skip_cert_verify,
                    has_reality,
                    has_host_key,
                    pqc_str,
                );
                let pair_key = normalize_dual_stack_pair_key(&name);

                nodes.push(ProxyNodeItem {
                    name,
                    pair_key,
                    proto_raw,
                    proto_badge,
                    server,
                    port,
                    latency_ms,
                    is_demo,
                    is_ipv6,
                    skip_cert_verify,
                    security_tier,
                });
            }
        }
        self.only_demo_nodes = nodes.is_empty() || nodes.iter().all(|n| n.is_demo);
        self.proxies = nodes;

        let gval = engine.policy_groups_json();
        let mut grps = Vec::new();
        if let Some(obj) = gval.as_object() {
            for (gname, spec) in obj {
                let gtype = spec.get("type").and_then(|v| v.as_str()).unwrap_or("select").to_string();
                let selected = spec.get("selected").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let members: Vec<String> = spec
                    .get("members")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
                    .unwrap_or_default();
                grps.push(PolicyGroupItem {
                    name: gname.clone(),
                    group_type: gtype,
                    selected,
                    members,
                });
            }
        }
        grps.sort_by(|a, b| {
            group_sort_rank(&a.name)
                .cmp(&group_sort_rank(&b.name))
                .then_with(|| a.name.cmp(&b.name))
        });

        self.active_node_label = match self.outbound_mode.as_str() {
            "direct" => "DIRECT · 全局直连".to_string(),
            "global" => self.global_outbound.clone(),
            _ => grps
                .first()
                .map(|g| g.selected.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "DIRECT".to_string()),
        };
        let (q_rtt, q_jit, q_nqi) = engine.active_node_quality(&self.active_node_label);
        self.active_rtt_ms = q_rtt;
        self.active_jitter_ms = q_jit;
        self.active_nqi = q_nqi;
        self.groups = grps;

        let mut act = engine.active_connections_json();
        act.sort_by(|a, b| b.id.cmp(&a.id));
        self.active_conns = act;

        let mut rec = engine.recent_connections_json();
        rec.reverse();
        self.recent_conns = rec;

        let raw_logs = engine.recent_logs();
        if self.cleared_log_count > raw_logs.len() {
            self.cleared_log_count = 0;
        }
        self.logs = raw_logs
            .into_iter()
            .skip(self.cleared_log_count)
            .map(|line| parse_raw_log_line(&line))
            .collect();
    }
}

fn classify_security_tier(
    badge: &str,
    tls: bool,
    skip_cert_verify: bool,
    has_reality: bool,
    has_host_key: bool,
    pqc_str: &str,
) -> NodeSecurityTier {
    if badge == "SSR" {
        return NodeSecurityTier::WeakOrUnverified;
    }
    if (badge == "HTTP" || badge == "SOCKS5") && !tls {
        return NodeSecurityTier::WeakOrUnverified;
    }
    if badge == "SSH" && !has_host_key {
        return NodeSecurityTier::WeakOrUnverified;
    }
    if skip_cert_verify && !has_reality && badge != "WG" && badge != "QVeil" {
        return NodeSecurityTier::SkipCertVerify;
    }
    if badge == "QVeil" || badge == "WG" || has_reality || !pqc_str.eq_ignore_ascii_case("disabled") {
        return NodeSecurityTier::PqcOrZeroTrust;
    }
    NodeSecurityTier::VerifiedAead
}

fn normalize_dual_stack_pair_key(name: &str) -> String {
    let mut s = name.trim().to_string();
    for suf in [
        "-IPv4", "-IPv6", "_IPv4", "_IPv6", " IPv4", " IPv6", "-v4", "-v6", "(IPv4)", "(IPv6)",
    ] {
        if let Some(stripped) = s.strip_suffix(suf) {
            s = stripped.trim().to_string();
            break;
        }
    }
    s
}

fn group_sort_rank(name: &str) -> u8 {
    if name == "Proxy" || name.contains("节点选择") || name.contains("主策略") {
        0
    } else if name.starts_with("Auto") || name.contains("自动") {
        1
    } else {
        2
    }
}

pub fn short_protocol_badge(proto: &str) -> &'static str {
    let p = proto.to_ascii_lowercase().replace(['_', '-'], "");
    if p == "group" {
        "策略组"
    } else if p.contains("qveil") {
        "QVeil"
    } else if p.contains("vless") {
        "VLESS"
    } else if p.contains("vmess") {
        "VMess"
    } else if p.contains("hysteria2") {
        "HY2"
    } else if p.contains("hysteria") {
        "HY1"
    } else if p.contains("tuic") {
        "TUIC"
    } else if p.contains("2022") {
        "SS2022"
    } else if p.contains("shadowsocksr") || p == "ssr" {
        "SSR"
    } else if p.contains("shadowsocks") || p == "ss" {
        "SS"
    } else if p.contains("trojan") {
        "Trojan"
    } else if p.contains("anytls") {
        "AnyTLS"
    } else if p.contains("snell") {
        "Snell"
    } else if p.contains("wireguard") {
        "WG"
    } else if p.contains("trusttunnel") || p.contains("masque") {
        "MASQUE"
    } else if p.contains("mieru") {
        "Mieru"
    } else if p.contains("sudoku") {
        "Sudoku"
    } else if p.contains("ssh") {
        "SSH"
    } else if p.contains("socks") {
        "SOCKS5"
    } else if p.contains("http") {
        "HTTP"
    } else {
        "DIRECT"
    }
}

pub fn protocol_badge_color(badge: &str, is_light: bool) -> Color32 {
    match badge {
        "QVeil" => if is_light { Color32::from_rgb(124, 58, 237) } else { Color32::from_rgb(167, 139, 250) },
        "VLESS" => if is_light { Color32::from_rgb(13, 148, 136) } else { Color32::from_rgb(45, 212, 191) },
        "HY2" | "HY1" | "TUIC" => if is_light { Color32::from_rgb(37, 99, 235) } else { Color32::from_rgb(96, 165, 250) },
        "SS2022" | "SS" | "SSR" => if is_light { Color32::from_rgb(2, 132, 199) } else { Color32::from_rgb(56, 189, 248) },
        "VMess" => if is_light { Color32::from_rgb(79, 70, 229) } else { Color32::from_rgb(129, 140, 248) },
        "Trojan" | "AnyTLS" => if is_light { Color32::from_rgb(217, 119, 6) } else { Color32::from_rgb(251, 191, 36) },
        "WG" | "MASQUE" => if is_light { Color32::from_rgb(5, 150, 105) } else { Color32::from_rgb(52, 211, 153) },
        _ => if is_light { Color32::from_rgb(71, 85, 105) } else { Color32::from_rgb(148, 163, 184) },
    }
}

fn parse_raw_log_line(raw: &str) -> ParsedLogEntry {
    let mut rest = raw.trim();
    let mut time_hms = String::from("--:--:--");
    if let Some(after_open) = rest.strip_prefix('[') {
        if let Some((ts_str, tail)) = after_open.split_once(']') {
            if let Ok(secs) = ts_str.trim().parse::<u64>() {
                let day_s = secs % 86400;
                let hh = (day_s / 3600) % 24;
                let mm = (day_s % 3600) / 60;
                let ss = day_s % 60;
                time_hms = format!("{hh:02}:{mm:02}:{ss:02}");
            }
            rest = tail.trim();
        }
    }
    let mut level = LogLevel::Info;
    if let Some(after_lvl) = rest.strip_prefix('[') {
        if let Some((lvl_s, tail)) = after_lvl.split_once(']') {
            level = match lvl_s.trim().to_ascii_uppercase().as_str() {
                "ERROR" | "ERR" => LogLevel::Error,
                "WARN" | "WARNING" => LogLevel::Warn,
                _ => LogLevel::Info,
            };
            rest = tail.trim();
        }
    }
    ParsedLogEntry {
        time_hms,
        level,
        message: rest.to_string(),
    }
}

pub fn parse_rules_from_conf(conf: &str) -> Vec<RuleViewRow> {
    let mut out = Vec::new();
    let mut in_rule = false;
    for raw in conf.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_rule = line.eq_ignore_ascii_case("[rule]");
            continue;
        }
        if line == "rules:" {
            in_rule = true;
            continue;
        }
        if !in_rule {
            continue;
        }
        let clean = line.strip_prefix("- ").unwrap_or(line).trim();
        let cols: Vec<&str> = clean.split(',').map(|s| s.trim()).collect();
        if cols.len() >= 2
            && (cols[0].eq_ignore_ascii_case("FINAL") || cols[0].eq_ignore_ascii_case("MATCH"))
        {
            out.push(RuleViewRow {
                kind: cols[0].to_ascii_uppercase(),
                pattern: "* (全网默认兜底)".to_string(),
                policy: cols[1].to_string(),
            });
        } else if cols.len() >= 3 {
            out.push(RuleViewRow {
                kind: cols[0].to_ascii_uppercase(),
                pattern: cols[1].to_string(),
                policy: cols[2].to_string(),
            });
        }
    }
    out
}

pub fn fmt_bytes_rate(bps: u64) -> String {
    if bps >= 1_048_576 {
        format!("{:6.2} MB/s", bps as f64 / 1_048_576.0_f64)
            .trim_start()
            .to_string()
    } else if bps >= 1024 {
        format!("{:5.1} KB/s", bps as f64 / 1024.0_f64)
            .trim_start()
            .to_string()
    } else {
        format!("{bps} B/s")
    }
}

pub fn fmt_total_bytes(b: u64) -> String {
    if b >= 1_073_741_824 {
        format!("{:.2} GB", b as f64 / 1_073_741_824.0_f64)
    } else if b >= 1_048_576 {
        format!("{:.1} MB", b as f64 / 1_048_576.0_f64)
    } else if b >= 1024 {
        format!("{:.0} KB", b as f64 / 1024.0_f64)
    } else {
        format!("{b} B")
    }
}
