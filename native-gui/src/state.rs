//! Typed UI State & Adaptive Zero-Allocation Runtime Snapshot Cache (`v1.0.3`).
//! Tracks live Network Quality Index (`NQI`), EWMA P95 Jitter, `TrafficMorphMode`,
//! protocol security grading, and IPv4/IPv6 dual-stack pair keys.

use eframe::egui::Color32;
use hajimi_core::ffi::HajimiTelemetrySnapshot;
use hajimi_core::{is_placeholder_demo_server, ConnectionRecord, KernelLogLevel, RuntimeEngine, TrafficMorphMode};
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
    pub underlying_proxy: Option<String>,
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
#[allow(dead_code)]
pub struct ParsedLogEntry {
    pub seq: u64,
    pub time_hms: String,
    pub level: LogLevel,
    pub category: String,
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
    pub core_log_enabled: bool,
    pub logs: Vec<ParsedLogEntry>,
    pub last_log_revision: u64,
    pub last_log_seq: u64,
    pub log_clear_epoch: u64,
    pub total_kernel_logs: usize,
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
            core_log_enabled: engine.is_core_log_enabled(),
            logs: Vec::new(),
            last_log_revision: 0,
            last_log_seq: 0,
            log_clear_epoch: 0,
            total_kernel_logs: 0,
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
        let log_en = engine.is_core_log_enabled();
        if log_en != self.core_log_enabled
            || (log_en && engine.log_revision() != self.last_log_revision)
        {
            self.dirty = true;
        }
        let interval = match active_page {
            NavPage::Logs if log_en => Duration::from_millis(350),
            NavPage::Connections => {
                if idle {
                    Duration::from_millis(800)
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
                let underlying_proxy = item
                    .get("underlying_proxy")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);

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
                    underlying_proxy,
                });
            }
        }
        self.only_demo_nodes = nodes.is_empty() || nodes.iter().all(|n| n.is_demo);
        self.proxies = nodes;

        let grps: Vec<PolicyGroupItem> = engine
            .ordered_policy_groups()
            .into_iter()
            .map(|g| PolicyGroupItem {
                name: g.name,
                group_type: g.group_type,
                selected: g.selected,
                members: g.members,
            })
            .collect();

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

        let log_en = engine.is_core_log_enabled();
        self.core_log_enabled = log_en;
        if !log_en {
            if !self.logs.is_empty() {
                self.logs.clear();
                self.logs.shrink_to_fit();
            }
            self.total_kernel_logs = 0;
            self.last_log_revision = engine.log_revision();
            self.log_clear_epoch = engine.log_clear_epoch();
        } else {
            let cur_rev = engine.log_revision();
            if cur_rev != self.last_log_revision || self.log_clear_epoch != engine.log_clear_epoch() {
                let batch = engine.pull_logs_incremental(self.last_log_seq, self.log_clear_epoch);
                if batch.reset_required {
                    self.logs.clear();
                }
                for e in batch.entries {
                    let level = match e.level {
                        KernelLogLevel::Error => LogLevel::Error,
                        KernelLogLevel::Warn => LogLevel::Warn,
                        KernelLogLevel::Info => LogLevel::Info,
                    };
                    self.logs.push(ParsedLogEntry {
                        seq: e.seq,
                        time_hms: e.local_time,
                        level,
                        category: e.category,
                        message: e.message,
                    });
                }
                if self.logs.len() > 2000 {
                    let extra = self.logs.len() - 2000;
                    self.logs.drain(..extra);
                }
                self.last_log_seq = batch.latest_seq;
                self.log_clear_epoch = batch.clear_epoch;
                self.total_kernel_logs = batch.total_buffered;
                self.last_log_revision = cur_rev;
            }
        }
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
        let raw_clean = line.strip_prefix("- ").unwrap_or(line).trim();
        let clean = match raw_clean.find(" //").or_else(|| raw_clean.find("\t//")).or_else(|| raw_clean.find(" #")) {
            Some(pos) => raw_clean[..pos].trim(),
            None => raw_clean,
        };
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
