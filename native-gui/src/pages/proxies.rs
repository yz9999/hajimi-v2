//! 19-Protocol Node Matrix with Per-Protocol Isolated Config Modal & Share-Link Import (`v1.0.3`).

use crate::components::widgets::{
    latency_badge_compact, modal_window_frame, page_header, pill_switch, primary_button,
    protocol_badge_compact, render_modal_backdrop, security_badge_compact, signal_bars_compact,
    soft_button, SurfaceCard,
};
use crate::state::{short_protocol_badge, NodeSecurityTier, UiRuntimeCache};
use crate::theme::Palette;
use eframe::egui::{
    self, Align, Layout, Margin, Pos2, Rect, RichText, Rounding, Sense, Stroke, Vec2,
};

pub const ALL_PROTOCOLS: &[(&str, &str, u16)] = &[
    ("vless", "VLESS (Vision / REALITY / WS / gRPC)", 443),
    ("vmess", "VMess (AEAD / WS / gRPC)", 443),
    ("trojan", "Trojan (TLS / WS / gRPC)", 443),
    ("hysteria2", "Hysteria 2 (QUIC / Salamander)", 443),
    ("tuic", "TUIC v4 / v5 (QUIC / 0-RTT)", 443),
    ("mieru", "Mieru (TCP / UDP 抗探测)", 20011),
    ("sudoku", "Sudoku (ASCII / Entropy / UoT)", 20012),
    ("qveil", "QVeil (ML-KEM-768 抗量子双态)", 31403),
    ("ss", "Shadowsocks (AEAD)", 8388),
    ("ss2022", "Shadowsocks 2022 (BLAKE3)", 8388),
    ("anytls", "AnyTLS (TLS 填充多路复用)", 443),
    ("snell", "Snell v1–v6 (Argon2id / AEAD)", 20003),
    ("trusttunnel", "TrustTunnel (HTTP/2 MASQUE)", 443),
    ("wireguard", "WireGuard (Noise_IKpsk2 双栈)", 51820),
    ("hysteria", "Hysteria v1 (QUIC)", 20009),
    ("ssr", "ShadowsocksR (协议/混淆)", 20020),
    ("ssh", "SSH v2 隧道", 22),
    ("socks5", "SOCKS 5 / 4a / 4 代理", 1080),
    ("http", "HTTP / HTTPS 代理", 443),
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NodeSortMode {
    DualStackPair,
    LowestLatency,
    ProtocolCluster,
    OriginalOrder,
}

impl NodeSortMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::DualStackPair => "双栈成对",
            Self::LowestLatency => "延迟最优",
            Self::ProtocolCluster => "协议聚类",
            Self::OriginalOrder => "原始顺序",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::DualStackPair => Self::LowestLatency,
            Self::LowestLatency => Self::ProtocolCluster,
            Self::ProtocolCluster => Self::OriginalOrder,
            Self::OriginalOrder => Self::DualStackPair,
        }
    }

    pub fn as_key(self) -> &'static str {
        match self {
            Self::DualStackPair => "dual_stack",
            Self::LowestLatency => "lowest_latency",
            Self::ProtocolCluster => "protocol_cluster",
            Self::OriginalOrder => "original",
        }
    }

    pub fn from_key(s: &str) -> Self {
        match s.trim() {
            "dual_stack" => Self::DualStackPair,
            "lowest_latency" => Self::LowestLatency,
            "protocol_cluster" => Self::ProtocolCluster,
            _ => Self::OriginalOrder,
        }
    }
}

/// Clean per-protocol configuration state. The modal UI renders ONLY the fields
/// belonging to `self.proto`, keeping each protocol's configuration isolated.
#[derive(Clone)]
pub struct NodeConfigForm {
    pub editing_original_name: Option<String>,
    pub proto: String,
    pub name: String,
    pub server: String,
    pub port: String,

    // Auth / Identity
    pub uuid: String,
    pub username: String,
    pub password: String,
    pub cipher: String,
    pub alter_id: String,

    // Transport / Carrier
    pub network: String,
    pub ws_path: String,
    pub ws_host: String,
    pub grpc_service: String,
    pub vless_flow: String,
    pub client_fingerprint: String,

    // TLS / REALITY
    pub security_mode: String, // "tls" | "reality" | "none"
    pub tls_enabled: bool,
    pub sni: String,
    pub alpn: String,
    pub skip_cert_verify: bool,
    pub reality_pubkey: String,
    pub reality_short_id: String,
    pub udp_enabled: bool,

    // QVeil dedicated
    pub qveil_pubkey: String,
    pub qveil_sid: String,
    pub qveil_mode: String,
    pub qveil_hop: String,
    pub qveil_hop_int: String,
    pub qveil_fec: String,

    // Hysteria2 / Hysteria v1 dedicated
    pub hy2_obfs_enabled: bool,
    pub hy2_obfs_password: String,
    pub up_mbps: String,
    pub down_mbps: String,
    pub hy_ports: String,
    pub hy1_protocol: String,

    // TUIC v4 / v5 dedicated
    pub tuic_version: String,
    pub tuic_cc: String,
    pub tuic_udp_mode: String,
    pub tuic_reduce_rtt: bool,
    pub tuic_disable_sni: bool,
    pub socks_version: String,

    // Mieru dedicated
    pub mieru_transport: String,
    pub mieru_multiplexing: String,
    pub mieru_mtu: String,

    // Sudoku dedicated
    pub sudoku_key: String,
    pub sudoku_aead: String,
    pub sudoku_table_type: String,
    pub sudoku_custom_table: String,
    pub sudoku_pure_downlink: bool,
    pub sudoku_pad_min: String,
    pub sudoku_pad_max: String,
    pub sudoku_http_mask: bool,
    pub sudoku_mask_mode: String,
    pub sudoku_mask_host: String,
    pub sudoku_mask_path: String,

    // Snell / SSR dedicated
    pub snell_version: String,
    pub snell_reuse: bool,
    pub snell_v6_mode: String,
    pub snell_udp_port: String,
    pub obfs_mode: String,
    pub obfs_host: String,
    pub obfs_uri: String,
    pub ssr_protocol: String,
    pub ssr_protocol_param: String,
    pub ssr_obfs: String,
    pub ssr_obfs_param: String,

    // WireGuard dedicated
    pub wg_private_key: String,
    pub wg_peer_pubkey: String,
    pub wg_preshared_key: String,
    pub wg_ip: String,
    pub wg_ipv6: String,
    pub wg_mtu: String,

    // SSH dedicated
    pub ssh_use_privkey: bool,
    pub ssh_private_key: String,
    pub ssh_host_key: String,

    // Proxy Forwarding / Relay Chaining (`underlying-proxy` / `dialer-proxy`)
    pub underlying_proxy: String,
}

impl Default for NodeConfigForm {
    fn default() -> Self {
        let mut s = Self {
            editing_original_name: None,
            proto: "vless".to_string(),
            name: String::new(),
            server: String::new(),
            port: "443".to_string(),
            uuid: String::new(),
            username: String::new(),
            password: String::new(),
            cipher: "aes-128-gcm".to_string(),
            alter_id: "0".to_string(),
            network: "tcp".to_string(),
            ws_path: "/".to_string(),
            ws_host: String::new(),
            grpc_service: "grpc".to_string(),
            vless_flow: "xtls-rprx-vision".to_string(),
            client_fingerprint: String::new(),
            security_mode: "reality".to_string(),
            tls_enabled: true,
            sni: String::new(),
            alpn: String::new(),
            skip_cert_verify: false,
            reality_pubkey: String::new(),
            reality_short_id: String::new(),
            udp_enabled: true,
            qveil_pubkey: String::new(),
            qveil_sid: String::new(),
            qveil_mode: "auto".to_string(),
            qveil_hop: "37500-41499".to_string(),
            qveil_hop_int: "15-40".to_string(),
            qveil_fec: "auto".to_string(),
            hy2_obfs_enabled: false,
            hy2_obfs_password: String::new(),
            up_mbps: "100".to_string(),
            down_mbps: "500".to_string(),
            hy_ports: String::new(),
            hy1_protocol: "udp".to_string(),
            tuic_version: "5".to_string(),
            tuic_cc: "bbr".to_string(),
            tuic_udp_mode: "native".to_string(),
            tuic_reduce_rtt: true,
            tuic_disable_sni: false,
            socks_version: "5".to_string(),
            mieru_transport: "TCP".to_string(),
            mieru_multiplexing: "MULTIPLEXING_LOW".to_string(),
            mieru_mtu: "1400".to_string(),
            sudoku_key: String::new(),
            sudoku_aead: "chacha20-poly1305".to_string(),
            sudoku_table_type: "prefer_ascii".to_string(),
            sudoku_custom_table: String::new(),
            sudoku_pure_downlink: true,
            sudoku_pad_min: "5".to_string(),
            sudoku_pad_max: "15".to_string(),
            sudoku_http_mask: true,
            sudoku_mask_mode: "legacy".to_string(),
            sudoku_mask_host: String::new(),
            sudoku_mask_path: String::new(),
            snell_version: "4".to_string(),
            snell_reuse: true,
            snell_v6_mode: "default".to_string(),
            snell_udp_port: String::new(),
            obfs_mode: "none".to_string(),
            obfs_host: String::new(),
            obfs_uri: "/".to_string(),
            ssr_protocol: "origin".to_string(),
            ssr_protocol_param: String::new(),
            ssr_obfs: "plain".to_string(),
            ssr_obfs_param: String::new(),
            wg_private_key: String::new(),
            wg_peer_pubkey: String::new(),
            wg_preshared_key: String::new(),
            wg_ip: "10.66.66.2".to_string(),
            wg_ipv6: String::new(),
            wg_mtu: "1420".to_string(),
            ssh_use_privkey: false,
            ssh_private_key: String::new(),
            ssh_host_key: String::new(),
            underlying_proxy: String::new(),
        };
        s.apply_protocol_defaults("vless");
        s
    }
}

fn yaml_q(s: &str) -> String {
    format!("\"{}\"", s.trim().replace('\\', "\\\\").replace('"', "\\\""))
}

fn percent_encode_uri_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

impl NodeConfigForm {
    pub fn apply_protocol_defaults(&mut self, new_proto: &str) {
        self.proto = new_proto.to_string();
        if let Some(&(_, _, def_port)) = ALL_PROTOCOLS.iter().find(|&&(k, _, _)| k == new_proto) {
            if self.editing_original_name.is_none() {
                self.port = def_port.to_string();
            }
        }
        match new_proto {
            "ss" => self.cipher = "aes-128-gcm".to_string(),
            "ss2022" => self.cipher = "2022-blake3-aes-128-gcm".to_string(),
            "vmess" => self.cipher = "auto".to_string(),
            "ssr" => self.cipher = "aes-128-cfb".to_string(),
            "tuic" => self.alpn = "h3".to_string(),
            "trusttunnel" => self.alpn = "h2".to_string(),
            "http" => self.tls_enabled = true,
            "socks5" => self.tls_enabled = false,
            _ => {}
        }
    }

    pub fn from_node_spec(spec: &hajimi_core::hajimi_protocol::quic_mux::OutboundNodeSpec) -> Self {
        use hajimi_core::hajimi_protocol::quic_mux::OutboundProtocolKind;

        let mut f = Self::default();
        let proto = match spec.kind {
            OutboundProtocolKind::QVeil => "qveil",
            OutboundProtocolKind::Hysteria => "hysteria",
            OutboundProtocolKind::Hysteria2 => "hysteria2",
            OutboundProtocolKind::TuicV5 => "tuic",
            OutboundProtocolKind::TrustTunnelMasque => "trusttunnel",
            OutboundProtocolKind::VlessRealityVision => "vless",
            OutboundProtocolKind::Trojan => "trojan",
            OutboundProtocolKind::VmessAead => "vmess",
            OutboundProtocolKind::Shadowsocks2022 => "ss2022",
            OutboundProtocolKind::ShadowsocksAead => "ss",
            OutboundProtocolKind::ShadowsocksR => "ssr",
            OutboundProtocolKind::Socks5Out => "socks5",
            OutboundProtocolKind::HttpOut => "http",
            OutboundProtocolKind::WireGuard => "wireguard",
            OutboundProtocolKind::SshV2 => "ssh",
            OutboundProtocolKind::SnellV5 => "snell",
            OutboundProtocolKind::AnyTls => "anytls",
            OutboundProtocolKind::Sudoku => "sudoku",
            OutboundProtocolKind::Mieru => "mieru",
            OutboundProtocolKind::Direct | OutboundProtocolKind::Reject => "vless",
        };
        f.apply_protocol_defaults(proto);
        f.editing_original_name = Some(spec.name.clone());
        f.name = spec.name.clone();
        f.server = spec.server.clone();
        f.port = spec.port.to_string();

        f.uuid = spec.uuid.clone().unwrap_or_default();
        f.username = spec.username.clone().unwrap_or_default();
        f.password = spec
            .credential
            .clone()
            .or_else(|| spec.opt("psk").map(str::to_string))
            .or_else(|| spec.opt("auth-str").map(str::to_string))
            .unwrap_or_default();
        if let Some(ref c) = spec.cipher {
            if !c.is_empty() {
                f.cipher = c.clone();
            }
        }
        if let Some(aid) = spec.opt("alterId") {
            f.alter_id = aid.to_string();
        }

        f.tls_enabled = spec.tls;
        f.skip_cert_verify = spec.skip_cert_verify;
        f.sni = spec.sni.clone().unwrap_or_default();
        f.alpn = spec.opt("alpn").unwrap_or("").to_string();
        f.udp_enabled = spec.flag("udp-relay", true);

        f.network = spec.opt("network").unwrap_or("tcp").to_ascii_lowercase();
        if f.network == "grpc" {
            let raw_svc = spec
                .opt("grpc-service-name")
                .or_else(|| spec.opt("path"))
                .unwrap_or("grpc");
            f.grpc_service = raw_svc
                .trim_start_matches('/')
                .trim_end_matches("/Tun")
                .to_string();
        } else {
            if let Some(p) = spec.ws_path.as_deref().or_else(|| spec.opt("path")) {
                f.ws_path = p.to_string();
            }
            f.ws_host = spec.opt("ws-host").unwrap_or("").to_string();
        }

        f.vless_flow = spec.opt("flow").unwrap_or("none").to_string();
        f.client_fingerprint = spec.opt("client-fingerprint").unwrap_or("").to_string();
        f.reality_pubkey = spec
            .opt("reality-public-key")
            .or_else(|| if proto == "vless" { spec.opt("public-key") } else { None })
            .unwrap_or("")
            .to_string();
        f.reality_short_id = spec
            .opt("short-id")
            .or_else(|| spec.opt("sid"))
            .unwrap_or("")
            .to_string();
        f.security_mode = if !f.reality_pubkey.is_empty() {
            "reality".to_string()
        } else if spec.tls {
            "tls".to_string()
        } else {
            "none".to_string()
        };

        // QVeil
        if proto == "qveil" {
            f.qveil_pubkey = spec
                .opt("public-key")
                .or_else(|| spec.opt("pubkey"))
                .or(spec.credential.as_deref())
                .unwrap_or("")
                .to_string();
            if let Some(sid) = spec.opt("short-id").or_else(|| spec.opt("sid")) {
                f.qveil_sid = sid.to_string();
            }
            if let Some(m) = spec.opt("mode").or_else(|| spec.opt("transport-mode")) {
                f.qveil_mode = m.to_string();
            }
            if let Some(h) = spec.opt("hop-ports").or_else(|| spec.opt("hop")) {
                f.qveil_hop = h.to_string();
            }
            if let Some(hi) = spec.opt("hop-interval").or_else(|| spec.opt("hop_int")) {
                f.qveil_hop_int = hi.to_string();
            }
            if let Some(fec) = spec.opt("fec") {
                f.qveil_fec = fec.to_string();
            }
        }

        // Hysteria2 / Hysteria v1
        let obfs_raw = spec.opt("obfs").unwrap_or("");
        f.hy2_obfs_enabled = obfs_raw.eq_ignore_ascii_case("salamander");
        f.hy2_obfs_password = spec
            .opt("obfs-password")
            .unwrap_or(if proto == "hysteria" { obfs_raw } else { "" })
            .to_string();
        if let Some(up) = spec.opt("up") {
            f.up_mbps = up.to_string();
        }
        if let Some(dn) = spec.opt("down") {
            f.down_mbps = dn.to_string();
        }
        if let Some(ports) = spec.opt("ports").or_else(|| spec.opt("hop-ports")) {
            f.hy_ports = ports.to_string();
        }
        if let Some(pr) = spec.opt("protocol") {
            f.hy1_protocol = pr.to_string();
        }

        // TUIC v4 / v5 & SOCKS version
        if let Some(tv) = spec.opt("version") {
            f.tuic_version = tv.trim_start_matches(['v', 'V']).to_string();
        } else if proto == "tuic" && f.uuid.is_empty() && spec.opt("token").is_some() {
            f.tuic_version = "4".to_string();
            f.password = spec.opt("token").unwrap_or("").to_string();
        }
        if let Some(sv) = spec.opt("socks-version").or_else(|| if proto == "socks5" { spec.opt("version") } else { None }) {
            f.socks_version = sv.to_string();
        }
        if let Some(cc) = spec.opt("congestion-controller") {
            f.tuic_cc = cc.to_string();
        }
        if let Some(um) = spec.opt("udp-relay-mode") {
            f.tuic_udp_mode = um.to_string();
        }
        f.tuic_reduce_rtt = spec.flag("reduce-rtt", false);
        f.tuic_disable_sni = spec.flag("disable-sni", false);

        // Mieru
        if let Some(tr) = spec.opt("transport") {
            f.mieru_transport = tr.to_ascii_uppercase();
        } else if f.network.eq_ignore_ascii_case("udp") {
            f.mieru_transport = "UDP".to_string();
        }
        if let Some(mx) = spec.opt("multiplexing") {
            f.mieru_multiplexing = mx.to_string();
        }
        if let Some(mtu) = spec.opt("mtu") {
            f.mieru_mtu = mtu.to_string();
            f.wg_mtu = mtu.to_string();
        }

        // Sudoku
        if proto == "sudoku" {
            f.sudoku_key = spec
                .opt("key")
                .or(spec.credential.as_deref())
                .unwrap_or("")
                .to_string();
            if let Some(ae) = spec.opt("aead-method") {
                f.sudoku_aead = ae.to_string();
            }
            if let Some(tt) = spec.opt("table-type") {
                f.sudoku_table_type = tt.to_string();
            }
            f.sudoku_custom_table = spec.opt("custom-table").unwrap_or("").to_string();
            f.sudoku_pure_downlink = spec.flag("enable-pure-downlink", true);
            if let Some(pmin) = spec.opt("padding-min") {
                f.sudoku_pad_min = pmin.to_string();
            }
            if let Some(pmax) = spec.opt("padding-max") {
                f.sudoku_pad_max = pmax.to_string();
            }
            let disable_mask = spec.flag("disable-http-mask", false);
            f.sudoku_http_mask = if disable_mask {
                false
            } else {
                spec.flag("http-mask", true)
            };
            if let Some(mm) = spec.opt("http-mask-mode") {
                f.sudoku_mask_mode = mm.to_string();
            }
            f.sudoku_mask_host = spec.opt("http-mask-host").unwrap_or("").to_string();
            f.sudoku_mask_path = spec.opt("http-mask-path-root").unwrap_or("").to_string();
        }

        // Snell & SSR
        if let Some(ver) = spec.opt("version") {
            f.snell_version = ver.trim_start_matches(['v', 'V']).to_string();
        }
        f.snell_reuse = spec.flag("reuse", false);
        if proto == "snell" {
            if let Some(m6) = spec.opt("mode") {
                f.snell_v6_mode = m6.to_string();
            }
            if let Some(up_p) = spec.opt("udp-port") {
                f.snell_udp_port = up_p.to_string();
            }
            if let Some(ou) = spec.opt("obfs-uri") {
                f.obfs_uri = ou.to_string();
            }
        }
        if !obfs_raw.is_empty() {
            f.obfs_mode = obfs_raw.to_string();
            f.ssr_obfs = obfs_raw.to_string();
        }
        if let Some(oh) = spec.opt("obfs-host") {
            f.obfs_host = oh.to_string();
        }
        if let Some(pr) = spec.opt("protocol") {
            f.ssr_protocol = pr.to_string();
        }
        if let Some(pp) = spec.opt("protocol-param") {
            f.ssr_protocol_param = pp.to_string();
        }
        if let Some(op) = spec.opt("obfs-param") {
            f.ssr_obfs_param = op.to_string();
        }

        // WireGuard & SSH
        f.wg_private_key = spec
            .opt("private-key")
            .or_else(|| if proto == "wireguard" { spec.credential.as_deref() } else { None })
            .unwrap_or("")
            .to_string();
        f.wg_peer_pubkey = spec
            .opt("peer-public-key")
            .or_else(|| spec.opt("public-key"))
            .unwrap_or("")
            .to_string();
        f.wg_preshared_key = spec
            .opt("pre-shared-key")
            .or_else(|| spec.opt("preshared-key"))
            .unwrap_or("")
            .to_string();
        if let Some(ip) = spec.opt("self-ip").or_else(|| spec.opt("ip")) {
            f.wg_ip = ip.to_string();
        }
        f.wg_ipv6 = spec
            .opt("self-ip-v6")
            .or_else(|| spec.opt("ipv6"))
            .unwrap_or("")
            .to_string();
        if proto == "ssh" {
            f.ssh_private_key = spec.opt("private-key").unwrap_or("").to_string();
            f.ssh_use_privkey = !f.ssh_private_key.is_empty();
            f.ssh_host_key = spec.opt("host-key").unwrap_or("").to_string();
        }

        f.underlying_proxy = spec
            .opt("underlying-proxy")
            .or_else(|| spec.opt("dialer-proxy"))
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("DIRECT"))
            .unwrap_or("")
            .to_string();

        f
    }

    #[allow(dead_code)]
    pub fn from_node_json(v: &serde_json::Value) -> Self {
        let mut f = Self::default();
        let name = v.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string();
        f.editing_original_name = Some(name.clone());
        f.name = name;
        f.server = v.get("server").and_then(|x| x.as_str()).unwrap_or("").to_string();
        f.port = v.get("port").and_then(|x| x.as_u64()).unwrap_or(443).to_string();

        let raw_proto = v
            .get("kind")
            .or_else(|| v.get("protocol"))
            .and_then(|x| x.as_str())
            .unwrap_or("vless")
            .to_ascii_lowercase()
            .replace(['-', '_'], "");
        f.proto = match raw_proto.as_str() {
            "shadowsocksaead" | "shadowsocks" | "ss" => "ss",
            "shadowsocks2022" | "ss2022" => "ss2022",
            "shadowsocksr" | "ssr" => "ssr",
            "tuicv5" | "tuic" => "tuic",
            "hysteria2" => "hysteria2",
            "hysteriav1" | "hysteria" => "hysteria",
            "snellv5" | "snellv4" | "snell" => "snell",
            "trusttunnelmasque" | "trusttunnel" => "trusttunnel",
            "vlessrealityvision" | "vless" => "vless",
            "vmessaead" | "vmess" => "vmess",
            "anytls" => "anytls",
            "wireguard" => "wireguard",
            "sshv2" | "ssh" => "ssh",
            "socks5out" | "socks5" => "socks5",
            "httpout" | "https" | "http" => "http",
            "qveil" => "qveil",
            "mieru" => "mieru",
            "sudoku" => "sudoku",
            "trojan" => "trojan",
            _ => "vless",
        }
        .to_string();

        let extra = v.get("extra");
        let gs = |key: &str| -> String {
            if let Some(s) = v.get(key).and_then(|x| x.as_str()) {
                return s.to_string();
            }
            if key == "password" {
                if let Some(s) = v.get("credential").and_then(|x| x.as_str()) {
                    return s.to_string();
                }
            }
            let alt_key = key.replace('_', "-");
            if let Some(ex) = extra {
                if let Some(s) = ex.get(key).or_else(|| ex.get(&alt_key)).and_then(|x| x.as_str()) {
                    return s.to_string();
                }
                let stripped = alt_key
                    .trim_start_matches("qveil-")
                    .trim_start_matches("sudoku-")
                    .trim_start_matches("mieru-")
                    .trim_start_matches("reality-")
                    .trim_start_matches("wg-")
                    .trim_start_matches("ssh-");
                if let Some(s) = ex.get(stripped).and_then(|x| x.as_str()) {
                    return s.to_string();
                }
            }
            String::new()
        };

        f.uuid = gs("uuid");
        f.username = gs("username");
        f.password = gs("password");
        if !gs("cipher").is_empty() {
            f.cipher = gs("cipher");
        }
        f.tls_enabled = v.get("tls").and_then(|x| x.as_bool()).unwrap_or(false);
        f.skip_cert_verify = v.get("skip_cert_verify").and_then(|x| x.as_bool()).unwrap_or(false);
        f.sni = gs("sni");
        if let Some(arr) = v.get("alpn").and_then(|x| x.as_array()) {
            let joined: Vec<&str> = arr.iter().filter_map(|i| i.as_str()).collect();
            f.alpn = joined.join(",");
        }
        let net = gs("network").to_ascii_lowercase();
        if !net.is_empty() {
            f.network = net;
        }
        if !gs("ws_path").is_empty() {
            f.ws_path = gs("ws_path");
        }
        f.ws_host = gs("ws_host");
        if !gs("grpc_service_name").is_empty() {
            f.grpc_service = gs("grpc_service_name");
        }
        f.vless_flow = gs("flow");
        f.reality_pubkey = gs("reality_public_key");
        f.reality_short_id = gs("reality_short_id");
        f.security_mode = if !f.reality_pubkey.is_empty() {
            "reality".to_string()
        } else if f.tls_enabled {
            "tls".to_string()
        } else {
            "none".to_string()
        };

        // QVeil
        if !gs("qveil_public_key").is_empty() {
            f.qveil_pubkey = gs("qveil_public_key");
        } else if f.proto == "qveil" {
            f.qveil_pubkey = f.password.clone();
        }
        if !gs("qveil_short_id").is_empty() {
            f.qveil_sid = gs("qveil_short_id");
        }
        if !gs("qveil_mode").is_empty() {
            f.qveil_mode = gs("qveil_mode");
        }
        if !gs("qveil_hop_ports").is_empty() {
            f.qveil_hop = gs("qveil_hop_ports");
        }
        if !gs("qveil_hop_interval").is_empty() {
            f.qveil_hop_int = gs("qveil_hop_interval");
        }
        if !gs("qveil_fec").is_empty() {
            f.qveil_fec = gs("qveil_fec");
        }

        // Hysteria / TUIC
        if !gs("obfs").is_empty() {
            f.hy2_obfs_enabled = gs("obfs").eq_ignore_ascii_case("salamander");
            f.obfs_mode = gs("obfs");
        }
        f.hy2_obfs_password = gs("obfs_password");
        if !gs("congestion_controller").is_empty() {
            f.tuic_cc = gs("congestion_controller");
        }
        if !gs("udp_relay_mode").is_empty() {
            f.tuic_udp_mode = gs("udp_relay_mode");
        }
        if let Some(b) = v.get("reduce_rtt").and_then(|x| x.as_bool()) {
            f.tuic_reduce_rtt = b;
        }
        if let Some(b) = v.get("disable_sni").and_then(|x| x.as_bool()) {
            f.tuic_disable_sni = b;
        }

        // Mieru
        if !gs("mieru_transport").is_empty() {
            f.mieru_transport = gs("mieru_transport").to_ascii_uppercase();
        } else if f.network.eq_ignore_ascii_case("udp") {
            f.mieru_transport = "UDP".to_string();
        }
        if !gs("mieru_multiplexing").is_empty() {
            f.mieru_multiplexing = gs("mieru_multiplexing");
        }
        if let Some(mtu) = v.get("mtu").and_then(|x| x.as_u64()) {
            if mtu > 0 {
                f.mieru_mtu = mtu.to_string();
                f.wg_mtu = mtu.to_string();
            }
        }

        // Sudoku
        if f.proto == "sudoku" {
            f.sudoku_key = if !gs("sudoku_key").is_empty() {
                gs("sudoku_key")
            } else {
                f.password.clone()
            };
            if !gs("sudoku_aead").is_empty() {
                f.sudoku_aead = gs("sudoku_aead");
            }
            if !gs("sudoku_table_type").is_empty() {
                f.sudoku_table_type = gs("sudoku_table_type");
            }
            f.sudoku_custom_table = gs("sudoku_custom_table");
            if let Some(b) = v.get("sudoku_pure_downlink").and_then(|x| x.as_bool()) {
                f.sudoku_pure_downlink = b;
            }
            if let Some(pmin) = v.get("sudoku_padding_min").and_then(|x| x.as_u64()) {
                f.sudoku_pad_min = pmin.to_string();
            }
            if let Some(pmax) = v.get("sudoku_padding_max").and_then(|x| x.as_u64()) {
                f.sudoku_pad_max = pmax.to_string();
            }
            if let Some(b) = v.get("sudoku_http_mask").and_then(|x| x.as_bool()) {
                f.sudoku_http_mask = b;
            }
            if !gs("sudoku_http_mask_mode").is_empty() {
                f.sudoku_mask_mode = gs("sudoku_http_mask_mode");
            }
            if !gs("sudoku_http_mask_host").is_empty() {
                f.sudoku_mask_host = gs("sudoku_http_mask_host");
            }
            f.sudoku_mask_path = gs("sudoku_http_mask_path_root");
        }

        // WireGuard & SSH
        f.wg_private_key = gs("wg_private_key");
        f.wg_peer_pubkey = gs("wg_peer_public_key");
        f.wg_preshared_key = gs("wg_preshared_key");
        if !gs("wg_local_ip").is_empty() {
            f.wg_ip = gs("wg_local_ip");
        }
        f.wg_ipv6 = gs("wg_local_ipv6");
        f.ssh_private_key = gs("ssh_private_key");
        f.ssh_use_privkey = !f.ssh_private_key.is_empty();
        f.ssh_host_key = gs("ssh_host_key");
        f.underlying_proxy = v
            .get("underlying_proxy")
            .or_else(|| v.get("underlying-proxy"))
            .or_else(|| v.get("dialer-proxy"))
            .and_then(|x| x.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("DIRECT"))
            .unwrap_or("")
            .to_string();

        f
    }

    /// Serializes ONLY the active protocol's fields into a clean Clash Meta YAML proxy snippet (or `qveil://` URI).
    pub fn to_config_snippet(&self) -> Result<String, String> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err("请填写节点名称".to_string());
        }
        let server = self.server.trim().trim_matches(['[', ']']);
        if server.is_empty() {
            return Err("请填写服务器地址 (域名或 IP)".to_string());
        }
        let port: u16 = self
            .port
            .trim()
            .parse()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| "端口号必须为 1~65535 之间的整数".to_string())?;

        if self.proto == "qveil" {
            let pk = self.qveil_pubkey.trim();
            if pk.is_empty() {
                return Err("请填写 QVeil 服务端公钥 (Base64)".to_string());
            }
            let sid = if self.qveil_sid.trim().is_empty() {
                "0102030405060708"
            } else {
                self.qveil_sid.trim()
            };
            let host_fmt = if server.contains(':') {
                format!("[{server}]")
            } else {
                server.to_string()
            };
            let mut q = Vec::new();
            if !self.qveil_fec.trim().is_empty() {
                q.push(format!("fec={}", self.qveil_fec.trim()));
            }
            if !self.qveil_hop.trim().is_empty() {
                q.push(format!("hop={}", self.qveil_hop.trim()));
            }
            if !self.qveil_hop_int.trim().is_empty() {
                q.push(format!("hop_int={}", self.qveil_hop_int.trim()));
            }
            q.push(format!("mode={}", self.qveil_mode.trim()));
            q.push(format!("sid={sid}"));
            if !self.qveil_sni_or_default().is_empty() {
                q.push(format!("sni={}", self.qveil_sni_or_default()));
            }
            let relay = self.underlying_proxy.trim();
            if !relay.is_empty() && !relay.eq_ignore_ascii_case("DIRECT") {
                q.push(format!("underlying-proxy={}", percent_encode_uri_component(relay)));
            }
            return Ok(format!("qveil://{pk}@{host_fmt}:{port}?{}#{name}", q.join("&")));
        }

        let mut y = String::from("proxies:\n");
        let yaml_type = match self.proto.as_str() {
            "ss2022" => "ss",
            other => other,
        };
        y.push_str(&format!("  - name: {}\n", yaml_q(name)));
        y.push_str(&format!("    type: {yaml_type}\n"));
        y.push_str(&format!("    server: {}\n", yaml_q(server)));
        y.push_str(&format!("    port: {port}\n"));

        let append_carrier = |out: &mut String, net: &str, ws_path: &str, ws_host: &str, grpc_svc: &str| {
            out.push_str(&format!("    network: {net}\n"));
            match net {
                "ws" | "httpupgrade" => {
                    out.push_str("    ws-opts:\n");
                    out.push_str(&format!("      path: {}\n", yaml_q(if ws_path.trim().is_empty() { "/" } else { ws_path })));
                    if !ws_host.trim().is_empty() {
                        out.push_str("      headers:\n");
                        out.push_str(&format!("        Host: {}\n", yaml_q(ws_host)));
                    }
                }
                "grpc" => {
                    out.push_str("    grpc-opts:\n");
                    out.push_str(&format!(
                        "      grpc-service-name: {}\n",
                        yaml_q(if grpc_svc.trim().is_empty() { "grpc" } else { grpc_svc })
                    ));
                }
                "h2" => {
                    out.push_str("    h2-opts:\n");
                    out.push_str(&format!("      path: {}\n", yaml_q(if ws_path.trim().is_empty() { "/" } else { ws_path })));
                    if !ws_host.trim().is_empty() {
                        out.push_str(&format!("      host: [{}]\n", yaml_q(ws_host)));
                    }
                }
                _ => {}
            }
        };

        let append_alpn = |out: &mut String, alpn: &str| {
            let items: Vec<String> = alpn
                .split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(yaml_q)
                .collect();
            if !items.is_empty() {
                out.push_str(&format!("    alpn: [{}]\n", items.join(", ")));
            }
        };

        match self.proto.as_str() {
            "vless" => {
                if self.uuid.trim().is_empty() {
                    return Err("请填写 VLESS UUID".to_string());
                }
                y.push_str(&format!("    uuid: {}\n", yaml_q(&self.uuid)));
                y.push_str(&format!("    udp: {}\n", self.udp_enabled));
                if !self.vless_flow.trim().is_empty() && self.vless_flow != "none" {
                    y.push_str(&format!("    flow: {}\n", yaml_q(&self.vless_flow)));
                }
                if !self.client_fingerprint.trim().is_empty() {
                    y.push_str(&format!("    client-fingerprint: {}\n", yaml_q(&self.client_fingerprint)));
                }
                append_carrier(&mut y, &self.network, &self.ws_path, &self.ws_host, &self.grpc_service);
                match self.security_mode.as_str() {
                    "reality" => {
                        if self.reality_pubkey.trim().is_empty() {
                            return Err("请填写 REALITY Public Key".to_string());
                        }
                        y.push_str("    tls: true\n");
                        if !self.sni.trim().is_empty() {
                            y.push_str(&format!("    servername: {}\n", yaml_q(&self.sni)));
                        }
                        y.push_str("    reality-opts:\n");
                        y.push_str(&format!("      public-key: {}\n", yaml_q(&self.reality_pubkey)));
                        if !self.reality_short_id.trim().is_empty() {
                            y.push_str(&format!("      short-id: {}\n", yaml_q(&self.reality_short_id)));
                        }
                    }
                    "tls" => {
                        y.push_str("    tls: true\n");
                        y.push_str(&format!("    skip-cert-verify: {}\n", self.skip_cert_verify));
                        if !self.sni.trim().is_empty() {
                            y.push_str(&format!("    servername: {}\n", yaml_q(&self.sni)));
                        }
                        append_alpn(&mut y, &self.alpn);
                    }
                    _ => {
                        y.push_str("    tls: false\n");
                    }
                }
            }
            "vmess" => {
                if self.uuid.trim().is_empty() {
                    return Err("请填写 VMess UUID".to_string());
                }
                y.push_str(&format!("    uuid: {}\n", yaml_q(&self.uuid)));
                y.push_str(&format!("    alterId: {}\n", self.alter_id.trim().parse::<u16>().unwrap_or(0)));
                y.push_str(&format!("    cipher: {}\n", yaml_q(&self.cipher)));
                y.push_str(&format!("    udp: {}\n", self.udp_enabled));
                append_carrier(&mut y, &self.network, &self.ws_path, &self.ws_host, &self.grpc_service);
                y.push_str(&format!("    tls: {}\n", self.tls_enabled));
                if self.tls_enabled {
                    y.push_str(&format!("    skip-cert-verify: {}\n", self.skip_cert_verify));
                    if !self.sni.trim().is_empty() {
                        y.push_str(&format!("    servername: {}\n", yaml_q(&self.sni)));
                    }
                }
            }
            "trojan" => {
                if self.password.trim().is_empty() {
                    return Err("请填写 Trojan 密码".to_string());
                }
                y.push_str(&format!("    password: {}\n", yaml_q(&self.password)));
                y.push_str(&format!("    udp: {}\n", self.udp_enabled));
                append_carrier(&mut y, &self.network, &self.ws_path, &self.ws_host, &self.grpc_service);
                y.push_str(&format!("    skip-cert-verify: {}\n", self.skip_cert_verify));
                if !self.sni.trim().is_empty() {
                    y.push_str(&format!("    sni: {}\n", yaml_q(&self.sni)));
                }
                append_alpn(&mut y, &self.alpn);
            }
            "hysteria2" => {
                if self.password.trim().is_empty() {
                    return Err("请填写 Hysteria2 认证密码".to_string());
                }
                y.push_str(&format!("    password: {}\n", yaml_q(&self.password)));
                if !self.sni.trim().is_empty() {
                    y.push_str(&format!("    sni: {}\n", yaml_q(&self.sni)));
                }
                y.push_str(&format!("    skip-cert-verify: {}\n", self.skip_cert_verify));
                if self.hy2_obfs_enabled && !self.hy2_obfs_password.trim().is_empty() {
                    y.push_str("    obfs: salamander\n");
                    y.push_str(&format!("    obfs-password: {}\n", yaml_q(&self.hy2_obfs_password)));
                }
                if !self.up_mbps.trim().is_empty() {
                    y.push_str(&format!("    up: {}\n", yaml_q(&self.up_mbps)));
                }
                if !self.down_mbps.trim().is_empty() {
                    y.push_str(&format!("    down: {}\n", yaml_q(&self.down_mbps)));
                }
                if !self.hy_ports.trim().is_empty() {
                    y.push_str(&format!("    ports: {}\n", yaml_q(&self.hy_ports)));
                }
            }
            "hysteria" => {
                if self.password.trim().is_empty() {
                    return Err("请填写 Hysteria v1 认证口令 (auth-str)".to_string());
                }
                y.push_str(&format!("    auth-str: {}\n", yaml_q(&self.password)));
                y.push_str(&format!("    protocol: {}\n", yaml_q(&self.hy1_protocol)));
                if !self.sni.trim().is_empty() {
                    y.push_str(&format!("    sni: {}\n", yaml_q(&self.sni)));
                }
                if !self.hy2_obfs_password.trim().is_empty() {
                    y.push_str(&format!("    obfs: {}\n", yaml_q(&self.hy2_obfs_password)));
                }
                if !self.up_mbps.trim().is_empty() {
                    y.push_str(&format!("    up: {}\n", yaml_q(&self.up_mbps)));
                }
                if !self.down_mbps.trim().is_empty() {
                    y.push_str(&format!("    down: {}\n", yaml_q(&self.down_mbps)));
                }
                append_alpn(&mut y, &self.alpn);
                y.push_str(&format!("    skip-cert-verify: {}\n", self.skip_cert_verify));
            }
            "tuic" => {
                if self.tuic_version == "4" {
                    if self.password.trim().is_empty() {
                        return Err("请填写 TUIC v4 Token".to_string());
                    }
                    y.push_str("    version: 4\n");
                    y.push_str(&format!("    token: {}\n", yaml_q(&self.password)));
                } else {
                    if self.uuid.trim().is_empty() {
                        return Err("请填写 TUIC v5 UUID".to_string());
                    }
                    y.push_str(&format!("    uuid: {}\n", yaml_q(&self.uuid)));
                    y.push_str(&format!("    password: {}\n", yaml_q(&self.password)));
                }
                y.push_str(&format!("    congestion-controller: {}\n", yaml_q(&self.tuic_cc)));
                y.push_str(&format!("    udp-relay-mode: {}\n", yaml_q(&self.tuic_udp_mode)));
                y.push_str(&format!("    reduce-rtt: {}\n", self.tuic_reduce_rtt));
                y.push_str(&format!("    disable-sni: {}\n", self.tuic_disable_sni));
                y.push_str(&format!("    skip-cert-verify: {}\n", self.skip_cert_verify));
                if !self.sni.trim().is_empty() {
                    y.push_str(&format!("    sni: {}\n", yaml_q(&self.sni)));
                }
                append_alpn(&mut y, &self.alpn);
            }
            "mieru" => {
                if self.username.trim().is_empty() || self.password.trim().is_empty() {
                    return Err("请填写 Mieru 用户名与密码".to_string());
                }
                y.push_str(&format!("    username: {}\n", yaml_q(&self.username)));
                y.push_str(&format!("    password: {}\n", yaml_q(&self.password)));
                y.push_str(&format!("    transport: {}\n", yaml_q(&self.mieru_transport)));
                y.push_str(&format!("    multiplexing: {}\n", yaml_q(&self.mieru_multiplexing)));
                if self.mieru_transport.eq_ignore_ascii_case("UDP") {
                    if let Ok(mtu) = self.mieru_mtu.trim().parse::<u16>() {
                        y.push_str(&format!("    mtu: {mtu}\n"));
                    }
                }
                y.push_str("    udp: true\n");
            }
            "sudoku" => {
                if self.sudoku_key.trim().is_empty() {
                    return Err("请填写 Sudoku 密钥 (Hex)".to_string());
                }
                y.push_str(&format!("    key: {}\n", yaml_q(&self.sudoku_key)));
                y.push_str(&format!("    aead-method: {}\n", yaml_q(&self.sudoku_aead)));
                y.push_str(&format!("    table-type: {}\n", yaml_q(&self.sudoku_table_type)));
                if !self.sudoku_custom_table.trim().is_empty() {
                    y.push_str(&format!("    custom-table: {}\n", yaml_q(&self.sudoku_custom_table)));
                }
                y.push_str(&format!("    enable-pure-downlink: {}\n", self.sudoku_pure_downlink));
                if let Ok(pmin) = self.sudoku_pad_min.trim().parse::<u8>() {
                    y.push_str(&format!("    padding-min: {pmin}\n"));
                }
                if let Ok(pmax) = self.sudoku_pad_max.trim().parse::<u8>() {
                    y.push_str(&format!("    padding-max: {pmax}\n"));
                }
                y.push_str(&format!("    http-mask: {}\n", self.sudoku_http_mask));
                if self.sudoku_http_mask {
                    y.push_str(&format!("    http-mask-mode: {}\n", yaml_q(&self.sudoku_mask_mode)));
                    if !self.sudoku_mask_host.trim().is_empty() {
                        y.push_str(&format!("    http-mask-host: {}\n", yaml_q(&self.sudoku_mask_host)));
                    }
                    if !self.sudoku_mask_path.trim().is_empty() {
                        y.push_str(&format!("    http-mask-path-root: {}\n", yaml_q(&self.sudoku_mask_path)));
                    }
                }
                y.push_str(&format!("    udp: {}\n", self.udp_enabled));
            }
            "ss" | "ss2022" => {
                if self.password.trim().is_empty() {
                    return Err("请填写 Shadowsocks 密钥/密码".to_string());
                }
                y.push_str(&format!("    cipher: {}\n", yaml_q(&self.cipher)));
                y.push_str(&format!("    password: {}\n", yaml_q(&self.password)));
                y.push_str(&format!("    udp: {}\n", self.udp_enabled));
            }
            "ssr" => {
                if self.password.trim().is_empty() {
                    return Err("请填写 SSR 密码".to_string());
                }
                y.push_str(&format!("    cipher: {}\n", yaml_q(&self.cipher)));
                y.push_str(&format!("    password: {}\n", yaml_q(&self.password)));
                y.push_str(&format!("    protocol: {}\n", yaml_q(&self.ssr_protocol)));
                if !self.ssr_protocol_param.trim().is_empty() {
                    y.push_str(&format!("    protocol-param: {}\n", yaml_q(&self.ssr_protocol_param)));
                }
                y.push_str(&format!("    obfs: {}\n", yaml_q(&self.ssr_obfs)));
                if !self.ssr_obfs_param.trim().is_empty() {
                    y.push_str(&format!("    obfs-param: {}\n", yaml_q(&self.ssr_obfs_param)));
                }
                y.push_str(&format!("    udp: {}\n", self.udp_enabled));
            }
            "anytls" => {
                if self.password.trim().is_empty() {
                    return Err("请填写 AnyTLS 密码".to_string());
                }
                y.push_str(&format!("    password: {}\n", yaml_q(&self.password)));
                y.push_str(&format!("    udp: {}\n", self.udp_enabled));
                y.push_str(&format!("    skip-cert-verify: {}\n", self.skip_cert_verify));
                if !self.sni.trim().is_empty() {
                    y.push_str(&format!("    sni: {}\n", yaml_q(&self.sni)));
                }
                append_alpn(&mut y, &self.alpn);
            }
            "snell" => {
                let psk_t = self.password.trim();
                if psk_t.is_empty() {
                    return Err("请填写 Snell 预共享密钥 (PSK)".to_string());
                }
                let ver_n = self.snell_version.trim().parse::<u8>().unwrap_or(4).clamp(1, 6);
                if ver_n == 6 && self.snell_v6_mode != "unsafe-raw" && !(12..=255).contains(&psk_t.len()) {
                    return Err("Snell v6 (非 unsafe-raw 模式) 要求 PSK 长度在 12~255 字节之间".to_string());
                }
                y.push_str(&format!("    psk: {}\n", yaml_q(psk_t)));
                y.push_str(&format!("    version: {ver_n}\n"));
                y.push_str(&format!("    udp: {}\n", self.udp_enabled));
                if ver_n >= 4 {
                    y.push_str(&format!("    reuse: {}\n", self.snell_reuse));
                }
                if let Ok(uport) = self.snell_udp_port.trim().parse::<u16>() {
                    if uport > 0 {
                        y.push_str(&format!("    udp-port: {uport}\n"));
                    }
                }
                if ver_n == 6 {
                    y.push_str(&format!("    mode: {}\n", yaml_q(&self.snell_v6_mode)));
                } else if self.obfs_mode != "none" && !self.obfs_mode.trim().is_empty() {
                    let eff_obfs = if ver_n >= 4 && self.obfs_mode == "tls" {
                        "http"
                    } else {
                        self.obfs_mode.as_str()
                    };
                    y.push_str("    obfs-opts:\n");
                    y.push_str(&format!("      mode: {}\n", yaml_q(eff_obfs)));
                    if !self.obfs_host.trim().is_empty() {
                        y.push_str(&format!("      host: {}\n", yaml_q(&self.obfs_host)));
                    }
                    if eff_obfs == "http" && !self.obfs_uri.trim().is_empty() && self.obfs_uri.trim() != "/" {
                        y.push_str(&format!("      uri: {}\n", yaml_q(&self.obfs_uri)));
                    }
                }
            }
            "trusttunnel" => {
                y.push_str(&format!("    username: {}\n", yaml_q(&self.username)));
                y.push_str(&format!("    password: {}\n", yaml_q(&self.password)));
                y.push_str("    tls: true\n");
                y.push_str(&format!("    skip-cert-verify: {}\n", self.skip_cert_verify));
                if !self.sni.trim().is_empty() {
                    y.push_str(&format!("    sni: {}\n", yaml_q(&self.sni)));
                }
                append_alpn(&mut y, &self.alpn);
                y.push_str(&format!("    udp: {}\n", self.udp_enabled));
            }
            "wireguard" => {
                if self.wg_private_key.trim().is_empty() || self.wg_peer_pubkey.trim().is_empty() {
                    return Err("请填写 WireGuard 本端私钥与对端公钥".to_string());
                }
                y.push_str(&format!("    private-key: {}\n", yaml_q(&self.wg_private_key)));
                y.push_str(&format!("    public-key: {}\n", yaml_q(&self.wg_peer_pubkey)));
                if !self.wg_preshared_key.trim().is_empty() {
                    y.push_str(&format!("    pre-shared-key: {}\n", yaml_q(&self.wg_preshared_key)));
                }
                y.push_str(&format!("    ip: {}\n", yaml_q(if self.wg_ip.trim().is_empty() { "10.66.66.2" } else { &self.wg_ip })));
                if !self.wg_ipv6.trim().is_empty() {
                    y.push_str(&format!("    ipv6: {}\n", yaml_q(&self.wg_ipv6)));
                }
                if let Ok(mtu) = self.wg_mtu.trim().parse::<u16>() {
                    y.push_str(&format!("    mtu: {mtu}\n"));
                }
                y.push_str("    udp: true\n");
            }
            "ssh" => {
                if self.username.trim().is_empty() {
                    return Err("请填写 SSH 用户名".to_string());
                }
                y.push_str(&format!("    username: {}\n", yaml_q(&self.username)));
                if self.ssh_use_privkey {
                    if self.ssh_private_key.trim().is_empty() {
                        return Err("请粘贴 SSH 私钥内容".to_string());
                    }
                    y.push_str(&format!("    private-key: {}\n", yaml_q(&self.ssh_private_key)));
                } else {
                    y.push_str(&format!("    password: {}\n", yaml_q(&self.password)));
                }
                if !self.ssh_host_key.trim().is_empty() {
                    let hks: Vec<String> = self
                        .ssh_host_key
                        .split(';')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(yaml_q)
                        .collect();
                    if !hks.is_empty() {
                        y.push_str(&format!("    host-key: [{}]\n", hks.join(", ")));
                    }
                }
            }
            "socks5" => {
                if self.socks_version == "4" || self.socks_version == "4a" {
                    y.push_str(&format!("    socks-version: {}\n", yaml_q(&self.socks_version)));
                }
                if !self.username.trim().is_empty() {
                    y.push_str(&format!("    username: {}\n", yaml_q(&self.username)));
                }
                if !self.password.trim().is_empty() {
                    y.push_str(&format!("    password: {}\n", yaml_q(&self.password)));
                }
                y.push_str(&format!("    tls: {}\n", self.tls_enabled));
                if self.tls_enabled {
                    y.push_str(&format!("    skip-cert-verify: {}\n", self.skip_cert_verify));
                    if !self.sni.trim().is_empty() {
                        y.push_str(&format!("    sni: {}\n", yaml_q(&self.sni)));
                    }
                }
                y.push_str(&format!("    udp: {}\n", self.udp_enabled));
            }
            "http" => {
                if !self.username.trim().is_empty() {
                    y.push_str(&format!("    username: {}\n", yaml_q(&self.username)));
                }
                if !self.password.trim().is_empty() {
                    y.push_str(&format!("    password: {}\n", yaml_q(&self.password)));
                }
                y.push_str(&format!("    tls: {}\n", self.tls_enabled));
                if self.tls_enabled {
                    y.push_str(&format!("    skip-cert-verify: {}\n", self.skip_cert_verify));
                    if !self.sni.trim().is_empty() {
                        y.push_str(&format!("    sni: {}\n", yaml_q(&self.sni)));
                    }
                }
            }
            _ => {}
        }

        let relay = self.underlying_proxy.trim();
        if !relay.is_empty() && !relay.eq_ignore_ascii_case("DIRECT") {
            y.push_str(&format!("    dialer-proxy: {}\n", yaml_q(relay)));
            y.push_str(&format!("    underlying-proxy: {}\n", yaml_q(relay)));
        }

        Ok(y)
    }

    fn qveil_sni_or_default(&self) -> &str {
        if self.sni.trim().is_empty() {
            "www.microsoft.com"
        } else {
            self.sni.trim()
        }
    }
}

pub const POLICY_GROUP_TYPES: &[(&str, &str)] = &[
    ("select", "手动选择 (select)"),
    ("url-test", "自动测速 (url-test)"),
    ("fallback", "故障转移 (fallback)"),
    ("load-balance", "负载均衡 (load-balance)"),
    ("smart", "智能优选 (Smart)"),
];

pub fn short_group_type_tag(gtype: &str) -> Option<&'static str> {
    match gtype.trim().to_ascii_lowercase().as_str() {
        "url-test" | "urltest" => Some("测速"),
        "fallback" => Some("容灾"),
        "load-balance" | "loadbalance" => Some("均衡"),
        "smart" | "ucb1" => Some("Smart"),
        _ => None,
    }
}

/// Rule-mode Policy Group editor form state (modeled on `PolicyGroupEditorController.swift`).
#[derive(Clone)]
pub struct PolicyGroupForm {
    pub editing_original_name: Option<String>,
    pub name: String,
    pub group_type: String,
    pub members: Vec<String>,
    pub candidate_filter: String,
    pub test_url: String,
    pub interval_secs: String,
    pub timeout_ms: String,
    pub tolerance_ms: String,
    pub include_all_proxies: bool,
    pub extra_options_text: String,
}

impl Default for PolicyGroupForm {
    fn default() -> Self {
        Self {
            editing_original_name: None,
            name: String::new(),
            group_type: "select".to_string(),
            members: vec!["DIRECT".to_string()],
            candidate_filter: String::new(),
            test_url: "http://www.gstatic.com/generate_204".to_string(),
            interval_secs: "300".to_string(),
            timeout_ms: "5000".to_string(),
            tolerance_ms: "50".to_string(),
            include_all_proxies: false,
            extra_options_text: String::new(),
        }
    }
}

impl PolicyGroupForm {
    pub fn from_group_spec(
        spec: &hajimi_core::config::PolicyGroupSpec,
        is_copy: bool,
        override_name: Option<String>,
    ) -> Self {
        let norm_type = match spec.group_type.trim().to_ascii_lowercase().as_str() {
            "url-test" | "urltest" => "url-test",
            "fallback" => "fallback",
            "load-balance" | "loadbalance" => "load-balance",
            "smart" | "ucb1" => "smart",
            _ => "select",
        };
        let include_all = spec
            .extra_params
            .get("include-all-proxies")
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on"))
            .unwrap_or(false);
        let mut extra_lines = Vec::new();
        for (k, v) in &spec.extra_params {
            if k != "include-all-proxies" {
                extra_lines.push(format!("{k}={v}"));
            }
        }
        Self {
            editing_original_name: if is_copy { None } else { Some(spec.name.clone()) },
            name: override_name.unwrap_or_else(|| spec.name.clone()),
            group_type: norm_type.to_string(),
            members: if spec.members.is_empty() {
                vec!["DIRECT".to_string()]
            } else {
                spec.members.clone()
            },
            candidate_filter: String::new(),
            test_url: spec
                .test_url
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "http://www.gstatic.com/generate_204".to_string()),
            interval_secs: spec.interval_secs.unwrap_or(300).to_string(),
            timeout_ms: spec.timeout_ms.unwrap_or(5000).to_string(),
            tolerance_ms: spec.tolerance_ms.unwrap_or(50).to_string(),
            include_all_proxies: include_all,
            extra_options_text: extra_lines.join("\n"),
        }
    }

    pub fn to_group_spec(&self) -> Result<hajimi_core::config::PolicyGroupSpec, String> {
        let clean_name = self.name.trim();
        if clean_name.is_empty() {
            return Err("请填写策略组名称".to_string());
        }
        if clean_name.contains('=')
            || clean_name.contains('#')
            || clean_name.contains('\n')
            || clean_name.contains('\r')
            || (clean_name.starts_with('[') && clean_name.ends_with(']'))
        {
            return Err("策略组名称不能包含 =、#、换行，且不能以 [...] 包裹".to_string());
        }
        if clean_name.eq_ignore_ascii_case("DIRECT")
            || clean_name.eq_ignore_ascii_case("REJECT")
            || clean_name.eq_ignore_ascii_case("GLOBAL")
        {
            return Err(format!("'{}' 为系统内置保留策略，请更换策略组名称", clean_name));
        }

        let mut extra_params = std::collections::BTreeMap::new();
        for (line_idx, raw_line) in self.extra_options_text.lines().enumerate() {
            let l = raw_line.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            let Some((k_raw, v_raw)) = l.split_once('=') else {
                return Err(format!("附加选项第 {} 行缺少 '='（格式应为 key=value）", line_idx + 1));
            };
            let k = k_raw.trim().to_ascii_lowercase();
            let v = v_raw.trim().to_string();
            if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) {
                return Err(format!("附加选项键名 '{k_raw}' 无效"));
            }
            if extra_params.contains_key(&k) {
                return Err(format!("附加选项 '{k}' 重复定义"));
            }
            extra_params.insert(k, v);
        }
        if self.include_all_proxies {
            extra_params.insert("include-all-proxies".to_string(), "true".to_string());
        } else {
            extra_params.remove("include-all-proxies");
        }

        if self.members.is_empty() && !self.include_all_proxies {
            return Err("请至少添加一个策略成员（或勾选「包含全部节点」）".to_string());
        }

        let is_auto = self.group_type != "select";
        let test_url = if !self.test_url.trim().is_empty() && is_auto {
            Some(self.test_url.trim().to_string())
        } else if !self.test_url.trim().is_empty()
            && self.test_url.trim() != "http://www.gstatic.com/generate_204"
        {
            Some(self.test_url.trim().to_string())
        } else {
            None
        };

        let parse_opt_u32 = |raw: &str, label: &str| -> Result<Option<u32>, String> {
            let t = raw.trim();
            if t.is_empty() {
                return Ok(None);
            }
            let n = t
                .parse::<u32>()
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| format!("{label} 必须为正整数"))?;
            Ok(Some(n))
        };

        let interval_secs = if is_auto {
            parse_opt_u32(&self.interval_secs, "测速间隔(秒)")?
        } else {
            None
        };
        let timeout_ms = if is_auto {
            parse_opt_u32(&self.timeout_ms, "超时时间(ms)")?
        } else {
            None
        };
        let tolerance_ms = if is_auto {
            let t = self.tolerance_ms.trim();
            if t.is_empty() {
                None
            } else {
                Some(
                    t.parse::<u32>()
                        .map_err(|_| "容差(ms) 必须为非负整数".to_string())?,
                )
            }
        } else {
            None
        };

        Ok(hajimi_core::config::PolicyGroupSpec {
            name: clean_name.to_string(),
            group_type: self.group_type.clone(),
            members: self.members.clone(),
            test_url,
            interval_secs,
            timeout_ms,
            tolerance_ms,
            extra_params,
        })
    }
}

pub struct ProxiesPageState {
    pub active_group: String,
    pub search_query: String,
    pub hide_ipv6_nodes: bool,
    pub global_sort_mode: NodeSortMode,
    pub rule_sort_mode: NodeSortMode,
    pub only_security_warnings: bool,

    // Popup Node Configuration Modal
    pub show_node_modal: bool,
    pub form: NodeConfigForm,
    pub modal_err: Option<String>,
    pub relay_search_query: String,

    // Popup Policy Group Configuration Modal (Rule mode)
    pub show_group_modal: bool,
    pub group_form: PolicyGroupForm,
    pub group_modal_err: Option<String>,

    // Popup Share-Link Import Modal
    pub show_share_modal: bool,
    pub share_links_input: String,
    pub share_modal_err: Option<String>,
}

impl Default for ProxiesPageState {
    fn default() -> Self {
        Self {
            active_group: "Proxy".to_string(),
            search_query: String::new(),
            hide_ipv6_nodes: false,
            global_sort_mode: NodeSortMode::OriginalOrder,
            rule_sort_mode: NodeSortMode::OriginalOrder,
            only_security_warnings: false,
            show_node_modal: false,
            form: NodeConfigForm::default(),
            modal_err: None,
            relay_search_query: String::new(),
            show_group_modal: false,
            group_form: PolicyGroupForm::default(),
            group_modal_err: None,
            show_share_modal: false,
            share_links_input: String::new(),
            share_modal_err: None,
        }
    }
}

pub enum ProxiesEvent {
    None,
    SelectGroupMember { group: String, member: String },
    SelectGlobalNode(String),
    CopyEndpoint(String),
    TriggerLatencyProbe,
    OpenEditNodeModal(String),
    SaveNodeModal {
        original_name: Option<String>,
        snippet: String,
    },
    DeleteNode(String),
    OpenNewGroupModal,
    OpenEditGroupModal(String),
    DuplicateGroupModal(String),
    SaveGroupModal {
        original_name: Option<String>,
        spec: hajimi_core::config::PolicyGroupSpec,
    },
    DeleteGroup(String),
    RemoveMemberFromGroup {
        group: String,
        member: String,
    },
    ImportShareLinks(String),
}

fn form_row(ui: &mut egui::Ui, label: &str, p: &Palette, add_field: impl FnOnce(&mut egui::Ui)) {
    ui.horizontal(|ui| {
        ui.add_sized(
            [118.0_f32, 24.0_f32],
            egui::Label::new(RichText::new(label).size(12.0_f32).color(p.text_secondary)),
        );
        add_field(ui);
    });
}

fn render_carrier_fields(ui: &mut egui::Ui, f: &mut NodeConfigForm, p: &Palette, carriers: &[&str]) {
    form_row(ui, "传输层协议", p, |ui| {
        egui::ComboBox::from_id_salt("modal_carrier_net")
            .selected_text(&f.network)
            .width(150.0_f32)
            .show_ui(ui, |ui| {
                for &c in carriers {
                    ui.selectable_value(&mut f.network, c.to_string(), c);
                }
            });
    });
    match f.network.as_str() {
        "ws" | "h2" | "xhttp" => {
            form_row(ui, "路径 (Path)", p, |ui| {
                ui.add(egui::TextEdit::singleline(&mut f.ws_path).hint_text("/ws").desired_width(290.0_f32));
            });
            form_row(ui, "伪装域名 (Host)", p, |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut f.ws_host)
                        .hint_text("可选 Host 请求头")
                        .desired_width(290.0_f32),
                );
            });
        }
        "grpc" => {
            form_row(ui, "Service Name", p, |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut f.grpc_service)
                        .hint_text("grpc")
                        .desired_width(290.0_f32),
                );
            });
        }
        _ => {}
    }
}

fn render_node_config_modal(
    ctx: &egui::Context,
    p: &Palette,
    cache: &UiRuntimeCache,
    st: &mut ProxiesPageState,
    ev: &mut ProxiesEvent,
) {
    if !st.show_node_modal {
        return;
    }
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        st.show_node_modal = false;
        st.modal_err = None;
        return;
    }

    let backdrop_clicked = render_modal_backdrop(ctx, "hajimi_node_cfg_backdrop", p);

    let is_edit = st.form.editing_original_name.is_some();
    let modal_title = if is_edit { "编辑节点配置" } else { "新建出站节点" };
    let mut should_close = backdrop_clicked;
    let mut should_save = false;
    let mut should_delete_node = false;

    let scr = ctx.screen_rect();
    let modal_w = (scr.width() - 48.0_f32).clamp(440.0_f32, 530.0_f32);
    let modal_h = (scr.height() - 52.0_f32).clamp(390.0_f32, 515.0_f32);
    egui::Window::new(modal_title)
        .id(egui::Id::new("hajimi_node_cfg_modal_win"))
        .order(egui::Order::Middle)
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .fixed_size(Vec2::new(modal_w, modal_h))
        .frame(modal_window_frame(p, 20.0_f32, 16.0_f32))
        .show(ctx, |ui| {
            ui.visuals_mut().extreme_bg_color = if p.is_light { p.elevated } else { p.panel };
            ui.visuals_mut().widgets.inactive.bg_fill = if p.is_light { p.elevated } else { p.panel };
            ui.visuals_mut().widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border_strong);
            ui.horizontal(|ui| {
                ui.label(RichText::new(modal_title).size(16.5_f32).strong().color(p.text_primary));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(soft_button("取消", p.text_secondary, p.is_light)).clicked() {
                        should_close = true;
                    }
                });
            });

            ui.add_space(10.0_f32);

            egui::ScrollArea::vertical()
                .id_salt("node_cfg_modal_scroll")
                .max_height((modal_h - 112.0_f32).max(220.0_f32))
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 8.0_f32;

                    // Protocol selector (switches form dynamically to ONLY that protocol's fields!)
                    let mut chosen_proto = st.form.proto.clone();
                    let cur_proto_lbl: String = ALL_PROTOCOLS
                        .iter()
                        .find(|&&(k, _, _)| k == chosen_proto)
                        .map(|&(_, lbl, _)| lbl.to_string())
                        .unwrap_or_else(|| chosen_proto.clone());
                    form_row(ui, "节点协议", p, |ui| {
                        egui::ComboBox::from_id_salt("modal_proto_picker")
                            .selected_text(&cur_proto_lbl)
                            .width(340.0_f32)
                            .show_ui(ui, |ui| {
                                for &(key, lbl, _) in ALL_PROTOCOLS {
                                    ui.selectable_value(&mut chosen_proto, key.to_string(), lbl);
                                }
                            });
                    });
                    if chosen_proto != st.form.proto {
                        st.form.apply_protocol_defaults(&chosen_proto);
                        st.modal_err = None;
                    }

                    form_row(ui, "节点名称", p, |ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut st.form.name)
                                .hint_text("例如：SG-Node-01")
                                .desired_width(340.0_f32),
                        );
                    });

                    form_row(ui, "服务器与端口", p, |ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut st.form.server)
                                .hint_text("域名 / IPv4 / IPv6")
                                .desired_width(245.0_f32),
                        );
                        ui.label(RichText::new(":").monospace().color(p.text_secondary));
                        ui.add(
                            egui::TextEdit::singleline(&mut st.form.port)
                                .hint_text("端口")
                                .desired_width(78.0_f32),
                        );
                    });

                    ui.add_space(4.0_f32);

                    // Strictly isolated per-protocol fields!
                    let f = &mut st.form;
                    match f.proto.as_str() {
                        "qveil" => {
                            form_row(ui, "服务端公钥", p, |ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut f.qveil_pubkey)
                                        .hint_text("32 字节 Base64URL / 标准 Base64")
                                        .desired_width(340.0_f32),
                                );
                            });
                            form_row(ui, "Short ID (sid)", p, |ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut f.qveil_sid)
                                        .hint_text("16 位 Hex，例如 0123456789abcdef")
                                        .desired_width(340.0_f32),
                                );
                            });
                            form_row(ui, "伪装域名 (SNI)", p, |ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut f.sni)
                                        .hint_text("www.microsoft.com")
                                        .desired_width(340.0_f32),
                                );
                            });
                            form_row(ui, "传输与纠错", p, |ui| {
                                egui::ComboBox::from_id_salt("qv_mode")
                                    .selected_text(format!("模式: {}", f.qveil_mode))
                                    .width(155.0_f32)
                                    .show_ui(ui, |ui| {
                                        for m in ["auto", "udp", "tcp"] {
                                            ui.selectable_value(&mut f.qveil_mode, m.to_string(), m);
                                        }
                                    });
                                egui::ComboBox::from_id_salt("qv_fec")
                                    .selected_text(format!("FEC: {}", f.qveil_fec))
                                    .width(155.0_f32)
                                    .show_ui(ui, |ui| {
                                        for fc in ["auto", "always", "off"] {
                                            ui.selectable_value(&mut f.qveil_fec, fc.to_string(), fc);
                                        }
                                    });
                            });
                            form_row(ui, "端口跳跃范围", p, |ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut f.qveil_hop)
                                        .hint_text("37500-41499")
                                        .desired_width(175.0_f32),
                                );
                                ui.label(RichText::new("间隔(秒):").size(11.5_f32).color(p.text_secondary));
                                ui.add(
                                    egui::TextEdit::singleline(&mut f.qveil_hop_int)
                                        .hint_text("15-40")
                                        .desired_width(95.0_f32),
                                );
                            });
                        }
                        "vless" => {
                            form_row(ui, "UUID", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.uuid).desired_width(340.0_f32));
                            });
                            form_row(ui, "流控 (Flow)", p, |ui| {
                                egui::ComboBox::from_id_salt("vless_flow_cb")
                                    .selected_text(if f.vless_flow.is_empty() { "无 (标准流)" } else { &f.vless_flow })
                                    .width(220.0_f32)
                                    .show_ui(ui, |ui| {
                                        ui.selectable_value(&mut f.vless_flow, String::new(), "无 (标准流)");
                                        ui.selectable_value(
                                            &mut f.vless_flow,
                                            "xtls-rprx-vision".to_string(),
                                            "xtls-rprx-vision",
                                        );
                                    });
                            });
                            render_carrier_fields(ui, f, p, &["tcp", "ws", "grpc", "h2", "xhttp"]);
                            form_row(ui, "安全层", p, |ui| {
                                for (code, lbl) in [("reality", "REALITY"), ("tls", "TLS"), ("none", "无加密外层")] {
                                    ui.radio_value(&mut f.security_mode, code.to_string(), lbl);
                                }
                            });
                            match f.security_mode.as_str() {
                                "reality" => {
                                    form_row(ui, "目标域名 (SNI)", p, |ui| {
                                        ui.add(egui::TextEdit::singleline(&mut f.sni).desired_width(340.0_f32));
                                    });
                                    form_row(ui, "Public Key", p, |ui| {
                                        ui.add(egui::TextEdit::singleline(&mut f.reality_pubkey).desired_width(340.0_f32));
                                    });
                                    form_row(ui, "Short ID", p, |ui| {
                                        ui.add(egui::TextEdit::singleline(&mut f.reality_short_id).desired_width(200.0_f32));
                                    });
                                }
                                "tls" => {
                                    form_row(ui, "SNI", p, |ui| {
                                        ui.add(egui::TextEdit::singleline(&mut f.sni).desired_width(340.0_f32));
                                    });
                                    form_row(ui, "ALPN", p, |ui| {
                                        ui.add(
                                            egui::TextEdit::singleline(&mut f.alpn)
                                                .hint_text("例如 h2,http/1.1")
                                                .desired_width(220.0_f32),
                                        );
                                        ui.checkbox(&mut f.skip_cert_verify, "免验证书");
                                    });
                                }
                                _ => {}
                            }
                        }
                        "vmess" => {
                            form_row(ui, "UUID", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.uuid).desired_width(340.0_f32));
                            });
                            form_row(ui, "加密算法", p, |ui| {
                                egui::ComboBox::from_id_salt("vmess_cipher")
                                    .selected_text(&f.cipher)
                                    .width(190.0_f32)
                                    .show_ui(ui, |ui| {
                                        for c in ["auto", "aes-128-gcm", "chacha20-poly1305", "aes-128-cfb", "none"] {
                                            ui.selectable_value(&mut f.cipher, c.to_string(), c);
                                        }
                                    });
                                ui.label(RichText::new("AlterID:").size(11.5_f32).color(p.text_secondary));
                                ui.add(egui::TextEdit::singleline(&mut f.alter_id).desired_width(54.0_f32));
                            });
                            render_carrier_fields(ui, f, p, &["tcp", "ws", "grpc", "h2"]);
                            form_row(ui, "TLS 安全层", p, |ui| {
                                ui.checkbox(&mut f.tls_enabled, "启用 TLS");
                                if f.tls_enabled {
                                    ui.checkbox(&mut f.skip_cert_verify, "免验证书");
                                }
                            });
                            if f.tls_enabled {
                                form_row(ui, "SNI", p, |ui| {
                                    ui.add(egui::TextEdit::singleline(&mut f.sni).desired_width(340.0_f32));
                                });
                            }
                        }
                        "trojan" => {
                            form_row(ui, "密码 (Password)", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.password).desired_width(340.0_f32));
                            });
                            render_carrier_fields(ui, f, p, &["tcp", "ws", "grpc"]);
                            form_row(ui, "SNI", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.sni).desired_width(340.0_f32));
                            });
                            form_row(ui, "TLS 选项", p, |ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut f.alpn)
                                        .hint_text("ALPN (可选 h2,http/1.1)")
                                        .desired_width(180.0_f32),
                                );
                                ui.checkbox(&mut f.skip_cert_verify, "免验证书");
                                ui.checkbox(&mut f.udp_enabled, "UDP");
                            });
                        }
                        "hysteria2" => {
                            form_row(ui, "认证密码", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.password).desired_width(340.0_f32));
                            });
                            form_row(ui, "SNI", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.sni).desired_width(235.0_f32));
                                ui.checkbox(&mut f.skip_cert_verify, "免验证书");
                            });
                            form_row(ui, "Salamander 混淆", p, |ui| {
                                ui.checkbox(&mut f.hy2_obfs_enabled, "启用 Salamander 混淆");
                            });
                            if f.hy2_obfs_enabled {
                                form_row(ui, "混淆密码", p, |ui| {
                                    ui.add(egui::TextEdit::singleline(&mut f.hy2_obfs_password).desired_width(340.0_f32));
                                });
                            }
                            form_row(ui, "上下行带宽(Mbps)", p, |ui| {
                                ui.label(RichText::new("上行:").size(11.5_f32).color(p.text_secondary));
                                ui.add(egui::TextEdit::singleline(&mut f.up_mbps).desired_width(70.0_f32));
                                ui.label(RichText::new("下行:").size(11.5_f32).color(p.text_secondary));
                                ui.add(egui::TextEdit::singleline(&mut f.down_mbps).desired_width(70.0_f32));
                            });
                            form_row(ui, "端口跳跃 (可选)", p, |ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut f.hy_ports)
                                        .hint_text("如 20000-40000")
                                        .desired_width(220.0_f32),
                                );
                            });
                        }
                        "hysteria" => {
                            form_row(ui, "认证口令 (auth)", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.password).desired_width(340.0_f32));
                            });
                            form_row(ui, "传输模式", p, |ui| {
                                egui::ComboBox::from_id_salt("hy1_proto")
                                    .selected_text(&f.hy1_protocol)
                                    .width(150.0_f32)
                                    .show_ui(ui, |ui| {
                                        for m in ["udp", "wechat-video", "faketcp"] {
                                            ui.selectable_value(&mut f.hy1_protocol, m.to_string(), m);
                                        }
                                    });
                                ui.checkbox(&mut f.skip_cert_verify, "免验证书");
                            });
                            form_row(ui, "SNI 与混淆", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.sni).hint_text("SNI").desired_width(165.0_f32));
                                ui.add(
                                    egui::TextEdit::singleline(&mut f.hy2_obfs_password)
                                        .hint_text("混淆口令 (可选)")
                                        .desired_width(165.0_f32),
                                );
                            });
                            form_row(ui, "上下行带宽(Mbps)", p, |ui| {
                                ui.label(RichText::new("上行:").size(11.5_f32).color(p.text_secondary));
                                ui.add(egui::TextEdit::singleline(&mut f.up_mbps).desired_width(70.0_f32));
                                ui.label(RichText::new("下行:").size(11.5_f32).color(p.text_secondary));
                                ui.add(egui::TextEdit::singleline(&mut f.down_mbps).desired_width(70.0_f32));
                            });
                        }
                        "tuic" => {
                            form_row(ui, "协议版本", p, |ui| {
                                ui.radio_value(&mut f.tuic_version, "5".to_string(), "TUIC v5 (UUID + Password)");
                                ui.radio_value(&mut f.tuic_version, "4".to_string(), "TUIC v4 (Token)");
                            });
                            if f.tuic_version == "4" {
                                form_row(ui, "认证 Token", p, |ui| {
                                    ui.add(egui::TextEdit::singleline(&mut f.password).desired_width(340.0_f32));
                                });
                            } else {
                                form_row(ui, "UUID", p, |ui| {
                                    ui.add(egui::TextEdit::singleline(&mut f.uuid).desired_width(340.0_f32));
                                });
                                form_row(ui, "密码 (Password)", p, |ui| {
                                    ui.add(egui::TextEdit::singleline(&mut f.password).desired_width(340.0_f32));
                                });
                            }
                            form_row(ui, "拥塞与 UDP 模式", p, |ui| {
                                egui::ComboBox::from_id_salt("tuic_cc")
                                    .selected_text(format!("拥塞: {}", f.tuic_cc))
                                    .width(155.0_f32)
                                    .show_ui(ui, |ui| {
                                        for c in ["bbr", "cubic", "new_reno"] {
                                            ui.selectable_value(&mut f.tuic_cc, c.to_string(), c);
                                        }
                                    });
                                egui::ComboBox::from_id_salt("tuic_udp")
                                    .selected_text(format!("UDP: {}", f.tuic_udp_mode))
                                    .width(155.0_f32)
                                    .show_ui(ui, |ui| {
                                        for m in ["native", "quic"] {
                                            ui.selectable_value(&mut f.tuic_udp_mode, m.to_string(), m);
                                        }
                                    });
                            });
                            form_row(ui, "SNI 与 ALPN", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.sni).hint_text("SNI").desired_width(210.0_f32));
                                ui.add(egui::TextEdit::singleline(&mut f.alpn).hint_text("h3").desired_width(115.0_f32));
                            });
                            form_row(ui, "握手选项", p, |ui| {
                                ui.checkbox(&mut f.tuic_reduce_rtt, "0-RTT 握手");
                                ui.checkbox(&mut f.tuic_disable_sni, "禁用 SNI");
                                ui.checkbox(&mut f.skip_cert_verify, "免验证书");
                            });
                        }
                        "mieru" => {
                            form_row(ui, "传输协议", p, |ui| {
                                ui.radio_value(&mut f.mieru_transport, "TCP".to_string(), "TCP 流传输");
                                ui.radio_value(&mut f.mieru_transport, "UDP".to_string(), "UDP 可靠数据报");
                            });
                            form_row(ui, "用户名", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.username).desired_width(340.0_f32));
                            });
                            form_row(ui, "密码", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.password).desired_width(340.0_f32));
                            });
                            form_row(ui, "多路复用等级", p, |ui| {
                                egui::ComboBox::from_id_salt("mieru_mux")
                                    .selected_text(&f.mieru_multiplexing)
                                    .width(230.0_f32)
                                    .show_ui(ui, |ui| {
                                        for m in [
                                            "MULTIPLEXING_LOW",
                                            "MULTIPLEXING_MIDDLE",
                                            "MULTIPLEXING_HIGH",
                                            "MULTIPLEXING_OFF",
                                        ] {
                                            ui.selectable_value(&mut f.mieru_multiplexing, m.to_string(), m);
                                        }
                                    });
                            });
                            if f.mieru_transport == "UDP" {
                                form_row(ui, "UDP MTU", p, |ui| {
                                    ui.add(egui::TextEdit::singleline(&mut f.mieru_mtu).desired_width(100.0_f32));
                                });
                            }
                        }
                        "sudoku" => {
                            form_row(ui, "密钥 (Key Hex)", p, |ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut f.sudoku_key)
                                        .hint_text("32B 公钥或 64B Ed25519 分片私钥 Hex")
                                        .desired_width(340.0_f32),
                                );
                            });
                            form_row(ui, "AEAD 与编码表", p, |ui| {
                                egui::ComboBox::from_id_salt("sdk_aead")
                                    .selected_text(&f.sudoku_aead)
                                    .width(160.0_f32)
                                    .show_ui(ui, |ui| {
                                        for a in ["chacha20-poly1305", "aes-128-gcm", "none"] {
                                            ui.selectable_value(&mut f.sudoku_aead, a.to_string(), a);
                                        }
                                    });
                                egui::ComboBox::from_id_salt("sdk_tbl")
                                    .selected_text(&f.sudoku_table_type)
                                    .width(170.0_f32)
                                    .show_ui(ui, |ui| {
                                        for t in [
                                            "prefer_ascii",
                                            "prefer_entropy",
                                            "up_ascii_down_entropy",
                                            "up_entropy_down_ascii",
                                        ] {
                                            ui.selectable_value(&mut f.sudoku_table_type, t.to_string(), t);
                                        }
                                    });
                            });
                            form_row(ui, "自定义表 / 下行", p, |ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut f.sudoku_custom_table)
                                        .hint_text("可选，如 xpxvvpvv")
                                        .desired_width(185.0_f32),
                                );
                                ui.checkbox(&mut f.sudoku_pure_downlink, "纯净下行");
                            });
                            form_row(ui, "随机填充率 (%)", p, |ui| {
                                ui.label(RichText::new("Min:").size(11.5_f32).color(p.text_secondary));
                                ui.add(egui::TextEdit::singleline(&mut f.sudoku_pad_min).desired_width(60.0_f32));
                                ui.label(RichText::new("Max:").size(11.5_f32).color(p.text_secondary));
                                ui.add(egui::TextEdit::singleline(&mut f.sudoku_pad_max).desired_width(60.0_f32));
                                ui.checkbox(&mut f.sudoku_http_mask, "HTTP 伪装头");
                            });
                            if f.sudoku_http_mask {
                                form_row(ui, "HTTP 伪装参数", p, |ui| {
                                    egui::ComboBox::from_id_salt("sdk_mask_m")
                                        .selected_text(&f.sudoku_mask_mode)
                                        .width(95.0_f32)
                                        .show_ui(ui, |ui| {
                                            for m in ["auto", "ws", "legacy", "stream", "poll"] {
                                                ui.selectable_value(&mut f.sudoku_mask_mode, m.to_string(), m);
                                            }
                                        });
                                    ui.add(
                                        egui::TextEdit::singleline(&mut f.sudoku_mask_host)
                                            .hint_text("伪装 Host")
                                            .desired_width(230.0_f32),
                                    );
                                });
                            }
                        }
                        "ss" => {
                            form_row(ui, "加密算法", p, |ui| {
                                egui::ComboBox::from_id_salt("ss_cipher")
                                    .selected_text(&f.cipher)
                                    .width(230.0_f32)
                                    .show_ui(ui, |ui| {
                                        for c in [
                                            "aes-128-gcm",
                                            "aes-256-gcm",
                                            "chacha20-ietf-poly1305",
                                            "xchacha20-ietf-poly1305",
                                            "aes-128-cfb",
                                            "aes-256-cfb",
                                            "aes-128-ctr",
                                            "aes-256-ctr",
                                            "chacha20-ietf",
                                            "rc4-md5",
                                        ] {
                                            ui.selectable_value(&mut f.cipher, c.to_string(), c);
                                        }
                                    });
                                ui.checkbox(&mut f.udp_enabled, "UDP 转发");
                            });
                            form_row(ui, "密码", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.password).desired_width(340.0_f32));
                            });
                        }
                        "ss2022" => {
                            form_row(ui, "SIP022 算法", p, |ui| {
                                egui::ComboBox::from_id_salt("ss22_cipher")
                                    .selected_text(&f.cipher)
                                    .width(260.0_f32)
                                    .show_ui(ui, |ui| {
                                        for c in [
                                            "2022-blake3-aes-128-gcm",
                                            "2022-blake3-aes-256-gcm",
                                            "2022-blake3-chacha20-poly1305",
                                        ] {
                                            ui.selectable_value(&mut f.cipher, c.to_string(), c);
                                        }
                                    });
                                ui.checkbox(&mut f.udp_enabled, "UDP");
                            });
                            form_row(ui, "Base64 密钥", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.password).desired_width(340.0_f32));
                            });
                        }
                        "ssr" => {
                            form_row(ui, "加密算法", p, |ui| {
                                egui::ComboBox::from_id_salt("ssr_cipher")
                                    .selected_text(&f.cipher)
                                    .width(190.0_f32)
                                    .show_ui(ui, |ui| {
                                        for c in ["aes-128-cfb", "aes-256-cfb", "chacha20-ietf", "rc4-md5"] {
                                            ui.selectable_value(&mut f.cipher, c.to_string(), c);
                                        }
                                    });
                            });
                            form_row(ui, "密码", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.password).desired_width(340.0_f32));
                            });
                            form_row(ui, "协议与参数", p, |ui| {
                                egui::ComboBox::from_id_salt("ssr_proto")
                                    .selected_text(&f.ssr_protocol)
                                    .width(155.0_f32)
                                    .show_ui(ui, |ui| {
                                        for pr in ["origin", "auth_sha1_v4", "auth_aes128_md5", "auth_aes128_sha1"] {
                                            ui.selectable_value(&mut f.ssr_protocol, pr.to_string(), pr);
                                        }
                                    });
                                ui.add(
                                    egui::TextEdit::singleline(&mut f.ssr_protocol_param)
                                        .hint_text("协议参数 (可选)")
                                        .desired_width(175.0_f32),
                                );
                            });
                            form_row(ui, "混淆与参数", p, |ui| {
                                egui::ComboBox::from_id_salt("ssr_obfs")
                                    .selected_text(&f.ssr_obfs)
                                    .width(155.0_f32)
                                    .show_ui(ui, |ui| {
                                        for ob in ["plain", "tls1.2_ticket_auth", "http_simple", "http_post"] {
                                            ui.selectable_value(&mut f.ssr_obfs, ob.to_string(), ob);
                                        }
                                    });
                                ui.add(
                                    egui::TextEdit::singleline(&mut f.ssr_obfs_param)
                                        .hint_text("混淆参数 (可选)")
                                        .desired_width(175.0_f32),
                                );
                            });
                        }
                        "anytls" => {
                            form_row(ui, "密码 (Password)", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.password).desired_width(340.0_f32));
                            });
                            form_row(ui, "SNI", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.sni).desired_width(340.0_f32));
                            });
                            form_row(ui, "TLS 选项", p, |ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut f.alpn)
                                        .hint_text("ALPN (如 h2,http/1.1)")
                                        .desired_width(190.0_f32),
                                );
                                ui.checkbox(&mut f.skip_cert_verify, "免验证书");
                            });
                        }
                        "snell" => {
                            form_row(ui, "预共享密钥 PSK", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.password).desired_width(340.0_f32));
                            });
                            let s_ver_num = f.snell_version.trim().parse::<u8>().unwrap_or(4);
                            if s_ver_num == 6 {
                                f.obfs_mode = "none".to_string();
                            } else if s_ver_num >= 4 && f.obfs_mode == "tls" {
                                f.obfs_mode = "none".to_string();
                            }
                            form_row(ui, "版本与连接选项", p, |ui| {
                                egui::ComboBox::from_id_salt("snell_ver_cb")
                                    .selected_text(format!("v{}", f.snell_version))
                                    .width(82.0_f32)
                                    .show_ui(ui, |ui| {
                                        for v in ["1", "2", "3", "4", "5", "6"] {
                                            ui.selectable_value(&mut f.snell_version, v.to_string(), format!("Snell v{v}"));
                                        }
                                    });
                                if s_ver_num == 6 {
                                    egui::ComboBox::from_id_salt("snell_v6_mode_cb")
                                        .selected_text(format!("模式: {}", f.snell_v6_mode))
                                        .width(142.0_f32)
                                        .show_ui(ui, |ui| {
                                            for (m, lbl) in [
                                                ("default", "default (整形+加密)"),
                                                ("unshaped", "unshaped (仅加密)"),
                                                ("unsafe-raw", "unsafe-raw (明文调试)"),
                                            ] {
                                                ui.selectable_value(&mut f.snell_v6_mode, m.to_string(), lbl);
                                            }
                                        });
                                } else {
                                    egui::ComboBox::from_id_salt("snell_obfs")
                                        .selected_text(format!("混淆: {}", f.obfs_mode))
                                        .width(115.0_f32)
                                        .show_ui(ui, |ui| {
                                            ui.selectable_value(&mut f.obfs_mode, "none".to_string(), "none");
                                            ui.selectable_value(&mut f.obfs_mode, "http".to_string(), "http");
                                            if s_ver_num <= 3 {
                                                ui.selectable_value(&mut f.obfs_mode, "tls".to_string(), "tls");
                                            }
                                        });
                                }
                                if s_ver_num >= 4 {
                                    ui.checkbox(&mut f.snell_reuse, "复用");
                                }
                                ui.checkbox(&mut f.udp_enabled, "UDP");
                            });
                            if s_ver_num != 6 && f.obfs_mode != "none" {
                                form_row(ui, "混淆 Host / URI", p, |ui| {
                                    ui.add(
                                        egui::TextEdit::singleline(&mut f.obfs_host)
                                            .hint_text("如 www.bing.com")
                                            .desired_width(if f.obfs_mode == "http" { 205.0_f32 } else { 340.0_f32 }),
                                    );
                                    if f.obfs_mode == "http" {
                                        ui.add(
                                            egui::TextEdit::singleline(&mut f.obfs_uri)
                                                .hint_text("/ (可选 URI)")
                                                .desired_width(125.0_f32),
                                        );
                                    }
                                });
                            }
                            if f.udp_enabled && s_ver_num >= 3 {
                                form_row(ui, "独立 UDP 端口", p, |ui| {
                                    ui.add(
                                        egui::TextEdit::singleline(&mut f.snell_udp_port)
                                            .hint_text("可选，留空则与 TCP 同端口")
                                            .desired_width(200.0_f32),
                                    );
                                });
                            }
                        }
                        "trusttunnel" => {
                            form_row(ui, "用户名", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.username).desired_width(340.0_f32));
                            });
                            form_row(ui, "密码", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.password).desired_width(340.0_f32));
                            });
                            form_row(ui, "SNI 与协议", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.sni).hint_text("SNI").desired_width(185.0_f32));
                                ui.add(egui::TextEdit::singleline(&mut f.alpn).hint_text("h2").desired_width(68.0_f32));
                                ui.checkbox(&mut f.skip_cert_verify, "免验证书");
                            });
                        }
                        "wireguard" => {
                            form_row(ui, "本端私钥", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.wg_private_key).desired_width(340.0_f32));
                            });
                            form_row(ui, "对端公钥", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.wg_peer_pubkey).desired_width(340.0_f32));
                            });
                            form_row(ui, "预共享密钥(可选)", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.wg_preshared_key).desired_width(340.0_f32));
                            });
                            form_row(ui, "隧道内网地址", p, |ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut f.wg_ip)
                                        .hint_text("IPv4，如 10.66.66.2")
                                        .desired_width(150.0_f32),
                                );
                                ui.add(
                                    egui::TextEdit::singleline(&mut f.wg_ipv6)
                                        .hint_text("IPv6 (可选)")
                                        .desired_width(180.0_f32),
                                );
                            });
                            form_row(ui, "MTU", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.wg_mtu).desired_width(100.0_f32));
                            });
                        }
                        "ssh" => {
                            form_row(ui, "用户名", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.username).desired_width(340.0_f32));
                            });
                            form_row(ui, "认证方式", p, |ui| {
                                ui.radio_value(&mut f.ssh_use_privkey, false, "密码认证");
                                ui.radio_value(&mut f.ssh_use_privkey, true, "私钥认证");
                            });
                            if f.ssh_use_privkey {
                                form_row(ui, "SSH 私钥 PEM", p, |ui| {
                                    ui.add(
                                        egui::TextEdit::multiline(&mut f.ssh_private_key)
                                            .desired_rows(3)
                                            .desired_width(340.0_f32),
                                    );
                                });
                            } else {
                                form_row(ui, "密码", p, |ui| {
                                    ui.add(egui::TextEdit::singleline(&mut f.password).desired_width(340.0_f32));
                                });
                            }
                            form_row(ui, "主机公钥(可选)", p, |ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut f.ssh_host_key)
                                        .hint_text("ssh-ed25519 AAAA...")
                                        .desired_width(340.0_f32),
                                );
                            });
                        }
                        "socks5" => {
                            form_row(ui, "SOCKS 版本", p, |ui| {
                                ui.radio_value(&mut f.socks_version, "5".to_string(), "SOCKS5");
                                ui.radio_value(&mut f.socks_version, "4a".to_string(), "SOCKS4a (域名)");
                                ui.radio_value(&mut f.socks_version, "4".to_string(), "SOCKS4");
                            });
                            form_row(ui, "用户名 (可选)", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.username).desired_width(340.0_f32));
                            });
                            form_row(ui, "密码 (可选)", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.password).desired_width(340.0_f32));
                            });
                            form_row(ui, "传输选项", p, |ui| {
                                ui.checkbox(&mut f.tls_enabled, "开启 TLS");
                                ui.checkbox(&mut f.udp_enabled, "UDP 转发");
                                if f.tls_enabled {
                                    ui.checkbox(&mut f.skip_cert_verify, "免验证书");
                                }
                            });
                            if f.tls_enabled {
                                form_row(ui, "SNI", p, |ui| {
                                    ui.add(egui::TextEdit::singleline(&mut f.sni).desired_width(340.0_f32));
                                });
                            }
                        }
                        "http" => {
                            form_row(ui, "用户名 (可选)", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.username).desired_width(340.0_f32));
                            });
                            form_row(ui, "密码 (可选)", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.password).desired_width(340.0_f32));
                            });
                            form_row(ui, "HTTPS (TLS)", p, |ui| {
                                ui.checkbox(&mut f.tls_enabled, "启用 HTTPS 加密隧道");
                                if f.tls_enabled {
                                    ui.checkbox(&mut f.skip_cert_verify, "免验证书");
                                }
                            });
                            if f.tls_enabled {
                                form_row(ui, "SNI", p, |ui| {
                                    ui.add(egui::TextEdit::singleline(&mut f.sni).desired_width(340.0_f32));
                                });
                            }
                        }
                        _ => {}
                    }

                    // ── Proxy Forwarding / Relay Chaining (`代理转发` / `underlying-proxy`) ──
                    ui.add_space(6.0_f32);
                    let (sep_rect, _) =
                        ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0_f32), Sense::hover());
                    ui.painter().line_segment(
                        [sep_rect.left_center(), sep_rect.right_center()],
                        Stroke::new(1.0_f32, p.border.gamma_multiply(0.55_f32)),
                    );
                    ui.add_space(4.0_f32);
                    ui.label(
                        RichText::new("代理转发 · 链式出站 (可选)")
                            .size(11.6_f32)
                            .strong()
                            .color(p.accent),
                    );

                    let editing_orig = st.form.editing_original_name.clone();
                    let cur_name_trim = st.form.name.trim().to_string();
                    let landing_needs_udp = matches!(
                        st.form.proto.as_str(),
                        "hysteria2" | "hysteria" | "tuic" | "wireguard"
                    ) || (st.form.proto == "mieru"
                        && st.form.mieru_transport.eq_ignore_ascii_case("UDP"));
                    let is_cleartext_proto = matches!(st.form.proto.as_str(), "http" | "socks5")
                        && !st.form.tls_enabled;

                    let is_self_name = |cand: &str| -> bool {
                        (!cur_name_trim.is_empty() && cand == cur_name_trim)
                            || editing_orig.as_deref() == Some(cand)
                    };

                    // Detect candidates whose relay chain already points back to the current node
                    let would_chain_to_self = |start: &str| -> bool {
                        let mut cur = start;
                        for _ in 0..6 {
                            if is_self_name(cur) {
                                return true;
                            }
                            if let Some(pn) = cache.proxies.iter().find(|x| x.name == cur) {
                                if let Some(ref next) = pn.underlying_proxy {
                                    cur = next.as_str();
                                    continue;
                                }
                            }
                            break;
                        }
                        false
                    };

                    let cur_relay = st.form.underlying_proxy.trim().to_string();
                    let has_relay = !cur_relay.is_empty();
                    let selected_relay_text = if !has_relay {
                        "直连出站 (不使用前置代理)".to_string()
                    } else if let Some(pn) = cache.proxies.iter().find(|n| n.name == cur_relay) {
                        let lat_s = match pn.latency_ms {
                            Some(ms) if ms < hajimi_core::LATENCY_TIMEOUT_MS => format!(" · {ms}ms"),
                            _ => String::new(),
                        };
                        format!("⛓ {}  [{}{}]", pn.name, pn.proto_badge, lat_s)
                    } else if let Some(pg) = cache.groups.iter().find(|g| g.name == cur_relay) {
                        format!("⛓ [策略组] {} ({})", pg.name, pg.group_type)
                    } else {
                        format!("⛓ {cur_relay}")
                    };

                    let mut next_relay = cur_relay.clone();
                    let mut clear_clicked = false;
                    let relay_filter_lc = st.relay_search_query.trim().to_ascii_lowercase();
                    let has_non_demo = cache.proxies.iter().any(|n| !n.is_demo);

                    form_row(ui, "前置代理节点", p, |ui| {
                        let cb_w = if has_relay { 282.0_f32 } else { 340.0_f32 };
                        egui::ComboBox::from_id_salt("modal_underlying_proxy_picker")
                            .selected_text(selected_relay_text)
                            .width(cb_w)
                            .height(290.0_f32)
                            .show_ui(ui, |ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut st.relay_search_query)
                                        .hint_text("搜索当前订阅/配置内节点或策略组...")
                                        .desired_width(305.0_f32),
                                );
                                ui.add_space(3.0_f32);
                                ui.selectable_value(
                                    &mut next_relay,
                                    String::new(),
                                    "直连出站 (不使用前置代理)",
                                );

                                // 1. Eligible Policy Groups in current configuration (excluding groups containing self)
                                let eligible_groups: Vec<&crate::state::PolicyGroupItem> = cache
                                    .groups
                                    .iter()
                                    .filter(|g| {
                                        !g.members.iter().any(|m| is_self_name(m))
                                            && (relay_filter_lc.is_empty()
                                                || g.name.to_ascii_lowercase().contains(&relay_filter_lc)
                                                || g.group_type.to_ascii_lowercase().contains(&relay_filter_lc))
                                    })
                                    .collect();
                                if !eligible_groups.is_empty() {
                                    ui.separator();
                                    ui.label(
                                        RichText::new(format!(
                                            "当前配置策略组 ({} 个)",
                                            eligible_groups.len()
                                        ))
                                        .size(10.8_f32)
                                        .strong()
                                        .color(p.accent),
                                    );
                                    for g in eligible_groups {
                                        let g_lbl = format!(
                                            "[策略组] {}  ({} · 当前: {})",
                                            g.name, g.group_type, g.selected
                                        );
                                        ui.selectable_value(&mut next_relay, g.name.clone(), g_lbl);
                                    }
                                }

                                // 2. All eligible nodes in the current subscription / configuration
                                let eligible_nodes: Vec<&crate::state::ProxyNodeItem> = cache
                                    .proxies
                                    .iter()
                                    .filter(|n| {
                                        (!has_non_demo || !n.is_demo)
                                            && !is_self_name(&n.name)
                                            && !would_chain_to_self(&n.name)
                                            && (relay_filter_lc.is_empty()
                                                || n.name.to_ascii_lowercase().contains(&relay_filter_lc)
                                                || n.proto_badge.to_ascii_lowercase().contains(&relay_filter_lc)
                                                || n.server.to_ascii_lowercase().contains(&relay_filter_lc))
                                    })
                                    .collect();

                                ui.separator();
                                ui.label(
                                    RichText::new(format!(
                                        "当前订阅 / 配置内节点 ({} 个)",
                                        eligible_nodes.len()
                                    ))
                                    .size(10.8_f32)
                                    .strong()
                                    .color(p.accent),
                                );
                                if eligible_nodes.is_empty() {
                                    ui.label(
                                        RichText::new("当前筛选条件下无匹配节点")
                                            .size(11.0_f32)
                                            .color(p.text_muted),
                                    );
                                } else {
                                    for n in eligible_nodes {
                                        let tcp_only_up = matches!(n.proto_badge, "HTTP" | "HTTPS" | "SSH" | "SOCKS5");
                                        let incompatible_udp = landing_needs_udp && tcp_only_up;
                                        let lat_tag = match n.latency_ms {
                                            Some(ms) if ms < hajimi_core::LATENCY_TIMEOUT_MS => {
                                                format!(" · {ms}ms")
                                            }
                                            Some(_) => " · 超时".to_string(),
                                            None => String::new(),
                                        };
                                        let stack_tag = if n.is_ipv6 { " · v6" } else { "" };
                                        let row_lbl = format!(
                                            "{}  [{}{}{}]",
                                            n.name, n.proto_badge, stack_tag, lat_tag
                                        );
                                        if incompatible_udp {
                                            ui.add_enabled(
                                                false,
                                                egui::SelectableLabel::new(false, row_lbl),
                                            )
                                            .on_disabled_hover_text(
                                                "该前置节点不支持全端口 UDP 转发，无法承载 QUIC/WireGuard 落地节点",
                                            );
                                        } else {
                                            ui.selectable_value(&mut next_relay, n.name.clone(), row_lbl);
                                        }
                                    }
                                }
                            });

                        if has_relay && ui.add(soft_button("清除", p.text_secondary, p.is_light)).clicked() {
                            clear_clicked = true;
                        }
                    });

                    if clear_clicked {
                        st.form.underlying_proxy.clear();
                    } else if next_relay != cur_relay {
                        st.form.underlying_proxy = next_relay;
                    }

                    if !st.form.underlying_proxy.trim().is_empty() {
                        ui.label(
                            RichText::new(format!(
                                "✓ 链式转发：本机 -> [{}] -> [{}] -> 目标站点",
                                st.form.underlying_proxy.trim(),
                                if cur_name_trim.is_empty() { "当前节点" } else { &cur_name_trim }
                            ))
                            .size(11.0_f32)
                            .color(p.accent),
                        );
                    } else if is_cleartext_proto {
                        ui.label(
                            RichText::new(
                                "提示：明文 HTTP/SOCKS5 跨境易触发防火墙拦截或端口封禁，建议在此选择加密前置节点进行代理转发。",
                            )
                            .size(10.8_f32)
                            .color(p.warning),
                        );
                    }
                });

            ui.add_space(10.0_f32);
            ui.horizontal(|ui| {
                if is_edit {
                    if ui.add(soft_button("删除节点", p.danger, p.is_light)).clicked() {
                        should_delete_node = true;
                    }
                }
                if let Some(ref err) = st.modal_err {
                    ui.label(RichText::new(err).size(11.4_f32).color(p.danger));
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(primary_button(if is_edit { "保存修改" } else { "添加节点" }, p)).clicked() {
                        should_save = true;
                    }
                    if ui.add(soft_button("取消", p.text_secondary, p.is_light)).clicked() {
                        should_close = true;
                    }
                });
            });
        });

    if should_delete_node {
        if let Some(orig) = st.form.editing_original_name.clone() {
            *ev = ProxiesEvent::DeleteNode(orig);
        }
        st.show_node_modal = false;
        st.modal_err = None;
    } else if should_close {
        st.show_node_modal = false;
        st.modal_err = None;
    } else if should_save {
        match st.form.to_config_snippet() {
            Ok(snippet) => {
                *ev = ProxiesEvent::SaveNodeModal {
                    original_name: st.form.editing_original_name.clone(),
                    snippet,
                };
            }
            Err(e) => {
                st.modal_err = Some(e);
            }
        }
    }
}

fn render_share_link_modal(ctx: &egui::Context, p: &Palette, st: &mut ProxiesPageState, ev: &mut ProxiesEvent) {
    if !st.show_share_modal {
        return;
    }
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        st.show_share_modal = false;
        st.share_modal_err = None;
        return;
    }

    let backdrop_clicked = render_modal_backdrop(ctx, "hajimi_share_link_backdrop", p);

    let mut should_close = backdrop_clicked;
    let mut should_import = false;

    egui::Window::new("导入节点分享链接")
        .id(egui::Id::new("hajimi_share_link_modal_win"))
        .order(egui::Order::Middle)
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .fixed_size(Vec2::new((ctx.screen_rect().width() - 48.0_f32).clamp(420.0_f32, 510.0_f32), 300.0_f32))
        .frame(modal_window_frame(p, 20.0_f32, 16.0_f32))
        .show(ctx, |ui| {
            ui.visuals_mut().extreme_bg_color = if p.is_light { p.elevated } else { p.panel };
            ui.visuals_mut().widgets.inactive.bg_fill = if p.is_light { p.elevated } else { p.panel };
            ui.visuals_mut().widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border_strong);
            ui.horizontal(|ui| {
                ui.label(RichText::new("通过分享链接添加节点").size(16.2_f32).strong().color(p.text_primary));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(soft_button("取消", p.text_secondary, p.is_light)).clicked() {
                        should_close = true;
                    }
                });
            });

            ui.add_space(6.0_f32);
            ui.label(
                RichText::new(
                    "支持每行一条链接或 Base64 批量节点串（qveil://、vless://、vmess://、trojan://、hy2://、tuic://、mieru://、sudoku://、ss://、ssr://、anytls://、snell://、wg:// 等）",
                )
                .size(11.3_f32)
                .color(p.text_secondary),
            );
            ui.add_space(8.0_f32);

            ui.add(
                egui::TextEdit::multiline(&mut st.share_links_input)
                    .hint_text(format!("在此粘贴节点分享链接 ({})...", crate::platform::shortcut_label("V")))
                    .desired_rows(8)
                    .desired_width(ui.available_width()),
            );

            ui.add_space(10.0_f32);
            ui.horizontal(|ui| {
                if ui.add(soft_button("清空输入", p.text_secondary, p.is_light)).clicked() {
                    st.share_links_input.clear();
                    st.share_modal_err = None;
                }
                if let Some(ref err) = st.share_modal_err {
                    ui.label(RichText::new(err).size(11.5_f32).color(p.danger));
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(primary_button("解析并添加节点", p)).clicked() {
                        should_import = true;
                    }
                    if ui.add(soft_button("取消", p.text_secondary, p.is_light)).clicked() {
                        should_close = true;
                    }
                });
            });
        });

    if should_close {
        st.show_share_modal = false;
        st.share_modal_err = None;
    } else if should_import {
        let raw = st.share_links_input.trim().to_string();
        if raw.is_empty() {
            st.share_modal_err = Some("请先粘贴至少一条节点分享链接".to_string());
        } else {
            *ev = ProxiesEvent::ImportShareLinks(raw);
        }
    }
}

fn render_policy_group_modal(
    ctx: &egui::Context,
    p: &Palette,
    cache: &UiRuntimeCache,
    st: &mut ProxiesPageState,
    ev: &mut ProxiesEvent,
) {
    if !st.show_group_modal {
        return;
    }
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        st.show_group_modal = false;
        st.group_modal_err = None;
        return;
    }

    let backdrop_clicked = render_modal_backdrop(ctx, "hajimi_policy_group_backdrop", p);

    let is_edit = st.group_form.editing_original_name.is_some();
    let modal_title = if is_edit { "编辑策略组" } else { "新增策略组" };
    let mut should_close = backdrop_clicked;
    let mut should_save = false;
    let mut should_delete_grp = false;

    let scr = ctx.screen_rect();
    let modal_w = (scr.width() - 44.0_f32).clamp(510.0_f32, 620.0_f32);
    let modal_h = (scr.height() - 48.0_f32).clamp(420.0_f32, 525.0_f32);

    egui::Window::new(modal_title)
        .id(egui::Id::new("hajimi_policy_group_modal_win"))
        .order(egui::Order::Middle)
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .fixed_size(Vec2::new(modal_w, modal_h))
        .frame(modal_window_frame(p, 20.0_f32, 16.0_f32))
        .show(ctx, |ui| {
            ui.visuals_mut().extreme_bg_color = if p.is_light { p.elevated } else { p.panel };
            ui.visuals_mut().widgets.inactive.bg_fill = if p.is_light { p.elevated } else { p.panel };
            ui.visuals_mut().widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border_strong);

            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new(modal_title).size(16.5_f32).strong().color(p.text_primary));
                    ui.label(
                        RichText::new("管理策略成员顺序与健康检查参数，保存后立即同步路由")
                            .size(11.1_f32)
                            .color(p.text_secondary),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(soft_button("取消", p.text_secondary, p.is_light)).clicked() {
                        should_close = true;
                    }
                });
            });

            ui.add_space(8.0_f32);

            egui::ScrollArea::vertical()
                .id_salt("policy_group_modal_scroll")
                .max_height((modal_h - 114.0_f32).max(260.0_f32))
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 7.5_f32;

                    let gf = &mut st.group_form;
                    ui.horizontal(|ui| {
                        ui.add_sized(
                            [82.0_f32, 24.0_f32],
                            egui::Label::new(RichText::new("策略组名称").size(12.0_f32).color(p.text_secondary)),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut gf.name)
                                .hint_text("例如：AI 专线 / 自动优选 / 流媒体")
                                .desired_width(205.0_f32),
                        );
                        ui.add_space(6.0_f32);
                        ui.label(RichText::new("类型").size(12.0_f32).color(p.text_secondary));
                        let cur_type_lbl = POLICY_GROUP_TYPES
                            .iter()
                            .find(|&&(k, _)| k == gf.group_type)
                            .map(|&(_, lbl)| lbl)
                            .unwrap_or("手动选择 (select)");
                        egui::ComboBox::from_id_salt("pg_modal_kind_cb")
                            .selected_text(cur_type_lbl)
                            .width(172.0_f32)
                            .show_ui(ui, |ui| {
                                for &(k, lbl) in POLICY_GROUP_TYPES {
                                    ui.selectable_value(&mut gf.group_type, k.to_string(), lbl);
                                }
                            });
                    });

                    ui.horizontal(|ui| {
                        ui.add_sized(
                            [82.0_f32, 22.0_f32],
                            egui::Label::new(RichText::new("快捷包含").size(12.0_f32).color(p.text_secondary)),
                        );
                        ui.checkbox(&mut gf.include_all_proxies, "自动包含全部出站节点 (include-all-proxies)");
                    });

                    // Two-column Policy Member Manager (`候选池` <-> `已选策略成员顺序`)
                    let self_orig = gf.editing_original_name.clone();
                    let self_cur = gf.name.trim().to_string();
                    let fq = gf.candidate_filter.trim().to_ascii_lowercase();

                    let mut candidate_items: Vec<(String, &'static str)> = Vec::with_capacity(cache.groups.len() + cache.proxies.len() + 2);
                    for builtin in ["DIRECT", "REJECT"] {
                        if !gf.members.iter().any(|m| m == builtin)
                            && (fq.is_empty() || builtin.to_ascii_lowercase().contains(&fq))
                        {
                            candidate_items.push((builtin.to_string(), "内置"));
                        }
                    }
                    for grp in &cache.groups {
                        if Some(grp.name.as_str()) == self_orig.as_deref() || grp.name == self_cur {
                            continue;
                        }
                        if !gf.members.iter().any(|m| m == &grp.name)
                            && (fq.is_empty() || grp.name.to_ascii_lowercase().contains(&fq))
                        {
                            candidate_items.push((grp.name.clone(), "策略组"));
                        }
                    }
                    for n in &cache.proxies {
                        if !gf.members.iter().any(|m| m == &n.name)
                            && (fq.is_empty()
                                || n.name.to_ascii_lowercase().contains(&fq)
                                || n.proto_badge.to_ascii_lowercase().contains(&fq))
                        {
                            candidate_items.push((n.name.clone(), n.proto_badge));
                        }
                    }

                    let mut to_add: Option<String> = None;
                    let mut add_all_nodes = false;
                    let mut clear_members = false;
                    let mut move_up_idx: Option<usize> = None;
                    let mut move_down_idx: Option<usize> = None;
                    let mut remove_idx: Option<usize> = None;

                    ui.columns(2, |cols| {
                        // Left Column: Available Policies & Nodes
                        egui::Frame::none()
                            .fill(p.elevated.gamma_multiply(0.55_f32))
                            .stroke(Stroke::new(1.0_f32, p.border))
                            .rounding(Rounding::same(8.0_f32))
                            .inner_margin(Margin::symmetric(8.5_f32, 7.0_f32))
                            .show(&mut cols[0], |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!("可选节点/策略 ({})", candidate_items.len()))
                                            .size(11.5_f32)
                                            .strong()
                                            .color(p.text_primary),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if ui
                                            .small_button(RichText::new("+ 全部节点").size(10.5_f32).color(p.accent_text))
                                            .clicked()
                                        {
                                            add_all_nodes = true;
                                        }
                                    });
                                });
                                ui.add_space(4.0_f32);
                                ui.add(
                                    egui::TextEdit::singleline(&mut gf.candidate_filter)
                                        .hint_text("筛选候选节点或策略组...")
                                        .desired_width(ui.available_width()),
                                );
                                ui.add_space(4.0_f32);
                                egui::ScrollArea::vertical()
                                    .id_salt("pg_candidates_scroll")
                                    .max_height(148.0_f32)
                                    .show(ui, |ui| {
                                        if candidate_items.is_empty() {
                                            ui.label(
                                                RichText::new("无更多可添加项")
                                                    .size(11.0_f32)
                                                    .color(p.text_muted),
                                            );
                                        }
                                        for (cand_name, tag) in &candidate_items {
                                            ui.horizontal(|ui| {
                                                if ui
                                                    .small_button(RichText::new("+").strong().color(p.accent_text))
                                                    .on_hover_text("添加到右侧策略成员列表")
                                                    .clicked()
                                                {
                                                    to_add = Some(cand_name.clone());
                                                }
                                                ui.label(
                                                    RichText::new(format!("[{tag}]"))
                                                        .size(9.8_f32)
                                                        .monospace()
                                                        .color(p.text_muted),
                                                );
                                                let lbl_resp = ui.add(
                                                    egui::Label::new(
                                                        RichText::new(cand_name)
                                                            .size(11.3_f32)
                                                            .color(p.text_primary),
                                                    )
                                                    .truncate()
                                                    .sense(Sense::click()),
                                                );
                                                if lbl_resp.clicked() {
                                                    to_add = Some(cand_name.clone());
                                                }
                                            });
                                        }
                                    });
                            });

                        // Right Column: Ordered Selected Members with Up / Down / Remove
                        egui::Frame::none()
                            .fill(p.elevated.gamma_multiply(0.55_f32))
                            .stroke(Stroke::new(1.0_f32, p.border))
                            .rounding(Rounding::same(8.0_f32))
                            .inner_margin(Margin::symmetric(8.5_f32, 7.0_f32))
                            .show(&mut cols[1], |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!("已选策略成员 ({})", gf.members.len()))
                                            .size(11.5_f32)
                                            .strong()
                                            .color(p.accent_text),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if ui
                                            .small_button(RichText::new("清空").size(10.5_f32).color(p.text_secondary))
                                            .clicked()
                                        {
                                            clear_members = true;
                                        }
                                    });
                                });
                                ui.add_space(4.0_f32);
                                ui.label(
                                    RichText::new("点击 ↑ / ↓ 调整优先级顺序，点击 × 移除成员")
                                        .size(10.3_f32)
                                        .color(p.text_muted),
                                );
                                ui.add_space(4.0_f32);
                                let total_m = gf.members.len();
                                egui::ScrollArea::vertical()
                                    .id_salt("pg_selected_members_scroll")
                                    .max_height(154.0_f32)
                                    .show(ui, |ui| {
                                        for (idx, m_name) in gf.members.iter().enumerate() {
                                            ui.horizontal(|ui| {
                                                ui.label(
                                                    RichText::new(format!("{:>2}.", idx + 1))
                                                        .size(10.2_f32)
                                                        .monospace()
                                                        .color(p.text_muted),
                                                );
                                                let name_max_w = (ui.available_width() - 78.0_f32).max(60.0_f32);
                                                ui.allocate_ui_with_layout(
                                                    Vec2::new(name_max_w, 18.0_f32),
                                                    Layout::left_to_right(Align::Center),
                                                    |ui| {
                                                        ui.add(
                                                            egui::Label::new(
                                                                RichText::new(m_name)
                                                                    .size(11.3_f32)
                                                                    .strong()
                                                                    .color(p.text_primary),
                                                            )
                                                            .truncate(),
                                                        )
                                                        .on_hover_text(m_name);
                                                    },
                                                );
                                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                                    ui.spacing_mut().item_spacing.x = 3.0_f32;
                                                    if ui
                                                        .small_button(RichText::new("×").color(p.danger))
                                                        .on_hover_text("移除该成员")
                                                        .clicked()
                                                    {
                                                        remove_idx = Some(idx);
                                                    }
                                                    if ui
                                                        .add_enabled(idx + 1 < total_m, egui::Button::new(RichText::new("↓").size(10.5_f32)).small())
                                                        .on_hover_text("下移")
                                                        .clicked()
                                                    {
                                                        move_down_idx = Some(idx);
                                                    }
                                                    if ui
                                                        .add_enabled(idx > 0, egui::Button::new(RichText::new("↑").size(10.5_f32)).small())
                                                        .on_hover_text("上移")
                                                        .clicked()
                                                    {
                                                        move_up_idx = Some(idx);
                                                    }
                                                });
                                            });
                                        }
                                    });
                            });
                    });

                    if let Some(m) = to_add {
                        if !gf.members.iter().any(|x| x == &m) {
                            gf.members.push(m);
                        }
                    }
                    if add_all_nodes {
                        for n in &cache.proxies {
                            if !gf.members.iter().any(|x| x == &n.name) {
                                gf.members.push(n.name.clone());
                            }
                        }
                    }
                    if clear_members {
                        gf.members.clear();
                    }
                    if let Some(i) = move_up_idx {
                        if i > 0 && i < gf.members.len() {
                            gf.members.swap(i, i - 1);
                        }
                    }
                    if let Some(i) = move_down_idx {
                        if i + 1 < gf.members.len() {
                            gf.members.swap(i, i + 1);
                        }
                    }
                    if let Some(i) = remove_idx {
                        if i < gf.members.len() {
                            gf.members.remove(i);
                        }
                    }

                    // Health-check & Extra Group Options
                    if gf.group_type != "select" {
                        ui.horizontal(|ui| {
                            ui.add_sized(
                                [82.0_f32, 22.0_f32],
                                egui::Label::new(RichText::new("测速 URL").size(11.6_f32).color(p.text_secondary)),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut gf.test_url)
                                    .hint_text("http://www.gstatic.com/generate_204")
                                    .desired_width(240.0_f32),
                            );
                            ui.label(RichText::new("间隔(s):").size(11.2_f32).color(p.text_secondary));
                            ui.add(egui::TextEdit::singleline(&mut gf.interval_secs).desired_width(48.0_f32));
                            ui.label(RichText::new("容差(ms):").size(11.2_f32).color(p.text_secondary));
                            ui.add(egui::TextEdit::singleline(&mut gf.tolerance_ms).desired_width(44.0_f32));
                        });
                    }

                    ui.horizontal(|ui| {
                        ui.add_sized(
                            [82.0_f32, 22.0_f32],
                            egui::Label::new(RichText::new("策略组选项").size(11.6_f32).color(p.text_secondary)),
                        );
                        ui.add(
                            egui::TextEdit::multiline(&mut gf.extra_options_text)
                                .hint_text("可选，每行一条 key=value（如 hidden=false、policy-regex-filter=HK|SG）")
                                .desired_rows(2)
                                .desired_width((ui.available_width() - 6.0_f32).max(260.0_f32)),
                        );
                    });
                });

            ui.add_space(8.0_f32);
            ui.horizontal(|ui| {
                if is_edit && cache.groups.len() > 1 {
                    if ui.add(soft_button("删除策略组", p.danger, p.is_light)).clicked() {
                        should_delete_grp = true;
                    }
                }
                if let Some(ref err) = st.group_modal_err {
                    ui.label(RichText::new(err).size(11.4_f32).color(p.danger));
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add(primary_button(if is_edit { "保存修改" } else { "添加并应用" }, p))
                        .clicked()
                    {
                        should_save = true;
                    }
                    if ui.add(soft_button("取消", p.text_secondary, p.is_light)).clicked() {
                        should_close = true;
                    }
                });
            });
        });

    if should_delete_grp {
        if let Some(orig) = st.group_form.editing_original_name.clone() {
            *ev = ProxiesEvent::DeleteGroup(orig);
        }
        st.show_group_modal = false;
        st.group_modal_err = None;
    } else if should_close {
        st.show_group_modal = false;
        st.group_modal_err = None;
    } else if should_save {
        match st.group_form.to_group_spec() {
            Ok(spec) => {
                *ev = ProxiesEvent::SaveGroupModal {
                    original_name: st.group_form.editing_original_name.clone(),
                    spec,
                };
            }
            Err(e) => {
                st.group_modal_err = Some(e);
            }
        }
    }
}

pub fn render_proxies_page(
    ui: &mut egui::Ui,
    p: &Palette,
    cache: &UiRuntimeCache,
    st: &mut ProxiesPageState,
    testing_latency: bool,
) -> ProxiesEvent {
    let mut ev = ProxiesEvent::None;
    let is_global = cache.outbound_mode == "global";

    if !cache.groups.is_empty() && !cache.groups.iter().any(|g| g.name == st.active_group) {
        st.active_group = cache.groups[0].name.clone();
    }

    let header_sub = if is_global {
        format!("共 {} 个节点 · 右键卡片可编辑或删除节点", cache.proxies.len())
    } else {
        format!(
            "共 {} 个节点 · {} 个策略组 · 右键节点或策略组可编辑 / 复制 / 删除",
            cache.proxies.len(),
            cache.groups.len()
        )
    };
    page_header(
        ui,
        if is_global { "节点矩阵 · 全局模式" } else { "节点矩阵" },
        &header_sub,
        p,
        |ui| {
            let probe_lbl = if testing_latency { "测试中..." } else { "延迟测试" };
            if ui.add_enabled(!testing_latency, primary_button(probe_lbl, p)).clicked() {
                ev = ProxiesEvent::TriggerLatencyProbe;
            }
            if ui.add(soft_button("分享链接导入", p.upload, p.is_light)).clicked() {
                st.share_modal_err = None;
                st.show_share_modal = true;
            }
            if !is_global && ui.add(soft_button("+ 新增策略组", p.accent, p.is_light)).clicked() {
                ev = ProxiesEvent::OpenNewGroupModal;
            }
            if ui.add(soft_button("+ 新建节点", p.accent, p.is_light)).clicked() {
                st.form = NodeConfigForm::default();
                st.relay_search_query.clear();
                st.modal_err = None;
                st.show_node_modal = true;
            }
        },
    );

    ui.add_space(10.0_f32);

    SurfaceCard::compact(p, false).show(ui, |ui| {
        let bar_w = ui.available_width();
        let render_filter_controls = |ui: &mut egui::Ui, st: &mut ProxiesPageState| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(6.0_f32, 6.0_f32);
                ui.label(RichText::new("隐藏 IPv6").size(11.3_f32).color(p.text_secondary));
                let mut hide_v6 = st.hide_ipv6_nodes;
                if pill_switch(ui, "sw_hide_v6_nodes", &mut hide_v6, p) {
                    st.hide_ipv6_nodes = hide_v6;
                }

                ui.add_space(4.0_f32);
                ui.label(RichText::new("仅看风险").size(11.3_f32).color(p.text_secondary));
                let mut only_warn = st.only_security_warnings;
                if pill_switch(ui, "sw_only_sec_warn", &mut only_warn, p) {
                    st.only_security_warnings = only_warn;
                }

                ui.add_space(4.0_f32);
                let cur_sort = if is_global { st.global_sort_mode } else { st.rule_sort_mode };
                let sort_btn = egui::Button::new(
                    RichText::new(format!("排序: {}", cur_sort.label()))
                        .size(11.2_f32)
                        .strong()
                        .color(p.accent_text),
                )
                .fill(p.elevated)
                .stroke(Stroke::new(1.0_f32, p.border_strong))
                .rounding(Rounding::same(6.0_f32));
                if ui.add(sort_btn).clicked() {
                    if is_global {
                        st.global_sort_mode = st.global_sort_mode.next();
                    } else {
                        st.rule_sort_mode = st.rule_sort_mode.next();
                    }
                }

                let search_w = (ui.available_width() - 4.0_f32).clamp(135.0_f32, 220.0_f32);
                ui.add(
                    egui::TextEdit::singleline(&mut st.search_query)
                        .hint_text("搜索节点 / 协议 / 端口...")
                        .desired_width(search_w),
                );
            });
        };

        if is_global {
            if bar_w >= 630.0_f32 {
                // Single-row right-first layout: filter controls placed on right FIRST,
                // active node pill gets exact remaining width on left with clean truncation!
                ui.horizontal(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut st.search_query)
                                .hint_text("搜索节点 / 协议 / 端口...")
                                .desired_width(162.0_f32),
                        );
                        ui.add_space(3.0_f32);
                        let sort_btn = egui::Button::new(
                            RichText::new(format!("排序: {}", st.global_sort_mode.label()))
                                .size(11.2_f32)
                                .strong()
                                .color(p.accent_text),
                        )
                        .fill(p.elevated)
                        .stroke(Stroke::new(1.0_f32, p.border_strong))
                        .rounding(Rounding::same(6.0_f32));
                        if ui.add(sort_btn).clicked() {
                            st.global_sort_mode = st.global_sort_mode.next();
                        }
                        ui.add_space(3.0_f32);
                        let mut only_warn = st.only_security_warnings;
                        if pill_switch(ui, "sw_only_sec_warn", &mut only_warn, p) {
                            st.only_security_warnings = only_warn;
                        }
                        ui.label(RichText::new("仅看风险").size(11.3_f32).color(p.text_secondary));
                        ui.add_space(3.0_f32);
                        let mut hide_v6 = st.hide_ipv6_nodes;
                        if pill_switch(ui, "sw_hide_v6_nodes", &mut hide_v6, p) {
                            st.hide_ipv6_nodes = hide_v6;
                        }
                        ui.label(RichText::new("隐藏 IPv6").size(11.3_f32).color(p.text_secondary));

                        let rem_left = (ui.available_width() - 8.0_f32).max(110.0_f32);
                        ui.allocate_ui_with_layout(
                            Vec2::new(rem_left, 26.0_f32),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                ui.set_max_width(rem_left);
                                egui::Frame::none()
                                    .fill(p.upload.gamma_multiply(0.16_f32))
                                    .rounding(Rounding::same(6.5_f32))
                                    .inner_margin(Margin::symmetric(10.0_f32, 4.0_f32))
                                    .show(ui, |ui| {
                                        ui.set_max_width((rem_left - 20.0_f32).max(80.0_f32));
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(format!("当前生效: {}", cache.global_outbound))
                                                    .size(12.0_f32)
                                                    .strong()
                                                    .color(p.upload),
                                            )
                                            .truncate(),
                                        )
                                        .on_hover_text(&cache.global_outbound);
                                    });
                            },
                        );
                    });
                });
            } else {
                egui::Frame::none()
                    .fill(p.upload.gamma_multiply(0.16_f32))
                    .rounding(Rounding::same(6.5_f32))
                    .inner_margin(Margin::symmetric(10.0_f32, 4.0_f32))
                    .show(ui, |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("当前生效: {}", cache.global_outbound))
                                    .size(12.0_f32)
                                    .strong()
                                    .color(p.upload),
                            )
                            .truncate(),
                        );
                    });
                ui.add_space(6.0_f32);
                render_filter_controls(ui, st);
            }
        } else {
            // Rule mode: Row 1 dedicated to wrapping policy-group pills + inline group edit/add controls!
            if !cache.groups.is_empty() {
                let can_delete_grp = cache.groups.len() > 1;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(6.0_f32, 6.0_f32);
                    for grp in &cache.groups {
                        let active = st.active_group == grp.name;
                        let pill_text = if let Some(tag) = short_group_type_tag(&grp.group_type) {
                            format!("{} · {} ({})", grp.name, tag, grp.members.len())
                        } else {
                            format!("{} ({})", grp.name, grp.members.len())
                        };
                        let btn = egui::Button::new(
                            RichText::new(pill_text)
                                .size(12.0_f32)
                                .strong()
                                .color(if active { p.accent_fg } else { p.text_primary }),
                        )
                        .fill(if active { p.accent } else { p.elevated })
                        .stroke(Stroke::new(1.0_f32, if active { p.accent } else { p.border }))
                        .rounding(Rounding::same(p.inner_rounding));
                        let resp = ui.add(btn).on_hover_text(format!(
                            "策略组: {} ({}) · 当前生效: {}\n双击或右键可编辑、复制或删除策略组",
                            grp.name, grp.group_type, grp.selected
                        ));
                        if resp.double_clicked() {
                            st.active_group = grp.name.clone();
                            ev = ProxiesEvent::OpenEditGroupModal(grp.name.clone());
                        } else if resp.clicked() {
                            st.active_group = grp.name.clone();
                        }
                        resp.context_menu(|ui| {
                            ui.label(
                                RichText::new(format!("{} ({})", grp.name, grp.group_type))
                                    .size(11.5_f32)
                                    .strong()
                                    .color(p.accent),
                            );
                            if ui.button("编辑策略组成员与选项...").clicked() {
                                st.active_group = grp.name.clone();
                                ev = ProxiesEvent::OpenEditGroupModal(grp.name.clone());
                                ui.close_menu();
                            }
                            if ui.button("复制策略组...").clicked() {
                                ev = ProxiesEvent::DuplicateGroupModal(grp.name.clone());
                                ui.close_menu();
                            }
                            if can_delete_grp {
                                ui.separator();
                                if ui.button(RichText::new("删除策略组").color(p.danger)).clicked() {
                                    ev = ProxiesEvent::DeleteGroup(grp.name.clone());
                                    ui.close_menu();
                                }
                            }
                        });
                    }

                    // Direct visible Rule-mode Policy Group edit / add buttons right on the group bar
                    if ui
                        .add(soft_button("编辑当前组", p.accent_text, p.is_light))
                        .on_hover_text("编辑当前选中策略组的名称、类型、成员顺序与测速参数")
                        .clicked()
                    {
                        ev = ProxiesEvent::OpenEditGroupModal(st.active_group.clone());
                    }
                    if can_delete_grp
                        && ui
                            .add(soft_button("删除当前组", p.danger, p.is_light))
                            .on_hover_text("删除当前选中策略组并自动同步上级组与分流规则")
                            .clicked()
                    {
                        ev = ProxiesEvent::DeleteGroup(st.active_group.clone());
                    }
                });
                ui.add_space(6.0_f32);
                let (sep_rect, _) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0_f32), Sense::hover());
                ui.painter().line_segment(
                    [sep_rect.left_center(), sep_rect.right_center()],
                    Stroke::new(1.0_f32, p.border.gamma_multiply(0.55_f32)),
                );
                ui.add_space(6.0_f32);
            }
            render_filter_controls(ui, st);
        }
    });

    ui.add_space(10.0_f32);

    let q = st.search_query.trim().to_ascii_lowercase();
    let active_grp_obj = cache.groups.iter().find(|g| g.name == st.active_group);

    #[derive(Clone)]
    struct CardDisplay {
        name: String,
        pair_key: String,
        badge: &'static str,
        subtitle: String,
        latency_ms: Option<u32>,
        is_demo: bool,
        is_ipv6: bool,
        is_selected: bool,
        is_real_proxy: bool,
        sec_tier: Option<NodeSecurityTier>,
        underlying_proxy: Option<String>,
    }

    let mut cards: Vec<CardDisplay> = Vec::new();
    if is_global || active_grp_obj.is_none() {
        for n in &cache.proxies {
            if st.hide_ipv6_nodes && n.is_ipv6 {
                continue;
            }
            if st.only_security_warnings
                && !matches!(
                    n.security_tier,
                    NodeSecurityTier::SkipCertVerify | NodeSecurityTier::WeakOrUnverified
                )
            {
                continue;
            }
            let relay_matches = n
                .underlying_proxy
                .as_deref()
                .map(|r| r.to_ascii_lowercase().contains(&q) || "前置代理转发".contains(&q))
                .unwrap_or(false);
            if !q.is_empty()
                && !n.name.to_ascii_lowercase().contains(&q)
                && !n.proto_badge.to_ascii_lowercase().contains(&q)
                && !n.server.to_ascii_lowercase().contains(&q)
                && !n.port.to_string().contains(&q)
                && !relay_matches
            {
                continue;
            }
            cards.push(CardDisplay {
                name: n.name.clone(),
                pair_key: n.pair_key.clone(),
                badge: n.proto_badge,
                subtitle: format!("{}:{}", n.server, n.port),
                latency_ms: n.latency_ms,
                is_demo: n.is_demo,
                is_ipv6: n.is_ipv6,
                is_selected: cache.global_outbound == n.name,
                is_real_proxy: true,
                sec_tier: Some(n.security_tier),
                underlying_proxy: n.underlying_proxy.clone(),
            });
        }
    } else if let Some(grp) = active_grp_obj {
        for m in &grp.members {
            let node_opt = cache.proxies.iter().find(|n| &n.name == m);
            let is_v6 = node_opt
                .map(|n| n.is_ipv6)
                .unwrap_or_else(|| m.to_ascii_uppercase().contains("IPV6"));
            if st.hide_ipv6_nodes && is_v6 {
                continue;
            }
            if st.only_security_warnings {
                let is_risky = node_opt
                    .map(|n| {
                        matches!(
                            n.security_tier,
                            NodeSecurityTier::SkipCertVerify | NodeSecurityTier::WeakOrUnverified
                        )
                    })
                    .unwrap_or(false);
                if !is_risky {
                    continue;
                }
            }
            let (badge, subtitle, lat, is_demo, pair_key, is_real, sec_tier, underlying_proxy) =
                if let Some(n) = node_opt {
                    (
                        n.proto_badge,
                        format!("{}:{}", n.server, n.port),
                        n.latency_ms,
                        n.is_demo,
                        n.pair_key.clone(),
                        true,
                        Some(n.security_tier),
                        n.underlying_proxy.clone(),
                    )
                } else if m == "DIRECT" {
                    (
                        "DIRECT",
                        "本地物理网卡直连".to_string(),
                        Some(1),
                        false,
                        "000_DIRECT".to_string(),
                        false,
                        None,
                        None,
                    )
                } else if m == "REJECT" {
                    (
                        "REJECT",
                        "阻断拒绝该类流量连接".to_string(),
                        None,
                        false,
                        "000_REJECT".to_string(),
                        false,
                        None,
                        None,
                    )
                } else {
                    (
                        short_protocol_badge("group"),
                        "子策略组自动选路".to_string(),
                        None,
                        false,
                        format!("001_{m}"),
                        false,
                        None,
                        None,
                    )
                };
            let relay_matches = underlying_proxy
                .as_deref()
                .map(|r| r.to_ascii_lowercase().contains(&q) || "前置代理转发".contains(&q))
                .unwrap_or(false);
            if !q.is_empty()
                && !m.to_ascii_lowercase().contains(&q)
                && !badge.to_ascii_lowercase().contains(&q)
                && !subtitle.to_ascii_lowercase().contains(&q)
                && !relay_matches
            {
                continue;
            }
            cards.push(CardDisplay {
                name: m.clone(),
                pair_key,
                badge,
                subtitle,
                latency_ms: lat,
                is_demo,
                is_ipv6: is_v6,
                is_selected: grp.selected == *m,
                is_real_proxy: is_real,
                sec_tier,
                underlying_proxy,
            });
        }
    }

    let active_sort_mode = if is_global {
        st.global_sort_mode
    } else {
        st.rule_sort_mode
    };
    match active_sort_mode {
        NodeSortMode::DualStackPair => {
            cards.sort_by(|a, b| {
                a.pair_key
                    .cmp(&b.pair_key)
                    .then_with(|| a.is_ipv6.cmp(&b.is_ipv6))
                    .then_with(|| a.name.cmp(&b.name))
            });
        }
        NodeSortMode::LowestLatency => {
            let lat_rank = |lat: Option<u32>| -> u32 {
                match lat {
                    Some(ms) if ms < hajimi_core::LATENCY_TIMEOUT_MS => ms,
                    None => hajimi_core::LATENCY_TIMEOUT_MS - 1,
                    Some(_) => hajimi_core::LATENCY_TIMEOUT_MS,
                }
            };
            cards.sort_by(|a, b| {
                lat_rank(a.latency_ms)
                    .cmp(&lat_rank(b.latency_ms))
                    .then_with(|| a.is_ipv6.cmp(&b.is_ipv6))
                    .then_with(|| a.name.cmp(&b.name))
            });
        }
        NodeSortMode::ProtocolCluster => {
            cards.sort_by(|a, b| {
                a.badge
                    .cmp(b.badge)
                    .then_with(|| a.is_ipv6.cmp(&b.is_ipv6))
                    .then_with(|| a.name.cmp(&b.name))
            });
        }
        NodeSortMode::OriginalOrder => {}
    }

    let mut filter_proto_to_set: Option<String> = None;

    egui::ScrollArea::vertical()
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.set_max_width((ui.available_width() - 10.0_f32).max(520.0_f32));
            let cols_n = if ui.available_width() >= 760.0 {
                4usize
            } else if ui.available_width() >= 520.0 {
                3usize
            } else {
                2usize
            };

            for (row_idx, chunk) in cards.chunks(cols_n).enumerate() {
                if row_idx > 0 {
                    ui.add_space(7.5_f32);
                }
                ui.columns(cols_n, |cols| {
                    for (c_i, item) in chunk.iter().enumerate() {
                        let idx = row_idx * cols_n + c_i;
                        let col_ui = &mut cols[c_i];
                        let stroke_col = if item.is_selected {
                            if is_global { p.upload } else { p.accent }
                        } else {
                            p.border
                        };
                        let bg_col = if item.is_selected { p.elevated } else { p.panel };

                        let inner_resp = egui::Frame::none()
                            .fill(bg_col)
                            .rounding(Rounding::same(p.inner_rounding))
                            .stroke(Stroke::new(
                                if item.is_selected { 1.5_f32 } else { 1.0_f32 },
                                stroke_col,
                            ))
                            .inner_margin(Margin::symmetric(9.5_f32, 7.5_f32))
                            .show(col_ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 3.5_f32;
                                    let name_w = (ui.available_width() - 62.0_f32).max(48.0_f32);
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(name_w, 16.0_f32),
                                        Layout::left_to_right(Align::Center),
                                        |ui| {
                                            ui.spacing_mut().item_spacing.x = 3.5_f32;
                                            if item.is_selected {
                                                let dot = ui
                                                    .allocate_exact_size(Vec2::splat(6.5_f32), Sense::hover())
                                                    .0;
                                                ui.painter().circle_filled(
                                                    dot.center(),
                                                    3.0_f32,
                                                    if is_global { p.upload } else { p.accent },
                                                );
                                            }
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(&item.name)
                                                        .size(11.4_f32)
                                                        .strong()
                                                        .color(p.text_primary),
                                                )
                                                .truncate(),
                                            );
                                        },
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        latency_badge_compact(ui, item.latency_ms, item.is_demo, p);
                                        signal_bars_compact(ui, item.latency_ms, item.is_demo, p);
                                    });
                                });

                                ui.add_space(4.0_f32);

                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 3.5_f32;
                                    protocol_badge_compact(ui, item.badge, p);
                                    if let Some(tier) = item.sec_tier {
                                        security_badge_compact(ui, tier, p);
                                    }
                                    if let Some(ref relay_name) = item.underlying_proxy {
                                        egui::Frame::none()
                                            .fill(p.upload.gamma_multiply(0.18_f32))
                                            .rounding(Rounding::same(3.5_f32))
                                            .inner_margin(Margin::symmetric(4.0_f32, 1.0_f32))
                                            .show(ui, |ui| {
                                                ui.label(
                                                    RichText::new("⛓前置")
                                                        .size(8.6_f32)
                                                        .strong()
                                                        .color(p.upload),
                                                );
                                            });
                                        let _ = relay_name;
                                    }
                                    let stack_lbl = if item.is_ipv6 { "v6" } else { "v4" };
                                    let stack_col = if item.is_ipv6 { p.upload } else { p.text_muted };
                                    ui.label(
                                        RichText::new(stack_lbl)
                                            .size(9.0_f32)
                                            .monospace()
                                            .strong()
                                            .color(stack_col),
                                    );
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&item.subtitle)
                                                .size(9.5_f32)
                                                .monospace()
                                                .color(p.text_secondary),
                                        )
                                        .truncate(),
                                    );
                                });
                            });

                        let card_rect = inner_resp.response.rect;
                        if item.is_selected {
                            let bar = Rect::from_min_size(
                                Pos2::new(card_rect.left() + 1.0_f32, card_rect.top() + 6.5_f32),
                                Vec2::new(2.8_f32, (card_rect.height() - 13.0_f32).max(8.0_f32)),
                            );
                            col_ui.painter().rect_filled(
                                bar,
                                Rounding::same(1.5_f32),
                                if is_global { p.upload } else { p.accent },
                            );
                        }

                        let click_r = col_ui.interact(
                            card_rect,
                            col_ui.make_persistent_id(("node_card_clk", idx)),
                            Sense::click(),
                        );
                        let click_r = if let Some(ref relay_name) = item.underlying_proxy {
                            click_r.on_hover_text(format!(
                                "链式代理转发：本机 -> [{}] -> [{}]",
                                relay_name, item.name
                            ))
                        } else {
                            click_r
                        };

                        if click_r.hovered() {
                            col_ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                            col_ui.painter().rect_stroke(
                                card_rect,
                                Rounding::same(p.inner_rounding),
                                Stroke::new(1.0_f32, p.accent.gamma_multiply(0.42_f32)),
                            );
                        }
                        if click_r.clicked() {
                            if is_global {
                                ev = ProxiesEvent::SelectGlobalNode(item.name.clone());
                            } else {
                                ev = ProxiesEvent::SelectGroupMember {
                                    group: st.active_group.clone(),
                                    member: item.name.clone(),
                                };
                            }
                        }

                        let is_sub_group = !item.is_real_proxy
                            && item.name != "DIRECT"
                            && item.name != "REJECT"
                            && cache.groups.iter().any(|g| g.name == item.name);
                        let can_remove_from_active_grp = !is_global
                            && active_grp_obj.map(|g| g.members.len() > 1).unwrap_or(false);

                        click_r.context_menu(|ui| {
                            ui.label(RichText::new(&item.name).size(11.5_f32).strong().color(p.accent));
                            if item.is_real_proxy {
                                if ui.button("设为全局出站节点").clicked() {
                                    ev = ProxiesEvent::SelectGlobalNode(item.name.clone());
                                    ui.close_menu();
                                }
                                if ui.button("编辑节点配置...").clicked() {
                                    ev = ProxiesEvent::OpenEditNodeModal(item.name.clone());
                                    ui.close_menu();
                                }
                            } else if is_sub_group {
                                if ui.button("切换到该子策略组视图").clicked() {
                                    st.active_group = item.name.clone();
                                    ui.close_menu();
                                }
                                if ui.button("编辑该子策略组...").clicked() {
                                    ev = ProxiesEvent::OpenEditGroupModal(item.name.clone());
                                    ui.close_menu();
                                }
                            }
                            if can_remove_from_active_grp {
                                if ui
                                    .button(format!("从当前策略组 [{}] 移除", st.active_group))
                                    .clicked()
                                {
                                    ev = ProxiesEvent::RemoveMemberFromGroup {
                                        group: st.active_group.clone(),
                                        member: item.name.clone(),
                                    };
                                    ui.close_menu();
                                }
                            }
                            if item.is_real_proxy {
                                if ui.button("复制服务器端点 (host:port)").clicked() {
                                    ui.ctx().copy_text(item.subtitle.clone());
                                    ev = ProxiesEvent::CopyEndpoint(item.subtitle.clone());
                                    ui.close_menu();
                                }
                                if ui.button(format!("仅筛选 {} 协议节点", item.badge)).clicked() {
                                    filter_proto_to_set = Some(item.badge.to_string());
                                    ui.close_menu();
                                }
                                ui.separator();
                                if ui.button(RichText::new("删除该节点").color(p.danger)).clicked() {
                                    ev = ProxiesEvent::DeleteNode(item.name.clone());
                                    ui.close_menu();
                                }
                            }
                        });
                    }
                });
            }
        });

    if let Some(pb) = filter_proto_to_set {
        st.search_query = pb;
    }

    let ctx = ui.ctx().clone();
    render_node_config_modal(&ctx, p, cache, st, &mut ev);
    render_policy_group_modal(&ctx, p, cache, st, &mut ev);
    render_share_link_modal(&ctx, p, st, &mut ev);

    ev
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_per_protocol_snippet_isolation() {
        // 1. QVeil generates pure qveil:// URI without unrelated fields
        let mut qv = NodeConfigForm::default();
        qv.apply_protocol_defaults("qveil");
        qv.name = "QVeil-Test".into();
        // P0-6: documentation-only address (RFC 5737) + fake key of identical length/charset.
        qv.server = "192.0.2.20".into();
        qv.port = "31403".into();
        qv.qveil_pubkey = "FAKEkeyFAKEkeyFAKEkeyFAKEkeyFAKEkeyFAKEkeyA".into();
        qv.qveil_sid = "0123456789abcdef".into();
        qv.sni = "www.microsoft.com".into();
        let s = qv.to_config_snippet().unwrap();
        assert!(s.starts_with("qveil://FAKEkeyFAKEkeyFAKEkeyFAKEkeyFAKEkeyFAKEkeyA@192.0.2.20:31403?"));
        assert!(s.contains("sid=0123456789abcdef"));
        assert!(s.contains("#QVeil-Test"));

        // 2. Mieru generates ONLY Mieru fields
        let mut mr = NodeConfigForm::default();
        mr.apply_protocol_defaults("mieru");
        mr.name = "Mieru-Test".into();
        mr.server = "127.0.0.1".into();
        mr.username = "hajimi".into();
        mr.password = "pass123".into();
        let ms = mr.to_config_snippet().unwrap();
        assert!(ms.contains("type: mieru"));
        assert!(ms.contains("multiplexing:"));
        assert!(!ms.contains("reality-opts:"));
        assert!(!ms.contains("table-type:"));

        // 3. Sudoku generates ONLY Sudoku fields
        let mut sd = NodeConfigForm::default();
        sd.apply_protocol_defaults("sudoku");
        sd.name = "Sudoku-Test".into();
        sd.server = "127.0.0.1".into();
        sd.sudoku_key = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20".into();
        let ss = sd.to_config_snippet().unwrap();
        assert!(ss.contains("type: sudoku"));
        assert!(ss.contains("table-type:"));
        assert!(!ms.contains("sudoku"));

        // 4. Snell v6 & v4 snippet roundtrip
        let mut sn6 = NodeConfigForm::default();
        sn6.apply_protocol_defaults("snell");
        sn6.name = "Snell-v6-Node".into();
        sn6.server = "1.2.3.4".into();
        sn6.port = "20006".into();
        sn6.password = "SnellV6SecretPSK2026".into();
        sn6.snell_version = "6".into();
        sn6.snell_v6_mode = "unshaped".into();
        sn6.snell_udp_port = "20007".into();
        let sn6_yaml = sn6.to_config_snippet().unwrap();
        assert!(sn6_yaml.contains("version: 6"));
        assert!(sn6_yaml.contains("mode: \"unshaped\""));
        assert!(sn6_yaml.contains("udp-port: 20007"));
    }

    #[test]
    fn test_policy_group_form_crud_and_engine_sync_roundtrip() {
        let eng = hajimi_core::RuntimeEngine::new();
        eng.import_any_local_profile(
            r#"
[Proxy]
Node-HK = ss, 1.2.3.4, 8388, encrypt-method=aes-128-gcm, password=pass
Node-SG = snell, 1.2.3.5, 20003, psk=ExampleSnellPskPlaceholder00, version=4, reuse=true
[Proxy Group]
Proxy = select, Auto-Fast, Node-HK, Node-SG, DIRECT
Auto-Fast = url-test, Node-HK, Node-SG, url=http://www.gstatic.com/generate_204, interval=180, tolerance=30
[Rule]
DOMAIN-SUFFIX, openai.com, Auto-Fast
FINAL, Proxy
"#,
            true,
        )
        .unwrap();

        // 1. Add new Policy Group via PolicyGroupForm
        let mut add_form = PolicyGroupForm::default();
        add_form.name = "AI-Group".into();
        add_form.group_type = "fallback".into();
        add_form.members = vec!["Node-SG".into(), "Node-HK".into(), "DIRECT".into()];
        add_form.interval_secs = "120".into();
        add_form.tolerance_ms = "40".into();
        add_form.extra_options_text = "hidden=false".into();
        let new_spec = add_form.to_group_spec().unwrap();
        eng.upsert_policy_group(None, new_spec).unwrap();
        assert_eq!(
            eng.ordered_policy_groups().iter().map(|g| g.name.as_str()).collect::<Vec<_>>(),
            vec!["Proxy", "Auto-Fast", "AI-Group"]
        );

        // 2. Edit & rename `Auto-Fast` -> `Auto-Smart`, verify order preserved & parent group + rule updated!
        let existing = eng.get_policy_group("Auto-Fast").unwrap();
        let mut edit_form = PolicyGroupForm::from_group_spec(&existing, false, None);
        assert_eq!(edit_form.group_type, "url-test");
        assert_eq!(edit_form.interval_secs, "180");
        edit_form.name = "Auto-Smart".into();
        edit_form.group_type = "smart".into();
        edit_form.members.swap(0, 1); // Node-SG first, then Node-HK
        eng.upsert_policy_group(edit_form.editing_original_name.as_deref(), edit_form.to_group_spec().unwrap())
            .unwrap();

        let grps = eng.ordered_policy_groups();
        assert_eq!(
            grps.iter().map(|g| g.name.as_str()).collect::<Vec<_>>(),
            vec!["Proxy", "Auto-Smart", "AI-Group"]
        );
        assert_eq!(grps[0].members[0], "Auto-Smart");
        assert_eq!(grps[1].members, vec!["Node-SG", "Node-HK"]);
        assert_eq!(eng.current_profile_json()["rules"][0]["target_policy"], "Auto-Smart");

        // 3. Reject cycle (`Auto-Smart` referencing `Proxy` while `Proxy` references `Auto-Smart`)
        let mut cyc_form = PolicyGroupForm::from_group_spec(&eng.get_policy_group("Auto-Smart").unwrap(), false, None);
        cyc_form.members.push("Proxy".into());
        assert!(eng
            .upsert_policy_group(Some("Auto-Smart"), cyc_form.to_group_spec().unwrap())
            .is_err());

        // 4. Delete `Auto-Smart`, verify parent `Proxy` cleaned and rule switched to `DIRECT`
        let msg = eng.delete_policy_group("Auto-Smart").unwrap();
        assert!(msg.contains("Auto-Smart"));
        assert!(!eng.get_policy_group("Proxy").unwrap().members.contains(&"Auto-Smart".to_string()));
        assert_eq!(eng.current_profile_json()["rules"][0]["target_policy"], "DIRECT");

        // 5. Verify JSON persistence + import_any_local_profile preserves PolicyGroupSpec options & order!
        let exported = eng.export_profile_json_pretty().unwrap();
        let eng2 = hajimi_core::RuntimeEngine::new();
        let (pc, rc, fmt) = eng2.import_any_local_profile(&exported, true).unwrap();
        assert_eq!(pc, 2);
        assert_eq!(rc, 2);
        assert!(fmt.contains("JSON"));
        let ai_grp = eng2.get_policy_group("AI-Group").unwrap();
        assert_eq!(ai_grp.group_type, "fallback");
        assert_eq!(ai_grp.interval_secs, Some(120));
        assert_eq!(ai_grp.tolerance_ms, Some(40));
        assert_eq!(
            eng2.ordered_policy_groups().iter().map(|g| g.name.as_str()).collect::<Vec<_>>(),
            vec!["Proxy", "AI-Group"]
        );
    }

    #[test]
    fn test_all_19_protocols_edit_modal_roundtrip() {
        let Some(yaml_env) = std::env::var_os("HAJIMI_TEST_CLASH_YAML") else {
            return;
        };
        let yaml_path = std::path::Path::new(&yaml_env);
        if yaml_path.exists() {
            let raw = std::fs::read_to_string(yaml_path).unwrap();
            let engine = hajimi_core::RuntimeEngine::new();
            let (p_cnt, _, _) = engine.import_any_local_profile(&raw, true).unwrap();
            assert_eq!(p_cnt, 62);
            engine
                .import_share_links("qveil://FAKEkeyFAKEkeyFAKEkeyFAKEkeyFAKEkeyFAKEkeyA@192.0.2.20:31403?fec=auto&hop=37500-41499&hop_int=15-40&mode=auto&sid=0123456789abcdef&sni=www.microsoft.com#QVeil-default")
                .unwrap();

            // Verify specific reported nodes & every single node in the 63-node matrix
            let trojan_grpc = engine.get_outbound_node("Trojan-gRPC-TLS").expect("Trojan-gRPC-TLS must exist");
            let tf = NodeConfigForm::from_node_spec(&trojan_grpc);
            assert_eq!(tf.proto, "trojan");
            assert_eq!(tf.network, "grpc");
            assert_eq!(tf.grpc_service, "trojan-grpc");

            let sudoku_ent = engine.get_outbound_node("Sudoku-Entropy").expect("Sudoku-Entropy must exist");
            let sf = NodeConfigForm::from_node_spec(&sudoku_ent);
            assert_eq!(sf.proto, "sudoku");
            assert_eq!(sf.sudoku_aead, "aes-128-gcm");
            assert_eq!(sf.sudoku_table_type, "up_ascii_down_entropy");
            assert_eq!(sf.sudoku_custom_table, "xvxvppvv");
            assert!(!sf.sudoku_pure_downlink);

            let pjson = engine.policies_json();
            let names: Vec<String> = pjson["proxies"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v["name"].as_str().unwrap().to_string())
                .collect();
            assert_eq!(names.len(), 63);

            for node_name in names {
                let orig = engine.get_outbound_node(&node_name).unwrap_or_else(|| panic!("missing {node_name}"));
                let form = NodeConfigForm::from_node_spec(&orig);
                let snippet = form.to_config_snippet().unwrap_or_else(|e| panic!("snippet failed for {node_name}: {e}"));
                let reparsed = if snippet.trim_start().contains("://") {
                    hajimi_core::config::HajimiProfile::parse_subscription_uris(&snippet)
                        .into_iter()
                        .next()
                        .unwrap()
                } else {
                    hajimi_core::clash_yaml::parse_clash_yaml_profile(&snippet)
                        .unwrap_or_else(|e| panic!("reparse failed for {node_name}: {e}\n{snippet}"))
                        .0
                        .proxies
                        .into_iter()
                        .next()
                        .unwrap()
                };
                assert_eq!(reparsed.name, orig.name);
                assert_eq!(reparsed.kind, orig.kind);
                assert_eq!(reparsed.server, orig.server);
                assert_eq!(reparsed.port, orig.port);
                engine.upsert_outbound_node(Some(&node_name), reparsed).unwrap();
            }
        }
    }

    #[test]
    fn test_underlying_proxy_roundtrip_and_cycle_rejection() {
        let engine = hajimi_core::RuntimeEngine::new();

        // 1. Add upstream encrypted VLESS transit node
        let mut up = NodeConfigForm::default();
        up.apply_protocol_defaults("vless");
        up.name = "SG-VLESS-Transit".into();
        up.server = "198.51.100.10".into();
        up.port = "443".into();
        up.uuid = "11111111-2222-3333-4444-555555555555".into();
        up.security_mode = "tls".into();
        let up_yaml = up.to_config_snippet().unwrap();
        let up_spec = hajimi_core::clash_yaml::parse_clash_yaml_profile(&up_yaml)
            .unwrap()
            .0
            .proxies
            .into_iter()
            .next()
            .unwrap();
        engine.upsert_outbound_node(None, up_spec).unwrap();

        // 2. Add downstream SOCKS5 landing node chained through SG-VLESS-Transit
        let mut s5 = NodeConfigForm::default();
        s5.apply_protocol_defaults("socks5");
        s5.name = "US-SOCKS5-Landing".into();
        s5.server = "203.0.113.25".into();
        s5.port = "1080".into();
        s5.username = "user1".into();
        s5.password = "pass1".into();
        s5.underlying_proxy = "SG-VLESS-Transit".into();
        let s5_yaml = s5.to_config_snippet().unwrap();
        assert!(s5_yaml.contains("dialer-proxy: \"SG-VLESS-Transit\""));
        assert!(s5_yaml.contains("underlying-proxy: \"SG-VLESS-Transit\""));
        let s5_spec = hajimi_core::clash_yaml::parse_clash_yaml_profile(&s5_yaml)
            .unwrap()
            .0
            .proxies
            .into_iter()
            .next()
            .unwrap();
        engine.upsert_outbound_node(None, s5_spec).unwrap();

        let loaded = engine.get_outbound_node("US-SOCKS5-Landing").unwrap();
        let reloaded_form = NodeConfigForm::from_node_spec(&loaded);
        assert_eq!(reloaded_form.underlying_proxy, "SG-VLESS-Transit");

        // 3. Attempting to point SG-VLESS-Transit back to US-SOCKS5-Landing must reject the 2-node cycle!
        let mut up_edit = NodeConfigForm::from_node_spec(&engine.get_outbound_node("SG-VLESS-Transit").unwrap());
        up_edit.underlying_proxy = "US-SOCKS5-Landing".into();
        let up_cycle_spec = hajimi_core::clash_yaml::parse_clash_yaml_profile(&up_edit.to_config_snippet().unwrap())
            .unwrap()
            .0
            .proxies
            .into_iter()
            .next()
            .unwrap();
        assert!(engine
            .upsert_outbound_node(Some("SG-VLESS-Transit"), up_cycle_spec)
            .is_err());

        // 4. QVeil URI roundtrip with Chinese/space transit node name
        let mut qv = NodeConfigForm::default();
        qv.apply_protocol_defaults("qveil");
        qv.name = "QVeil-Landing".into();
        qv.server = "192.0.2.50".into();
        qv.port = "31403".into();
        qv.qveil_pubkey = "FAKEkeyFAKEkeyFAKEkeyFAKEkeyFAKEkeyFAKEkeyA".into();
        qv.qveil_sid = "0123456789abcdef".into();
        qv.underlying_proxy = "香港 01 专线".into();
        let qv_uri = qv.to_config_snippet().unwrap();
        let qv_parsed = hajimi_core::config::HajimiProfile::parse_subscription_uris(&qv_uri)
            .into_iter()
            .next()
            .unwrap();
        let qv_form = NodeConfigForm::from_node_spec(&qv_parsed);
        assert_eq!(qv_form.underlying_proxy, "香港 01 专线");
    }
}
