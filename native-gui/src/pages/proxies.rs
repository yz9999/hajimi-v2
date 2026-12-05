//! 19-Protocol Node Matrix with Per-Protocol Isolated Config Modal & Share-Link Import (`v0.9.4`).

use crate::components::widgets::{
    latency_badge_compact, page_header, pill_switch, primary_button, protocol_badge_compact,
    security_badge_compact, signal_bars_compact, soft_button, SurfaceCard,
};
use crate::state::{short_protocol_badge, NodeSecurityTier, UiRuntimeCache};
use crate::theme::Palette;
use eframe::egui::{
    self, Align, Color32, Layout, Margin, Pos2, Rect, RichText, Rounding, Sense, Stroke, Vec2,
};

pub const ALL_PROTOCOLS: &[(&str, &str, u16)] = &[
    ("vless", "VLESS (Vision / REALITY / WS / gRPC)", 443),
    ("vmess", "VMess (AEAD / WS / gRPC)", 443),
    ("trojan", "Trojan (TLS / WS / gRPC)", 443),
    ("hysteria2", "Hysteria 2 (QUIC / Salamander)", 443),
    ("tuic", "TUIC v5 (QUIC / 0-RTT)", 443),
    ("mieru", "Mieru (TCP / UDP 抗探测)", 20011),
    ("sudoku", "Sudoku (ASCII / Entropy / UoT)", 20012),
    ("qveil", "QVeil (ML-KEM-768 抗量子双态)", 31403),
    ("ss", "Shadowsocks (AEAD)", 8388),
    ("ss2022", "Shadowsocks 2022 (BLAKE3)", 8388),
    ("anytls", "AnyTLS (TLS 填充多路复用)", 443),
    ("snell", "Snell v4 (Argon2id AEAD)", 20003),
    ("trusttunnel", "TrustTunnel (HTTP/2 MASQUE)", 443),
    ("wireguard", "WireGuard (Noise_IKpsk2 双栈)", 51820),
    ("hysteria", "Hysteria v1 (QUIC)", 20009),
    ("ssr", "ShadowsocksR (协议/混淆)", 20020),
    ("ssh", "SSH v2 隧道", 22),
    ("socks5", "SOCKS5 (含 TLS / UDP)", 1080),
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

    // TUIC v5 dedicated
    pub tuic_cc: String,
    pub tuic_udp_mode: String,
    pub tuic_reduce_rtt: bool,
    pub tuic_disable_sni: bool,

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
    pub obfs_mode: String,
    pub obfs_host: String,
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
            tuic_cc: "bbr".to_string(),
            tuic_udp_mode: "native".to_string(),
            tuic_reduce_rtt: true,
            tuic_disable_sni: false,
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
            sudoku_mask_host: "example.com".to_string(),
            sudoku_mask_path: String::new(),
            snell_version: "4".to_string(),
            obfs_mode: "none".to_string(),
            obfs_host: String::new(),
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
        };
        s.apply_protocol_defaults("vless");
        s
    }
}

fn yaml_q(s: &str) -> String {
    format!("\"{}\"", s.trim().replace('\\', "\\\\").replace('"', "\\\""))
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
                if self.uuid.trim().is_empty() {
                    return Err("请填写 TUIC v5 UUID".to_string());
                }
                y.push_str(&format!("    uuid: {}\n", yaml_q(&self.uuid)));
                y.push_str(&format!("    password: {}\n", yaml_q(&self.password)));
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
                    y.push_str("    http-mask-options:\n");
                    y.push_str(&format!("      mode: {}\n", yaml_q(&self.sudoku_mask_mode)));
                    if !self.sudoku_mask_host.trim().is_empty() {
                        y.push_str(&format!("      host: {}\n", yaml_q(&self.sudoku_mask_host)));
                    }
                    if !self.sudoku_mask_path.trim().is_empty() {
                        y.push_str(&format!("      path-root: {}\n", yaml_q(&self.sudoku_mask_path)));
                    }
                }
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
                if self.password.trim().is_empty() {
                    return Err("请填写 Snell 预共享密钥 (PSK)".to_string());
                }
                y.push_str(&format!("    psk: {}\n", yaml_q(&self.password)));
                y.push_str(&format!("    version: {}\n", self.snell_version.trim().parse::<u8>().unwrap_or(4)));
                y.push_str(&format!("    udp: {}\n", self.udp_enabled));
                if self.obfs_mode != "none" && !self.obfs_mode.trim().is_empty() {
                    y.push_str("    obfs-opts:\n");
                    y.push_str(&format!("      mode: {}\n", yaml_q(&self.obfs_mode)));
                    if !self.obfs_host.trim().is_empty() {
                        y.push_str(&format!("      host: {}\n", yaml_q(&self.obfs_host)));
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
                    y.push_str(&format!("    host-key: [{}]\n", yaml_q(&self.ssh_host_key)));
                }
            }
            "socks5" => {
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

pub struct ProxiesPageState {
    pub active_group: String,
    pub search_query: String,
    pub hide_ipv6_nodes: bool,
    pub sort_mode: NodeSortMode,
    pub only_security_warnings: bool,

    // Popup Node Configuration Modal
    pub show_node_modal: bool,
    pub form: NodeConfigForm,
    pub modal_err: Option<String>,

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
            sort_mode: NodeSortMode::DualStackPair,
            only_security_warnings: false,
            show_node_modal: false,
            form: NodeConfigForm::default(),
            modal_err: None,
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

fn render_node_config_modal(ctx: &egui::Context, p: &Palette, st: &mut ProxiesPageState, ev: &mut ProxiesEvent) {
    if !st.show_node_modal {
        return;
    }
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        st.show_node_modal = false;
        st.modal_err = None;
        return;
    }

    let screen = ctx.screen_rect();
    let backdrop = egui::LayerId::new(egui::Order::Middle, egui::Id::new("hajimi_node_cfg_backdrop"));
    ctx.layer_painter(backdrop)
        .rect_filled(screen, Rounding::ZERO, Color32::from_black_alpha(150));

    let is_edit = st.form.editing_original_name.is_some();
    let modal_title = if is_edit { "编辑节点配置" } else { "新建出站节点" };
    let mut should_close = false;
    let mut should_save = false;

    egui::Window::new(modal_title)
        .id(egui::Id::new("hajimi_node_cfg_modal_win"))
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .fixed_size(Vec2::new(530.0_f32, 470.0_f32))
        .frame(
            egui::Frame::none()
                .fill(p.panel)
                .rounding(Rounding::same(p.rounding))
                .stroke(Stroke::new(1.3_f32, p.accent.gamma_multiply(0.55_f32)))
                .inner_margin(Margin::symmetric(20.0_f32, 16.0_f32)),
        )
        .show(ctx, |ui| {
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
                .max_height(355.0_f32)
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
                                        .hint_text("16 位 Hex，例如 c75333e69841a407")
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
                                        for c in ["auto", "aes-128-gcm", "chacha20-poly1305", "none"] {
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
                            form_row(ui, "UUID", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.uuid).desired_width(340.0_f32));
                            });
                            form_row(ui, "密码 (Password)", p, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut f.password).desired_width(340.0_f32));
                            });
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
                                            for m in ["legacy", "stream", "poll", "auto"] {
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
                                        for c in ["aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"] {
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
                                        for pr in ["origin", "auth_aes128_md5", "auth_aes128_sha1"] {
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
                                        for ob in ["plain", "tls1.2_ticket_auth", "http_simple"] {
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
                            form_row(ui, "版本与混淆", p, |ui| {
                                egui::ComboBox::from_id_salt("snell_obfs")
                                    .selected_text(format!("混淆: {}", f.obfs_mode))
                                    .width(145.0_f32)
                                    .show_ui(ui, |ui| {
                                        for m in ["none", "tls", "http"] {
                                            ui.selectable_value(&mut f.obfs_mode, m.to_string(), m);
                                        }
                                    });
                                ui.checkbox(&mut f.udp_enabled, "UDP 转发");
                            });
                            if f.obfs_mode != "none" {
                                form_row(ui, "混淆域名 Host", p, |ui| {
                                    ui.add(egui::TextEdit::singleline(&mut f.obfs_host).desired_width(340.0_f32));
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
                });

            ui.add_space(10.0_f32);
            ui.horizontal(|ui| {
                if let Some(ref err) = st.modal_err {
                    ui.label(RichText::new(err).size(11.6_f32).color(p.danger));
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(primary_button("保存配置", p)).clicked() {
                        should_save = true;
                    }
                });
            });
        });

    if should_close {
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

    let screen = ctx.screen_rect();
    let backdrop = egui::LayerId::new(egui::Order::Middle, egui::Id::new("hajimi_share_link_backdrop"));
    ctx.layer_painter(backdrop)
        .rect_filled(screen, Rounding::ZERO, Color32::from_black_alpha(150));

    let mut should_close = false;
    let mut should_import = false;

    egui::Window::new("导入节点分享链接")
        .id(egui::Id::new("hajimi_share_link_modal_win"))
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .fixed_size(Vec2::new(520.0_f32, 310.0_f32))
        .frame(
            egui::Frame::none()
                .fill(p.panel)
                .rounding(Rounding::same(p.rounding))
                .stroke(Stroke::new(1.3_f32, p.accent.gamma_multiply(0.55_f32)))
                .inner_margin(Margin::symmetric(20.0_f32, 16.0_f32)),
        )
        .show(ctx, |ui| {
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
                    .hint_text("在此粘贴节点分享链接 (Ctrl+V / ⌘V)...")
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

    page_header(
        ui,
        if is_global { "节点矩阵 · 全局模式" } else { "节点矩阵" },
        &format!("共 {} 个节点 · 右键卡片可编辑或删除节点", cache.proxies.len()),
        p,
        |ui| {
            let probe_lbl = if testing_latency { "测速中..." } else { "并发测速 (⌘R)" };
            if ui.add_enabled(!testing_latency, primary_button(probe_lbl, p)).clicked() {
                ev = ProxiesEvent::TriggerLatencyProbe;
            }
            if ui.add(soft_button("分享链接导入", p.upload, p.is_light)).clicked() {
                st.share_modal_err = None;
                st.show_share_modal = true;
            }
            if ui.add(soft_button("+ 新建节点", p.accent, p.is_light)).clicked() {
                st.form = NodeConfigForm::default();
                st.modal_err = None;
                st.show_node_modal = true;
            }
        },
    );

    ui.add_space(10.0_f32);

    SurfaceCard::compact(p, false).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            if is_global {
                egui::Frame::none()
                    .fill(p.upload.gamma_multiply(0.16_f32))
                    .rounding(Rounding::same(6.5_f32))
                    .inner_margin(Margin::symmetric(10.0_f32, 4.0_f32))
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new(format!("当前生效: {}", cache.global_outbound))
                                .size(12.0_f32)
                                .strong()
                                .color(p.upload),
                        );
                    });
            } else {
                for grp in &cache.groups {
                    let active = st.active_group == grp.name;
                    let btn = egui::Button::new(
                        RichText::new(format!("{} ({})", grp.name, grp.members.len()))
                            .size(12.0_f32)
                            .strong()
                            .color(if active { p.accent_fg } else { p.text_primary }),
                    )
                    .fill(if active { p.accent } else { p.elevated })
                    .stroke(Stroke::new(1.0_f32, if active { p.accent } else { p.border }))
                    .rounding(Rounding::same(p.inner_rounding));
                    if ui.add(btn).clicked() {
                        st.active_group = grp.name.clone();
                    }
                }
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut st.search_query)
                        .hint_text("搜索节点 / 协议 / 端口...")
                        .desired_width(168.0_f32),
                );
                ui.add_space(4.0_f32);

                let sort_btn = egui::Button::new(
                    RichText::new(format!("排序: {}", st.sort_mode.label()))
                        .size(11.2_f32)
                        .strong()
                        .color(p.accent_text),
                )
                .fill(p.elevated)
                .stroke(Stroke::new(1.0_f32, p.border_strong))
                .rounding(Rounding::same(6.0_f32));
                if ui.add(sort_btn).clicked() {
                    st.sort_mode = st.sort_mode.next();
                }

                ui.add_space(4.0_f32);
                let mut only_warn = st.only_security_warnings;
                if pill_switch(ui, "sw_only_sec_warn", &mut only_warn, p) {
                    st.only_security_warnings = only_warn;
                }
                ui.label(RichText::new("仅看风险").size(11.3_f32).color(p.text_secondary));

                ui.add_space(4.0_f32);
                let mut hide_v6 = st.hide_ipv6_nodes;
                if pill_switch(ui, "sw_hide_v6_nodes", &mut hide_v6, p) {
                    st.hide_ipv6_nodes = hide_v6;
                }
                ui.label(RichText::new("隐藏 IPv6").size(11.3_f32).color(p.text_secondary));
            });
        });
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
            if !q.is_empty()
                && !n.name.to_ascii_lowercase().contains(&q)
                && !n.proto_badge.to_ascii_lowercase().contains(&q)
                && !n.server.to_ascii_lowercase().contains(&q)
                && !n.port.to_string().contains(&q)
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
            let (badge, subtitle, lat, is_demo, pair_key, is_real, sec_tier) = if let Some(n) = node_opt {
                (
                    n.proto_badge,
                    format!("{}:{}", n.server, n.port),
                    n.latency_ms,
                    n.is_demo,
                    n.pair_key.clone(),
                    true,
                    Some(n.security_tier),
                )
            } else if m == "DIRECT" {
                ("DIRECT", "本地物理网卡直连".to_string(), Some(1), false, "000_DIRECT".to_string(), false, None)
            } else {
                (
                    short_protocol_badge("group"),
                    "子策略组自动选路".to_string(),
                    None,
                    false,
                    format!("001_{m}"),
                    false,
                    None,
                )
            };
            if !q.is_empty()
                && !m.to_ascii_lowercase().contains(&q)
                && !badge.to_ascii_lowercase().contains(&q)
                && !subtitle.to_ascii_lowercase().contains(&q)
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
            });
        }
    }

    match st.sort_mode {
        NodeSortMode::DualStackPair => {
            cards.sort_by(|a, b| {
                a.pair_key
                    .cmp(&b.pair_key)
                    .then_with(|| a.is_ipv6.cmp(&b.is_ipv6))
                    .then_with(|| a.name.cmp(&b.name))
            });
        }
        NodeSortMode::LowestLatency => {
            cards.sort_by(|a, b| {
                a.latency_ms
                    .unwrap_or(99_999)
                    .cmp(&b.latency_ms.unwrap_or(99_999))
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

                        click_r.context_menu(|ui| {
                            ui.label(RichText::new(&item.name).size(11.5_f32).strong().color(p.accent));
                            if ui.button("设为全局出站节点").clicked() {
                                ev = ProxiesEvent::SelectGlobalNode(item.name.clone());
                                ui.close_menu();
                            }
                            if item.is_real_proxy {
                                if ui.button("编辑节点配置...").clicked() {
                                    ev = ProxiesEvent::OpenEditNodeModal(item.name.clone());
                                    ui.close_menu();
                                }
                            }
                            if ui.button("复制服务器端点 (host:port)").clicked() {
                                ui.ctx().copy_text(item.subtitle.clone());
                                ev = ProxiesEvent::CopyEndpoint(item.subtitle.clone());
                                ui.close_menu();
                            }
                            if ui.button(format!("仅筛选 {} 协议节点", item.badge)).clicked() {
                                filter_proto_to_set = Some(item.badge.to_string());
                                ui.close_menu();
                            }
                            if item.is_real_proxy {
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
    render_node_config_modal(&ctx, p, st, &mut ev);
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
        qv.server = "18.143.185.178".into();
        qv.port = "31403".into();
        qv.qveil_pubkey = "W-HMtschSOt-GZVHybVMdQhSIVGusOZUI5IP7AT9l1o".into();
        qv.qveil_sid = "c75333e69841a407".into();
        qv.sni = "www.microsoft.com".into();
        let s = qv.to_config_snippet().unwrap();
        assert!(s.starts_with("qveil://W-HMtschSOt-GZVHybVMdQhSIVGusOZUI5IP7AT9l1o@18.143.185.178:31403?"));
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
    }
}
