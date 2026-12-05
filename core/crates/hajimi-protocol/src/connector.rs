//! Master Pure-Rust Outbound Protocol Dispatcher & Core Stream Protocols.
//! Zero external proxy core dependencies (`sing-box`/`mihomo` free).
//! Every `OutboundProtocolKind` maps to its authentic wire protocol implementation:
//! 1. `Direct` / `Reject`
//! 2. `ShadowsocksAead` (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`)
//! 3. `Shadowsocks2022` (`2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`)
//! 4. `ShadowsocksR` (`ssr` stream ciphers + `origin`/`auth_aes128_md5`/`auth_aes128_sha1` + `http_simple`)
//! 5. `Trojan` (TLS / WebSocket / H2 / XHTTP / mKCP)
//! 6. `VlessRealityVision` (VLESS v0 0.5-RTT + `xtls-rprx-vision` + `REALITY` ECDH auth)
//! 7. `VmessAead` (exact nested `vmess_kdf` + AuthID + AEAD Resp Header + chunked AEAD Body + `SHAKE128` mask)
//! 8. `Hysteria` (v1 QUIC) & `Hysteria2` (HTTP/3 `/auth` + QUIC `0x401` TCP stream)
//! 9. `TuicV5` (QUIC `0x05 0x00` Auth + `0x05 0x01` Connect)
//! 10. `AnyTls` (v2 SHA256 auth + padding scheme + multiplexed frames)
//! 11. `SnellV5` (v4/v5 Argon2id + AES-128-GCM swap-padding)
//! 12. `TrustTunnelMasque` (HTTP/2 Extended CONNECT & RFC 9298 MASQUE `DATAGRAM` Capsule)
//! 13. `WireGuard` (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` + user-space `smoltcp` TCP tunnel)
//! 14. `SshV2` (`curve25519-sha256` + `ssh-ed25519` + `aes256-gcm@openssh.com` `direct-tcpip`)
//! 15. `Mieru` (v3 2-min PBKDF2 key schedule + `XChaCha20-Poly1305` metadata/data stream)
//! 16. `Sudoku` (v0.5.2 288-grid 4-hint obfuscation + AEAD `RecordConn` + KIP X25519 handshake)
//! 17. `Socks5Out` (TCP & `socks5-tls`, RFC 1928/1929) & `HttpOut` (HTTP & HTTPS `CONNECT`)

use crate::anytls::establish_anytls_stream_for_endpoint;
use crate::carriers::upgrade_xhttp_h2_xmux_carrier;
use crate::traffic_shaper::{global_traffic_morph_mode, wrap_stream_with_morphing, TrafficMorphMode};
use crate::carriers::{
    build_tls_connector, dial_mkcp_carrier, dial_protected_tcp, dial_xhttp_split_carrier,
    parse_tls_server_name, upgrade_grpc_gun_carrier, upgrade_h2_carrier, upgrade_websocket_client,
    BoxedByteStream,
};
use crate::mieru::{establish_mieru_tcp_stream, establish_mieru_udp_stream};
use crate::quic_mux::{OutboundNodeSpec, OutboundProtocolKind};
use crate::snell::establish_snell_stream_ext;
use crate::ssh_tunnel::establish_ssh_direct_tcpip;
use crate::ssr::establish_ssr_stream;
use crate::sudoku::{establish_sudoku_stream_ext, SudokuDialOptions};
use crate::trusttunnel::establish_trusttunnel_h2;
use crate::vision_reality::VisionStream;
use crate::wireguard::establish_wireguard_tcp_stream_dual;
use aes::cipher::{BlockEncrypt, KeyInit as AesBlockKeyInit};
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce as AesNonce};
use base64::Engine;
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use rand::Rng;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha224, Sha256};
use sha3::Shake128;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zeroize::Zeroize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyTargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl ProxyTargetAddr {
    pub fn host_string(&self) -> String {
        match self {
            Self::Ip(sa) => sa.ip().to_string(),
            Self::Domain(d, _) => d.clone(),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(sa) => sa.port(),
            Self::Domain(_, p) => *p,
        }
    }

    pub fn encode_socks_addr(&self, out: &mut Vec<u8>) {
        match self {
            Self::Ip(SocketAddr::V4(v4)) => {
                out.push(0x01);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            Self::Ip(SocketAddr::V6(v6)) => {
                out.push(0x04);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
            Self::Domain(d, port) => {
                let bytes = d.as_bytes();
                let len = bytes.len().min(255);
                out.push(0x03);
                out.push(len as u8);
                out.extend_from_slice(&bytes[..len]);
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
    }

    pub fn encode_vless_addr(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.port().to_be_bytes());
        match self {
            Self::Ip(SocketAddr::V4(v4)) => {
                out.push(0x01);
                out.extend_from_slice(&v4.ip().octets());
            }
            Self::Domain(d, _) => {
                let bytes = d.as_bytes();
                let len = bytes.len().min(255);
                out.push(0x02);
                out.push(len as u8);
                out.extend_from_slice(&bytes[..len]);
            }
            Self::Ip(SocketAddr::V6(v6)) => {
                out.push(0x03);
                out.extend_from_slice(&v6.ip().octets());
            }
        }
    }
}

pub struct OutboundConnector {
    pub fwmark: Option<u32>,
}

impl OutboundConnector {
    pub fn new(fwmark: Option<u32>) -> Self {
        Self { fwmark }
    }

    pub async fn connect_direct(&self, resolved_candidates: &[IpAddr], port: u16) -> io::Result<BoxedByteStream> {
        let mut last_err = io::Error::new(io::ErrorKind::AddrNotAvailable, "no resolved target IPs");
        for &ip in resolved_candidates {
            match tokio::time::timeout(
                std::time::Duration::from_millis(2500),
                dial_protected_tcp(SocketAddr::new(ip, port), self.fwmark),
            )
            .await
            {
                Ok(Ok(s)) => return Ok(Box::new(s)),
                Ok(Err(e)) => last_err = e,
                Err(_) => last_err = io::Error::new(io::ErrorKind::TimedOut, "direct dial timeout"),
            }
        }
        Err(last_err)
    }

    pub async fn connect_node(
        &self,
        node: &OutboundNodeSpec,
        server_ip: IpAddr,
        target: &ProxyTargetAddr,
    ) -> io::Result<BoxedByteStream> {
        self.connect_node_with_init(node, server_ip, target, &[]).await
    }

    pub async fn connect_node_with_init(
        &self,
        node: &OutboundNodeSpec,
        server_ip: IpAddr,
        target: &ProxyTargetAddr,
        initial_payload: &[u8],
    ) -> io::Result<BoxedByteStream> {
        let server_sa = SocketAddr::new(server_ip, node.port);
        let sni_host = node.sni.as_deref().unwrap_or(&node.server);

        match node.kind {
            OutboundProtocolKind::Direct => self.connect_direct(&[server_ip], target.port()).await,
            OutboundProtocolKind::Reject => {
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "blocked by REJECT policy"))
            }
            OutboundProtocolKind::ShadowsocksAead | OutboundProtocolKind::Shadowsocks2022 => {
                let tcp = dial_protected_tcp(server_sa, self.fwmark).await?;
                let cipher = node.cipher.as_deref().unwrap_or(
                    if node.kind == OutboundProtocolKind::Shadowsocks2022 {
                        "2022-blake3-aes-256-gcm"
                    } else {
                        "aes-256-gcm"
                    },
                );
                let secret = node.credential.as_deref().unwrap_or("");
                let ss = ShadowsocksAeadStream::establish(
                    Box::new(tcp),
                    cipher,
                    secret,
                    target,
                    node.kind == OutboundProtocolKind::Shadowsocks2022,
                )?;
                Ok(Box::new(ss))
            }
            OutboundProtocolKind::ShadowsocksR => {
                let tcp = dial_protected_tcp(server_sa, self.fwmark).await?;
                establish_ssr_stream(
                    Box::new(tcp),
                    node.cipher.as_deref().unwrap_or("aes-256-cfb"),
                    node.credential.as_deref().unwrap_or(""),
                    node.opt("protocol").unwrap_or("origin"),
                    node.opt("obfs").unwrap_or("plain"),
                    node.opt("obfs-param").unwrap_or(""),
                    target,
                )
                .await
            }
            OutboundProtocolKind::Trojan => {
                let base = self.dial_stream_carrier(node, server_sa, sni_host).await?;
                establish_trojan_stream(base, node.credential.as_deref().unwrap_or(""), target).await
            }
            OutboundProtocolKind::VlessRealityVision => {
                let uuid_str = node
                    .uuid
                    .as_deref()
                    .or(node.credential.as_deref())
                    .unwrap_or("");
                let is_vision = node
                    .opt("flow")
                    .map(|f| f.to_ascii_lowercase().starts_with("xtls-rprx-vision"))
                    .unwrap_or(false);
                let (base, splice_ctrl) = self
                    .dial_stream_carrier_ext(node, server_sa, sni_host, is_vision)
                    .await?;
                establish_vless_cmd_stream_with_splice(base, uuid_str, 0x01, is_vision, splice_ctrl, target).await
            }
            OutboundProtocolKind::VmessAead => {
                let base = self.dial_stream_carrier(node, server_sa, sni_host).await?;
                let uuid_str = node
                    .uuid
                    .as_deref()
                    .or(node.credential.as_deref())
                    .unwrap_or("");
                let cipher = node.cipher.as_deref().unwrap_or("aes-128-gcm");
                let chunk_mask = node.flag("chunk-masking", false);
                establish_vmess_aead_stream(base, uuid_str, cipher, chunk_mask, target).await
            }
            OutboundProtocolKind::QVeil => {
                crate::qveil::connect_qveil_tcp_stream_with_init(node, server_ip, self.fwmark, target, initial_payload).await
            }
            OutboundProtocolKind::Hysteria => {
                let alpn_str = node.opt("alpn").unwrap_or("hysteria");
                let up_mbps: u64 = node.opt("up").and_then(|s| s.split_whitespace().next()?.parse().ok()).unwrap_or(100);
                let down_mbps: u64 = node.opt("down").and_then(|s| s.split_whitespace().next()?.parse().ok()).unwrap_or(100);
                establish_hysteria_v1_quic_stream(
                    server_sa,
                    sni_host,
                    alpn_str,
                    up_mbps.saturating_mul(125_000).max(1_250_000),
                    down_mbps.saturating_mul(125_000).max(1_250_000),
                    node.credential.as_deref().unwrap_or(""),
                    node.skip_cert_verify,
                    target,
                )
                .await
            }
            OutboundProtocolKind::Hysteria2 => {
                let obfs_kind = node.opt("obfs").unwrap_or("");
                let use_gecko = obfs_kind.eq_ignore_ascii_case("gecko");
                let salamander_psk = if use_gecko || obfs_kind.eq_ignore_ascii_case("salamander") {
                    node.opt("obfs-password").or_else(|| node.opt("obfs-param"))
                } else {
                    None
                };
                let down_bps = node
                    .opt("down")
                    .and_then(|s| s.split_whitespace().next()?.parse::<u64>().ok())
                    .map(|mbps| mbps.saturating_mul(125_000))
                    .unwrap_or(0);
                establish_hysteria2_quic_stream(
                    server_sa,
                    sni_host,
                    node.credential.as_deref().unwrap_or(""),
                    down_bps,
                    salamander_psk,
                    use_gecko,
                    node.skip_cert_verify,
                    target,
                )
                .await
            }
            OutboundProtocolKind::TuicV5 => {
                let alpn_str = node.opt("alpn").unwrap_or("h3");
                establish_tuic_v5_quic_stream(
                    server_sa,
                    sni_host,
                    alpn_str,
                    node.uuid.as_deref().unwrap_or(""),
                    node.credential.as_deref().unwrap_or(""),
                    node.skip_cert_verify,
                    target,
                )
                .await
            }
            OutboundProtocolKind::AnyTls => {
                let mut tls_node = node.clone();
                tls_node.tls = true;
                tls_node.extra.insert("morph".to_string(), "off".to_string());
                let base = self.dial_stream_carrier(&tls_node, server_sa, sni_host).await?;
                let ep_key = format!("{}:{}", node.server, node.port);
                establish_anytls_stream_for_endpoint(
                    base,
                    &ep_key,
                    node.credential.as_deref().unwrap_or(""),
                    target,
                )
                .await
            }
            OutboundProtocolKind::SnellV5 => {
                let tcp = dial_protected_tcp(server_sa, self.fwmark).await?;
                let psk = node
                    .opt("psk")
                    .or(node.credential.as_deref())
                    .unwrap_or("");
                let reuse = node.flag("reuse", false);
                establish_snell_stream_ext(Box::new(tcp), psk, reuse, target).await
            }
            OutboundProtocolKind::TrustTunnelMasque => {
                let tcp = dial_protected_tcp(server_sa, self.fwmark).await?;
                let tls = build_tls_connector(node.skip_cert_verify, vec![b"h2".to_vec()]);
                let sni = parse_tls_server_name(sni_host)?;
                let tls_s = tls.connect(sni, tcp).await?;
                establish_trusttunnel_h2(
                    Box::new(tls_s),
                    node.username.as_deref(),
                    node.credential.as_deref(),
                    target,
                )
                .await
            }
            OutboundProtocolKind::WireGuard => {
                let priv_k = node
                    .opt("private-key")
                    .or(node.credential.as_deref())
                    .unwrap_or("");
                let pub_k = node.opt("peer-public-key").or_else(|| node.opt("public-key")).unwrap_or("");
                let psk = node.opt("pre-shared-key").or_else(|| node.opt("preshared-key"));
                let self_ip: Ipv4Addr = node
                    .opt("ip")
                    .or_else(|| node.opt("self-ip"))
                    .and_then(|s| s.split('/').next())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| Ipv4Addr::new(10, 66, 66, 2));
                let self_ip6: Option<std::net::Ipv6Addr> = node
                    .opt("ipv6")
                    .or_else(|| node.opt("self-ip-v6"))
                    .and_then(|s| s.split('/').next())
                    .and_then(|s| s.parse().ok());
                let mtu: usize = node
                    .opt("mtu")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1420);
                let dst_ip = match target {
                    ProxyTargetAddr::Ip(sa) => sa.ip(),
                    ProxyTargetAddr::Domain(dom, p) => {
                        tokio::net::lookup_host((dom.as_str(), *p))
                            .await
                            .ok()
                            .and_then(|mut it| it.next().map(|sa| sa.ip()))
                            .unwrap_or(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
                    }
                };
                establish_wireguard_tcp_stream_dual(
                    server_sa,
                    priv_k,
                    pub_k,
                    psk,
                    self_ip,
                    self_ip6,
                    mtu,
                    dst_ip,
                    target.port(),
                    self.fwmark,
                )
                .await
            }
            OutboundProtocolKind::SshV2 => {
                let tcp = dial_protected_tcp(server_sa, self.fwmark).await?;
                establish_ssh_direct_tcpip(
                    Box::new(tcp),
                    node.username.as_deref().unwrap_or("root"),
                    node.credential.as_deref().unwrap_or(""),
                    node.opt("host-key"),
                    target,
                )
                .await
            }
            OutboundProtocolKind::Mieru => {
                let transport = node.opt("transport").unwrap_or("TCP");
                if transport.eq_ignore_ascii_case("udp") {
                    let mtu: usize = node.opt("mtu").and_then(|s| s.parse().ok()).unwrap_or(1400);
                    establish_mieru_udp_stream(
                        server_sa,
                        node.username.as_deref().unwrap_or("default"),
                        node.credential.as_deref().unwrap_or(""),
                        mtu,
                        self.fwmark,
                        0x01,
                        target,
                    )
                    .await
                } else {
                    let tcp = dial_protected_tcp(server_sa, self.fwmark).await?;
                    establish_mieru_tcp_stream(
                        Box::new(tcp),
                        node.username.as_deref().unwrap_or("default"),
                        node.credential.as_deref().unwrap_or(""),
                        target,
                    )
                    .await
                }
            }
            OutboundProtocolKind::Sudoku => {
                let mut sudoku_node = node.clone();
                sudoku_node.extra.insert("morph".to_string(), "off".to_string());
                let base = self.dial_stream_carrier(&sudoku_node, server_sa, sni_host).await?;
                let key = node
                    .opt("key")
                    .or(node.credential.as_deref())
                    .unwrap_or("hajimi-sudoku");
                let aead = node.opt("aead-method").or(node.cipher.as_deref()).unwrap_or("chacha20-poly1305");
                let pad_min: u8 = node.opt("padding-min").and_then(|s| s.parse().ok()).unwrap_or(2);
                let pad_max: u8 = node.opt("padding-max").and_then(|s| s.parse().ok()).unwrap_or(7);
                let pure_down = node.flag("enable-pure-downlink", true);
                let disable_mask = node.flag("disable-http-mask", false) || !node.flag("http-mask", true);
                let mask_host = node.opt("http-mask-host").unwrap_or(sni_host);
                let opts = SudokuDialOptions {
                    key,
                    aead_method: aead,
                    table_type: node.opt("table-type"),
                    custom_table: node.opt("custom-table"),
                    padding_min: pad_min,
                    padding_max: pad_max,
                    enable_pure_downlink: pure_down,
                    disable_http_mask: disable_mask,
                    mask_host,
                };
                establish_sudoku_stream_ext(base, &opts, target).await
            }
            OutboundProtocolKind::Socks5Out => {
                let base = self.dial_stream_carrier(node, server_sa, sni_host).await?;
                establish_socks5_outbound(
                    base,
                    node.username.as_deref(),
                    node.credential.as_deref(),
                    target,
                )
                .await
            }
            OutboundProtocolKind::HttpOut => {
                let base = self.dial_stream_carrier(node, server_sa, sni_host).await?;
                establish_http_connect_outbound(
                    base,
                    node.username.as_deref(),
                    node.credential.as_deref(),
                    target,
                )
                .await
            }
        }
    }

    pub(crate) async fn dial_stream_carrier(
        &self,
        node: &OutboundNodeSpec,
        server_sa: SocketAddr,
        sni_host: &str,
    ) -> io::Result<BoxedByteStream> {
        self.dial_stream_carrier_ext(node, server_sa, sni_host, false)
            .await
            .map(|(s, _)| s)
    }

    pub(crate) async fn dial_stream_carrier_ext(
        &self,
        node: &OutboundNodeSpec,
        server_sa: SocketAddr,
        sni_host: &str,
        enable_vision_splice: bool,
    ) -> io::Result<(
        BoxedByteStream,
        Option<Arc<crate::vision_reality::VisionSpliceControl>>,
    )> {
        let is_ws_flag = node.flag("ws", false);
        let has_grpc_svc = node.opt("grpc-service-name").is_some();
        let net = node
            .opt("network")
            .or_else(|| node.opt("transport"))
            .unwrap_or(if has_grpc_svc {
                "grpc"
            } else if node.ws_path.is_some() || is_ws_flag {
                "ws"
            } else {
                "tcp"
            })
            .to_ascii_lowercase();

        let morph_mode = node
            .opt("morph")
            .map(TrafficMorphMode::from_str_opt)
            .unwrap_or_else(|| {
                if node.opt("flow").map(|f| f.contains("vision")).unwrap_or(false) {
                    TrafficMorphMode::Off
                } else {
                    global_traffic_morph_mode()
                }
            });

        if net == "kcp" || net == "mkcp" {
            let s = dial_mkcp_carrier(server_sa, self.fwmark).await?;
            return Ok((wrap_stream_with_morphing(s, morph_mode), None));
        }

        let reality_key = node.opt("reality-public-key").or_else(|| {
            if node.kind == OutboundProtocolKind::VlessRealityVision {
                node.opt("public-key")
            } else {
                None
            }
        });
        if reality_key.is_none() && (net == "xhttp" || net == "splithttp") {
            let path = node.opt("path").or(node.ws_path.as_deref()).unwrap_or("/xhttp");
            let s = dial_xhttp_split_carrier(server_sa, sni_host, path, node.tls, node.skip_cert_verify, self.fwmark).await?;
            return Ok((wrap_stream_with_morphing(s, morph_mode), None));
        }

        let tcp = dial_protected_tcp(server_sa, self.fwmark).await?;
        if let Some(r_pub) = reality_key {
            let short_id = node.opt("short-id").or_else(|| node.opt("reality-short-id")).unwrap_or("");
            let pqc_on = matches!(node.pqc, crate::pqc_tls::PqcPolicy::True)
                || node
                    .opt("pqc")
                    .map(|p| p.eq_ignore_ascii_case("true") || p == "1")
                    .unwrap_or(false);
            let alpns: Vec<&str> = if net == "ws" {
                vec!["http/1.1"]
            } else if net == "h2" || net == "http2" || net == "grpc" || net == "xhttp" || net == "splithttp" {
                vec!["h2"]
            } else {
                vec!["h2", "http/1.1"]
            };
            let splice_ctrl = if enable_vision_splice && net == "tcp" {
                Some(Arc::new(crate::vision_reality::VisionSpliceControl::new()))
            } else {
                None
            };
            let mut stream = match crate::reality_tls13::establish_reality_tls13_stream_with_splice(
                Box::new(tcp),
                sni_host,
                r_pub,
                short_id,
                &alpns,
                pqc_on,
                splice_ctrl.clone(),
            )
            .await
            {
                Ok(s) => s,
                Err(e) if pqc_on => {
                    if let Ok(tcp_retry) = dial_protected_tcp(server_sa, self.fwmark).await {
                        crate::reality_tls13::establish_reality_tls13_stream_with_splice(
                            Box::new(tcp_retry),
                            sni_host,
                            r_pub,
                            short_id,
                            &alpns,
                            false,
                            splice_ctrl.clone(),
                        )
                        .await?
                    } else {
                        return Err(e);
                    }
                }
                Err(e) => return Err(e),
            };
            if net == "grpc" {
                let g_path = node
                    .opt("path")
                    .or_else(|| node.opt("grpc-service-name"))
                    .unwrap_or("/GunService/Tun");
                stream = upgrade_grpc_gun_carrier(stream, sni_host, g_path).await?;
            } else if net == "xhttp" || net == "splithttp" {
                let x_path = node.opt("path").or(node.ws_path.as_deref()).unwrap_or("/xhttp");
                stream = upgrade_xhttp_h2_xmux_carrier(stream, sni_host, x_path).await?;
            } else if net == "h2" || net == "http2" {
                let h2_path = node.opt("path").or(node.ws_path.as_deref()).unwrap_or("/");
                stream = upgrade_h2_carrier(stream, sni_host, h2_path).await?;
            } else if net == "ws" {
                let ws_path = node.ws_path.as_deref().or_else(|| node.opt("path")).unwrap_or("/");
                let ws_host = node.opt("ws-host").or_else(|| node.opt("host")).unwrap_or(sni_host);
                stream = upgrade_websocket_client(stream, ws_host, ws_path).await?;
            }
            let eff_morph = if splice_ctrl.is_some() {
                TrafficMorphMode::Off
            } else {
                morph_mode
            };
            return Ok((wrap_stream_with_morphing(stream, eff_morph), splice_ctrl));
        }

        let mut stream: BoxedByteStream = if node.tls {
            let alpn = if let Some(explicit_alpn) = node.opt("alpn") {
                explicit_alpn
                    .split(',')
                    .map(|s| s.trim().as_bytes().to_vec())
                    .filter(|v| !v.is_empty())
                    .collect()
            } else if net == "ws" || node.kind == OutboundProtocolKind::HttpOut {
                vec![b"http/1.1".to_vec()]
            } else if net == "h2" || net == "http2" || net == "grpc" {
                vec![b"h2".to_vec()]
            } else if node.kind == OutboundProtocolKind::Socks5Out {
                Vec::new()
            } else {
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            };
            let connector = build_tls_connector(node.skip_cert_verify, alpn);
            let sni = parse_tls_server_name(sni_host)?;
            let tls = connector.connect(sni, tcp).await?;
            Box::new(tls)
        } else {
            Box::new(tcp)
        };

        if net == "ws" {
            let ws_path = node.ws_path.as_deref().or_else(|| node.opt("path")).unwrap_or("/");
            let ws_host = node.opt("ws-host").or_else(|| node.opt("host")).unwrap_or(sni_host);
            stream = upgrade_websocket_client(stream, ws_host, ws_path).await?;
        } else if net == "grpc" {
            let g_path = node
                .opt("path")
                .or_else(|| node.opt("grpc-service-name"))
                .unwrap_or("/GunService/Tun");
            stream = upgrade_grpc_gun_carrier(stream, sni_host, g_path).await?;
        } else if net == "h2" || net == "http2" {
            let h2_path = node.opt("path").or(node.ws_path.as_deref()).unwrap_or("/");
            stream = upgrade_h2_carrier(stream, sni_host, h2_path).await?;
        }
        Ok((wrap_stream_with_morphing(stream, morph_mode), None))
    }
}

// ============================================================================
// 1. Trojan Wire Protocol (`SHA224(password)` hex + CRLF + CMD 0x01 + ATYP + CRLF)
// ============================================================================
pub async fn establish_trojan_stream(
    mut stream: BoxedByteStream,
    password: &str,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let mut hasher = Sha224::new();
    Md5Digest::update(&mut hasher, password.as_bytes());
    let digest = Md5Digest::finalize(hasher);
    let hex_pwd = hex::encode(digest);

    let mut hdr = Vec::with_capacity(96);
    hdr.extend_from_slice(hex_pwd.as_bytes());
    hdr.extend_from_slice(b"\r\n\x01");
    target.encode_socks_addr(&mut hdr);
    hdr.extend_from_slice(b"\r\n");

    stream.write_all(&hdr).await?;
    stream.flush().await?;
    hdr.zeroize();
    Ok(stream)
}

// ============================================================================
// 2. VLESS Wire Protocol + Optional `xtls-rprx-vision` Splice
// ============================================================================
pub async fn establish_vless_stream(
    inner: BoxedByteStream,
    uuid_str: &str,
    enable_vision: bool,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    establish_vless_cmd_stream(inner, uuid_str, 0x01, enable_vision, target).await
}

pub async fn establish_vless_cmd_stream(
    inner: BoxedByteStream,
    uuid_str: &str,
    cmd: u8,
    enable_vision: bool,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    establish_vless_cmd_stream_with_splice(inner, uuid_str, cmd, enable_vision, None, target).await
}

pub async fn establish_vless_cmd_stream_with_splice(
    inner: BoxedByteStream,
    uuid_str: &str,
    cmd: u8,
    enable_vision: bool,
    splice_ctrl: Option<Arc<crate::vision_reality::VisionSpliceControl>>,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let parsed_uuid = uuid::Uuid::parse_str(uuid_str.trim())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid VLESS UUID: {e}")))?;
    let mut hdr = Vec::with_capacity(96);
    hdr.push(0x00); // VLESS version 0
    hdr.extend_from_slice(parsed_uuid.as_bytes());
    if enable_vision {
        let flow_addon = b"\x0a\x10xtls-rprx-vision";
        hdr.push(flow_addon.len() as u8);
        hdr.extend_from_slice(flow_addon);
    } else {
        hdr.push(0x00);
    }
    hdr.push(cmd); // 0x01=TCP, 0x02=UDP, 0x03=Mux/XUDP (no VLESS target addr when cmd == 0x03!)
    if cmd != 0x03 {
        target.encode_vless_addr(&mut hdr);
    }

    let vless_s: BoxedByteStream = Box::new(VlessClientStream {
        inner,
        tx_hdr_buf: hdr,
        tx_hdr_pos: 0,
        resp_hdr_stripped: false,
        resp_hdr_buf: Vec::with_capacity(4),
    });

    if enable_vision {
        Ok(Box::new(VisionStream::new_with_splice(
            vless_s,
            *parsed_uuid.as_bytes(),
            splice_ctrl,
        )))
    } else {
        Ok(vless_s)
    }
}

struct VlessClientStream {
    inner: BoxedByteStream,
    tx_hdr_buf: Vec<u8>,
    tx_hdr_pos: usize,
    resp_hdr_stripped: bool,
    resp_hdr_buf: Vec<u8>,
}

impl AsyncRead for VlessClientStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        while !self.resp_hdr_stripped {
            let mut tmp = [0u8; 256];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    self.resp_hdr_buf.extend_from_slice(filled);
                    if self.resp_hdr_buf.len() >= 2 {
                        let addon_len = self.resp_hdr_buf[1] as usize;
                        if self.resp_hdr_buf.len() >= 2 + addon_len {
                            let rem = &self.resp_hdr_buf[2 + addon_len..];
                            let n = rem.len().min(buf.remaining());
                            buf.put_slice(&rem[..n]);
                            let leftover = rem[n..].to_vec();
                            self.resp_hdr_buf = leftover;
                            self.resp_hdr_stripped = true;
                            if n > 0 {
                                return Poll::Ready(Ok(()));
                            }
                        }
                    }
                }
                other => return other,
            }
        }
        if !self.resp_hdr_buf.is_empty() {
            let n = self.resp_hdr_buf.len().min(buf.remaining());
            buf.put_slice(&self.resp_hdr_buf[..n]);
            self.resp_hdr_buf.drain(..n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for VlessClientStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        if !self.tx_hdr_buf.is_empty() && self.tx_hdr_pos == 0 && !src.is_empty() && src.len() <= 8192 {
            // Coalesce VLESS 0.5-RTT request header with initial client payload in a single write
            let hdr_len = self.tx_hdr_buf.len();
            let mut combined = Vec::with_capacity(hdr_len + src.len());
            combined.extend_from_slice(&self.tx_hdr_buf);
            combined.extend_from_slice(src);
            match Pin::new(&mut self.inner).poll_write(cx, &combined) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(w)) if w > hdr_len => {
                    self.tx_hdr_buf.clear();
                    self.tx_hdr_pos = 0;
                    return Poll::Ready(Ok(w - hdr_len));
                }
                Poll::Ready(Ok(w)) => {
                    self.tx_hdr_pos = w;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        while self.tx_hdr_pos < self.tx_hdr_buf.len() {
            let s = &mut *self;
            match Pin::new(&mut s.inner).poll_write(cx, &s.tx_hdr_buf[s.tx_hdr_pos..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(w)) => s.tx_hdr_pos += w,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if !self.tx_hdr_buf.is_empty() {
            self.tx_hdr_buf.clear();
            self.tx_hdr_pos = 0;
        }
        Pin::new(&mut self.inner).poll_write(cx, src)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tx_hdr_pos < self.tx_hdr_buf.len() {
            let s = &mut *self;
            match Pin::new(&mut s.inner).poll_write(cx, &s.tx_hdr_buf[s.tx_hdr_pos..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(w)) => s.tx_hdr_pos += w,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if !self.tx_hdr_buf.is_empty() {
            self.tx_hdr_buf.clear();
            self.tx_hdr_pos = 0;
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ============================================================================
// 3. Complete VMess AEAD Protocol (`VMess.cpp` 1:1 recursive KDF + AEAD Body Stream)
// ============================================================================
fn vmess_kdf_eval(depth: usize, path: &[&[u8]], msg: &[u8]) -> [u8; 32] {
    if depth == 0 {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(b"VMess AEAD KDF").unwrap();
        mac.update(msg);
        return mac.finalize().into_bytes().into();
    }
    let salt = path[depth - 1];
    let mut k_pad = [0u8; 64];
    if salt.len() > 64 {
        let h = vmess_kdf_eval(depth - 1, path, salt);
        k_pad[..32].copy_from_slice(&h);
    } else {
        k_pad[..salt.len()].copy_from_slice(salt);
    }

    let mut inner = Vec::with_capacity(64 + msg.len());
    for b in &k_pad {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(msg);
    let mid = vmess_kdf_eval(depth - 1, path, &inner);

    let mut outer = [0u8; 96];
    for i in 0..64 {
        outer[i] = k_pad[i] ^ 0x5c;
    }
    outer[64..96].copy_from_slice(&mid);
    vmess_kdf_eval(depth - 1, path, &outer)
}

pub fn vmess_kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    vmess_kdf_eval(path.len(), path, key)
}

fn vmess_cmd_key(uuid_bytes: &[u8; 16]) -> [u8; 16] {
    let mut md5 = Md5::new();
    md5.update(uuid_bytes);
    md5.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    md5.finalize().into()
}

fn vmess_chacha_key(key16: &[u8; 16]) -> [u8; 32] {
    let mut m1 = Md5::new();
    m1.update(key16);
    let first: [u8; 16] = m1.finalize().into();
    let mut m2 = Md5::new();
    m2.update(first);
    let second: [u8; 16] = m2.finalize().into();
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&first);
    out[16..].copy_from_slice(&second);
    out
}

struct Shake128MaskGen {
    reader: sha3::Shake128Reader,
    buf: [u8; 64],
    pos: usize,
}

impl Shake128MaskGen {
    fn new(seed: [u8; 16]) -> Self {
        use sha3::digest::{ExtendableOutput, Update, XofReader};
        let mut h = Shake128::default();
        h.update(&seed);
        let mut reader = h.finalize_xof();
        let mut buf = [0u8; 64];
        reader.read(&mut buf);
        Self { reader, buf, pos: 0 }
    }

    fn next_u16(&mut self) -> u16 {
        use sha3::digest::XofReader;
        if self.pos + 2 > self.buf.len() {
            self.reader.read(&mut self.buf);
            self.pos = 0;
        }
        let v = u16::from_be_bytes([self.buf[self.pos], self.buf[self.pos + 1]]);
        self.pos += 2;
        v
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VmessBodySecurity {
    Aes128Gcm,
    ChaCha20Poly1305,
    None,
}

pub async fn establish_vmess_aead_stream(
    mut inner: BoxedByteStream,
    uuid_str: &str,
    cipher_str: &str,
    chunk_masking: bool,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let uid = uuid::Uuid::parse_str(uuid_str.trim())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid VMess UUID: {e}")))?;
    let cmd_key = vmess_cmd_key(uid.as_bytes());

    let c_lower = cipher_str.trim().to_ascii_lowercase();
    let (sec_code, body_sec) = match c_lower.as_str() {
        "chacha20-poly1305" | "chacha20-ietf-poly1305" => (4u8, VmessBodySecurity::ChaCha20Poly1305),
        "none" | "zero" => (5u8, VmessBodySecurity::None),
        _ => (3u8, VmessBodySecurity::Aes128Gcm),
    };

    let mut req_body_key = [0u8; 16];
    let mut req_body_iv = [0u8; 16];
    rand::thread_rng().fill(&mut req_body_key);
    rand::thread_rng().fill(&mut req_body_iv);
    let resp_v: u8 = rand::thread_rng().gen();

    let opt_flags: u8 = 0x01 | (if chunk_masking { 0x04 } else { 0x00 });

    let mut plain_hdr = Vec::with_capacity(64);
    plain_hdr.push(1);
    plain_hdr.extend_from_slice(&req_body_iv);
    plain_hdr.extend_from_slice(&req_body_key);
    plain_hdr.push(resp_v);
    plain_hdr.push(opt_flags);
    plain_hdr.push(sec_code);
    plain_hdr.push(0x00);
    plain_hdr.push(0x01); // TCP
    target.encode_vless_addr(&mut plain_hdr);
    let fnv = fnv1a_32(&plain_hdr);
    plain_hdr.extend_from_slice(&fnv.to_be_bytes());

    let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let mut auth_plain = [0u8; 16];
    auth_plain[0..8].copy_from_slice(&ts.to_be_bytes());
    rand::thread_rng().fill(&mut auth_plain[8..12]);
    let crc = crc32fast::hash(&auth_plain[0..12]);
    auth_plain[12..16].copy_from_slice(&crc.to_be_bytes());

    let auth_key_full = vmess_kdf(&cmd_key, &[b"AES Auth ID Encryption"]);
    let aes128 = aes::Aes128::new_from_slice(&auth_key_full[..16]).unwrap();
    let mut auth_id = aes::Block::clone_from_slice(&auth_plain);
    aes128.encrypt_block(&mut auth_id);

    let mut conn_nonce = [0u8; 8];
    rand::thread_rng().fill(&mut conn_nonce);

    let len_key = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Key_Length", &auth_id, &conn_nonce]);
    let len_iv = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Nonce_Length", &auth_id, &conn_nonce]);
    let mut hdr_len_buf = (plain_hdr.len() as u16).to_be_bytes().to_vec();
    Aes128Gcm::new_from_slice(&len_key[..16])
        .unwrap()
        .encrypt_in_place(AesNonce::from_slice(&len_iv[..12]), &auth_id, &mut hdr_len_buf)
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "VMess len AEAD failed"))?;

    let payload_key = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Key", &auth_id, &conn_nonce]);
    let payload_iv = vmess_kdf(&cmd_key, &[b"VMess Header AEAD Nonce", &auth_id, &conn_nonce]);
    Aes128Gcm::new_from_slice(&payload_key[..16])
        .unwrap()
        .encrypt_in_place(AesNonce::from_slice(&payload_iv[..12]), &auth_id, &mut plain_hdr)
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "VMess header AEAD failed"))?;

    let mut wire_handshake = Vec::with_capacity(16 + hdr_len_buf.len() + 8 + plain_hdr.len());
    wire_handshake.extend_from_slice(&auth_id);
    wire_handshake.extend_from_slice(&hdr_len_buf);
    wire_handshake.extend_from_slice(&conn_nonce);
    wire_handshake.extend_from_slice(&plain_hdr);
    inner.write_all(&wire_handshake).await?;
    inner.flush().await?;

    let mut resp_key = [0u8; 16];
    let mut resp_iv = [0u8; 16];
    resp_key.copy_from_slice(&<Sha256 as Md5Digest>::digest(req_body_key)[..16]);
    resp_iv.copy_from_slice(&<Sha256 as Md5Digest>::digest(req_body_iv)[..16]);

    Ok(Box::new(VmessAeadStream {
        inner,
        sec: body_sec,
        req_key: req_body_key,
        req_iv: req_body_iv,
        resp_key,
        resp_iv,
        resp_v,
        tx_mask: if chunk_masking { Some(Shake128MaskGen::new(req_body_iv)) } else { None },
        rx_mask: if chunk_masking { Some(Shake128MaskGen::new(resp_iv)) } else { None },
        tx_count: 0,
        rx_count: 0,
        resp_hdr_verified: false,
        resp_hdr_len: None,
        pending_chunk_len: None,
        rx_raw: Vec::with_capacity(16384),
        rx_plain: Vec::new(),
        rx_pos: 0,
        tx_buf: Vec::new(),
        tx_pos: 0,
        eof: false,
    }))
}

struct VmessAeadStream {
    inner: BoxedByteStream,
    sec: VmessBodySecurity,
    req_key: [u8; 16],
    req_iv: [u8; 16],
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    resp_v: u8,
    tx_mask: Option<Shake128MaskGen>,
    rx_mask: Option<Shake128MaskGen>,
    tx_count: u16,
    rx_count: u16,
    resp_hdr_verified: bool,
    resp_hdr_len: Option<usize>,
    pending_chunk_len: Option<usize>,
    rx_raw: Vec<u8>,
    rx_plain: Vec<u8>,
    rx_pos: usize,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    eof: bool,
}

impl VmessAeadStream {
    fn body_nonce(count: u16, iv16: &[u8; 16]) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[0..2].copy_from_slice(&count.to_be_bytes());
        n[2..12].copy_from_slice(&iv16[2..12]);
        n
    }

    fn seal_body_chunk(&mut self, plain: &[u8]) -> io::Result<Vec<u8>> {
        let mut body = plain.to_vec();
        let nonce = Self::body_nonce(self.tx_count, &self.req_iv);
        self.tx_count = self.tx_count.wrapping_add(1);

        match self.sec {
            VmessBodySecurity::Aes128Gcm => {
                Aes128Gcm::new_from_slice(&self.req_key)
                    .unwrap()
                    .encrypt_in_place(AesNonce::from_slice(&nonce), b"", &mut body)
                    .map_err(|_| io::Error::new(io::ErrorKind::Other, "VMess body AES seal failed"))?;
            }
            VmessBodySecurity::ChaCha20Poly1305 => {
                let ck = vmess_chacha_key(&self.req_key);
                ChaCha20Poly1305::new_from_slice(&ck)
                    .unwrap()
                    .encrypt_in_place(ChaNonce::from_slice(&nonce), b"", &mut body)
                    .map_err(|_| io::Error::new(io::ErrorKind::Other, "VMess body ChaCha seal failed"))?;
            }
            VmessBodySecurity::None => {}
        }

        let mut wire_len = body.len() as u16;
        if let Some(m) = &mut self.tx_mask {
            wire_len ^= m.next_u16();
        }
        let mut frame = Vec::with_capacity(2 + body.len());
        frame.extend_from_slice(&wire_len.to_be_bytes());
        frame.extend_from_slice(&body);
        Ok(frame)
    }

    fn try_decode_rx(&mut self) -> io::Result<bool> {
        if !self.resp_hdr_verified {
            if self.resp_hdr_len.is_none() {
                if self.rx_raw.len() < 18 {
                    return Ok(false);
                }
                let mut len_ct = self.rx_raw[..18].to_vec();
                let lk = vmess_kdf(&self.resp_key, &[b"AEAD Resp Header Len Key"]);
                let liv = vmess_kdf(&self.resp_iv, &[b"AEAD Resp Header Len IV"]);
                Aes128Gcm::new_from_slice(&lk[..16])
                    .unwrap()
                    .decrypt_in_place(AesNonce::from_slice(&liv[..12]), b"", &mut len_ct)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "VMess resp len AEAD failed"))?;
                self.rx_raw.drain(..18);
                let hlen = u16::from_be_bytes([len_ct[0], len_ct[1]]) as usize;
                self.resp_hdr_len = Some(hlen);
            }
            let hlen = self.resp_hdr_len.unwrap();
            if self.rx_raw.len() < hlen + 16 {
                return Ok(false);
            }
            let mut hdr_ct: Vec<u8> = self.rx_raw.drain(..hlen + 16).collect();
            let hk = vmess_kdf(&self.resp_key, &[b"AEAD Resp Header Key"]);
            let hiv = vmess_kdf(&self.resp_iv, &[b"AEAD Resp Header IV"]);
            Aes128Gcm::new_from_slice(&hk[..16])
                .unwrap()
                .decrypt_in_place(AesNonce::from_slice(&hiv[..12]), b"", &mut hdr_ct)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "VMess resp header AEAD failed"))?;
            if hdr_ct.len() < 4 || hdr_ct[0] != self.resp_v {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "VMess resp_v verification mismatch"));
            }
            self.resp_hdr_verified = true;
        }

        if self.pending_chunk_len.is_none() {
            if self.rx_raw.len() < 2 {
                return Ok(false);
            }
            let mut clen = u16::from_be_bytes([self.rx_raw[0], self.rx_raw[1]]);
            self.rx_raw.drain(..2);
            if let Some(m) = &mut self.rx_mask {
                clen ^= m.next_u16();
            }
            self.pending_chunk_len = Some(clen as usize);
        }

        let clen = self.pending_chunk_len.unwrap();
        if self.sec == VmessBodySecurity::None {
            if clen == 0 {
                self.eof = true;
                self.pending_chunk_len = None;
                return Ok(true);
            }
            if self.rx_raw.len() < clen {
                return Ok(false);
            }
            let plain: Vec<u8> = self.rx_raw.drain(..clen).collect();
            self.pending_chunk_len = None;
            self.rx_plain.extend_from_slice(&plain);
            return Ok(true);
        }

        if clen < 16 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "VMess AEAD chunk < 16B"));
        }
        if self.rx_raw.len() < clen {
            return Ok(false);
        }
        let mut ct: Vec<u8> = self.rx_raw.drain(..clen).collect();
        self.pending_chunk_len = None;
        let nonce = Self::body_nonce(self.rx_count, &self.resp_iv);
        self.rx_count = self.rx_count.wrapping_add(1);

        match self.sec {
            VmessBodySecurity::Aes128Gcm => {
                Aes128Gcm::new_from_slice(&self.resp_key)
                    .unwrap()
                    .decrypt_in_place(AesNonce::from_slice(&nonce), b"", &mut ct)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "VMess body AES open failed"))?;
            }
            VmessBodySecurity::ChaCha20Poly1305 => {
                let ck = vmess_chacha_key(&self.resp_key);
                ChaCha20Poly1305::new_from_slice(&ck)
                    .unwrap()
                    .decrypt_in_place(ChaNonce::from_slice(&nonce), b"", &mut ct)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "VMess body ChaCha open failed"))?;
            }
            VmessBodySecurity::None => {}
        }

        if ct.is_empty() {
            self.eof = true;
        } else {
            self.rx_plain.extend_from_slice(&ct);
        }
        Ok(true)
    }
}

impl AsyncRead for VmessAeadStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.rx_pos < self.rx_plain.len() {
                let avail = &self.rx_plain[self.rx_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                self.rx_pos += n;
                if self.rx_pos == self.rx_plain.len() {
                    self.rx_plain.clear();
                    self.rx_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            if self.try_decode_rx()? {
                continue;
            }
            let mut tmp = [0u8; 8192];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    self.rx_raw.extend_from_slice(filled);
                }
                other => return other,
            }
        }
    }
}

impl AsyncWrite for VmessAeadStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        while self.tx_pos < self.tx_buf.len() {
            let s = &mut *self;
            match Pin::new(&mut s.inner).poll_write(cx, &s.tx_buf[s.tx_pos..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => s.tx_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_buf.clear();
        self.tx_pos = 0;
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = src.len().min(16384);
        self.tx_buf = self.seal_body_chunk(&src[..take])?;
        while self.tx_pos < self.tx_buf.len() {
            let s = &mut *self;
            match Pin::new(&mut s.inner).poll_write(cx, &s.tx_buf[s.tx_pos..]) {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => s.tx_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => break,
            }
        }
        if self.tx_pos == self.tx_buf.len() {
            self.tx_buf.clear();
            self.tx_pos = 0;
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tx_pos < self.tx_buf.len() {
            let s = &mut *self;
            match Pin::new(&mut s.inner).poll_write(cx, &s.tx_buf[s.tx_pos..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => s.tx_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_buf.clear();
        self.tx_pos = 0;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Ok(eof_chunk) = self.seal_body_chunk(&[]) {
            let _ = Pin::new(&mut self.inner).poll_write(cx, &eof_chunk);
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in data {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

// ============================================================================
// 4. Shadowsocks Classic AEAD & SIP022 (`2022-blake3-*`) Stream
// ============================================================================
#[derive(Clone, Copy)]
enum SsCipherAlgo {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

enum SsActiveCipher {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
}

impl SsActiveCipher {
    fn new(algo: SsCipherAlgo, subkey: &[u8]) -> Self {
        match algo {
            SsCipherAlgo::Aes128Gcm => Self::Aes128(Box::new(Aes128Gcm::new_from_slice(&subkey[..16]).unwrap())),
            SsCipherAlgo::Aes256Gcm => Self::Aes256(Box::new(Aes256Gcm::new_from_slice(&subkey[..32]).unwrap())),
            SsCipherAlgo::ChaCha20Poly1305 => {
                Self::ChaCha(Box::new(ChaCha20Poly1305::new_from_slice(&subkey[..32]).unwrap()))
            }
        }
    }

    fn seal(&self, nonce: &[u8; 12], buf: &mut Vec<u8>) -> io::Result<()> {
        match self {
            SsActiveCipher::Aes128(c) => c
                .encrypt_in_place(AesNonce::from_slice(nonce), b"", buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS AES128 seal failed")),
            SsActiveCipher::Aes256(c) => c
                .encrypt_in_place(AesNonce::from_slice(nonce), b"", buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS AES256 seal failed")),
            SsActiveCipher::ChaCha(c) => c
                .encrypt_in_place(ChaNonce::from_slice(nonce), b"", buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS ChaCha seal failed")),
        }
    }

    fn open(&self, nonce: &[u8; 12], buf: &mut Vec<u8>) -> io::Result<()> {
        match self {
            SsActiveCipher::Aes128(c) => c
                .decrypt_in_place(AesNonce::from_slice(nonce), b"", buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS AES128 open failed")),
            SsActiveCipher::Aes256(c) => c
                .decrypt_in_place(AesNonce::from_slice(nonce), b"", buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS AES256 open failed")),
            SsActiveCipher::ChaCha(c) => c
                .decrypt_in_place(ChaNonce::from_slice(nonce), b"", buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS ChaCha open failed")),
        }
    }
}

pub fn ss_derive_master_key(password_or_b64: &str, key_len: usize, is_2022: bool) -> io::Result<Vec<u8>> {
    if is_2022 {
        let leaf_secret = password_or_b64.trim().rsplit(':').next().unwrap_or(password_or_b64.trim()).trim();
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD
            .decode(leaf_secret)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(leaf_secret))
        {
            if decoded.len() == key_len {
                return Ok(decoded);
            }
        }
        return Ok(blake3::hash(leaf_secret.as_bytes()).as_bytes()[..key_len].to_vec());
    }
    let mut derived = Vec::with_capacity(32);
    let mut prev = Vec::new();
    while derived.len() < key_len {
        let mut md5 = Md5::new();
        md5.update(&prev);
        md5.update(password_or_b64.as_bytes());
        prev = md5.finalize().to_vec();
        derived.extend_from_slice(&prev);
    }
    derived.truncate(key_len);
    Ok(derived)
}

pub fn ss_derive_session_subkey(master_key: &[u8], salt: &[u8], is_2022: bool) -> Vec<u8> {
    if is_2022 {
        let mut mat = Vec::with_capacity(master_key.len() + salt.len());
        mat.extend_from_slice(master_key);
        mat.extend_from_slice(salt);
        let out = blake3::derive_key("shadowsocks 2022 session subkey", &mat);
        mat.zeroize();
        out[..master_key.len()].to_vec()
    } else {
        let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
        let mut sub = vec![0u8; master_key.len()];
        hk.expand(b"ss-subkey", &mut sub).expect("HKDF-SHA1 ss-subkey");
        sub
    }
}

#[inline]
fn increment_le_nonce(nonce: &mut [u8; 12]) {
    for b in nonce.iter_mut() {
        let (next, carry) = b.overflowing_add(1);
        *b = next;
        if !carry {
            break;
        }
    }
}

pub struct ShadowsocksAeadStream {
    inner: BoxedByteStream,
    algo: SsCipherAlgo,
    salt_len: usize,
    master_key: Vec<u8>,
    is_2022: bool,
    is_server_side: bool,
    local_tx_salt: Vec<u8>,
    peer_rx_salt: Vec<u8>,
    tx_cipher: SsActiveCipher,
    tx_nonce: [u8; 12],
    tx_buf: Vec<u8>,
    tx_cursor: usize,
    pending_addr_hdr: Option<Vec<u8>>,
    tx_2022_srv_hdr_sent: bool,
    rx_cipher: Option<SsActiveCipher>,
    rx_nonce: [u8; 12],
    rx_2022_hdr_done: bool,
    rx_2022_srv_var_len: Option<usize>,
    rx_raw: Vec<u8>,
    rx_plain: Vec<u8>,
    rx_cursor: usize,
    rx_expect_payload_len: Option<usize>,
}

impl ShadowsocksAeadStream {
    fn parse_algo(cipher_name: &str) -> (SsCipherAlgo, usize) {
        let c = cipher_name.to_ascii_lowercase();
        if c.contains("chacha20") {
            (SsCipherAlgo::ChaCha20Poly1305, 32)
        } else if c.contains("128") {
            (SsCipherAlgo::Aes128Gcm, 16)
        } else {
            (SsCipherAlgo::Aes256Gcm, 32)
        }
    }

    pub fn establish(
        inner: BoxedByteStream,
        cipher_name: &str,
        secret: &str,
        target: &ProxyTargetAddr,
        is_2022: bool,
    ) -> io::Result<Self> {
        let (algo, key_len) = Self::parse_algo(cipher_name);
        let master_key = ss_derive_master_key(secret, key_len, is_2022)?;
        let mut tx_salt = vec![0u8; key_len];
        rand::thread_rng().fill(&mut tx_salt[..]);
        let tx_subkey = ss_derive_session_subkey(&master_key, &tx_salt, is_2022);
        let tx_cipher = SsActiveCipher::new(algo, &tx_subkey);

        let mut addr_hdr = Vec::with_capacity(64);
        target.encode_socks_addr(&mut addr_hdr);

        Ok(Self {
            inner,
            algo,
            salt_len: key_len,
            master_key,
            is_2022,
            is_server_side: false,
            local_tx_salt: tx_salt.clone(),
            peer_rx_salt: Vec::new(),
            tx_cipher,
            tx_nonce: [0u8; 12],
            tx_buf: Vec::with_capacity(16384),
            tx_cursor: 0,
            pending_addr_hdr: Some(addr_hdr),
            tx_2022_srv_hdr_sent: false,
            rx_cipher: None,
            rx_nonce: [0u8; 12],
            rx_2022_hdr_done: false,
            rx_2022_srv_var_len: None,
            rx_raw: Vec::with_capacity(16384),
            rx_plain: Vec::new(),
            rx_cursor: 0,
            rx_expect_payload_len: None,
        })
    }

    pub fn new_server_side(inner: BoxedByteStream, cipher_name: &str, secret: &str, is_2022: bool) -> io::Result<Self> {
        let (algo, key_len) = Self::parse_algo(cipher_name);
        let master_key = ss_derive_master_key(secret, key_len, is_2022)?;
        let mut tx_salt = vec![0u8; key_len];
        rand::thread_rng().fill(&mut tx_salt[..]);
        let tx_subkey = ss_derive_session_subkey(&master_key, &tx_salt, is_2022);
        let tx_cipher = SsActiveCipher::new(algo, &tx_subkey);
        Ok(Self {
            inner,
            algo,
            salt_len: key_len,
            master_key,
            is_2022,
            is_server_side: true,
            local_tx_salt: tx_salt.clone(),
            peer_rx_salt: Vec::new(),
            tx_cipher,
            tx_nonce: [0u8; 12],
            tx_buf: tx_salt,
            tx_cursor: 0,
            pending_addr_hdr: None,
            tx_2022_srv_hdr_sent: false,
            rx_cipher: None,
            rx_nonce: [0u8; 12],
            rx_2022_hdr_done: false,
            rx_2022_srv_var_len: None,
            rx_raw: Vec::with_capacity(16384),
            rx_plain: Vec::new(),
            rx_cursor: 0,
            rx_expect_payload_len: None,
        })
    }

    fn seal_sip022_client_request(&mut self, addr_hdr: &[u8], init_payload: &[u8]) -> io::Result<()> {
        let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        // Per SIP022 §3.1.3: padding MUST be > 0 if initial payload is empty; 0 otherwise
        let pad_len: usize = if init_payload.is_empty() { 32 } else { 0 };
        let mut var_hdr = Vec::with_capacity(addr_hdr.len() + 2 + pad_len + init_payload.len() + 16);
        var_hdr.extend_from_slice(addr_hdr);
        var_hdr.extend_from_slice(&(pad_len as u16).to_be_bytes());
        if pad_len > 0 {
            var_hdr.resize(var_hdr.len() + pad_len, 0);
        }
        var_hdr.extend_from_slice(init_payload);

        let mut fixed_hdr = Vec::with_capacity(11 + 16);
        fixed_hdr.push(0x00); // HeaderTypeClientStream = 0
        fixed_hdr.extend_from_slice(&now_secs.to_be_bytes());
        fixed_hdr.extend_from_slice(&(var_hdr.len() as u16).to_be_bytes());

        self.tx_cipher.seal(&self.tx_nonce, &mut fixed_hdr)?;
        increment_le_nonce(&mut self.tx_nonce);

        self.tx_cipher.seal(&self.tx_nonce, &mut var_hdr)?;
        increment_le_nonce(&mut self.tx_nonce);

        self.tx_buf.extend_from_slice(&fixed_hdr);
        self.tx_buf.extend_from_slice(&var_hdr);
        Ok(())
    }

    fn seal_sip022_server_first_response(&mut self, first_payload: &[u8]) -> io::Result<()> {
        let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let mut resp_hdr = Vec::with_capacity(11 + self.salt_len + 16);
        resp_hdr.push(0x01); // HeaderTypeServerStream = 1
        resp_hdr.extend_from_slice(&now_secs.to_be_bytes());
        if self.peer_rx_salt.len() == self.salt_len {
            resp_hdr.extend_from_slice(&self.peer_rx_salt);
        } else {
            resp_hdr.resize(resp_hdr.len() + self.salt_len, 0);
        }
        resp_hdr.extend_from_slice(&(first_payload.len() as u16).to_be_bytes());

        self.tx_cipher.seal(&self.tx_nonce, &mut resp_hdr)?;
        increment_le_nonce(&mut self.tx_nonce);

        let mut data_block = first_payload.to_vec();
        self.tx_cipher.seal(&self.tx_nonce, &mut data_block)?;
        increment_le_nonce(&mut self.tx_nonce);

        self.tx_buf.extend_from_slice(&resp_hdr);
        self.tx_buf.extend_from_slice(&data_block);
        self.tx_2022_srv_hdr_sent = true;
        Ok(())
    }

    fn seal_chunk(&mut self, plain_chunk: &[u8]) -> io::Result<()> {
        let max_mask = if self.is_2022 { 0xffff } else { 0x3fff };
        let len = (plain_chunk.len() & max_mask) as u16;
        let mut len_block = len.to_be_bytes().to_vec();
        self.tx_cipher.seal(&self.tx_nonce, &mut len_block)?;
        increment_le_nonce(&mut self.tx_nonce);

        let mut data_block = plain_chunk[..len as usize].to_vec();
        self.tx_cipher.seal(&self.tx_nonce, &mut data_block)?;
        increment_le_nonce(&mut self.tx_nonce);

        self.tx_buf.extend_from_slice(&len_block);
        self.tx_buf.extend_from_slice(&data_block);
        Ok(())
    }

    fn try_open_rx(&mut self) -> io::Result<bool> {
        if self.rx_cipher.is_none() {
            if self.rx_raw.len() < self.salt_len {
                return Ok(false);
            }
            let rx_salt: Vec<u8> = self.rx_raw.drain(..self.salt_len).collect();
            let sub = ss_derive_session_subkey(&self.master_key, &rx_salt, self.is_2022);
            self.peer_rx_salt = rx_salt;
            self.rx_cipher = Some(SsActiveCipher::new(self.algo, &sub));
        }

        let cipher = self.rx_cipher.as_ref().unwrap();

        if self.is_2022 && !self.rx_2022_hdr_done {
            if !self.is_server_side {
                // Client reading SIP022 Response Fixed Header: [0x01 | ts(8B) | req_salt(salt_len) | len(2B)] + 16B tag
                let fixed_ct_len = 11 + self.salt_len + 16;
                if self.rx_raw.len() < fixed_ct_len {
                    return Ok(false);
                }
                let mut hdr_ct: Vec<u8> = self.rx_raw.drain(..fixed_ct_len).collect();
                cipher.open(&self.rx_nonce, &mut hdr_ct)?;
                increment_le_nonce(&mut self.rx_nonce);
                if hdr_ct[0] != 0x01 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "SIP022 response header type != 1"));
                }
                let srv_ts = u64::from_be_bytes([
                    hdr_ct[1], hdr_ct[2], hdr_ct[3], hdr_ct[4],
                    hdr_ct[5], hdr_ct[6], hdr_ct[7], hdr_ct[8],
                ]);
                let now_ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
                if now_ts.abs_diff(srv_ts) > 30 {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SIP022 response timestamp outside ±30s window"));
                }
                if &hdr_ct[9..9 + self.salt_len] != self.local_tx_salt.as_slice() {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SIP022 response salt mismatch"));
                }
                let first_plen = u16::from_be_bytes([hdr_ct[9 + self.salt_len], hdr_ct[10 + self.salt_len]]) as usize;
                self.rx_2022_hdr_done = true;
                self.rx_expect_payload_len = Some(first_plen);
            } else {
                // Server reading SIP022 Client Request Fixed + Variable Headers
                if self.rx_2022_srv_var_len.is_none() {
                    if self.rx_raw.len() < 27 {
                        return Ok(false);
                    }
                    let mut f_ct: Vec<u8> = self.rx_raw.drain(..27).collect();
                    cipher.open(&self.rx_nonce, &mut f_ct)?;
                    increment_le_nonce(&mut self.rx_nonce);
                    if f_ct[0] != 0x00 {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "SIP022 request header type != 0"));
                    }
                    let vlen = u16::from_be_bytes([f_ct[9], f_ct[10]]) as usize;
                    self.rx_2022_srv_var_len = Some(vlen);
                }
                let vlen = self.rx_2022_srv_var_len.unwrap();
                if self.rx_raw.len() < vlen + 16 {
                    return Ok(false);
                }
                let mut v_ct: Vec<u8> = self.rx_raw.drain(..vlen + 16).collect();
                cipher.open(&self.rx_nonce, &mut v_ct)?;
                increment_le_nonce(&mut self.rx_nonce);
                self.rx_2022_srv_var_len = None;
                self.rx_2022_hdr_done = true;

                // Strip 2B pad_len + padding between SOCKS target addr and initial payload
                let alen = match v_ct.first().copied() {
                    Some(0x01) if v_ct.len() >= 9 => 7,
                    Some(0x04) if v_ct.len() >= 21 => 19,
                    Some(0x03) if v_ct.len() >= 2 && v_ct.len() >= 6 + (v_ct[1] as usize) => 4 + (v_ct[1] as usize),
                    _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "SIP022 bad SOCKS ATYP")),
                };
                if alen + 2 > v_ct.len() {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "SIP022 truncated padding header"));
                }
                let pad_len = u16::from_be_bytes([v_ct[alen], v_ct[alen + 1]]) as usize;
                if alen + 2 + pad_len > v_ct.len() {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "SIP022 pad_len exceeds variable header"));
                }
                self.rx_plain.extend_from_slice(&v_ct[..alen]);
                if alen + 2 + pad_len < v_ct.len() {
                    self.rx_plain.extend_from_slice(&v_ct[alen + 2 + pad_len..]);
                }
                return Ok(true);
            }
        }

        if self.rx_expect_payload_len.is_none() {
            if self.rx_raw.len() < 18 {
                return Ok(false);
            }
            let mut len_ct = self.rx_raw[..18].to_vec();
            cipher.open(&self.rx_nonce, &mut len_ct)?;
            increment_le_nonce(&mut self.rx_nonce);
            self.rx_raw.drain(..18);
            let mask = if self.is_2022 { 0xffff } else { 0x3fff };
            let plen = (u16::from_be_bytes([len_ct[0], len_ct[1]]) & mask) as usize;
            self.rx_expect_payload_len = Some(plen);
        }

        let plen = self.rx_expect_payload_len.unwrap();
        if self.rx_raw.len() < plen + 16 {
            return Ok(false);
        }
        let mut data_ct: Vec<u8> = self.rx_raw.drain(..plen + 16).collect();
        cipher.open(&self.rx_nonce, &mut data_ct)?;
        increment_le_nonce(&mut self.rx_nonce);
        self.rx_expect_payload_len = None;
        self.rx_plain.extend_from_slice(&data_ct);
        Ok(true)
    }
}

impl Drop for ShadowsocksAeadStream {
    fn drop(&mut self) {
        self.master_key.zeroize();
    }
}

impl AsyncRead for ShadowsocksAeadStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.rx_cursor < self.rx_plain.len() {
                let avail = &self.rx_plain[self.rx_cursor..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                self.rx_cursor += n;
                if self.rx_cursor == self.rx_plain.len() {
                    self.rx_plain.clear();
                    self.rx_cursor = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.try_open_rx()? {
                continue;
            }
            let mut tmp = [0u8; 8192];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    self.rx_raw.extend_from_slice(filled);
                }
                other => return other,
            }
        }
    }
}

impl AsyncWrite for ShadowsocksAeadStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        while self.tx_cursor < self.tx_buf.len() {
            let s = &mut *self;
            match Pin::new(&mut s.inner).poll_write(cx, &s.tx_buf[s.tx_cursor..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => s.tx_cursor += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_buf.clear();
        self.tx_cursor = 0;

        let take = src.len().min(0x3f00);
        if let Some(mut addr_hdr) = self.pending_addr_hdr.take() {
            let salt_prefix = self.local_tx_salt.clone();
            self.tx_buf.extend_from_slice(&salt_prefix);
            if self.is_2022 {
                self.seal_sip022_client_request(&addr_hdr, &src[..take])?;
            } else {
                addr_hdr.extend_from_slice(&src[..take]);
                self.seal_chunk(&addr_hdr)?;
            }
        } else if self.is_2022 && self.is_server_side && !self.tx_2022_srv_hdr_sent {
            self.seal_sip022_server_first_response(&src[..take])?;
        } else {
            self.seal_chunk(&src[..take])?;
        }

        while self.tx_cursor < self.tx_buf.len() {
            let s = &mut *self;
            match Pin::new(&mut s.inner).poll_write(cx, &s.tx_buf[s.tx_cursor..]) {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => s.tx_cursor += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => break,
            }
        }
        if self.tx_cursor == self.tx_buf.len() {
            self.tx_buf.clear();
            self.tx_cursor = 0;
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(addr_hdr) = self.pending_addr_hdr.take() {
            if self.is_2022 {
                self.seal_sip022_client_request(&addr_hdr, &[])?;
            } else {
                self.seal_chunk(&addr_hdr)?;
            }
        }
        while self.tx_cursor < self.tx_buf.len() {
            let s = &mut *self;
            match Pin::new(&mut s.inner).poll_write(cx, &s.tx_buf[s.tx_cursor..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => s.tx_cursor += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_buf.clear();
        self.tx_cursor = 0;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ============================================================================
// 5. QUIC Protocols: Hysteria v1, Hysteria2 (HTTP/3 `/auth` + `0x401`), TUIC v5
// ============================================================================
struct QuinnBiStreamAdapter {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl AsyncRead for QuinnBiStreamAdapter {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuinnBiStreamAdapter {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.send).poll_write(cx, src) {
            Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

fn push_quic_varint(out: &mut Vec<u8>, v: usize) {
    if v < 64 {
        out.push(v as u8);
    } else if v < 16384 {
        out.extend_from_slice(&((0x4000u16) | (v as u16)).to_be_bytes());
    } else {
        out.extend_from_slice(&((0x8000_0000u32) | (v as u32)).to_be_bytes());
    }
}

pub fn salamander_obfuscate_packet(psk: &[u8], plain: &[u8]) -> Vec<u8> {
    use blake2::digest::{Update, VariableOutput};
    use blake2::Blake2bVar;
    let mut salt = [0u8; 8];
    rand::thread_rng().fill(&mut salt);
    let mut hasher = Blake2bVar::new(32).unwrap();
    hasher.update(psk);
    hasher.update(&salt);
    let mut key32 = [0u8; 32];
    hasher.finalize_variable(&mut key32).unwrap();

    let mut out = Vec::with_capacity(8 + plain.len());
    out.extend_from_slice(&salt);
    for (i, &b) in plain.iter().enumerate() {
        out.push(b ^ key32[i & 31]);
    }
    out
}

pub fn salamander_deobfuscate_packet(psk: &[u8], wire: &[u8]) -> Option<Vec<u8>> {
    use blake2::digest::{Update, VariableOutput};
    use blake2::Blake2bVar;
    if wire.len() <= 8 {
        return None;
    }
    let salt = &wire[..8];
    let mut hasher = Blake2bVar::new(32).unwrap();
    hasher.update(psk);
    hasher.update(salt);
    let mut key32 = [0u8; 32];
    hasher.finalize_variable(&mut key32).unwrap();

    let mut out = Vec::with_capacity(wire.len() - 8);
    for (i, &b) in wire[8..].iter().enumerate() {
        out.push(b ^ key32[i & 31]);
    }
    Some(out)
}

/// Hysteria 2 Official "Gecko" Long-Header Handshake Fragmentation Obfuscation:
/// Splits Long-Header (`pkt[0] & 0x80 != 0`) QUIC packets into `3` randomly padded Gecko frames
/// `[0x80 | msgID(1B) | (chunkIdx<<4)|totalChunks(1B) | padLen(2B BE) | pad | chunk]` before Salamander XOR.
pub fn gecko_fragment_quic_packet(pkt: &[u8], msg_id: u8) -> Vec<Vec<u8>> {
    if pkt.is_empty() || (pkt[0] & 0x80) == 0 || pkt.len() < 48 {
        return vec![pkt.to_vec()];
    }
    let total_chunks: usize = 3;
    let base_sz = pkt.len() / total_chunks;
    let mut out = Vec::with_capacity(total_chunks);
    let mut cursor = 0usize;
    for idx in 0..total_chunks {
        let end = if idx + 1 == total_chunks {
            pkt.len()
        } else {
            (cursor + base_sz).min(pkt.len())
        };
        let chunk = &pkt[cursor..end];
        cursor = end;
        let pad_len: usize = rand::thread_rng().gen_range(16..=96);
        let mut frame = Vec::with_capacity(5 + pad_len + chunk.len());
        frame.push(0x80);
        frame.push(msg_id);
        frame.push(((idx as u8) << 4) | (total_chunks as u8));
        frame.extend_from_slice(&(pad_len as u16).to_be_bytes());
        let pad_start = frame.len();
        frame.resize(pad_start + pad_len, 0);
        rand::thread_rng().fill(&mut frame[pad_start..pad_start + pad_len]);
        frame.extend_from_slice(chunk);
        out.push(frame);
    }
    out
}

struct GeckoBucket {
    created: std::time::Instant,
    total: u8,
    parts: [Option<Vec<u8>>; 8],
}

struct GeckoReassembler {
    buckets: std::collections::HashMap<u8, GeckoBucket>,
}

impl GeckoReassembler {
    fn new() -> Self {
        Self {
            buckets: std::collections::HashMap::new(),
        }
    }

    fn feed(&mut self, plain: Vec<u8>) -> Option<Vec<u8>> {
        if plain.is_empty() {
            return None;
        }
        if (plain[0] & 0x80) == 0 {
            return Some(plain);
        }
        if plain.len() < 5 || plain[0] != 0x80 {
            return None;
        }
        let msg_id = plain[1];
        let idx = (plain[2] >> 4) as usize;
        let total = plain[2] & 0x0f;
        if !(2..=8).contains(&total) || idx >= (total as usize) {
            return None;
        }
        let pad_len = u16::from_be_bytes([plain[3], plain[4]]) as usize;
        if 5 + pad_len > plain.len() {
            return None;
        }
        let chunk = plain[5 + pad_len..].to_vec();

        if self.buckets.len() >= 64 {
            self.buckets.retain(|_, b| b.created.elapsed() < std::time::Duration::from_secs(5));
            if self.buckets.len() >= 64 {
                self.buckets.clear();
            }
        }
        let entry = self.buckets.entry(msg_id).or_insert_with(|| GeckoBucket {
            created: std::time::Instant::now(),
            total,
            parts: Default::default(),
        });
        if entry.total != total {
            self.buckets.remove(&msg_id);
            return None;
        }
        entry.parts[idx] = Some(chunk);
        if (0..(total as usize)).all(|i| entry.parts[i].is_some()) {
            let b = self.buckets.remove(&msg_id)?;
            let mut full = Vec::new();
            for i in 0..(total as usize) {
                if let Some(p) = &b.parts[i] {
                    full.extend_from_slice(p);
                }
            }
            return Some(full);
        }
        None
    }
}

async fn spawn_salamander_udp_bridge(
    remote_sa: SocketAddr,
    psk: String,
    enable_gecko: bool,
) -> io::Result<(std::net::UdpSocket, SocketAddr)> {
    let local_bridge = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let bridge_sa = local_bridge.local_addr()?;
    let quinn_sock = std::net::UdpSocket::bind("127.0.0.1:0")?;
    quinn_sock.set_nonblocking(true)?;
    let quinn_local_sa = quinn_sock.local_addr()?;

    let remote_udp = Arc::new(crate::carriers::dial_protected_udp(remote_sa.is_ipv6(), Some(0x1a71))?);
    remote_udp.connect(remote_sa).await?;
    let local_arc = Arc::new(local_bridge);
    let psk_bytes = Arc::new(psk.into_bytes());

    let l_tx = local_arc.clone();
    let r_tx = remote_udp.clone();
    let k_tx = psk_bytes.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let mut msg_seq: u8 = rand::thread_rng().gen();
        while let Ok(Ok((n, peer))) = tokio::time::timeout(std::time::Duration::from_secs(120), l_tx.recv_from(&mut buf)).await {
            if peer == quinn_local_sa && n > 0 {
                if enable_gecko && (buf[0] & 0x80) != 0 {
                    msg_seq = msg_seq.wrapping_add(1);
                    for g_frame in gecko_fragment_quic_packet(&buf[..n], msg_seq) {
                        let obfs = salamander_obfuscate_packet(&k_tx, &g_frame);
                        if r_tx.send(&obfs).await.is_err() {
                            return;
                        }
                    }
                } else {
                    let obfs = salamander_obfuscate_packet(&k_tx, &buf[..n]);
                    if r_tx.send(&obfs).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let mut gecko_rx = GeckoReassembler::new();
        while let Ok(Ok(n)) = tokio::time::timeout(std::time::Duration::from_secs(120), remote_udp.recv(&mut buf)).await {
            if let Some(plain) = salamander_deobfuscate_packet(&psk_bytes, &buf[..n]) {
                let maybe_quic = if enable_gecko {
                    gecko_rx.feed(plain)
                } else {
                    Some(plain)
                };
                if let Some(q_pkt) = maybe_quic {
                    if local_arc.send_to(&q_pkt, quinn_local_sa).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    Ok((quinn_sock, bridge_sa))
}

#[allow(dead_code)]
pub(crate) async fn open_quic_connection(
    server_sa: SocketAddr,
    sni: &str,
    alpn: &[u8],
    skip_verify: bool,
) -> io::Result<quinn::Connection> {
    open_quic_connection_ext(server_sa, sni, alpn, None, skip_verify).await
}

fn build_high_throughput_quinn_transport() -> Arc<quinn::TransportConfig> {
    static TRANSPORT: std::sync::OnceLock<Arc<quinn::TransportConfig>> = std::sync::OnceLock::new();
    TRANSPORT
        .get_or_init(|| {
            let mut tc = quinn::TransportConfig::default();
            tc.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
            tc.stream_receive_window((8 * 1024 * 1024u32).into());
            tc.receive_window((32 * 1024 * 1024u32).into());
            tc.send_window(16 * 1024 * 1024);
            tc.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
            tc.datagram_send_buffer_size(4 * 1024 * 1024);
            tc.keep_alive_interval(Some(std::time::Duration::from_secs(15)));
            Arc::new(tc)
        })
        .clone()
}

pub(crate) async fn open_quic_endpoint_and_conn(
    server_sa: SocketAddr,
    sni: &str,
    alpn: &[u8],
    salamander_psk: Option<&str>,
    skip_verify: bool,
) -> io::Result<(quinn::Endpoint, quinn::Connection)> {
    open_quic_endpoint_and_conn_ext(server_sa, sni, alpn, salamander_psk, false, skip_verify).await
}

pub(crate) async fn open_quic_endpoint_and_conn_ext(
    server_sa: SocketAddr,
    sni: &str,
    alpn: &[u8],
    salamander_psk: Option<&str>,
    enable_gecko: bool,
    skip_verify: bool,
) -> io::Result<(quinn::Endpoint, quinn::Connection)> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = if skip_verify {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(QuicSkipVerifier))
            .with_no_client_auth()
    } else {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(crate::carriers::shared_root_cert_store())
            .with_no_client_auth()
    };
    let parsed_alpns: Vec<Vec<u8>> = std::str::from_utf8(alpn)
        .ok()
        .map(|s| {
            s.split(',')
                .map(|item| item.trim().as_bytes().to_vec())
                .filter(|v| !v.is_empty())
                .collect()
        })
        .filter(|v: &Vec<Vec<u8>>| !v.is_empty())
        .unwrap_or_else(|| vec![alpn.to_vec()]);
    tls_cfg.alpn_protocols = parsed_alpns;
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    client_cfg.transport_config(build_high_throughput_quinn_transport());

    let (std_udp, target_sa) = if let Some(psk) = salamander_psk.filter(|s| !s.is_empty()) {
        spawn_salamander_udp_bridge(server_sa, psk.to_string(), enable_gecko).await?
    } else {
        let prot_udp = crate::carriers::dial_protected_udp(server_sa.is_ipv6(), Some(0x1a71))?;
        (prot_udp.into_std()?, server_sa)
    };

    let mut ep = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        std_udp,
        Arc::new(quinn::TokioRuntime),
    )?;
    ep.set_default_client_config(client_cfg);
    let fallback_ip_str = server_sa.ip().to_string();
    let clean_sni = sni.trim().trim_matches(['[', ']']);
    let quic_sni = if clean_sni.is_empty() {
        fallback_ip_str.as_str()
    } else {
        clean_sni
    };
    let conn = ep
        .connect(target_sa, quic_sni)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, e.to_string()))?;
    Ok((ep, conn))
}

#[allow(dead_code)]
pub(crate) async fn open_quic_connection_ext(
    server_sa: SocketAddr,
    sni: &str,
    alpn: &[u8],
    salamander_psk: Option<&str>,
    skip_verify: bool,
) -> io::Result<quinn::Connection> {
    let (_ep, conn) = open_quic_endpoint_and_conn(server_sa, sni, alpn, salamander_psk, skip_verify).await?;
    Ok(conn)
}

#[derive(Debug)]
struct QuicSkipVerifier;
impl rustls::client::danger::ServerCertVerifier for QuicSkipVerifier {
    fn verify_server_cert(
        &self,
        _ee: &rustls::pki_types::CertificateDer<'_>,
        _inter: &[rustls::pki_types::CertificateDer<'_>],
        _sni: &ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &rustls::pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _m: &[u8],
        _c: &rustls::pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    #[allow(deprecated)]
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Hysteria v1 QUIC protocol (`ALPN = "hysteria"`):
/// Auth control bi-stream `[ver=3(1B) | up_bps(8B BE) | down_bps(8B BE) | auth_len(2B BE) | auth]`
/// followed by TCP stream `[proto=0x01 | host_len(2B BE) | host | port(2B BE) | pad_len(2B BE)]`.
pub(crate) async fn dial_authenticated_hysteria_v1_quic(
    server_sa: SocketAddr,
    sni: &str,
    alpn_str: &str,
    up_bps: u64,
    down_bps: u64,
    auth_str: &str,
    skip_verify: bool,
) -> io::Result<quinn::Connection> {
    let key: QuicMuxKey = (
        server_sa,
        format!("{sni}|{alpn_str}"),
        auth_str.to_string(),
        format!("{up_bps}:{down_bps}"),
        skip_verify,
    );
    let pool = HY1_MUX_POOL.get_or_init(|| tokio::sync::Mutex::new(std::collections::HashMap::new()));
    {
        let mut guard = pool.lock().await;
        if let Some((_, existing)) = guard.get(&key) {
            if existing.close_reason().is_none() {
                return Ok(existing.clone());
            }
            guard.remove(&key);
        }
    }
    let (ep, conn) = open_quic_endpoint_and_conn(server_sa, sni, alpn_str.as_bytes(), None, skip_verify).await?;
    let (mut auth_send, mut auth_recv) = conn
        .open_bi()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;

    let mut auth_pkt = Vec::with_capacity(19 + auth_str.len());
    auth_pkt.push(3); // Hysteria v1 protocol version 0x03
    auth_pkt.extend_from_slice(&up_bps.to_be_bytes());
    auth_pkt.extend_from_slice(&down_bps.to_be_bytes());
    auth_pkt.extend_from_slice(&(auth_str.len() as u16).to_be_bytes());
    auth_pkt.extend_from_slice(auth_str.as_bytes());
    auth_send
        .write_all(&auth_pkt)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;

    // ServerHello: [1B OK][8B SendBPS][8B RecvBPS][2B MsgLen][MsgLen bytes]
    let mut auth_resp = [0u8; 19];
    auth_recv
        .read_exact(&mut auth_resp)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::UnexpectedEof, e.to_string()))?;
    let msg_len = u16::from_be_bytes([auth_resp[17], auth_resp[18]]) as usize;
    if msg_len > 0 {
        let mut msg_buf = vec![0u8; msg_len.min(4096)];
        let _ = auth_recv.read_exact(&mut msg_buf).await;
    }
    if auth_resp[0] != 1 {
        conn.close(0x100u32.into(), b"auth failed");
        ep.close(0u32.into(), b"auth failed");
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "Hysteria v1 auth rejected"));
    }
    {
        let mut guard = pool.lock().await;
        if guard.len() > 32 {
            guard.retain(|_, (_, c)| c.close_reason().is_none());
        }
        guard.insert(key, (ep, conn.clone()));
    }
    Ok(conn)
}

#[allow(clippy::too_many_arguments)]
async fn establish_hysteria_v1_quic_stream(
    server_sa: SocketAddr,
    sni: &str,
    alpn_str: &str,
    up_bps: u64,
    down_bps: u64,
    auth_str: &str,
    skip_verify: bool,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let conn = dial_authenticated_hysteria_v1_quic(server_sa, sni, alpn_str, up_bps, down_bps, auth_str, skip_verify).await?;

    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
    let host = target.host_string();
    // Hysteria v1 Relay Request: [1B Type (0x00=TCP, 0x01=UDP)][2B HostLen][Host][2B Port]
    let mut req = Vec::with_capacity(5 + host.len());
    req.push(0x00); // 0x00 = TCP
    req.extend_from_slice(&(host.len() as u16).to_be_bytes());
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&target.port().to_be_bytes());
    send.write_all(&req)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;

    // Relay Response: [1B OK (1=success)][4B UDPSessionID][2B MsgLen][MsgLen bytes]
    let mut st = [0u8; 7];
    recv.read_exact(&mut st)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::UnexpectedEof, e.to_string()))?;
    let rmsg_len = u16::from_be_bytes([st[5], st[6]]) as usize;
    let mut rmsg = vec![0u8; rmsg_len.min(4096)];
    if !rmsg.is_empty() {
        recv.read_exact(&mut rmsg)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::UnexpectedEof, e.to_string()))?;
    }
    if st[0] != 1 {
        let detail = String::from_utf8_lossy(&rmsg);
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("Hysteria v1 TCP dial rejected: {detail}"),
        ));
    }
    Ok(Box::new(QuinnBiStreamAdapter { send, recv }))
}

fn qpack_encode_literal(out: &mut Vec<u8>, name: &str, val: &str) {
    // RFC 9204 §4.5.6 Literal Field Line With Literal Name (0010_0xxx, N=0, H=0)
    let nb = name.as_bytes();
    if nb.len() < 7 {
        out.push(0x20 | (nb.len() as u8));
    } else {
        out.push(0x27);
        let mut rem = nb.len() - 7;
        while rem >= 128 {
            out.push(0x80 | ((rem & 0x7f) as u8));
            rem >>= 7;
        }
        out.push(rem as u8);
    }
    out.extend_from_slice(nb);

    let vb = val.as_bytes();
    if vb.len() < 127 {
        out.push(vb.len() as u8);
    } else {
        out.push(0x7f);
        let mut rem = vb.len() - 127;
        while rem >= 128 {
            out.push(0x80 | ((rem & 0x7f) as u8));
            rem >>= 7;
        }
        out.push(rem as u8);
    }
    out.extend_from_slice(vb);
}

type QuicMuxKey = (SocketAddr, String, String, String, bool);
static HY1_MUX_POOL: std::sync::OnceLock<tokio::sync::Mutex<std::collections::HashMap<QuicMuxKey, (quinn::Endpoint, quinn::Connection)>>> =
    std::sync::OnceLock::new();
static HY2_MUX_POOL: std::sync::OnceLock<tokio::sync::Mutex<std::collections::HashMap<QuicMuxKey, (quinn::Endpoint, quinn::Connection)>>> =
    std::sync::OnceLock::new();
static TUIC_MUX_POOL: std::sync::OnceLock<tokio::sync::Mutex<std::collections::HashMap<QuicMuxKey, (quinn::Endpoint, quinn::Connection)>>> =
    std::sync::OnceLock::new();

/// Verifies HTTP/3 `/auth` response carries `:status = 233` (`HyOK`) per Hysteria 2 official spec:
/// Matches both plain QPACK literal `[0x03, b'2', b'3', b'3']` and RFC 7541/9204 Huffman `[0x83, 0x13, 0x2c, 0xff]`.
pub fn hysteria2_h3_response_is_233(resp: &[u8]) -> bool {
    if resp.len() < 6 {
        return false;
    }
    resp.windows(4)
        .any(|w| w == [0x03, b'2', b'3', b'3'] || w == [0x83, 0x13, 0x2c, 0xff])
}

pub(crate) async fn dial_authenticated_hysteria2_quic(
    server_sa: SocketAddr,
    sni: &str,
    auth_password: &str,
    down_bps: u64,
    salamander_psk: Option<&str>,
    enable_gecko: bool,
    skip_verify: bool,
) -> io::Result<quinn::Connection> {
    let key: QuicMuxKey = (
        server_sa,
        sni.to_string(),
        auth_password.to_string(),
        format!("{}:{enable_gecko}", salamander_psk.unwrap_or("")),
        skip_verify,
    );
    let pool = HY2_MUX_POOL.get_or_init(|| tokio::sync::Mutex::new(std::collections::HashMap::new()));
    {
        let mut guard = pool.lock().await;
        if let Some((_, existing)) = guard.get(&key) {
            if existing.close_reason().is_none() {
                return Ok(existing.clone());
            }
            guard.remove(&key);
        }
    }
    let (ep, conn) = open_quic_endpoint_and_conn_ext(
        server_sa,
        sni,
        b"h3",
        salamander_psk,
        enable_gecko,
        skip_verify,
    )
    .await?;
    if let Ok(mut ctrl) = conn.open_uni().await {
        let _ = ctrl.write_all(&[0x00, 0x04, 0x00]).await;
        let conn_watch = conn.clone();
        tokio::spawn(async move {
            conn_watch.closed().await;
            drop(ctrl);
        });
    }
    let (mut auth_s, mut auth_r) = conn
        .open_bi()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Hysteria2 /auth stream failed: {e}")))?;

    let pad_len: usize = rand::thread_rng().gen_range(64..=256);
    let pad_str: String = (0..pad_len)
        .map(|i| (b'a' + ((i * 7 + 3) % 26) as u8) as char)
        .collect();
    let cc_rx_str = down_bps.to_string();

    let mut qpack = vec![0x00, 0x00];
    qpack_encode_literal(&mut qpack, ":method", "POST");
    qpack_encode_literal(&mut qpack, ":scheme", "https");
    qpack_encode_literal(&mut qpack, ":authority", "hysteria");
    qpack_encode_literal(&mut qpack, ":path", "/auth");
    qpack_encode_literal(&mut qpack, "hysteria-auth", auth_password);
    qpack_encode_literal(&mut qpack, "hysteria-cc-rx", &cc_rx_str);
    qpack_encode_literal(&mut qpack, "hysteria-padding", &pad_str);

    let mut h3_req = Vec::with_capacity(8 + qpack.len());
    h3_req.push(0x01);
    push_quic_varint(&mut h3_req, qpack.len());
    h3_req.extend_from_slice(&qpack);
    auth_s
        .write_all(&h3_req)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
    let _ = auth_s.finish();

    let auth_resp = auth_r
        .read_to_end(4096)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::UnexpectedEof, format!("Hysteria2 /auth read failed: {e}")))?;
    if !hysteria2_h3_response_is_233(&auth_resp) {
        conn.close(0x100u32.into(), b"auth failed");
        ep.close(0u32.into(), b"auth failed");
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Hysteria2 /auth rejected (HTTP status != 233 HyOK)",
        ));
    }

    {
        let mut guard = pool.lock().await;
        if guard.len() > 32 {
            guard.retain(|_, (_, c)| c.close_reason().is_none());
        }
        guard.insert(key, (ep, conn.clone()));
    }
    Ok(conn)
}

#[allow(clippy::too_many_arguments)]
fn try_parse_quic_varint_slice(buf: &[u8]) -> Option<(usize, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let head = (first & 0x3f) as u64;
    let val = match len {
        1 => head,
        2 => (head << 8) | (buf[1] as u64),
        4 => (head << 24) | ((buf[1] as u64) << 16) | ((buf[2] as u64) << 8) | (buf[3] as u64),
        _ => {
            let mut v = head;
            for &b in &buf[1..8] {
                v = (v << 8) | (b as u64);
            }
            v
        }
    };
    Some((val.min(65536) as usize, len))
}

struct Hysteria2TcpStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    hdr_done: bool,
    rx_buf: Vec<u8>,
    rx_pos: usize,
}

impl AsyncRead for Hysteria2TcpStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if !self.hdr_done {
                let avail = &self.rx_buf[self.rx_pos..];
                if !avail.is_empty() {
                    let status = avail[0];
                    if let Some((msg_len, v1)) = try_parse_quic_varint_slice(&avail[1..]) {
                        let after_msg = 1 + v1 + msg_len;
                        if avail.len() >= after_msg {
                            if let Some((pad_len, v2)) = try_parse_quic_varint_slice(&avail[after_msg..]) {
                                let total_hdr = after_msg + v2 + pad_len;
                                if avail.len() >= total_hdr {
                                    if status != 0x00 {
                                        let detail = String::from_utf8_lossy(&avail[1 + v1..after_msg]).to_string();
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::ConnectionRefused,
                                            format!("Hysteria2 remote TCP dial failed: {detail}"),
                                        )));
                                    }
                                    self.rx_pos += total_hdr;
                                    self.hdr_done = true;
                                    if self.rx_pos == self.rx_buf.len() {
                                        self.rx_buf.clear();
                                        self.rx_pos = 0;
                                    }
                                    continue;
                                }
                            }
                        }
                    }
                }
                let mut tmp = [0u8; 4096];
                let mut rbuf = ReadBuf::new(&mut tmp);
                match Pin::new(&mut self.recv).poll_read(cx, &mut rbuf) {
                    Poll::Ready(Ok(())) => {
                        let filled = rbuf.filled();
                        if filled.is_empty() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "Hysteria2 stream closed before response header",
                            )));
                        }
                        self.rx_buf.extend_from_slice(filled);
                    }
                    other => return other,
                }
                continue;
            }

            if self.rx_pos < self.rx_buf.len() {
                let avail = &self.rx_buf[self.rx_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                self.rx_pos += n;
                if self.rx_pos == self.rx_buf.len() {
                    self.rx_buf.clear();
                    self.rx_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            return Pin::new(&mut self.recv).poll_read(cx, buf);
        }
    }
}

impl AsyncWrite for Hysteria2TcpStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, src)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.finish();
        Poll::Ready(Ok(()))
    }
}

async fn establish_hysteria2_quic_stream(
    server_sa: SocketAddr,
    sni: &str,
    auth_password: &str,
    down_bps: u64,
    salamander_psk: Option<&str>,
    enable_gecko: bool,
    skip_verify: bool,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let conn = dial_authenticated_hysteria2_quic(
        server_sa,
        sni,
        auth_password,
        down_bps,
        salamander_psk,
        enable_gecko,
        skip_verify,
    )
    .await?;

    let (mut send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;

    let addr_str = if target.host_string().contains(':') && !target.host_string().starts_with('[') {
        format!("[{}]:{}", target.host_string(), target.port())
    } else {
        format!("{}:{}", target.host_string(), target.port())
    };
    let req_pad_len: usize = rand::thread_rng().gen_range(16..=112);
    let mut req = Vec::with_capacity(16 + addr_str.len() + req_pad_len);
    push_quic_varint(&mut req, 0x401);
    push_quic_varint(&mut req, addr_str.len());
    req.extend_from_slice(addr_str.as_bytes());
    push_quic_varint(&mut req, req_pad_len);
    let p_off = req.len();
    req.resize(p_off + req_pad_len, 0);
    rand::thread_rng().fill(&mut req[p_off..p_off + req_pad_len]);
    send.write_all(&req)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;

    Ok(Box::new(Hysteria2TcpStream {
        send,
        recv,
        hdr_done: false,
        rx_buf: Vec::with_capacity(512),
        rx_pos: 0,
    }))
}

pub async fn shutdown_all_protocol_pools() {
    if let Some(pool) = HY1_MUX_POOL.get() {
        let mut g = pool.lock().await;
        for (_, (ep, conn)) in g.drain() {
            conn.close(0u32.into(), b"shutdown");
            ep.close(0u32.into(), b"shutdown");
        }
    }
    if let Some(pool) = HY2_MUX_POOL.get() {
        let mut g = pool.lock().await;
        for (_, (ep, conn)) in g.drain() {
            conn.close(0u32.into(), b"shutdown");
            ep.close(0u32.into(), b"shutdown");
        }
    }
    if let Some(pool) = TUIC_MUX_POOL.get() {
        let mut g = pool.lock().await;
        for (_, (ep, conn)) in g.drain() {
            conn.close(0u32.into(), b"shutdown");
            ep.close(0u32.into(), b"shutdown");
        }
    }
    crate::qveil::shutdown_qveil_pool().await;
    crate::wireguard::shutdown_wireguard_pools().await;
}

pub(crate) fn encode_tuic_v5_addr(target: &ProxyTargetAddr, out: &mut Vec<u8>) {
    match target {
        ProxyTargetAddr::Domain(d, port) => {
            let b = d.as_bytes();
            let dlen = b.len().min(255);
            out.push(0x00); // TUIC v5 AddrTypeDomain = 0x00
            out.push(dlen as u8);
            out.extend_from_slice(&b[..dlen]);
            out.extend_from_slice(&port.to_be_bytes());
        }
        ProxyTargetAddr::Ip(SocketAddr::V4(v4)) => {
            out.push(0x01); // TUIC v5 AddrTypeIPv4 = 0x01
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        ProxyTargetAddr::Ip(SocketAddr::V6(v6)) => {
            out.push(0x02); // TUIC v5 AddrTypeIPv6 = 0x02
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
}

/// Sends TUIC v5 `Authenticate (0x05 0x00)` over a QUIC unidirectional stream:
/// Per `Itsusinn/tuic` & `rust-proxy/wind` (`wind-tuic/src/proto/client_proto.rs:116`),
/// RFC 5705 `export_keying_material` label MUST be the **16 raw UUID bytes (`uid.as_bytes()`)**,
/// NOT the 36-byte hyphenated ASCII string!
pub(crate) async fn send_tuic_v5_auth(conn: &quinn::Connection, uuid_str: &str, password: &str) -> io::Result<()> {
    let uid = uuid::Uuid::parse_str(uuid_str.trim())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid TUIC v5 UUID: {e}")))?;
    let mut tok = [0u8; 32];
    conn.export_keying_material(&mut tok, uid.as_bytes(), password.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "TUIC v5 TLS keying material export failed"))?;

    let mut auth_uni = conn
        .open_uni()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("TUIC v5 auth stream failed: {e}")))?;
    let mut auth_pkt = Vec::with_capacity(50);
    auth_pkt.push(0x05);
    auth_pkt.push(0x00);
    auth_pkt.extend_from_slice(uid.as_bytes());
    auth_pkt.extend_from_slice(&tok);
    auth_uni
        .write_all(&auth_pkt)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, format!("TUIC v5 auth write failed: {e}")))?;
    let _ = auth_uni.finish();

    // Spawn TUIC v5 periodic `Heartbeat (0x05 0x04)` datagram task (`wind-tuic/src/client/session.rs`)
    let hb_conn = conn.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            if hb_conn.close_reason().is_some() {
                break;
            }
            let _ = hb_conn.send_datagram(bytes::Bytes::from_static(&[0x05, 0x04]));
        }
    });
    Ok(())
}

pub(crate) async fn dial_authenticated_tuic_v5_quic(
    server_sa: SocketAddr,
    sni: &str,
    alpn_str: &str,
    uuid_str: &str,
    password: &str,
    skip_verify: bool,
) -> io::Result<quinn::Connection> {
    let key: QuicMuxKey = (
        server_sa,
        format!("{sni}|{alpn_str}"),
        uuid_str.to_string(),
        password.to_string(),
        skip_verify,
    );
    let pool = TUIC_MUX_POOL.get_or_init(|| tokio::sync::Mutex::new(std::collections::HashMap::new()));
    {
        let mut guard = pool.lock().await;
        if let Some((_, existing)) = guard.get(&key) {
            if existing.close_reason().is_none() {
                return Ok(existing.clone());
            }
            guard.remove(&key);
        }
    }
    let (ep, c) = open_quic_endpoint_and_conn(server_sa, sni, alpn_str.as_bytes(), None, skip_verify).await?;
    send_tuic_v5_auth(&c, uuid_str, password).await?;
    let mut guard = pool.lock().await;
    if guard.len() > 32 {
        guard.retain(|_, (_, x)| x.close_reason().is_none());
    }
    guard.insert(key, (ep, c.clone()));
    Ok(c)
}

async fn establish_tuic_v5_quic_stream(
    server_sa: SocketAddr,
    sni: &str,
    alpn_str: &str,
    uuid_str: &str,
    password: &str,
    skip_verify: bool,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let conn = dial_authenticated_tuic_v5_quic(server_sa, sni, alpn_str, uuid_str, password, skip_verify).await?;

    let (mut send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
    let mut conn_hdr = Vec::with_capacity(64);
    conn_hdr.push(0x05);
    conn_hdr.push(0x01);
    encode_tuic_v5_addr(target, &mut conn_hdr);
    send.write_all(&conn_hdr)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;

    Ok(Box::new(QuinnBiStreamAdapter { send, recv }))
}

// ============================================================================
// 6. Chained SOCKS5 & HTTP CONNECT Outbound Connectors
// ============================================================================
pub async fn establish_socks5_outbound(
    mut stream: BoxedByteStream,
    username: Option<&str>,
    password: Option<&str>,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let use_auth = username.is_some() && password.is_some();
    if use_auth {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut method_rep = [0u8; 2];
    stream.read_exact(&mut method_rep).await?;
    if method_rep[0] != 0x05 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid SOCKS5 version"));
    }
    if method_rep[1] == 0x02 {
        let u = username.unwrap_or("").as_bytes();
        let p = password.unwrap_or("").as_bytes();
        let mut auth = Vec::with_capacity(3 + u.len() + p.len());
        auth.push(0x01);
        auth.push(u.len() as u8);
        auth.extend_from_slice(u);
        auth.push(p.len() as u8);
        auth.extend_from_slice(p);
        stream.write_all(&auth).await?;
        let mut auth_rep = [0u8; 2];
        stream.read_exact(&mut auth_rep).await?;
        if auth_rep[1] != 0x00 {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SOCKS5 RFC 1929 auth failed"));
        }
    }

    let mut req = vec![0x05, 0x01, 0x00];
    target.encode_socks_addr(&mut req);
    stream.write_all(&req).await?;
    stream.flush().await?;

    let mut rep_hdr = [0u8; 4];
    stream.read_exact(&mut rep_hdr).await?;
    if rep_hdr[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 upstream error 0x{:02x}", rep_hdr[1]),
        ));
    }
    match rep_hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await?;
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await?;
        }
        0x03 => {
            let mut dlen = [0u8; 1];
            stream.read_exact(&mut dlen).await?;
            let mut rest = vec![0u8; (dlen[0] as usize) + 2];
            stream.read_exact(&mut rest).await?;
        }
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "bad SOCKS5 BND.ADDR type")),
    }
    Ok(stream)
}

pub async fn establish_http_connect_outbound(
    mut stream: BoxedByteStream,
    username: Option<&str>,
    password: Option<&str>,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let authority = if target.host_string().contains(':') && !target.host_string().starts_with('[') {
        format!("[{}]:{}", target.host_string(), target.port())
    } else {
        format!("{}:{}", target.host_string(), target.port())
    };
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let (Some(u), Some(p)) = (username, password) {
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut hdr = Vec::with_capacity(256);
    let mut b = [0u8; 1];
    while !hdr.ends_with(b"\r\n\r\n") {
        if hdr.len() > 8192 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP CONNECT response too long"));
        }
        stream.read_exact(&mut b).await?;
        hdr.push(b[0]);
    }
    let first_line = String::from_utf8_lossy(&hdr);
    if !first_line.contains(" 200 ") {
        return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "HTTP CONNECT non-200 status"));
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vmess_recursive_kdf_matches_original_repo_selftest_vector() {
        // Exact vector #8 from `yz9999/hajimi/Sources/HajimiProtocolsCXX/SelfTest.cpp`!
        let out = vmess_kdf(
            b"Demo Key for KDF Value Test",
            &[
                b"Demo Path for KDF Value Test",
                b"Demo Path for KDF Value Test2",
                b"Demo Path for KDF Value Test3",
            ],
        );
        assert_eq!(
            hex::encode(out),
            "53e9d7e1bd7bd25022b71ead07d8a596efc8a845c7888652fd684b4903dc8892"
        );
    }
}
