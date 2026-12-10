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

use crate::carriers::upgrade_xhttp_h2_xmux_carrier;
use crate::traffic_shaper::{global_traffic_morph_mode, wrap_stream_with_morphing, TrafficMorphMode};
use crate::carriers::{
    build_tls_connector, dial_mkcp_carrier, dial_protected_tcp, dial_xhttp_split_carrier,
    parse_tls_server_name, upgrade_grpc_gun_carrier, upgrade_h2_carrier,
    BoxedByteStream,
};
use crate::mieru::{establish_mieru_tcp_stream_versioned, establish_mieru_udp_stream_versioned};
use crate::quic_mux::{OutboundNodeSpec, OutboundProtocolKind};
use crate::ssh_tunnel::establish_ssh_direct_tcpip_ext;
use crate::ssr::{establish_ss_legacy_stream, establish_ssr_stream, is_ss_legacy_stream_cipher, AesCfb128};
use crate::sudoku::{dial_sudoku_smart_tcp, SudokuDialOptions, SudokuHttpMaskMode, SudokuProtoVersion};
use crate::vision_reality::VisionStream;
use aes::cipher::{BlockEncrypt, KeyInit as AesBlockKeyInit};
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce as AesNonce};
use base64::Engine;
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaNonce, XChaCha20Poly1305, XNonce};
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
                let is_2022 = node.kind == OutboundProtocolKind::Shadowsocks2022
                    || node
                        .cipher
                        .as_deref()
                        .map(|c| c.starts_with("2022-blake3"))
                        .unwrap_or(false);
                let cipher = node.cipher.as_deref().unwrap_or(if is_2022 {
                    "2022-blake3-aes-256-gcm"
                } else {
                    "aes-256-gcm"
                });
                let secret = node.credential.as_deref().unwrap_or("");
                let obfs_mode = node.opt("obfs").or_else(|| node.opt("plugin-mode"));
                let obfs_host = node.opt("obfs-host").or_else(|| node.opt("obfs-param")).or(node.sni.as_deref());
                if !is_2022 && is_ss_legacy_stream_cipher(cipher) {
                    return establish_ss_legacy_stream(
                        Box::new(tcp),
                        cipher,
                        secret,
                        obfs_mode,
                        obfs_host,
                        node.port,
                        target,
                    )
                    .await;
                }
                let base = crate::snell::wrap_simple_obfs_if_configured(Box::new(tcp), obfs_mode, obfs_host, node.port);
                let ss = ShadowsocksAeadStream::establish_with_init(
                    base,
                    cipher,
                    secret,
                    target,
                    is_2022,
                    initial_payload,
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
                establish_trojan_stream_with_init(
                    base,
                    node.credential.as_deref().unwrap_or(""),
                    target,
                    initial_payload,
                )
                .await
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
                establish_vless_cmd_stream_with_splice_and_init(
                    base,
                    uuid_str,
                    0x01,
                    is_vision,
                    splice_ctrl,
                    target,
                    initial_payload,
                )
                .await
            }
            OutboundProtocolKind::VmessAead => {
                let base = self.dial_stream_carrier(node, server_sa, sni_host).await?;
                let uuid_str = node
                    .uuid
                    .as_deref()
                    .or(node.credential.as_deref())
                    .unwrap_or("");
                let cipher = node.cipher.as_deref().unwrap_or("aes-128-gcm");
                let alter_id: u16 = node
                    .opt("alterId")
                    .or_else(|| node.opt("alter-id"))
                    .or_else(|| node.opt("aid"))
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(0);
                let explicit_aead = node
                    .opt("aead")
                    .or_else(|| node.opt("vmess-aead"))
                    .map(|v| !v.eq_ignore_ascii_case("false") && v != "0");
                let chunk_mask = node.flag("chunk-masking", false);
                establish_vmess_stream_ext_with_init(
                    base,
                    uuid_str,
                    cipher,
                    alter_id,
                    explicit_aead,
                    chunk_mask,
                    target,
                    initial_payload,
                )
                .await
            }
            OutboundProtocolKind::QVeil => {
                crate::qveil::connect_qveil_tcp_stream_with_init(node, server_ip, self.fwmark, target, initial_payload).await
            }
            OutboundProtocolKind::Hysteria => {
                let alpn_str = node.opt("alpn").unwrap_or("hysteria");
                let up_mbps: u64 = node.opt("up").and_then(|s| s.split_whitespace().next()?.parse().ok()).unwrap_or(100);
                let down_mbps: u64 = node.opt("down").and_then(|s| s.split_whitespace().next()?.parse().ok()).unwrap_or(100);
                let xplus_obfs = node
                    .opt("obfs")
                    .or_else(|| node.opt("obfs-password"))
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("plain") && !s.eq_ignore_ascii_case("none"));
                let wechat_video = node
                    .opt("protocol")
                    .map(|p| p.eq_ignore_ascii_case("wechat-video"))
                    .unwrap_or(false);
                establish_hysteria_v1_quic_stream_ext(
                    server_sa,
                    sni_host,
                    alpn_str,
                    up_mbps.saturating_mul(125_000).max(1_250_000),
                    down_mbps.saturating_mul(125_000).max(1_250_000),
                    node.credential.as_deref().unwrap_or(""),
                    xplus_obfs,
                    wechat_video,
                    node.skip_cert_verify,
                    self.fwmark,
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
                    self.fwmark,
                    target,
                )
                .await
            }
            OutboundProtocolKind::TuicV5 => {
                let alpn_str = node.opt("alpn").unwrap_or("h3");
                let uuid_trim = node.uuid.as_deref().unwrap_or("").trim();
                let explicit_v4 = node
                    .opt("version")
                    .map(|v| v.trim() == "4" || v.trim().eq_ignore_ascii_case("v4"))
                    .unwrap_or(false);
                let is_v4 = explicit_v4 || (uuid_trim.is_empty() && node.opt("token").is_some());
                if is_v4 {
                    let token = node
                        .opt("token")
                        .or(node.credential.as_deref())
                        .unwrap_or("");
                    establish_tuic_v4_quic_stream(
                        server_sa,
                        sni_host,
                        alpn_str,
                        token,
                        node.skip_cert_verify,
                        self.fwmark,
                        target,
                    )
                    .await
                } else {
                    establish_tuic_v5_quic_stream(
                        server_sa,
                        sni_host,
                        alpn_str,
                        uuid_trim,
                        node.credential.as_deref().unwrap_or(""),
                        node.skip_cert_verify,
                        self.fwmark,
                        target,
                    )
                    .await
                }
            }
            OutboundProtocolKind::AnyTls => {
                let ep_key = format!("{}:{}", node.server, node.port);
                let ver: u8 = node
                    .opt("version")
                    .and_then(|s| s.trim().trim_start_matches(['v', 'V']).parse().ok())
                    .unwrap_or(2);
                let pwd = node.credential.as_deref().unwrap_or("");
                let net_low = node
                    .opt("network")
                    .or_else(|| node.opt("transport"))
                    .unwrap_or("tcp")
                    .trim()
                    .to_ascii_lowercase();
                let is_standard_tls_tcp = ver != 1
                    && net_low == "tcp"
                    && node.ws_path.is_none()
                    && !node.flag("ws", false)
                    && node.opt("grpc-service-name").is_none()
                    && node.opt("reality-public-key").is_none();
                if is_standard_tls_tcp {
                    let s = crate::anytls::connect_anytls_pooled_v2(
                        server_sa,
                        sni_host,
                        node.opt("alpn"),
                        &ep_key,
                        pwd,
                        node.skip_cert_verify,
                        self.fwmark,
                        target,
                        initial_payload,
                    )
                    .await?;
                    return Ok(s);
                }
                let mut tls_node = node.clone();
                tls_node.tls = true;
                tls_node.extra.insert("morph".to_string(), "off".to_string());
                let base = self.dial_stream_carrier(&tls_node, server_sa, sni_host).await?;
                crate::anytls::establish_anytls_stream_versioned_with_init(
                    base,
                    &ep_key,
                    pwd,
                    ver,
                    target,
                    initial_payload,
                )
                .await
            }
            OutboundProtocolKind::SnellV5 => {
                let psk = node
                    .opt("psk")
                    .or(node.credential.as_deref())
                    .unwrap_or("");
                let user_key = node.opt("userkey").or_else(|| node.opt("user-key"));
                let version_omitted = node.flag("snell-version-omitted", false);
                let ver: u8 = node
                    .opt("version")
                    .and_then(|s| s.trim().trim_start_matches(['v', 'V']).parse().ok())
                    .unwrap_or(if version_omitted { 1 } else { 4 });
                let v6_mode = node.opt("mode");
                let reuse = node.flag("reuse", false);
                let obfs_mode = node.opt("obfs");
                let obfs_host = node.opt("obfs-host").or_else(|| node.opt("obfs-param")).or(node.sni.as_deref());
                let obfs_uri = node.opt("obfs-uri");
                let fwmark = self.fwmark;
                crate::snell::dial_snell_smart_tcp_ext(
                    server_sa,
                    psk,
                    user_key,
                    ver,
                    version_omitted,
                    v6_mode,
                    reuse,
                    obfs_mode,
                    obfs_host,
                    obfs_uri,
                    node.port,
                    target,
                    move || async move {
                        let tcp = dial_protected_tcp(server_sa, fwmark).await?;
                        Ok(Box::new(tcp) as BoxedByteStream)
                    },
                )
                .await
            }
            OutboundProtocolKind::TrustTunnelMasque => {
                let prefer_quic = node.flag("quic", false)
                    || node
                        .opt("alpn")
                        .map(|a| a.to_ascii_lowercase().contains("h3"))
                        .unwrap_or(false);
                crate::trusttunnel::connect_trusttunnel_tcp_smart(
                    server_sa,
                    sni_host,
                    prefer_quic,
                    node.skip_cert_verify,
                    self.fwmark,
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
                let reserved = crate::wireguard::parse_wg_reserved_opt(node.opt("reserved"));
                let custom_dns = crate::wireguard::parse_wg_dns_servers_opt(
                    node.opt("dns-server").or_else(|| node.opt("dns")),
                );
                let fb_eps = crate::wireguard::parse_wg_fallback_endpoints_opt(node.opt("fallback-endpoints"));
                crate::wireguard::establish_wireguard_target_stream_with_dns_and_fallbacks(
                    server_sa,
                    &fb_eps,
                    priv_k,
                    pub_k,
                    psk,
                    reserved,
                    self_ip,
                    self_ip6,
                    mtu,
                    &custom_dns,
                    target,
                    self.fwmark,
                )
                .await
            }
            OutboundProtocolKind::SshV2 => {
                let tcp = dial_protected_tcp(server_sa, self.fwmark).await?;
                // Unpinned host keys are only accepted with explicit skip-cert-verify.
                establish_ssh_direct_tcpip_ext(
                    Box::new(tcp),
                    node.username.as_deref().unwrap_or("root"),
                    node.credential.as_deref().unwrap_or(""),
                    node.opt("host-key"),
                    node.skip_cert_verify,
                    target,
                )
                .await
            }
            OutboundProtocolKind::Mieru => {
                let transport = node.opt("transport").unwrap_or("TCP");
                let ver: u8 = node
                    .opt("version")
                    .and_then(|s| s.trim().trim_start_matches(['v', 'V']).parse().ok())
                    .unwrap_or(3);
                if transport.eq_ignore_ascii_case("udp") {
                    let mtu: usize = node.opt("mtu").and_then(|s| s.parse().ok()).unwrap_or(1400);
                    establish_mieru_udp_stream_versioned(
                        server_sa,
                        node.username.as_deref().unwrap_or("default"),
                        node.credential.as_deref().unwrap_or(""),
                        ver,
                        mtu,
                        self.fwmark,
                        0x01,
                        target,
                    )
                    .await
                } else {
                    let tcp = dial_protected_tcp(server_sa, self.fwmark).await?;
                    establish_mieru_tcp_stream_versioned(
                        Box::new(tcp),
                        node.username.as_deref().unwrap_or("default"),
                        node.credential.as_deref().unwrap_or(""),
                        ver,
                        target,
                    )
                    .await
                }
            }
            OutboundProtocolKind::Sudoku => {
                let mut sudoku_node = node.clone();
                sudoku_node.extra.insert("morph".to_string(), "off".to_string());
                let key = node
                    .opt("key")
                    .or(node.credential.as_deref())
                    .unwrap_or("hajimi-sudoku");
                let aead = node.opt("aead-method").or(node.cipher.as_deref()).unwrap_or("chacha20-poly1305");
                let pad_min: u8 = node.opt("padding-min").and_then(|s| s.parse().ok()).unwrap_or(2);
                let pad_max: u8 = node.opt("padding-max").and_then(|s| s.parse().ok()).unwrap_or(7);
                let pure_down = node.flag("enable-pure-downlink", true);
                let disable_mask = node.flag("disable-http-mask", false) || !node.flag("http-mask", true);
                let default_srv_authority = if node.server.contains(':') && !node.server.starts_with('[') {
                    format!("[{}]:{}", node.server, node.port)
                } else {
                    format!("{}:{}", node.server, node.port)
                };
                let mask_host = node
                    .opt("http-mask-host")
                    .or(node.sni.as_deref())
                    .unwrap_or(default_srv_authority.as_str());
                let http_mask_mode = SudokuHttpMaskMode::parse(disable_mask, node.opt("http-mask-mode"));
                let mask_path_root = node.opt("http-mask-path-root").or_else(|| node.opt("path-root"));
                let proto_version = SudokuProtoVersion::parse_opt(node.opt("version"))
                    .unwrap_or(SudokuProtoVersion::KipV3ToV5);

                let send_hint = crate::sudoku::sudoku_prefers_table_hint(
                    node.opt("table-type"),
                    node.opt("custom-table"),
                );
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
                    send_table_hint: send_hint,
                    http_mask_mode,
                    mask_path_root,
                    proto_version,
                };
                let fwmark = self.fwmark;
                let sni_owned = sni_host.to_string();
                let carrier_node = Arc::new(sudoku_node);
                crate::sudoku::dial_sudoku_smart_tcp_pooled(server_sa, &opts, target, initial_payload, move || {
                    let cn = carrier_node.clone();
                    let sni_c = sni_owned.clone();
                    async move {
                        OutboundConnector::new(fwmark)
                            .dial_stream_carrier(&cn, server_sa, &sni_c)
                            .await
                    }
                })
                .await
            }
            OutboundProtocolKind::Socks5Out => {
                let mut raw_node = node.clone();
                raw_node.extra.insert("morph".to_string(), "off".to_string());
                let base = self.dial_stream_carrier(&raw_node, server_sa, sni_host).await?;
                let socks_ver = node
                    .opt("socks-version")
                    .or_else(|| node.opt("version"))
                    .unwrap_or("5")
                    .trim();
                let s = if socks_ver.eq_ignore_ascii_case("4") || socks_ver.eq_ignore_ascii_case("4a") {
                    establish_socks4_outbound(base, node.username.as_deref(), target).await?
                } else {
                    let allow_no_auth_fb = node.flag("allow-no-auth-fallback", false);
                    match establish_socks5_outbound_strict(
                        base,
                        node.username.as_deref(),
                        node.credential.as_deref(),
                        target,
                        !allow_no_auth_fb,
                    )
                    .await
                    {
                        Ok(st) => st,
                        Err(e) => return Err(e),
                    }
                };
                let s = if !node.tls {
                    Box::new(CleartextTlsRecordSplitStream::new(s)) as BoxedByteStream
                } else {
                    s
                };
                Ok(wrap_stream_with_morphing(s, global_traffic_morph_mode()))
            }
            OutboundProtocolKind::HttpOut => {
                let mut raw_node = node.clone();
                raw_node.extra.insert("morph".to_string(), "off".to_string());
                let base = self.dial_stream_carrier(&raw_node, server_sa, sni_host).await?;
                let s = match establish_http_connect_outbound_ext(
                    base,
                    node.username.as_deref(),
                    node.credential.as_deref(),
                    target,
                    !node.tls,
                )
                .await
                {
                    Ok(st) => st,
                    Err(e) if target.port() != 443 && e.kind() == io::ErrorKind::ConnectionRefused => {
                        // Squid / Tinyproxy / 3proxy `SSL_ports=443` ACL rejects `CONNECT host:80` with 403/405/501!
                        // Automatically fall back on a fresh TCP/TLS carrier to RFC 9112 absolute-URI HTTP forward proxy!
                        let fwd_base = self.dial_stream_carrier(&raw_node, server_sa, sni_host).await?;
                        Box::new(HttpForwardProxyStream::new(
                            fwd_base,
                            target,
                            node.username.as_deref(),
                            node.credential.as_deref(),
                        ))
                    }
                    Err(e) => return Err(e),
                };
                let s = if !node.tls {
                    Box::new(CleartextTlsRecordSplitStream::new(s)) as BoxedByteStream
                } else {
                    s
                };
                Ok(wrap_stream_with_morphing(s, global_traffic_morph_mode()))
            }
        }
    }

    /// Establishes an outbound stream to `node` over an already-connected carrier stream `pre_tcp`
    /// (used when `underlying-proxy` / `dialer-proxy` chains `node` through an upstream relay proxy).
    pub async fn connect_node_over_stream(
        &self,
        pre_tcp: BoxedByteStream,
        node: &OutboundNodeSpec,
        target: &ProxyTargetAddr,
        initial_payload: &[u8],
    ) -> io::Result<BoxedByteStream> {
        let sni_host = node.sni.as_deref().unwrap_or(&node.server);
        let dummy_sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), node.port);

        match node.kind {
            OutboundProtocolKind::Direct => Ok(pre_tcp),
            OutboundProtocolKind::Reject => {
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "blocked by REJECT policy"))
            }
            OutboundProtocolKind::ShadowsocksAead | OutboundProtocolKind::Shadowsocks2022 => {
                let is_2022 = node.kind == OutboundProtocolKind::Shadowsocks2022
                    || node.cipher.as_deref().map(|c| c.starts_with("2022-blake3")).unwrap_or(false);
                let cipher = node.cipher.as_deref().unwrap_or(if is_2022 {
                    "2022-blake3-aes-256-gcm"
                } else {
                    "aes-256-gcm"
                });
                let secret = node.credential.as_deref().unwrap_or("");
                let obfs_mode = node.opt("obfs").or_else(|| node.opt("plugin-mode"));
                let obfs_host = node.opt("obfs-host").or_else(|| node.opt("obfs-param")).or(node.sni.as_deref());
                if !is_2022 && is_ss_legacy_stream_cipher(cipher) {
                    return establish_ss_legacy_stream(
                        pre_tcp, cipher, secret, obfs_mode, obfs_host, node.port, target,
                    ).await;
                }
                let base = crate::snell::wrap_simple_obfs_if_configured(pre_tcp, obfs_mode, obfs_host, node.port);
                let ss = ShadowsocksAeadStream::establish_with_init(
                    base, cipher, secret, target, is_2022, initial_payload,
                )?;
                Ok(Box::new(ss))
            }
            OutboundProtocolKind::ShadowsocksR => {
                establish_ssr_stream(
                    pre_tcp,
                    node.cipher.as_deref().unwrap_or("aes-256-cfb"),
                    node.credential.as_deref().unwrap_or(""),
                    node.opt("protocol").unwrap_or("origin"),
                    node.opt("obfs").unwrap_or("plain"),
                    node.opt("obfs-param").unwrap_or(""),
                    target,
                ).await
            }
            OutboundProtocolKind::Trojan => {
                let (base, _) = self.upgrade_existing_tcp_carrier(pre_tcp, node, sni_host, false).await?;
                establish_trojan_stream_with_init(
                    base,
                    node.credential.as_deref().unwrap_or(""),
                    target,
                    initial_payload,
                )
                .await
            }
            OutboundProtocolKind::VlessRealityVision => {
                let uuid_str = node.uuid.as_deref().or(node.credential.as_deref()).unwrap_or("");
                let is_vision = node.opt("flow").map(|f| f.to_ascii_lowercase().starts_with("xtls-rprx-vision")).unwrap_or(false);
                let (base, splice_ctrl) = self.upgrade_existing_tcp_carrier(pre_tcp, node, sni_host, is_vision).await?;
                establish_vless_cmd_stream_with_splice_and_init(
                    base,
                    uuid_str,
                    0x01,
                    is_vision,
                    splice_ctrl,
                    target,
                    initial_payload,
                )
                .await
            }
            OutboundProtocolKind::VmessAead => {
                let (base, _) = self.upgrade_existing_tcp_carrier(pre_tcp, node, sni_host, false).await?;
                let uuid_str = node.uuid.as_deref().or(node.credential.as_deref()).unwrap_or("");
                let cipher = node.cipher.as_deref().unwrap_or("aes-128-gcm");
                let alter_id: u16 = node
                    .opt("alterId")
                    .or_else(|| node.opt("alter-id"))
                    .or_else(|| node.opt("aid"))
                    .and_then(|s| s.trim().parse().ok())
                    .unwrap_or(0);
                let explicit_aead = node
                    .opt("aead")
                    .or_else(|| node.opt("vmess-aead"))
                    .map(|v| !v.eq_ignore_ascii_case("false") && v != "0");
                let chunk_mask = node.flag("chunk-masking", false);
                establish_vmess_stream_ext_with_init(
                    base,
                    uuid_str,
                    cipher,
                    alter_id,
                    explicit_aead,
                    chunk_mask,
                    target,
                    initial_payload,
                )
                .await
            }
            OutboundProtocolKind::SnellV5 => {
                let psk = node.credential.as_deref().or_else(|| node.opt("psk")).unwrap_or("");
                let user_key = node.opt("user-key").or_else(|| node.opt("userkey")).or(node.username.as_deref());
                let ver: u8 = node
                    .opt("version")
                    .and_then(|s| s.trim().trim_start_matches(['v', 'V']).parse().ok())
                    .unwrap_or(4);
                let v6m = crate::snell::SnellV6Mode::parse_opt(node.opt("mode").or_else(|| node.opt("v6-mode")));
                let reuse_v2 = node.flag("reuse", false);
                let obfs_mode = node.opt("obfs").or_else(|| node.opt("obfs-mode"));
                let obfs_host = node.opt("obfs-host").or_else(|| node.opt("obfs-param")).or(node.sni.as_deref());
                crate::snell::establish_snell_stream_full(
                    pre_tcp, psk, user_key, ver, v6m, reuse_v2, obfs_mode, obfs_host, node.port, target,
                ).await
            }
            OutboundProtocolKind::AnyTls => {
                let mut tls_node = node.clone();
                tls_node.tls = true;
                tls_node.extra.insert("morph".to_string(), "off".to_string());
                let (tls, _) = self.upgrade_existing_tcp_carrier(pre_tcp, &tls_node, sni_host, false).await?;
                let ep_key = format!("{}:{}", node.server, node.port);
                let pwd = node.credential.as_deref().unwrap_or("");
                let ver: u8 = node
                    .opt("version")
                    .and_then(|v| v.trim().trim_start_matches(['v', 'V']).parse().ok())
                    .unwrap_or(2);
                crate::anytls::establish_anytls_stream_versioned_with_init(
                    tls,
                    &ep_key,
                    pwd,
                    ver,
                    target,
                    initial_payload,
                )
                .await
            }
            OutboundProtocolKind::Socks5Out => {
                let mut raw_node = node.clone();
                raw_node.extra.insert("morph".to_string(), "off".to_string());
                let (base, _) = self.upgrade_existing_tcp_carrier(pre_tcp, &raw_node, sni_host, false).await?;
                let sver = node
                    .opt("socks-version")
                    .or_else(|| node.opt("version"))
                    .unwrap_or("5")
                    .trim();
                if sver.eq_ignore_ascii_case("4") || sver.eq_ignore_ascii_case("4a") {
                    establish_socks4_outbound(base, node.username.as_deref(), target).await
                } else {
                    let allow_no_auth_fb = node.flag("allow-no-auth-fallback", false);
                    establish_socks5_outbound_strict(
                        base,
                        node.username.as_deref(),
                        node.credential.as_deref(),
                        target,
                        !allow_no_auth_fb,
                    )
                    .await
                }
            }
            OutboundProtocolKind::HttpOut => {
                let mut raw_node = node.clone();
                raw_node.extra.insert("morph".to_string(), "off".to_string());
                let (base, _) = self.upgrade_existing_tcp_carrier(pre_tcp, &raw_node, sni_host, false).await?;
                establish_http_connect_outbound_ext(
                    base,
                    node.username.as_deref(),
                    node.credential.as_deref(),
                    target,
                    false,
                )
                .await
            }
            OutboundProtocolKind::SshV2 => {
                establish_ssh_direct_tcpip_ext(
                    pre_tcp,
                    node.username.as_deref().unwrap_or("root"),
                    node.credential.as_deref().unwrap_or(""),
                    node.opt("host-key"),
                    node.skip_cert_verify,
                    target,
                )
                .await
            }
            OutboundProtocolKind::TrustTunnelMasque => {
                crate::trusttunnel::connect_trusttunnel_over_stream(
                    pre_tcp,
                    sni_host,
                    node.skip_cert_verify,
                    node.username.as_deref(),
                    node.credential.as_deref(),
                    target,
                )
                .await
            }
            OutboundProtocolKind::Mieru => {
                let ver: u8 = node
                    .opt("version")
                    .and_then(|s| s.trim().trim_start_matches(['v', 'V']).parse().ok())
                    .unwrap_or(3);
                establish_mieru_tcp_stream_versioned(
                    pre_tcp,
                    node.username.as_deref().unwrap_or("default"),
                    node.credential.as_deref().unwrap_or(""),
                    ver,
                    target,
                )
                .await
            }
            OutboundProtocolKind::Sudoku => {
                let mut sudoku_node = node.clone();
                sudoku_node.extra.insert("morph".to_string(), "off".to_string());
                let (upgraded, _) = self
                    .upgrade_existing_tcp_carrier(pre_tcp, &sudoku_node, sni_host, false)
                    .await?;
                let key = node
                    .opt("key")
                    .or(node.credential.as_deref())
                    .unwrap_or("hajimi-sudoku");
                let aead = node
                    .opt("aead-method")
                    .or(node.cipher.as_deref())
                    .unwrap_or("chacha20-poly1305");
                let pad_min: u8 = node.opt("padding-min").and_then(|s| s.parse().ok()).unwrap_or(2);
                let pad_max: u8 = node.opt("padding-max").and_then(|s| s.parse().ok()).unwrap_or(7);
                let pure_down = node.flag("enable-pure-downlink", true);
                let disable_mask = node.flag("disable-http-mask", false) || !node.flag("http-mask", true);
                let default_srv_authority = if node.server.contains(':') && !node.server.starts_with('[') {
                    format!("[{}]:{}", node.server, node.port)
                } else {
                    format!("{}:{}", node.server, node.port)
                };
                let mask_host = node
                    .opt("http-mask-host")
                    .or(node.sni.as_deref())
                    .unwrap_or(default_srv_authority.as_str());
                let http_mask_mode = SudokuHttpMaskMode::parse(disable_mask, node.opt("http-mask-mode"));
                let mask_path_root = node.opt("http-mask-path-root").or_else(|| node.opt("path-root"));
                let proto_version = SudokuProtoVersion::parse_opt(node.opt("version"))
                    .unwrap_or(SudokuProtoVersion::KipV3ToV5);
                let send_hint = crate::sudoku::sudoku_prefers_table_hint(
                    node.opt("table-type"),
                    node.opt("custom-table"),
                );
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
                    send_table_hint: send_hint,
                    http_mask_mode,
                    mask_path_root,
                    proto_version,
                };
                let slot = Arc::new(parking_lot::Mutex::new(Some(upgraded)));
                dial_sudoku_smart_tcp(dummy_sa, &opts, target, move || {
                    let taken = slot.lock().take();
                    async move {
                        taken.ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                "chained Sudoku carrier stream exhausted",
                            )
                        })
                    }
                })
                .await
            }
            OutboundProtocolKind::QVeil => {
                crate::qveil::connect_qveil_over_stream_with_init(
                    pre_tcp,
                    node,
                    target,
                    initial_payload,
                )
                .await
            }
            _ => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("UDP/QUIC protocol {:?} requires UDP relay bridge chaining", node.kind),
            )),
        }
    }

    pub async fn connect_http_forward_over_stream(
        &self,
        pre_tcp: BoxedByteStream,
        node: &OutboundNodeSpec,
        target: &ProxyTargetAddr,
    ) -> io::Result<BoxedByteStream> {
        let sni_host = node.sni.as_deref().unwrap_or(&node.server);
        let mut raw_node = node.clone();
        raw_node.extra.insert("morph".to_string(), "off".to_string());
        let (fwd_base, _) = self
            .upgrade_existing_tcp_carrier(pre_tcp, &raw_node, sni_host, false)
            .await?;
        Ok(Box::new(HttpForwardProxyStream::new(
            fwd_base,
            target,
            node.username.as_deref(),
            node.credential.as_deref(),
        )))
    }

    pub(crate) async fn upgrade_existing_tcp_carrier(
        &self,
        tcp: BoxedByteStream,
        node: &OutboundNodeSpec,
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

        let is_h2_mux_carrier = matches!(net.as_str(), "grpc" | "h2" | "http2" | "xhttp" | "splithttp");
        let morph_mode = if is_h2_mux_carrier {
            TrafficMorphMode::Off
        } else {
            node.opt("morph")
                .map(TrafficMorphMode::from_str_opt)
                .unwrap_or_else(|| {
                    if node.opt("flow").map(|f| f.contains("vision")).unwrap_or(false) {
                        TrafficMorphMode::Off
                    } else {
                        global_traffic_morph_mode()
                    }
                })
        };

        let reality_key = node.opt("reality-public-key").or_else(|| {
            if node.kind == OutboundProtocolKind::VlessRealityVision {
                node.opt("public-key")
            } else {
                None
            }
        });
        if let Some(r_pub) = reality_key {
            let short_id = node.opt("short-id").or_else(|| node.opt("reality-short-id")).unwrap_or("");
            let explicit_off = matches!(node.pqc, crate::pqc_tls::PqcPolicy::False)
                || node
                    .opt("pqc")
                    .map(|p| p.eq_ignore_ascii_case("false") || p == "0" || p.eq_ignore_ascii_case("off"))
                    .unwrap_or(false);
            let pqc_on = !explicit_off;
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
            let mut stream = crate::reality_tls13::establish_reality_tls13_stream_with_splice(
                tcp, sni_host, r_pub, short_id, &alpns, pqc_on, splice_ctrl.clone(),
            ).await?;
            if net == "grpc" {
                let g_path = node.opt("path").or_else(|| node.opt("grpc-service-name")).unwrap_or("/GunService/Tun");
                stream = upgrade_grpc_gun_carrier(stream, sni_host, g_path).await?;
            } else if net == "h2" || net == "http2" {
                let h2_path = node.opt("path").or(node.ws_path.as_deref()).unwrap_or("/");
                stream = upgrade_h2_carrier(stream, sni_host, h2_path).await?;
            } else if net == "ws" {
                let ws_path = node.ws_path.as_deref().or_else(|| node.opt("path")).unwrap_or("/");
                let ws_host = node.opt("ws-host").or_else(|| node.opt("host")).unwrap_or(sni_host);
                let max_ed = node.opt("max-early-data").and_then(|s| s.trim().parse::<usize>().ok());
                let ed_hdr = node.opt("early-data-header-name");
                stream = crate::carriers::upgrade_websocket_client_ext(stream, ws_host, ws_path, max_ed, ed_hdr).await?;
            }
            let eff_morph = if splice_ctrl.is_some() { TrafficMorphMode::Off } else { morph_mode };
            return Ok((wrap_stream_with_morphing(stream, eff_morph), splice_ctrl));
        }

        let mut stream: BoxedByteStream = if node.tls {
            let alpn: Vec<Vec<u8>> = if let Some(explicit_alpn) = node.opt("alpn") {
                explicit_alpn.split(',').map(|s| s.trim().as_bytes().to_vec()).filter(|v| !v.is_empty()).collect()
            } else if net == "ws" {
                vec![b"http/1.1".to_vec()]
            } else if net == "h2" || net == "http2" || net == "grpc" {
                vec![b"h2".to_vec()]
            } else if matches!(node.kind, OutboundProtocolKind::HttpOut | OutboundProtocolKind::Socks5Out) {
                Vec::new()
            } else {
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            };
            let connector = build_tls_connector(node.skip_cert_verify, alpn);
            let sni = match parse_tls_server_name(sni_host) {
                Ok(rustls::pki_types::ServerName::IpAddress(_)) if node.skip_cert_verify => {
                    parse_tls_server_name("localhost")?
                }
                Ok(s) => s,
                Err(_) if node.skip_cert_verify => parse_tls_server_name("localhost")?,
                Err(e) => return Err(e),
            };
            Box::new(connector.connect(sni, tcp).await?)
        } else {
            tcp
        };

        if net == "grpc" {
            let g_path = node.opt("path").or_else(|| node.opt("grpc-service-name")).unwrap_or("/GunService/Tun");
            stream = upgrade_grpc_gun_carrier(stream, sni_host, g_path).await?;
        } else if net == "h2" || net == "http2" {
            let h2_path = node.opt("path").or(node.ws_path.as_deref()).unwrap_or("/");
            stream = upgrade_h2_carrier(stream, sni_host, h2_path).await?;
        } else if net == "ws" {
            let ws_path = node.ws_path.as_deref().or_else(|| node.opt("path")).unwrap_or("/");
            let ws_host = node.opt("ws-host").or_else(|| node.opt("host")).unwrap_or(sni_host);
            let max_ed = node.opt("max-early-data").and_then(|s| s.trim().parse::<usize>().ok());
            let ed_hdr = node.opt("early-data-header-name");
            stream = crate::carriers::upgrade_websocket_client_ext(stream, ws_host, ws_path, max_ed, ed_hdr).await?;
        }
        Ok((wrap_stream_with_morphing(stream, morph_mode), None))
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

        let is_h2_mux_carrier = matches!(net.as_str(), "grpc" | "h2" | "http2" | "xhttp" | "splithttp");
        let morph_mode = if is_h2_mux_carrier {
            TrafficMorphMode::Off
        } else {
            node.opt("morph")
                .map(TrafficMorphMode::from_str_opt)
                .unwrap_or_else(|| {
                    if node.opt("flow").map(|f| f.contains("vision")).unwrap_or(false) {
                        TrafficMorphMode::Off
                    } else {
                        global_traffic_morph_mode()
                    }
                })
        };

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
        if reality_key.is_none() && node.tls && net == "grpc" {
            let g_path = node
                .opt("path")
                .or_else(|| node.opt("grpc-service-name"))
                .unwrap_or("/GunService/Tun");
            if let Ok(s) = crate::carriers::dial_pooled_grpc_gun_tls_carrier(
                server_sa,
                sni_host,
                g_path,
                node.skip_cert_verify,
                self.fwmark,
            )
            .await
            {
                return Ok((wrap_stream_with_morphing(s, morph_mode), None));
            }
        }
        if reality_key.is_none() && node.tls && (net == "h2" || net == "http2") {
            let h2_path = node.opt("path").or(node.ws_path.as_deref()).unwrap_or("/");
            if let Ok(s) = crate::carriers::dial_pooled_h2_tls_carrier(
                server_sa,
                sni_host,
                h2_path,
                node.skip_cert_verify,
                self.fwmark,
            )
            .await
            {
                return Ok((wrap_stream_with_morphing(s, morph_mode), None));
            }
        }

        let tcp = dial_protected_tcp(server_sa, self.fwmark).await?;
        if let Some(r_pub) = reality_key {
            let short_id = node.opt("short-id").or_else(|| node.opt("reality-short-id")).unwrap_or("");
            let strict_pqc = matches!(node.pqc, crate::pqc_tls::PqcPolicy::True)
                || node
                    .opt("pqc")
                    .map(|p| p.eq_ignore_ascii_case("true") || p == "1")
                    .unwrap_or(false);
            let explicit_pqc_off = matches!(node.pqc, crate::pqc_tls::PqcPolicy::False)
                || node
                    .opt("pqc")
                    .map(|p| p.eq_ignore_ascii_case("false") || p == "0" || p.eq_ignore_ascii_case("off"))
                    .unwrap_or(false);
            let peer_cached_no_pqc = !strict_pqc
                && PQC_UNSUPPORTED_PEERS
                    .get()
                    .map(|m| m.lock().contains(&server_sa))
                    .unwrap_or(false);
            let pqc_on = !explicit_pqc_off && !peer_cached_no_pqc;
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
                // P1: only downgrade to classic X25519 when (a) PQC was not demanded
                // strictly (`PqcPolicy::True`) and (b) the failure looks like a genuine
                // handshake/protocol rejection — never on resets/timeouts/EOF, which an
                // on-path attacker can trivially inject to force a downgrade.
                Err(e) if pqc_on && !strict_pqc && pqc_fallback_allowed(&e) => {
                    if let Ok(tcp_retry) = dial_protected_tcp(server_sa, self.fwmark).await {
                        let s = crate::reality_tls13::establish_reality_tls13_stream_with_splice(
                            Box::new(tcp_retry),
                            sni_host,
                            r_pub,
                            short_id,
                            &alpns,
                            false,
                            splice_ctrl.clone(),
                        )
                        .await?;
                        let cache = PQC_UNSUPPORTED_PEERS
                            .get_or_init(|| parking_lot::Mutex::new(std::collections::HashSet::new()));
                        let mut guard = cache.lock();
                        if guard.len() >= 1024 {
                            guard.clear();
                        }
                        guard.insert(server_sa);
                        s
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
                let max_ed = node.opt("max-early-data").and_then(|s| s.trim().parse::<usize>().ok());
                let ed_hdr = node.opt("early-data-header-name");
                stream = crate::carriers::upgrade_websocket_client_ext(stream, ws_host, ws_path, max_ed, ed_hdr).await?;
            }
            let eff_morph = if splice_ctrl.is_some() {
                TrafficMorphMode::Off
            } else {
                morph_mode
            };
            return Ok((wrap_stream_with_morphing(stream, eff_morph), splice_ctrl));
        }

        let mut stream: BoxedByteStream = if node.tls {
            // Match `mihomo/adapter/outbound/{http.go,socks5.go}`: leave ALPN empty by default on `HttpOut` & `Socks5Out`
            // unless `alpn` is explicitly set, avoiding TLS 1.3 `NoApplicationProtocol` alerts or accidental `h2` upgrades!
            let alpn: Vec<Vec<u8>> = if let Some(explicit_alpn) = node.opt("alpn") {
                explicit_alpn
                    .split(',')
                    .map(|s| s.trim().as_bytes().to_vec())
                    .filter(|v| !v.is_empty())
                    .collect()
            } else if net == "ws" {
                vec![b"http/1.1".to_vec()]
            } else if net == "h2" || net == "http2" || net == "grpc" {
                vec![b"h2".to_vec()]
            } else if matches!(
                node.kind,
                OutboundProtocolKind::HttpOut | OutboundProtocolKind::Socks5Out
            ) {
                Vec::new()
            } else {
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            };
            let connector = build_tls_connector(node.skip_cert_verify, alpn.clone());
            let sni = parse_tls_server_name(sni_host)?;
            let is_ip_sni = matches!(sni, rustls::pki_types::ServerName::IpAddress(_));
            match connector.connect(sni, tcp).await {
                Ok(tls) => Box::new(tls),
                Err(first_tls_err) if is_ip_sni && node.skip_cert_verify => {
                    // `rustls` omits RFC 6066 `server_name` extension when `ServerName` is an IP literal;
                    // retry with DNS-name `"localhost"` in case upstream OpenSSL/Nginx/Xray mandates SNI!
                    let tcp_retry = dial_protected_tcp(server_sa, self.fwmark).await?;
                    let dns_sni = parse_tls_server_name("localhost")?;
                    let tls_retry = connector
                        .connect(dns_sni, tcp_retry)
                        .await
                        .map_err(|_| first_tls_err)?;
                    Box::new(tls_retry)
                }
                Err(e) => return Err(e),
            }
        } else {
            Box::new(tcp)
        };

        if net == "ws" {
            let ws_path = node.ws_path.as_deref().or_else(|| node.opt("path")).unwrap_or("/");
            let ws_host = node.opt("ws-host").or_else(|| node.opt("host")).unwrap_or(sni_host);
            let max_ed = node.opt("max-early-data").and_then(|s| s.trim().parse::<usize>().ok());
            let ed_hdr = node.opt("early-data-header-name");
            stream = crate::carriers::upgrade_websocket_client_ext(stream, ws_host, ws_path, max_ed, ed_hdr).await?;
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

static PQC_UNSUPPORTED_PEERS: std::sync::OnceLock<parking_lot::Mutex<std::collections::HashSet<SocketAddr>>> =
    std::sync::OnceLock::new();

/// Audit P1: allow fallback from hybrid `X25519MLKEM768` (`0x11EC`) to classic `X25519`
/// ONLY when the TLS 1.3 peer explicitly rejected the hybrid group/key-share (HelloRetryRequest
/// or unsupported group / ML-KEM error) — never on active resets/timeouts/EOF or auth mismatches.
fn pqc_fallback_allowed(err: &io::Error) -> bool {
    match err.kind() {
        io::ErrorKind::InvalidData | io::ErrorKind::PermissionDenied => {
            let msg = err.to_string();
            msg.contains("HelloRetryRequest")
                || msg.contains("unsupported ServerHello group")
                || msg.contains("ML-KEM-768")
        }
        _ => false,
    }
}

// ============================================================================
// 1. Trojan Wire Protocol (`SHA224(password)` hex + CRLF + CMD 0x01 + ATYP + CRLF)
// ============================================================================
pub async fn establish_trojan_stream(
    stream: BoxedByteStream,
    password: &str,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    establish_trojan_stream_with_init(stream, password, target, &[]).await
}

pub async fn establish_trojan_stream_with_init(
    mut stream: BoxedByteStream,
    password: &str,
    target: &ProxyTargetAddr,
    initial_payload: &[u8],
) -> io::Result<BoxedByteStream> {
    let mut hasher = Sha224::new();
    Md5Digest::update(&mut hasher, password.as_bytes());
    let digest = Md5Digest::finalize(hasher);
    let hex_pwd = hex::encode(digest);

    // Coalesce Trojan header + 0.5-RTT initial client payload into a single TLS record / TCP write.
    let mut hdr = Vec::with_capacity(96 + initial_payload.len());
    hdr.extend_from_slice(hex_pwd.as_bytes());
    hdr.extend_from_slice(b"\r\n\x01");
    target.encode_socks_addr(&mut hdr);
    hdr.extend_from_slice(b"\r\n");
    if !initial_payload.is_empty() {
        hdr.extend_from_slice(initial_payload);
    }

    let write_res = stream.write_all(&hdr).await;
    hdr.zeroize();
    write_res?;
    stream.flush().await?;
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
    establish_vless_cmd_stream_with_splice_and_init(inner, uuid_str, cmd, enable_vision, splice_ctrl, target, &[]).await
}

pub async fn establish_vless_cmd_stream_with_splice_and_init(
    mut inner: BoxedByteStream,
    uuid_str: &str,
    cmd: u8,
    enable_vision: bool,
    splice_ctrl: Option<Arc<crate::vision_reality::VisionSpliceControl>>,
    target: &ProxyTargetAddr,
    initial_payload: &[u8],
) -> io::Result<BoxedByteStream> {
    let parsed_uuid = uuid::Uuid::parse_str(uuid_str.trim())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid VLESS UUID: {e}")))?;
    let coalesce_now = !enable_vision && cmd == 0x01 && !initial_payload.is_empty();
    let mut hdr = Vec::with_capacity(96 + if coalesce_now { initial_payload.len() } else { 0 });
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
    if coalesce_now {
        hdr.extend_from_slice(initial_payload);
        inner.write_all(&hdr).await?;
        inner.flush().await?;
        hdr.clear();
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
    Aes128Cfb,
    Aes128Gcm,
    ChaCha20Poly1305,
    None,
}

fn vmess_next_alter_uuid(prev: &[u8; 16]) -> [u8; 16] {
    let mut md5 = Md5::new();
    md5.update(prev);
    md5.update(b"16167dc8-16b6-4e6d-b8bb-65dd68113a81");
    loop {
        let cand: [u8; 16] = md5.clone().finalize().into();
        if &cand != prev {
            return cand;
        }
        md5.update(b"533eff8a-4113-4b10-b5ce-0f5d76b98cd2");
    }
}

fn vmess_pick_auth_uuid(primary: &[u8; 16], alter_id: u16) -> [u8; 16] {
    if alter_id == 0 {
        return *primary;
    }
    let idx = rand::thread_rng().gen_range(0..=(alter_id.min(256) as usize));
    if idx == 0 {
        return *primary;
    }
    let mut cur = *primary;
    for _ in 0..idx {
        cur = vmess_next_alter_uuid(&cur);
    }
    cur
}

pub async fn establish_vmess_aead_stream(
    inner: BoxedByteStream,
    uuid_str: &str,
    cipher_str: &str,
    chunk_masking: bool,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    establish_vmess_stream_ext(inner, uuid_str, cipher_str, 0, Some(true), chunk_masking, target).await
}

/// Maximum plaintext payload per VMess AEAD/CFB chunk (`16384 - 16 = 16368` bytes) so the
/// 2-byte chunk wire length (`plaintext + 16B AEAD tag`) NEVER exceeds V2Ray/Xray's `16384` limit.
const VMESS_MAX_PLAIN_CHUNK: usize = 16368;
const VMESS_COALESCE_WRITE_BUDGET: usize = 4 * VMESS_MAX_PLAIN_CHUNK;

/// Complete VMess Stream supporting BOTH modern `VMess AEAD` (`alterId == 0`) AND historical
/// `VMess MD5` (`alterId > 0` / `vmess-aead=false`) + `aes-128-cfb` (`Security = 0x01`) body framing.
pub async fn establish_vmess_stream_ext(
    inner: BoxedByteStream,
    uuid_str: &str,
    cipher_str: &str,
    alter_id: u16,
    explicit_aead: Option<bool>,
    chunk_masking: bool,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    establish_vmess_stream_ext_with_init(
        inner,
        uuid_str,
        cipher_str,
        alter_id,
        explicit_aead,
        chunk_masking,
        target,
        &[],
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn establish_vmess_stream_ext_with_init(
    inner: BoxedByteStream,
    uuid_str: &str,
    cipher_str: &str,
    alter_id: u16,
    explicit_aead: Option<bool>,
    chunk_masking: bool,
    target: &ProxyTargetAddr,
    initial_payload: &[u8],
) -> io::Result<BoxedByteStream> {
    let state = establish_vmess_cmd_state_with_init(
        inner,
        uuid_str,
        cipher_str,
        alter_id,
        explicit_aead,
        chunk_masking,
        0x01, // RequestCommandTCP
        target,
        initial_payload,
    )
    .await?;
    Ok(Box::new(state))
}

/// Full-duplex VMess native UDP channel (`CMD = 0x02`, `OPT_CHUNK_STREAM = 0x01`), where each
/// VMess AEAD/CFB chunk corresponds 1-to-1 with a single UDP datagram across V2Ray, Xray, Mihomo, and sing-box.
pub struct VmessDatagramChannel {
    writer: tokio::sync::Mutex<(tokio::io::WriteHalf<BoxedByteStream>, VmessAeadStream)>,
    reader: tokio::sync::Mutex<(tokio::io::ReadHalf<BoxedByteStream>, VmessAeadStream)>,
}

impl VmessDatagramChannel {
    pub async fn send_packet(&self, payload: &[u8]) -> io::Result<()> {
        if payload.len() > 16384 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "VMess UDP datagram exceeds 16384-byte chunk limit",
            ));
        }
        let mut g = self.writer.lock().await;
        let frame = g.1.seal_body_chunk(payload)?;
        g.0.write_all(&frame).await?;
        g.0.flush().await
    }

    pub async fn recv_packet(&self) -> io::Result<Vec<u8>> {
        let mut g = self.reader.lock().await;
        loop {
            if !g.1.rx_plain.is_empty() {
                return Ok(std::mem::take(&mut g.1.rx_plain));
            }
            if g.1.eof {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "VMess UDP stream EOF"));
            }
            if g.1.try_decode_rx()? {
                if !g.1.rx_plain.is_empty() {
                    return Ok(std::mem::take(&mut g.1.rx_plain));
                }
                if g.1.eof {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "VMess UDP stream EOF"));
                }
            }
            let mut tmp = [0u8; 16384];
            let n = g.0.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "VMess UDP stream closed"));
            }
            if g.1.rx_raw.len().saturating_sub(g.1.rx_raw_pos).saturating_add(n) > 262_144 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "VMess UDP buffer overflow"));
            }
            g.1.rx_raw.extend_from_slice(&tmp[..n]);
        }
    }
}

pub async fn establish_vmess_udp_channel(
    inner: BoxedByteStream,
    uuid_str: &str,
    cipher_str: &str,
    alter_id: u16,
    explicit_aead: Option<bool>,
    chunk_masking: bool,
    target: &ProxyTargetAddr,
) -> io::Result<VmessDatagramChannel> {
    let mut base_state = establish_vmess_cmd_state(
        inner,
        uuid_str,
        cipher_str,
        alter_id,
        explicit_aead,
        chunk_masking,
        0x02, // RequestCommandUDP
        target,
    )
    .await?;
    let real_inner = std::mem::replace(&mut base_state.inner, Box::new(tokio::io::empty()));
    let (rh, wh) = tokio::io::split(real_inner);
    let tx_state = VmessAeadStream {
        inner: Box::new(tokio::io::empty()),
        is_aead: base_state.is_aead,
        sec: base_state.sec,
        tx_cipher: std::mem::replace(&mut base_state.tx_cipher, VmessPreKeyedCipher::None),
        rx_cipher: VmessPreKeyedCipher::None,
        req_iv: base_state.req_iv,
        resp_key: [0u8; 16],
        resp_iv: [0u8; 16],
        resp_v: 0,
        tx_mask: base_state.tx_mask.take(),
        rx_mask: None,
        tx_count: 0,
        rx_count: 0,
        resp_hdr_verified: true,
        resp_hdr_len: None,
        pending_chunk_len: None,
        rx_raw: Vec::new(),
        rx_raw_pos: 0,
        rx_plain: Vec::new(),
        rx_pos: 0,
        tx_buf: Vec::new(),
        tx_pos: 0,
        eof: false,
    };
    Ok(VmessDatagramChannel {
        writer: tokio::sync::Mutex::new((wh, tx_state)),
        reader: tokio::sync::Mutex::new((rh, base_state)),
    })
}

#[allow(clippy::too_many_arguments)]
async fn establish_vmess_cmd_state(
    inner: BoxedByteStream,
    uuid_str: &str,
    cipher_str: &str,
    alter_id: u16,
    explicit_aead: Option<bool>,
    chunk_masking: bool,
    cmd_byte: u8,
    target: &ProxyTargetAddr,
) -> io::Result<VmessAeadStream> {
    establish_vmess_cmd_state_with_init(
        inner,
        uuid_str,
        cipher_str,
        alter_id,
        explicit_aead,
        chunk_masking,
        cmd_byte,
        target,
        &[],
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn establish_vmess_cmd_state_with_init(
    inner: BoxedByteStream,
    uuid_str: &str,
    cipher_str: &str,
    alter_id: u16,
    explicit_aead: Option<bool>,
    chunk_masking: bool,
    cmd_byte: u8,
    target: &ProxyTargetAddr,
    initial_payload: &[u8],
) -> io::Result<VmessAeadStream> {
    let uid = uuid::Uuid::parse_str(uuid_str.trim())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid VMess UUID: {e}")))?;
    let cmd_key = vmess_cmd_key(uid.as_bytes());
    let is_aead = explicit_aead.unwrap_or(alter_id == 0);

    let c_lower = cipher_str.trim().to_ascii_lowercase();
    let (sec_code, body_sec) = match c_lower.as_str() {
        "aes-128-cfb" => (1u8, VmessBodySecurity::Aes128Cfb),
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
    plain_hdr.push(cmd_byte); // 0x01 = TCP, 0x02 = UDP
    target.encode_vless_addr(&mut plain_hdr);
    let fnv = fnv1a_32(&plain_hdr);
    plain_hdr.extend_from_slice(&fnv.to_be_bytes());

    let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let init_cap_extra = if cmd_byte == 0x01 && !initial_payload.is_empty() {
        initial_payload.len() + 64
    } else {
        0
    };
    let mut wire_handshake = if is_aead {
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

        let mut buf = Vec::with_capacity(16 + hdr_len_buf.len() + 8 + plain_hdr.len() + init_cap_extra);
        buf.extend_from_slice(&auth_id);
        buf.extend_from_slice(&hdr_len_buf);
        buf.extend_from_slice(&conn_nonce);
        buf.extend_from_slice(&plain_hdr);
        buf
    } else {
        // Historical VMess MD5 Request Header (`mihomo/transport/vmess/conn.go:sendRequest`):
        // `[HMAC-MD5(alter_uuid, ts_be8) (16B) | AES-128-CFB(cmd_key, MD5(ts_be8 x 4), plain_hdr)]`
        let auth_uuid = vmess_pick_auth_uuid(uid.as_bytes(), alter_id);
        let ts_be = ts.to_be_bytes();
        let mut mac = <Hmac<Md5> as Mac>::new_from_slice(&auth_uuid).unwrap();
        mac.update(&ts_be);
        let auth16: [u8; 16] = mac.finalize().into_bytes().into();

        let mut ts_md5 = Md5::new();
        for _ in 0..4 {
            ts_md5.update(ts_be);
        }
        let hdr_iv16: [u8; 16] = ts_md5.finalize().into();
        let mut hdr_cfb = AesCfb128::new_128(&cmd_key, &hdr_iv16)?;
        hdr_cfb.encrypt_stream(&mut plain_hdr);

        let mut buf = Vec::with_capacity(16 + plain_hdr.len() + init_cap_extra);
        buf.extend_from_slice(&auth16);
        buf.extend_from_slice(&plain_hdr);
        buf
    };

    let mut resp_key = [0u8; 16];
    let mut resp_iv = [0u8; 16];
    if is_aead {
        resp_key.copy_from_slice(&<Sha256 as Md5Digest>::digest(req_body_key)[..16]);
        resp_iv.copy_from_slice(&<Sha256 as Md5Digest>::digest(req_body_iv)[..16]);
    } else {
        let mut mk = Md5::new();
        mk.update(req_body_key);
        resp_key = mk.finalize().into();
        let mut miv = Md5::new();
        miv.update(req_body_iv);
        resp_iv = miv.finalize().into();
    }

    let (tx_cipher, rx_cipher) = match body_sec {
        VmessBodySecurity::Aes128Cfb => (
            VmessPreKeyedCipher::Cfb(Box::new(AesCfb128::new_128(&req_body_key, &req_body_iv)?)),
            VmessPreKeyedCipher::Cfb(Box::new(AesCfb128::new_128(&resp_key, &resp_iv)?)),
        ),
        VmessBodySecurity::Aes128Gcm => (
            VmessPreKeyedCipher::Aes(Box::new(Aes128Gcm::new_from_slice(&req_body_key).unwrap())),
            VmessPreKeyedCipher::Aes(Box::new(Aes128Gcm::new_from_slice(&resp_key).unwrap())),
        ),
        VmessBodySecurity::ChaCha20Poly1305 => {
            let tk = vmess_chacha_key(&req_body_key);
            let rk = vmess_chacha_key(&resp_key);
            (
                VmessPreKeyedCipher::ChaCha(Box::new(ChaCha20Poly1305::new_from_slice(&tk).unwrap())),
                VmessPreKeyedCipher::ChaCha(Box::new(ChaCha20Poly1305::new_from_slice(&rk).unwrap())),
            )
        }
        VmessBodySecurity::None => (VmessPreKeyedCipher::None, VmessPreKeyedCipher::None),
    };

    let mut state = VmessAeadStream {
        inner,
        is_aead,
        sec: body_sec,
        tx_cipher,
        rx_cipher,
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
        rx_raw: Vec::with_capacity(65536),
        rx_raw_pos: 0,
        rx_plain: Vec::with_capacity(65536),
        rx_pos: 0,
        tx_buf: Vec::with_capacity(65600),
        tx_pos: 0,
        eof: false,
    };

    // 0.5-RTT First-Flight Coalescing: pack `[VMess AuthID + AEAD Header + Encrypted Initial Payload]`
    // into a single carrier write so gRPC Gun / HTTP/2 / TLS delivers header + ClientHello in 1 frame!
    if cmd_byte == 0x01 && !initial_payload.is_empty() {
        for part in initial_payload.chunks(VMESS_MAX_PLAIN_CHUNK) {
            state.seal_body_chunk_into(part, &mut wire_handshake)?;
        }
    }
    state.inner.write_all(&wire_handshake).await?;
    state.inner.flush().await?;

    Ok(state)
}

enum VmessPreKeyedCipher {
    Cfb(Box<AesCfb128>),
    Aes(Box<Aes128Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
    None,
}

struct VmessAeadStream {
    inner: BoxedByteStream,
    is_aead: bool,
    sec: VmessBodySecurity,
    tx_cipher: VmessPreKeyedCipher,
    rx_cipher: VmessPreKeyedCipher,
    req_iv: [u8; 16],
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    resp_v: u8,
    tx_mask: Option<Shake128MaskGen>,
    rx_mask: Option<Shake128MaskGen>,
    tx_count: u32,
    rx_count: u32,
    resp_hdr_verified: bool,
    resp_hdr_len: Option<usize>,
    pending_chunk_len: Option<usize>,
    rx_raw: Vec<u8>,
    rx_raw_pos: usize,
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

    fn compact_rx_raw(&mut self) {
        if self.rx_raw_pos == 0 {
            return;
        }
        if self.rx_raw_pos >= self.rx_raw.len() {
            self.rx_raw.clear();
            self.rx_raw_pos = 0;
        } else if self.rx_raw_pos >= 65536 {
            let p = self.rx_raw_pos;
            self.rx_raw.drain(..p);
            self.rx_raw_pos = 0;
        }
    }

    fn seal_body_chunk_into(&mut self, plain: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        if let VmessPreKeyedCipher::Cfb(cfb) = &mut self.tx_cipher {
            // V2Ray `SecurityType_AES128_CFB (0x01)`: `[2B len ((plain.len()+4) XOR mask) | 4B FNV1a(plain) | plain]`
            // encrypted over the continuous AES-128-CFB stream (`reqBodyKey`, `reqBodyIV`).
            let mut wire_len = (plain.len() + 4) as u16;
            if let Some(m) = &mut self.tx_mask {
                wire_len ^= m.next_u16();
            }
            let fnv = fnv1a_32(plain);
            let start = out.len();
            out.reserve(6 + plain.len());
            out.extend_from_slice(&wire_len.to_be_bytes());
            out.extend_from_slice(&fnv.to_be_bytes());
            out.extend_from_slice(plain);
            cfb.encrypt_stream(&mut out[start..]);
            return Ok(());
        }

        if self.sec == VmessBodySecurity::None {
            let mut wire_len = plain.len() as u16;
            if let Some(m) = &mut self.tx_mask {
                wire_len ^= m.next_u16();
            }
            out.reserve(2 + plain.len());
            out.extend_from_slice(&wire_len.to_be_bytes());
            out.extend_from_slice(plain);
            return Ok(());
        }

        if self.tx_count > u16::MAX as u32 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "VMess AEAD 16-bit TX chunk counter exhausted; closing stream to prevent AES-GCM nonce reuse",
            ));
        }
        let nonce = Self::body_nonce(self.tx_count as u16, &self.req_iv);
        self.tx_count = self.tx_count.saturating_add(1);

        let mut wire_len = (plain.len() + 16) as u16;
        if let Some(m) = &mut self.tx_mask {
            wire_len ^= m.next_u16();
        }
        out.reserve(2 + plain.len() + 16);
        out.extend_from_slice(&wire_len.to_be_bytes());
        let body_start = out.len();
        out.extend_from_slice(plain);

        match &self.tx_cipher {
            VmessPreKeyedCipher::Aes(c) => {
                let tag = c
                    .encrypt_in_place_detached(AesNonce::from_slice(&nonce), b"", &mut out[body_start..])
                    .map_err(|_| io::Error::new(io::ErrorKind::Other, "VMess body AES seal failed"))?;
                out.extend_from_slice(tag.as_slice());
            }
            VmessPreKeyedCipher::ChaCha(c) => {
                let tag = c
                    .encrypt_in_place_detached(ChaNonce::from_slice(&nonce), b"", &mut out[body_start..])
                    .map_err(|_| io::Error::new(io::ErrorKind::Other, "VMess body ChaCha seal failed"))?;
                out.extend_from_slice(tag.as_slice());
            }
            VmessPreKeyedCipher::None | VmessPreKeyedCipher::Cfb(_) => {}
        }
        Ok(())
    }

    fn seal_body_chunk(&mut self, plain: &[u8]) -> io::Result<Vec<u8>> {
        let mut frame = Vec::with_capacity(2 + plain.len() + 16);
        self.seal_body_chunk_into(plain, &mut frame)?;
        Ok(frame)
    }

    fn try_decode_rx(&mut self) -> io::Result<bool> {
        if !self.resp_hdr_verified {
            if self.is_aead {
                if self.resp_hdr_len.is_none() {
                    if self.rx_raw.len() - self.rx_raw_pos < 18 {
                        return Ok(false);
                    }
                    let mut len_ct = self.rx_raw[self.rx_raw_pos..self.rx_raw_pos + 18].to_vec();
                    let lk = vmess_kdf(&self.resp_key, &[b"AEAD Resp Header Len Key"]);
                    let liv = vmess_kdf(&self.resp_iv, &[b"AEAD Resp Header Len IV"]);
                    Aes128Gcm::new_from_slice(&lk[..16])
                        .unwrap()
                        .decrypt_in_place(AesNonce::from_slice(&liv[..12]), b"", &mut len_ct)
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "VMess resp len AEAD failed"))?;
                    self.rx_raw_pos += 18;
                    self.compact_rx_raw();
                    let hlen = u16::from_be_bytes([len_ct[0], len_ct[1]]) as usize;
                    self.resp_hdr_len = Some(hlen);
                }
                let hlen = self.resp_hdr_len.unwrap();
                if self.rx_raw.len() - self.rx_raw_pos < hlen + 16 {
                    return Ok(false);
                }
                let mut hdr_ct = self.rx_raw[self.rx_raw_pos..self.rx_raw_pos + hlen + 16].to_vec();
                self.rx_raw_pos += hlen + 16;
                self.compact_rx_raw();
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
            } else {
                // Historical VMess MD5 Response Header (`mihomo/transport/vmess/conn.go:recvResponse`): 4 bytes AES-128-CFB
                if self.rx_raw.len() - self.rx_raw_pos < 4 {
                    return Ok(false);
                }
                let mut hdr4 = [0u8; 4];
                hdr4.copy_from_slice(&self.rx_raw[self.rx_raw_pos..self.rx_raw_pos + 4]);
                self.rx_raw_pos += 4;
                self.compact_rx_raw();
                if let VmessPreKeyedCipher::Cfb(cfb) = &mut self.rx_cipher {
                    cfb.decrypt_stream(&mut hdr4);
                } else {
                    let mut hdr_cfb = AesCfb128::new_128(&self.resp_key, &self.resp_iv)?;
                    hdr_cfb.decrypt_stream(&mut hdr4);
                }
                if hdr4[0] != self.resp_v {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "VMess legacy MD5 resp_v verification mismatch",
                    ));
                }
                self.resp_hdr_verified = true;
            }
        }

        if let VmessPreKeyedCipher::Cfb(cfb) = &mut self.rx_cipher {
            if self.pending_chunk_len.is_none() {
                if self.rx_raw.len() - self.rx_raw_pos < 2 {
                    return Ok(false);
                }
                let mut len_b = [self.rx_raw[self.rx_raw_pos], self.rx_raw[self.rx_raw_pos + 1]];
                self.rx_raw_pos += 2;
                cfb.decrypt_stream(&mut len_b);
                let mut clen = u16::from_be_bytes(len_b);
                if let Some(m) = &mut self.rx_mask {
                    clen ^= m.next_u16();
                }
                self.pending_chunk_len = Some(clen as usize);
            }
            let clen = self.pending_chunk_len.unwrap();
            if clen < 4 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "VMess CFB chunk < 4B"));
            }
            if self.rx_raw.len() - self.rx_raw_pos < clen {
                return Ok(false);
            }
            let start = self.rx_raw_pos;
            self.rx_raw_pos += clen;
            if let VmessPreKeyedCipher::Cfb(cfb2) = &mut self.rx_cipher {
                cfb2.decrypt_stream(&mut self.rx_raw[start..start + clen]);
            }
            self.pending_chunk_len = None;
            let got_fnv = u32::from_be_bytes([
                self.rx_raw[start],
                self.rx_raw[start + 1],
                self.rx_raw[start + 2],
                self.rx_raw[start + 3],
            ]);
            let plain = &self.rx_raw[start + 4..start + clen];
            if fnv1a_32(plain) != got_fnv {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "VMess CFB FNV1a checksum mismatch"));
            }
            if plain.is_empty() {
                self.eof = true;
            } else {
                self.rx_plain.extend_from_slice(plain);
            }
            self.compact_rx_raw();
            return Ok(true);
        }

        if self.pending_chunk_len.is_none() {
            if self.rx_raw.len() - self.rx_raw_pos < 2 {
                return Ok(false);
            }
            let mut clen = u16::from_be_bytes([self.rx_raw[self.rx_raw_pos], self.rx_raw[self.rx_raw_pos + 1]]);
            self.rx_raw_pos += 2;
            self.compact_rx_raw();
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
            if self.rx_raw.len() - self.rx_raw_pos < clen {
                return Ok(false);
            }
            self.rx_plain.extend_from_slice(&self.rx_raw[self.rx_raw_pos..self.rx_raw_pos + clen]);
            self.rx_raw_pos += clen;
            self.compact_rx_raw();
            self.pending_chunk_len = None;
            return Ok(true);
        }

        if clen < 16 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "VMess AEAD chunk < 16B"));
        }
        if self.rx_raw.len() - self.rx_raw_pos < clen {
            return Ok(false);
        }
        if self.rx_count > u16::MAX as u32 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "VMess AEAD 16-bit RX chunk counter exhausted; closing stream to prevent AES-GCM nonce reuse",
            ));
        }
        let nonce = Self::body_nonce(self.rx_count as u16, &self.resp_iv);
        self.rx_count = self.rx_count.saturating_add(1);

        // Zero-allocation in-place AEAD decryption directly inside `self.rx_raw`
        let start = self.rx_raw_pos;
        let plain_len = clen - 16;
        let tag_start = start + plain_len;
        let mut tag_bytes = [0u8; 16];
        tag_bytes.copy_from_slice(&self.rx_raw[tag_start..start + clen]);
        match &self.rx_cipher {
            VmessPreKeyedCipher::Aes(c) => {
                c.decrypt_in_place_detached(
                    AesNonce::from_slice(&nonce),
                    b"",
                    &mut self.rx_raw[start..tag_start],
                    aes_gcm::Tag::from_slice(&tag_bytes),
                )
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "VMess body AES open failed"))?;
            }
            VmessPreKeyedCipher::ChaCha(c) => {
                c.decrypt_in_place_detached(
                    ChaNonce::from_slice(&nonce),
                    b"",
                    &mut self.rx_raw[start..tag_start],
                    chacha20poly1305::Tag::from_slice(&tag_bytes),
                )
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "VMess body ChaCha open failed"))?;
            }
            VmessPreKeyedCipher::None | VmessPreKeyedCipher::Cfb(_) => {}
        }
        self.rx_raw_pos += clen;
        self.pending_chunk_len = None;

        if plain_len == 0 {
            self.eof = true;
        } else {
            self.rx_plain.extend_from_slice(&self.rx_raw[start..tag_start]);
        }
        self.compact_rx_raw();
        Ok(true)
    }
}

impl AsyncRead for VmessAeadStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            while !self.eof
                && self.rx_plain.len().saturating_sub(self.rx_pos) < buf.remaining()
                && self.try_decode_rx()?
            {}

            let have_plain = self.rx_plain.len().saturating_sub(self.rx_pos);
            if have_plain >= buf.remaining() || (have_plain > 0 && self.eof) {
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

            let mut tmp = [0u8; 65536];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        if have_plain > 0 {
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
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    self.rx_raw.extend_from_slice(filled);
                }
                Poll::Ready(Err(e)) => {
                    if have_plain > 0 {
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
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {
                    if have_plain > 0 {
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
                    return Poll::Pending;
                }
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

        // Batch-seal up to 64 KiB (up to 4 x 16368-byte VMess chunks) directly into reusable `self.tx_buf`
        // so gRPC Gun / HTTP/2 receives one 64 KiB frame instead of four 16 KiB frames!
        let take_total = src.len().min(VMESS_COALESCE_WRITE_BUDGET);
        let mut tx_buf = std::mem::take(&mut self.tx_buf);
        for part in src[..take_total].chunks(VMESS_MAX_PLAIN_CHUNK) {
            if let Err(e) = self.seal_body_chunk_into(part, &mut tx_buf) {
                tx_buf.clear();
                self.tx_buf = tx_buf;
                return Poll::Ready(Err(e));
            }
        }
        self.tx_buf = tx_buf;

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
        Poll::Ready(Ok(take_total))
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
    XChaCha20Poly1305,
}

enum SsActiveCipher {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
    XChaCha(Box<XChaCha20Poly1305>),
}

impl SsActiveCipher {
    fn new(algo: SsCipherAlgo, subkey: &[u8]) -> Self {
        match algo {
            SsCipherAlgo::Aes128Gcm => Self::Aes128(Box::new(Aes128Gcm::new_from_slice(&subkey[..16]).unwrap())),
            SsCipherAlgo::Aes256Gcm => Self::Aes256(Box::new(Aes256Gcm::new_from_slice(&subkey[..32]).unwrap())),
            SsCipherAlgo::ChaCha20Poly1305 => {
                Self::ChaCha(Box::new(ChaCha20Poly1305::new_from_slice(&subkey[..32]).unwrap()))
            }
            SsCipherAlgo::XChaCha20Poly1305 => {
                Self::XChaCha(Box::new(XChaCha20Poly1305::new_from_slice(&subkey[..32]).unwrap()))
            }
        }
    }

    fn seal(&self, nonce: &[u8; 24], buf: &mut Vec<u8>) -> io::Result<()> {
        match self {
            SsActiveCipher::Aes128(c) => c
                .encrypt_in_place(AesNonce::from_slice(&nonce[..12]), b"", buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS AES128 seal failed")),
            SsActiveCipher::Aes256(c) => c
                .encrypt_in_place(AesNonce::from_slice(&nonce[..12]), b"", buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS AES256 seal failed")),
            SsActiveCipher::ChaCha(c) => c
                .encrypt_in_place(ChaNonce::from_slice(&nonce[..12]), b"", buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS ChaCha seal failed")),
            SsActiveCipher::XChaCha(c) => c
                .encrypt_in_place(XNonce::from_slice(nonce), b"", buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS XChaCha seal failed")),
        }
    }

    fn open(&self, nonce: &[u8; 24], buf: &mut Vec<u8>) -> io::Result<()> {
        match self {
            SsActiveCipher::Aes128(c) => c
                .decrypt_in_place(AesNonce::from_slice(&nonce[..12]), b"", buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS AES128 open failed")),
            SsActiveCipher::Aes256(c) => c
                .decrypt_in_place(AesNonce::from_slice(&nonce[..12]), b"", buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS AES256 open failed")),
            SsActiveCipher::ChaCha(c) => c
                .decrypt_in_place(ChaNonce::from_slice(&nonce[..12]), b"", buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS ChaCha open failed")),
            SsActiveCipher::XChaCha(c) => c
                .decrypt_in_place(XNonce::from_slice(nonce), b"", buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS XChaCha open failed")),
        }
    }
}

pub fn ss_derive_master_key(password_or_b64: &str, key_len: usize, is_2022: bool) -> io::Result<Vec<u8>> {
    if is_2022 {
        let trimmed = password_or_b64.trim();
        if trimmed.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SS2022 PSK cannot be empty",
            ));
        }
        // Audit P3: explicitly reject multi-user EIH / colon-separated iPSKs instead of
        // silently discarding leading iPSK segments and producing undecryptable headers.
        if trimmed.contains(':') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SS2022 multi-user EIH (colon-separated iPSK) is not supported",
            ));
        }
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD
            .decode(trimmed)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        {
            if decoded.len() == key_len {
                return Ok(decoded);
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "SS2022 base64 PSK length mismatch: expected {key_len} bytes, got {}",
                    decoded.len()
                ),
            ));
        }
        if trimmed.ends_with('=') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SS2022 invalid base64 PSK",
            ));
        }
        // Passphrase compatibility fallback (kept for non-base64 test/example keys such as
        // `hajimi-2022-master-secret` in `hajimi-core-api` e2e tests).
        return Ok(blake3::hash(trimmed.as_bytes()).as_bytes()[..key_len].to_vec());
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
fn increment_le_nonce(nonce: &mut [u8; 24]) {
    for b in nonce.iter_mut() {
        let (next, carry) = b.overflowing_add(1);
        *b = next;
        if !carry {
            break;
        }
    }
}

const SIP022_SALT_CACHE_WINDOW_SECS: u64 = 60;
const SIP022_SALT_CACHE_CAP: usize = 4096;

static SIP022_SEEN_REQUEST_SALTS: std::sync::OnceLock<
    parking_lot::Mutex<(
        std::collections::HashMap<Vec<u8>, u64>,
        std::collections::VecDeque<(Vec<u8>, u64)>,
    )>,
> = std::sync::OnceLock::new();

/// Audit P2: records an authenticated SIP022 client request salt for 60s and returns
/// `false` if the exact salt was already seen within the active replay window.
fn check_and_record_sip022_request_salt(salt: &[u8], now_secs: u64) -> bool {
    let cache = SIP022_SEEN_REQUEST_SALTS.get_or_init(|| {
        parking_lot::Mutex::new((
            std::collections::HashMap::new(),
            std::collections::VecDeque::new(),
        ))
    });
    let mut guard = cache.lock();
    let (ref mut map, ref mut order) = *guard;
    while let Some((front_salt, ts)) = order.front() {
        if now_secs.saturating_sub(*ts) > SIP022_SALT_CACHE_WINDOW_SECS {
            let expired = front_salt.clone();
            let expired_ts = *ts;
            order.pop_front();
            if map.get(&expired) == Some(&expired_ts) {
                map.remove(&expired);
            }
        } else {
            break;
        }
    }
    if let Some(&prev_ts) = map.get(salt) {
        if now_secs.saturating_sub(prev_ts) <= SIP022_SALT_CACHE_WINDOW_SECS {
            return false;
        }
    }
    while map.len() >= SIP022_SALT_CACHE_CAP {
        if let Some((oldest_salt, oldest_ts)) = order.pop_front() {
            if map.get(&oldest_salt) == Some(&oldest_ts) {
                map.remove(&oldest_salt);
            }
        } else {
            map.clear();
            break;
        }
    }
    let owned = salt.to_vec();
    map.insert(owned.clone(), now_secs);
    order.push_back((owned, now_secs));
    true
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
    tx_nonce: [u8; 24],
    tx_buf: Vec<u8>,
    tx_cursor: usize,
    pending_addr_hdr: Option<Vec<u8>>,
    tx_2022_srv_hdr_sent: bool,
    rx_cipher: Option<SsActiveCipher>,
    rx_nonce: [u8; 24],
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
        // Per SIP022 spec: `2022-blake3-chacha20-poly1305` uses standard 12-byte nonce `ChaCha20Poly1305`
        // on TCP streams (32B salt + BLAKE3 subkey), and 24-byte `XChaCha20Poly1305` ONLY on UDP datagrams!
        if c.contains("xchacha20") {
            (SsCipherAlgo::XChaCha20Poly1305, 32)
        } else if c.contains("chacha20") {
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
        Self::establish_with_init(inner, cipher_name, secret, target, is_2022, &[])
    }

    pub fn establish_with_init(
        inner: BoxedByteStream,
        cipher_name: &str,
        secret: &str,
        target: &ProxyTargetAddr,
        is_2022: bool,
        initial_payload: &[u8],
    ) -> io::Result<Self> {
        let (algo, key_len) = Self::parse_algo(cipher_name);
        let master_key = ss_derive_master_key(secret, key_len, is_2022)?;
        let mut tx_salt = vec![0u8; key_len];
        rand::thread_rng().fill(&mut tx_salt[..]);
        let tx_subkey = ss_derive_session_subkey(&master_key, &tx_salt, is_2022);
        let tx_cipher = SsActiveCipher::new(algo, &tx_subkey);

        let mut addr_hdr = Vec::with_capacity(64);
        target.encode_socks_addr(&mut addr_hdr);

        let mut s = Self {
            inner,
            algo,
            salt_len: key_len,
            master_key,
            is_2022,
            is_server_side: false,
            local_tx_salt: tx_salt,
            peer_rx_salt: Vec::new(),
            tx_cipher,
            tx_nonce: [0u8; 24],
            tx_buf: Vec::with_capacity(16384),
            tx_cursor: 0,
            pending_addr_hdr: Some(addr_hdr),
            tx_2022_srv_hdr_sent: false,
            rx_cipher: None,
            rx_nonce: [0u8; 24],
            rx_2022_hdr_done: false,
            rx_2022_srv_var_len: None,
            rx_raw: Vec::with_capacity(16384),
            rx_plain: Vec::new(),
            rx_cursor: 0,
            rx_expect_payload_len: None,
        };
        if !initial_payload.is_empty() {
            s.encode_client_first_flight(initial_payload)?;
        }
        Ok(s)
    }

    fn encode_client_first_flight(&mut self, payload: &[u8]) -> io::Result<()> {
        let Some(mut addr_hdr) = self.pending_addr_hdr.take() else {
            return Ok(());
        };
        let salt_prefix = self.local_tx_salt.clone();
        self.tx_buf.extend_from_slice(&salt_prefix);
        if self.is_2022 {
            // Cap initial payload inside SIP022 `var_hdr` to <= 900 bytes so `salt + fixed_hdr + var_hdr`
            // ALWAYS fits inside a single <1024B TCP MSS segment on real internet paths (`MaxPaddingLength = 900`),
            // and seal any remaining initial bytes immediately as standard stream chunk(s) in the same `tx_buf`!
            let hdr_take = payload.len().min(900);
            self.seal_sip022_client_request(&addr_hdr, &payload[..hdr_take])?;
            let mut rem = &payload[hdr_take..];
            while !rem.is_empty() {
                let c_take = rem.len().min(0x3f00);
                self.seal_chunk(&rem[..c_take])?;
                rem = &rem[c_take..];
            }
        } else {
            let hdr_take = payload.len().min(0x3e00);
            addr_hdr.extend_from_slice(&payload[..hdr_take]);
            self.seal_chunk(&addr_hdr)?;
            let mut rem = &payload[hdr_take..];
            while !rem.is_empty() {
                let c_take = rem.len().min(0x3f00);
                self.seal_chunk(&rem[..c_take])?;
                rem = &rem[c_take..];
            }
        }
        Ok(())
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
            tx_nonce: [0u8; 24],
            tx_buf: tx_salt,
            tx_cursor: 0,
            pending_addr_hdr: None,
            tx_2022_srv_hdr_sent: false,
            rx_cipher: None,
            rx_nonce: [0u8; 24],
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
        // Per SIP022 §3.1.4: when initial payload is empty, add non-zero random-length random padding (`1..=900`).
        let pad_len: usize = if init_payload.is_empty() {
            rand::thread_rng().gen_range(24..=128)
        } else {
            0
        };
        let mut var_hdr = Vec::with_capacity(addr_hdr.len() + 2 + pad_len + init_payload.len() + 16);
        var_hdr.extend_from_slice(addr_hdr);
        var_hdr.extend_from_slice(&(pad_len as u16).to_be_bytes());
        if pad_len > 0 {
            let start = var_hdr.len();
            var_hdr.resize(start + pad_len, 0);
            rand::thread_rng().fill(&mut var_hdr[start..]);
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
                    let cli_ts = u64::from_be_bytes([
                        f_ct[1], f_ct[2], f_ct[3], f_ct[4],
                        f_ct[5], f_ct[6], f_ct[7], f_ct[8],
                    ]);
                    let now_ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
                    if now_ts.abs_diff(cli_ts) > 30 {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "SIP022 request timestamp outside ±30s window",
                        ));
                    }
                    if !check_and_record_sip022_request_salt(&self.peer_rx_salt, now_ts) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "SIP022 replayed client request salt rejected",
                        ));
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
        // Ensure server-speaks-first protocols (SSH/SMTP/FTP/MySQL) transmit the target header even if `poll_read`
        // is polled before any client `poll_write`!
        if !self.is_server_side && (self.pending_addr_hdr.is_some() || self.tx_cursor < self.tx_buf.len()) {
            if self.pending_addr_hdr.is_some() {
                self.encode_client_first_flight(&[])?;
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
            if self.tx_cursor == self.tx_buf.len() && !self.tx_buf.is_empty() {
                self.tx_buf.clear();
                self.tx_cursor = 0;
                let _ = Pin::new(&mut self.inner).poll_flush(cx);
            }
        }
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
            let mut tmp = [0u8; 32768];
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
        if self.pending_addr_hdr.is_some() {
            self.encode_client_first_flight(&src[..take])?;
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
        if self.pending_addr_hdr.is_some() {
            self.encode_client_first_flight(&[])?;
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
    fwmark: Option<u32>,
) -> io::Result<(std::net::UdpSocket, SocketAddr)> {
    let local_bridge = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let bridge_sa = local_bridge.local_addr()?;
    let quinn_sock = std::net::UdpSocket::bind("127.0.0.1:0")?;
    quinn_sock.set_nonblocking(true)?;
    let quinn_local_sa = quinn_sock.local_addr()?;

    let remote_udp = Arc::new(crate::carriers::dial_protected_udp(remote_sa.is_ipv6(), fwmark)?);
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
    fwmark: Option<u32>,
) -> io::Result<quinn::Connection> {
    open_quic_connection_ext(server_sa, sni, alpn, None, skip_verify, fwmark).await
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
    fwmark: Option<u32>,
) -> io::Result<(quinn::Endpoint, quinn::Connection)> {
    open_quic_endpoint_and_conn_ext(server_sa, sni, alpn, salamander_psk, false, skip_verify, fwmark).await
}

pub(crate) async fn open_quic_endpoint_and_conn_ext(
    server_sa: SocketAddr,
    sni: &str,
    alpn: &[u8],
    salamander_psk: Option<&str>,
    enable_gecko: bool,
    skip_verify: bool,
    fwmark: Option<u32>,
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
        spawn_salamander_udp_bridge(server_sa, psk.to_string(), enable_gecko, fwmark).await?
    } else {
        let prot_udp = crate::carriers::dial_protected_udp(server_sa.is_ipv6(), fwmark)?;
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
    fwmark: Option<u32>,
) -> io::Result<quinn::Connection> {
    let (_ep, conn) = open_quic_endpoint_and_conn(server_sa, sni, alpn, salamander_psk, skip_verify, fwmark).await?;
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
pub fn xplus_obfuscate_packet(key: &[u8], plain: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    let mut salt = [0u8; 16];
    rand::thread_rng().fill(&mut salt);
    let mut h = Sha256::new();
    Digest::update(&mut h, key);
    Digest::update(&mut h, salt);
    let mask: [u8; 32] = Digest::finalize(h).into();

    let mut out = Vec::with_capacity(16 + plain.len());
    out.extend_from_slice(&salt);
    for (i, &b) in plain.iter().enumerate() {
        out.push(b ^ mask[i & 31]);
    }
    out
}

pub fn xplus_deobfuscate_packet(key: &[u8], wire: &[u8]) -> Option<Vec<u8>> {
    use sha2::Digest;
    if wire.len() <= 16 {
        return None;
    }
    let salt = &wire[..16];
    let mut h = Sha256::new();
    Digest::update(&mut h, key);
    Digest::update(&mut h, salt);
    let mask: [u8; 32] = Digest::finalize(h).into();

    let mut out = Vec::with_capacity(wire.len() - 16);
    for (i, &b) in wire[16..].iter().enumerate() {
        out.push(b ^ mask[i & 31]);
    }
    Some(out)
}

async fn spawn_hysteria_v1_udp_bridge(
    remote_sa: SocketAddr,
    xplus_key: Option<String>,
    wechat_video: bool,
    fwmark: Option<u32>,
) -> io::Result<(std::net::UdpSocket, SocketAddr)> {
    let local_bridge = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let bridge_sa = local_bridge.local_addr()?;
    let quinn_sock = std::net::UdpSocket::bind("127.0.0.1:0")?;
    quinn_sock.set_nonblocking(true)?;
    let quinn_local_sa = quinn_sock.local_addr()?;

    let remote_udp = Arc::new(crate::carriers::dial_protected_udp(remote_sa.is_ipv6(), fwmark)?);
    remote_udp.connect(remote_sa).await?;
    let local_arc = Arc::new(local_bridge);
    let k_opt = xplus_key.map(|s| Arc::new(s.into_bytes()));

    let l_tx = local_arc.clone();
    let r_tx = remote_udp.clone();
    let k_tx = k_opt.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let mut sn: u32 = rand::thread_rng().gen();
        while let Ok(Ok((n, peer))) =
            tokio::time::timeout(std::time::Duration::from_secs(120), l_tx.recv_from(&mut buf)).await
        {
            if peer == quinn_local_sa && n > 0 {
                let inner_pkt = if let Some(ref k) = k_tx {
                    xplus_obfuscate_packet(k, &buf[..n])
                } else {
                    buf[..n].to_vec()
                };
                let wire = if wechat_video {
                    sn = sn.wrapping_add(1);
                    let mut w = Vec::with_capacity(13 + inner_pkt.len());
                    w.extend_from_slice(&[0xa1, 0x08]);
                    w.extend_from_slice(&sn.to_be_bytes());
                    w.extend_from_slice(&[0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]);
                    w.extend_from_slice(&inner_pkt);
                    w
                } else {
                    inner_pkt
                };
                if r_tx.send(&wire).await.is_err() {
                    break;
                }
            }
        }
    });

    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok(Ok(n)) =
            tokio::time::timeout(std::time::Duration::from_secs(120), remote_udp.recv(&mut buf)).await
        {
            let stripped = if wechat_video {
                if n <= 13 {
                    continue;
                }
                &buf[13..n]
            } else {
                &buf[..n]
            };
            let plain_opt = if let Some(ref k) = k_opt {
                xplus_deobfuscate_packet(k, stripped)
            } else {
                Some(stripped.to_vec())
            };
            if let Some(q_pkt) = plain_opt {
                if local_arc.send_to(&q_pkt, quinn_local_sa).await.is_err() {
                    break;
                }
            }
        }
    });

    Ok((quinn_sock, bridge_sa))
}

#[allow(dead_code, clippy::too_many_arguments)]
pub(crate) async fn dial_authenticated_hysteria_v1_quic(
    server_sa: SocketAddr,
    sni: &str,
    alpn_str: &str,
    up_bps: u64,
    down_bps: u64,
    auth_str: &str,
    skip_verify: bool,
    fwmark: Option<u32>,
) -> io::Result<quinn::Connection> {
    dial_authenticated_hysteria_v1_quic_ext(
        server_sa,
        sni,
        alpn_str,
        up_bps,
        down_bps,
        auth_str,
        None,
        false,
        skip_verify,
        fwmark,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn dial_authenticated_hysteria_v1_quic_ext(
    server_sa: SocketAddr,
    sni: &str,
    alpn_str: &str,
    up_bps: u64,
    down_bps: u64,
    auth_str: &str,
    xplus_obfs: Option<&str>,
    wechat_video: bool,
    skip_verify: bool,
    fwmark: Option<u32>,
) -> io::Result<quinn::Connection> {
    let obfs_tag = format!("{}:{wechat_video}", xplus_obfs.unwrap_or(""));
    let ifidx = crate::carriers::get_windows_outbound_ifindex();
    let key: QuicMuxKey = (
        server_sa,
        format!("{sni}|{alpn_str}|{obfs_tag}"),
        auth_str.to_string(),
        format!("{up_bps}:{down_bps}"),
        skip_verify,
        ifidx,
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
    let dial_lock = acquire_quic_mux_dial_lock(&HY1_DIAL_LOCKS, &key);
    let _dial_guard = dial_lock.lock().await;
    {
        let mut guard = pool.lock().await;
        if let Some((_, existing)) = guard.get(&key) {
            if existing.close_reason().is_none() {
                return Ok(existing.clone());
            }
            guard.remove(&key);
        }
    }
    let (ep, conn) = if xplus_obfs.is_some() || wechat_video {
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
        tls_cfg.alpn_protocols = alpn_str
            .split(',')
            .map(|item| item.trim().as_bytes().to_vec())
            .filter(|v| !v.is_empty())
            .collect();
        if tls_cfg.alpn_protocols.is_empty() {
            tls_cfg.alpn_protocols = vec![b"hysteria".to_vec()];
        }
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
        client_cfg.transport_config(build_high_throughput_quinn_transport());
        let (std_udp, target_sa) =
            spawn_hysteria_v1_udp_bridge(server_sa, xplus_obfs.map(str::to_string), wechat_video, fwmark).await?;
        let mut ep = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            std_udp,
            Arc::new(quinn::TokioRuntime),
        )?;
        ep.set_default_client_config(client_cfg);
        let fallback_ip_str = server_sa.ip().to_string();
        let clean_sni = sni.trim().trim_matches(['[', ']']);
        let quic_sni = if clean_sni.is_empty() { fallback_ip_str.as_str() } else { clean_sni };
        let conn = ep
            .connect(target_sa, quic_sni)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, e.to_string()))?;
        (ep, conn)
    } else {
        open_quic_endpoint_and_conn(server_sa, sni, alpn_str.as_bytes(), None, skip_verify, fwmark).await?
    };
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
async fn establish_hysteria_v1_quic_stream_ext(
    server_sa: SocketAddr,
    sni: &str,
    alpn_str: &str,
    up_bps: u64,
    down_bps: u64,
    auth_str: &str,
    xplus_obfs: Option<&str>,
    wechat_video: bool,
    skip_verify: bool,
    fwmark: Option<u32>,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let conn = dial_authenticated_hysteria_v1_quic_ext(
        server_sa,
        sni,
        alpn_str,
        up_bps,
        down_bps,
        auth_str,
        xplus_obfs,
        wechat_video,
        skip_verify,
        fwmark,
    )
    .await?;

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

type QuicMuxKey = (SocketAddr, String, String, String, bool, u32);
type QuicDialLockMap = parking_lot::Mutex<std::collections::HashMap<QuicMuxKey, Arc<tokio::sync::Mutex<()>>>>;
static HY1_MUX_POOL: std::sync::OnceLock<tokio::sync::Mutex<std::collections::HashMap<QuicMuxKey, (quinn::Endpoint, quinn::Connection)>>> =
    std::sync::OnceLock::new();
static HY1_DIAL_LOCKS: std::sync::OnceLock<QuicDialLockMap> = std::sync::OnceLock::new();
static HY2_MUX_POOL: std::sync::OnceLock<tokio::sync::Mutex<std::collections::HashMap<QuicMuxKey, (quinn::Endpoint, quinn::Connection)>>> =
    std::sync::OnceLock::new();
static HY2_DIAL_LOCKS: std::sync::OnceLock<QuicDialLockMap> = std::sync::OnceLock::new();
static TUIC_MUX_POOL: std::sync::OnceLock<tokio::sync::Mutex<std::collections::HashMap<QuicMuxKey, (quinn::Endpoint, quinn::Connection)>>> =
    std::sync::OnceLock::new();
static TUIC_DIAL_LOCKS: std::sync::OnceLock<QuicDialLockMap> = std::sync::OnceLock::new();

fn acquire_quic_mux_dial_lock(
    locks: &'static std::sync::OnceLock<QuicDialLockMap>,
    key: &QuicMuxKey,
) -> Arc<tokio::sync::Mutex<()>> {
    let map_mtx = locks.get_or_init(|| parking_lot::Mutex::new(std::collections::HashMap::new()));
    let mut map = map_mtx.lock();
    if map.len() >= 128 {
        map.retain(|_, arc| Arc::strong_count(arc) > 1);
        if map.len() >= 128 {
            map.clear();
        }
    }
    map.entry(key.clone())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

/// Verifies HTTP/3 `/auth` response carries `:status = 233` (`HyOK`) per Hysteria 2 official spec:
/// Matches both plain QPACK literal `[0x03, b'2', b'3', b'3']` and RFC 7541/9204 Huffman `[0x83, 0x13, 0x2c, 0xff]`.
pub fn hysteria2_h3_response_is_233(mut resp: &[u8]) -> bool {
    while let Some((ftype, v1)) = crate::trusttunnel::decode_quic_varint(resp) {
        let Some((flen_u64, v2)) = crate::trusttunnel::decode_quic_varint(&resp[v1..]) else {
            break;
        };
        let hdr_len = v1 + v2;
        let flen = flen_u64 as usize;
        if resp.len() < hdr_len + flen {
            break;
        }
        if ftype == 0x01 && crate::trusttunnel::qpack_decode_status_code(&resp[hdr_len..hdr_len + flen]) == Some(233) {
            return true;
        }
        resp = &resp[hdr_len + flen..];
    }
    false
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn dial_authenticated_hysteria2_quic(
    server_sa: SocketAddr,
    sni: &str,
    auth_password: &str,
    down_bps: u64,
    salamander_psk: Option<&str>,
    enable_gecko: bool,
    skip_verify: bool,
    fwmark: Option<u32>,
) -> io::Result<quinn::Connection> {
    let ifidx = crate::carriers::get_windows_outbound_ifindex();
    let key: QuicMuxKey = (
        server_sa,
        sni.to_string(),
        auth_password.to_string(),
        format!("{}:{enable_gecko}", salamander_psk.unwrap_or("")),
        skip_verify,
        ifidx,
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
    let dial_lock = acquire_quic_mux_dial_lock(&HY2_DIAL_LOCKS, &key);
    let _dial_guard = dial_lock.lock().await;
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
        fwmark,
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

#[allow(clippy::too_many_arguments)]
async fn establish_hysteria2_quic_stream(
    server_sa: SocketAddr,
    sni: &str,
    auth_password: &str,
    down_bps: u64,
    salamander_psk: Option<&str>,
    enable_gecko: bool,
    skip_verify: bool,
    fwmark: Option<u32>,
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
        fwmark,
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
    if let Some(pqc_peers) = PQC_UNSUPPORTED_PEERS.get() {
        pqc_peers.lock().clear();
    }
    crate::qveil::shutdown_qveil_pool().await;
    crate::wireguard::shutdown_wireguard_pools().await;
    crate::trusttunnel::shutdown_trusttunnel_pools().await;
    crate::carriers::shutdown_carrier_h2_pool().await;
    crate::anytls::shutdown_anytls_pools();
    crate::sudoku::shutdown_sudoku_pools();
    crate::udp_relay::clear_socks5_udp_unsupported_cache();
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
    fwmark: Option<u32>,
) -> io::Result<quinn::Connection> {
    let ifidx = crate::carriers::get_windows_outbound_ifindex();
    let key: QuicMuxKey = (
        server_sa,
        format!("{sni}|{alpn_str}"),
        uuid_str.to_string(),
        password.to_string(),
        skip_verify,
        ifidx,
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
    let dial_lock = acquire_quic_mux_dial_lock(&TUIC_DIAL_LOCKS, &key);
    let _dial_guard = dial_lock.lock().await;
    {
        let mut guard = pool.lock().await;
        if let Some((_, existing)) = guard.get(&key) {
            if existing.close_reason().is_none() {
                return Ok(existing.clone());
            }
            guard.remove(&key);
        }
    }
    let (ep, c) = open_quic_endpoint_and_conn(server_sa, sni, alpn_str.as_bytes(), None, skip_verify, fwmark).await?;
    send_tuic_v5_auth(&c, uuid_str, password).await?;
    let mut guard = pool.lock().await;
    if guard.len() > 32 {
        guard.retain(|_, (_, x)| x.close_reason().is_none());
    }
    guard.insert(key, (ep, c.clone()));
    Ok(c)
}

#[allow(clippy::too_many_arguments)]
async fn establish_tuic_v5_quic_stream(
    server_sa: SocketAddr,
    sni: &str,
    alpn_str: &str,
    uuid_str: &str,
    password: &str,
    skip_verify: bool,
    fwmark: Option<u32>,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let conn = dial_authenticated_tuic_v5_quic(server_sa, sni, alpn_str, uuid_str, password, skip_verify, fwmark).await?;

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

/// Historical TUIC `v4` (`VER = 0x04`, `BLAKE3(token)` 32B auth + 3B `[0x04, 0xff, REP]` server stream response).
/// Reference: `MetaCubeX/mihomo/transport/tuic/v4/protocol.go`.
pub(crate) async fn send_tuic_v4_auth(conn: &quinn::Connection, token: &str) -> io::Result<()> {
    let tkn32 = *blake3::hash(token.as_bytes()).as_bytes();
    let mut auth_uni = conn
        .open_uni()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("TUIC v4 auth stream failed: {e}")))?;
    let mut auth_pkt = Vec::with_capacity(34);
    auth_pkt.push(0x04);
    auth_pkt.push(0x00);
    auth_pkt.extend_from_slice(&tkn32);
    auth_uni
        .write_all(&auth_pkt)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, format!("TUIC v4 auth write failed: {e}")))?;
    let _ = auth_uni.finish();

    let hb_conn = conn.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            if hb_conn.close_reason().is_some() {
                break;
            }
            let _ = hb_conn.send_datagram(bytes::Bytes::from_static(&[0x04, 0x04]));
        }
    });
    Ok(())
}

pub(crate) async fn dial_authenticated_tuic_v4_quic(
    server_sa: SocketAddr,
    sni: &str,
    alpn_str: &str,
    token: &str,
    skip_verify: bool,
    fwmark: Option<u32>,
) -> io::Result<quinn::Connection> {
    let ifidx = crate::carriers::get_windows_outbound_ifindex();
    let key: QuicMuxKey = (
        server_sa,
        format!("v4|{sni}|{alpn_str}"),
        String::new(),
        token.to_string(),
        skip_verify,
        ifidx,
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
    let dial_lock = acquire_quic_mux_dial_lock(&TUIC_DIAL_LOCKS, &key);
    let _dial_guard = dial_lock.lock().await;
    {
        let mut guard = pool.lock().await;
        if let Some((_, existing)) = guard.get(&key) {
            if existing.close_reason().is_none() {
                return Ok(existing.clone());
            }
            guard.remove(&key);
        }
    }
    let (ep, c) = open_quic_endpoint_and_conn(server_sa, sni, alpn_str.as_bytes(), None, skip_verify, fwmark).await?;
    send_tuic_v4_auth(&c, token).await?;
    let mut guard = pool.lock().await;
    if guard.len() > 32 {
        guard.retain(|_, (_, x)| x.close_reason().is_none());
    }
    guard.insert(key, (ep, c.clone()));
    Ok(c)
}

struct TuicV4BiStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    resp_verified: bool,
    hdr_buf: Vec<u8>,
}

impl AsyncRead for TuicV4BiStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        while !self.resp_verified {
            let mut tmp = [0u8; 256];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.recv).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "TUIC v4 stream closed before 3B response",
                        )));
                    }
                    self.hdr_buf.extend_from_slice(filled);
                    if self.hdr_buf.len() >= 3 {
                        if self.hdr_buf[0] != 0x04 || self.hdr_buf[1] != 0xff || self.hdr_buf[2] != 0x00 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                format!(
                                    "TUIC v4 Connect rejected ([0x{:02x}, 0x{:02x}, 0x{:02x}])",
                                    self.hdr_buf[0], self.hdr_buf[1], self.hdr_buf[2]
                                ),
                            )));
                        }
                        self.hdr_buf.drain(..3);
                        self.resp_verified = true;
                        break;
                    }
                }
                other => return other,
            }
        }
        if !self.hdr_buf.is_empty() {
            let n = self.hdr_buf.len().min(buf.remaining());
            buf.put_slice(&self.hdr_buf[..n]);
            self.hdr_buf.drain(..n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for TuicV4BiStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, src)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

async fn establish_tuic_v4_quic_stream(
    server_sa: SocketAddr,
    sni: &str,
    alpn_str: &str,
    token: &str,
    skip_verify: bool,
    fwmark: Option<u32>,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let conn = dial_authenticated_tuic_v4_quic(server_sa, sni, alpn_str, token, skip_verify, fwmark).await?;
    let (mut send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
    let mut conn_hdr = Vec::with_capacity(64);
    conn_hdr.push(0x04);
    conn_hdr.push(0x01);
    encode_tuic_v5_addr(target, &mut conn_hdr);
    send.write_all(&conn_hdr)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
    Ok(Box::new(TuicV4BiStream {
        send,
        recv,
        resp_verified: false,
        hdr_buf: Vec::with_capacity(16),
    }))
}

// ============================================================================
// 6. Chained SOCKS5 & HTTP CONNECT Outbound Connectors
// ============================================================================
pub async fn establish_socks5_outbound(
    stream: BoxedByteStream,
    username: Option<&str>,
    password: Option<&str>,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    establish_socks5_outbound_strict(stream, username, password, target, true).await
}

pub async fn establish_socks5_outbound_strict(
    mut stream: BoxedByteStream,
    username: Option<&str>,
    password: Option<&str>,
    target: &ProxyTargetAddr,
    auth_only_when_configured: bool,
) -> io::Result<BoxedByteStream> {
    let clean_u = username.map(str::trim).filter(|s| !s.is_empty());
    let use_auth = clean_u.is_some();
    let greet_and_auth_fut = async {
        if use_auth && auth_only_when_configured {
            // Match `mihomo/transport/socks5/socks5.go:197`: send `[0x05, 0x01, 0x02]` so strict RFC 1929
            // servers (`Dante`, `3proxy`, `microsocks`, `gost`, `Xray`) never pick `0x00` and reject `CONNECT`!
            stream.write_all(&[0x05, 0x01, 0x02]).await?;
        } else if use_auth {
            stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
        } else {
            stream.write_all(&[0x05, 0x01, 0x00]).await?;
        }
        // Critical for SOCKS5-over-TLS (`tokio-rustls`): flush greeting record immediately before awaiting server selection!
        stream.flush().await?;

        let mut method_rep = [0u8; 2];
        stream.read_exact(&mut method_rep).await?;
        if method_rep[0] != 0x05 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid SOCKS5 version"));
        }
        if method_rep[1] == 0xff {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SOCKS5 no acceptable auth method"));
        }
        if method_rep[1] == 0x02 {
            let u = clean_u.unwrap_or("").as_bytes();
            let p = password.unwrap_or("").as_bytes();
            if u.is_empty() || u.len() > 255 || p.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SOCKS5 RFC 1929 username/password exceeds 255 bytes",
                ));
            }
            let mut auth = Vec::with_capacity(3 + u.len() + p.len());
            auth.push(0x01);
            auth.push(u.len() as u8);
            auth.extend_from_slice(u);
            auth.push(p.len() as u8);
            auth.extend_from_slice(p);
            let write_res = stream.write_all(&auth).await;
            auth.zeroize();
            write_res?;
            stream.flush().await?;
            let mut auth_rep = [0u8; 2];
            stream.read_exact(&mut auth_rep).await?;
            if auth_rep[1] != 0x00 {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SOCKS5 RFC 1929 auth failed"));
            }
        } else if (use_auth && auth_only_when_configured) || method_rep[1] != 0x00 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("SOCKS5 server selected unrequested auth method 0x{:02x}", method_rep[1]),
            ));
        }
        Ok::<(), io::Error>(())
    };
    tokio::time::timeout(std::time::Duration::from_millis(3500), greet_and_auth_fut)
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "proxy protocol greeting/auth timed out",
            )
        })??;

    let mut req = vec![0x05, 0x01, 0x00];
    target.encode_socks_addr(&mut req);
    stream.write_all(&req).await?;
    stream.flush().await?;

    let rep_budget = if matches!(target, ProxyTargetAddr::Domain(_, _)) {
        std::time::Duration::from_millis(4200)
    } else {
        std::time::Duration::from_millis(6500)
    };
    let read_rep_fut = async {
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
        Ok::<(), io::Error>(())
    };
    tokio::time::timeout(rep_budget, read_rep_fut)
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "proxy upstream target connect timed out",
            )
        })??;
    Ok(stream)
}

/// Historical `SOCKS4` & `SOCKS4a` (domain-capable `0.0.0.1`) Outbound Connector.
pub async fn establish_socks4_outbound(
    mut stream: BoxedByteStream,
    username: Option<&str>,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let uid = username.unwrap_or("").trim().as_bytes();
    let mut req = Vec::with_capacity(64);
    req.push(0x04); // VN = 4
    req.push(0x01); // CD = 1 (CONNECT)
    req.extend_from_slice(&target.port().to_be_bytes());
    match target {
        ProxyTargetAddr::Ip(SocketAddr::V4(v4)) => {
            req.extend_from_slice(&v4.ip().octets());
            req.extend_from_slice(uid);
            req.push(0x00);
        }
        ProxyTargetAddr::Domain(d, _) => {
            // SOCKS4a extension: DSTIP = 0.0.0.1 (`[0, 0, 0, 1]`), followed by USERID\0 and DOMAIN\0
            req.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
            req.extend_from_slice(uid);
            req.push(0x00);
            req.extend_from_slice(d.as_bytes());
            req.push(0x00);
        }
        ProxyTargetAddr::Ip(SocketAddr::V6(v6)) => {
            // SOCKS4a hostname representation for IPv6 literal if upstream supports SOCKS4a resolution
            let s = v6.ip().to_string();
            req.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
            req.extend_from_slice(uid);
            req.push(0x00);
            req.extend_from_slice(s.as_bytes());
            req.push(0x00);
        }
    }
    stream.write_all(&req).await?;
    stream.flush().await?;

    let mut rep = [0u8; 8];
    stream.read_exact(&mut rep).await?;
    // Per SOCKS4 spec: VN = 0x00, CD = 0x5A (90: request granted)
    if rep[1] != 0x5a {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS4/4a upstream rejected request (CD=0x{:02x})", rep[1]),
        ));
    }
    Ok(stream)
}

pub async fn establish_http_connect_outbound(
    stream: BoxedByteStream,
    username: Option<&str>,
    password: Option<&str>,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    establish_http_connect_outbound_ext(stream, username, password, target, false).await
}

pub async fn establish_http_connect_outbound_ext(
    stream: BoxedByteStream,
    username: Option<&str>,
    password: Option<&str>,
    target: &ProxyTargetAddr,
    is_cleartext_proxy: bool,
) -> io::Result<BoxedByteStream> {
    let authority = if target.host_string().contains(':') && !target.host_string().starts_with('[') {
        format!("[{}]:{}", target.host_string(), target.port())
    } else {
        format!("{}:{}", target.host_string(), target.port())
    };
    let ua_mode = if is_cleartext_proxy {
        "http-proxy-plain"
    } else {
        "http-proxy"
    };
    crate::trusttunnel::open_trusttunnel_http1_connect_authority(
        stream,
        &authority,
        ua_mode,
        username,
        password,
    )
    .await
}

/// RFC 8446 §5.1 TLS ClientHello Record-Layer Splitter for cleartext HTTP/SOCKS5 tunnels (`!node.tls`).
/// Splits ONLY the initial TLS `ClientHello` handshake record across 3 legal `TLSPlaintext` records
/// bisecting the `server_name` (SNI) extension with an explicit `3ms` inter-segment async pacing pause
/// after flushing Records 1+2 so OS TCP send buffers / NIC TSO cannot coalesce them back into one packet,
/// then becomes a zero-copy pass-through on all subsequent reads and writes.
pub struct CleartextTlsRecordSplitStream {
    inner: BoxedByteStream,
    first_write_checked: bool,
    pending_wire: Vec<u8>,
    pending_pos: usize,
    split_boundary: usize,
    pending_ack_len: usize,
    pacing_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl CleartextTlsRecordSplitStream {
    pub fn new(inner: BoxedByteStream) -> Self {
        Self {
            inner,
            first_write_checked: false,
            pending_wire: Vec::new(),
            pending_pos: 0,
            split_boundary: 0,
            pending_ack_len: 0,
            pacing_sleep: None,
        }
    }

    fn try_fragment_tls_client_hello(src: &[u8]) -> Option<(Vec<u8>, usize)> {
        if src.len() < 48 || src[0] != 0x16 || src[1] != 0x03 || src[2] > 0x04 {
            return None;
        }
        let rec_len = u16::from_be_bytes([src[3], src[4]]) as usize;
        if rec_len < 43 || 5 + rec_len > src.len() || src[5] != 0x01 {
            return None;
        }
        let payload = &src[5..5 + rec_len];
        let ver_hi = src[1];
        let ver_lo = src[2];

        // Locate SNI (`extension_type == 0x0000`) hostname midpoint inside ClientHello if present.
        let mut split_pt = (rec_len / 2).clamp(4, rec_len - 1);
        let mut p = 38usize; // 1B hs_type + 3B hs_len + 2B client_ver + 32B random
        if p < payload.len() {
            let sid_len = payload[p] as usize;
            p = p.saturating_add(1 + sid_len);
            if p + 2 <= payload.len() {
                let cs_len = u16::from_be_bytes([payload[p], payload[p + 1]]) as usize;
                p = p.saturating_add(2 + cs_len);
                if p < payload.len() {
                    let comp_len = payload[p] as usize;
                    p = p.saturating_add(1 + comp_len);
                    if p + 2 <= payload.len() {
                        let ext_total = u16::from_be_bytes([payload[p], payload[p + 1]]) as usize;
                        p += 2;
                        let ext_end = p.saturating_add(ext_total).min(payload.len());
                        while p + 4 <= ext_end {
                            let etype = u16::from_be_bytes([payload[p], payload[p + 1]]);
                            let elen = u16::from_be_bytes([payload[p + 2], payload[p + 3]]) as usize;
                            if p + 4 + elen > ext_end {
                                break;
                            }
                            if etype == 0x0000 && elen >= 6 {
                                let cand = p + 4 + 5 + ((elen - 5) / 2);
                                if cand > 3 && cand < payload.len() {
                                    split_pt = cand;
                                }
                                break;
                            }
                            p += 4 + elen;
                        }
                    }
                }
            }
        }

        let frag1 = &payload[..2];
        let frag2 = &payload[2..split_pt];
        let frag3 = &payload[split_pt..];
        let tail = &src[5 + rec_len..];

        let mut out = Vec::with_capacity(src.len() + 10);
        out.extend_from_slice(&[0x16, ver_hi, ver_lo]);
        out.extend_from_slice(&(frag1.len() as u16).to_be_bytes());
        out.extend_from_slice(frag1);

        out.extend_from_slice(&[0x16, ver_hi, ver_lo]);
        out.extend_from_slice(&(frag2.len() as u16).to_be_bytes());
        out.extend_from_slice(frag2);
        let first_flush_end = out.len();

        out.extend_from_slice(&[0x16, ver_hi, ver_lo]);
        out.extend_from_slice(&(frag3.len() as u16).to_be_bytes());
        out.extend_from_slice(frag3);
        out.extend_from_slice(tail);

        Some((out, first_flush_end))
    }

    fn drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_pos < self.pending_wire.len() {
            if let Some(ref mut sleep) = self.pacing_sleep {
                match std::future::Future::poll(sleep.as_mut(), cx) {
                    Poll::Ready(()) => {
                        self.pacing_sleep = None;
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            let chunk_end = if self.pending_pos < self.split_boundary {
                self.split_boundary
            } else {
                self.pending_wire.len()
            };
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending_wire[self.pending_pos..chunk_end]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => {
                    let prev = self.pending_pos;
                    self.pending_pos += n;
                    if prev < self.split_boundary
                        && self.pending_pos >= self.split_boundary
                        && self.pending_pos < self.pending_wire.len()
                    {
                        let _ = Pin::new(&mut self.inner).poll_flush(cx);
                        let mut sleep = Box::pin(tokio::time::sleep(std::time::Duration::from_millis(3)));
                        if std::future::Future::poll(sleep.as_mut(), cx).is_pending() {
                            self.pacing_sleep = Some(sleep);
                            return Poll::Pending;
                        }
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let _ = Pin::new(&mut self.inner).poll_flush(cx);
        self.pending_wire.clear();
        self.pending_pos = 0;
        self.split_boundary = 0;
        self.pacing_sleep = None;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for CleartextTlsRecordSplitStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for CleartextTlsRecordSplitStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        if !self.pending_wire.is_empty() {
            match self.drain_pending(cx) {
                Poll::Ready(Ok(())) => {
                    let ack = std::mem::take(&mut self.pending_ack_len).min(src.len());
                    if ack > 0 {
                        return Poll::Ready(Ok(ack));
                    }
                }
                Poll::Ready(Err(e)) => {
                    self.pending_ack_len = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !self.first_write_checked {
            self.first_write_checked = true;
            if let Some((framed, boundary)) = Self::try_fragment_tls_client_hello(src) {
                self.pending_wire = framed;
                self.pending_pos = 0;
                self.split_boundary = boundary;
                self.pending_ack_len = src.len();
                return match self.drain_pending(cx) {
                    Poll::Ready(Ok(())) => {
                        self.pending_ack_len = 0;
                        Poll::Ready(Ok(src.len()))
                    }
                    Poll::Ready(Err(e)) => {
                        self.pending_ack_len = 0;
                        Poll::Ready(Err(e))
                    }
                    Poll::Pending => Poll::Pending,
                };
            }
        }
        Pin::new(&mut self.inner).poll_write(cx, src)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.pending_wire.is_empty() {
            match self.drain_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.pending_wire.is_empty() {
            let _ = self.drain_pending(cx);
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// RFC 9112 Absolute-URI HTTP/1.1 Forward Proxy Stream for upstream HTTP proxies (`Squid`, `Tinyproxy`, `3proxy`)
/// whose `SSL_ports` ACL forbids `CONNECT host:80` while permitting `GET http://host/path HTTP/1.1`.
pub struct HttpForwardProxyStream {
    inner: BoxedByteStream,
    scheme_authority: String,
    proxy_auth_hdr: Option<String>,
    req_rewritten: bool,
    hdr_stash: Vec<u8>,
    tx_buf: Vec<u8>,
    tx_pos: usize,
}

impl HttpForwardProxyStream {
    pub fn new(
        inner: BoxedByteStream,
        target: &ProxyTargetAddr,
        username: Option<&str>,
        password: Option<&str>,
    ) -> Self {
        let host_s: String = target
            .host_string()
            .chars()
            .filter(|c| !c.is_control() && !c.is_whitespace())
            .collect();
        let host_fmt = if host_s.contains(':') && !host_s.starts_with('[') {
            format!("[{host_s}]")
        } else {
            host_s
        };
        let scheme_authority = if target.port() == 80 {
            format!("http://{host_fmt}")
        } else {
            format!("http://{host_fmt}:{}", target.port())
        };
        let proxy_auth_hdr = username
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|u| {
                let p = password.unwrap_or("");
                let b64 = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
                format!("Proxy-Authorization: Basic {b64}\r\n")
            });
        Self {
            inner,
            scheme_authority,
            proxy_auth_hdr,
            req_rewritten: false,
            hdr_stash: Vec::with_capacity(512),
            tx_buf: Vec::new(),
            tx_pos: 0,
        }
    }
}

impl AsyncRead for HttpForwardProxyStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for HttpForwardProxyStream {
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

        if self.req_rewritten {
            return Pin::new(&mut self.inner).poll_write(cx, src);
        }

        self.hdr_stash.extend_from_slice(src);
        if let Some(lf_pos) = self.hdr_stash.windows(4).position(|w| w == b"\r\n\r\n") {
            let stash = std::mem::take(&mut self.hdr_stash);
            let hdr_end = lf_pos + 4;
            let raw_head = String::from_utf8_lossy(&stash[..hdr_end]).into_owned();
            let mut lines = raw_head.lines();
            if let Some(first) = lines.next() {
                let parts: Vec<&str> = first.split_whitespace().collect();
                if parts.len() >= 3 && parts[1].starts_with('/') {
                    let mut out = format!("{} {}{} {}\r\n", parts[0], self.scheme_authority, parts[1], parts[2]);
                    if let Some(ref auth) = self.proxy_auth_hdr {
                        out.push_str(auth);
                    }
                    out.push_str("Proxy-Connection: close\r\n");
                    for l in lines {
                        if l.is_empty() {
                            break;
                        }
                        if !l.to_ascii_lowercase().starts_with("proxy-authorization:") {
                            out.push_str(l);
                            out.push_str("\r\n");
                        }
                    }
                    out.push_str("\r\n");
                    self.tx_buf.extend_from_slice(out.as_bytes());
                    self.tx_buf.extend_from_slice(&stash[hdr_end..]);
                } else {
                    self.tx_buf.extend_from_slice(&stash);
                }
            } else {
                self.tx_buf.extend_from_slice(&stash);
            }
            self.req_rewritten = true;
        } else if self.hdr_stash.len() > 8192 {
            let stash = std::mem::take(&mut self.hdr_stash);
            self.tx_buf.extend_from_slice(&stash);
            self.req_rewritten = true;
        } else {
            return Poll::Ready(Ok(src.len()));
        }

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
        Poll::Ready(Ok(src.len()))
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
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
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

    #[test]
    fn test_pqc_fallback_policy_blocks_network_and_auth_downgrade_attacks() {
        for blocked in [
            io::Error::new(io::ErrorKind::ConnectionReset, "connection reset by peer"),
            io::Error::new(io::ErrorKind::UnexpectedEof, "early eof"),
            io::Error::new(io::ErrorKind::TimedOut, "handshake timed out"),
            io::Error::new(io::ErrorKind::ConnectionAborted, "REALITY peer sent TLS alert"),
            io::Error::new(io::ErrorKind::PermissionDenied, "REALITY ServerHello session_id echo mismatch"),
            io::Error::new(io::ErrorKind::PermissionDenied, "REALITY leaf certificate HMAC-SHA512 mismatch"),
        ] {
            assert!(!pqc_fallback_allowed(&blocked), "must NOT downgrade on {blocked:?}");
        }

        for allowed in [
            io::Error::new(io::ErrorKind::PermissionDenied, "REALITY received HelloRetryRequest (likely fell back to real site)"),
            io::Error::new(io::ErrorKind::InvalidData, "unsupported ServerHello group 0x0017"),
            io::Error::new(io::ErrorKind::InvalidData, "ML-KEM-768 decaps failed"),
        ] {
            assert!(pqc_fallback_allowed(&allowed), "must allow fallback on {allowed:?}");
        }
    }

    #[tokio::test]
    async fn test_ss2022_psk_validation_and_server_salt_replay_rejection() {
        let psk32 = base64::engine::general_purpose::STANDARD.encode([0x5Au8; 32]);
        let psk16 = base64::engine::general_purpose::STANDARD.encode([0x5Au8; 16]);

        assert_eq!(ss_derive_master_key(&psk32, 32, true).unwrap(), vec![0x5Au8; 32]);
        assert_eq!(ss_derive_master_key(&psk16, 16, true).unwrap(), vec![0x5Au8; 16]);
        // Wrong base64 byte length must fail closed instead of hashing!
        assert!(ss_derive_master_key(&psk16, 32, true).is_err());
        assert!(ss_derive_master_key(&psk32, 16, true).is_err());
        // Empty and multi-user EIH (colon-separated iPSKs) must fail closed!
        assert!(ss_derive_master_key("", 32, true).is_err());
        assert!(ss_derive_master_key(&format!("{psk32}:{psk32}"), 32, true).is_err());
        // Passphrase compatibility fallback used by `hajimi-core-api` e2e test must remain valid.
        assert_eq!(ss_derive_master_key("hajimi-2022-master-secret", 32, true).unwrap().len(), 32);

        // Capture a valid client SIP022 first-flight wire stream and verify server accepts once, then rejects replay!
        let target = ProxyTargetAddr::Ip("192.0.2.10:443".parse().unwrap());
        let (c_io, mut wire_capture) = tokio::io::duplex(4096);
        let mut cli = ShadowsocksAeadStream::establish(
            Box::new(c_io),
            "2022-blake3-aes-256-gcm",
            &psk32,
            &target,
            true,
        )
        .unwrap();
        cli.write_all(b"PING").await.unwrap();
        cli.flush().await.unwrap();
        drop(cli);

        let mut captured = Vec::new();
        wire_capture.read_to_end(&mut captured).await.unwrap();

        // First server instance accepts the fresh stream.
        let (mut feed1, srv_io1) = tokio::io::duplex(4096);
        feed1.write_all(&captured).await.unwrap();
        drop(feed1);
        let mut srv1 = ShadowsocksAeadStream::new_server_side(
            Box::new(srv_io1),
            "2022-blake3-aes-256-gcm",
            &psk32,
            true,
        )
        .unwrap();
        let mut plain1 = [0u8; 11];
        srv1.read_exact(&mut plain1).await.unwrap();
        assert_eq!(&plain1[7..11], b"PING");

        // Second server instance receiving the exact replayed bytes within 60s must reject with PermissionDenied!
        let (mut feed2, srv_io2) = tokio::io::duplex(4096);
        feed2.write_all(&captured).await.unwrap();
        drop(feed2);
        let mut srv2 = ShadowsocksAeadStream::new_server_side(
            Box::new(srv_io2),
            "2022-blake3-aes-256-gcm",
            &psk32,
            true,
        )
        .unwrap();
        let mut plain2 = [0u8; 11];
        let replay_err = srv2.read_exact(&mut plain2).await.unwrap_err();
        assert_eq!(replay_err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn test_cleartext_tls_client_hello_record_split_preserves_handshake_payload() {
        // Build a valid TLS 1.2/1.3 ClientHello record carrying SNI `www.youtube.com`
        let host = b"www.youtube.com";
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&0x0000u16.to_be_bytes()); // extension_type = server_name (0)
        let list_len = (3 + host.len()) as u16;
        sni_ext.extend_from_slice(&(2 + list_len).to_be_bytes());
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&[0x03, 0x03]); // legacy_version = TLS 1.2
        ch_body.extend_from_slice(&[0x42u8; 32]); // random
        ch_body.push(0x00); // session_id_len = 0
        ch_body.extend_from_slice(&2u16.to_be_bytes());
        ch_body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        ch_body.push(0x01); // compression_methods_len = 1
        ch_body.push(0x00); // null compression
        ch_body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        ch_body.extend_from_slice(&sni_ext);

        let mut hs_msg = Vec::with_capacity(4 + ch_body.len());
        hs_msg.push(0x01); // HandshakeType::ClientHello
        let blen = ch_body.len() as u32;
        hs_msg.extend_from_slice(&[(blen >> 16) as u8, (blen >> 8) as u8, blen as u8]);
        hs_msg.extend_from_slice(&ch_body);

        let mut single_rec = Vec::with_capacity(5 + hs_msg.len());
        single_rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        single_rec.extend_from_slice(&(hs_msg.len() as u16).to_be_bytes());
        single_rec.extend_from_slice(&hs_msg);

        let (c_io, mut s_io) = tokio::io::duplex(4096);
        let mut splitter = CleartextTlsRecordSplitStream::new(Box::new(c_io));
        splitter.write_all(&single_rec).await.unwrap();
        splitter.write_all(b"APP_FOLLOWUP").await.unwrap();
        splitter.flush().await.unwrap();
        drop(splitter);

        let mut wire = Vec::new();
        s_io.read_to_end(&mut wire).await.unwrap();
        // Verify 3 valid TLSPlaintext records precede `APP_FOLLOWUP` and reassemble to `hs_msg`!
        let mut idx = 0usize;
        let mut reassembled = Vec::new();
        let mut rec_cnt = 0usize;
        while idx + 5 <= wire.len() && wire[idx] == 0x16 {
            assert_eq!(&wire[idx..idx + 3], &[0x16, 0x03, 0x01]);
            let rlen = u16::from_be_bytes([wire[idx + 3], wire[idx + 4]]) as usize;
            idx += 5;
            let frag = &wire[idx..idx + rlen];
            // Neither single fragment may contain the full unsplit SNI `www.youtube.com`!
            assert!(!frag.windows(host.len()).any(|w| w == host));
            reassembled.extend_from_slice(frag);
            idx += rlen;
            rec_cnt += 1;
        }
        assert_eq!(rec_cnt, 3);
        assert_eq!(reassembled, hs_msg);
        assert_eq!(&wire[idx..], b"APP_FOLLOWUP");
    }

    #[tokio::test]
    async fn test_vmess_aead_05rtt_coalesce_and_batch_chunk_decrypt_roundtrip() {
        let uuid_str = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let target = ProxyTargetAddr::Domain("speed.cloudflare.com".to_string(), 443);
        let init_hello = b"GET /__down?bytes=10485760 HTTP/1.1\r\nHost: speed.cloudflare.com\r\n\r\n";

        let (c_io, mut s_io) = tokio::io::duplex(262_144);
        let mut cli = establish_vmess_cmd_state_with_init(
            Box::new(c_io),
            uuid_str,
            "aes-128-gcm",
            0,
            Some(true),
            true, // Shake128 chunk-length masking ON
            0x01,
            &target,
            init_hello,
        )
        .await
        .unwrap();

        // Write a 70 KiB burst (`> VMESS_COALESCE_WRITE_BUDGET` and `> 4 * VMESS_MAX_PLAIN_CHUNK`)
        let big_tx: Vec<u8> = (0..71_680).map(|i| (i % 251) as u8).collect();
        cli.write_all(&big_tx).await.unwrap();
        cli.flush().await.unwrap();

        // Capture client's req_iv/resp_key/resp_iv/resp_v and verify every TX chunk wire len <= 16384!
        let req_iv = cli.req_iv;
        let resp_key = cli.resp_key;
        let resp_iv = cli.resp_iv;
        let resp_v = cli.resp_v;
        assert_eq!(
            cli.tx_count, 6,
            "1 coalesced initial chunk + 5 chunks for 71680B (4*16368 + 6208)"
        );

        // Build a server-side VMess AEAD response header + 5 encrypted downlink chunks (75 KiB total)
        // fed into `s_io` in a single burst so `VmessAeadStream::poll_read` batch-decodes in place!
        let mut srv_wire = Vec::with_capacity(90_000);
        let resp_hdr_plain = [resp_v, 0x00, 0x00, 0x00];
        let mut enc_len = (resp_hdr_plain.len() as u16).to_be_bytes().to_vec();
        let lk = vmess_kdf(&resp_key, &[b"AEAD Resp Header Len Key"]);
        let liv = vmess_kdf(&resp_iv, &[b"AEAD Resp Header Len IV"]);
        Aes128Gcm::new_from_slice(&lk[..16])
            .unwrap()
            .encrypt_in_place(AesNonce::from_slice(&liv[..12]), b"", &mut enc_len)
            .unwrap();
        srv_wire.extend_from_slice(&enc_len);

        let mut enc_hdr = resp_hdr_plain.to_vec();
        let hk = vmess_kdf(&resp_key, &[b"AEAD Resp Header Key"]);
        let hiv = vmess_kdf(&resp_iv, &[b"AEAD Resp Header IV"]);
        Aes128Gcm::new_from_slice(&hk[..16])
            .unwrap()
            .encrypt_in_place(AesNonce::from_slice(&hiv[..12]), b"", &mut enc_hdr)
            .unwrap();
        srv_wire.extend_from_slice(&enc_hdr);

        let big_rx: Vec<u8> = (0..76_800).map(|i| ((i * 7 + 13) & 0xff) as u8).collect();
        let srv_aes = Aes128Gcm::new_from_slice(&resp_key).unwrap();
        let mut srv_mask = Shake128MaskGen::new(resp_iv);
        for (idx, part) in big_rx.chunks(VMESS_MAX_PLAIN_CHUNK).enumerate() {
            let wire_len = ((part.len() + 16) as u16) ^ srv_mask.next_u16();
            srv_wire.extend_from_slice(&wire_len.to_be_bytes());
            let nonce = VmessAeadStream::body_nonce(idx as u16, &resp_iv);
            let mut ct = part.to_vec();
            srv_aes
                .encrypt_in_place(AesNonce::from_slice(&nonce), b"", &mut ct)
                .unwrap();
            srv_wire.extend_from_slice(&ct);
        }
        // Append AEAD EOF marker chunk (0-byte plaintext -> 16B tag)
        let eof_len = 16u16 ^ srv_mask.next_u16();
        srv_wire.extend_from_slice(&eof_len.to_be_bytes());
        let eof_nonce = VmessAeadStream::body_nonce(5, &resp_iv);
        let mut eof_ct = Vec::new();
        srv_aes
            .encrypt_in_place(AesNonce::from_slice(&eof_nonce), b"", &mut eof_ct)
            .unwrap();
        srv_wire.extend_from_slice(&eof_ct);

        s_io.write_all(&srv_wire).await.unwrap();

        // Read downlink in a single large 128 KiB buffer to exercise multi-chunk batch poll_read!
        let mut rx_got = Vec::with_capacity(80_000);
        let mut big_buf = vec![0u8; 131_072];
        let n1 = cli.read(&mut big_buf).await.unwrap();
        assert_eq!(n1, big_rx.len(), "batch poll_read must drain all 5 ready chunks in 1 poll!");
        rx_got.extend_from_slice(&big_buf[..n1]);
        assert_eq!(rx_got, big_rx);
        let n_eof = cli.read(&mut big_buf).await.unwrap();
        assert_eq!(n_eof, 0);

        // Also verify client uplink wire chunks never exceed 16384 bytes
        drop(cli);
        let mut cli_wire = Vec::new();
        s_io.read_to_end(&mut cli_wire).await.unwrap();
        let mut cli_mask = Shake128MaskGen::new(req_iv);
        // Locate first body chunk right after `[16B AuthID + 18B EncLen + (hdr_len + 16)B EncHdr]`
        // Total body wire size = 6 chunks * 2B len + 6 * 16B tags + init_hello.len() + big_tx.len()
        let expected_body_wire = 6 * 18 + init_hello.len() + big_tx.len();
        let mut pos = cli_wire.len() - expected_body_wire;
        let mut decoded_tx_chunks = 0usize;
        while pos < cli_wire.len() {
            let masked_len = u16::from_be_bytes([cli_wire[pos], cli_wire[pos + 1]]);
            let clen = (masked_len ^ cli_mask.next_u16()) as usize;
            assert!(
                (16..=16384).contains(&clen),
                "VMess wire chunk length {clen} violated V2Ray 16384-byte limit!"
            );
            pos += 2 + clen;
            decoded_tx_chunks += 1;
        }
        assert_eq!(decoded_tx_chunks, 6);
    }
}
