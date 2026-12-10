//! Pure-Rust Multi-Protocol Outbound UDP / `XUDP` & `Mux.Cool` Packet Relay Engine.
//! Faithfully implements `XUDP.swift` + `NativeMux.swift` + per-protocol UDP framing:
//! - `XUDPCodec` & `MuxCodec` (`v1.mux.cool:666`, 8-byte non-zero `GlobalID` multiplexed UDP over VLESS/VMess/Trojan)
//! - `Direct` protected `UdpSocket` (`SO_MARK = 0x1a71`) Full-Cone NAT session
//! - `Shadowsocks` Classic AEAD UDP (`[salt | AEAD(HKDF-SHA1("ss-subkey"), nonce=0, ATYP+Addr+Port+Payload)]`)
//! - `Shadowsocks-2022` SIP022 UDP (`AES-ECB` separate 16B header + `BLAKE3` session subkey AEAD + `±30s` anti-replay)
//! - `Trojan` UDP-over-TLS (`CMD = 0x03` `[ATYP | Addr | Port | Len(2B) | CRLF | Payload]`)
//! - `VLESS` / `VMess` `XUDP` (`CMD = 0x03` `v1.mux.cool`) & standard `CMD = 0x02` UDP stream
//! - `Hysteria2` QUIC `DATAGRAM` (`[pkt_id(4B) | frag_id(1B) | frag_cnt(1B) | sess_id(4B) | addr_varint | host:port | payload]`)
//! - `TUIC v5` QUIC `0x05 0x02` `AssocPacket` datagrams
//! - `TrustTunnel / MASQUE` RFC 9298 HTTP/2 Extended `CONNECT` (`/.well-known/masque/udp/...`) `DATAGRAM` Capsule
//! - `Snell v4/v5` (`CMD = 0x06` UDP Ready), `SOCKS5 UDP ASSOCIATE` upstream, and `UoT` (`sp.v2.udp-over-tcp.arpa`)

use crate::carriers::{dial_protected_tcp, dial_protected_udp, BoxedByteStream};
use crate::connector::{
    ss_derive_master_key, ss_derive_session_subkey, OutboundConnector,
    ProxyTargetAddr,
};
use crate::quic_mux::{OutboundNodeSpec, OutboundProtocolKind};
use crate::anytls::{decode_uot_v2_datagram, encode_uot_v2_datagram, ANYTLS_UOT_V2_MAGIC_DOMAIN};
use crate::trusttunnel::{
    build_masque_udp_path, decode_masque_datagram_capsule, decode_trusttunnel_udp2_s2c,
    encode_masque_datagram_capsule, encode_trusttunnel_udp2_c2s,
};
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit as AesBlockKeyInit};
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce as AesNonce};
use base64::Engine;
use bytes::Bytes;
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaNonce, XChaCha20Poly1305, XNonce};
use rand::Rng;
use sha2::{Digest, Sha224};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::Mutex as AsyncMutex;
use zeroize::Zeroize;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait AsyncUdpSession: Send + Sync {
    fn send_to<'a>(&'a self, payload: &'a [u8], target: &'a ProxyTargetAddr) -> BoxFuture<'a, io::Result<()>>;
    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Vec<u8>, ProxyTargetAddr)>>;
}

static SOCKS5_UDP_UNSUPPORTED: std::sync::OnceLock<
    parking_lot::Mutex<std::collections::HashMap<SocketAddr, std::time::Instant>>,
> = std::sync::OnceLock::new();

pub fn is_socks5_udp_unsupported(server_sa: SocketAddr) -> bool {
    let Some(map) = SOCKS5_UDP_UNSUPPORTED.get() else {
        return false;
    };
    let mut g = map.lock();
    if let Some(&ts) = g.get(&server_sa) {
        if ts.elapsed() < std::time::Duration::from_secs(60) {
            return true;
        }
        g.remove(&server_sa);
    }
    false
}

pub fn mark_socks5_udp_unsupported(server_sa: SocketAddr) {
    let mut g = SOCKS5_UDP_UNSUPPORTED
        .get_or_init(|| parking_lot::Mutex::new(std::collections::HashMap::new()))
        .lock();
    if g.len() >= 256 {
        g.retain(|_, ts| ts.elapsed() < std::time::Duration::from_secs(60));
        if g.len() >= 256 {
            g.clear();
        }
    }
    g.insert(server_sa, std::time::Instant::now());
}

pub fn clear_socks5_udp_unsupported_cache() {
    if let Some(map) = SOCKS5_UDP_UNSUPPORTED.get() {
        map.lock().clear();
    }
}

// ============================================================================
// 1. Xray `Mux.Cool` & `XUDP` Wire Codec (`XUDP.swift` + `NativeMux.swift`)
// ============================================================================
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MuxFrameStatus {
    New = 0x01,
    Keep = 0x02,
    End = 0x03,
    KeepAlive = 0x04,
}

pub fn generate_xudp_global_id() -> [u8; 8] {
    let mut id = [0u8; 8];
    rand::thread_rng().fill(&mut id);
    if id.iter().all(|&b| b == 0) {
        id[7] = 1;
    }
    id
}

pub fn encode_xudp_frame(
    target: &ProxyTargetAddr,
    payload: &[u8],
    first: bool,
    global_id: &[u8; 8],
) -> io::Result<Vec<u8>> {
    if payload.len() > u16::MAX as usize {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "XUDP payload > 65535B"));
    }
    let mut meta = Vec::with_capacity(64 + payload.len());
    meta.extend_from_slice(&[
        0,
        0, // placeholder for outer metadata length
        0,
        0, // XUDP session_id = 0
        if first { MuxFrameStatus::New as u8 } else { MuxFrameStatus::Keep as u8 },
        0x01, // Option: has extra data
        0x02, // Network: UDP
    ]);
    meta.extend_from_slice(&target.port().to_be_bytes());
    match target {
        ProxyTargetAddr::Ip(SocketAddr::V4(v4)) => {
            meta.push(0x01);
            meta.extend_from_slice(&v4.ip().octets());
        }
        ProxyTargetAddr::Domain(d, _) => {
            let b = d.as_bytes();
            if b.is_empty() || b.len() > 255 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "XUDP domain length invalid"));
            }
            meta.push(0x02);
            meta.push(b.len() as u8);
            meta.extend_from_slice(b);
        }
        ProxyTargetAddr::Ip(SocketAddr::V6(v6)) => {
            meta.push(0x03);
            meta.extend_from_slice(&v6.ip().octets());
        }
    }
    if first {
        meta.extend_from_slice(global_id);
    }
    let meta_len = (meta.len() - 2) as u16;
    meta[0..2].copy_from_slice(&meta_len.to_be_bytes());
    meta.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    meta.extend_from_slice(payload);
    Ok(meta)
}

pub fn decode_xudp_frame(buf: &mut Vec<u8>) -> io::Result<Option<(Vec<u8>, ProxyTargetAddr)>> {
    loop {
        if buf.len() < 6 {
            return Ok(None);
        }
        let meta_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        if meta_len < 4 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "XUDP meta_len < 4"));
        }
        if buf.len() < 2 + meta_len {
            return Ok(None);
        }
        let status = buf[4];
        let opt = buf[5];
        let mut total_frame_len = 2 + meta_len;
        if (opt & 0x01) != 0 {
            if buf.len() < total_frame_len + 2 {
                return Ok(None);
            }
            let data_len = u16::from_be_bytes([buf[total_frame_len], buf[total_frame_len + 1]]) as usize;
            total_frame_len += 2 + data_len;
            if buf.len() < total_frame_len {
                return Ok(None);
            }
        }

        let frame: Vec<u8> = buf.drain(..total_frame_len).collect();
        if status == MuxFrameStatus::End as u8 || status == MuxFrameStatus::KeepAlive as u8 {
            continue;
        }
        if status != MuxFrameStatus::New as u8 && status != MuxFrameStatus::Keep as u8 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "unknown XUDP status"));
        }

        let mut target = ProxyTargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        if 2 + meta_len >= 10 {
            let net = frame[6];
            if net == 0x02 {
                let port = u16::from_be_bytes([frame[7], frame[8]]);
                let atyp = frame[9];
                target = match atyp {
                    0x01 if 10 + 4 <= 2 + meta_len => {
                        let ip = Ipv4Addr::new(frame[10], frame[11], frame[12], frame[13]);
                        ProxyTargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port))
                    }
                    0x02 if 10 + 1 <= 2 + meta_len => {
                        let dlen = frame[10] as usize;
                        if 11 + dlen <= 2 + meta_len {
                            let dom = String::from_utf8_lossy(&frame[11..11 + dlen]).into_owned();
                            ProxyTargetAddr::Domain(dom, port)
                        } else {
                            target
                        }
                    }
                    0x03 if 10 + 16 <= 2 + meta_len => {
                        let mut oct = [0u8; 16];
                        oct.copy_from_slice(&frame[10..26]);
                        ProxyTargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port))
                    }
                    _ => target,
                };
            }
        }

        let payload = if (opt & 0x01) != 0 {
            frame[2 + meta_len + 2..].to_vec()
        } else {
            Vec::new()
        };
        return Ok(Some((payload, target)));
    }
}

/// Encodes/decodes SOCKS5 ATYP address prefix inside UDP frames (`0x01` IPv4, `0x03` Domain, `0x04` IPv6).
pub fn decode_socks_addr(buf: &[u8]) -> Option<(ProxyTargetAddr, usize)> {
    if buf.is_empty() {
        return None;
    }
    match buf[0] {
        0x01 if buf.len() >= 7 => {
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Some((ProxyTargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 7))
        }
        0x03 if buf.len() >= 2 => {
            let len = buf[1] as usize;
            if buf.len() < 2 + len + 2 {
                return None;
            }
            let dom = String::from_utf8_lossy(&buf[2..2 + len]).into_owned();
            let port = u16::from_be_bytes([buf[2 + len], buf[2 + len + 1]]);
            Some((ProxyTargetAddr::Domain(dom, port), 4 + len))
        }
        0x04 if buf.len() >= 19 => {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&buf[1..17]);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Some((ProxyTargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port)), 19))
        }
        _ => None,
    }
}

// ============================================================================
// 2. Concrete Outbound UDP Session Implementations
// ============================================================================

/// Dual-stack direct protected UDP sockets (`SO_MARK` / `fwmark`) supporting both IPv4 and IPv6 targets.
pub struct DirectUdpSession {
    sock_v4: UdpSocket,
    sock_v6: Option<UdpSocket>,
    fwmark: Option<u32>,
    domain_cache: parking_lot::Mutex<std::collections::HashMap<String, (IpAddr, std::time::Instant)>>,
}

impl DirectUdpSession {
    pub fn bind_protected(fwmark: Option<u32>) -> io::Result<Self> {
        let sock_v4 = dial_protected_udp(false, fwmark)?;
        let sock_v6 = dial_protected_udp(true, fwmark).ok();
        Ok(Self {
            sock_v4,
            sock_v6,
            fwmark,
            domain_cache: parking_lot::Mutex::new(std::collections::HashMap::new()),
        })
    }
}

impl AsyncUdpSession for DirectUdpSession {
    fn send_to<'a>(&'a self, payload: &'a [u8], target: &'a ProxyTargetAddr) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let dst: SocketAddr = match target {
                ProxyTargetAddr::Ip(sa) => *sa,
                ProxyTargetAddr::Domain(d, p) => {
                    let clean_d = d.trim().trim_end_matches('.').trim_matches(['[', ']']).to_ascii_lowercase();
                    if let Ok(ip) = clean_d.parse::<IpAddr>() {
                        SocketAddr::new(ip, *p)
                    } else {
                        let cached_hit = {
                            let guard = self.domain_cache.lock();
                            guard.get(&clean_d).copied()
                        };
                        if let Some((cached_ip, ts)) = cached_hit {
                            if ts.elapsed() < std::time::Duration::from_secs(300) {
                                let dst_cached = SocketAddr::new(cached_ip, *p);
                                if dst_cached.is_ipv6() {
                                    let s6 = self.sock_v6.as_ref().ok_or_else(|| {
                                        io::Error::new(io::ErrorKind::AddrNotAvailable, "IPv6 UDP socket unavailable on host")
                                    })?;
                                    s6.send_to(payload, dst_cached).await?;
                                } else {
                                    self.sock_v4.send_to(payload, dst_cached).await?;
                                }
                                return Ok(());
                            }
                        }
                        let tx_id: u16 = rand::thread_rng().gen::<u16>().max(1);
                        let q = crate::wireguard::build_minimal_wg_dns_a_query(tx_id, &clean_d)?;
                        let dns_sock = dial_protected_udp(false, self.fwmark)?;
                        let _ = dns_sock.send_to(&q, SocketAddr::from(([223, 5, 5, 5], 53))).await;
                        let _ = dns_sock.send_to(&q, SocketAddr::from(([1, 1, 1, 1], 53))).await;
                        let mut rbuf = [0u8; 1024];
                        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(1200);
                        let mut got_v4 = None;
                        while let Ok(Ok((n, _))) = tokio::time::timeout_at(deadline, dns_sock.recv_from(&mut rbuf)).await {
                            if let Some(v4) = crate::wireguard::parse_first_ipv4_from_dns_reply(&rbuf[..n], tx_id) {
                                if !v4.is_unspecified() && !v4.is_loopback() && !(v4.octets()[0] == 198 && (v4.octets()[1] & 0xfe) == 18) {
                                    got_v4 = Some(v4);
                                    break;
                                }
                            }
                        }
                        let ip = got_v4.ok_or_else(|| {
                            io::Error::new(io::ErrorKind::AddrNotAvailable, "Direct UDP protected DNS lookup empty")
                        })?;
                        {
                            let mut c = self.domain_cache.lock();
                            if c.len() >= 256 {
                                c.clear();
                            }
                            c.insert(clean_d, (IpAddr::V4(ip), std::time::Instant::now()));
                        }
                        SocketAddr::new(IpAddr::V4(ip), *p)
                    }
                }
            };
            if dst.is_ipv6() {
                let s6 = self.sock_v6.as_ref().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::AddrNotAvailable, "IPv6 UDP socket unavailable on host")
                })?;
                s6.send_to(payload, dst).await?;
            } else {
                self.sock_v4.send_to(payload, dst).await?;
            }
            Ok(())
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Vec<u8>, ProxyTargetAddr)>> {
        Box::pin(async move {
            if let Some(ref s6) = self.sock_v6 {
                let mut buf4 = vec![0u8; 8192];
                let mut buf6 = vec![0u8; 8192];
                tokio::select! {
                    res4 = self.sock_v4.recv_from(&mut buf4) => {
                        let (n, sa) = res4?;
                        buf4.truncate(n);
                        Ok((buf4, ProxyTargetAddr::Ip(sa)))
                    }
                    res6 = s6.recv_from(&mut buf6) => {
                        let (n, sa) = res6?;
                        buf6.truncate(n);
                        Ok((buf6, ProxyTargetAddr::Ip(sa)))
                    }
                }
            } else {
                let mut buf = vec![0u8; 8192];
                let (n, sa) = self.sock_v4.recv_from(&mut buf).await?;
                buf.truncate(n);
                Ok((buf, ProxyTargetAddr::Ip(sa)))
            }
        })
    }
}

enum PreKeyedSs2022Master {
    None,
    Aes128(Box<aes::Aes128>),
    Aes256(Box<aes::Aes256>),
    XChaCha(Box<XChaCha20Poly1305>),
}

/// Shadowsocks Classic AEAD & SIP022 (`2022-blake3-*`) Outbound UDP Session.
pub struct ShadowsocksUdpSession {
    sock: UdpSocket,
    cipher: String,
    master_key: Vec<u8>,
    master_2022_cipher: PreKeyedSs2022Master,
    is_2022: bool,
    client_session_id: u64,
    pkt_id: AtomicU64,
    rx_replay: parking_lot::Mutex<std::collections::HashMap<u64, crate::wireguard::ReplayWindow2048>>,
}

impl Drop for ShadowsocksUdpSession {
    fn drop(&mut self) {
        self.master_key.zeroize();
    }
}

impl ShadowsocksUdpSession {
    pub async fn connect(
        server_sa: SocketAddr,
        fwmark: Option<u32>,
        cipher: &str,
        secret: &str,
        is_2022: bool,
    ) -> io::Result<Self> {
        let sock = crate::carriers::dial_protected_udp_for_peer(server_sa, fwmark)?;
        sock.connect(server_sa).await?;
        let norm = cipher.trim().to_ascii_lowercase();
        let is_legacy = !is_2022 && crate::ssr::is_ss_legacy_stream_cipher(&norm);
        let master_key = if is_legacy {
            secret.as_bytes().to_vec()
        } else {
            let key_len = if norm.contains("128") { 16 } else { 32 };
            ss_derive_master_key(secret, key_len, is_2022)?
        };
        let master_2022_cipher = if is_2022 {
            if norm.contains("chacha20") {
                PreKeyedSs2022Master::XChaCha(Box::new(
                    XChaCha20Poly1305::new_from_slice(&master_key[..32])
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid SS2022 XChaCha key"))?,
                ))
            } else if master_key.len() == 16 {
                PreKeyedSs2022Master::Aes128(Box::new(
                    aes::Aes128::new_from_slice(&master_key)
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid SS2022 AES128 key"))?,
                ))
            } else {
                PreKeyedSs2022Master::Aes256(Box::new(
                    aes::Aes256::new_from_slice(&master_key[..32])
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid SS2022 AES256 key"))?,
                ))
            }
        } else {
            PreKeyedSs2022Master::None
        };
        Ok(Self {
            sock,
            cipher: norm,
            master_key,
            master_2022_cipher,
            is_2022,
            client_session_id: rand::thread_rng().gen(),
            pkt_id: AtomicU64::new(0),
            rx_replay: parking_lot::Mutex::new(std::collections::HashMap::new()),
        })
    }

    fn check_and_commit_2022_udp_replay(&self, srv_session_id: u64, srv_pkt_id: u64) -> bool {
        let mut map = self.rx_replay.lock();
        if !map.contains_key(&srv_session_id) && map.len() >= 16 {
            map.clear();
        }
        map.entry(srv_session_id)
            .or_insert_with(crate::wireguard::ReplayWindow2048::new)
            .commit(srv_pkt_id)
    }

    pub fn encode_datagram(&self, payload: &[u8], target: &ProxyTargetAddr) -> io::Result<Vec<u8>> {
        if self.is_2022 {
            let pid = self.pkt_id.fetch_add(1, Ordering::Relaxed);
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
            if self.cipher.contains("chacha20") {
                // SIP022 2022-blake3-chacha20-poly1305: 24B XNonce | XChaCha20Poly1305(master_key, session_id|pkt_id|0x00|ts|pad_len(0)|addr|payload)
                let mut nonce = [0u8; 24];
                rand::thread_rng().fill(&mut nonce);
                let mut plain = Vec::with_capacity(32 + payload.len());
                plain.extend_from_slice(&self.client_session_id.to_be_bytes());
                plain.extend_from_slice(&pid.to_be_bytes());
                plain.push(0x00); // client packet
                plain.extend_from_slice(&now.to_be_bytes());
                plain.extend_from_slice(&0u16.to_be_bytes());
                target.encode_socks_addr(&mut plain);
                plain.extend_from_slice(payload);
                match &self.master_2022_cipher {
                    PreKeyedSs2022Master::XChaCha(c) => c
                        .encrypt_in_place(XNonce::from_slice(&nonce), b"", &mut plain)
                        .map_err(|_| io::Error::new(io::ErrorKind::Other, "SS2022 XChaCha UDP seal failed"))?,
                    _ => XChaCha20Poly1305::new_from_slice(&self.master_key)
                        .unwrap()
                        .encrypt_in_place(XNonce::from_slice(&nonce), b"", &mut plain)
                        .map_err(|_| io::Error::new(io::ErrorKind::Other, "SS2022 XChaCha UDP seal failed"))?,
                }
                let mut out = Vec::with_capacity(24 + plain.len());
                out.extend_from_slice(&nonce);
                out.extend_from_slice(&plain);
                return Ok(out);
            } else {
                // SIP022 2022-blake3-aes-256-gcm: AES-ECB(master_key, [session_id(8B)|pkt_id(8B)]) | AES-GCM(subkey, nonce=sep_hdr[4..16], [0x00|ts|0x0000|addr|payload])
                let mut sep_hdr = [0u8; 16];
                sep_hdr[0..8].copy_from_slice(&self.client_session_id.to_be_bytes());
                sep_hdr[8..16].copy_from_slice(&pid.to_be_bytes());
                let mut subkey_mat = Vec::with_capacity(self.master_key.len() + 8);
                subkey_mat.extend_from_slice(&self.master_key);
                subkey_mat.extend_from_slice(&sep_hdr[0..8]);
                let subkey = blake3::derive_key("shadowsocks 2022 session subkey", &subkey_mat);

                let mut body = Vec::with_capacity(19 + payload.len());
                body.push(0x00);
                body.extend_from_slice(&now.to_be_bytes());
                body.extend_from_slice(&0u16.to_be_bytes());
                target.encode_socks_addr(&mut body);
                body.extend_from_slice(payload);

                if self.master_key.len() == 16 || self.cipher.contains("aes-128") {
                    Aes128Gcm::new_from_slice(&subkey[..16])
                        .unwrap()
                        .encrypt_in_place(AesNonce::from_slice(&sep_hdr[4..16]), b"", &mut body)
                        .map_err(|_| io::Error::new(io::ErrorKind::Other, "SS2022 AES128 UDP seal failed"))?;
                } else {
                    Aes256Gcm::new_from_slice(&subkey)
                        .unwrap()
                        .encrypt_in_place(AesNonce::from_slice(&sep_hdr[4..16]), b"", &mut body)
                        .map_err(|_| io::Error::new(io::ErrorKind::Other, "SS2022 AES256 UDP seal failed"))?;
                }

                let mut enc_hdr = aes::Block::clone_from_slice(&sep_hdr);
                match &self.master_2022_cipher {
                    PreKeyedSs2022Master::Aes128(c) => c.encrypt_block(&mut enc_hdr),
                    PreKeyedSs2022Master::Aes256(c) => c.encrypt_block(&mut enc_hdr),
                    _ => {
                        if self.master_key.len() == 16 {
                            aes::Aes128::new_from_slice(&self.master_key).unwrap().encrypt_block(&mut enc_hdr);
                        } else {
                            aes::Aes256::new_from_slice(&self.master_key[..32]).unwrap().encrypt_block(&mut enc_hdr);
                        }
                    }
                }

                let mut out = Vec::with_capacity(16 + body.len());
                out.extend_from_slice(&enc_hdr);
                out.extend_from_slice(&body);
                return Ok(out);
            }
        }

        if crate::ssr::is_ss_legacy_stream_cipher(&self.cipher) {
            let pwd = String::from_utf8_lossy(&self.master_key);
            return crate::ssr::ss_legacy_encrypt_datagram(&self.cipher, &pwd, target, payload);
        }

        // Classic Shadowsocks AEAD UDP: [salt(16/32B) | AEAD(subkey, nonce=0, ATYP+Addr+Port+Payload)]
        let salt_len = self.master_key.len();
        let mut salt = vec![0u8; salt_len];
        rand::thread_rng().fill(&mut salt[..]);
        let subkey = ss_derive_session_subkey(&self.master_key, &salt, false);
        let mut body = Vec::with_capacity(32 + payload.len());
        target.encode_socks_addr(&mut body);
        body.extend_from_slice(payload);
        let zero_nonce = [0u8; 12];
        match self.cipher.as_str() {
            "aes-128-gcm" => {
                Aes128Gcm::new_from_slice(&subkey[..16])
                    .unwrap()
                    .encrypt_in_place(AesNonce::from_slice(&zero_nonce), b"", &mut body)
                    .map_err(|_| io::Error::new(io::ErrorKind::Other, "SS UDP AES128 seal failed"))?;
            }
            "xchacha20-ietf-poly1305" => {
                let zero_xn = [0u8; 24];
                XChaCha20Poly1305::new_from_slice(&subkey[..32])
                    .unwrap()
                    .encrypt_in_place(XNonce::from_slice(&zero_xn), b"", &mut body)
                    .map_err(|_| io::Error::new(io::ErrorKind::Other, "SS UDP XChaCha seal failed"))?;
            }
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => {
                ChaCha20Poly1305::new_from_slice(&subkey[..32])
                    .unwrap()
                    .encrypt_in_place(ChaNonce::from_slice(&zero_nonce), b"", &mut body)
                    .map_err(|_| io::Error::new(io::ErrorKind::Other, "SS UDP ChaCha seal failed"))?;
            }
            _ => {
                Aes256Gcm::new_from_slice(&subkey[..32])
                    .unwrap()
                    .encrypt_in_place(AesNonce::from_slice(&zero_nonce), b"", &mut body)
                    .map_err(|_| io::Error::new(io::ErrorKind::Other, "SS UDP AES256 seal failed"))?;
            }
        }
        let mut out = Vec::with_capacity(salt_len + body.len());
        out.extend_from_slice(&salt);
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn decode_datagram(&self, wire: &[u8]) -> io::Result<(Vec<u8>, ProxyTargetAddr)> {
        if self.is_2022 {
            if self.cipher.contains("chacha20") {
                if wire.len() < 24 + 16 + 27 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "SS2022 XChaCha UDP short"));
                }
                let mut body = wire[24..].to_vec();
                match &self.master_2022_cipher {
                    PreKeyedSs2022Master::XChaCha(c) => c
                        .decrypt_in_place(XNonce::from_slice(&wire[..24]), b"", &mut body)
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS2022 XChaCha UDP open failed"))?,
                    _ => XChaCha20Poly1305::new_from_slice(&self.master_key)
                        .unwrap()
                        .decrypt_in_place(XNonce::from_slice(&wire[..24]), b"", &mut body)
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS2022 XChaCha UDP open failed"))?,
                }
                // server header: session_id(8B) | pkt_id(8B) | type(0x01) | ts(8B) | client_session_id(8B) | pad_len(2B) | addr | payload
                if body.len() < 35 || body[16] != 0x01 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "SS2022 XChaCha server UDP bad type"));
                }
                let srv_ts = u64::from_be_bytes([
                    body[17], body[18], body[19], body[20], body[21], body[22], body[23], body[24],
                ]);
                let now_ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
                if now_ts.abs_diff(srv_ts) > 30 {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SS2022 XChaCha UDP timestamp skew > 30s"));
                }
                let csid = u64::from_be_bytes([
                    body[25], body[26], body[27], body[28], body[29], body[30], body[31], body[32],
                ]);
                if csid != self.client_session_id {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SS2022 XChaCha UDP client_session_id mismatch"));
                }
                let srv_sid = u64::from_be_bytes([
                    body[0], body[1], body[2], body[3], body[4], body[5], body[6], body[7],
                ]);
                let srv_pid = u64::from_be_bytes([
                    body[8], body[9], body[10], body[11], body[12], body[13], body[14], body[15],
                ]);
                if !self.check_and_commit_2022_udp_replay(srv_sid, srv_pid) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "SS2022 XChaCha UDP packet_id replay rejected",
                    ));
                }
                let pad_len = u16::from_be_bytes([body[33], body[34]]) as usize;
                if 35 + pad_len > body.len() {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "SS2022 XChaCha UDP pad_len overflow"));
                }
                let rest = &body[35 + pad_len..];
                let (addr, used) = decode_socks_addr(rest)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "SS2022 UDP bad ATYP"))?;
                return Ok((rest[used..].to_vec(), addr));
            } else {
                if wire.len() < 16 + 16 + 19 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "SS2022 AES UDP short"));
                }
                let mut hdr_blk = aes::Block::clone_from_slice(&wire[..16]);
                match &self.master_2022_cipher {
                    PreKeyedSs2022Master::Aes128(c) => c.decrypt_block(&mut hdr_blk),
                    PreKeyedSs2022Master::Aes256(c) => c.decrypt_block(&mut hdr_blk),
                    _ => {
                        if self.master_key.len() == 16 {
                            aes::Aes128::new_from_slice(&self.master_key).unwrap().decrypt_block(&mut hdr_blk);
                        } else {
                            aes::Aes256::new_from_slice(&self.master_key[..32]).unwrap().decrypt_block(&mut hdr_blk);
                        }
                    }
                }
                let mut subkey_mat = Vec::with_capacity(self.master_key.len() + 8);
                subkey_mat.extend_from_slice(&self.master_key);
                subkey_mat.extend_from_slice(&hdr_blk[0..8]);
                let subkey = blake3::derive_key("shadowsocks 2022 session subkey", &subkey_mat);

                let mut body = wire[16..].to_vec();
                if self.master_key.len() == 16 || self.cipher.contains("aes-128") {
                    Aes128Gcm::new_from_slice(&subkey[..16])
                        .unwrap()
                        .decrypt_in_place(AesNonce::from_slice(&hdr_blk[4..16]), b"", &mut body)
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS2022 AES128 UDP open failed"))?;
                } else {
                    Aes256Gcm::new_from_slice(&subkey)
                        .unwrap()
                        .decrypt_in_place(AesNonce::from_slice(&hdr_blk[4..16]), b"", &mut body)
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS2022 AES256 UDP open failed"))?;
                }
                if body.len() < 19 || body[0] != 0x01 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "SS2022 server UDP bad type"));
                }
                let srv_ts = u64::from_be_bytes([
                    body[1], body[2], body[3], body[4], body[5], body[6], body[7], body[8],
                ]);
                let now_ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
                if now_ts.abs_diff(srv_ts) > 30 {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SS2022 AES UDP timestamp skew > 30s"));
                }
                let csid = u64::from_be_bytes([
                    body[9], body[10], body[11], body[12], body[13], body[14], body[15], body[16],
                ]);
                if csid != self.client_session_id {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SS2022 AES UDP client_session_id mismatch"));
                }
                let srv_sid = u64::from_be_bytes([
                    hdr_blk[0], hdr_blk[1], hdr_blk[2], hdr_blk[3],
                    hdr_blk[4], hdr_blk[5], hdr_blk[6], hdr_blk[7],
                ]);
                let srv_pid = u64::from_be_bytes([
                    hdr_blk[8], hdr_blk[9], hdr_blk[10], hdr_blk[11],
                    hdr_blk[12], hdr_blk[13], hdr_blk[14], hdr_blk[15],
                ]);
                if !self.check_and_commit_2022_udp_replay(srv_sid, srv_pid) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "SS2022 AES UDP packet_id replay rejected",
                    ));
                }
                let pad_len = u16::from_be_bytes([body[17], body[18]]) as usize;
                if 19 + pad_len > body.len() {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "SS2022 AES UDP pad_len overflow"));
                }
                let rest = &body[19 + pad_len..];
                let (addr, used) = decode_socks_addr(rest)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "SS2022 UDP bad ATYP"))?;
                return Ok((rest[used..].to_vec(), addr));
            }
        }

        if crate::ssr::is_ss_legacy_stream_cipher(&self.cipher) {
            let pwd = String::from_utf8_lossy(&self.master_key);
            let body = crate::ssr::ss_legacy_decrypt_datagram(&self.cipher, &pwd, wire)?;
            let (addr, used) = decode_socks_addr(&body)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "SS stream UDP invalid ATYP"))?;
            return Ok((body[used..].to_vec(), addr));
        }

        let salt_len = self.master_key.len();
        if wire.len() < salt_len + 16 + 7 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "SS UDP packet too short"));
        }
        let subkey = ss_derive_session_subkey(&self.master_key, &wire[..salt_len], false);
        let mut body = wire[salt_len..].to_vec();
        let zero_nonce = [0u8; 12];
        match self.cipher.as_str() {
            "aes-128-gcm" => {
                Aes128Gcm::new_from_slice(&subkey[..16])
                    .unwrap()
                    .decrypt_in_place(AesNonce::from_slice(&zero_nonce), b"", &mut body)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS UDP AES128 open failed"))?;
            }
            "xchacha20-ietf-poly1305" => {
                let zero_xn = [0u8; 24];
                XChaCha20Poly1305::new_from_slice(&subkey[..32])
                    .unwrap()
                    .decrypt_in_place(XNonce::from_slice(&zero_xn), b"", &mut body)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS UDP XChaCha open failed"))?;
            }
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => {
                ChaCha20Poly1305::new_from_slice(&subkey[..32])
                    .unwrap()
                    .decrypt_in_place(ChaNonce::from_slice(&zero_nonce), b"", &mut body)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS UDP ChaCha open failed"))?;
            }
            _ => {
                Aes256Gcm::new_from_slice(&subkey[..32])
                    .unwrap()
                    .decrypt_in_place(AesNonce::from_slice(&zero_nonce), b"", &mut body)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS UDP AES256 open failed"))?;
            }
        }
        let (addr, used) = decode_socks_addr(&body)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "SS UDP invalid ATYP"))?;
        Ok((body[used..].to_vec(), addr))
    }
}

impl AsyncUdpSession for ShadowsocksUdpSession {
    fn send_to<'a>(&'a self, payload: &'a [u8], target: &'a ProxyTargetAddr) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let pkt = self.encode_datagram(payload, target)?;
            self.sock.send(&pkt).await?;
            Ok(())
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Vec<u8>, ProxyTargetAddr)>> {
        Box::pin(async move {
            let mut buf = vec![0u8; 65535];
            let n = self.sock.recv(&mut buf).await?;
            self.decode_datagram(&buf[..n])
        })
    }
}

/// Stream-backed `XUDP` Session (`VLESS CMD=0x03 v1.mux.cool:666` / `VMess` Mux).

/// Native VLESS `CMD = 0x02` (`CommandUDP`) session (`[len(2B BE) | payload]`).
/// Universally supported across Xray-core, Mihomo, and sing-box (including `xtls-rprx-vision`).
pub struct VlessNativeUdpSession {
    reader: AsyncMutex<(tokio::io::ReadHalf<BoxedByteStream>, Vec<u8>)>,
    writer: AsyncMutex<(tokio::io::WriteHalf<BoxedByteStream>, bool)>,
    bound_target: ProxyTargetAddr,
}

impl VlessNativeUdpSession {
    pub fn new(stream: BoxedByteStream, bound_target: ProxyTargetAddr) -> Self {
        let (rh, wh) = tokio::io::split(stream);
        Self {
            reader: AsyncMutex::new((rh, Vec::with_capacity(16384))),
            writer: AsyncMutex::new((wh, false)),
            bound_target,
        }
    }
}

impl AsyncUdpSession for VlessNativeUdpSession {
    fn send_to<'a>(&'a self, payload: &'a [u8], _target: &'a ProxyTargetAddr) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            if payload.len() > u16::MAX as usize {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "VLESS UDP payload > 65535B"));
            }
            let mut frame = Vec::with_capacity(2 + payload.len());
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            frame.extend_from_slice(payload);
            let mut w = self.writer.lock().await;
            w.0.write_all(&frame).await?;
            w.0.flush().await
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Vec<u8>, ProxyTargetAddr)>> {
        Box::pin(async move {
            let mut g = self.reader.lock().await;
            loop {
                if g.1.len() >= 2 {
                    let plen = u16::from_be_bytes([g.1[0], g.1[1]]) as usize;
                    if g.1.len() >= 2 + plen {
                        let out = g.1[2..2 + plen].to_vec();
                        g.1.drain(..2 + plen);
                        return Ok((out, self.bound_target.clone()));
                    }
                }
                let mut tmp = [0u8; 8192];
                let n = g.0.read(&mut tmp).await?;
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "VLESS UDP stream closed"));
                }
                if g.1.len().saturating_add(n) > 262_144 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "VLESS UDP stream buffer overflow"));
                }
                g.1.extend_from_slice(&tmp[..n]);
            }
        })
    }
}

/// Native VMess `CMD = 0x02` (`RequestCommandUDP`) session (`OPT_CHUNK_STREAM = 0x01`),
/// compatible with Xray-core, V2Ray, Mihomo, and sing-box over TCP/TLS/WS/H2/gRPC/XHTTP.
pub struct VmessNativeUdpSession {
    channel: crate::connector::VmessDatagramChannel,
    bound_target: ProxyTargetAddr,
}

impl VmessNativeUdpSession {
    pub fn new(channel: crate::connector::VmessDatagramChannel, bound_target: ProxyTargetAddr) -> Self {
        Self { channel, bound_target }
    }
}

impl AsyncUdpSession for VmessNativeUdpSession {
    fn send_to<'a>(&'a self, payload: &'a [u8], _target: &'a ProxyTargetAddr) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move { self.channel.send_packet(payload).await })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Vec<u8>, ProxyTargetAddr)>> {
        Box::pin(async move {
            let pkt = self.channel.recv_packet().await?;
            Ok((pkt, self.bound_target.clone()))
        })
    }
}

pub struct XudpStreamSession {
    reader: AsyncMutex<( tokio::io::ReadHalf<BoxedByteStream>, Vec<u8> )>,
    writer: AsyncMutex<tokio::io::WriteHalf<BoxedByteStream>>,
    global_id: [u8; 8],
    first_sent: AtomicBool,
}

impl XudpStreamSession {
    pub fn new(stream: BoxedByteStream) -> Self {
        let (rh, wh) = tokio::io::split(stream);
        Self {
            reader: AsyncMutex::new((rh, Vec::with_capacity(16384))),
            writer: AsyncMutex::new(wh),
            global_id: generate_xudp_global_id(),
            first_sent: AtomicBool::new(false),
        }
    }
}

impl AsyncUdpSession for XudpStreamSession {
    fn send_to<'a>(&'a self, payload: &'a [u8], target: &'a ProxyTargetAddr) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let is_first = !self.first_sent.swap(true, Ordering::SeqCst);
            let frame = encode_xudp_frame(target, payload, is_first, &self.global_id)?;
            let mut w = self.writer.lock().await;
            w.write_all(&frame).await?;
            w.flush().await
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Vec<u8>, ProxyTargetAddr)>> {
        Box::pin(async move {
            let mut guard = self.reader.lock().await;
            loop {
                if let Some(res) = decode_xudp_frame(&mut guard.1)? {
                    return Ok(res);
                }
                let mut tmp = [0u8; 8192];
                let n = guard.0.read(&mut tmp).await?;
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "XUDP stream closed"));
                }
                if guard.1.len().saturating_add(n) > 262_144 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "XUDP stream buffer overflow"));
                }
                guard.1.extend_from_slice(&tmp[..n]);
            }
        })
    }
}

static TROJAN_UDP_DNS_CACHE: std::sync::OnceLock<parking_lot::Mutex<std::collections::HashMap<String, (IpAddr, std::time::Instant)>>> =
    std::sync::OnceLock::new();

fn build_trojan_dns_a_query(tx_id: u16, domain: &str) -> Option<Vec<u8>> {
    let norm = domain.trim().trim_end_matches('.');
    if norm.is_empty() {
        return None;
    }
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&tx_id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes());
    for lbl in norm.split('.') {
        let lb = lbl.as_bytes();
        if lb.is_empty() || lb.len() > 63 {
            return None;
        }
        q.push(lb.len() as u8);
        q.extend_from_slice(lb);
    }
    q.push(0);
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    Some(q)
}

fn parse_first_a_or_aaaa_from_dns_wire(pkt: &[u8], expected_tx_id: u16) -> Option<IpAddr> {
    if pkt.len() < 12
        || u16::from_be_bytes([pkt[0], pkt[1]]) != expected_tx_id
        || (pkt[2] & 0x80) == 0
        || (pkt[3] & 0x0f) != 0
    {
        return None;
    }
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let an = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    if an == 0 {
        return None;
    }
    let mut pos = 12usize;
    for _ in 0..qd {
        while pos < pkt.len() {
            let b = pkt[pos];
            if b == 0 {
                pos += 1;
                break;
            }
            if (b & 0xc0) == 0xc0 {
                pos += 2;
                break;
            }
            pos += 1 + (b as usize);
        }
        pos += 4;
    }
    for _ in 0..an {
        if pos >= pkt.len() {
            break;
        }
        while pos < pkt.len() {
            let b = pkt[pos];
            if b == 0 {
                pos += 1;
                break;
            }
            if (b & 0xc0) == 0xc0 {
                pos += 2;
                break;
            }
            pos += 1 + (b as usize);
        }
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        if rtype == 1 && rdlen == 4 {
            return Some(IpAddr::V4(Ipv4Addr::new(pkt[pos], pkt[pos + 1], pkt[pos + 2], pkt[pos + 3])));
        }
        if rtype == 28 && rdlen == 16 {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&pkt[pos..pos + 16]);
            return Some(IpAddr::V6(std::net::Ipv6Addr::from(arr)));
        }
        pos += rdlen;
    }
    None
}

async fn resolve_trojan_udp_target_addr(
    connector: &OutboundConnector,
    node: &OutboundNodeSpec,
    server_ip: IpAddr,
    target: &ProxyTargetAddr,
) -> io::Result<ProxyTargetAddr> {
    let ProxyTargetAddr::Domain(host, port) = target else {
        return Ok(target.clone());
    };
    let clean = host.trim().trim_matches(['[', ']']);
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(ProxyTargetAddr::Ip(SocketAddr::new(ip, *port)));
    }
    let key = clean.trim_end_matches('.').to_ascii_lowercase();
    if key == "localhost" || key.ends_with(".t.internal") {
        return Ok(ProxyTargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), *port)));
    }
    let cache = TROJAN_UDP_DNS_CACHE.get_or_init(|| parking_lot::Mutex::new(std::collections::HashMap::new()));
    if let Some(&(ip, ts)) = cache.lock().get(&key) {
        if ts.elapsed() < std::time::Duration::from_secs(300) {
            return Ok(ProxyTargetAddr::Ip(SocketAddr::new(ip, *port)));
        }
    }
    // Zero-leak path: DNS-over-TCP (`1.1.1.1:53`) tunneled inside a Trojan TCP stream!
    // Never fall back to `tokio::net::lookup_host` here, which would leak target domains to OS/ISP DNS.
    let tx_id: u16 = rand::thread_rng().gen::<u16>().max(1);
    if let Some(q_wire) = build_trojan_dns_a_query(tx_id, &key) {
        let dns_target = ProxyTargetAddr::Ip(SocketAddr::from(([1, 1, 1, 1], 53)));
        let fut = async {
            let mut s = connector.connect_node(node, server_ip, &dns_target).await?;
            let mut framed = Vec::with_capacity(2 + q_wire.len());
            framed.extend_from_slice(&(q_wire.len() as u16).to_be_bytes());
            framed.extend_from_slice(&q_wire);
            s.write_all(&framed).await?;
            s.flush().await?;
            let mut lb = [0u8; 2];
            s.read_exact(&mut lb).await?;
            let rlen = u16::from_be_bytes(lb) as usize;
            if !(12..=4096).contains(&rlen) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad Trojan TCP DNS len"));
            }
            let mut resp = vec![0u8; rlen];
            s.read_exact(&mut resp).await?;
            parse_first_a_or_aaaa_from_dns_wire(&resp, tx_id)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "empty Trojan TCP DNS answer"))
        };
        if let Ok(Ok(ip)) = tokio::time::timeout(std::time::Duration::from_millis(1200), fut).await {
            let mut g = cache.lock();
            if g.len() >= 1024 {
                g.clear();
            }
            g.insert(key, (ip, std::time::Instant::now()));
            return Ok(ProxyTargetAddr::Ip(SocketAddr::new(ip, *port)));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        format!("Trojan UDP requires resolved IP target (failed in-tunnel DNS lookup for '{host}')"),
    ))
}

/// Trojan UDP-over-TLS Session (`CMD = 0x03`).
/// Matches `mihomo/adapter/outbound/trojan.go:ListenPacketContext` (`ResolveUDP`): always encodes
/// `ATYP = 0x01 / 0x04` (`IPv4`/`IPv6`) in UDP frames because `mihomo`/`Xray` servers call
/// `socks5.Addr.UDPAddr()` which rejects `ATYP = 0x03` (`"parse addr error"`).
pub struct TrojanUdpSession {
    connector: OutboundConnector,
    node: OutboundNodeSpec,
    server_ip: IpAddr,
    reader: AsyncMutex<(tokio::io::ReadHalf<BoxedByteStream>, Vec<u8>)>,
    writer: AsyncMutex<tokio::io::WriteHalf<BoxedByteStream>>,
}

impl TrojanUdpSession {
    pub async fn establish(
        mut base: BoxedByteStream,
        connector: OutboundConnector,
        node: OutboundNodeSpec,
        server_ip: IpAddr,
        password: &str,
        init_target: &ProxyTargetAddr,
    ) -> io::Result<Self> {
        let resolved_init = resolve_trojan_udp_target_addr(&connector, &node, server_ip, init_target)
            .await
            .unwrap_or_else(|_| ProxyTargetAddr::Ip(SocketAddr::from(([0, 0, 0, 0], 0))));
        let hash_hex = hex::encode(Sha224::digest(password.as_bytes()));
        let mut hdr = Vec::with_capacity(96);
        hdr.extend_from_slice(hash_hex.as_bytes());
        hdr.extend_from_slice(b"\r\n");
        hdr.push(0x03); // CMD = UDP ASSOCIATE
        resolved_init.encode_socks_addr(&mut hdr);
        hdr.extend_from_slice(b"\r\n");
        base.write_all(&hdr).await?;
        base.flush().await?;
        let (rh, wh) = tokio::io::split(base);
        Ok(Self {
            connector,
            node,
            server_ip,
            reader: AsyncMutex::new((rh, Vec::with_capacity(8192))),
            writer: AsyncMutex::new(wh),
        })
    }
}

impl AsyncUdpSession for TrojanUdpSession {
    fn send_to<'a>(&'a self, payload: &'a [u8], target: &'a ProxyTargetAddr) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let resolved_target =
                resolve_trojan_udp_target_addr(&self.connector, &self.node, self.server_ip, target).await?;
            let mut pkt = Vec::with_capacity(32 + payload.len());
            resolved_target.encode_socks_addr(&mut pkt);
            pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            pkt.extend_from_slice(b"\r\n");
            pkt.extend_from_slice(payload);
            let mut w = self.writer.lock().await;
            w.write_all(&pkt).await?;
            w.flush().await
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Vec<u8>, ProxyTargetAddr)>> {
        Box::pin(async move {
            let mut g = self.reader.lock().await;
            loop {
                if let Some((addr, addr_len)) = decode_socks_addr(&g.1) {
                    if g.1.len() >= addr_len + 4 {
                        let plen = u16::from_be_bytes([g.1[addr_len], g.1[addr_len + 1]]) as usize;
                        if g.1.len() >= addr_len + 4 + plen {
                            let payload = g.1[addr_len + 4..addr_len + 4 + plen].to_vec();
                            g.1.drain(..addr_len + 4 + plen);
                            return Ok((payload, addr));
                        }
                    }
                }
                let mut tmp = [0u8; 8192];
                let n = g.0.read(&mut tmp).await?;
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Trojan UDP EOF"));
                }
                if g.1.len().saturating_add(n) > 262_144 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "Trojan UDP stream buffer overflow"));
                }
                g.1.extend_from_slice(&tmp[..n]);
            }
        })
    }
}

const QUIC_DEMUX_KIND_HY: u8 = 1;
const QUIC_DEMUX_KIND_TUIC5: u8 = 2;
const QUIC_DEMUX_KIND_TUIC4: u8 = 3;

const QUIC_DEMUX_CHAN_CAP: usize = 1024;

struct QuicConnDemux {
    conn_id: usize,
    dgram_subs: parking_lot::Mutex<std::collections::HashMap<(u8, u32), tokio::sync::mpsc::Sender<Bytes>>>,
    uni_subs: parking_lot::Mutex<std::collections::HashMap<(u8, u32), tokio::sync::mpsc::Sender<Vec<u8>>>>,
    uni_started: AtomicBool,
}

static QUIC_CONN_DEMUX_HUB: std::sync::OnceLock<parking_lot::Mutex<std::collections::HashMap<usize, Arc<QuicConnDemux>>>> =
    std::sync::OnceLock::new();

impl QuicConnDemux {
    fn get_or_spawn(conn: &quinn::Connection) -> Arc<Self> {
        let hub = QUIC_CONN_DEMUX_HUB.get_or_init(|| parking_lot::Mutex::new(std::collections::HashMap::new()));
        let cid = conn.stable_id();
        {
            let guard = hub.lock();
            if let Some(existing) = guard.get(&cid) {
                if conn.close_reason().is_none() {
                    return existing.clone();
                }
            }
        }
        let demux = Arc::new(Self {
            conn_id: cid,
            dgram_subs: parking_lot::Mutex::new(std::collections::HashMap::new()),
            uni_subs: parking_lot::Mutex::new(std::collections::HashMap::new()),
            uni_started: AtomicBool::new(false),
        });
        hub.lock().insert(cid, demux.clone());

        let c_bg = conn.clone();
        let d_bg = demux.clone();
        tokio::spawn(async move {
            while let Ok(mut raw) = c_bg.read_datagram().await {
                if raw.len() >= 11 && raw[0] == 0x05 && raw[1] == 0x02 {
                    let aid = u16::from_be_bytes([raw[2], raw[3]]) as u32;
                    match d_bg.try_dispatch_dgram((QUIC_DEMUX_KIND_TUIC5, aid), raw) {
                        None => continue,
                        Some(unmatched) => raw = unmatched,
                    }
                }
                if raw.len() >= 9 && raw[0] == 0x04 && raw[1] == 0x02 {
                    let aid = u32::from_be_bytes([raw[2], raw[3], raw[4], raw[5]]);
                    match d_bg.try_dispatch_dgram((QUIC_DEMUX_KIND_TUIC4, aid), raw) {
                        None => continue,
                        Some(unmatched) => raw = unmatched,
                    }
                }
                if raw.len() >= 4 {
                    let sid = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
                    let _ = d_bg.try_dispatch_dgram((QUIC_DEMUX_KIND_HY, sid), raw);
                }
            }
            d_bg.dgram_subs.lock().clear();
            if let Some(h) = QUIC_CONN_DEMUX_HUB.get() {
                h.lock().remove(&cid);
            }
        });

        demux
    }

    fn try_dispatch_dgram(&self, key: (u8, u32), raw: Bytes) -> Option<Bytes> {
        let tx_opt = self.dgram_subs.lock().get(&key).cloned();
        match tx_opt {
            Some(tx) => {
                match tx.try_send(raw) {
                    Ok(()) | Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {}
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                        self.dgram_subs.lock().remove(&key);
                    }
                }
                None
            }
            None => Some(raw),
        }
    }

    fn dispatch_uni(&self, key: (u8, u32), raw: Vec<u8>) {
        let tx_opt = self.uni_subs.lock().get(&key).cloned();
        if let Some(tx) = tx_opt {
            match tx.try_send(raw) {
                Ok(()) | Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {}
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    self.uni_subs.lock().remove(&key);
                }
            }
        }
    }

    fn subscribe_dgram(&self, kind: u8, id: u32) -> tokio::sync::mpsc::Receiver<Bytes> {
        let (tx, rx) = tokio::sync::mpsc::channel(QUIC_DEMUX_CHAN_CAP);
        self.dgram_subs.lock().insert((kind, id), tx);
        rx
    }

    fn unsubscribe_dgram(&self, kind: u8, id: u32) {
        self.dgram_subs.lock().remove(&(kind, id));
    }

    fn subscribe_uni(self: &Arc<Self>, conn: &quinn::Connection, kind: u8, id: u32) -> tokio::sync::mpsc::Receiver<Vec<u8>> {
        let (tx, rx) = tokio::sync::mpsc::channel(QUIC_DEMUX_CHAN_CAP);
        self.uni_subs.lock().insert((kind, id), tx);
        if !self.uni_started.swap(true, Ordering::SeqCst) {
            let c_bg = conn.clone();
            let d_bg = self.clone();
            tokio::spawn(async move {
                while let Ok(mut uni) = c_bg.accept_uni().await {
                    let d_inner = d_bg.clone();
                    tokio::spawn(async move {
                        if let Ok(raw) = uni.read_to_end(65535 + 64).await {
                            if raw.len() >= 11 && raw[0] == 0x05 && raw[1] == 0x02 {
                                let aid = u16::from_be_bytes([raw[2], raw[3]]) as u32;
                                d_inner.dispatch_uni((QUIC_DEMUX_KIND_TUIC5, aid), raw);
                            } else if raw.len() >= 9 && raw[0] == 0x04 && raw[1] == 0x02 {
                                let aid = u32::from_be_bytes([raw[2], raw[3], raw[4], raw[5]]);
                                d_inner.dispatch_uni((QUIC_DEMUX_KIND_TUIC4, aid), raw);
                            }
                        }
                    });
                }
                d_bg.uni_subs.lock().clear();
            });
        }
        rx
    }

    fn unsubscribe_uni(&self, kind: u8, id: u32) {
        self.uni_subs.lock().remove(&(kind, id));
        let _ = self.conn_id;
    }
}

struct Hy2FragSlot {
    created: std::time::Instant,
    total: u8,
    addr: ProxyTargetAddr,
    parts: Vec<Option<Vec<u8>>>,
}

/// Hysteria 2 Official QUIC `DATAGRAM` UDP Session (`apernet/hysteria` v2 Protocol Spec):
/// Wire layout: `[uint32 Session ID (4B)][uint16 Packet ID (2B)][uint8 Frag ID (1B)][uint8 Frag Count (1B)][varint AddrLen][Addr (host:port)][Payload]`,
/// including automatic fragmentation (`<= 1120B` per QUIC datagram), bounded fragment reassembly,
/// and per-connection O(1) `session_id` datagram demultiplexing!
pub struct Hysteria2QuicUdpSession {
    conn: quinn::Connection,
    demux: Arc<QuicConnDemux>,
    session_id: u32,
    pkt_id: AtomicU16,
    dgram_rx: AsyncMutex<tokio::sync::mpsc::Receiver<Bytes>>,
    frags: AsyncMutex<std::collections::HashMap<u16, Hy2FragSlot>>,
}

impl Drop for Hysteria2QuicUdpSession {
    fn drop(&mut self) {
        self.demux.unsubscribe_dgram(QUIC_DEMUX_KIND_HY, self.session_id);
    }
}

impl Hysteria2QuicUdpSession {
    pub fn new(conn: quinn::Connection) -> Self {
        let demux = QuicConnDemux::get_or_spawn(&conn);
        let session_id = loop {
            let cand: u32 = rand::thread_rng().gen::<u32>().max(1);
            if !demux.dgram_subs.lock().contains_key(&(QUIC_DEMUX_KIND_HY, cand)) {
                break cand;
            }
        };
        let rx = demux.subscribe_dgram(QUIC_DEMUX_KIND_HY, session_id);
        Self {
            conn,
            demux,
            session_id,
            pkt_id: AtomicU16::new(1),
            dgram_rx: AsyncMutex::new(rx),
            frags: AsyncMutex::new(std::collections::HashMap::new()),
        }
    }
}

impl AsyncUdpSession for Hysteria2QuicUdpSession {
    fn send_to<'a>(&'a self, payload: &'a [u8], target: &'a ProxyTargetAddr) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let pid = self.pkt_id.fetch_add(1, Ordering::Relaxed);
            let addr_str = if target.host_string().contains(':') && !target.host_string().starts_with('[') {
                format!("[{}]:{}", target.host_string(), target.port())
            } else {
                format!("{}:{}", target.host_string(), target.port())
            };
            let ab = addr_str.as_bytes();
            let max_chunk = self
                .conn
                .max_datagram_size()
                .unwrap_or(1200)
                .saturating_sub(14 + ab.len())
                .max(512);

            let slices: Vec<&[u8]> = if payload.is_empty() {
                vec![&[][..]]
            } else {
                payload.chunks(max_chunk).collect()
            };
            let frag_cnt = slices.len().min(64) as u8;
            for (f_idx, ch) in slices.into_iter().take(frag_cnt as usize).enumerate() {
                let mut dgram = Vec::with_capacity(12 + ab.len() + ch.len());
                dgram.extend_from_slice(&self.session_id.to_be_bytes()); // [0..4] uint32 Session ID
                dgram.extend_from_slice(&pid.to_be_bytes());             // [4..6] uint16 Packet ID
                dgram.push(f_idx as u8);                                 // [6]    uint8  Fragment ID
                dgram.push(frag_cnt);                                    // [7]    uint8  Fragment Count
                if ab.len() < 64 {
                    dgram.push(ab.len() as u8);
                } else {
                    dgram.extend_from_slice(&(((ab.len() as u16) | 0x4000).to_be_bytes()));
                }
                dgram.extend_from_slice(ab);
                dgram.extend_from_slice(ch);
                self.conn
                    .send_datagram(Bytes::from(dgram))
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Hysteria2 UDP datagram failed: {e}")))?;
            }
            Ok(())
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Vec<u8>, ProxyTargetAddr)>> {
        Box::pin(async move {
            let mut rx_guard = self.dgram_rx.lock().await;
            loop {
                let raw = rx_guard
                    .recv()
                    .await
                    .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionReset, "Hysteria2 QUIC connection closed"))?;
                if raw.len() < 10 {
                    continue;
                }
                let pid = u16::from_be_bytes([raw[4], raw[5]]);
                let frag_id = raw[6] as usize;
                let frag_cnt = raw[7] as usize;
                if frag_cnt == 0 || frag_cnt > 64 || frag_id >= frag_cnt {
                    continue;
                }
                let first_b = raw[8];
                let (alen, off) = if (first_b >> 6) == 0 {
                    (first_b as usize, 9usize)
                } else {
                    if raw.len() < 10 {
                        continue;
                    }
                    let v = (u16::from_be_bytes([raw[8], raw[9]]) & 0x3fff) as usize;
                    (v, 10usize)
                };
                if off + alen > raw.len() {
                    continue;
                }
                let addr_text = String::from_utf8_lossy(&raw[off..off + alen]);
                let parsed_target = if let Ok(sa) = addr_text.parse::<SocketAddr>() {
                    ProxyTargetAddr::Ip(sa)
                } else if let Some((h, p)) = addr_text.rsplit_once(':') {
                    ProxyTargetAddr::Domain(h.trim_matches(['[', ']']).to_string(), p.parse().unwrap_or(0))
                } else {
                    ProxyTargetAddr::Domain(addr_text.into_owned(), 0)
                };
                let chunk = raw[off + alen..].to_vec();
                if frag_cnt == 1 {
                    return Ok((chunk, parsed_target));
                }

                let mut map = self.frags.lock().await;
                if map.len() >= 128 {
                    map.retain(|_, s| s.created.elapsed() < std::time::Duration::from_secs(5));
                    if map.len() >= 128 {
                        map.clear();
                    }
                }
                let slot = map.entry(pid).or_insert_with(|| Hy2FragSlot {
                    created: std::time::Instant::now(),
                    total: frag_cnt as u8,
                    addr: parsed_target,
                    parts: vec![None; frag_cnt],
                });
                if (slot.total as usize) != frag_cnt {
                    map.remove(&pid);
                    continue;
                }
                slot.parts[frag_id] = Some(chunk);
                if slot.parts.iter().all(|p| p.is_some()) {
                    let done = map.remove(&pid).unwrap();
                    let mut full = Vec::new();
                    for p in done.parts.into_iter().flatten() {
                        full.extend_from_slice(&p);
                    }
                    return Ok((full, done.addr));
                }
            }
        })
    }
}

/// Native Hysteria v1 QUIC Unreliable Datagram UDP Session (`0x01` relay stream + QUIC datagram).
pub struct HysteriaV1QuicUdpSession {
    conn: quinn::Connection,
    demux: Arc<QuicConnDemux>,
    session_id: u32,
    msg_id: AtomicU16,
    dgram_rx: AsyncMutex<tokio::sync::mpsc::Receiver<Bytes>>,
    _hold_stream: AsyncMutex<(quinn::SendStream, quinn::RecvStream)>,
}

impl Drop for HysteriaV1QuicUdpSession {
    fn drop(&mut self) {
        self.demux.unsubscribe_dgram(QUIC_DEMUX_KIND_HY, self.session_id);
    }
}

impl HysteriaV1QuicUdpSession {
    pub async fn establish(conn: quinn::Connection, initial_target: &ProxyTargetAddr) -> io::Result<Self> {
        let demux = QuicConnDemux::get_or_spawn(&conn);
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        let host = initial_target.host_string();
        let mut req = Vec::with_capacity(5 + host.len());
        req.push(0x01); // 0x01 = UDP relay request
        req.extend_from_slice(&(host.len() as u16).to_be_bytes());
        req.extend_from_slice(host.as_bytes());
        req.extend_from_slice(&initial_target.port().to_be_bytes());
        send.write_all(&req)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;

        // Response: [1B OK][4B UDPSessionID][2B MsgLen][Msg]
        let mut hdr = [0u8; 7];
        recv.read_exact(&mut hdr)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::UnexpectedEof, e.to_string()))?;
        let mlen = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
        if mlen > 0 {
            let mut mbuf = vec![0u8; mlen.min(4096)];
            let _ = recv.read_exact(&mut mbuf).await;
        }
        if hdr[0] != 1 {
            return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "Hysteria v1 UDP relay rejected"));
        }
        let session_id = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
        let rx = demux.subscribe_dgram(QUIC_DEMUX_KIND_HY, session_id);
        Ok(Self {
            conn,
            demux,
            session_id,
            msg_id: AtomicU16::new(1),
            dgram_rx: AsyncMutex::new(rx),
            _hold_stream: AsyncMutex::new((send, recv)),
        })
    }
}

impl AsyncUdpSession for HysteriaV1QuicUdpSession {
    fn send_to<'a>(&'a self, payload: &'a [u8], target: &'a ProxyTargetAddr) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let host = target.host_string();
            let hb = host.as_bytes();
            let mid = self.msg_id.fetch_add(1, Ordering::Relaxed);
            // [4B UDPSessionID][2B HostLen][Host][2B Port][2B MsgID][1B FragID=0][1B FragCount=1][2B DataLen][Data]
            let mut dgram = Vec::with_capacity(14 + hb.len() + payload.len());
            dgram.extend_from_slice(&self.session_id.to_be_bytes());
            dgram.extend_from_slice(&(hb.len() as u16).to_be_bytes());
            dgram.extend_from_slice(hb);
            dgram.extend_from_slice(&target.port().to_be_bytes());
            dgram.extend_from_slice(&mid.to_be_bytes());
            dgram.push(0); // FragID = 0
            dgram.push(1); // FragCount = 1
            dgram.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            dgram.extend_from_slice(payload);
            self.conn
                .send_datagram(Bytes::from(dgram))
                .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Hysteria v1 UDP datagram failed: {e}")))
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Vec<u8>, ProxyTargetAddr)>> {
        Box::pin(async move {
            let mut rx_guard = self.dgram_rx.lock().await;
            loop {
                let raw = rx_guard
                    .recv()
                    .await
                    .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionReset, "Hysteria v1 QUIC connection closed"))?;
                if raw.len() < 14 {
                    continue;
                }
                let hlen = u16::from_be_bytes([raw[4], raw[5]]) as usize;
                if raw.len() < 14 + hlen {
                    continue;
                }
                let host_str = String::from_utf8_lossy(&raw[6..6 + hlen]).into_owned();
                let port = u16::from_be_bytes([raw[6 + hlen], raw[7 + hlen]]);
                let dlen = u16::from_be_bytes([raw[12 + hlen], raw[13 + hlen]]) as usize;
                if raw.len() < 14 + hlen + dlen {
                    continue;
                }
                let addr = if let Ok(ip) = host_str.parse::<IpAddr>() {
                    ProxyTargetAddr::Ip(SocketAddr::new(ip, port))
                } else {
                    ProxyTargetAddr::Domain(host_str, port)
                };
                return Ok((raw[14 + hlen..14 + hlen + dlen].to_vec(), addr));
            }
        })
    }
}

/// Zero-Leak DNS-over-TCP Bridge Session for TCP-only Outbounds (`HttpOut`, `SOCKS5-TLS`, `SshV2`):
/// Transparently answers port-53 DNS datagrams over RFC 1035 TCP through the proxy tunnel while fast-rejecting
/// non-DNS UDP (`:443` QUIC) with `ErrorKind::Unsupported` so browsers fall back to TCP HTTP/2 in 0ms!
pub struct TcpDnsBridgeUdpSession {
    node: OutboundNodeSpec,
    server_ip: IpAddr,
    fwmark: Option<u32>,
    rx_queue: AsyncMutex<tokio::sync::mpsc::Receiver<(Vec<u8>, ProxyTargetAddr)>>,
    tx_queue: tokio::sync::mpsc::Sender<(Vec<u8>, ProxyTargetAddr)>,
}

impl TcpDnsBridgeUdpSession {
    pub fn new(node: OutboundNodeSpec, server_ip: IpAddr, fwmark: Option<u32>) -> Self {
        let (tx, rx) = tokio::sync::mpsc::channel(32);
        Self {
            node,
            server_ip,
            fwmark,
            rx_queue: AsyncMutex::new(rx),
            tx_queue: tx,
        }
    }
}

impl AsyncUdpSession for TcpDnsBridgeUdpSession {
    fn send_to<'a>(&'a self, payload: &'a [u8], target: &'a ProxyTargetAddr) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            if target.port() != 53 {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "TCP-only outbound fast-rejected non-DNS UDP (QUIC fallback to TCP)",
                ));
            }
            if payload.len() < 12 || payload.len() > 4096 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS UDP payload"));
            }
            let dns_dst = match target {
                ProxyTargetAddr::Ip(sa) if !sa.ip().is_unspecified() => target.clone(),
                _ => ProxyTargetAddr::Ip(SocketAddr::from(([1, 1, 1, 1], 53))),
            };
            let connector = OutboundConnector::new(self.fwmark);
            let mut tcp_s = connector.connect_node(&self.node, self.server_ip, &dns_dst).await?;
            let mut framed = Vec::with_capacity(2 + payload.len());
            framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            framed.extend_from_slice(payload);
            tcp_s.write_all(&framed).await?;
            tcp_s.flush().await?;
            let mut lb = [0u8; 2];
            tcp_s.read_exact(&mut lb).await?;
            let rlen = u16::from_be_bytes(lb) as usize;
            if !(12..=8192).contains(&rlen) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad TCP DNS bridge reply len"));
            }
            let mut resp = vec![0u8; rlen];
            tcp_s.read_exact(&mut resp).await?;
            let _ = tcp_s.shutdown().await;
            let _ = self.tx_queue.send((resp, target.clone())).await;
            Ok(())
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Vec<u8>, ProxyTargetAddr)>> {
        Box::pin(async move {
            let mut rx = self.rx_queue.lock().await;
            rx.recv()
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "TCP DNS bridge closed"))
        })
    }
}

/// RFC 1928 Outbound SOCKS5 `UDP ASSOCIATE` Session (`CMD = 0x03`).
pub struct Socks5OutboundUdpSession {
    udp: tokio::net::UdpSocket,
    relay_sa: SocketAddr,
    _ctrl_stream: AsyncMutex<BoxedByteStream>,
}

impl Socks5OutboundUdpSession {
    pub async fn establish(
        mut stream: BoxedByteStream,
        proxy_ip: IpAddr,
        username: Option<&str>,
        password: Option<&str>,
        fwmark: Option<u32>,
    ) -> io::Result<Self> {
        let clean_u = username.map(str::trim).filter(|s| !s.is_empty());
        let use_auth = clean_u.is_some();
        if use_auth {
            stream.write_all(&[0x05, 0x01, 0x02]).await?;
        } else {
            stream.write_all(&[0x05, 0x01, 0x00]).await?;
        }
        stream.flush().await?;
        let mut mrep = [0u8; 2];
        stream.read_exact(&mut mrep).await?;
        if mrep[1] == 0x02 {
            let u = clean_u.unwrap_or("").as_bytes();
            let p = password.unwrap_or("").as_bytes();
            let mut auth = Vec::with_capacity(3 + u.len() + p.len());
            auth.push(0x01);
            auth.push(u.len().min(255) as u8);
            auth.extend_from_slice(&u[..u.len().min(255)]);
            auth.push(p.len().min(255) as u8);
            auth.extend_from_slice(&p[..p.len().min(255)]);
            stream.write_all(&auth).await?;
            stream.flush().await?;
            let mut arep = [0u8; 2];
            stream.read_exact(&mut arep).await?;
            if arep[1] != 0x00 {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SOCKS5 UDP auth failed"));
            }
        } else if use_auth || mrep[1] != 0x00 {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SOCKS5 UDP method rejected"));
        }

        // Send UDP ASSOCIATE matching upstream address family
        if proxy_ip.is_ipv6() {
            let mut req = vec![0x05, 0x03, 0x00, 0x04];
            req.resize(4 + 18, 0);
            stream.write_all(&req).await?;
        } else {
            stream.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
        }
        stream.flush().await?;

        let mut rhdr = [0u8; 4];
        stream.read_exact(&mut rhdr).await?;
        if rhdr[1] != 0x00 {
            return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "SOCKS5 UDP ASSOCIATE rejected"));
        }
        let is_nonroutable_bnd = |ip: IpAddr| -> bool {
            match ip {
                IpAddr::V4(v4) => {
                    let o = v4.octets();
                    v4.is_unspecified()
                        || v4.is_private()
                        || v4.is_loopback()
                        || v4.is_link_local()
                        || (o[0] == 100 && (o[1] & 0xc0) == 64)
                }
                IpAddr::V6(v6) => {
                    let s0 = v6.segments()[0];
                    v6.is_unspecified()
                        || v6.is_loopback()
                        || (s0 & 0xfe00) == 0xfc00
                        || (s0 & 0xffc0) == 0xfe80
                }
            }
        };
        let proxy_is_public = !is_nonroutable_bnd(proxy_ip);
        let bnd_sa = match rhdr[3] {
            0x01 => {
                let mut b = [0u8; 6];
                stream.read_exact(&mut b).await?;
                let ip = IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]));
                let port = u16::from_be_bytes([b[4], b[5]]);
                // Crucial for cloud VPC servers (e.g. AWS EC2 `192.0.2.20` returning `172.31.x.x` in `BND.ADDR`!):
                // if `proxy_ip` is public and `BND.ADDR` is private/unspecified/loopback, send UDP to `proxy_ip:port`!
                let eff_ip = if ip.is_unspecified() || (proxy_is_public && is_nonroutable_bnd(ip)) {
                    proxy_ip
                } else {
                    ip
                };
                SocketAddr::new(eff_ip, port)
            }
            0x04 => {
                let mut b = [0u8; 18];
                stream.read_exact(&mut b).await?;
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&b[..16]);
                let ip6 = IpAddr::V6(Ipv6Addr::from(oct));
                let port = u16::from_be_bytes([b[16], b[17]]);
                let eff_ip = if ip6.is_unspecified() || (proxy_is_public && is_nonroutable_bnd(ip6)) {
                    proxy_ip
                } else {
                    ip6
                };
                SocketAddr::new(eff_ip, port)
            }
            0x03 => {
                let mut l = [0u8; 1];
                stream.read_exact(&mut l).await?;
                let mut db = vec![0u8; (l[0] as usize) + 2];
                stream.read_exact(&mut db).await?;
                let port = u16::from_be_bytes([db[db.len() - 2], db[db.len() - 1]]);
                SocketAddr::new(proxy_ip, port)
            }
            _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "SOCKS5 UDP bad BND ATYP")),
        };

        let udp = crate::carriers::dial_protected_udp_for_peer(bnd_sa, fwmark)?;
        Ok(Self {
            udp,
            relay_sa: bnd_sa,
            _ctrl_stream: AsyncMutex::new(stream),
        })
    }
}

impl AsyncUdpSession for Socks5OutboundUdpSession {
    fn send_to<'a>(&'a self, payload: &'a [u8], target: &'a ProxyTargetAddr) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let mut pkt = Vec::with_capacity(32 + payload.len());
            pkt.extend_from_slice(&[0x00, 0x00, 0x00]);
            target.encode_socks_addr(&mut pkt);
            pkt.extend_from_slice(payload);
            self.udp.send_to(&pkt, self.relay_sa).await?;
            Ok(())
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Vec<u8>, ProxyTargetAddr)>> {
        Box::pin(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let (n, _) = self.udp.recv_from(&mut buf).await?;
                if n > 6 && buf[2] == 0x00 {
                    if let Some((addr, used)) = decode_socks_addr(&buf[3..n]) {
                        return Ok((buf[3 + used..n].to_vec(), addr));
                    }
                }
            }
        })
    }
}

struct TuicFragSlot {
    created: std::time::Instant,
    total: u8,
    addr: ProxyTargetAddr,
    parts: Vec<Option<Vec<u8>>>,
}

fn parse_tuic_v5_udp_packet(raw: &[u8]) -> Option<(u16, u16, u8, u8, ProxyTargetAddr, Vec<u8>)> {
    if raw.len() < 11 || raw[0] != 0x05 || raw[1] != 0x02 {
        return None;
    }
    let assoc_id = u16::from_be_bytes([raw[2], raw[3]]);
    let pkt_id = u16::from_be_bytes([raw[4], raw[5]]);
    let frag_total = raw[6];
    let frag_id = raw[7];
    if frag_total == 0 || frag_id >= frag_total {
        return None;
    }
    let size = u16::from_be_bytes([raw[8], raw[9]]) as usize;
    let atyp = raw[10];
    let (target, hdr_end) = match atyp {
        0x00 if raw.len() >= 14 => {
            let dlen = raw[11] as usize;
            if raw.len() < 14 + dlen + size {
                return None;
            }
            let dom = String::from_utf8_lossy(&raw[12..12 + dlen]).into_owned();
            let port = u16::from_be_bytes([raw[12 + dlen], raw[13 + dlen]]);
            (ProxyTargetAddr::Domain(dom, port), 14 + dlen)
        }
        0x01 if raw.len() >= 17 + size => {
            let ip = Ipv4Addr::new(raw[11], raw[12], raw[13], raw[14]);
            let port = u16::from_be_bytes([raw[15], raw[16]]);
            (ProxyTargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 17)
        }
        0x02 if raw.len() >= 29 + size => {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&raw[11..27]);
            let port = u16::from_be_bytes([raw[27], raw[28]]);
            (ProxyTargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port)), 29)
        }
        0xff if raw.len() >= 11 + size => (ProxyTargetAddr::Domain(String::new(), 0), 11),
        _ => return None,
    };
    Some((
        assoc_id,
        pkt_id,
        frag_total,
        frag_id,
        target,
        raw[hdr_end..hdr_end + size].to_vec(),
    ))
}

/// TUIC v5 QUIC `0x05 0x02` `Packet` UDP Session supporting BOTH `udp-relay-mode: native` (QUIC Datagrams
/// with MTU-aware fragmentation) AND `udp-relay-mode: quic` (QUIC Unidirectional Streams) + `Dissociate (0x05 0x03)`.
pub struct TuicV5QuicUdpSession {
    conn: quinn::Connection,
    demux: Arc<QuicConnDemux>,
    assoc_id: u16,
    quic_stream_mode: bool,
    pkt_id: AtomicU16,
    dgram_rx: AsyncMutex<tokio::sync::mpsc::Receiver<Bytes>>,
    frags: AsyncMutex<std::collections::HashMap<u16, TuicFragSlot>>,
    uni_rx: AsyncMutex<tokio::sync::mpsc::Receiver<Vec<u8>>>,
}

impl Drop for TuicV5QuicUdpSession {
    fn drop(&mut self) {
        self.demux.unsubscribe_dgram(QUIC_DEMUX_KIND_TUIC5, self.assoc_id as u32);
        self.demux.unsubscribe_uni(QUIC_DEMUX_KIND_TUIC5, self.assoc_id as u32);
        if self.conn.close_reason().is_none() {
            let conn = self.conn.clone();
            let aid = self.assoc_id;
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    if let Ok(mut uni) = conn.open_uni().await {
                        let mut dis = [0x05u8, 0x03, 0, 0];
                        dis[2..4].copy_from_slice(&aid.to_be_bytes());
                        let _ = uni.write_all(&dis).await;
                        let _ = uni.finish();
                    }
                });
            }
        }
    }
}

impl TuicV5QuicUdpSession {
    pub fn new(conn: quinn::Connection) -> Self {
        Self::new_with_mode(conn, false)
    }

    pub fn new_with_mode(conn: quinn::Connection, quic_stream_mode: bool) -> Self {
        let demux = QuicConnDemux::get_or_spawn(&conn);
        let assoc_id = loop {
            let cand: u16 = rand::thread_rng().gen::<u16>().max(1);
            if !demux.dgram_subs.lock().contains_key(&(QUIC_DEMUX_KIND_TUIC5, cand as u32)) {
                break cand;
            }
        };
        let dgram_rx = demux.subscribe_dgram(QUIC_DEMUX_KIND_TUIC5, assoc_id as u32);
        let uni_rx = if quic_stream_mode {
            demux.subscribe_uni(&conn, QUIC_DEMUX_KIND_TUIC5, assoc_id as u32)
        } else {
            let (_tx, rx) = tokio::sync::mpsc::channel(1);
            rx
        };
        Self {
            conn,
            demux,
            assoc_id,
            quic_stream_mode,
            pkt_id: AtomicU16::new(1),
            dgram_rx: AsyncMutex::new(dgram_rx),
            frags: AsyncMutex::new(std::collections::HashMap::new()),
            uni_rx: AsyncMutex::new(uni_rx),
        }
    }
}

impl AsyncUdpSession for TuicV5QuicUdpSession {
    fn send_to<'a>(&'a self, payload: &'a [u8], target: &'a ProxyTargetAddr) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let pid = self.pkt_id.fetch_add(1, Ordering::Relaxed);
            let mut addr_wire = Vec::with_capacity(32);
            crate::connector::encode_tuic_v5_addr(target, &mut addr_wire);

            if self.quic_stream_mode {
                let mut pkt = Vec::with_capacity(10 + addr_wire.len() + payload.len());
                pkt.extend_from_slice(&[0x05, 0x02]);
                pkt.extend_from_slice(&self.assoc_id.to_be_bytes());
                pkt.extend_from_slice(&pid.to_be_bytes());
                pkt.push(1);
                pkt.push(0);
                pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                pkt.extend_from_slice(&addr_wire);
                pkt.extend_from_slice(payload);

                let mut uni = self
                    .conn
                    .open_uni()
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("TUIC v5 UDP uni stream failed: {e}")))?;
                uni.write_all(&pkt)
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                let _ = uni.finish();
                return Ok(());
            }

            let max_chunk = self
                .conn
                .max_datagram_size()
                .unwrap_or(1200)
                .saturating_sub(12 + addr_wire.len())
                .max(512);
            let slices: Vec<&[u8]> = if payload.is_empty() {
                vec![&[][..]]
            } else {
                payload.chunks(max_chunk).collect()
            };
            let frag_total = slices.len().min(64) as u8;
            for (frag_id, ch) in slices.into_iter().take(frag_total as usize).enumerate() {
                let addr_part: &[u8] = if frag_id == 0 { &addr_wire } else { &[0xff] };
                let mut pkt = Vec::with_capacity(10 + addr_part.len() + ch.len());
                pkt.extend_from_slice(&[0x05, 0x02]);
                pkt.extend_from_slice(&self.assoc_id.to_be_bytes());
                pkt.extend_from_slice(&pid.to_be_bytes());
                pkt.push(frag_total);
                pkt.push(frag_id as u8);
                pkt.extend_from_slice(&(ch.len() as u16).to_be_bytes());
                pkt.extend_from_slice(addr_part);
                pkt.extend_from_slice(ch);
                self.conn
                    .send_datagram(Bytes::from(pkt))
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("TUIC v5 UDP datagram failed: {e}")))?;
            }
            Ok(())
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Vec<u8>, ProxyTargetAddr)>> {
        Box::pin(async move {
            if self.quic_stream_mode {
                let mut rx = self.uni_rx.lock().await;
                while let Some(raw) = rx.recv().await {
                    if let Some((_aid, _pid, ft, _fi, tgt, data)) = parse_tuic_v5_udp_packet(&raw) {
                        if ft == 1 {
                            return Ok((data, tgt));
                        }
                    }
                }
                return Err(io::Error::new(io::ErrorKind::ConnectionReset, "TUIC v5 UDP uni stream closed"));
            }
            let mut rx_guard = self.dgram_rx.lock().await;
            loop {
                let raw = rx_guard
                    .recv()
                    .await
                    .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionReset, "TUIC v5 QUIC connection closed"))?;
                let Some((_aid, pid, frag_total, frag_id, target, chunk)) = parse_tuic_v5_udp_packet(&raw) else {
                    continue;
                };
                if frag_total == 1 {
                    return Ok((chunk, target));
                }
                let mut map = self.frags.lock().await;
                if map.len() >= 128 {
                    map.retain(|_, s| s.created.elapsed() < std::time::Duration::from_secs(5));
                }
                let slot = map.entry(pid).or_insert_with(|| TuicFragSlot {
                    created: std::time::Instant::now(),
                    total: frag_total,
                    addr: target.clone(),
                    parts: vec![None; frag_total as usize],
                });
                if slot.total != frag_total {
                    map.remove(&pid);
                    continue;
                }
                if frag_id == 0 {
                    slot.addr = target;
                }
                slot.parts[frag_id as usize] = Some(chunk);
                if slot.parts.iter().all(|p| p.is_some()) {
                    let done = map.remove(&pid).unwrap();
                    let mut full = Vec::new();
                    for part in done.parts.into_iter().flatten() {
                        full.extend_from_slice(&part);
                    }
                    return Ok((full, done.addr));
                }
            }
        })
    }
}

fn parse_tuic_v4_udp_packet(raw: &[u8]) -> Option<(u32, ProxyTargetAddr, Vec<u8>)> {
    if raw.len() < 9 || raw[0] != 0x04 || raw[1] != 0x02 {
        return None;
    }
    let assoc_id = u32::from_be_bytes([raw[2], raw[3], raw[4], raw[5]]);
    let size = u16::from_be_bytes([raw[6], raw[7]]) as usize;
    let atyp = raw[8];
    let (target, hdr_end) = match atyp {
        0x00 if raw.len() >= 12 => {
            let dlen = raw[9] as usize;
            if raw.len() < 12 + dlen + size {
                return None;
            }
            let dom = String::from_utf8_lossy(&raw[10..10 + dlen]).into_owned();
            let port = u16::from_be_bytes([raw[10 + dlen], raw[11 + dlen]]);
            (ProxyTargetAddr::Domain(dom, port), 12 + dlen)
        }
        0x01 if raw.len() >= 15 + size => {
            let ip = Ipv4Addr::new(raw[9], raw[10], raw[11], raw[12]);
            let port = u16::from_be_bytes([raw[13], raw[14]]);
            (ProxyTargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 15)
        }
        0x02 if raw.len() >= 27 + size => {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&raw[9..25]);
            let port = u16::from_be_bytes([raw[25], raw[26]]);
            (ProxyTargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port)), 27)
        }
        _ => return None,
    };
    Some((assoc_id, target, raw[hdr_end..hdr_end + size].to_vec()))
}

/// Historical TUIC `v4` (`0x04 0x02` `Packet` with 4-byte `ASSOC_ID` + `0x04 0x03` `Dissociate`) UDP Session.
pub struct TuicV4QuicUdpSession {
    conn: quinn::Connection,
    demux: Arc<QuicConnDemux>,
    assoc_id: u32,
    quic_stream_mode: bool,
    dgram_rx: AsyncMutex<tokio::sync::mpsc::Receiver<Bytes>>,
    uni_rx: AsyncMutex<tokio::sync::mpsc::Receiver<Vec<u8>>>,
}

impl Drop for TuicV4QuicUdpSession {
    fn drop(&mut self) {
        self.demux.unsubscribe_dgram(QUIC_DEMUX_KIND_TUIC4, self.assoc_id);
        self.demux.unsubscribe_uni(QUIC_DEMUX_KIND_TUIC4, self.assoc_id);
        if self.conn.close_reason().is_none() {
            let conn = self.conn.clone();
            let aid = self.assoc_id;
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    if let Ok(mut uni) = conn.open_uni().await {
                        let mut dis = [0x04u8, 0x03, 0, 0, 0, 0];
                        dis[2..6].copy_from_slice(&aid.to_be_bytes());
                        let _ = uni.write_all(&dis).await;
                        let _ = uni.finish();
                    }
                });
            }
        }
    }
}

impl TuicV4QuicUdpSession {
    pub fn new_with_mode(conn: quinn::Connection, quic_stream_mode: bool) -> Self {
        let demux = QuicConnDemux::get_or_spawn(&conn);
        let assoc_id = loop {
            let cand: u32 = rand::thread_rng().gen::<u32>().max(1);
            if !demux.dgram_subs.lock().contains_key(&(QUIC_DEMUX_KIND_TUIC4, cand)) {
                break cand;
            }
        };
        let dgram_rx = demux.subscribe_dgram(QUIC_DEMUX_KIND_TUIC4, assoc_id);
        let uni_rx = if quic_stream_mode {
            demux.subscribe_uni(&conn, QUIC_DEMUX_KIND_TUIC4, assoc_id)
        } else {
            let (_tx, rx) = tokio::sync::mpsc::channel(1);
            rx
        };
        Self {
            conn,
            demux,
            assoc_id,
            quic_stream_mode,
            dgram_rx: AsyncMutex::new(dgram_rx),
            uni_rx: AsyncMutex::new(uni_rx),
        }
    }
}

impl AsyncUdpSession for TuicV4QuicUdpSession {
    fn send_to<'a>(&'a self, payload: &'a [u8], target: &'a ProxyTargetAddr) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let mut addr_wire = Vec::with_capacity(32);
            crate::connector::encode_tuic_v5_addr(target, &mut addr_wire);
            let mut pkt = Vec::with_capacity(8 + addr_wire.len() + payload.len());
            pkt.extend_from_slice(&[0x04, 0x02]);
            pkt.extend_from_slice(&self.assoc_id.to_be_bytes());
            pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            pkt.extend_from_slice(&addr_wire);
            pkt.extend_from_slice(payload);

            if self.quic_stream_mode {
                let mut uni = self
                    .conn
                    .open_uni()
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("TUIC v4 UDP uni stream failed: {e}")))?;
                uni.write_all(&pkt)
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                let _ = uni.finish();
                Ok(())
            } else {
                self.conn
                    .send_datagram(Bytes::from(pkt))
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("TUIC v4 UDP datagram failed: {e}")))
            }
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Vec<u8>, ProxyTargetAddr)>> {
        Box::pin(async move {
            if self.quic_stream_mode {
                let mut rx = self.uni_rx.lock().await;
                while let Some(raw) = rx.recv().await {
                    if let Some((_aid, tgt, data)) = parse_tuic_v4_udp_packet(&raw) {
                        return Ok((data, tgt));
                    }
                }
                return Err(io::Error::new(io::ErrorKind::ConnectionReset, "TUIC v4 UDP uni stream closed"));
            }
            let mut rx_guard = self.dgram_rx.lock().await;
            loop {
                let raw = rx_guard
                    .recv()
                    .await
                    .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionReset, "TUIC v4 QUIC connection closed"))?;
                if let Some((_aid, target, data)) = parse_tuic_v4_udp_packet(&raw) {
                    return Ok((data, target));
                }
            }
        })
    }
}

/// RFC 9298 MASQUE (`connect-udp`) Capsule Session over TrustTunnel HTTP/2.
pub struct MasqueH2UdpSession {
    target: ProxyTargetAddr,
    reader: AsyncMutex<(tokio::io::ReadHalf<BoxedByteStream>, Vec<u8>)>,
    writer: AsyncMutex<tokio::io::WriteHalf<BoxedByteStream>>,
}

impl MasqueH2UdpSession {
    pub async fn establish(
        tls_stream: BoxedByteStream,
        authority_host: &str,
        username: Option<&str>,
        password: Option<&str>,
        target: &ProxyTargetAddr,
    ) -> io::Result<Self> {
        let (mut client, h2_conn) = h2::client::Builder::new()
            .initial_window_size(2 * 1024 * 1024)
            .initial_connection_window_size(16 * 1024 * 1024)
            .enable_push(false)
            .handshake(tls_stream)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("MASQUE H2 handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = h2_conn.await;
        });

        let masque_path = build_masque_udp_path(target);
        let clean_host = authority_host.trim().trim_matches(['[', ']']);
        let auth_fmt = if clean_host.contains(':') {
            format!("[{clean_host}]")
        } else {
            clean_host.to_string()
        };
        let uri = format!("https://{auth_fmt}{masque_path}");
        let mut builder = http::Request::builder()
            .method(http::Method::GET)
            .uri(&uri)
            .header("capsule-protocol", "?1")
            .header("x-masque-protocol", "connect-udp");
        if let (Some(u), Some(p)) = (username, password) {
            let basic = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
            builder = builder.header("proxy-authorization", format!("Basic {basic}"));
        }
        let req = builder.body(()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let (resp_fut, send_stream) = client
            .send_request(req, false)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        let resp = resp_fut
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, e.to_string()))?;
        if !resp.status().is_success() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("MASQUE UDP rejected: {}", resp.status()),
            ));
        }
        let h2_stream: BoxedByteStream = Box::new(crate::carriers::H2DataStream::new(send_stream, resp.into_body()));
        let (rh, wh) = tokio::io::split(h2_stream);
        Ok(Self {
            target: target.clone(),
            reader: AsyncMutex::new((rh, Vec::with_capacity(8192))),
            writer: AsyncMutex::new(wh),
        })
    }
}

impl AsyncUdpSession for MasqueH2UdpSession {
    fn send_to<'a>(&'a self, payload: &'a [u8], _target: &'a ProxyTargetAddr) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let cap = encode_masque_datagram_capsule(payload);
            let mut w = self.writer.lock().await;
            w.write_all(&cap).await?;
            w.flush().await
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Vec<u8>, ProxyTargetAddr)>> {
        Box::pin(async move {
            let mut g = self.reader.lock().await;
            loop {
                if let Some((dgram, used)) = decode_masque_datagram_capsule(&g.1) {
                    g.1.drain(..used);
                    if !dgram.is_empty() {
                        return Ok((dgram, self.target.clone()));
                    }
                }
                let mut tmp = [0u8; 8192];
                let n = g.0.read(&mut tmp).await?;
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "MASQUE stream closed"));
                }
                if g.1.len().saturating_add(n) > 262_144 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "MASQUE stream buffer overflow"));
                }
                g.1.extend_from_slice(&tmp[..n]);
            }
        })
    }
}

static TT_UDP_DNS_CACHE: std::sync::OnceLock<parking_lot::Mutex<std::collections::HashMap<String, (IpAddr, std::time::Instant)>>> =
    std::sync::OnceLock::new();

/// Official `TrustTunnel` §6.2–6.4 `_udp2` Multiplexed UDP Stream Session (`CONNECT _udp2`).
/// Resolves `Domain` targets via a dedicated short-lived multiplexed `_udp2` stream on the pooled H2/H3
/// connection + `TT_UDP_DNS_CACHE`, NEVER locking `self.reader` inside `send_to()`!
pub struct TrustTunnelUdp2Session {
    src_sa: SocketAddr,
    dns_ep: Option<(SocketAddr, String, bool, bool, Option<u32>, Option<String>, Option<String>)>,
    reader: AsyncMutex<(tokio::io::ReadHalf<BoxedByteStream>, Vec<u8>)>,
    writer: AsyncMutex<tokio::io::WriteHalf<BoxedByteStream>>,
}

impl TrustTunnelUdp2Session {
    pub fn new(stream: BoxedByteStream) -> Self {
        Self::new_with_endpoint(stream, None)
    }

    pub fn new_with_endpoint(
        stream: BoxedByteStream,
        dns_ep: Option<(SocketAddr, String, bool, bool, Option<u32>, Option<String>, Option<String>)>,
    ) -> Self {
        let port: u16 = rand::thread_rng().gen_range(40000..65000);
        let (rh, wh) = tokio::io::split(stream);
        Self {
            src_sa: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)), port),
            dns_ep,
            reader: AsyncMutex::new((rh, Vec::with_capacity(8192))),
            writer: AsyncMutex::new(wh),
        }
    }

    async fn resolve_domain_nonblocking(&self, domain: &str) -> io::Result<IpAddr> {
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if key == "localhost" || key.ends_with(".t.internal") {
            return Ok(IpAddr::V4(Ipv4Addr::LOCALHOST));
        }
        let cache = TT_UDP_DNS_CACHE.get_or_init(|| parking_lot::Mutex::new(std::collections::HashMap::new()));
        if let Some(&(ip, ts)) = cache.lock().get(&key) {
            if ts.elapsed() < std::time::Duration::from_secs(300) {
                return Ok(ip);
            }
        }
        let Some((srv_sa, ref sni, prefer_quic, skip_verify, fwmark, ref user, ref pass)) = self.dns_ep else {
            return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, "TrustTunnel _udp2 missing DNS endpoint"));
        };
        let tx_id: u16 = rand::thread_rng().gen::<u16>().max(1);
        let q = crate::wireguard::build_minimal_wg_dns_a_query(tx_id, &key)?;
        let mut dns_stream = crate::trusttunnel::connect_trusttunnel_udp2_smart(
            srv_sa,
            sni,
            prefer_quic,
            skip_verify,
            fwmark,
            user.as_deref(),
            pass.as_deref(),
        )
        .await?;
        let dns_src = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)),
            rand::thread_rng().gen_range(40000..65000),
        );
        for r_ip in [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)] {
            let dns_dst = SocketAddr::new(IpAddr::V4(r_ip), 53);
            let dns_pkt = encode_trusttunnel_udp2_c2s(dns_src, dns_dst, "hajimi", &q);
            dns_stream.write_all(&dns_pkt).await?;
        }
        dns_stream.flush().await?;

        let mut rx_buf = Vec::with_capacity(2048);
        let mut tmp = [0u8; 2048];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(2000);
        let mut resolved_ip = None;
        while resolved_ip.is_none() {
            if let Some((ans, _)) = decode_trusttunnel_udp2_s2c(&mut rx_buf)? {
                if let Some(v4) = crate::wireguard::parse_first_ipv4_from_dns_reply(&ans, tx_id) {
                    resolved_ip = Some(IpAddr::V4(v4));
                    break;
                }
            }
            match tokio::time::timeout_at(deadline, dns_stream.read(&mut tmp)).await {
                Ok(Ok(n)) if n > 0 => rx_buf.extend_from_slice(&tmp[..n]),
                _ => break,
            }
        }
        let _ = dns_stream.shutdown().await;
        let ip = resolved_ip.ok_or_else(|| {
            io::Error::new(io::ErrorKind::AddrNotAvailable, "TrustTunnel _udp2 in-tunnel DNS timeout")
        })?;
        let mut g = cache.lock();
        if g.len() >= 1024 {
            g.clear();
        }
        g.insert(key, (ip, std::time::Instant::now()));
        Ok(ip)
    }
}

impl AsyncUdpSession for TrustTunnelUdp2Session {
    fn send_to<'a>(&'a self, payload: &'a [u8], target: &'a ProxyTargetAddr) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let dst_sa = match target {
                ProxyTargetAddr::Ip(sa) => *sa,
                ProxyTargetAddr::Domain(d, p) => {
                    if let Ok(ip) = d.trim().trim_matches(['[', ']']).parse::<IpAddr>() {
                        SocketAddr::new(ip, *p)
                    } else {
                        let ip = self.resolve_domain_nonblocking(d).await?;
                        SocketAddr::new(ip, *p)
                    }
                }
            };
            let pkt = encode_trusttunnel_udp2_c2s(self.src_sa, dst_sa, "hajimi", payload);
            let mut w = self.writer.lock().await;
            w.write_all(&pkt).await?;
            w.flush().await
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Vec<u8>, ProxyTargetAddr)>> {
        Box::pin(async move {
            let mut g = self.reader.lock().await;
            loop {
                if let Some((payload, src_sa)) = decode_trusttunnel_udp2_s2c(&mut g.1)? {
                    return Ok((payload, ProxyTargetAddr::Ip(src_sa)));
                }
                let mut tmp = [0u8; 8192];
                let n = g.0.read(&mut tmp).await?;
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "TrustTunnel _udp2 EOF"));
                }
                if g.1.len().saturating_add(n) > 262_144 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "TrustTunnel _udp2 buffer overflow"));
                }
                g.1.extend_from_slice(&tmp[..n]);
            }
        })
    }
}

/// Official `sing-box` `sp.v2.udp-over-tcp.arpa:0` (`UoT v2` non-connect multiplexed) Session
/// used over `AnyTLS`, `Sudoku`, `SSH`, or `SSR` stream carriers.
pub struct UotFramedSession {
    first_sent: AtomicBool,
    reader: AsyncMutex<(tokio::io::ReadHalf<BoxedByteStream>, Vec<u8>)>,
    writer: AsyncMutex<tokio::io::WriteHalf<BoxedByteStream>>,
}

impl UotFramedSession {
    pub fn new(stream: BoxedByteStream) -> Self {
        let (rh, wh) = tokio::io::split(stream);
        Self {
            first_sent: AtomicBool::new(false),
            reader: AsyncMutex::new((rh, Vec::with_capacity(8192))),
            writer: AsyncMutex::new(wh),
        }
    }
}

impl AsyncUdpSession for UotFramedSession {
    fn send_to<'a>(&'a self, payload: &'a [u8], target: &'a ProxyTargetAddr) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let is_first = !self.first_sent.swap(true, Ordering::SeqCst);
            let pkt = encode_uot_v2_datagram(target, payload, is_first);
            let mut w = self.writer.lock().await;
            w.write_all(&pkt).await?;
            w.flush().await
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Vec<u8>, ProxyTargetAddr)>> {
        Box::pin(async move {
            let mut g = self.reader.lock().await;
            loop {
                if let Some((data, addr)) = decode_uot_v2_datagram(&mut g.1)? {
                    return Ok((data, addr));
                }
                let mut tmp = [0u8; 8192];
                let n = g.0.read(&mut tmp).await?;
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "UoT v2 stream EOF"));
                }
                if g.1.len().saturating_add(n) > 262_144 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "UoT v2 stream buffer overflow"));
                }
                g.1.extend_from_slice(&tmp[..n]);
            }
        })
    }
}

// ============================================================================
// 3. Master Outbound UDP Dispatcher on `OutboundConnector`
// ============================================================================

/// Returns `true` when `node`'s outer Layer-4 transport to the proxy server is **TCP**
/// (`VMess`, `VLESS`, `Trojan` non-mKCP, `AnyTLS`, `Sudoku`, `Snell`, `Mieru-TCP`, `HTTP`, `SSH`),
/// where tunneling inner HTTP/3 QUIC (`UDP :443`) triggers nested QUIC-over-TCP head-of-line
/// blocking, dual congestion-control oscillation, and per-flow UoT handshake overhead.
/// Fast-rejecting `UDP :443` (`ErrorKind::Unsupported`) lets browsers/OS immediately use their
/// parallel native HTTP/2 TCP connection (`0ms` fallback) while keeping `:53` DNS, STUN/WebRTC,
/// NTP, and gaming UDP ports 100% active — and preserving native HTTP/3 QUIC on all outer-UDP
/// protocols (`Hysteria2`, `Hysteria`, `TUIC`, `QVeil`, `WireGuard`, `Mieru-UDP`, `SS/SS2022/SSR`, `SOCKS5 UDP`).
/// Users can opt out per-node via `udp-quic=true` or `allow-quic=true`.
pub fn node_fast_degrades_udp_quic_443(node: &OutboundNodeSpec) -> bool {
    if node.flag("udp-quic", false) || node.flag("allow-quic", false) {
        return false;
    }
    let net_low = node
        .opt("network")
        .or_else(|| node.opt("transport"))
        .unwrap_or("tcp")
        .trim()
        .to_ascii_lowercase();
    let is_mkcp = matches!(net_low.as_str(), "kcp" | "mkcp");

    match node.kind {
        OutboundProtocolKind::VmessAead
        | OutboundProtocolKind::VlessRealityVision
        | OutboundProtocolKind::Trojan => !is_mkcp,
        OutboundProtocolKind::AnyTls
        | OutboundProtocolKind::Sudoku
        | OutboundProtocolKind::SnellV5 => true,
        OutboundProtocolKind::Mieru => !net_low.eq_ignore_ascii_case("udp"),
        _ => false,
    }
}

impl OutboundConnector {
    pub async fn open_udp_session(
        &self,
        node: &OutboundNodeSpec,
        server_ip: IpAddr,
        initial_target: &ProxyTargetAddr,
    ) -> io::Result<Arc<dyn AsyncUdpSession>> {
        if initial_target.port() == 443 && node_fast_degrades_udp_quic_443(node) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "HTTP/3 QUIC (:443) fast-degraded to multiplexed HTTP/2 TCP over stream carrier",
            ));
        }
        let server_sa = SocketAddr::new(server_ip, node.port);
        let sni_host = node.sni.as_deref().unwrap_or(&node.server);

        match node.kind {
            OutboundProtocolKind::Direct => Ok(Arc::new(DirectUdpSession::bind_protected(self.fwmark)?)),
            OutboundProtocolKind::Reject => Err(io::Error::new(io::ErrorKind::PermissionDenied, "UDP blocked by REJECT")),
            OutboundProtocolKind::ShadowsocksAead
            | OutboundProtocolKind::Shadowsocks2022
            | OutboundProtocolKind::ShadowsocksR => {
                let is_2022 = node.kind == OutboundProtocolKind::Shadowsocks2022
                    || node
                        .cipher
                        .as_deref()
                        .map(|c| c.starts_with("2022-blake3"))
                        .unwrap_or(false);
                let cipher = node.cipher.as_deref().unwrap_or(if is_2022 {
                    "2022-blake3-aes-256-gcm"
                } else if node.kind == OutboundProtocolKind::ShadowsocksR {
                    "aes-128-cfb"
                } else {
                    "aes-256-gcm"
                });
                let sess = ShadowsocksUdpSession::connect(
                    server_sa,
                    self.fwmark,
                    cipher,
                    node.credential.as_deref().unwrap_or(""),
                    is_2022,
                )
                .await?;
                Ok(Arc::new(sess))
            }
            OutboundProtocolKind::Trojan => {
                let base = self.dial_stream_carrier(node, server_sa, sni_host).await?;
                let sess = TrojanUdpSession::establish(
                    base,
                    OutboundConnector::new(self.fwmark),
                    node.clone(),
                    server_ip,
                    node.credential.as_deref().unwrap_or(""),
                    initial_target,
                )
                .await?;
                Ok(Arc::new(sess))
            }
            OutboundProtocolKind::VlessRealityVision => {
                let is_vision = node
                    .opt("flow")
                    .map(|f| f.to_ascii_lowercase().starts_with("xtls-rprx-vision"))
                    .unwrap_or(false);
                let (base, splice_ctrl) = self
                    .dial_stream_carrier_ext(node, server_sa, sni_host, is_vision)
                    .await?;
                let uuid_str = node.uuid.as_deref().or(node.credential.as_deref()).unwrap_or("");
                if is_vision {
                    let vless_mux = crate::connector::establish_vless_cmd_stream_with_splice(
                        base,
                        uuid_str,
                        0x03,
                        true,
                        splice_ctrl,
                        initial_target,
                    )
                    .await?;
                    Ok(Arc::new(XudpStreamSession::new(vless_mux)))
                } else {
                    let vless_udp = crate::connector::establish_vless_cmd_stream_with_splice(
                        base,
                        uuid_str,
                        0x02,
                        false,
                        None,
                        initial_target,
                    )
                    .await?;
                    Ok(Arc::new(VlessNativeUdpSession::new(vless_udp, initial_target.clone())))
                }
            }
            OutboundProtocolKind::VmessAead => {
                let base = self.dial_stream_carrier(node, server_sa, sni_host).await?;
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
                let vmess_udp = crate::connector::establish_vmess_udp_channel(
                    base,
                    uuid_str,
                    cipher,
                    alter_id,
                    explicit_aead,
                    node.flag("chunk-masking", false),
                    initial_target,
                )
                .await?;
                Ok(Arc::new(VmessNativeUdpSession::new(vmess_udp, initial_target.clone())))
            }
            OutboundProtocolKind::QVeil => {
                crate::qveil::open_qveil_udp_session(node, server_ip, self.fwmark).await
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
                let conn = crate::connector::dial_authenticated_hysteria2_quic(
                    server_sa,
                    sni_host,
                    node.credential.as_deref().unwrap_or(""),
                    down_bps,
                    salamander_psk,
                    use_gecko,
                    node.skip_cert_verify,
                    self.fwmark,
                )
                .await?;
                Ok(Arc::new(Hysteria2QuicUdpSession::new(conn)))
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
                let conn = crate::connector::dial_authenticated_hysteria_v1_quic_ext(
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
                )
                .await?;
                let sess = HysteriaV1QuicUdpSession::establish(conn, initial_target).await?;
                Ok(Arc::new(sess))
            }
            OutboundProtocolKind::TuicV5 => {
                let alpn_str = node.opt("alpn").unwrap_or("h3");
                let quic_mode = node
                    .opt("udp-relay-mode")
                    .map(|m| m.eq_ignore_ascii_case("quic"))
                    .unwrap_or(false);
                let uuid_trim = node.uuid.as_deref().unwrap_or("").trim();
                let explicit_v4 = node
                    .opt("version")
                    .map(|v| v.trim() == "4" || v.trim().eq_ignore_ascii_case("v4"))
                    .unwrap_or(false);
                let is_v4 = explicit_v4 || (uuid_trim.is_empty() && node.opt("token").is_some());
                if is_v4 {
                    let token = node.opt("token").or(node.credential.as_deref()).unwrap_or("");
                    let conn = crate::connector::dial_authenticated_tuic_v4_quic(
                        server_sa,
                        sni_host,
                        alpn_str,
                        token,
                        node.skip_cert_verify,
                        self.fwmark,
                    )
                    .await?;
                    Ok(Arc::new(TuicV4QuicUdpSession::new_with_mode(conn, quic_mode)))
                } else {
                    let conn = crate::connector::dial_authenticated_tuic_v5_quic(
                        server_sa,
                        sni_host,
                        alpn_str,
                        uuid_trim,
                        node.credential.as_deref().unwrap_or(""),
                        node.skip_cert_verify,
                        self.fwmark,
                    )
                    .await?;
                    Ok(Arc::new(TuicV5QuicUdpSession::new_with_mode(conn, quic_mode)))
                }
            }
            OutboundProtocolKind::SnellV5 => {
                if !node.flag("udp-relay", true) {
                    return Err(io::Error::new(io::ErrorKind::Unsupported, "Snell UDP disabled in config"));
                }
                let psk = node.opt("psk").or(node.credential.as_deref()).unwrap_or("");
                let user_key = node.opt("userkey").or_else(|| node.opt("user-key"));
                let version_omitted = node.flag("snell-version-omitted", false);
                let ver: u8 = node
                    .opt("version")
                    .and_then(|s| s.trim().trim_start_matches(['v', 'V']).parse().ok())
                    .unwrap_or(if version_omitted { 1 } else { 4 });
                let v6_mode = node.opt("mode");
                let obfs_mode = node.opt("obfs");
                let obfs_host = node.opt("obfs-host").or_else(|| node.opt("obfs-param")).or(node.sni.as_deref());
                let obfs_uri = node.opt("obfs-uri");
                let udp_port: u16 = node
                    .opt("udp-port")
                    .and_then(|s| s.trim().parse().ok())
                    .filter(|&p| p > 0)
                    .unwrap_or(node.port);
                let udp_sa = SocketAddr::new(server_sa.ip(), udp_port);
                let fwmark = self.fwmark;
                let sess = crate::snell::dial_snell_smart_udp_ext(
                    udp_sa,
                    psk,
                    user_key,
                    ver,
                    version_omitted,
                    v6_mode,
                    obfs_mode,
                    obfs_host,
                    obfs_uri,
                    udp_port,
                    move || async move {
                        let tcp = dial_protected_tcp(udp_sa, fwmark).await?;
                        Ok(Box::new(tcp) as BoxedByteStream)
                    },
                )
                .await?;
                Ok(Arc::new(sess))
            }
            OutboundProtocolKind::Mieru => {
                let transport = node.opt("transport").unwrap_or("TCP");
                let ver: u8 = node
                    .opt("version")
                    .and_then(|s| s.trim().trim_start_matches(['v', 'V']).parse().ok())
                    .unwrap_or(3);
                if transport.eq_ignore_ascii_case("udp") {
                    let mtu: usize = node.opt("mtu").and_then(|s| s.parse().ok()).unwrap_or(1400);
                    let sess = crate::mieru::MieruUdpAssociateSession::establish_over_udp_versioned(
                        server_sa,
                        node.username.as_deref().unwrap_or("default"),
                        node.credential.as_deref().unwrap_or(""),
                        ver,
                        mtu,
                        self.fwmark,
                        initial_target,
                    )
                    .await?;
                    Ok(Arc::new(sess))
                } else {
                    let tcp = dial_protected_tcp(server_sa, self.fwmark).await?;
                    let sess = crate::mieru::MieruUdpAssociateSession::establish_over_tcp_versioned(
                        Box::new(tcp),
                        node.username.as_deref().unwrap_or("default"),
                        node.credential.as_deref().unwrap_or(""),
                        ver,
                        initial_target,
                    )
                    .await?;
                    Ok(Arc::new(sess))
                }
            }
            OutboundProtocolKind::WireGuard => {
                let priv_k = node.opt("private-key").or(node.credential.as_deref()).unwrap_or("");
                let pub_k = node.opt("peer-public-key").or_else(|| node.opt("public-key")).unwrap_or("");
                let psk = node.opt("pre-shared-key").or_else(|| node.opt("preshared-key"));
                let self_ip: Ipv4Addr = node
                    .opt("ip")
                    .or_else(|| node.opt("self-ip"))
                    .and_then(|s| s.split('/').next())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or_else(|| Ipv4Addr::new(10, 66, 66, 2));
                let self_ip6: Option<Ipv6Addr> = node
                    .opt("ipv6")
                    .or_else(|| node.opt("self-ip-v6"))
                    .and_then(|s| s.split('/').next())
                    .and_then(|s| s.parse().ok());
                let mtu: usize = node.opt("mtu").and_then(|s| s.parse().ok()).unwrap_or(1420);
                let reserved = crate::wireguard::parse_wg_reserved_opt(node.opt("reserved"));
                let custom_dns = crate::wireguard::parse_wg_dns_servers_opt(
                    node.opt("dns-server").or_else(|| node.opt("dns")),
                );
                let fb_eps = crate::wireguard::parse_wg_fallback_endpoints_opt(node.opt("fallback-endpoints"));
                let sess = crate::wireguard::WireGuardUdpSession::establish_with_fallbacks(
                    server_sa,
                    &fb_eps,
                    priv_k,
                    pub_k,
                    psk,
                    reserved,
                    self_ip,
                    self_ip6,
                    mtu,
                    self.fwmark,
                )
                .await?
                .with_custom_dns(custom_dns);
                Ok(Arc::new(sess))
            }
            OutboundProtocolKind::Socks5Out => {
                // 1) `SOCKS5-TLS` cannot send raw plaintext RFC 1928 UDP frames.
                // 2) Cleartext `!node.tls` SOCKS5 across GFW exposes raw target headers in RFC 1928 UDP and
                //    triggers 48-dial-per-10s QUIC `:443` `UDP ASSOCIATE` storms + dynamic port blackholing unless
                //    the user explicitly opts into `raw-udp=true` (e.g. LAN/trusted local SOCKS5).
                // 3) Endpoints cached in `SOCKS5_UDP_UNSUPPORTED` (60s circuit breaker) also fast-degrade immediately.
                let allow_raw_udp_associate = !node.tls
                    && node.flag("udp-relay", true)
                    && node.flag("raw-udp", false)
                    && !is_socks5_udp_unsupported(server_sa);
                if !allow_raw_udp_associate {
                    return Ok(Arc::new(TcpDnsBridgeUdpSession::new(
                        node.clone(),
                        server_ip,
                        self.fwmark,
                    )));
                }
                let mut raw_node = node.clone();
                raw_node.extra.insert("morph".to_string(), "off".to_string());
                let assoc_fut = async {
                    let base = self.dial_stream_carrier(&raw_node, server_sa, sni_host).await?;
                    Socks5OutboundUdpSession::establish(
                        base,
                        server_ip,
                        node.username.as_deref(),
                        node.credential.as_deref(),
                        self.fwmark,
                    )
                    .await
                };
                match tokio::time::timeout(std::time::Duration::from_millis(3200), assoc_fut).await {
                    Ok(Ok(sess)) => Ok(Arc::new(sess)),
                    _ => {
                        mark_socks5_udp_unsupported(server_sa);
                        Ok(Arc::new(TcpDnsBridgeUdpSession::new(
                            node.clone(),
                            server_ip,
                            self.fwmark,
                        )))
                    }
                }
            }
            OutboundProtocolKind::TrustTunnelMasque => {
                if node.opt("mode").map(|m| m.eq_ignore_ascii_case("masque")).unwrap_or(false) {
                    let tcp = dial_protected_tcp(server_sa, self.fwmark).await?;
                    let tls = crate::carriers::build_tls_connector(node.skip_cert_verify, vec![b"h2".to_vec()]);
                    let sn = crate::carriers::parse_tls_server_name(sni_host)?;
                    let tls_s = tls.connect(sn, tcp).await?;
                    let sess = MasqueH2UdpSession::establish(
                        Box::new(tls_s),
                        sni_host,
                        node.username.as_deref(),
                        node.credential.as_deref(),
                        initial_target,
                    )
                    .await?;
                    Ok(Arc::new(sess))
                } else {
                    let prefer_quic = node.flag("quic", false)
                        || node
                            .opt("alpn")
                            .map(|a| a.to_ascii_lowercase().contains("h3"))
                            .unwrap_or(false);
                    match crate::trusttunnel::connect_trusttunnel_udp2_smart(
                        server_sa,
                        sni_host,
                        prefer_quic,
                        node.skip_cert_verify,
                        self.fwmark,
                        node.username.as_deref(),
                        node.credential.as_deref(),
                    )
                    .await
                    {
                        Ok(stream) => {
                            let dns_ep = Some((
                                server_sa,
                                sni_host.to_string(),
                                prefer_quic,
                                node.skip_cert_verify,
                                self.fwmark,
                                node.username.clone(),
                                node.credential.clone(),
                            ));
                            Ok(Arc::new(TrustTunnelUdp2Session::new_with_endpoint(stream, dns_ep)))
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::Unsupported
                                    | io::ErrorKind::UnexpectedEof
                                    | io::ErrorKind::ConnectionRefused
                                    | io::ErrorKind::InvalidData
                            ) =>
                        {
                            // HTTP/1.1 or Mihomo TrustTunnel endpoints without `_udp2` support:
                            // bridge UDP port-53 DNS over TCP and fast-reject QUIC `:443` cleanly (`ErrorKind::Unsupported`)
                            // so browsers immediately use pooled HTTP/2 TCP without `[ERROR]` spam!
                            crate::trusttunnel::mark_trusttunnel_udp2_unsupported(server_sa, node.skip_cert_verify);
                            Ok(Arc::new(TcpDnsBridgeUdpSession::new(
                                node.clone(),
                                server_ip,
                                self.fwmark,
                            )))
                        }
                        Err(e) => Err(e),
                    }
                }
            }
            OutboundProtocolKind::Sudoku => {
                let mut sudoku_node = node.clone();
                sudoku_node.extra.insert("morph".to_string(), "off".to_string());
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
                let http_mask_mode =
                    crate::sudoku::SudokuHttpMaskMode::parse(disable_mask, node.opt("http-mask-mode"));
                let mask_path_root = node.opt("http-mask-path-root").or_else(|| node.opt("path-root"));
                let proto_version = crate::sudoku::SudokuProtoVersion::parse_opt(node.opt("version"))
                    .unwrap_or(crate::sudoku::SudokuProtoVersion::KipV3ToV5);

                let send_hint = crate::sudoku::sudoku_prefers_table_hint(
                    node.opt("table-type"),
                    node.opt("custom-table"),
                );
                let opts = crate::sudoku::SudokuDialOptions {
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
                let sess = crate::sudoku::dial_sudoku_smart_uot(server_sa, &opts, move || {
                    let cn = carrier_node.clone();
                    let sni_c = sni_owned.clone();
                    async move {
                        OutboundConnector::new(fwmark)
                            .dial_stream_carrier(&cn, server_sa, &sni_c)
                            .await
                    }
                })
                .await?;
                Ok(Arc::new(sess))
            }
            OutboundProtocolKind::HttpOut | OutboundProtocolKind::SshV2 => {
                // HTTP/HTTPS CONNECT & SSH `direct-tcpip` are pure TCP proxies: bridge DNS (`:53`) over RFC 1035
                // 2-byte-length TCP through the proxy tunnel, and fast-reject QUIC (`:443`) so browsers use HTTP/2!
                Ok(Arc::new(TcpDnsBridgeUdpSession::new(
                    node.clone(),
                    server_ip,
                    self.fwmark,
                )))
            }
            _ => {
                // Official sing-box UoT v2 (`sp.v2.udp-over-tcp.arpa:0`) over AnyTLS / SSR
                let uot_target = ProxyTargetAddr::Domain(ANYTLS_UOT_V2_MAGIC_DOMAIN.to_string(), 0);
                let stream = self.connect_node(node, server_ip, &uot_target).await?;
                Ok(Arc::new(UotFramedSession::new(stream)))
            }
        }
    }

    /// Opens an outbound `AsyncUdpSession` for stream-carried UDP protocols (`VLESS`, `VMess`, `Trojan`,
    /// `AnyTLS`, `QVeil`, `Mieru-TCP`, `Sudoku`) over an already-established `pre_tcp` upstream relay tunnel.
    pub async fn open_udp_session_over_stream(
        &self,
        pre_tcp: BoxedByteStream,
        node: &OutboundNodeSpec,
        initial_target: &ProxyTargetAddr,
    ) -> io::Result<Arc<dyn AsyncUdpSession>> {
        if initial_target.port() == 443 && node_fast_degrades_udp_quic_443(node) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "HTTP/3 QUIC (:443) fast-degraded to multiplexed HTTP/2 TCP over chained stream carrier",
            ));
        }
        let sni_host = node.sni.as_deref().unwrap_or(&node.server);
        let dummy_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let dummy_sa = SocketAddr::new(dummy_ip, node.port);

        match node.kind {
            OutboundProtocolKind::Trojan => {
                let (base, _) = self
                    .upgrade_existing_tcp_carrier(pre_tcp, node, sni_host, false)
                    .await?;
                let sess = TrojanUdpSession::establish(
                    base,
                    OutboundConnector::new(self.fwmark),
                    node.clone(),
                    dummy_ip,
                    node.credential.as_deref().unwrap_or(""),
                    initial_target,
                )
                .await?;
                Ok(Arc::new(sess))
            }
            OutboundProtocolKind::VlessRealityVision => {
                let is_vision = node
                    .opt("flow")
                    .map(|f| f.to_ascii_lowercase().starts_with("xtls-rprx-vision"))
                    .unwrap_or(false);
                let (base, splice_ctrl) = self
                    .upgrade_existing_tcp_carrier(pre_tcp, node, sni_host, is_vision)
                    .await?;
                let uuid_str = node.uuid.as_deref().or(node.credential.as_deref()).unwrap_or("");
                if is_vision {
                    let vless_mux = crate::connector::establish_vless_cmd_stream_with_splice(
                        base,
                        uuid_str,
                        0x03,
                        true,
                        splice_ctrl,
                        initial_target,
                    )
                    .await?;
                    Ok(Arc::new(XudpStreamSession::new(vless_mux)))
                } else {
                    let vless_udp = crate::connector::establish_vless_cmd_stream_with_splice(
                        base,
                        uuid_str,
                        0x02,
                        false,
                        None,
                        initial_target,
                    )
                    .await?;
                    Ok(Arc::new(VlessNativeUdpSession::new(vless_udp, initial_target.clone())))
                }
            }
            OutboundProtocolKind::VmessAead => {
                let (base, _) = self
                    .upgrade_existing_tcp_carrier(pre_tcp, node, sni_host, false)
                    .await?;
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
                let vmess_udp = crate::connector::establish_vmess_udp_channel(
                    base,
                    uuid_str,
                    cipher,
                    alter_id,
                    explicit_aead,
                    node.flag("chunk-masking", false),
                    initial_target,
                )
                .await?;
                Ok(Arc::new(VmessNativeUdpSession::new(vmess_udp, initial_target.clone())))
            }
            OutboundProtocolKind::QVeil => {
                let sess = crate::qveil::establish_qveil_session_over_stream(pre_tcp, node).await?;
                sess.open_udp_flow()
            }
            OutboundProtocolKind::Mieru => {
                let ver: u8 = node
                    .opt("version")
                    .and_then(|s| s.trim().trim_start_matches(['v', 'V']).parse().ok())
                    .unwrap_or(3);
                let sess = crate::mieru::MieruUdpAssociateSession::establish_over_tcp_versioned(
                    pre_tcp,
                    node.username.as_deref().unwrap_or("default"),
                    node.credential.as_deref().unwrap_or(""),
                    ver,
                    initial_target,
                )
                .await?;
                Ok(Arc::new(sess))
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
                let http_mask_mode =
                    crate::sudoku::SudokuHttpMaskMode::parse(disable_mask, node.opt("http-mask-mode"));
                let mask_path_root = node.opt("http-mask-path-root").or_else(|| node.opt("path-root"));
                let proto_version = crate::sudoku::SudokuProtoVersion::parse_opt(node.opt("version"))
                    .unwrap_or(crate::sudoku::SudokuProtoVersion::KipV3ToV5);
                let send_hint = crate::sudoku::sudoku_prefers_table_hint(
                    node.opt("table-type"),
                    node.opt("custom-table"),
                );
                let opts = crate::sudoku::SudokuDialOptions {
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
                let sess = crate::sudoku::dial_sudoku_smart_uot(dummy_sa, &opts, move || {
                    let taken = slot.lock().take();
                    async move {
                        taken.ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                "chained Sudoku UoT carrier stream exhausted",
                            )
                        })
                    }
                })
                .await?;
                Ok(Arc::new(sess))
            }
            OutboundProtocolKind::AnyTls => {
                let uot_target = ProxyTargetAddr::Domain(ANYTLS_UOT_V2_MAGIC_DOMAIN.to_string(), 0);
                let stream = self
                    .connect_node_over_stream(pre_tcp, node, &uot_target, &[])
                    .await?;
                Ok(Arc::new(UotFramedSession::new(stream)))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("chained stream UDP unsupported for {:?}", node.kind),
            )),
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_xudp_codec_roundtrip_matches_swift_spec() {
        let gid = generate_xudp_global_id();
        let t1 = ProxyTargetAddr::Domain("dns.google".to_string(), 53);
        let f1 = encode_xudp_frame(&t1, b"QUERY_1", true, &gid).unwrap();
        let f2 = encode_xudp_frame(&t1, b"QUERY_2", false, &gid).unwrap();

        let mut rx = Vec::new();
        rx.extend_from_slice(&f1);
        rx.extend_from_slice(&f2);

        let (p1, d1) = decode_xudp_frame(&mut rx).unwrap().unwrap();
        assert_eq!(p1, b"QUERY_1");
        assert_eq!(d1, t1);

        let (p2, d2) = decode_xudp_frame(&mut rx).unwrap().unwrap();
        assert_eq!(p2, b"QUERY_2");
        assert_eq!(d2, t1);
        assert!(rx.is_empty());
    }

    #[tokio::test]
    async fn test_ss2022_udp_datagram_seal_and_open_roundtrip() {
        let server_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_sa = server_udp.local_addr().unwrap();
        let secret = base64::engine::general_purpose::STANDARD.encode([0x42u8; 32]);

        let sess = ShadowsocksUdpSession::connect(
            server_sa,
            None,
            "2022-blake3-aes-256-gcm",
            &secret,
            true,
        )
        .await
        .unwrap();

        let target = ProxyTargetAddr::Domain("quic.hajimi.dev".to_string(), 443);
        sess.send_to(b"QUIC_CHLO", &target).await.unwrap();

        let mut wire = [0u8; 2048];
        let (n, cli_sa) = server_udp.recv_from(&mut wire).await.unwrap();

        // Verify server can decrypt the client SIP022 UDP packet and send a valid Type=0x01 reply!
        let master_key = [0x42u8; 32];
        let mut hdr_blk = aes::Block::clone_from_slice(&wire[..16]);
        aes::Aes256::new_from_slice(&master_key).unwrap().decrypt_block(&mut hdr_blk);
        let cli_sid = u64::from_be_bytes(hdr_blk[0..8].try_into().unwrap());
        let mut sub_mat = master_key.to_vec();
        sub_mat.extend_from_slice(&hdr_blk[0..8]);
        let cli_subkey = blake3::derive_key("shadowsocks 2022 session subkey", &sub_mat);
        let mut body = wire[16..n].to_vec();
        Aes256Gcm::new_from_slice(&cli_subkey)
            .unwrap()
            .decrypt_in_place(AesNonce::from_slice(&hdr_blk[4..16]), b"", &mut body)
            .unwrap();
        assert_eq!(body[0], 0x00);
        let (parsed_dst, used) = decode_socks_addr(&body[11..]).unwrap();
        assert_eq!(parsed_dst, target);
        assert_eq!(&body[11 + used..], b"QUIC_CHLO");

        // Build SIP022 Type=0x01 server UDP response
        let srv_sid: u64 = 0x9988776655443322;
        let mut srv_hdr = [0u8; 16];
        srv_hdr[0..8].copy_from_slice(&srv_sid.to_be_bytes());
        srv_hdr[8..16].copy_from_slice(&1u64.to_be_bytes());
        let mut srv_mat = master_key.to_vec();
        srv_mat.extend_from_slice(&srv_hdr[0..8]);
        let srv_subkey = blake3::derive_key("shadowsocks 2022 session subkey", &srv_mat);

        let mut resp_body = Vec::new();
        resp_body.push(0x01); // server packet
        let now_s = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        resp_body.extend_from_slice(&now_s.to_be_bytes());
        resp_body.extend_from_slice(&cli_sid.to_be_bytes());
        resp_body.extend_from_slice(&0u16.to_be_bytes());
        target.encode_socks_addr(&mut resp_body);
        resp_body.extend_from_slice(b"QUIC_SHLO");
        Aes256Gcm::new_from_slice(&srv_subkey)
            .unwrap()
            .encrypt_in_place(AesNonce::from_slice(&srv_hdr[4..16]), b"", &mut resp_body)
            .unwrap();

        let mut enc_srv_hdr = aes::Block::clone_from_slice(&srv_hdr);
        aes::Aes256::new_from_slice(&master_key).unwrap().encrypt_block(&mut enc_srv_hdr);
        let mut resp_wire = enc_srv_hdr.to_vec();
        resp_wire.extend_from_slice(&resp_body);
        server_udp.send_to(&resp_wire, cli_sa).await.unwrap();

        let (rx_payload, rx_src) = sess.recv_from().await.unwrap();
        assert_eq!(rx_src, target);
        assert_eq!(rx_payload, b"QUIC_SHLO");

        // Replaying the exact same server UDP packet_id must be rejected by the per-session replay window!
        let replay_err = sess.decode_datagram(&resp_wire).unwrap_err();
        assert_eq!(replay_err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn test_node_fast_degrades_udp_quic_443_on_multiplexed_stream_carriers() {
        let mut vmess_grpc = OutboundNodeSpec {
            name: "VMess-gRPC-TLS".to_string(),
            kind: OutboundProtocolKind::VmessAead,
            server: "198.51.100.10".to_string(),
            port: 443,
            cipher: Some("auto".to_string()),
            username: None,
            credential: None,
            uuid: Some("00000000-0000-4000-8000-000000000001".to_string()),
            tls: true,
            sni: Some("cdn.example.com".to_string()),
            skip_cert_verify: false,
            ws_path: None,
            pqc: crate::pqc_tls::PqcPolicy::Auto,
            quic_version: crate::quic_mux::QuicVersionPolicy::Auto,
            quic_bit_greasing: true,
            dplpmtud_dontfrag: true,
            h2_ext_priority: true,
            extra: std::collections::BTreeMap::new(),
        };
        vmess_grpc.extra.insert("network".to_string(), "grpc".to_string());
        vmess_grpc
            .extra
            .insert("grpc-service-name".to_string(), "GunService".to_string());
        assert!(node_fast_degrades_udp_quic_443(&vmess_grpc));

        let connector = OutboundConnector::new(None);
        let err_443 = match connector
            .open_udp_session(
                &vmess_grpc,
                "198.51.100.10".parse().unwrap(),
                &ProxyTargetAddr::Domain("rr1---sn-test.googlevideo.com".to_string(), 443),
            )
            .await
        {
            Ok(_) => panic!("expected ErrorKind::Unsupported on UDP :443 over VMess-gRPC-TLS"),
            Err(e) => e,
        };
        assert_eq!(err_443.kind(), io::ErrorKind::Unsupported);

        // Explicit `udp-quic=true` opt-in disables fast-degrade.
        let mut opt_in = vmess_grpc.clone();
        opt_in.extra.insert("udp-quic".to_string(), "true".to_string());
        assert!(!node_fast_degrades_udp_quic_443(&opt_in));

        // Physical-TCP protocols (`VLESS-TCP`, `AnyTLS`, `Sudoku`, `Snell`, `Mieru-TCP`) fast-degrade UDP :443,
        // whereas outer-UDP protocols (`Hysteria2`, `WireGuard`, `Mieru-UDP`, `Shadowsocks2022`) preserve native QUIC :443!
        let mut vless_tcp = vmess_grpc.clone();
        vless_tcp.kind = OutboundProtocolKind::VlessRealityVision;
        vless_tcp.extra.insert("network".to_string(), "tcp".to_string());
        vless_tcp.extra.remove("grpc-service-name");
        assert!(node_fast_degrades_udp_quic_443(&vless_tcp));

        for tcp_kind in [
            OutboundProtocolKind::AnyTls,
            OutboundProtocolKind::Sudoku,
            OutboundProtocolKind::SnellV5,
        ] {
            let mut n = vless_tcp.clone();
            n.kind = tcp_kind;
            assert!(node_fast_degrades_udp_quic_443(&n));
        }

        let mut mieru_tcp = vless_tcp.clone();
        mieru_tcp.kind = OutboundProtocolKind::Mieru;
        mieru_tcp.extra.remove("network");
        mieru_tcp.extra.insert("transport".to_string(), "TCP".to_string());
        assert!(node_fast_degrades_udp_quic_443(&mieru_tcp));

        let mut mieru_udp = mieru_tcp.clone();
        mieru_udp.extra.insert("transport".to_string(), "UDP".to_string());
        assert!(!node_fast_degrades_udp_quic_443(&mieru_udp));

        for udp_kind in [
            OutboundProtocolKind::Hysteria2,
            OutboundProtocolKind::TuicV5,
            OutboundProtocolKind::WireGuard,
            OutboundProtocolKind::Shadowsocks2022,
            OutboundProtocolKind::Socks5Out,
        ] {
            let mut n = vless_tcp.clone();
            n.kind = udp_kind;
            assert!(!node_fast_degrades_udp_quic_443(&n));
        }
    }
}
