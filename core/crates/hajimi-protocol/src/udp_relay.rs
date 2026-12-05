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
    encode_masque_datagram_capsule, encode_trusttunnel_udp2_c2s, establish_trusttunnel_udp2_stream,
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

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait AsyncUdpSession: Send + Sync {
    fn send_to<'a>(&'a self, payload: &'a [u8], target: &'a ProxyTargetAddr) -> BoxFuture<'a, io::Result<()>>;
    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Vec<u8>, ProxyTargetAddr)>>;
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

/// Dual-stack direct protected UDP sockets (`SO_MARK = 0x1a71`) supporting both IPv4 and IPv6 targets.
pub struct DirectUdpSession {
    sock_v4: UdpSocket,
    sock_v6: Option<UdpSocket>,
}

impl DirectUdpSession {
    pub fn bind_protected(fwmark: Option<u32>) -> io::Result<Self> {
        let sock_v4 = dial_protected_udp(false, fwmark)?;
        let sock_v6 = dial_protected_udp(true, fwmark).ok();
        Ok(Self { sock_v4, sock_v6 })
    }
}

impl AsyncUdpSession for DirectUdpSession {
    fn send_to<'a>(&'a self, payload: &'a [u8], target: &'a ProxyTargetAddr) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let dst: SocketAddr = match target {
                ProxyTargetAddr::Ip(sa) => *sa,
                ProxyTargetAddr::Domain(d, p) => {
                    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((d.as_str(), *p)).await?.collect();
                    addrs
                        .iter()
                        .copied()
                        .find(|sa| sa.is_ipv4() || self.sock_v6.is_some())
                        .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "UDP DNS lookup empty"))?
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

/// Shadowsocks Classic AEAD & SIP022 (`2022-blake3-*`) Outbound UDP Session.
pub struct ShadowsocksUdpSession {
    sock: UdpSocket,
    cipher: String,
    master_key: Vec<u8>,
    is_2022: bool,
    client_session_id: u64,
    pkt_id: AtomicU64,
}

impl ShadowsocksUdpSession {
    pub async fn connect(
        server_sa: SocketAddr,
        fwmark: Option<u32>,
        cipher: &str,
        secret: &str,
        is_2022: bool,
    ) -> io::Result<Self> {
        let sock = dial_protected_udp(server_sa.is_ipv6(), fwmark)?;
        sock.connect(server_sa).await?;
        let norm = cipher.trim().to_ascii_lowercase();
        let key_len = if norm.contains("128") { 16 } else { 32 };
        let master_key = ss_derive_master_key(secret, key_len, is_2022)?;
        Ok(Self {
            sock,
            cipher: norm,
            master_key,
            is_2022,
            client_session_id: rand::thread_rng().gen(),
            pkt_id: AtomicU64::new(0),
        })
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
                XChaCha20Poly1305::new_from_slice(&self.master_key)
                    .unwrap()
                    .encrypt_in_place(XNonce::from_slice(&nonce), b"", &mut plain)
                    .map_err(|_| io::Error::new(io::ErrorKind::Other, "SS2022 XChaCha UDP seal failed"))?;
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
                if self.master_key.len() == 16 {
                    aes::Aes128::new_from_slice(&self.master_key).unwrap().encrypt_block(&mut enc_hdr);
                } else {
                    aes::Aes256::new_from_slice(&self.master_key[..32]).unwrap().encrypt_block(&mut enc_hdr);
                }

                let mut out = Vec::with_capacity(16 + body.len());
                out.extend_from_slice(&enc_hdr);
                out.extend_from_slice(&body);
                return Ok(out);
            }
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
                XChaCha20Poly1305::new_from_slice(&self.master_key)
                    .unwrap()
                    .decrypt_in_place(XNonce::from_slice(&wire[..24]), b"", &mut body)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS2022 XChaCha UDP open failed"))?;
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
                if self.master_key.len() == 16 {
                    aes::Aes128::new_from_slice(&self.master_key).unwrap().decrypt_block(&mut hdr_blk);
                } else {
                    aes::Aes256::new_from_slice(&self.master_key[..32]).unwrap().decrypt_block(&mut hdr_blk);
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
                g.1.extend_from_slice(&tmp[..n]);
            }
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
                guard.1.extend_from_slice(&tmp[..n]);
            }
        })
    }
}

/// Trojan UDP-over-TLS Session (`CMD = 0x03`).
pub struct TrojanUdpSession {
    reader: AsyncMutex<(tokio::io::ReadHalf<BoxedByteStream>, Vec<u8>)>,
    writer: AsyncMutex<tokio::io::WriteHalf<BoxedByteStream>>,
}

impl TrojanUdpSession {
    pub async fn establish(mut base: BoxedByteStream, password: &str, init_target: &ProxyTargetAddr) -> io::Result<Self> {
        let hash_hex = hex::encode(Sha224::digest(password.as_bytes()));
        let mut hdr = Vec::with_capacity(96);
        hdr.extend_from_slice(hash_hex.as_bytes());
        hdr.extend_from_slice(b"\r\n");
        hdr.push(0x03); // CMD = UDP ASSOCIATE
        init_target.encode_socks_addr(&mut hdr);
        hdr.extend_from_slice(b"\r\n");
        base.write_all(&hdr).await?;
        base.flush().await?;
        let (rh, wh) = tokio::io::split(base);
        Ok(Self {
            reader: AsyncMutex::new((rh, Vec::with_capacity(8192))),
            writer: AsyncMutex::new(wh),
        })
    }
}

impl AsyncUdpSession for TrojanUdpSession {
    fn send_to<'a>(&'a self, payload: &'a [u8], target: &'a ProxyTargetAddr) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let mut pkt = Vec::with_capacity(32 + payload.len());
            target.encode_socks_addr(&mut pkt);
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
                g.1.extend_from_slice(&tmp[..n]);
            }
        })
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
/// including automatic fragmentation (`<= 1120B` per QUIC datagram) and bounded fragment reassembly.
pub struct Hysteria2QuicUdpSession {
    conn: quinn::Connection,
    session_id: u32,
    pkt_id: AtomicU16,
    frags: AsyncMutex<std::collections::HashMap<u16, Hy2FragSlot>>,
}

impl Hysteria2QuicUdpSession {
    pub fn new(conn: quinn::Connection) -> Self {
        Self {
            conn,
            session_id: rand::thread_rng().gen::<u32>().max(1),
            pkt_id: AtomicU16::new(1),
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
            loop {
                let raw = self
                    .conn
                    .read_datagram()
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::ConnectionReset, e.to_string()))?;
                if raw.len() < 10 {
                    continue;
                }
                let sid = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
                if sid != self.session_id {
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
    session_id: u32,
    msg_id: AtomicU16,
    _hold_stream: AsyncMutex<(quinn::SendStream, quinn::RecvStream)>,
}

impl HysteriaV1QuicUdpSession {
    pub async fn establish(conn: quinn::Connection, initial_target: &ProxyTargetAddr) -> io::Result<Self> {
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
        Ok(Self {
            conn,
            session_id,
            msg_id: AtomicU16::new(1),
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
            loop {
                let raw = self
                    .conn
                    .read_datagram()
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::ConnectionReset, e.to_string()))?;
                if raw.len() < 14 {
                    continue;
                }
                let sid = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
                if sid != self.session_id {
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
        let use_auth = username.is_some() && password.is_some();
        if use_auth {
            stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
        } else {
            stream.write_all(&[0x05, 0x01, 0x00]).await?;
        }
        let mut mrep = [0u8; 2];
        stream.read_exact(&mut mrep).await?;
        if mrep[1] == 0x02 {
            let u = username.unwrap_or("").as_bytes();
            let p = password.unwrap_or("").as_bytes();
            let mut auth = Vec::with_capacity(3 + u.len() + p.len());
            auth.push(0x01);
            auth.push(u.len().min(255) as u8);
            auth.extend_from_slice(&u[..u.len().min(255)]);
            auth.push(p.len().min(255) as u8);
            auth.extend_from_slice(&p[..p.len().min(255)]);
            stream.write_all(&auth).await?;
            let mut arep = [0u8; 2];
            stream.read_exact(&mut arep).await?;
            if arep[1] != 0x00 {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SOCKS5 UDP auth failed"));
            }
        } else if mrep[1] != 0x00 {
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
        let bnd_sa = match rhdr[3] {
            0x01 => {
                let mut b = [0u8; 6];
                stream.read_exact(&mut b).await?;
                let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
                let port = u16::from_be_bytes([b[4], b[5]]);
                let eff_ip = if ip.is_unspecified() { proxy_ip } else { IpAddr::V4(ip) };
                SocketAddr::new(eff_ip, port)
            }
            0x04 => {
                let mut b = [0u8; 18];
                stream.read_exact(&mut b).await?;
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&b[..16]);
                let ip6 = Ipv6Addr::from(oct);
                let port = u16::from_be_bytes([b[16], b[17]]);
                let eff_ip = if ip6.is_unspecified() { proxy_ip } else { IpAddr::V6(ip6) };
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

        let udp = crate::carriers::dial_protected_udp(bnd_sa.is_ipv6(), fwmark)?;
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
    assoc_id: u16,
    quic_stream_mode: bool,
    pkt_id: AtomicU16,
    frags: AsyncMutex<std::collections::HashMap<u16, TuicFragSlot>>,
    uni_rx: AsyncMutex<tokio::sync::mpsc::Receiver<(Vec<u8>, ProxyTargetAddr)>>,
}

impl Drop for TuicV5QuicUdpSession {
    fn drop(&mut self) {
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
        let assoc_id = rand::thread_rng().gen::<u16>().max(1);
        let (tx, rx) = tokio::sync::mpsc::channel(256);
        if quic_stream_mode {
            let c_bg = conn.clone();
            tokio::spawn(async move {
                while let Ok(mut uni) = c_bg.accept_uni().await {
                    let tx_c = tx.clone();
                    tokio::spawn(async move {
                        if let Ok(raw) = uni.read_to_end(65535 + 64).await {
                            if let Some((aid, _pid, ft, _fi, tgt, data)) = parse_tuic_v5_udp_packet(&raw) {
                                if aid == assoc_id && ft == 1 {
                                    let _ = tx_c.send((data, tgt)).await;
                                }
                            }
                        }
                    });
                }
            });
        }
        Self {
            conn,
            assoc_id,
            quic_stream_mode,
            pkt_id: AtomicU16::new(1),
            frags: AsyncMutex::new(std::collections::HashMap::new()),
            uni_rx: AsyncMutex::new(rx),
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
                return rx
                    .recv()
                    .await
                    .ok_or_else(|| io::Error::new(io::ErrorKind::ConnectionReset, "TUIC v5 UDP uni stream closed"));
            }
            loop {
                let raw = self
                    .conn
                    .read_datagram()
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::ConnectionReset, e.to_string()))?;
                let Some((aid, pid, frag_total, frag_id, target, chunk)) = parse_tuic_v5_udp_packet(&raw) else {
                    continue;
                };
                if aid != self.assoc_id {
                    continue;
                }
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
                g.1.extend_from_slice(&tmp[..n]);
            }
        })
    }
}

/// Official `TrustTunnel` §6.2–6.4 `_udp2` Multiplexed UDP Stream Session (`CONNECT _udp2`).
pub struct TrustTunnelUdp2Session {
    src_sa: SocketAddr,
    reader: AsyncMutex<(tokio::io::ReadHalf<BoxedByteStream>, Vec<u8>)>,
    writer: AsyncMutex<tokio::io::WriteHalf<BoxedByteStream>>,
}

impl TrustTunnelUdp2Session {
    pub fn new(stream: BoxedByteStream) -> Self {
        let port: u16 = rand::thread_rng().gen_range(40000..65000);
        let (rh, wh) = tokio::io::split(stream);
        Self {
            src_sa: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 2)), port),
            reader: AsyncMutex::new((rh, Vec::with_capacity(8192))),
            writer: AsyncMutex::new(wh),
        }
    }
}

impl AsyncUdpSession for TrustTunnelUdp2Session {
    fn send_to<'a>(&'a self, payload: &'a [u8], target: &'a ProxyTargetAddr) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let dst_sa = match target {
                ProxyTargetAddr::Ip(sa) => *sa,
                ProxyTargetAddr::Domain(d, p) => tokio::net::lookup_host((d.as_str(), *p))
                    .await?
                    .next()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "TrustTunnel UDP DNS empty"))?,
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
                g.1.extend_from_slice(&tmp[..n]);
            }
        })
    }
}

// ============================================================================
// 3. Master Outbound UDP Dispatcher on `OutboundConnector`
// ============================================================================
impl OutboundConnector {
    pub async fn open_udp_session(
        &self,
        node: &OutboundNodeSpec,
        server_ip: IpAddr,
        initial_target: &ProxyTargetAddr,
    ) -> io::Result<Arc<dyn AsyncUdpSession>> {
        let server_sa = SocketAddr::new(server_ip, node.port);
        let sni_host = node.sni.as_deref().unwrap_or(&node.server);

        match node.kind {
            OutboundProtocolKind::Direct => Ok(Arc::new(DirectUdpSession::bind_protected(self.fwmark)?)),
            OutboundProtocolKind::Reject => Err(io::Error::new(io::ErrorKind::PermissionDenied, "UDP blocked by REJECT")),
            OutboundProtocolKind::ShadowsocksAead | OutboundProtocolKind::Shadowsocks2022 => {
                let is_2022 = node.kind == OutboundProtocolKind::Shadowsocks2022;
                let cipher = node.cipher.as_deref().unwrap_or(if is_2022 {
                    "2022-blake3-aes-256-gcm"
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
                let sess = TrojanUdpSession::establish(base, node.credential.as_deref().unwrap_or(""), initial_target).await?;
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
                let mux_target = ProxyTargetAddr::Domain("v1.mux.cool".to_string(), 9527);
                let vmess_mux = crate::connector::establish_vmess_aead_stream(
                    base,
                    uuid_str,
                    cipher,
                    node.flag("chunk-masking", false),
                    &mux_target,
                )
                .await?;
                Ok(Arc::new(XudpStreamSession::new(vmess_mux)))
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
                )
                .await?;
                Ok(Arc::new(Hysteria2QuicUdpSession::new(conn)))
            }
            OutboundProtocolKind::Hysteria => {
                let alpn_str = node.opt("alpn").unwrap_or("hysteria");
                let up_mbps: u64 = node.opt("up").and_then(|s| s.split_whitespace().next()?.parse().ok()).unwrap_or(100);
                let down_mbps: u64 = node.opt("down").and_then(|s| s.split_whitespace().next()?.parse().ok()).unwrap_or(100);
                let conn = crate::connector::dial_authenticated_hysteria_v1_quic(
                    server_sa,
                    sni_host,
                    alpn_str,
                    up_mbps.saturating_mul(125_000).max(1_250_000),
                    down_mbps.saturating_mul(125_000).max(1_250_000),
                    node.credential.as_deref().unwrap_or(""),
                    node.skip_cert_verify,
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
                let conn = crate::connector::dial_authenticated_tuic_v5_quic(
                    server_sa,
                    sni_host,
                    alpn_str,
                    node.uuid.as_deref().unwrap_or(""),
                    node.credential.as_deref().unwrap_or(""),
                    node.skip_cert_verify,
                )
                .await?;
                Ok(Arc::new(TuicV5QuicUdpSession::new_with_mode(conn, quic_mode)))
            }
            OutboundProtocolKind::SnellV5 => {
                let tcp = dial_protected_tcp(server_sa, self.fwmark).await?;
                let psk = node.opt("psk").or(node.credential.as_deref()).unwrap_or("");
                let sess = crate::snell::SnellUdpSession::establish(Box::new(tcp), psk).await?;
                Ok(Arc::new(sess))
            }
            OutboundProtocolKind::Mieru => {
                let transport = node.opt("transport").unwrap_or("TCP");
                if transport.eq_ignore_ascii_case("udp") {
                    let mtu: usize = node.opt("mtu").and_then(|s| s.parse().ok()).unwrap_or(1400);
                    let sess = crate::mieru::MieruUdpAssociateSession::establish_over_udp(
                        server_sa,
                        node.username.as_deref().unwrap_or("default"),
                        node.credential.as_deref().unwrap_or(""),
                        mtu,
                        self.fwmark,
                        initial_target,
                    )
                    .await?;
                    Ok(Arc::new(sess))
                } else {
                    let tcp = dial_protected_tcp(server_sa, self.fwmark).await?;
                    let sess = crate::mieru::MieruUdpAssociateSession::establish_over_tcp(
                        Box::new(tcp),
                        node.username.as_deref().unwrap_or("default"),
                        node.credential.as_deref().unwrap_or(""),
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
                let sess = crate::wireguard::WireGuardUdpSession::establish(
                    server_sa,
                    priv_k,
                    pub_k,
                    psk,
                    self_ip,
                    self_ip6,
                    mtu,
                    self.fwmark,
                )
                .await?;
                Ok(Arc::new(sess))
            }
            OutboundProtocolKind::Socks5Out => {
                let base = self.dial_stream_carrier(node, server_sa, sni_host).await?;
                let sess = Socks5OutboundUdpSession::establish(
                    base,
                    server_ip,
                    node.username.as_deref(),
                    node.credential.as_deref(),
                    self.fwmark,
                )
                .await?;
                Ok(Arc::new(sess))
            }
            OutboundProtocolKind::TrustTunnelMasque => {
                let tcp = dial_protected_tcp(server_sa, self.fwmark).await?;
                let tls = crate::carriers::build_tls_connector(node.skip_cert_verify, vec![b"h2".to_vec()]);
                let sn = crate::carriers::parse_tls_server_name(sni_host)?;
                let tls_s = tls.connect(sn, tcp).await?;
                if node.opt("mode").map(|m| m.eq_ignore_ascii_case("masque")).unwrap_or(false) {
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
                    let stream = establish_trusttunnel_udp2_stream(
                        Box::new(tls_s),
                        node.username.as_deref(),
                        node.credential.as_deref(),
                    )
                    .await?;
                    Ok(Arc::new(TrustTunnelUdp2Session::new(stream)))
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
                let aead = node
                    .opt("aead-method")
                    .or(node.cipher.as_deref())
                    .unwrap_or("chacha20-poly1305");
                let pad_min: u8 = node.opt("padding-min").and_then(|s| s.parse().ok()).unwrap_or(2);
                let pad_max: u8 = node.opt("padding-max").and_then(|s| s.parse().ok()).unwrap_or(7);
                let pure_down = node.flag("enable-pure-downlink", true);
                let disable_mask = node.flag("disable-http-mask", false) || !node.flag("http-mask", true);
                let mask_host = node.opt("http-mask-host").unwrap_or(sni_host);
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
                };
                let sess = crate::sudoku::establish_sudoku_uot_session(base, &opts).await?;
                Ok(Arc::new(sess))
            }
            _ => {
                // Official sing-box UoT v2 (`sp.v2.udp-over-tcp.arpa:0`) over AnyTLS / SSH / SSR
                let uot_target = ProxyTargetAddr::Domain(ANYTLS_UOT_V2_MAGIC_DOMAIN.to_string(), 0);
                let stream = self.connect_node(node, server_ip, &uot_target).await?;
                Ok(Arc::new(UotFramedSession::new(stream)))
            }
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
    }
}
