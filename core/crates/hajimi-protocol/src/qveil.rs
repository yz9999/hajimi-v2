//! Pure-Rust Wire-Compatible Client Implementation of `yz9999/QVeil` (`qveil://`).
//!
//! 1:1 protocol & cryptographic implementation matching `github.com/yz9999/QVeil`:
//! - **Post-Quantum Hybrid Handshake (`0x11EC` `X25519MLKEM768`)**:
//!   - 1216-byte client key share (`1184B` NIST FIPS-203 `ML-KEM-768` encapsulation key || `32B` ephemeral `X25519`)
//!   - 1120-byte server key share (`1088B` `ML-KEM-768` ciphertext || `32B` server ephemeral `X25519`)
//!   - Certless Reality-H3 32-byte `SessionIDToken` (`AES-256-GCM` over `[unix_ms_be(8B) || short_id(8B)]`
//!     with `HKDF-SHA256(ss_auth, client_random, "qveil/reality-h3/auth-v1")`, `SHA256("qveil/auth-iv/" || client_random || cli_eph_pk)[..12]`,
//!     and `AAD = SHA256(client_key_share_1216)`)
//!   - Strict 1-RTT forward-secret master key (`HKDF-SHA256(ss_pq || ss_ecdhe || ss_auth, transcript, "qveil/1rtt-pq-hybrid-master")`)
//!   - Directional `AES-256-GCM` + RFC 9001 §5.4.3 `AES-128-ECB` Header Protection (`salt = "qveil-v1-salt"`)
//! - **Same-Port Dual-Stack Outer Carrier (`mode = auto | udp | tcp`)**:
//!   - **UDP HTTP/3 QUIC v1 Camouflage**: Chrome-grade GREASE + Fisher-Yates extension shuffling, 2-packet `Initial` flight (`split=950`, `min=1200B`),
//!     `0xE3` Long-Header `Handshake` mimic packet + HTTP/3 post-handshake mimic frames, Short-Header `0x43` 1-RTT packets,
//!     and seamless `FTNewConnID (0x04)` / `FTRetireConnID (0x05)` **Port + Unlinkable DCID Hopping** across safe UDP port ranges (`1024..65535`).
//!   - **Outer TCP TLS 1.3 Automatic Fallback**: When `mode = "tcp"` or UDP handshake times out (`1600ms` under `mode = "auto"`),
//!     automatically dials protected TCP on `server:port`, completes TLS 1.3 record handshake (`0x16` + `CCS 0x14` + decoy `0x17`),
//!     and frames Short-Header 1-RTT packets inside TLS 1.3 `ApplicationData (0x17)` records.
//! - **Multiplexed Reliable Streams & RFC 9298 UDP Datagrams + 0-RTT XOR FEC**:
//!   - `FTConnectTCP (0x10)`, `FTStreamData (0x11)`, `FTStreamAck (0x12)` SACK + RTO retransmission, `FTStreamRst (0x13)`,
//!     `FTUDPDatagram (0x30)` with automatic `1120B` fragmentation/reassembly, and `EnvFECMember (0x01)` + `FTFECParity (0x31)` recovery.

use crate::carriers::{dial_protected_tcp, dial_protected_udp, BoxedByteStream};
use crate::connector::ProxyTargetAddr;
use crate::quic_mux::OutboundNodeSpec;
use crate::udp_relay::{AsyncUdpSession, BoxFuture};
use aes::cipher::{BlockEncrypt, KeyInit as AesBlockKeyInit};
use aes_gcm::aead::AeadInPlace;
use aes_gcm::KeyInit as AeadKeyInit;
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce as AesNonce};
use base64::Engine;
use fips203::ml_kem_768;
use fips203::traits::{Decaps, KeyGen, SerDes};
use hkdf::Hkdf;
use parking_lot::Mutex as SyncMutex;
use rand::seq::SliceRandom;
use rand::Rng;
use sha2::{Digest, Sha256};
use sha3::Sha3_256;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Notify};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroize;

pub const QVEIL_QUIC_V1: u32 = 0x0000_0001;
pub const TLS_GROUP_X25519_MLKEM768: u16 = 0x11EC;
pub const CLIENT_KEY_SHARE_LEN: usize = 1184 + 32;
pub const SERVER_KEY_SHARE_LEN: usize = 1088 + 32;
pub const CID_LEN: usize = 8;
pub const MAX_UDP_SLICE: usize = 1120;

const ENV_PLAIN: u8 = 0x00;
const ENV_FEC_MEMBER: u8 = 0x01;

const FT_PADDING: u8 = 0x00;
const FT_PING: u8 = 0x01;
const FT_PONG: u8 = 0x02;
const FT_NEW_CONN_ID: u8 = 0x04;
const FT_RETIRE_CONN_ID: u8 = 0x05;
const FT_CONNECT_TCP: u8 = 0x10;
const FT_STREAM_DATA: u8 = 0x11;
const FT_STREAM_ACK: u8 = 0x12;
const FT_STREAM_RST: u8 = 0x13;
const FT_UDP_DATAGRAM: u8 = 0x30;
const FT_FEC_PARITY: u8 = 0x31;
const FT_CONN_CLOSE: u8 = 0xFE;

const STREAM_FLAG_FIN: u8 = 0x01;
#[allow(dead_code)]
const STREAM_FLAG_SYN_OK: u8 = 0x02;

const TLS_RECORD_CCS: u8 = 0x14;
const TLS_RECORD_HANDSHAKE: u8 = 0x16;
const TLS_RECORD_APP_DATA: u8 = 0x17;

const TLS_GREASE_TABLE: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
    0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
];

const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];

const BLOCKED_HOP_PORTS: &[u16] = &[
    80, 81, 443, 1080, 1088, 1194, 1433, 1521, 1701, 1723, 1883, 2049, 2052, 2053, 2082, 2083,
    2086, 2087, 2095, 2096, 2375, 2376, 3000, 3128, 3306, 3389, 4500, 5000, 5060, 5432, 5672,
    5900, 6379, 6443, 7000, 7890, 7891, 8000, 8008, 8080, 8081, 8088, 8181, 8443, 8880, 8888,
    9000, 9090, 9091, 9100, 9200, 9443, 10000, 11211, 27017, 51820,
];

fn is_blocked_hop_port(port: u16) -> bool {
    port < 1024 || BLOCKED_HOP_PORTS.contains(&port)
}

#[derive(Debug, Clone)]
pub struct PortHopPool {
    ranges: Vec<(u16, u16)>,
    total: u64,
}

impl PortHopPool {
    pub fn parse(spec: &str, base_port: u16) -> Option<Self> {
        let s = spec.trim();
        if s.is_empty() || s.eq_ignore_ascii_case("off") || s.eq_ignore_ascii_case("none") {
            return None;
        }
        let mut ranges = Vec::new();
        let mut total = 0u64;
        for part in s.split(',') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if let Some((lo_s, hi_s)) = p.split_once('-') {
                let Ok(lo) = lo_s.trim().parse::<u16>() else { continue };
                let Ok(hi) = hi_s.trim().parse::<u16>() else { continue };
                if lo >= 1024 && lo <= hi {
                    ranges.push((lo, hi));
                    total += (hi - lo) as u64 + 1;
                }
            } else if let Ok(single) = p.parse::<u16>() {
                if !is_blocked_hop_port(single) {
                    ranges.push((single, single));
                    total += 1;
                }
            }
        }
        if ranges.is_empty() {
            return None;
        }
        let mut pool = Self { ranges, total };
        pool.add_single_port(base_port);
        Some(pool)
    }

    pub fn add_single_port(&mut self, port: u16) {
        if port == 0 || is_blocked_hop_port(port) {
            return;
        }
        for &(lo, hi) in &self.ranges {
            if port >= lo && port <= hi {
                return;
            }
        }
        self.ranges.push((port, port));
        self.total += 1;
    }

    pub fn pick_random(&self, exclude: u16) -> u16 {
        if self.total == 0 {
            return exclude;
        }
        let mut rng = rand::thread_rng();
        for _ in 0..48 {
            let mut idx = rng.gen::<u64>() % self.total;
            let mut cand = exclude;
            for &(lo, hi) in &self.ranges {
                let span = (hi - lo) as u64 + 1;
                if idx < span {
                    cand = lo + idx as u16;
                    break;
                }
                idx -= span;
            }
            if !is_blocked_hop_port(cand) && (cand != exclude || self.total == 1) {
                return cand;
            }
        }
        for &(lo, hi) in &self.ranges {
            for c in lo..=hi {
                if !is_blocked_hop_port(c) && c != exclude {
                    return c;
                }
            }
        }
        exclude
    }
}

pub fn parse_hop_interval_ms(spec: Option<&str>) -> (u64, u64) {
    let Some(s) = spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return (15_000, 40_000);
    };
    if let Some((lo_s, hi_s)) = s.split_once('-') {
        if let (Ok(lo), Ok(hi)) = (lo_s.trim().parse::<u64>(), hi_s.trim().parse::<u64>()) {
            if lo >= 1 && hi >= lo && hi <= 3600 {
                return (lo * 1000, hi * 1000);
            }
        }
    } else if let Ok(sec) = s.parse::<u64>() {
        if (1..=3600).contains(&sec) {
            return (sec * 1000, sec * 1000);
        }
    }
    (15_000, 40_000)
}

pub fn decode_qveil_key32(raw: &str) -> io::Result<[u8; 32]> {
    let trimmed = raw.trim().trim_end_matches('=');
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(raw.trim()))
        .or_else(|_| hex::decode(trimmed))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid QVeil 32-byte public_key"))?;
    if bytes.len() != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("QVeil public_key must be 32 bytes, got {}", bytes.len()),
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn decode_qveil_short_id(raw: &str) -> io::Result<[u8; 8]> {
    let s = raw.trim();
    let bytes = hex::decode(s).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "QVeil short_id (sid) must be 16 hex characters (8 bytes)",
        )
    })?;
    if bytes.len() != 8 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "QVeil short_id (sid) must be exactly 8 bytes (16 hex chars)",
        ));
    }
    let mut out = [0u8; 8];
    out.copy_from_slice(&bytes);
    Ok(out)
}

// ============================================================================
// 1. Cryptographic Engine (`TrafficCipherSuite` + `X25519MLKEM768` Handshake)
// ============================================================================

#[derive(Clone)]
pub struct TrafficCipherSuite {
    aead: Arc<Aes256Gcm>,
    hp: Arc<aes::Aes128>,
    iv: [u8; 12],
}

impl TrafficCipherSuite {
    pub fn derive(secret: &[u8], label_prefix: &str) -> io::Result<Self> {
        let hk = Hkdf::<Sha256>::new(Some(b"qveil-v1-salt"), secret);
        let mut aead_key = [0u8; 32];
        let mut iv = [0u8; 12];
        let mut hp_key = [0u8; 16];
        hk.expand(format!("{label_prefix}/key").as_bytes(), &mut aead_key)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "HKDF key expand"))?;
        hk.expand(format!("{label_prefix}/iv").as_bytes(), &mut iv)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "HKDF iv expand"))?;
        hk.expand(format!("{label_prefix}/hp").as_bytes(), &mut hp_key)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "HKDF hp expand"))?;
        let aead = <Aes256Gcm as AeadKeyInit>::new_from_slice(&aead_key)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "AES-256-GCM key"));
        aead_key.zeroize();
        let aead = aead?;
        let hp = aes::Aes128::new_from_slice(&hp_key)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "AES-128 HP"));
        hp_key.zeroize();
        let hp = hp?;
        Ok(Self {
            aead: Arc::new(aead),
            hp: Arc::new(hp),
            iv,
        })
    }

    #[inline]
    fn make_nonce(&self, pkt_num: u64) -> [u8; 12] {
        let mut n = self.iv;
        let pn = pkt_num.to_be_bytes();
        for i in 0..8 {
            n[4 + i] ^= pn[i];
        }
        n
    }

    #[inline]
    pub fn seal_payload(&self, pkt_num: u64, aad: &[u8], plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let nonce = self.make_nonce(pkt_num);
        let mut buf = Vec::with_capacity(plaintext.len() + 16);
        buf.extend_from_slice(plaintext);
        self.aead
            .encrypt_in_place(AesNonce::from_slice(&nonce), aad, &mut buf)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "AES-256-GCM seal"))?;
        Ok(buf)
    }

    #[inline]
    pub fn open_payload(&self, pkt_num: u64, aad: &[u8], ciphertext: &[u8]) -> io::Result<Vec<u8>> {
        let nonce = self.make_nonce(pkt_num);
        let mut buf = ciphertext.to_vec();
        self.aead
            .decrypt_in_place(AesNonce::from_slice(&nonce), aad, &mut buf)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "QVeil AEAD tag mismatch"))?;
        Ok(buf)
    }

    #[inline]
    pub fn header_mask(&self, sample16: &[u8]) -> io::Result<[u8; 5]> {
        if sample16.len() < 16 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "HP sample < 16B"));
        }
        let mut blk = aes::Block::clone_from_slice(&sample16[..16]);
        self.hp.encrypt_block(&mut blk);
        let mut out = [0u8; 5];
        out.copy_from_slice(&blk[..5]);
        Ok(out)
    }
}

pub struct ClientHandshakeState {
    pub client_random: [u8; 32],
    pub session_id_token: [u8; 32],
    pub key_share_0x11ec: [u8; CLIENT_KEY_SHARE_LEN],
    mlkem_dk: ml_kem_768::DecapsKey,
    x25519_eph_sk: X25519Secret,
    ss_auth: [u8; 32],
    pub zero_rtt_c2s: TrafficCipherSuite,
}

impl Drop for ClientHandshakeState {
    fn drop(&mut self) {
        self.ss_auth.zeroize();
    }
}

impl ClientHandshakeState {
    pub fn initiate(server_pub_key: [u8; 32], short_id: [u8; 8], now_ms: u64) -> io::Result<Self> {
        let (ek_pq, dk_pq) = ml_kem_768::KG::try_keygen()
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "ML-KEM-768 keygen failed"))?;
        let ek_bytes = ek_pq.into_bytes();

        let x_sk = X25519Secret::random_from_rng(rand::thread_rng());
        let x_pk = X25519Public::from(&x_sk);
        let srv_pk = X25519Public::from(server_pub_key);
        let ss_auth = *x_sk.diffie_hellman(&srv_pk).as_bytes();

        let mut client_random = [0u8; 32];
        rand::thread_rng().fill(&mut client_random);

        let mut key_share = [0u8; CLIENT_KEY_SHARE_LEN];
        key_share[..1184].copy_from_slice(&ek_bytes);
        key_share[1184..].copy_from_slice(x_pk.as_bytes());

        // Derive authKey = HKDF-SHA256(ikm=ss_auth, salt=client_random, info="qveil/reality-h3/auth-v1")
        let hk_auth = Hkdf::<Sha256>::new(Some(&client_random), &ss_auth);
        let mut auth_key = [0u8; 32];
        hk_auth
            .expand(b"qveil/reality-h3/auth-v1", &mut auth_key)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "QVeil auth HKDF"))?;

        let mut iv_h = Sha256::new();
        iv_h.update(b"qveil/auth-iv/");
        iv_h.update(&client_random);
        iv_h.update(x_pk.as_bytes());
        let iv_full = iv_h.finalize();
        let auth_nonce = &iv_full[..12];

        let aad_hash = Sha256::digest(&key_share);
        let mut plain = Vec::with_capacity(32);
        plain.extend_from_slice(&now_ms.to_be_bytes());
        plain.extend_from_slice(&short_id);

        let auth_res = <Aes256Gcm as AeadKeyInit>::new_from_slice(&auth_key)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "auth AES-256-GCM"))
            .and_then(|c| {
                c.encrypt_in_place(AesNonce::from_slice(auth_nonce), &aad_hash, &mut plain)
                    .map_err(|_| io::Error::new(io::ErrorKind::Other, "auth seal"))
            });
        auth_key.zeroize();
        auth_res?;

        let mut session_id_token = [0u8; 32];
        session_id_token.copy_from_slice(&plain[..32]);

        let ek_digest = Sha3_256::digest(&ek_bytes);
        let mut early_ikm = Vec::with_capacity(64);
        early_ikm.extend_from_slice(&ss_auth);
        early_ikm.extend_from_slice(&ek_digest);
        let hk_early = Hkdf::<Sha256>::new(Some(&client_random), &early_ikm);
        early_ikm.zeroize();
        let mut early_secret = [0u8; 32];
        let early_exp = hk_early
            .expand(b"qveil/0rtt-master", &mut early_secret)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "0rtt HKDF"));
        if let Err(e) = early_exp {
            early_secret.zeroize();
            return Err(e);
        }
        let zero_rtt_c2s_res = TrafficCipherSuite::derive(&early_secret, "c2s-0rtt");
        early_secret.zeroize();
        let zero_rtt_c2s = zero_rtt_c2s_res?;

        Ok(Self {
            client_random,
            session_id_token,
            key_share_0x11ec: key_share,
            mlkem_dk: dk_pq,
            x25519_eph_sk: x_sk,
            ss_auth,
            zero_rtt_c2s,
        })
    }

    pub fn finalize(
        &self,
        server_random: [u8; 32],
        server_key_share: &[u8],
    ) -> io::Result<(TrafficCipherSuite, TrafficCipherSuite)> {
        if server_key_share.len() != SERVER_KEY_SHARE_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid QVeil RFC 10024 server key_share length",
            ));
        }
        let mut ct_arr = [0u8; 1088];
        ct_arr.copy_from_slice(&server_key_share[..1088]);
        let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad ML-KEM-768 ciphertext"))?;
        let mut ss_pq = self
            .mlkem_dk
            .try_decaps(&ct)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ML-KEM-768 decaps failed"))?
            .into_bytes();

        let mut srv_x_arr = [0u8; 32];
        srv_x_arr.copy_from_slice(&server_key_share[1088..1120]);
        let ss_ecdhe = self
            .x25519_eph_sk
            .diffie_hellman(&X25519Public::from(srv_x_arr));

        let mut th = Sha256::new();
        th.update(&self.client_random);
        th.update(&self.session_id_token);
        th.update(&self.key_share_0x11ec);
        th.update(&server_random);
        th.update(server_key_share);
        let transcript = th.finalize();

        let mut ikm = Vec::with_capacity(96);
        ikm.extend_from_slice(&ss_pq);
        ss_pq.zeroize();
        ikm.extend_from_slice(ss_ecdhe.as_bytes());
        ikm.extend_from_slice(&self.ss_auth);

        let hk = Hkdf::<Sha256>::new(Some(&transcript), &ikm);
        ikm.zeroize();
        let mut master_1rtt = [0u8; 32];
        if hk.expand(b"qveil/1rtt-pq-hybrid-master", &mut master_1rtt).is_err() {
            master_1rtt.zeroize();
            return Err(io::Error::new(io::ErrorKind::Other, "1rtt master HKDF"));
        }

        let c2s_res = TrafficCipherSuite::derive(&master_1rtt, "c2s-1rtt");
        let s2c_res = TrafficCipherSuite::derive(&master_1rtt, "s2c-1rtt");
        master_1rtt.zeroize();
        Ok((c2s_res?, s2c_res?))
    }
}

// ============================================================================
// 2. Wire Framing: Varint, QUIC Initial/Handshake/Short-Header & TLS 1.3 Mimic
// ============================================================================

pub fn append_varint(dst: &mut Vec<u8>, v: u64) {
    if v <= 63 {
        dst.push(v as u8);
    } else if v <= 16383 {
        dst.extend_from_slice(&(0x4000u16 | (v as u16)).to_be_bytes());
    } else if v <= 1_073_741_823 {
        dst.extend_from_slice(&(0x8000_0000u32 | (v as u32)).to_be_bytes());
    } else {
        dst.extend_from_slice(&(0xC000_0000_0000_0000u64 | v).to_be_bytes());
    }
}

pub fn decode_varint(buf: &[u8], offset: usize) -> Option<(u64, usize)> {
    if offset >= buf.len() {
        return None;
    }
    let first = buf[offset];
    let len = 1usize << (first >> 6);
    if offset + len > buf.len() {
        return None;
    }
    let val = match len {
        1 => (first & 0x3F) as u64,
        2 => (u16::from_be_bytes([buf[offset], buf[offset + 1]]) & 0x3FFF) as u64,
        4 => (u32::from_be_bytes(buf[offset..offset + 4].try_into().ok()?) & 0x3FFF_FFFF) as u64,
        _ => {
            u64::from_be_bytes(buf[offset..offset + 8].try_into().ok()?) & 0x3FFF_FFFF_FFFF_FFFF
        }
    };
    Some((val, offset + len))
}

fn random_grease(exclude: u16) -> u16 {
    let mut rng = rand::thread_rng();
    loop {
        let g = TLS_GREASE_TABLE[rng.gen_range(0..TLS_GREASE_TABLE.len())];
        if g != exclude {
            return g;
        }
    }
}

fn hkdf_expand_tls13_label(secret: &[u8], label: &str, out_len: usize) -> io::Result<Vec<u8>> {
    let hk = Hkdf::<Sha256>::from_prk(secret)
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "HKDF PRK"))?;
    let full = format!("tls13 {label}");
    let mut info = Vec::with_capacity(4 + full.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(full.as_bytes());
    info.push(0);
    let mut out = vec![0u8; out_len];
    hk.expand(&info, &mut out)
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "HKDF label expand"))?;
    Ok(out)
}

fn quic_initial_keys(dcid: &[u8], role_label: &str) -> io::Result<([u8; 16], [u8; 12], [u8; 16])> {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(&QUIC_V1_INITIAL_SALT), dcid);
    let side = hkdf_expand_tls13_label(&prk, role_label, 32)?;
    let key_v = hkdf_expand_tls13_label(&side, "quic key", 16)?;
    let iv_v = hkdf_expand_tls13_label(&side, "quic iv", 12)?;
    let hp_v = hkdf_expand_tls13_label(&side, "quic hp", 16)?;
    let mut k = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    k.copy_from_slice(&key_v);
    iv.copy_from_slice(&iv_v);
    hp.copy_from_slice(&hp_v);
    Ok((k, iv, hp))
}

pub fn build_qveil_client_hello(
    sni: &str,
    client_random: &[u8; 32],
    session_id: &[u8; 32],
    key_share: &[u8],
    scid: Option<&[u8]>,
    is_quic: bool,
) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let g_cipher = random_grease(0);
    let g_ext_lead = random_grease(0);
    let g_ext_trail = random_grease(g_ext_lead);
    let g_group = random_grease(0);
    let g_ver = random_grease(0);

    // 1. server_name (0x0000)
    let mut ext_sni = Vec::with_capacity(9 + sni_bytes.len());
    ext_sni.extend_from_slice(&0x0000u16.to_be_bytes());
    ext_sni.extend_from_slice(&((sni_bytes.len() + 5) as u16).to_be_bytes());
    ext_sni.extend_from_slice(&((sni_bytes.len() + 3) as u16).to_be_bytes());
    ext_sni.push(0x00);
    ext_sni.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    ext_sni.extend_from_slice(sni_bytes);

    let ext_ems = vec![0x00, 0x17, 0x00, 0x00];
    let ext_reneg = vec![0xff, 0x01, 0x00, 0x01, 0x00];

    let mut ext_groups = Vec::with_capacity(16);
    ext_groups.extend_from_slice(&0x000au16.to_be_bytes());
    ext_groups.extend_from_slice(&12u16.to_be_bytes());
    ext_groups.extend_from_slice(&10u16.to_be_bytes());
    ext_groups.extend_from_slice(&g_group.to_be_bytes());
    ext_groups.extend_from_slice(&TLS_GROUP_X25519_MLKEM768.to_be_bytes());
    ext_groups.extend_from_slice(&0x001du16.to_be_bytes());
    ext_groups.extend_from_slice(&0x0017u16.to_be_bytes());
    ext_groups.extend_from_slice(&0x0018u16.to_be_bytes());

    let ext_ecpf = vec![0x00, 0x0b, 0x00, 0x02, 0x01, 0x00];
    let ext_alpn = if is_quic {
        vec![0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'3']
    } else {
        let list = [0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1'];
        let mut v = Vec::with_capacity(6 + list.len());
        v.extend_from_slice(&0x0010u16.to_be_bytes());
        v.extend_from_slice(&((2 + list.len()) as u16).to_be_bytes());
        v.extend_from_slice(&(list.len() as u16).to_be_bytes());
        v.extend_from_slice(&list);
        v
    };
    let ext_ocsp = vec![0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00];
    let ext_sig = vec![
        0x00, 0x0d, 0x00, 0x12, 0x00, 0x10, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08,
        0x05, 0x05, 0x01, 0x08, 0x06, 0x08, 0x07,
    ];
    let ext_psk_mode = vec![0x00, 0x2d, 0x00, 0x02, 0x01, 0x01];

    let mut ext_vers = Vec::with_capacity(11);
    ext_vers.extend_from_slice(&0x002bu16.to_be_bytes());
    if is_quic {
        ext_vers.extend_from_slice(&5u16.to_be_bytes());
        ext_vers.push(4);
        ext_vers.extend_from_slice(&g_ver.to_be_bytes());
        ext_vers.extend_from_slice(&0x0304u16.to_be_bytes());
    } else {
        ext_vers.extend_from_slice(&7u16.to_be_bytes());
        ext_vers.push(6);
        ext_vers.extend_from_slice(&g_ver.to_be_bytes());
        ext_vers.extend_from_slice(&0x0304u16.to_be_bytes());
        ext_vers.extend_from_slice(&0x0303u16.to_be_bytes());
    }
    let ext_comp_cert = vec![0x00, 0x1b, 0x00, 0x03, 0x02, 0x00, 0x02];
    let ext_alps = if is_quic {
        vec![0x44, 0xcd, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'3']
    } else {
        vec![0x44, 0xcd, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2']
    };

    let ks_body_len = 4 + 1 + 4 + key_share.len();
    let mut ext_ks = Vec::with_capacity(6 + ks_body_len);
    ext_ks.extend_from_slice(&0x0033u16.to_be_bytes());
    ext_ks.extend_from_slice(&((2 + ks_body_len) as u16).to_be_bytes());
    ext_ks.extend_from_slice(&(ks_body_len as u16).to_be_bytes());
    ext_ks.extend_from_slice(&g_group.to_be_bytes());
    ext_ks.extend_from_slice(&1u16.to_be_bytes());
    ext_ks.push(0x00);
    ext_ks.extend_from_slice(&TLS_GROUP_X25519_MLKEM768.to_be_bytes());
    ext_ks.extend_from_slice(&(key_share.len() as u16).to_be_bytes());
    ext_ks.extend_from_slice(key_share);

    let mut core_exts = vec![
        ext_sni,
        ext_ems,
        ext_reneg,
        ext_groups,
        ext_ecpf,
        ext_alpn,
        ext_ocsp,
        ext_sig,
        ext_psk_mode,
        ext_vers,
        ext_comp_cert,
        ext_alps,
        ext_ks,
    ];

    if is_quic {
        let scid_slice = scid.unwrap_or(&[]);
        let mut tp = Vec::with_capacity(64);
        append_varint(&mut tp, 0x01);
        append_varint(&mut tp, 2);
        tp.extend_from_slice(&(0x4000u16 | 30000).to_be_bytes());
        append_varint(&mut tp, 0x03);
        append_varint(&mut tp, 2);
        tp.extend_from_slice(&(0x4000u16 | 1472).to_be_bytes());
        append_varint(&mut tp, 0x04);
        append_varint(&mut tp, 4);
        tp.extend_from_slice(&(0x8000_0000u32 | 15_728_640).to_be_bytes());
        append_varint(&mut tp, 0x05);
        append_varint(&mut tp, 4);
        tp.extend_from_slice(&(0x8000_0000u32 | 6_291_456).to_be_bytes());
        append_varint(&mut tp, 0x06);
        append_varint(&mut tp, 4);
        tp.extend_from_slice(&(0x8000_0000u32 | 6_291_456).to_be_bytes());
        append_varint(&mut tp, 0x08);
        append_varint(&mut tp, 2);
        tp.extend_from_slice(&(0x4000u16 | 100).to_be_bytes());
        append_varint(&mut tp, 0x09);
        append_varint(&mut tp, 2);
        tp.extend_from_slice(&(0x4000u16 | 100).to_be_bytes());
        append_varint(&mut tp, 0x0e);
        append_varint(&mut tp, 1);
        tp.push(0x08);
        append_varint(&mut tp, 0x20);
        append_varint(&mut tp, 4);
        tp.extend_from_slice(&(0x8000_0000u32 | 65535).to_be_bytes());
        append_varint(&mut tp, 0x0f);
        append_varint(&mut tp, scid_slice.len() as u64);
        tp.extend_from_slice(scid_slice);
        let grease_tp = 27u64 + 31 * (1 + rand::thread_rng().gen_range(0..60));
        append_varint(&mut tp, grease_tp);
        append_varint(&mut tp, 1);
        tp.push(0x00);

        let mut ext_tp = Vec::with_capacity(4 + tp.len());
        ext_tp.extend_from_slice(&0x0039u16.to_be_bytes());
        ext_tp.extend_from_slice(&(tp.len() as u16).to_be_bytes());
        ext_tp.extend_from_slice(&tp);
        core_exts.push(ext_tp);
    }

    core_exts.shuffle(&mut rand::thread_rng());

    let mut exts = Vec::with_capacity(1500);
    exts.extend_from_slice(&g_ext_lead.to_be_bytes());
    exts.extend_from_slice(&0u16.to_be_bytes());
    for e in &core_exts {
        exts.extend_from_slice(e);
    }
    exts.extend_from_slice(&g_ext_trail.to_be_bytes());
    exts.extend_from_slice(&1u16.to_be_bytes());
    exts.push(0x00);

    let mut ciphers = Vec::with_capacity(22);
    if is_quic {
        ciphers.extend_from_slice(&8u16.to_be_bytes());
        ciphers.extend_from_slice(&g_cipher.to_be_bytes());
        ciphers.extend_from_slice(&[0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
    } else {
        ciphers.extend_from_slice(&20u16.to_be_bytes());
        ciphers.extend_from_slice(&g_cipher.to_be_bytes());
        ciphers.extend_from_slice(&[
            0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30,
            0xcc, 0xa9, 0xcc, 0xa8,
        ]);
    }

    let mut body = Vec::with_capacity(80 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(client_random);
    body.push(32);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&ciphers);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let len = body.len();
    let mut msg = Vec::with_capacity(4 + len);
    msg.push(0x01);
    msg.push(((len >> 16) & 0xFF) as u8);
    msg.push(((len >> 8) & 0xFF) as u8);
    msg.push((len & 0xFF) as u8);
    msg.extend_from_slice(&body);
    msg
}

pub fn parse_tls13_server_hello(hs: &[u8]) -> Option<([u8; 32], Vec<u8>)> {
    if hs.len() < 44 || hs[0] != 0x02 {
        return None;
    }
    let msg_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hs.len() < 4 + msg_len {
        return None;
    }
    let mut srv_rand = [0u8; 32];
    srv_rand.copy_from_slice(&hs[6..38]);
    let sid_len = hs[38] as usize;
    let mut pos = 39 + sid_len + 3;
    if pos + 2 > 4 + msg_len {
        return None;
    }
    let ext_total = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let end_ext = pos + ext_total;
    if end_ext > 4 + msg_len {
        return None;
    }
    let mut ks = None;
    while pos + 4 <= end_ext {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > end_ext {
            return None;
        }
        let ext_data = &hs[pos..pos + ext_len];
        pos += ext_len;
        if ext_type == 0x0033 && ext_data.len() >= 4 {
            let grp = u16::from_be_bytes([ext_data[0], ext_data[1]]);
            let klen = u16::from_be_bytes([ext_data[2], ext_data[3]]) as usize;
            if grp == TLS_GROUP_X25519_MLKEM768 && 4 + klen <= ext_data.len() {
                ks = Some(ext_data[4..4 + klen].to_vec());
            }
        }
    }
    ks.map(|k| (srv_rand, k))
}

pub fn pack_quic_initial_packet(
    dcid: &[u8],
    scid: &[u8],
    pkt_num: u16,
    crypto_offset: u64,
    crypto_chunk: &[u8],
    initial_dcid_for_keys: &[u8],
    role_label: &str,
    min_datagram_size: usize,
) -> io::Result<Vec<u8>> {
    let (key, iv, hp) = quic_initial_keys(initial_dcid_for_keys, role_label)?;
    let mut payload = Vec::with_capacity(12 + crypto_chunk.len());
    payload.push(0x06);
    append_varint(&mut payload, crypto_offset);
    append_varint(&mut payload, crypto_chunk.len() as u64);
    payload.extend_from_slice(crypto_chunk);

    let first_byte: u8 = 0xC1;
    let pn_bytes = pkt_num.to_be_bytes();

    let mut hdr_prefix = Vec::with_capacity(7 + dcid.len() + scid.len());
    hdr_prefix.push(first_byte);
    hdr_prefix.extend_from_slice(&QVEIL_QUIC_V1.to_be_bytes());
    hdr_prefix.push(dcid.len() as u8);
    hdr_prefix.extend_from_slice(dcid);
    hdr_prefix.push(scid.len() as u8);
    hdr_prefix.extend_from_slice(scid);
    hdr_prefix.push(0x00); // token length = 0

    let provisional = hdr_prefix.len() + 2 + 2 + payload.len() + 16;
    let mut pad_len = min_datagram_size.saturating_sub(provisional);
    if 2 + payload.len() + pad_len + 16 < 20 {
        pad_len = 20 - (2 + payload.len() + 16);
    }
    if pad_len > 0 {
        payload.resize(payload.len() + pad_len, 0);
    }

    let rem_len = (2 + payload.len() + 16) as u16;
    let len_varint = (0x4000u16 | rem_len).to_be_bytes();

    let mut aad = Vec::with_capacity(hdr_prefix.len() + 4);
    aad.extend_from_slice(&hdr_prefix);
    aad.extend_from_slice(&len_varint);
    aad.extend_from_slice(&pn_bytes);

    let mut nonce = iv;
    nonce[10] ^= pn_bytes[0];
    nonce[11] ^= pn_bytes[1];

    let mut ciphertext = payload;
    <Aes128Gcm as AeadKeyInit>::new_from_slice(&key)
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "Initial AES-128-GCM"))?
        .encrypt_in_place(AesNonce::from_slice(&nonce), &aad, &mut ciphertext)
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "Initial seal"))?;

    let mut mask_blk = aes::Block::clone_from_slice(&ciphertext[2..18]);
    aes::Aes128::new_from_slice(&hp)
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "Initial HP"))?
        .encrypt_block(&mut mask_blk);

    let mut out = Vec::with_capacity(aad.len() + ciphertext.len());
    out.push(first_byte ^ (mask_blk[0] & 0x0F));
    out.extend_from_slice(&hdr_prefix[1..]);
    out.extend_from_slice(&len_varint);
    out.push(pn_bytes[0] ^ mask_blk[1]);
    out.push(pn_bytes[1] ^ mask_blk[2]);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn unpack_quic_initial_packet(
    datagram: &[u8],
    initial_dcid_for_keys: &[u8],
    expected_role_label: &str,
) -> Option<(u64, Vec<u8>)> {
    if datagram.len() < 32 || (datagram[0] & 0xF0) != 0xC0 {
        return None;
    }
    if u32::from_be_bytes(datagram[1..5].try_into().ok()?) != QVEIL_QUIC_V1 {
        return None;
    }
    let mut pos = 5;
    let dcid_len = datagram[pos] as usize;
    pos += 1;
    if dcid_len > 20 || pos + dcid_len + 1 > datagram.len() {
        return None;
    }
    let dcid = &datagram[pos..pos + dcid_len];
    pos += dcid_len;
    let scid_len = datagram[pos] as usize;
    pos += 1;
    if scid_len > 20 || pos + scid_len + 1 > datagram.len() {
        return None;
    }
    pos += scid_len;

    let (tok_len, next_pos) = decode_varint(datagram, pos)?;
    pos = next_pos + (tok_len as usize);
    if pos >= datagram.len() {
        return None;
    }
    let (rem_len_u64, pn_offset) = decode_varint(datagram, pos)?;
    let rem_len = rem_len_u64 as usize;
    if pn_offset + rem_len > datagram.len() || pn_offset + 20 > datagram.len() {
        return None;
    }

    let key_dcid = if initial_dcid_for_keys.is_empty() {
        dcid
    } else {
        initial_dcid_for_keys
    };
    let (key, iv, hp) = quic_initial_keys(key_dcid, expected_role_label).ok()?;

    let mut mask_blk = aes::Block::clone_from_slice(&datagram[pn_offset + 4..pn_offset + 20]);
    aes::Aes128::new_from_slice(&hp).ok()?.encrypt_block(&mut mask_blk);

    let unprot_first = datagram[0] ^ (mask_blk[0] & 0x0F);
    let pn_len = ((unprot_first & 0x03) as usize) + 1;
    if pn_offset + pn_len > datagram.len() || rem_len < pn_len + 16 {
        return None;
    }
    let mut pn_bytes = [0u8; 4];
    for i in 0..pn_len {
        pn_bytes[i] = datagram[pn_offset + i] ^ mask_blk[1 + i];
    }

    let mut aad = Vec::with_capacity(pn_offset + pn_len);
    aad.push(unprot_first);
    aad.extend_from_slice(&datagram[1..pn_offset]);
    aad.extend_from_slice(&pn_bytes[..pn_len]);

    let mut nonce = iv;
    for i in 0..pn_len {
        nonce[12 - pn_len + i] ^= pn_bytes[i];
    }

    let mut plaintext = datagram[pn_offset + pn_len..pn_offset + rem_len].to_vec();
    <Aes128Gcm as AeadKeyInit>::new_from_slice(&key)
        .ok()?
        .decrypt_in_place(AesNonce::from_slice(&nonce), &aad, &mut plaintext)
        .ok()?;

    let mut fpos = 0;
    let mut out_off = 0u64;
    let mut out_data = Vec::new();
    while fpos < plaintext.len() {
        let ft = plaintext[fpos];
        if ft == 0x00 || ft == 0x01 {
            fpos += 1;
            continue;
        }
        if ft == 0x06 {
            fpos += 1;
            let (coff, np) = decode_varint(&plaintext, fpos)?;
            let (clen_u64, np2) = decode_varint(&plaintext, np)?;
            let clen = clen_u64 as usize;
            if np2 + clen > plaintext.len() {
                return None;
            }
            out_off = coff;
            out_data = plaintext[np2..np2 + clen].to_vec();
            fpos = np2 + clen;
        } else {
            break;
        }
    }
    Some((out_off, out_data))
}

pub fn pack_quic_handshake_mimic_packet(
    dcid: &[u8],
    scid: &[u8],
    pkt_num: u32,
    inner_len: usize,
    suite: &TrafficCipherSuite,
) -> io::Result<Vec<u8>> {
    let inner_len = inner_len.max(24);
    let first_byte: u8 = 0xE3;
    let pn_bytes = pkt_num.to_be_bytes();

    let mut hdr_prefix = Vec::with_capacity(6 + dcid.len() + scid.len());
    hdr_prefix.push(first_byte);
    hdr_prefix.extend_from_slice(&QVEIL_QUIC_V1.to_be_bytes());
    hdr_prefix.push(dcid.len() as u8);
    hdr_prefix.extend_from_slice(dcid);
    hdr_prefix.push(scid.len() as u8);
    hdr_prefix.extend_from_slice(scid);

    let mut plain = vec![0u8; inner_len];
    rand::thread_rng().fill(&mut plain[..]);

    let rem_len = (4 + plain.len() + 16) as u16;
    let len_varint = (0x4000u16 | rem_len).to_be_bytes();

    let mut aad = Vec::with_capacity(hdr_prefix.len() + 6);
    aad.extend_from_slice(&hdr_prefix);
    aad.extend_from_slice(&len_varint);
    aad.extend_from_slice(&pn_bytes);

    let ciphertext = suite.seal_payload(0x4000_0000u64 + (pkt_num as u64), &aad, &plain)?;
    let mask = suite.header_mask(&ciphertext[..16])?;

    let mut out = Vec::with_capacity(aad.len() + ciphertext.len());
    out.push(first_byte ^ (mask[0] & 0x0F));
    out.extend_from_slice(&hdr_prefix[1..]);
    out.extend_from_slice(&len_varint);
    for i in 0..4 {
        out.push(pn_bytes[i] ^ mask[1 + i]);
    }
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn pack_short_header_1rtt(
    dcid8: [u8; CID_LEN],
    pkt_num: u32,
    inner_frames: &[u8],
    suite: &TrafficCipherSuite,
    is_0rtt: bool,
) -> io::Result<Vec<u8>> {
    let first_byte: u8 = if is_0rtt { 0x47 } else { 0x43 };
    let mut padded_storage = [0u8; 4];
    let payload_slice = if inner_frames.len() < 4 {
        padded_storage[..inner_frames.len()].copy_from_slice(inner_frames);
        &padded_storage[..]
    } else {
        inner_frames
    };

    let mut aad = [0u8; 1 + CID_LEN + 4];
    aad[0] = first_byte;
    aad[1..1 + CID_LEN].copy_from_slice(&dcid8);
    aad[1 + CID_LEN..].copy_from_slice(&pkt_num.to_be_bytes());

    let ciphertext = suite.seal_payload(pkt_num as u64, &aad, payload_slice)?;
    let mask = suite.header_mask(&ciphertext[..16])?;

    let mut out = Vec::with_capacity(aad.len() + ciphertext.len());
    out.push(aad[0] ^ (mask[0] & 0x1F));
    out.extend_from_slice(&dcid8);
    for i in 0..4 {
        out.push(aad[1 + CID_LEN + i] ^ mask[1 + i]);
    }
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn unpack_short_header_1rtt(
    datagram: &[u8],
    suite: &TrafficCipherSuite,
) -> Option<([u8; CID_LEN], u32, bool, Vec<u8>)> {
    if datagram.len() < 1 + CID_LEN + 4 + 20 || (datagram[0] & 0xC0) != 0x40 {
        return None;
    }
    let mut dcid8 = [0u8; CID_LEN];
    dcid8.copy_from_slice(&datagram[1..1 + CID_LEN]);
    let pn_off = 1 + CID_LEN;
    let mask = suite.header_mask(&datagram[pn_off + 4..pn_off + 20]).ok()?;
    let unprot_first = datagram[0] ^ (mask[0] & 0x1F);
    if (unprot_first & 0x03) != 0x03 {
        return None;
    }
    let is_0rtt = (unprot_first & 0x04) != 0;
    let mut aad = [0u8; 1 + CID_LEN + 4];
    aad[0] = unprot_first;
    aad[1..1 + CID_LEN].copy_from_slice(&dcid8);
    for i in 0..4 {
        aad[1 + CID_LEN + i] = datagram[pn_off + i] ^ mask[1 + i];
    }
    let pkt_num = u32::from_be_bytes(aad[1 + CID_LEN..].try_into().ok()?);
    let plain = suite
        .open_payload(pkt_num as u64, &aad, &datagram[pn_off + 4..])
        .ok()?;
    Some((dcid8, pkt_num, is_0rtt, plain))
}

pub fn wrap_tls_record(content_type: u8, minor_ver: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(content_type);
    out.push(0x03);
    out.push(minor_ver);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

async fn read_tls_record<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr).await?;
    if hdr[1] != 0x03 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid TLS record major version"));
    }
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > 16384 + 512 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "TLS record length overflow"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok((hdr[0], body))
}

fn append_qveil_address(dst: &mut Vec<u8>, target: &ProxyTargetAddr) {
    match target {
        ProxyTargetAddr::Ip(SocketAddr::V4(v4)) => {
            dst.push(0x01);
            dst.extend_from_slice(&v4.ip().octets());
            dst.extend_from_slice(&v4.port().to_be_bytes());
        }
        ProxyTargetAddr::Ip(SocketAddr::V6(v6)) => {
            dst.push(0x04);
            dst.extend_from_slice(&v6.ip().octets());
            dst.extend_from_slice(&v6.port().to_be_bytes());
        }
        ProxyTargetAddr::Domain(host, port) => {
            if let Ok(ip) = host.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) => {
                        dst.push(0x01);
                        dst.extend_from_slice(&v4.octets());
                    }
                    IpAddr::V6(v6) => {
                        dst.push(0x04);
                        dst.extend_from_slice(&v6.octets());
                    }
                }
            } else {
                let bytes = host.as_bytes();
                let take = bytes.len().min(255);
                dst.push(0x03);
                dst.push(take as u8);
                dst.extend_from_slice(&bytes[..take]);
            }
            dst.extend_from_slice(&port.to_be_bytes());
        }
    }
}

fn decode_qveil_address(buf: &[u8], mut offset: usize) -> Option<(ProxyTargetAddr, usize)> {
    if offset >= buf.len() {
        return None;
    }
    let atyp = buf[offset];
    offset += 1;
    match atyp {
        0x01 => {
            if offset + 6 > buf.len() {
                return None;
            }
            let ip = Ipv4Addr::new(buf[offset], buf[offset + 1], buf[offset + 2], buf[offset + 3]);
            let port = u16::from_be_bytes([buf[offset + 4], buf[offset + 5]]);
            Some((ProxyTargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)), offset + 6))
        }
        0x04 => {
            if offset + 18 > buf.len() {
                return None;
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&buf[offset..offset + 16]);
            let ip = Ipv6Addr::from(oct);
            let port = u16::from_be_bytes([buf[offset + 16], buf[offset + 17]]);
            Some((ProxyTargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), port)), offset + 18))
        }
        0x03 => {
            if offset >= buf.len() {
                return None;
            }
            let dlen = buf[offset] as usize;
            offset += 1;
            if offset + dlen + 2 > buf.len() {
                return None;
            }
            let host = String::from_utf8_lossy(&buf[offset..offset + dlen]).to_string();
            let port = u16::from_be_bytes([buf[offset + dlen], buf[offset + dlen + 1]]);
            Some((ProxyTargetAddr::Domain(host, port), offset + dlen + 2))
        }
        _ => None,
    }
}

fn pad_inner_frames(mut raw: Vec<u8>, target_min: usize) -> Vec<u8> {
    if raw.len() < target_min {
        raw.resize(target_min, FT_PADDING);
    }
    raw
}

// ============================================================================
// 3. 0-RTT XOR Parity FEC Decoder (`EnvFECMember` + `FTFECParity`)
// ============================================================================

#[derive(Default)]
struct FecGroupSlot {
    group_id: u32,
    nominal_k: u8,
    actual_k: u8,
    has_parity: bool,
    completed: bool,
    parity: Vec<u8>,
    received: [Option<Vec<u8>>; 16],
    recv_count: u8,
}

struct FecDecoder {
    slots: Vec<FecGroupSlot>,
}

impl FecDecoder {
    fn new() -> Self {
        let mut slots = Vec::with_capacity(256);
        for _ in 0..256 {
            slots.push(FecGroupSlot::default());
        }
        Self { slots }
    }

    fn xor_into(dst: &mut Vec<u8>, src: &[u8]) {
        if dst.len() < src.len() {
            dst.resize(src.len(), 0);
        }
        for (d, s) in dst.iter_mut().zip(src.iter()) {
            *d ^= *s;
        }
    }

    fn on_member(&mut self, group_id: u32, member_idx: u8, nominal_k: u8, inner: &[u8]) -> Option<Vec<u8>> {
        if member_idx >= 16 || nominal_k == 0 || nominal_k > 16 {
            return None;
        }
        let slot = &mut self.slots[(group_id & 0xFF) as usize];
        if slot.group_id != group_id {
            *slot = FecGroupSlot {
                group_id,
                nominal_k,
                ..Default::default()
            };
        }
        if slot.completed {
            return None;
        }
        if slot.received[member_idx as usize].is_none() {
            let mut framed = Vec::with_capacity(2 + inner.len());
            framed.extend_from_slice(&(inner.len() as u16).to_be_bytes());
            framed.extend_from_slice(inner);
            slot.received[member_idx as usize] = Some(framed);
            slot.recv_count += 1;
        }
        Self::try_recover(slot)
    }

    fn on_parity(&mut self, group_id: u32, actual_k: u8, xor_payload: &[u8]) -> Option<Vec<u8>> {
        if actual_k == 0 || actual_k > 16 {
            return None;
        }
        let slot = &mut self.slots[(group_id & 0xFF) as usize];
        if slot.group_id != group_id {
            *slot = FecGroupSlot {
                group_id,
                nominal_k: actual_k,
                ..Default::default()
            };
        }
        if slot.completed {
            return None;
        }
        slot.actual_k = actual_k;
        slot.has_parity = true;
        slot.parity = xor_payload.to_vec();
        Self::try_recover(slot)
    }

    fn try_recover(slot: &mut FecGroupSlot) -> Option<Vec<u8>> {
        let eff_k = if slot.actual_k > 0 {
            slot.actual_k
        } else {
            slot.nominal_k
        };
        if slot.recv_count >= eff_k {
            slot.completed = true;
            return None;
        }
        if slot.has_parity && slot.recv_count + 1 == eff_k {
            let mut acc = slot.parity.clone();
            for i in 0..(eff_k as usize) {
                if let Some(ref m) = slot.received[i] {
                    Self::xor_into(&mut acc, m);
                }
            }
            slot.completed = true;
            if acc.len() < 2 {
                return None;
            }
            let orig_len = u16::from_be_bytes([acc[0], acc[1]]) as usize;
            if 2 + orig_len <= acc.len() {
                return Some(acc[2..2 + orig_len].to_vec());
            }
        }
        None
    }
}

// ============================================================================
// 4. Multiplexed Client Session (SACK Fast-Retransmit + Adaptive SRTT + Coalesced ACK)
// ============================================================================

const MAX_UNACKED_SEGS: usize = 2048;
const MAX_CONNECT_INIT_BYTES: usize = 900;

struct AdaptiveRttEstimator {
    srtt_ms: f64,
    rttvar_ms: f64,
    has_sample: bool,
}

impl AdaptiveRttEstimator {
    fn new() -> Self {
        Self {
            srtt_ms: 90.0,
            rttvar_ms: 45.0,
            has_sample: false,
        }
    }

    fn on_sample(&mut self, rtt_ms: f64) {
        let r = rtt_ms.max(1.0);
        if !self.has_sample {
            self.srtt_ms = r;
            self.rttvar_ms = (r * 0.5).max(15.0);
            self.has_sample = true;
        } else {
            let diff = (self.srtt_ms - r).abs();
            self.rttvar_ms = 0.75 * self.rttvar_ms + 0.25 * diff;
            self.srtt_ms = 0.875 * self.srtt_ms + 0.125 * r;
        }
    }

    fn rto_duration(&self) -> Duration {
        let ms = (self.srtt_ms + (4.0 * self.rttvar_ms).max(35.0)).clamp(90.0, 1500.0);
        Duration::from_millis(ms as u64)
    }
}

struct FecEncoder {
    group_id: u32,
    group_k: u8,
    idx: u8,
    xor_buf: Vec<u8>,
}

impl FecEncoder {
    fn new(group_k: u8) -> Self {
        Self {
            group_id: 1,
            group_k: group_k.clamp(2, 16),
            idx: 0,
            xor_buf: Vec::new(),
        }
    }

    fn push(&mut self, inner: &[u8]) -> (u32, u8, u8, Option<(u32, u8, Vec<u8>)>) {
        let gid = self.group_id;
        let cur_idx = self.idx;
        let gk = self.group_k;

        let framed_len = 2 + inner.len();
        if self.xor_buf.len() < framed_len {
            self.xor_buf.resize(framed_len, 0);
        }
        let lb = (inner.len() as u16).to_be_bytes();
        self.xor_buf[0] ^= lb[0];
        self.xor_buf[1] ^= lb[1];
        for (d, &s) in self.xor_buf[2..framed_len].iter_mut().zip(inner.iter()) {
            *d ^= s;
        }

        self.idx += 1;
        if self.idx >= gk {
            let parity = std::mem::take(&mut self.xor_buf);
            self.group_id = self.group_id.wrapping_add(1);
            self.idx = 0;
            (gid, cur_idx, gk, Some((gid, gk, parity)))
        } else {
            (gid, cur_idx, gk, None)
        }
    }
}

struct TxUnackedSeg {
    wire_frame: Vec<u8>,
    sent_at: Instant,
    retransmits: u32,
    sacked_after: u8,
}

struct StreamState {
    tx_next_seq: u64,
    tx_unacked: BTreeMap<u64, TxUnackedSeg>,
    local_fin: bool,
    rx_next_seq: u64,
    rx_ooo: BTreeMap<u64, (Vec<u8>, bool)>,
    rx_queue: VecDeque<u8>,
    remote_eof: bool,
    closed: bool,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

impl StreamState {
    fn new() -> Self {
        Self {
            tx_next_seq: 0,
            tx_unacked: BTreeMap::new(),
            local_fin: false,
            rx_next_seq: 0,
            rx_ooo: BTreeMap::new(),
            rx_queue: VecDeque::with_capacity(65536),
            remote_eof: false,
            closed: false,
            read_waker: None,
            write_waker: None,
        }
    }

    fn ack_tuple(&self) -> (u64, u32) {
        let mut mask = 0u32;
        for bit in 0..32u64 {
            if self.rx_ooo.contains_key(&(self.rx_next_seq + 1 + bit)) {
                mask |= 1 << bit;
            }
        }
        (self.rx_next_seq, mask)
    }

    fn is_fully_done(&self) -> bool {
        self.closed || (self.local_fin && self.remote_eof && self.tx_unacked.is_empty() && self.rx_queue.is_empty())
    }
}

struct UdpFragBucket {
    created_at: Instant,
    total: u8,
    got: u8,
    parts: Vec<Option<Vec<u8>>>,
}

enum OuterCarrierTx {
    Udp {
        sock: SyncMutex<Arc<UdpSocket>>,
        async_tx: mpsc::Sender<Vec<u8>>,
    },
    Tcp {
        tx: mpsc::Sender<Vec<u8>>,
        drain_wakers: Arc<SyncMutex<Vec<Waker>>>,
    },
}

pub struct QVeilClientSession {
    c2s: TrafficCipherSuite,
    s2c: TrafficCipherSuite,
    peer_dcid: AtomicU64,
    tx_pkt_num: AtomicU64,
    next_stream_id: AtomicU64,
    next_flow_id: AtomicU64,
    frag_seq: AtomicU32,
    last_pong_us: AtomicU64,
    closed: AtomicBool,
    close_notify: Notify,
    is_tcp_carrier: bool,
    fec_always: bool,

    rx_replay: SyncMutex<crate::wireguard::ReplayWindow2048>,
    rtt: SyncMutex<AdaptiveRttEstimator>,
    loss_ring: SyncMutex<([u8; 128], usize, usize, usize)>, // (ring, idx, sum, count)
    spare_cids: SyncMutex<(HashSet<u64>, VecDeque<[u8; CID_LEN]>)>,
    streams: SyncMutex<HashMap<u64, Arc<SyncMutex<StreamState>>>>,
    udp_flows: SyncMutex<HashMap<u64, mpsc::Sender<(Vec<u8>, ProxyTargetAddr)>>>,
    udp_frags: SyncMutex<HashMap<(u64, u16), UdpFragBucket>>,
    fec_enc: SyncMutex<FecEncoder>,
    fec_dec: SyncMutex<FecDecoder>,
    carrier: OuterCarrierTx,
}

impl QVeilClientSession {
    fn new(
        c2s: TrafficCipherSuite,
        s2c: TrafficCipherSuite,
        initial_peer_dcid: [u8; CID_LEN],
        carrier: OuterCarrierTx,
        fec_mode: &str,
    ) -> Arc<Self> {
        let is_tcp_carrier = matches!(carrier, OuterCarrierTx::Tcp { .. });
        let fec_always = !is_tcp_carrier && fec_mode.eq_ignore_ascii_case("always");
        let sess = Arc::new(Self {
            c2s,
            s2c,
            peer_dcid: AtomicU64::new(u64::from_be_bytes(initial_peer_dcid)),
            tx_pkt_num: AtomicU64::new(1),
            next_stream_id: AtomicU64::new(1),
            next_flow_id: AtomicU64::new(1),
            frag_seq: AtomicU32::new(1),
            last_pong_us: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            close_notify: Notify::new(),
            is_tcp_carrier,
            fec_always,
            rx_replay: SyncMutex::new(crate::wireguard::ReplayWindow2048::new()),
            rtt: SyncMutex::new(AdaptiveRttEstimator::new()),
            loss_ring: SyncMutex::new(([0u8; 128], 0, 0, 0)),
            spare_cids: SyncMutex::new((HashSet::new(), VecDeque::new())),
            streams: SyncMutex::new(HashMap::new()),
            udp_flows: SyncMutex::new(HashMap::new()),
            udp_frags: SyncMutex::new(HashMap::new()),
            fec_enc: SyncMutex::new(FecEncoder::new(4)),
            fec_dec: SyncMutex::new(FecDecoder::new()),
            carrier,
        });

        // Emit authentic HTTP/3 post-handshake mimic frames immediately upon 1-RTT activation
        let (h3_len, nst_len) = {
            let mut rng = rand::thread_rng();
            (42 + rng.gen_range(0..18usize), 236 + rng.gen_range(0..32usize))
        };
        sess.transmit_inner_block(&vec![0u8; h3_len], false);
        sess.transmit_inner_block(&vec![0u8; nst_len], false);

        // Adaptive RTO, Stream Garbage Collector & KeepAlive loop (sleeps 2s when idle with 0 active flows)
        let weak = Arc::downgrade(&sess);
        tokio::spawn(async move {
            let mut ticks = 0u64;
            loop {
                let is_idle = match weak.upgrade() {
                    Some(ref s) if !s.is_closed() => {
                        s.streams.lock().is_empty() && s.udp_flows.lock().is_empty()
                    }
                    _ => break,
                };
                if is_idle {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    ticks = ticks.wrapping_add(80);
                } else {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    ticks = ticks.wrapping_add(1);
                }
                let Some(s) = weak.upgrade() else { break };
                if s.is_closed() {
                    break;
                }
                if !s.is_tcp_carrier && !is_idle {
                    s.retransmit_expired_segments();
                }
                if ticks % 80 == 0 {
                    s.reap_finished_streams();
                }
                if ticks % 480 == 0 {
                    s.send_ping();
                }
            }
        });

        sess
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    fn record_loss_sample(&self, lost: bool) {
        let mut g = self.loss_ring.lock();
        let idx = g.1;
        if g.3 == 128 {
            g.2 = g.2.saturating_sub(g.0[idx] as usize);
        } else {
            g.3 += 1;
        }
        let v = if lost { 1u8 } else { 0u8 };
        g.0[idx] = v;
        g.2 += v as usize;
        g.1 = (idx + 1) & 127;
    }

    fn should_use_fec(&self) -> bool {
        if self.is_tcp_carrier {
            return false;
        }
        if self.fec_always {
            return true;
        }
        let g = self.loss_ring.lock();
        // Only activate FEC when we have >=32 samples and observed loss >= ~2.5% (avoids +25% parity overhead on clean links!)
        g.3 >= 32 && (g.2 as f64 / g.3 as f64) >= 0.025
    }

    fn reap_finished_streams(&self) {
        {
            let mut map = self.streams.lock();
            map.retain(|_, st_arc| !st_arc.lock().is_fully_done());
        }
        self.udp_frags
            .lock()
            .retain(|_, b| b.created_at.elapsed() < Duration::from_secs(5));
    }

    fn mark_closed(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            self.close_notify.notify_waiters();
            let mut map = self.streams.lock();
            for st_arc in map.values() {
                let mut st = st_arc.lock();
                st.closed = true;
                st.remote_eof = true;
                st.tx_unacked.clear();
                if let Some(w) = st.read_waker.take() {
                    w.wake();
                }
                if let Some(w) = st.write_waker.take() {
                    w.wake();
                }
            }
            map.clear();
            if let OuterCarrierTx::Tcp { drain_wakers, .. } = &self.carrier {
                for w in drain_wakers.lock().drain(..) {
                    w.wake();
                }
            }
            self.udp_flows.lock().clear();
        }
    }

    fn current_peer_dcid(&self) -> [u8; CID_LEN] {
        self.peer_dcid.load(Ordering::Relaxed).to_be_bytes()
    }

    fn rotate_peer_dcid(&self) -> Option<[u8; CID_LEN]> {
        let next = {
            let mut guard = self.spare_cids.lock();
            guard.1.pop_front()
        }?;
        let old = self
            .peer_dcid
            .swap(u64::from_be_bytes(next), Ordering::SeqCst)
            .to_be_bytes();
        if old != next {
            Some(old)
        } else {
            None
        }
    }

    #[inline]
    fn emit_wire_packet(&self, wire_pkt: Vec<u8>) {
        match &self.carrier {
            OuterCarrierTx::Udp { sock, async_tx } => {
                let s = sock.lock().clone();
                if s.try_send(&wire_pkt).is_err() {
                    // Ordered bounded async fallback queue (never spawns unbounded out-of-order tasks!)
                    let _ = async_tx.try_send(wire_pkt);
                }
            }
            OuterCarrierTx::Tcp { tx, .. } => {
                let rec = wrap_tls_record(TLS_RECORD_APP_DATA, 0x03, &wire_pkt);
                match tx.try_send(rec) {
                    Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        self.mark_closed();
                    }
                }
            }
        }
    }

    #[inline]
    fn next_tx_pkt_num(&self) -> Option<u32> {
        let pn = self.tx_pkt_num.fetch_add(1, Ordering::Relaxed);
        // Stop before `0x4000_0000` (used by `pack_quic_handshake_mimic_packet`) and well before `u32::MAX`
        // so `QVEIL_POOL` transparently rotates to a fresh PQ session without ever reusing a `(c2s, nonce)` pair!
        if pn >= 0x3fff_fffe {
            self.mark_closed();
            return None;
        }
        Some(pn as u32)
    }

    fn seal_and_emit_env(&self, env: &[u8]) {
        let Some(pn) = self.next_tx_pkt_num() else {
            return;
        };
        let dcid = self.current_peer_dcid();
        if let Ok(wire_pkt) = pack_short_header_1rtt(dcid, pn, env, &self.c2s, false) {
            self.emit_wire_packet(wire_pkt);
        }
    }

    fn transmit_inner_block(&self, inner_frames: &[u8], allow_fec: bool) {
        if self.is_closed() {
            return;
        }
        if allow_fec && self.should_use_fec() {
            let (gid, idx, gk, parity_opt) = self.fec_enc.lock().push(inner_frames);
            let mut env = Vec::with_capacity(7 + inner_frames.len());
            env.push(ENV_FEC_MEMBER);
            env.extend_from_slice(&gid.to_be_bytes());
            env.push(idx);
            env.push(gk);
            env.extend_from_slice(inner_frames);
            self.seal_and_emit_env(&env);

            if let Some((pgid, pgk, pxor)) = parity_opt {
                let mut p_env = Vec::with_capacity(12 + pxor.len());
                p_env.push(ENV_PLAIN);
                p_env.push(FT_FEC_PARITY);
                p_env.extend_from_slice(&pgid.to_be_bytes());
                p_env.push(pgk);
                append_varint(&mut p_env, pxor.len() as u64);
                p_env.extend_from_slice(&pxor);
                self.seal_and_emit_env(&p_env);
            }
            return;
        }

        let mut env = Vec::with_capacity(1 + inner_frames.len());
        env.push(ENV_PLAIN);
        env.extend_from_slice(inner_frames);
        self.seal_and_emit_env(&env);
    }

    fn transmit_inner_plain(&self, inner_frames: &[u8]) {
        self.transmit_inner_block(inner_frames, false);
    }

    fn build_ping_wire_packet(&self) -> Option<Vec<u8>> {
        let now_us = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_micros() as u64;
        let mut env = Vec::with_capacity(10);
        env.push(ENV_PLAIN);
        env.push(FT_PING);
        env.extend_from_slice(&now_us.to_be_bytes());
        let pn = self.next_tx_pkt_num()?;
        pack_short_header_1rtt(self.current_peer_dcid(), pn, &env, &self.c2s, false).ok()
    }

    fn send_ping(&self) {
        if let Some(pkt) = self.build_ping_wire_packet() {
            self.emit_wire_packet(pkt);
        }
    }

    fn send_retire_cid(&self, old_cid: [u8; CID_LEN]) {
        let mut f = Vec::with_capacity(1 + CID_LEN);
        f.push(FT_RETIRE_CONN_ID);
        f.extend_from_slice(&old_cid);
        self.transmit_inner_plain(&f);
    }

    fn retransmit_expired_segments(&self) {
        let now = Instant::now();
        let base_rto = self.rtt.lock().rto_duration();
        let mut retx = Vec::new();
        {
            let streams = self.streams.lock();
            for st_arc in streams.values() {
                let mut st = st_arc.lock();
                if st.closed {
                    continue;
                }
                for seg in st.tx_unacked.values_mut() {
                    let mult = 1.4f64.powi(seg.retransmits.min(6) as i32);
                    let deadline = Duration::from_secs_f64((base_rto.as_secs_f64() * mult).min(4.0));
                    if now.duration_since(seg.sent_at) >= deadline {
                        seg.sent_at = now;
                        seg.retransmits += 1;
                        self.record_loss_sample(true);
                        retx.push(seg.wire_frame.clone());
                        if retx.len() >= 64 {
                            break;
                        }
                    }
                }
                if retx.len() >= 64 {
                    break;
                }
            }
        }
        for frame in retx {
            self.transmit_inner_block(&frame, true);
        }
    }

    /// Processes a batch of inbound Short-Header 1-RTT packets and emits ONE coalesced `FT_STREAM_ACK`
    /// packet covering all streams updated in this burst (reducing reverse ACK packet rate by ~10x!).
    fn feed_short_packet_batch(&self, datagrams: &[&[u8]]) {
        let mut dirty_streams: Vec<u64> = Vec::with_capacity(8);
        for dgram in datagrams {
            self.feed_one_short_packet(dgram, &mut dirty_streams);
        }
        self.flush_coalesced_acks(&dirty_streams);
    }

    fn feed_short_packet(&self, datagram: &[u8]) {
        let mut dirty_streams: Vec<u64> = Vec::with_capacity(4);
        self.feed_one_short_packet(datagram, &mut dirty_streams);
        self.flush_coalesced_acks(&dirty_streams);
    }

    fn flush_coalesced_acks(&self, dirty_streams: &[u64]) {
        if dirty_streams.is_empty() {
            return;
        }
        let mut ack_bundle = Vec::with_capacity(24 * dirty_streams.len().min(32));
        for &sid in dirty_streams {
            let st_opt = self.streams.lock().get(&sid).cloned();
            if let Some(st_arc) = st_opt {
                let (cum_seq, sack_mask) = st_arc.lock().ack_tuple();
                ack_bundle.push(FT_STREAM_ACK);
                append_varint(&mut ack_bundle, sid);
                append_varint(&mut ack_bundle, cum_seq);
                ack_bundle.extend_from_slice(&sack_mask.to_be_bytes());
                if ack_bundle.len() >= 1050 {
                    self.transmit_inner_plain(&ack_bundle);
                    ack_bundle.clear();
                }
            }
        }
        if !ack_bundle.is_empty() {
            self.transmit_inner_plain(&ack_bundle);
        }
    }

    fn feed_one_short_packet(&self, datagram: &[u8], dirty_streams: &mut Vec<u64>) {
        let Some((_dcid, pn, _is0rtt, body)) = unpack_short_header_1rtt(datagram, &self.s2c) else {
            return;
        };
        if !self.rx_replay.lock().commit(pn as u64) {
            return;
        }
        if body.is_empty() {
            return;
        }
        match body[0] {
            ENV_PLAIN => self.process_inner_frames(&body[1..], false, dirty_streams),
            ENV_FEC_MEMBER => {
                if body.len() >= 7 {
                    let gid = u32::from_be_bytes([body[1], body[2], body[3], body[4]]);
                    let idx = body[5];
                    let gk = body[6];
                    let inner = &body[7..];
                    self.process_inner_frames(inner, false, dirty_streams);
                    let recovered = self.fec_dec.lock().on_member(gid, idx, gk, inner);
                    if let Some(rec) = recovered {
                        self.process_inner_frames(&rec, true, dirty_streams);
                    }
                }
            }
            _ => {}
        }
    }

    fn process_inner_frames(&self, buf: &[u8], from_fec: bool, dirty_streams: &mut Vec<u64>) {
        let mut pos = 0usize;
        while pos < buf.len() {
            let ft = buf[pos];
            pos += 1;
            if ft == FT_PADDING {
                continue;
            }
            match ft {
                FT_PING => {
                    if pos + 8 > buf.len() {
                        break;
                    }
                    let mut pong = Vec::with_capacity(9);
                    pong.push(FT_PONG);
                    pong.extend_from_slice(&buf[pos..pos + 8]);
                    pos += 8;
                    self.transmit_inner_plain(&pong);
                }
                FT_PONG => {
                    if pos + 8 > buf.len() {
                        break;
                    }
                    let sent_us = u64::from_be_bytes(buf[pos..pos + 8].try_into().unwrap());
                    pos += 8;
                    let now_us = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_micros() as u64;
                    self.last_pong_us.store(now_us.max(1), Ordering::SeqCst);
                    if now_us > sent_us {
                        self.rtt.lock().on_sample(((now_us - sent_us) as f64) / 1000.0);
                    }
                }
                FT_NEW_CONN_ID => {
                    let Some((seq, np)) = decode_varint(buf, pos) else { break };
                    if np + CID_LEN > buf.len() {
                        break;
                    }
                    let mut cid = [0u8; CID_LEN];
                    cid.copy_from_slice(&buf[np..np + CID_LEN]);
                    pos = np + CID_LEN;
                    let mut guard = self.spare_cids.lock();
                    if guard.1.len() < 32 && guard.0.insert(seq) {
                        guard.1.push_back(cid);
                    }
                }
                FT_RETIRE_CONN_ID => {
                    if pos + CID_LEN > buf.len() {
                        break;
                    }
                    pos += CID_LEN;
                }
                FT_CONNECT_TCP => {
                    let Some((_sid, np)) = decode_varint(buf, pos) else { break };
                    let Some((_addr, np2)) = decode_qveil_address(buf, np) else { break };
                    let Some((ilen, np3)) = decode_varint(buf, np2) else { break };
                    let end = np3 + (ilen as usize);
                    if end > buf.len() {
                        break;
                    }
                    pos = end;
                }
                FT_STREAM_DATA => {
                    let Some((sid, np)) = decode_varint(buf, pos) else { break };
                    let Some((seq, np2)) = decode_varint(buf, np) else { break };
                    if np2 >= buf.len() {
                        break;
                    }
                    let flags = buf[np2];
                    let Some((dlen, np3)) = decode_varint(buf, np2 + 1) else { break };
                    let end = np3 + (dlen as usize);
                    if end > buf.len() {
                        break;
                    }
                    let chunk = &buf[np3..end];
                    pos = end;

                    let st_opt = self.streams.lock().get(&sid).cloned();
                    if let Some(st_arc) = st_opt {
                        let mut st = st_arc.lock();
                        let fin = (flags & STREAM_FLAG_FIN) != 0;
                        if seq >= st.rx_next_seq
                            && seq.saturating_sub(st.rx_next_seq) <= 4096
                            && st.rx_ooo.len() < 2048
                            && st.rx_queue.len() < 32 * 1024 * 1024
                        {
                            st.rx_ooo.entry(seq).or_insert_with(|| (chunk.to_vec(), fin));
                            loop {
                                let next_s = st.rx_next_seq;
                                let Some((data, is_fin)) = st.rx_ooo.remove(&next_s) else { break };
                                st.rx_next_seq += 1;
                                if !data.is_empty() {
                                    st.rx_queue.extend(data);
                                }
                                if is_fin {
                                    st.remote_eof = true;
                                }
                            }
                            if let Some(w) = st.read_waker.take() {
                                w.wake();
                            }
                        }
                        drop(st);
                        if !dirty_streams.contains(&sid) {
                            dirty_streams.push(sid);
                        }
                    }
                }
                FT_STREAM_ACK => {
                    let Some((sid, np)) = decode_varint(buf, pos) else { break };
                    let Some((cum_seq, np2)) = decode_varint(buf, np) else { break };
                    if np2 + 4 > buf.len() {
                        break;
                    }
                    let sack = u32::from_be_bytes(buf[np2..np2 + 4].try_into().unwrap());
                    pos = np2 + 4;

                    let st_opt = self.streams.lock().get(&sid).cloned();
                    if let Some(st_arc) = st_opt {
                        let now = Instant::now();
                        let mut fast_retx: Vec<Vec<u8>> = Vec::new();
                        let mut rtt_sample_ms: Option<f64> = None;
                        let mut delivered_count = 0usize;
                        let should_remove_stream: bool;

                        {
                            let mut st = st_arc.lock();
                            let mut highest_acked: Option<u64> = None;
                            let keys: Vec<u64> = st.tx_unacked.keys().copied().collect();
                            for seq in keys {
                                let acked = seq < cum_seq
                                    || (seq > cum_seq
                                        && seq <= cum_seq + 32
                                        && (sack & (1u32 << (seq - cum_seq - 1))) != 0);
                                if acked {
                                    if let Some(seg) = st.tx_unacked.remove(&seq) {
                                        delivered_count += 1;
                                        if seg.retransmits == 0 && rtt_sample_ms.is_none() {
                                            rtt_sample_ms = Some(now.duration_since(seg.sent_at).as_secs_f64() * 1000.0);
                                        }
                                        highest_acked = Some(highest_acked.map_or(seq, |h| h.max(seq)));
                                    }
                                }
                            }
                            // 2-SACK Fast Retransmit (matches official Go `session.go` lines 349-362!)
                            if !self.is_tcp_carrier {
                                if let Some(high) = highest_acked {
                                    for (&seq, seg) in st.tx_unacked.iter_mut() {
                                        if seq < high {
                                            seg.sacked_after = seg.sacked_after.saturating_add(1);
                                            if seg.sacked_after >= 2 && now.duration_since(seg.sent_at) >= Duration::from_millis(8) {
                                                seg.sent_at = now;
                                                seg.retransmits += 1;
                                                seg.sacked_after = 0;
                                                fast_retx.push(seg.wire_frame.clone());
                                            }
                                        } else {
                                            break;
                                        }
                                    }
                                }
                            }
                            if st.tx_unacked.len() < (MAX_UNACKED_SEGS * 3) / 4 {
                                if let Some(w) = st.write_waker.take() {
                                    w.wake();
                                }
                            }
                            should_remove_stream = st.is_fully_done();
                        }

                        if let Some(ms) = rtt_sample_ms {
                            self.rtt.lock().on_sample(ms);
                        }
                        for _ in 0..delivered_count.min(8) {
                            self.record_loss_sample(false);
                        }
                        for raw in fast_retx {
                            self.record_loss_sample(true);
                            self.transmit_inner_block(&raw, true);
                        }
                        if should_remove_stream {
                            self.streams.lock().remove(&sid);
                        }
                    }
                }
                FT_STREAM_RST => {
                    let Some((sid, np)) = decode_varint(buf, pos) else { break };
                    let Some((_code, np2)) = decode_varint(buf, np) else { break };
                    pos = np2;
                    if let Some(st_arc) = self.streams.lock().remove(&sid) {
                        let mut st = st_arc.lock();
                        st.closed = true;
                        st.remote_eof = true;
                        st.tx_unacked.clear();
                        if let Some(w) = st.read_waker.take() {
                            w.wake();
                        }
                        if let Some(w) = st.write_waker.take() {
                            w.wake();
                        }
                    }
                }
                FT_UDP_DATAGRAM => {
                    let Some((fid, np)) = decode_varint(buf, pos) else { break };
                    if np + 4 > buf.len() {
                        break;
                    }
                    let frag_id = u16::from_be_bytes([buf[np], buf[np + 1]]);
                    let frag_idx = buf[np + 2];
                    let frag_total = buf[np + 3];
                    let Some((src_addr, np2)) = decode_qveil_address(buf, np + 4) else { break };
                    let Some((plen, np3)) = decode_varint(buf, np2) else { break };
                    let end = np3 + (plen as usize);
                    if end > buf.len() {
                        break;
                    }
                    let payload = &buf[np3..end];
                    pos = end;

                    let complete_datagram = if frag_total <= 1 {
                        Some(payload.to_vec())
                    } else if frag_total <= 64 && frag_idx < frag_total {
                        let mut frags = self.udp_frags.lock();
                        if frags.len() >= 128 {
                            frags.retain(|_, b| b.created_at.elapsed() < Duration::from_secs(5));
                        }
                        if frags.len() >= 256 && !frags.contains_key(&(fid, frag_id)) {
                            continue;
                        }
                        let bucket = frags.entry((fid, frag_id)).or_insert_with(|| UdpFragBucket {
                            created_at: Instant::now(),
                            total: frag_total,
                            got: 0,
                            parts: vec![None; frag_total as usize],
                        });
                        if bucket.total == frag_total && bucket.parts[frag_idx as usize].is_none() {
                            bucket.parts[frag_idx as usize] = Some(payload.to_vec());
                            bucket.got += 1;
                        }
                        if bucket.got == bucket.total {
                            let b = frags.remove(&(fid, frag_id)).unwrap();
                            let mut full = Vec::new();
                            for part in b.parts.into_iter().flatten() {
                                full.extend_from_slice(&part);
                            }
                            Some(full)
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    if let Some(dgram) = complete_datagram {
                        let closed_flow = {
                            let guard = self.udp_flows.lock();
                            match guard.get(&fid) {
                                Some(tx) => match tx.try_send((dgram, src_addr)) {
                                    Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => false,
                                    Err(mpsc::error::TrySendError::Closed(_)) => true,
                                },
                                None => false,
                            }
                        };
                        if closed_flow {
                            self.udp_flows.lock().remove(&fid);
                        }
                    }
                }
                FT_FEC_PARITY => {
                    if pos + 5 > buf.len() {
                        break;
                    }
                    let gid = u32::from_be_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]);
                    let gk = buf[pos + 4];
                    let Some((plen, np)) = decode_varint(buf, pos + 5) else { break };
                    let end = np + (plen as usize);
                    if end > buf.len() {
                        break;
                    }
                    let xorp = &buf[np..end];
                    pos = end;
                    if !from_fec {
                        let recovered = self.fec_dec.lock().on_parity(gid, gk, xorp);
                        if let Some(rec) = recovered {
                            self.process_inner_frames(&rec, true, dirty_streams);
                        }
                    }
                }
                FT_CONN_CLOSE => {
                    self.mark_closed();
                    break;
                }
                _ => break,
            }
        }
    }

    pub fn open_tcp_stream_with_init(
        self: &Arc<Self>,
        target: &ProxyTargetAddr,
        initial_payload: &[u8],
    ) -> io::Result<BoxedByteStream> {
        if self.is_closed() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "QVeil session closed"));
        }
        let sid = self.next_stream_id.fetch_add(2, Ordering::Relaxed);
        let state = Arc::new(SyncMutex::new(StreamState::new()));
        self.streams.lock().insert(sid, state.clone());

        let init_take = initial_payload.len().min(MAX_CONNECT_INIT_BYTES);
        let init_head = &initial_payload[..init_take];
        let overflow = &initial_payload[init_take..];

        let mut connect_frame = Vec::with_capacity(256 + init_head.len());
        connect_frame.push(FT_CONNECT_TCP);
        append_varint(&mut connect_frame, sid);
        append_qveil_address(&mut connect_frame, target);
        append_varint(&mut connect_frame, init_head.len() as u64);
        connect_frame.extend_from_slice(init_head);
        let padded = pad_inner_frames(connect_frame, 220);

        let mut extra_frames = Vec::new();
        {
            let mut st = state.lock();
            st.tx_next_seq = 1;
            if !self.is_tcp_carrier {
                st.tx_unacked.insert(
                    0,
                    TxUnackedSeg {
                        wire_frame: padded.clone(),
                        sent_at: Instant::now(),
                        retransmits: 0,
                        sacked_after: 0,
                    },
                );
            }
            for chunk in overflow.chunks(1140) {
                let seq = st.tx_next_seq;
                st.tx_next_seq += 1;
                let mut f = Vec::with_capacity(24 + chunk.len());
                f.push(FT_STREAM_DATA);
                append_varint(&mut f, sid);
                append_varint(&mut f, seq);
                f.push(0x00);
                append_varint(&mut f, chunk.len() as u64);
                f.extend_from_slice(chunk);
                if !self.is_tcp_carrier {
                    st.tx_unacked.insert(
                        seq,
                        TxUnackedSeg {
                            wire_frame: f.clone(),
                            sent_at: Instant::now(),
                            retransmits: 0,
                            sacked_after: 0,
                        },
                    );
                }
                extra_frames.push(f);
            }
        }
        self.transmit_inner_block(&padded, true);
        for ef in extra_frames {
            self.transmit_inner_block(&ef, true);
        }

        Ok(Box::new(QVeilTcpStream {
            session: self.clone(),
            stream_id: sid,
            state,
        }))
    }

    pub fn open_tcp_stream(
        self: &Arc<Self>,
        target: &ProxyTargetAddr,
    ) -> io::Result<BoxedByteStream> {
        self.open_tcp_stream_with_init(target, &[])
    }

    pub fn open_udp_flow(self: &Arc<Self>) -> io::Result<Arc<dyn AsyncUdpSession>> {
        if self.is_closed() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "QVeil session closed"));
        }
        let fid = self.next_flow_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(1024);
        self.udp_flows.lock().insert(fid, tx);
        Ok(Arc::new(QVeilUdpSession {
            session: self.clone(),
            flow_id: fid,
            rx: tokio::sync::Mutex::new(rx),
        }))
    }
}

pub struct QVeilTcpStream {
    session: Arc<QVeilClientSession>,
    stream_id: u64,
    state: Arc<SyncMutex<StreamState>>,
}

impl AsyncRead for QVeilTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut st = self.state.lock();
        if !st.rx_queue.is_empty() {
            let to_copy = st.rx_queue.len().min(buf.remaining());
            let (s1, s2) = st.rx_queue.as_slices();
            if s1.len() >= to_copy {
                buf.put_slice(&s1[..to_copy]);
            } else {
                buf.put_slice(s1);
                buf.put_slice(&s2[..to_copy - s1.len()]);
            }
            st.rx_queue.drain(..to_copy);
            return Poll::Ready(Ok(()));
        }
        if st.remote_eof || st.closed || self.session.is_closed() {
            return Poll::Ready(Ok(()));
        }
        st.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for QVeilTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.session.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "QVeil session closed",
            )));
        }
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let is_tcp_outer = self.session.is_tcp_carrier;
        let mut tcp_avail_segs = 16usize;
        if is_tcp_outer {
            if let OuterCarrierTx::Tcp { tx, drain_wakers } = &self.session.carrier {
                if tx.capacity() < 64 {
                    drain_wakers.lock().push(cx.waker().clone());
                    if self.session.is_closed() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "QVeil session closed",
                        )));
                    }
                    if tx.capacity() < 64 {
                        return Poll::Pending;
                    }
                }
                tcp_avail_segs = tx.capacity().saturating_sub(32).clamp(1, 16);
            }
        }
        let max_slice = if is_tcp_outer { 4096usize } else { 1140usize };
        let mut frames_to_send = Vec::new();
        let written: usize;

        {
            let mut st = self.state.lock();
            if st.closed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "QVeil stream closed",
                )));
            }
            if !is_tcp_outer && st.tx_unacked.len() >= MAX_UNACKED_SEGS {
                st.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let avail_segs = if is_tcp_outer {
                tcp_avail_segs
            } else {
                (MAX_UNACKED_SEGS - st.tx_unacked.len()).clamp(1, 64)
            };
            let take = src.len().min(avail_segs * max_slice);
            written = take;

            for chunk in src[..take].chunks(max_slice) {
                let seq = st.tx_next_seq;
                st.tx_next_seq += 1;
                let mut f = Vec::with_capacity(24 + chunk.len());
                f.push(FT_STREAM_DATA);
                append_varint(&mut f, self.stream_id);
                append_varint(&mut f, seq);
                f.push(0x00);
                append_varint(&mut f, chunk.len() as u64);
                f.extend_from_slice(chunk);
                if seq <= 2 {
                    f = pad_inner_frames(f, 180);
                }
                if !is_tcp_outer {
                    st.tx_unacked.insert(
                        seq,
                        TxUnackedSeg {
                            wire_frame: f.clone(),
                            sent_at: Instant::now(),
                            retransmits: 0,
                            sacked_after: 0,
                        },
                    );
                }
                frames_to_send.push(f);
            }
        }
        for f in frames_to_send {
            self.session.transmit_inner_block(&f, true);
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let fin_frame = {
            let mut st = self.state.lock();
            if st.local_fin || st.closed {
                None
            } else {
                st.local_fin = true;
                let seq = st.tx_next_seq;
                st.tx_next_seq += 1;
                let mut f = Vec::with_capacity(16);
                f.push(FT_STREAM_DATA);
                append_varint(&mut f, self.stream_id);
                append_varint(&mut f, seq);
                f.push(STREAM_FLAG_FIN);
                append_varint(&mut f, 0);
                if !self.session.is_tcp_carrier {
                    st.tx_unacked.insert(
                        seq,
                        TxUnackedSeg {
                            wire_frame: f.clone(),
                            sent_at: Instant::now(),
                            retransmits: 0,
                            sacked_after: 0,
                        },
                    );
                }
                Some(f)
            }
        };
        if let Some(f) = fin_frame {
            self.session.transmit_inner_block(&f, true);
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for QVeilTcpStream {
    fn drop(&mut self) {
        let (should_rst, remove_now) = {
            let mut st = self.state.lock();
            if !st.local_fin && !st.closed {
                st.closed = true;
                st.tx_unacked.clear();
                (true, true)
            } else {
                st.rx_queue.clear();
                let done = st.tx_unacked.is_empty() || self.session.is_tcp_carrier;
                if done {
                    st.closed = true;
                }
                (false, done)
            }
        };
        if should_rst && !self.session.is_closed() {
            let mut rst = Vec::with_capacity(12);
            rst.push(FT_STREAM_RST);
            append_varint(&mut rst, self.stream_id);
            append_varint(&mut rst, 0);
            self.session.transmit_inner_plain(&rst);
        }
        if remove_now {
            self.session.streams.lock().remove(&self.stream_id);
        }
    }
}

pub struct QVeilUdpSession {
    session: Arc<QVeilClientSession>,
    flow_id: u64,
    rx: tokio::sync::Mutex<mpsc::Receiver<(Vec<u8>, ProxyTargetAddr)>>,
}

impl AsyncUdpSession for QVeilUdpSession {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a ProxyTargetAddr,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            if self.session.is_closed() {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "QVeil UDP session closed"));
            }
            if payload.len() <= MAX_UDP_SLICE {
                let mut f = Vec::with_capacity(32 + payload.len());
                f.push(FT_UDP_DATAGRAM);
                append_varint(&mut f, self.flow_id);
                f.extend_from_slice(&0u16.to_be_bytes());
                f.push(0);
                f.push(1);
                append_qveil_address(&mut f, target);
                append_varint(&mut f, payload.len() as u64);
                f.extend_from_slice(payload);
                self.session.transmit_inner_block(&f, true);
            } else {
                let total = (payload.len() + MAX_UDP_SLICE - 1) / MAX_UDP_SLICE;
                if total > 64 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "QVeil UDP datagram exceeds 64 slices",
                    ));
                }
                let frag_id = (self.session.frag_seq.fetch_add(1, Ordering::Relaxed) & 0xFFFF) as u16;
                for (idx, chunk) in payload.chunks(MAX_UDP_SLICE).enumerate() {
                    let mut f = Vec::with_capacity(32 + chunk.len());
                    f.push(FT_UDP_DATAGRAM);
                    append_varint(&mut f, self.flow_id);
                    f.extend_from_slice(&frag_id.to_be_bytes());
                    f.push(idx as u8);
                    f.push(total as u8);
                    append_qveil_address(&mut f, target);
                    append_varint(&mut f, chunk.len() as u64);
                    f.extend_from_slice(chunk);
                    self.session.transmit_inner_block(&f, true);
                }
            }
            Ok(())
        })
    }

    fn recv_from<'a>(&'a self) -> BoxFuture<'a, io::Result<(Vec<u8>, ProxyTargetAddr)>> {
        Box::pin(async move {
            let mut guard = self.rx.lock().await;
            guard
                .recv()
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "QVeil UDP flow closed"))
        })
    }
}

impl Drop for QVeilUdpSession {
    fn drop(&mut self) {
        self.session.udp_flows.lock().remove(&self.flow_id);
    }
}

// ============================================================================
// 5. Connection Establishment (Verified Port+DCID Hopping + Buffered TCP Fallback)
// ============================================================================

#[derive(Hash, PartialEq, Eq, Clone)]
struct QVeilPoolKey {
    server_ip: IpAddr,
    base_port: u16,
    pub_key: [u8; 32],
    short_id: [u8; 8],
    sni: String,
    mode: String,
    hop_spec: String,
    ifindex: u32,
}

static QVEIL_POOL: OnceLock<tokio::sync::Mutex<HashMap<QVeilPoolKey, Arc<QVeilClientSession>>>> =
    OnceLock::new();
static QVEIL_DIAL_LOCKS: OnceLock<SyncMutex<HashMap<QVeilPoolKey, Arc<tokio::sync::Mutex<()>>>>> =
    OnceLock::new();

fn session_pool() -> &'static tokio::sync::Mutex<HashMap<QVeilPoolKey, Arc<QVeilClientSession>>> {
    QVEIL_POOL.get_or_init(|| tokio::sync::Mutex::new(HashMap::new()))
}

pub async fn shutdown_qveil_pool() {
    if let Some(pool) = QVEIL_POOL.get() {
        let mut guard = pool.lock().await;
        for (_, sess) in guard.drain() {
            sess.mark_closed();
        }
    }
    if let Some(locks) = QVEIL_DIAL_LOCKS.get() {
        locks.lock().clear();
    }
}

fn extract_node_qveil_params(
    node: &OutboundNodeSpec,
) -> io::Result<([u8; 32], [u8; 8], String, String, String, String, (u64, u64))> {
    let pk_str = node
        .opt("public-key")
        .or_else(|| node.opt("pbk"))
        .or_else(|| node.opt("reality-public-key"))
        .or(node.credential.as_deref())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "QVeil node missing public-key"))?;
    let pub_key = decode_qveil_key32(pk_str)?;

    let sid_str = node
        .opt("short-id")
        .or_else(|| node.opt("sid"))
        .or(node.uuid.as_deref())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "QVeil node missing short-id (sid)"))?;
    let short_id = decode_qveil_short_id(sid_str)?;

    let sni = node
        .sni
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("www.cloudflare.com")
        .to_string();

    let mode_raw = node
        .opt("mode")
        .or_else(|| node.opt("transport-mode"))
        .unwrap_or("auto")
        .to_ascii_lowercase();
    let mode = match mode_raw.as_str() {
        "udp" | "h3" | "quic" => "udp",
        "tcp" | "tls" => "tcp",
        _ => "auto",
    }
    .to_string();

    let fec_mode = node.opt("fec").unwrap_or("auto").to_ascii_lowercase();
    let hop_spec = node
        .opt("hop")
        .or_else(|| node.opt("hop-ports"))
        .unwrap_or("")
        .to_string();
    let hop_interval = parse_hop_interval_ms(node.opt("hop_int").or_else(|| node.opt("hop-interval")));

    Ok((pub_key, short_id, sni, mode, fec_mode, hop_spec, hop_interval))
}

async fn establish_qveil_udp_session(
    server_ip: IpAddr,
    base_port: u16,
    fwmark: Option<u32>,
    pub_key: [u8; 32],
    short_id: [u8; 8],
    sni: &str,
    fec_mode: &str,
    hop_spec: &str,
    hop_interval: (u64, u64),
    timeout_ms: u64,
) -> io::Result<Arc<QVeilClientSession>> {
    let hop_pool = PortHopPool::parse(hop_spec, base_port);
    // Always dial `base_port` FIRST for initial handshake so cloud firewalls (e.g. AWS Security Groups)
    // that only opened `base_port` still succeed in 1 RTT without wasting 1600ms!
    let init_port = base_port;

    let udp = Arc::new(dial_protected_udp(server_ip.is_ipv6(), fwmark)?);
    udp.connect(SocketAddr::new(server_ip, init_port)).await?;

    let mut initial_dcid = [0u8; CID_LEN];
    let mut client_scid = [0u8; CID_LEN];
    rand::thread_rng().fill(&mut initial_dcid);
    rand::thread_rng().fill(&mut client_scid);

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let hs = ClientHandshakeState::initiate(pub_key, short_id, now_ms)?;
    let ch_bytes = build_qveil_client_hello(
        sni,
        &hs.client_random,
        &hs.session_id_token,
        &hs.key_share_0x11ec,
        Some(&client_scid),
        true,
    );
    let split_at = 950.min(ch_bytes.len());
    let p0 = pack_quic_initial_packet(
        &initial_dcid,
        &client_scid,
        0,
        0,
        &ch_bytes[..split_at],
        &initial_dcid,
        "client in",
        1200,
    )?;
    let p1 = pack_quic_initial_packet(
        &initial_dcid,
        &client_scid,
        1,
        split_at as u64,
        &ch_bytes[split_at..],
        &initial_dcid,
        "client in",
        1200,
    )?;

    udp.send(&p0).await?;
    if split_at < ch_bytes.len() {
        udp.send(&p1).await?;
    }

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut srv_chunks: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let mut rx_buf = vec![0u8; 4096];
    let mut early_short_pkts: Vec<Vec<u8>> = Vec::new();
    let mut next_retx = Instant::now() + Duration::from_millis(160);
    let mut retx_attempts = 0u32;
    let mut active_hs_port = init_port;
    let hs_start = Instant::now();

    let (c2s, s2c) = loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "QVeil UDP HTTP/3 handshake timed out",
            ));
        }
        let wait = (deadline - now)
            .min(next_retx.saturating_duration_since(now))
            .max(Duration::from_millis(10));
        match tokio::time::timeout(wait, udp.recv(&mut rx_buf)).await {
            Ok(Ok(n)) if n > 0 => {
                let pkt = &rx_buf[..n];
                if (pkt[0] & 0xC0) == 0x40 {
                    early_short_pkts.push(pkt.to_vec());
                    continue;
                }
                if (pkt[0] & 0xF0) == 0xE0 {
                    continue;
                }
                if let Some((coff, cdata)) = unpack_quic_initial_packet(pkt, &initial_dcid, "server in") {
                    srv_chunks.insert(coff, cdata);
                    let mut contig = Vec::new();
                    let mut cursor = 0u64;
                    while let Some(piece) = srv_chunks.get(&cursor) {
                        contig.extend_from_slice(piece);
                        cursor += piece.len() as u64;
                    }
                    if contig.len() >= 4 {
                        let exp = 4 + (((contig[1] as usize) << 16) | ((contig[2] as usize) << 8) | (contig[3] as usize));
                        if contig.len() >= exp {
                            if let Some((srv_rand, srv_ks)) = parse_tls13_server_hello(&contig) {
                                break hs.finalize(srv_rand, &srv_ks)?;
                            }
                        }
                    }
                }
            }
            Ok(Err(e)) => return Err(e),
            _ => {
                if Instant::now() >= next_retx {
                    retx_attempts += 1;
                    if let Some(ref pool) = hop_pool {
                        let cand_port = if retx_attempts % 2 == 1 {
                            pool.pick_random(active_hs_port)
                        } else {
                            init_port
                        };
                        if cand_port != active_hs_port && udp.connect(SocketAddr::new(server_ip, cand_port)).await.is_ok() {
                            active_hs_port = cand_port;
                        }
                    }
                    let _ = udp.send(&p0).await;
                    if split_at < ch_bytes.len() {
                        let _ = udp.send(&p1).await;
                    }
                    next_retx = Instant::now() + Duration::from_millis(180);
                }
            }
        }
    };
    let init_rtt_ms = hs_start.elapsed().as_secs_f64() * 1000.0;

    // Emit QUIC Long-Header Handshake (`0xE3`) mimic packet before 1-RTT traffic
    let mimic_len = 96 + rand::thread_rng().gen_range(0..32usize);
    if let Ok(hs_mimic) = pack_quic_handshake_mimic_packet(&initial_dcid, &client_scid, 0, mimic_len, &c2s) {
        let _ = udp.send(&hs_mimic).await;
    }

    let (async_tx, mut async_rx) = mpsc::channel::<Vec<u8>>(2048);
    let sess = QVeilClientSession::new(
        c2s,
        s2c,
        initial_dcid,
        OuterCarrierTx::Udp {
            sock: SyncMutex::new(udp.clone()),
            async_tx,
        },
        fec_mode,
    );
    sess.rtt.lock().on_sample(init_rtt_ms);

    // Ordered background UDP overflow writer (prevents out-of-order task spawning under bursts!)
    let sess_overflow = sess.clone();
    tokio::spawn(async move {
        while let Some(pkt) = async_rx.recv().await {
            if sess_overflow.is_closed() {
                break;
            }
            if let OuterCarrierTx::Udp { ref sock, .. } = sess_overflow.carrier {
                let s = sock.lock().clone();
                let _ = s.send(&pkt).await;
            }
        }
    });

    for early in early_short_pkts {
        sess.feed_short_packet(&early);
    }

    let mut cur_reader_stop = spawn_udp_read_loop(udp.clone(), sess.clone());

    // Verified Port + DCID Hopping: probes candidate hop port with authenticated 1-RTT PING first,
    // only switches TX socket if candidate port is reachable (preventing blackholes when cloud SG blocks hop range),
    // and cleanly terminates the old socket reader after a 2.5s drain (zero socket/task leak!).
    if let Some(pool) = hop_pool {
        let sess_hop = sess.clone();
        tokio::spawn(async move {
            let mut cur_port = active_hs_port;
            loop {
                let wait_ms = if hop_interval.1 > hop_interval.0 {
                    rand::thread_rng().gen_range(hop_interval.0..=hop_interval.1)
                } else {
                    hop_interval.0
                };
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
                    _ = sess_hop.close_notify.notified() => break,
                }
                if sess_hop.is_closed() {
                    break;
                }
                let next_port = pool.pick_random(cur_port);
                if next_port == cur_port {
                    continue;
                }
                let Ok(new_udp_raw) = dial_protected_udp(server_ip.is_ipv6(), fwmark) else { continue };
                let new_udp = Arc::new(new_udp_raw);
                if new_udp.connect(SocketAddr::new(server_ip, next_port)).await.is_err() {
                    continue;
                }

                // Probe reachability on `new_udp` before committing path migration!
                let prev_pong = sess_hop.last_pong_us.load(Ordering::SeqCst);
                let new_stop = spawn_udp_read_loop(new_udp.clone(), sess_hop.clone());
                if let Some(ping_pkt) = sess_hop.build_ping_wire_packet() {
                    let _ = new_udp.send(&ping_pkt).await;
                }
                let mut probe_ok = false;
                for _ in 0..10 {
                    tokio::time::sleep(Duration::from_millis(45)).await;
                    if sess_hop.last_pong_us.load(Ordering::SeqCst) != prev_pong {
                        probe_ok = true;
                        break;
                    }
                }
                if !probe_ok {
                    // Candidate hop port is blocked by firewall/SG; close probe reader cleanly and keep working tunnel!
                    new_stop.stop();
                    continue;
                }

                let retired_cid = sess_hop.rotate_peer_dcid();
                if let OuterCarrierTx::Udp { ref sock, .. } = sess_hop.carrier {
                    *sock.lock() = new_udp;
                }
                cur_port = next_port;
                sess_hop.send_ping();

                let old_stop = std::mem::replace(&mut cur_reader_stop, new_stop);
                let s_retire = sess_hop.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(2500)).await;
                    old_stop.stop();
                    if let Some(old_cid) = retired_cid {
                        s_retire.send_retire_cid(old_cid);
                    }
                });
            }
            cur_reader_stop.stop();
        });
    }

    Ok(sess)
}

struct ReaderStopHandle {
    stopped: AtomicBool,
    notify: Notify,
}

impl ReaderStopHandle {
    fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }
}

/// High-throughput batched UDP reader: drains up to 64 ready datagrams per wakeup and coalesces ACKs!
fn spawn_udp_read_loop(udp: Arc<UdpSocket>, sess: Arc<QVeilClientSession>) -> Arc<ReaderStopHandle> {
    let handle = Arc::new(ReaderStopHandle {
        stopped: AtomicBool::new(false),
        notify: Notify::new(),
    });
    let h_loop = handle.clone();
    tokio::spawn(async move {
        let mut slots: Vec<[u8; 2048]> = vec![[0u8; 2048]; 64];
        let mut lens: [usize; 64] = [0; 64];
        loop {
            if h_loop.stopped.load(Ordering::Relaxed) {
                break;
            }
            tokio::select! {
                _ = h_loop.notify.notified() => break,
                _ = sess.close_notify.notified() => break,
                res = udp.recv(&mut slots[0]) => {
                    match res {
                        Ok(n0) if n0 > 0 => {
                            let mut count = 0usize;
                            if (slots[0][0] & 0xC0) == 0x40 {
                                lens[0] = n0;
                                count = 1;
                            }
                            while count < 64 {
                                match udp.try_recv(&mut slots[count]) {
                                    Ok(nx) if nx > 0 => {
                                        if (slots[count][0] & 0xC0) == 0x40 {
                                            lens[count] = nx;
                                            count += 1;
                                        }
                                    }
                                    _ => break,
                                }
                            }
                            if count > 0 {
                                let mut refs: [&[u8]; 64] = [&[]; 64];
                                for i in 0..count {
                                    refs[i] = &slots[i][..lens[i]];
                                }
                                sess.feed_short_packet_batch(&refs[..count]);
                            }
                        }
                        _ => break,
                    }
                }
            }
        }
    });
    handle
}

async fn establish_qveil_tcp_session(
    server_ip: IpAddr,
    base_port: u16,
    fwmark: Option<u32>,
    pub_key: [u8; 32],
    short_id: [u8; 8],
    sni: &str,
) -> io::Result<Arc<QVeilClientSession>> {
    let mut tcp = tokio::time::timeout(
        Duration::from_secs(5),
        dial_protected_tcp(SocketAddr::new(server_ip, base_port), fwmark),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "QVeil TCP dial timeout"))??;

    let mut dcid = [0u8; CID_LEN];
    rand::thread_rng().fill(&mut dcid);
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let hs = ClientHandshakeState::initiate(pub_key, short_id, now_ms)?;

    let ch = build_qveil_client_hello(
        sni,
        &hs.client_random,
        &hs.session_id_token,
        &hs.key_share_0x11ec,
        None,
        false,
    );
    let ch_rec = wrap_tls_record(TLS_RECORD_HANDSHAKE, 0x01, &ch);
    tcp.write_all(&ch_rec).await?;
    tcp.flush().await?;

    let (ct, sh_body) = tokio::time::timeout(Duration::from_secs(5), read_tls_record(&mut tcp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "QVeil TCP ServerHello timeout"))??;
    if ct != TLS_RECORD_HANDSHAKE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "QVeil TCP unexpected TLS record type",
        ));
    }
    let (srv_rand, srv_ks) = parse_tls13_server_hello(&sh_body).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "invalid QVeil TCP ServerHello")
    })?;
    let (c2s, s2c) = hs.finalize(srv_rand, &srv_ks)?;

    // Emit ChangeCipherSpec + decoy Finished ApplicationData (`fin_body[0] &= 0x3F`)
    let fin_len = 64 + rand::thread_rng().gen_range(0..24usize);
    let mut fin_body = vec![0u8; fin_len];
    rand::thread_rng().fill(&mut fin_body[..]);
    fin_body[0] &= 0x3F;
    let mut flight = vec![TLS_RECORD_CCS, 0x03, 0x03, 0x00, 0x01, 0x01];
    flight.extend_from_slice(&wrap_tls_record(TLS_RECORD_APP_DATA, 0x03, &fin_body));
    tcp.write_all(&flight).await?;
    tcp.flush().await?;

    let (rd_raw, mut wr) = tcp.into_split();
    let mut rd = tokio::io::BufReader::with_capacity(64 * 1024, rd_raw);
    let (tx_rec, mut rx_rec) = mpsc::channel::<Vec<u8>>(4096);
    let drain_wakers: Arc<SyncMutex<Vec<Waker>>> = Arc::new(SyncMutex::new(Vec::new()));

    let sess = QVeilClientSession::new(
        c2s,
        s2c,
        dcid,
        OuterCarrierTx::Tcp {
            tx: tx_rec,
            drain_wakers: drain_wakers.clone(),
        },
        "off",
    );

    // Coalesced 64KB TCP batch writer (combines queued TLS records into single write_all syscall!)
    let sess_wr = sess.clone();
    tokio::spawn(async move {
        let mut batch = Vec::with_capacity(64 * 1024);
        while let Some(first) = rx_rec.recv().await {
            batch.clear();
            batch.extend_from_slice(&first);
            while batch.len() < 56 * 1024 {
                let Ok(more) = rx_rec.try_recv() else { break };
                batch.extend_from_slice(&more);
            }
            for w in drain_wakers.lock().drain(..) {
                w.wake();
            }
            if wr.write_all(&batch).await.is_err() {
                sess_wr.mark_closed();
                break;
            }
        }
        for w in drain_wakers.lock().drain(..) {
            w.wake();
        }
    });

    // Buffered 64KB TCP reader with ACK coalescing
    let sess_rd = sess.clone();
    tokio::spawn(async move {
        loop {
            match read_tls_record(&mut rd).await {
                Ok((ct, rec)) => {
                    if ct == TLS_RECORD_APP_DATA
                        && rec.len() >= 1 + CID_LEN + 20
                        && (rec[0] & 0xC0) == 0x40
                    {
                        sess_rd.feed_short_packet(&rec);
                    }
                }
                Err(_) => {
                    sess_rd.mark_closed();
                    break;
                }
            }
        }
    });

    Ok(sess)
}

pub async fn get_or_establish_qveil_session(
    node: &OutboundNodeSpec,
    server_ip: IpAddr,
    fwmark: Option<u32>,
) -> io::Result<Arc<QVeilClientSession>> {
    let (pub_key, short_id, sni, mode, fec_mode, hop_spec, hop_interval) = extract_node_qveil_params(node)?;
    let key = QVeilPoolKey {
        server_ip,
        base_port: node.port,
        pub_key,
        short_id,
        sni: sni.clone(),
        mode: mode.clone(),
        hop_spec: hop_spec.clone(),
        ifindex: crate::carriers::get_windows_outbound_ifindex(),
    };

    {
        let mut pool = session_pool().lock().await;
        if let Some(existing) = pool.get(&key) {
            if !existing.is_closed() {
                return Ok(existing.clone());
            }
            pool.remove(&key);
        }
    }

    let dial_lock = {
        let locks = QVEIL_DIAL_LOCKS.get_or_init(|| SyncMutex::new(HashMap::new()));
        let mut g = locks.lock();
        if g.len() >= 128 {
            g.retain(|_, arc| Arc::strong_count(arc) > 1);
            if g.len() >= 128 {
                g.clear();
            }
        }
        g.entry(key.clone())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    };
    let _dial_guard = dial_lock.lock().await;

    {
        let mut pool = session_pool().lock().await;
        if let Some(existing) = pool.get(&key) {
            if !existing.is_closed() {
                return Ok(existing.clone());
            }
            pool.remove(&key);
        }
    }

    let timeout_ms = node
        .opt("udp-timeout-ms")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(1400);

    let sess = match mode.as_str() {
        "tcp" => {
            establish_qveil_tcp_session(server_ip, node.port, fwmark, pub_key, short_id, &sni).await?
        }
        "udp" => {
            establish_qveil_udp_session(
                server_ip,
                node.port,
                fwmark,
                pub_key,
                short_id,
                &sni,
                &fec_mode,
                &hop_spec,
                hop_interval,
                timeout_ms,
            )
            .await?
        }
        _ => {
            match establish_qveil_udp_session(
                server_ip,
                node.port,
                fwmark,
                pub_key,
                short_id,
                &sni,
                &fec_mode,
                &hop_spec,
                hop_interval,
                timeout_ms,
            )
            .await
            {
                Ok(s) => s,
                Err(_) => {
                    establish_qveil_tcp_session(server_ip, node.port, fwmark, pub_key, short_id, &sni)
                        .await?
                }
            }
        }
    };

    {
        let mut pool = session_pool().lock().await;
        if pool.len() >= 32 {
            pool.retain(|_, s| !s.is_closed());
        }
        pool.insert(key, sess.clone());
    }
    Ok(sess)
}

pub async fn connect_qveil_tcp_stream_with_init(
    node: &OutboundNodeSpec,
    server_ip: IpAddr,
    fwmark: Option<u32>,
    target: &ProxyTargetAddr,
    initial_payload: &[u8],
) -> io::Result<BoxedByteStream> {
    let sess = get_or_establish_qveil_session(node, server_ip, fwmark).await?;
    sess.open_tcp_stream_with_init(target, initial_payload)
}

pub async fn connect_qveil_tcp_stream(
    node: &OutboundNodeSpec,
    server_ip: IpAddr,
    fwmark: Option<u32>,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    connect_qveil_tcp_stream_with_init(node, server_ip, fwmark, target, &[]).await
}

pub async fn establish_qveil_session_over_stream(
    mut stream: BoxedByteStream,
    node: &OutboundNodeSpec,
) -> io::Result<Arc<QVeilClientSession>> {
    let (pub_key, short_id, sni, _, _, _, _) = extract_node_qveil_params(node)?;
    let mut dcid = [0u8; CID_LEN];
    rand::thread_rng().fill(&mut dcid);
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let hs = ClientHandshakeState::initiate(pub_key, short_id, now_ms)?;

    let ch = build_qveil_client_hello(
        &sni,
        &hs.client_random,
        &hs.session_id_token,
        &hs.key_share_0x11ec,
        None,
        false,
    );
    let ch_rec = wrap_tls_record(TLS_RECORD_HANDSHAKE, 0x01, &ch);
    stream.write_all(&ch_rec).await?;
    stream.flush().await?;

    let (ct, sh_body) = tokio::time::timeout(Duration::from_secs(5), read_tls_record(&mut stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "QVeil chained TCP ServerHello timeout"))??;
    if ct != TLS_RECORD_HANDSHAKE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "QVeil chained TCP unexpected TLS record type",
        ));
    }
    let (srv_rand, srv_ks) = parse_tls13_server_hello(&sh_body).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "invalid QVeil chained TCP ServerHello")
    })?;
    let (c2s, s2c) = hs.finalize(srv_rand, &srv_ks)?;

    let fin_len = 64 + rand::thread_rng().gen_range(0..24usize);
    let mut fin_body = vec![0u8; fin_len];
    rand::thread_rng().fill(&mut fin_body[..]);
    fin_body[0] &= 0x3F;
    let mut flight = vec![TLS_RECORD_CCS, 0x03, 0x03, 0x00, 0x01, 0x01];
    flight.extend_from_slice(&wrap_tls_record(TLS_RECORD_APP_DATA, 0x03, &fin_body));
    stream.write_all(&flight).await?;
    stream.flush().await?;

    let (rd_raw, mut wr) = tokio::io::split(stream);
    let mut rd = tokio::io::BufReader::with_capacity(64 * 1024, rd_raw);
    let (tx_rec, mut rx_rec) = mpsc::channel::<Vec<u8>>(4096);
    let drain_wakers: Arc<SyncMutex<Vec<Waker>>> = Arc::new(SyncMutex::new(Vec::new()));

    let sess = QVeilClientSession::new(
        c2s,
        s2c,
        dcid,
        OuterCarrierTx::Tcp {
            tx: tx_rec,
            drain_wakers: drain_wakers.clone(),
        },
        "off",
    );

    let sess_wr = sess.clone();
    tokio::spawn(async move {
        let mut batch = Vec::with_capacity(64 * 1024);
        while let Some(first) = rx_rec.recv().await {
            batch.clear();
            batch.extend_from_slice(&first);
            while batch.len() < 56 * 1024 {
                let Ok(more) = rx_rec.try_recv() else { break };
                batch.extend_from_slice(&more);
            }
            for w in drain_wakers.lock().drain(..) {
                w.wake();
            }
            if wr.write_all(&batch).await.is_err() {
                sess_wr.mark_closed();
                break;
            }
        }
        for w in drain_wakers.lock().drain(..) {
            w.wake();
        }
    });

    let sess_rd = sess.clone();
    tokio::spawn(async move {
        loop {
            match read_tls_record(&mut rd).await {
                Ok((ct, rec)) => {
                    if ct == TLS_RECORD_APP_DATA
                        && rec.len() >= 1 + CID_LEN + 20
                        && (rec[0] & 0xC0) == 0x40
                    {
                        sess_rd.feed_short_packet(&rec);
                    }
                }
                Err(_) => {
                    sess_rd.mark_closed();
                    break;
                }
            }
        }
    });

    Ok(sess)
}

pub async fn connect_qveil_over_stream_with_init(
    pre_tcp: BoxedByteStream,
    node: &OutboundNodeSpec,
    target: &ProxyTargetAddr,
    initial_payload: &[u8],
) -> io::Result<BoxedByteStream> {
    let sess = establish_qveil_session_over_stream(pre_tcp, node).await?;
    sess.open_tcp_stream_with_init(target, initial_payload)
}

pub async fn open_qveil_udp_session(
    node: &OutboundNodeSpec,
    server_ip: IpAddr,
    fwmark: Option<u32>,
) -> io::Result<Arc<dyn AsyncUdpSession>> {
    let sess = get_or_establish_qveil_session(node, server_ip, fwmark).await?;
    sess.open_udp_flow()
}

// ============================================================================
// 6. Wire-Level Unit & Loopback Server Tests (UDP QUIC v1 + TCP Fallback)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quic_mux::{OutboundProtocolKind, QuicVersionPolicy};
    use crate::pqc_tls::PqcPolicy;
    use fips203::traits::Encaps;
    use tokio::net::TcpListener;

    fn mock_server_accept_client_hello(
        srv_static_sk: &X25519Secret,
        expected_sid: [u8; 8],
        hs: &[u8],
    ) -> ([u8; 32], Vec<u8>, TrafficCipherSuite, TrafficCipherSuite) {
        assert_eq!(hs[0], 0x01);
        let msg_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
        let cli_rand: [u8; 32] = hs[6..38].try_into().unwrap();
        assert_eq!(hs[38], 32);
        let sid_tok: [u8; 32] = hs[39..71].try_into().unwrap();

        let cs_len = u16::from_be_bytes([hs[71], hs[72]]) as usize;
        let comp_pos = 73 + cs_len;
        let comp_len = hs[comp_pos] as usize;
        let mut pos = comp_pos + 1 + comp_len;
        let ext_total = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
        pos += 2;
        let end_ext = pos + ext_total;
        assert_eq!(end_ext, 4 + msg_len);

        let mut cli_ks = Vec::new();
        while pos + 4 <= end_ext {
            let et = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
            let el = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
            pos += 4;
            let ed = &hs[pos..pos + el];
            pos += el;
            if et == 0x0033 {
                let mut kp = 2usize;
                while kp + 4 <= ed.len() {
                    let g = u16::from_be_bytes([ed[kp], ed[kp + 1]]);
                    let kl = u16::from_be_bytes([ed[kp + 2], ed[kp + 3]]) as usize;
                    kp += 4;
                    if g == TLS_GROUP_X25519_MLKEM768 {
                        cli_ks = ed[kp..kp + kl].to_vec();
                    }
                    kp += kl;
                }
            }
        }
        assert_eq!(cli_ks.len(), CLIENT_KEY_SHARE_LEN);

        let cli_eph_pk_arr: [u8; 32] = cli_ks[1184..1216].try_into().unwrap();
        let ss_auth = srv_static_sk.diffie_hellman(&X25519Public::from(cli_eph_pk_arr));
        let hk_auth = Hkdf::<Sha256>::new(Some(&cli_rand), ss_auth.as_bytes());
        let mut auth_key = [0u8; 32];
        hk_auth.expand(b"qveil/reality-h3/auth-v1", &mut auth_key).unwrap();

        let mut iv_h = Sha256::new();
        iv_h.update(b"qveil/auth-iv/");
        iv_h.update(&cli_rand);
        iv_h.update(&cli_eph_pk_arr);
        let auth_nonce = &iv_h.finalize()[..12];
        let aad_hash = Sha256::digest(&cli_ks);

        let mut open_tok = sid_tok.to_vec();
        <Aes256Gcm as AeadKeyInit>::new_from_slice(&auth_key)
            .unwrap()
            .decrypt_in_place(AesNonce::from_slice(auth_nonce), &aad_hash, &mut open_tok)
            .expect("QVeil SessionIDToken must authenticate!");
        assert_eq!(&open_tok[8..16], &expected_sid);

        let ek = ml_kem_768::EncapsKey::try_from_bytes(cli_ks[..1184].try_into().unwrap()).unwrap();
        let (ss_pq, ct_pq) = ek.try_encaps().unwrap();
        let srv_eph_sk = X25519Secret::random_from_rng(rand::thread_rng());
        let srv_eph_pk = X25519Public::from(&srv_eph_sk);
        let ss_ecdhe = srv_eph_sk.diffie_hellman(&X25519Public::from(cli_eph_pk_arr));

        let mut srv_rand = [0u8; 32];
        rand::thread_rng().fill(&mut srv_rand);
        let mut srv_ks = Vec::with_capacity(SERVER_KEY_SHARE_LEN);
        srv_ks.extend_from_slice(&ct_pq.into_bytes());
        srv_ks.extend_from_slice(srv_eph_pk.as_bytes());

        let mut th = Sha256::new();
        th.update(&cli_rand);
        th.update(&sid_tok);
        th.update(&cli_ks);
        th.update(&srv_rand);
        th.update(&srv_ks);
        let transcript = th.finalize();

        let mut ikm = Vec::with_capacity(96);
        ikm.extend_from_slice(&ss_pq.into_bytes());
        ikm.extend_from_slice(ss_ecdhe.as_bytes());
        ikm.extend_from_slice(ss_auth.as_bytes());
        let hk = Hkdf::<Sha256>::new(Some(&transcript), &ikm);
        let mut master = [0u8; 32];
        hk.expand(b"qveil/1rtt-pq-hybrid-master", &mut master).unwrap();

        let c2s = TrafficCipherSuite::derive(&master, "c2s-1rtt").unwrap();
        let s2c = TrafficCipherSuite::derive(&master, "s2c-1rtt").unwrap();

        // Build ServerHello
        let ext_vers = [0x00u8, 0x2b, 0x00, 0x02, 0x03, 0x04];
        let mut ext_ks = Vec::with_capacity(8 + srv_ks.len());
        ext_ks.extend_from_slice(&0x0033u16.to_be_bytes());
        ext_ks.extend_from_slice(&((srv_ks.len() + 4) as u16).to_be_bytes());
        ext_ks.extend_from_slice(&TLS_GROUP_X25519_MLKEM768.to_be_bytes());
        ext_ks.extend_from_slice(&(srv_ks.len() as u16).to_be_bytes());
        ext_ks.extend_from_slice(&srv_ks);

        let exts_len = ext_vers.len() + ext_ks.len();
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&srv_rand);
        body.push(32);
        body.extend_from_slice(&sid_tok);
        body.extend_from_slice(&[0x13, 0x02, 0x00]);
        body.extend_from_slice(&(exts_len as u16).to_be_bytes());
        body.extend_from_slice(&ext_vers);
        body.extend_from_slice(&ext_ks);

        let mut sh = vec![
            0x02,
            ((body.len() >> 16) & 0xFF) as u8,
            ((body.len() >> 8) & 0xFF) as u8,
            (body.len() & 0xFF) as u8,
        ];
        sh.extend_from_slice(&body);
        (srv_rand, sh, c2s, s2c)
    }

    fn make_test_node(port: u16, pk_b64: &str, sid_hex: &str, mode: &str) -> OutboundNodeSpec {
        let mut extra = BTreeMap::new();
        extra.insert("public-key".to_string(), pk_b64.to_string());
        extra.insert("short-id".to_string(), sid_hex.to_string());
        extra.insert("mode".to_string(), mode.to_string());
        extra.insert("udp-timeout-ms".to_string(), "350".to_string());
        OutboundNodeSpec {
            name: "QVeil-Test".to_string(),
            kind: OutboundProtocolKind::QVeil,
            server: "127.0.0.1".to_string(),
            port,
            cipher: None,
            username: None,
            credential: Some(pk_b64.to_string()),
            uuid: None,
            tls: true,
            sni: Some("www.cloudflare.com".to_string()),
            skip_cert_verify: false,
            ws_path: None,
            pqc: PqcPolicy::True,
            quic_version: QuicVersionPolicy::V1,
            quic_bit_greasing: true,
            dplpmtud_dontfrag: true,
            h2_ext_priority: true,
            extra,
        }
    }

    #[tokio::test]
    async fn test_qveil_udp_quic_mimic_tcp_and_udp_multiplex_roundtrip() {
        let srv_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = srv_udp.local_addr().unwrap().port();
        let srv_sk = X25519Secret::random_from_rng(rand::thread_rng());
        let srv_pk = X25519Public::from(&srv_sk);
        let pk_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(srv_pk.as_bytes());
        let sid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let sid_hex = hex::encode(sid);

        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let mut chunks = BTreeMap::new();
            let mut init_dcid = [0u8; 8];
            let (cli_sa, _sr, sh, c2s, s2c) = loop {
                let (n, sa) = srv_udp.recv_from(&mut buf).await.unwrap();
                init_dcid.copy_from_slice(&buf[6..14]);
                if let Some((off, data)) = unpack_quic_initial_packet(&buf[..n], &[], "client in") {
                    chunks.insert(off, data);
                    let mut all = Vec::new();
                    let mut cur = 0u64;
                    while let Some(p) = chunks.get(&cur) {
                        all.extend_from_slice(p);
                        cur += p.len() as u64;
                    }
                    if all.len() >= 4 {
                        let exp = 4 + (((all[1] as usize) << 16) | ((all[2] as usize) << 8) | (all[3] as usize));
                        if all.len() >= exp {
                            let r = mock_server_accept_client_hello(&srv_sk, sid, &all); break (sa, r.0, r.1, r.2, r.3);
                        }
                    }
                }
            };
            let srv_scid = [0xAAu8; 8];
            let p0 = pack_quic_initial_packet(&[0xBB; 8], &srv_scid, 0, 0, &sh[..900], &init_dcid, "server in", 1200).unwrap();
            let p1 = pack_quic_initial_packet(&[0xBB; 8], &srv_scid, 1, 900, &sh[900..], &init_dcid, "server in", 1200).unwrap();
            srv_udp.send_to(&p0, cli_sa).await.unwrap();
            srv_udp.send_to(&p1, cli_sa).await.unwrap();

            let mut srv_pn = 1u32;
            loop {
                let Ok((n, sa)) = srv_udp.recv_from(&mut buf).await else { break };
                if (buf[0] & 0xC0) != 0x40 {
                    continue;
                }
                let Some((_dcid, _pn, _, plain)) = unpack_short_header_1rtt(&buf[..n], &c2s) else { continue };
                if plain.is_empty() || plain[0] != ENV_PLAIN {
                    continue;
                }
                let inner = &plain[1..];
                let mut pos = 0;
                while pos < inner.len() {
                    let ft = inner[pos];
                    pos += 1;
                    if ft == FT_PADDING {
                        continue;
                    }
                    if ft == FT_CONNECT_TCP {
                        let (stream_id, np) = decode_varint(inner, pos).unwrap();
                        let (_dst, np2) = decode_qveil_address(inner, np).unwrap();
                        let (ilen, np3) = decode_varint(inner, np2).unwrap();
                        pos = np3 + (ilen as usize);
                        // ACK seq 0
                        let mut ack = vec![ENV_PLAIN, FT_STREAM_ACK];
                        append_varint(&mut ack, stream_id);
                        append_varint(&mut ack, 1);
                        ack.extend_from_slice(&0u32.to_be_bytes());
                        let out = pack_short_header_1rtt(init_dcid, srv_pn, &ack, &s2c, false).unwrap();
                        srv_pn += 1;
                        let _ = srv_udp.send_to(&out, sa).await;
                    } else if ft == FT_STREAM_DATA {
                        let (stream_id, np) = decode_varint(inner, pos).unwrap();
                        let (seq, np2) = decode_varint(inner, np).unwrap();
                        let _flags = inner[np2];
                        let (dlen, np3) = decode_varint(inner, np2 + 1).unwrap();
                        let data = &inner[np3..np3 + (dlen as usize)];
                        pos = np3 + (dlen as usize);

                        let mut resp = vec![ENV_PLAIN, FT_STREAM_DATA];
                        append_varint(&mut resp, stream_id);
                        append_varint(&mut resp, 0);
                        resp.push(STREAM_FLAG_SYN_OK);
                        let echo = format!("QVEIL_OK:{}", String::from_utf8_lossy(data));
                        append_varint(&mut resp, echo.len() as u64);
                        resp.extend_from_slice(echo.as_bytes());
                        resp.push(FT_STREAM_ACK);
                        append_varint(&mut resp, stream_id);
                        append_varint(&mut resp, seq + 1);
                        resp.extend_from_slice(&0u32.to_be_bytes());
                        let out = pack_short_header_1rtt(init_dcid, srv_pn, &resp, &s2c, false).unwrap();
                        srv_pn += 1;
                        let _ = srv_udp.send_to(&out, sa).await;
                    } else if ft == FT_UDP_DATAGRAM {
                        let (fid, np) = decode_varint(inner, pos).unwrap();
                        let (dst, np2) = decode_qveil_address(inner, np + 4).unwrap();
                        let (plen, np3) = decode_varint(inner, np2).unwrap();
                        let pl = &inner[np3..np3 + (plen as usize)];
                        pos = np3 + (plen as usize);


                        let mut reply_pl = b"UDP:".to_vec();
                        reply_pl.extend_from_slice(pl);
                        let mut clean = vec![ENV_PLAIN, FT_UDP_DATAGRAM];
                        append_varint(&mut clean, fid);
                        clean.extend_from_slice(&[0, 0, 0, 1]);
                        append_qveil_address(&mut clean, &dst);
                        append_varint(&mut clean, reply_pl.len() as u64);
                        clean.extend_from_slice(&reply_pl);
                        let out = pack_short_header_1rtt(init_dcid, srv_pn, &clean, &s2c, false).unwrap();
                        srv_pn += 1;
                        let _ = srv_udp.send_to(&out, sa).await;
                    } else {
                        break;
                    }
                }
            }
        });

        let node = make_test_node(port, &pk_b64, &sid_hex, "udp");
        let dst = ProxyTargetAddr::Domain("example.com".to_string(), 443);
        let mut tcp_s = connect_qveil_tcp_stream(&node, "127.0.0.1".parse().unwrap(), None, &dst)
            .await
            .unwrap();
        tcp_s.write_all(b"PING_PQ").await.unwrap();
        let mut rbuf = [0u8; 64];
        let n = tcp_s.read(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf[..n], b"QVEIL_OK:PING_PQ");

        let udp_s = open_qveil_udp_session(&node, "127.0.0.1".parse().unwrap(), None)
            .await
            .unwrap();
        udp_s.send_to(b"DNS_Q", &dst).await.unwrap();
        let (udp_rx, udp_src) = udp_s.recv_from().await.unwrap();
        assert_eq!(udp_src, dst);
        assert_eq!(udp_rx, b"UDP:DNS_Q");
    }

    #[tokio::test]
    async fn test_qveil_auto_falls_back_to_tcp_tls13_when_udp_blocked() {
        // Bind ONLY a TCP listener (no UDP responder on this port!) so `mode=auto` triggers TCP fallback!
        let tcp_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp_ln.local_addr().unwrap().port();
        let srv_sk = X25519Secret::random_from_rng(rand::thread_rng());
        let srv_pk = X25519Public::from(&srv_sk);
        let pk_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(srv_pk.as_bytes());
        let sid = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11];
        let sid_hex = hex::encode(sid);

        tokio::spawn(async move {
            let (mut sock, _) = tcp_ln.accept().await.unwrap();
            let (ct, ch_body) = read_tls_record(&mut sock).await.unwrap();
            assert_eq!(ct, TLS_RECORD_HANDSHAKE);
            let (_sr, sh, c2s, s2c) = mock_server_accept_client_hello(&srv_sk, sid, &ch_body);

            let mut flight = wrap_tls_record(TLS_RECORD_HANDSHAKE, 0x03, &sh);
            flight.extend_from_slice(&[TLS_RECORD_CCS, 0x03, 0x03, 0x00, 0x01, 0x01]);
            let mut decoy = vec![0x12u8; 400];
            decoy[0] &= 0x3F;
            flight.extend_from_slice(&wrap_tls_record(TLS_RECORD_APP_DATA, 0x03, &decoy));
            sock.write_all(&flight).await.unwrap();

            let mut srv_pn = 1u32;
            while let Ok((rct, rbody)) = read_tls_record(&mut sock).await {
                if rct != TLS_RECORD_APP_DATA || rbody.len() < 29 || (rbody[0] & 0xC0) != 0x40 {
                    continue;
                }
                let Some((dcid, _, _, plain)) = unpack_short_header_1rtt(&rbody, &c2s) else { continue };
                if plain.is_empty() || plain[0] != ENV_PLAIN {
                    continue;
                }
                let inner = &plain[1..];
                let mut pos = 0;
                while pos < inner.len() {
                    let ft = inner[pos];
                    pos += 1;
                    if ft == FT_PADDING {
                        continue;
                    }
                    if ft == FT_STREAM_DATA {
                        let (stream_id, np) = decode_varint(inner, pos).unwrap();
                        let (_seq, np2) = decode_varint(inner, np).unwrap();
                        let (dlen, np3) = decode_varint(inner, np2 + 1).unwrap();
                        let data = &inner[np3..np3 + (dlen as usize)];
                        let mut resp = vec![ENV_PLAIN, FT_STREAM_DATA];
                        append_varint(&mut resp, stream_id);
                        append_varint(&mut resp, 0);
                        resp.push(STREAM_FLAG_SYN_OK);
                        let msg = format!("TCP_FALLBACK_OK:{}", String::from_utf8_lossy(data));
                        append_varint(&mut resp, msg.len() as u64);
                        resp.extend_from_slice(msg.as_bytes());
                        let pkt = pack_short_header_1rtt(dcid, srv_pn, &resp, &s2c, false).unwrap();
                        srv_pn += 1;
                        let rec = wrap_tls_record(TLS_RECORD_APP_DATA, 0x03, &pkt);
                        sock.write_all(&rec).await.unwrap();
                        break;
                    } else if ft == FT_CONNECT_TCP {
                        let (_sid_v, np) = decode_varint(inner, pos).unwrap();
                        let (_dst, np2) = decode_qveil_address(inner, np).unwrap();
                        let (ilen, np3) = decode_varint(inner, np2).unwrap();
                        pos = np3 + (ilen as usize);
                    } else {
                        break;
                    }
                }
            }
        });

        let node = make_test_node(port, &pk_b64, &sid_hex, "auto");
        let dst = ProxyTargetAddr::Domain("cloudflare.com".to_string(), 443);
        let mut s = connect_qveil_tcp_stream(&node, "127.0.0.1".parse().unwrap(), None, &dst)
            .await
            .unwrap();
        s.write_all(b"HELLO_TCP").await.unwrap();
        let mut out = [0u8; 64];
        let n = s.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"TCP_FALLBACK_OK:HELLO_TCP");
    }

    #[tokio::test]
    async fn test_qveil_high_throughput_16mb_transfer_and_zero_stream_leak() {
        let srv_sk = X25519Secret::from([0x77u8; 32]);
        let srv_pk = X25519Public::from(&srv_sk);
        let pk_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(srv_pk.as_bytes());
        let expected_sid: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];

        let srv_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_port = srv_udp.local_addr().unwrap().port();

        let srv_u = srv_udp.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let mut ch_parts: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
            let mut init_dcid = [0u8; 8];
            let (c2s, s2c) = loop {
                let (n, cli_addr) = srv_u.recv_from(&mut buf).await.unwrap();
                let pkt = &buf[..n];
                init_dcid.copy_from_slice(&pkt[6..14]);
                if let Some((off, cdata)) = unpack_quic_initial_packet(pkt, &init_dcid, "client in") {
                    ch_parts.insert(off, cdata);
                    let mut full = Vec::new();
                    let mut cur = 0u64;
                    while let Some(p) = ch_parts.get(&cur) {
                        full.extend_from_slice(p);
                        cur += p.len() as u64;
                    }
                    if full.len() >= 4 {
                        let exp = 4 + (((full[1] as usize) << 16) | ((full[2] as usize) << 8) | (full[3] as usize));
                        if full.len() >= exp {
                            let (_, sh, cli_c2s, cli_s2c) = mock_server_accept_client_hello(&srv_sk, expected_sid, &full);
                            let s0 = pack_quic_initial_packet(&[0x11; 8], &init_dcid, 0, 0, &sh[..600], &init_dcid, "server in", 1200).unwrap();
                            let s1 = pack_quic_initial_packet(&[0x11; 8], &init_dcid, 1, 600, &sh[600..], &init_dcid, "server in", 1200).unwrap();
                            srv_u.send_to(&s0, cli_addr).await.unwrap();
                            srv_u.send_to(&s1, cli_addr).await.unwrap();
                            break (cli_c2s, cli_s2c);
                        }
                    }
                }
            };

            // Server sends 16 MiB downlink stream once client opens FT_CONNECT_TCP (with coalesced init data!)
            let total_down: usize = 16 * 1024 * 1024;
            let mut srv_pn = 1u32;
            loop {
                let Ok((n, peer)) = srv_u.recv_from(&mut buf).await else { break };
                let pkt = &buf[..n];
                if (pkt[0] & 0xC0) != 0x40 {
                    continue;
                }
                if let Some((_, _, _, plain)) = unpack_short_header_1rtt(pkt, &c2s) {
                    if plain.len() > 1 && plain[0] == ENV_PLAIN && plain[1] == FT_CONNECT_TCP {
                        let (sid, np) = decode_varint(&plain[1..], 1).unwrap();
                        let (_t, np2) = decode_qveil_address(&plain[1..], np).unwrap();
                        let (ilen, np3) = decode_varint(&plain[1..], np2).unwrap();
                        assert_eq!(&plain[1 + np3..1 + np3 + (ilen as usize)], b"GET /16mb HTTP/1.1\r\n\r\n");

                        // Ack seq=0
                        let mut ack = vec![ENV_PLAIN, FT_STREAM_ACK];
                        append_varint(&mut ack, sid);
                        append_varint(&mut ack, 1);
                        ack.extend_from_slice(&0u32.to_be_bytes());
                        let apkt = pack_short_header_1rtt(init_dcid, srv_pn, &ack, &s2c, false).unwrap();
                        srv_pn += 1;
                        srv_u.send_to(&apkt, peer).await.unwrap();

                        // Stream 16 MiB in 1140B 1-RTT chunks with realistic pacing bursts of 128 packets
                        let payload_block = [0xABu8; 1140];
                        let mut sent = 0usize;
                        let mut seq = 0u64;
                        while sent < total_down {
                            let take = (total_down - sent).min(1140);
                            let is_last = sent + take >= total_down;
                            let mut inner = Vec::with_capacity(24 + take);
                            inner.push(ENV_PLAIN);
                            inner.push(FT_STREAM_DATA);
                            append_varint(&mut inner, sid);
                            append_varint(&mut inner, seq);
                            inner.push(if is_last { STREAM_FLAG_FIN } else { 0 });
                            append_varint(&mut inner, take as u64);
                            inner.extend_from_slice(&payload_block[..take]);
                            let dpkt = pack_short_header_1rtt(init_dcid, srv_pn, &inner, &s2c, false).unwrap();
                            srv_pn += 1;
                            srv_u.send_to(&dpkt, peer).await.unwrap();
                            sent += take;
                            seq += 1;
                            if seq % 128 == 0 {
                                tokio::task::yield_now().await;
                            }
                        }
                        break;
                    }
                }
            }
        });

        let mut node = make_test_node(srv_port, &pk_b64, "0123456789abcdef", "auto");
        node.sni = Some("www.microsoft.com".to_string());
        node.extra.insert("fec".to_string(), "auto".to_string());
        node.extra.insert("hop".to_string(), "37500-41499".to_string());

        let t0 = Instant::now();
        let mut stream = connect_qveil_tcp_stream_with_init(
            &node,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            None,
            &ProxyTargetAddr::Domain("speed.cloudflare.com".to_string(), 443),
            b"GET /16mb HTTP/1.1\r\n\r\n",
        )
        .await
        .unwrap();

        let mut received = 0usize;
        let mut rbuf = vec![0u8; 65536];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut rbuf))
                .await
                .expect("16MB QVeil transfer must not stall!")
                .unwrap();
            if n == 0 {
                break;
            }
            received += n;
        }
        stream.shutdown().await.unwrap();
        drop(stream);

        let elapsed = t0.elapsed().as_secs_f64();
        let mbps = (received as f64 * 8.0) / (elapsed * 1_000_000.0);
        println!("[QVEIL BENCH] Transferred 16 MiB in {:.3}s ({:.1} Mbps) with 8MB socket buffer + coalesced ACKs!", elapsed, mbps);
        assert_eq!(received, 16 * 1024 * 1024);
        assert!(mbps > 150.0, "QVeil throughput too low: {mbps:.1} Mbps");
    }
}
