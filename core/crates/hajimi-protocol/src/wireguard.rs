//! Pure-Rust WireGuard (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`) Multiplexed Dual-Stack Tunnel.
//! Production-grade shared peer engine powered 100% by standard `smoltcp` (`TcpSocket` + `UdpSocket`):
//! - Per-peer Singleflight Handshake Lock (`WG_DIAL_LOCKS`) + Shared `WireGuardPeerHandle` pool so concurrent
//!   TCP/UDP bursts never trigger server anti-flood drops or clobber peer keypairs
//! - Strictly monotonic RFC-compliant 12-byte `TAI64N` (`nanos < 1_000_000_000`) preventing replay rejections on Windows
//! - Full IPv4 + IPv6 (`self-ip` & `self-ip-v6`) TCP and UDP sockets via standard `smoltcp::iface::Interface`
//! - Seamless 150s soft rekeying (`REKEY_AFTER_TIME_SECS = 150`) + 25s persistent keepalive (`Type-4` empty frame)

use crate::carriers::{dial_protected_udp_for_peer, BoxedByteStream};
use crate::connector::ProxyTargetAddr;
use crate::udp_relay::AsyncUdpSession;
use base64::Engine;
use blake2::digest::Mac as BlakeMacTrait;
use blake2::{Blake2s256, Blake2sMac, Digest};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hmac::SimpleHmac;
use rand::Rng;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::socket::udp::{
    PacketBuffer as UdpSocketBuffer, PacketMetadata as UdpPacketMetadata, Socket as SmolUdpSocket,
    UdpMetadata,
};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, Ipv4Address, Ipv6Address};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroize;

const WG_CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const WG_IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const WG_LABEL_MAC1: &[u8] = b"mac1----";
const REKEY_AFTER_TIME_SECS: u64 = 120;
const REJECT_AFTER_TIME_SECS: u64 = 180;
const REKEY_AFTER_MESSAGES: u64 = 1u64 << 60;
const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1u64 << 13);
const PERSISTENT_KEEPALIVE_SECS: u64 = 25;
const WG_FLOW_TX_HIGH_WATER: usize = 2 * 1024 * 1024;
const WG_FLOW_TX_LOW_WATER: usize = 1536 * 1024;

type HmacBlake2s = SimpleHmac<Blake2s256>;
type Blake2sMac128 = Blake2sMac<blake2::digest::consts::U16>;

fn blake2s_hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

#[allow(clippy::too_many_arguments)]
async fn dial_single_wg_endpoint_handshake(
    cand_ep: SocketAddr,
    client_priv_b64: &str,
    server_pub_b64: &str,
    psk_b64: Option<&str>,
    reserved: [u8; 3],
    cookie_key: [u8; 32],
    s_mac1_key: [u8; 32],
    fwmark: Option<u32>,
    max_attempts: usize,
) -> io::Result<(SocketAddr, Arc<tokio::net::UdpSocket>, WireGuardSession)> {
    let udp = Arc::new(dial_protected_udp_for_peer(cand_ep, fwmark)?);
    udp.connect(cand_ep).await?;

    let mut resp_buf = [0u8; 512];
    let mut learned_cookie: Option<[u8; 16]> = None;

    for attempt in 0..max_attempts {
        let (init_state, mut init_pkt) =
            WireGuardSession::initiate_handshake(client_priv_b64, server_pub_b64, psk_b64, reserved)?;
        let mac1 = blake2s_mac16(&s_mac1_key, &init_pkt[..116]);
        init_pkt[116..132].copy_from_slice(&mac1);
        if let Some(ref c16) = learned_cookie {
            let mac2 = blake2s_mac16(c16, &init_pkt[..132]);
            init_pkt[132..148].copy_from_slice(&mac2);
        }

        udp.send(&init_pkt).await?;
        // 550ms first retry safely exceeds Linux kernel WireGuard's `MAX_INITIATIONS_PER_SECOND = 2` (500ms)
        // anti-flood window while cutting dropped-packet recovery latency in half vs 1050ms!
        let wait_ms = match attempt {
            0 => 550,
            1 => 850,
            _ => 1200,
        };
        let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);
        while let Ok(recv_res) = tokio::time::timeout_at(deadline, udp.recv(&mut resp_buf)).await {
            let Ok(n) = recv_res else { break };
            if n >= 64 && resp_buf[0] == 3 {
                let recv_idx = u32::from_le_bytes(resp_buf[4..8].try_into().unwrap());
                if recv_idx == init_state.client_idx {
                    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
                    let mut enc_cookie = resp_buf[32..64].to_vec();
                    let mac1_aad = &init_pkt[116..132];
                    if XChaCha20Poly1305::new_from_slice(&cookie_key)
                        .unwrap()
                        .decrypt_in_place(XNonce::from_slice(&resp_buf[8..32]), mac1_aad, &mut enc_cookie)
                        .is_ok()
                        && enc_cookie.len() == 16
                    {
                        let mut c16 = [0u8; 16];
                        c16.copy_from_slice(&enc_cookie);
                        learned_cookie = Some(c16);
                        let mac2 = blake2s_mac16(&c16, &init_pkt[..132]);
                        init_pkt[132..148].copy_from_slice(&mac2);
                        let _ = udp.send(&init_pkt).await;
                    }
                }
                continue;
            }
            if n >= 92 && resp_buf[0] == 2 {
                if let Ok(sess) = WireGuardSession::complete_handshake(init_state.clone(), &resp_buf[..n]) {
                    return Ok((cand_ep, udp, sess));
                }
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("WireGuard Type-1 handshake timed out on {cand_ep}"),
    ))
}

fn blake2s_mac16(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac = <Blake2sMac128 as BlakeMacTrait>::new_from_slice(key).expect("BLAKE2s MAC key");
    BlakeMacTrait::update(&mut mac, data);
    let res = BlakeMacTrait::finalize(mac).into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&res);
    out
}

fn hmac_blake2s(key: &[u8], input: &[u8]) -> [u8; 32] {
    let mut mac = <HmacBlake2s as hmac::Mac>::new_from_slice(key).expect("HMAC-BLAKE2s key");
    hmac::Mac::update(&mut mac, input);
    hmac::Mac::finalize(mac).into_bytes().into()
}

pub fn wg_hkdf(chaining_key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let temp = hmac_blake2s(chaining_key, input);
    let out1 = hmac_blake2s(&temp, &[0x01]);
    let mut in2 = [0u8; 33];
    in2[..32].copy_from_slice(&out1);
    in2[32] = 0x02;
    let out2 = hmac_blake2s(&temp, &in2);
    let mut in3 = [0u8; 33];
    in3[..32].copy_from_slice(&out2);
    in3[32] = 0x03;
    let out3 = hmac_blake2s(&temp, &in3);
    (out1, out2, out3)
}

fn wg_nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&counter.to_le_bytes());
    n
}

/// Strictly monotonic TAI64N generator: packs `(unix_secs << 30) | subsec_nanos` into `AtomicU64`
/// so consecutive handshakes within the same Windows 15.6ms/100ns clock tick NEVER produce equal timestamps.
static LAST_TAI64N_PACKED: AtomicU64 = AtomicU64::new(0);

fn tai64n_now() -> [u8; 12] {
    let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let raw_secs = d.as_secs() & 0x0000_0003_ffff_ffff;
    // WireGuard whitepaper §5.1 / Linux kernel `timestamp_init` masks lower bits to ~10ms/1us granularity or raw ns;
    // keep valid `0..999_999_999` range while strictly advancing by >= 1024ns per initiation.
    let raw_ns = d.subsec_nanos().min(999_999_999) as u64;
    let candidate = (raw_secs << 30) | raw_ns;

    let chosen = loop {
        let prev = LAST_TAI64N_PACKED.load(Ordering::Acquire);
        let next = if candidate > prev {
            candidate
        } else {
            let prev_s = prev >> 30;
            let prev_ns = prev & 0x3fff_ffff;
            if prev_ns + 1024 < 1_000_000_000 {
                (prev_s << 30) | (prev_ns + 1024)
            } else {
                ((prev_s + 1) << 30) | ((prev_ns + 1024) - 1_000_000_000)
            }
        };
        if LAST_TAI64N_PACKED
            .compare_exchange_weak(prev, next, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            break next;
        }
    };

    let final_secs = (d.as_secs() & !0x0000_0003_ffff_ffff) | (chosen >> 30);
    let final_ns = (chosen & 0x3fff_ffff) as u32;
    let tai_secs = 0x4000_0000_0000_000au64.wrapping_add(final_secs);
    let mut out = [0u8; 12];
    out[0..8].copy_from_slice(&tai_secs.to_be_bytes());
    out[8..12].copy_from_slice(&final_ns.to_be_bytes());
    out
}

pub fn parse_wg_reserved_opt(raw: Option<&str>) -> [u8; 3] {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return [0, 0, 0];
    };
    let clean = s.trim_matches(['[', ']']);
    let parts: Vec<&str> = clean.split([',', ' ']).map(str::trim).filter(|p| !p.is_empty()).collect();
    if parts.len() == 3 {
        if let (Ok(a), Ok(b), Ok(c)) = (parts[0].parse::<u8>(), parts[1].parse::<u8>(), parts[2].parse::<u8>()) {
            return [a, b, c];
        }
    }
    if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(clean) {
        if decoded.len() == 3 {
            return [decoded[0], decoded[1], decoded[2]];
        }
    }
    [0, 0, 0]
}

/// RFC 6479 2048-bit Anti-Replay Sliding Window
pub struct ReplayWindow2048 {
    max_seq: u64,
    bitmap: [u64; 32],
    initialized: bool,
}

impl ReplayWindow2048 {
    pub fn new() -> Self {
        Self {
            max_seq: 0,
            bitmap: [0u64; 32],
            initialized: false,
        }
    }

    /// Read-only replay check: `true` if `seq` would be accepted by [`commit`](Self::commit).
    ///
    /// SECURITY (P0-5): callers must call `check()` before AEAD decryption and only
    /// `commit()` after the tag verified, so a forged packet with a huge counter and
    /// a bad tag cannot advance the window and blackhole subsequent valid packets.
    pub fn check(&self, seq: u64) -> bool {
        if seq >= (1u64 << 60) {
            return false;
        }
        if !self.initialized || seq > self.max_seq {
            return true;
        }
        let diff = self.max_seq - seq;
        if diff >= 2048 {
            return false;
        }
        let w = (diff >> 6) as usize;
        let b = 1u64 << (diff & 63);
        (self.bitmap[w] & b) == 0
    }

    /// Marks `seq` as received (only call after successful authentication).
    /// Returns `false` (without mutating) if `seq` is not acceptable.
    pub fn commit(&mut self, seq: u64) -> bool {
        self.accept(seq)
    }

    /// Combined check + commit (kept for API compatibility). Prefer
    /// `check()` -> decrypt -> `commit()` on authenticated paths.
    pub fn accept(&mut self, seq: u64) -> bool {
        if seq >= (1u64 << 60) {
            return false;
        }
        if !self.initialized {
            self.initialized = true;
            self.max_seq = seq;
            self.bitmap[0] = 1;
            return true;
        }
        if seq > self.max_seq {
            let shift = seq - self.max_seq;
            if shift >= 2048 {
                self.bitmap = [0u64; 32];
            } else {
                let word_shift = (shift >> 6) as usize;
                let bit_shift = (shift & 63) as u32;
                if word_shift > 0 {
                    for i in (word_shift..32).rev() {
                        self.bitmap[i] = self.bitmap[i - word_shift];
                    }
                    for i in 0..word_shift {
                        self.bitmap[i] = 0;
                    }
                }
                if bit_shift > 0 {
                    for i in (1..32).rev() {
                        self.bitmap[i] = (self.bitmap[i] << bit_shift) | (self.bitmap[i - 1] >> (64 - bit_shift));
                    }
                    self.bitmap[0] <<= bit_shift;
                }
            }
            self.bitmap[0] |= 1;
            self.max_seq = seq;
            true
        } else {
            let diff = self.max_seq - seq;
            if diff >= 2048 {
                return false;
            }
            let w = (diff >> 6) as usize;
            let b = 1u64 << (diff & 63);
            if (self.bitmap[w] & b) != 0 {
                return false;
            }
            self.bitmap[w] |= b;
            true
        }
    }
}

pub struct WireGuardSession {
    pub client_idx: u32,
    pub server_idx: u32,
    pub reserved: [u8; 3],
    send_cipher: ChaCha20Poly1305,
    recv_cipher: ChaCha20Poly1305,
    send_counter: u64,
    replay: ReplayWindow2048,
    established_at: Instant,
    last_tx_at: Instant,
}

impl WireGuardSession {
    pub fn initiate_handshake(
        client_priv_b64: &str,
        server_pub_b64: &str,
        psk_b64: Option<&str>,
        reserved: [u8; 3],
    ) -> io::Result<(WgInitiationState, [u8; 148])> {
        let c_priv_vec = base64::engine::general_purpose::STANDARD
            .decode(client_priv_b64.trim())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("WG private-key: {e}")))?;
        let s_pub_vec = base64::engine::general_purpose::STANDARD
            .decode(server_pub_b64.trim())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("WG public-key: {e}")))?;
        if c_priv_vec.len() != 32 || s_pub_vec.len() != 32 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "WG keys must be 32 bytes"));
        }

        let mut psk = [0u8; 32];
        if let Some(p_str) = psk_b64.filter(|s| !s.trim().is_empty()) {
            let p_vec = base64::engine::general_purpose::STANDARD
                .decode(p_str.trim())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("WG psk: {e}")))?;
            if p_vec.len() != 32 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("WG pre-shared-key must be 32 bytes, got {}", p_vec.len()),
                ));
            }
            psk.copy_from_slice(&p_vec);
        }

        let mut c_priv_arr = [0u8; 32];
        c_priv_arr.copy_from_slice(&c_priv_vec);
        let c_static_sec = X25519Secret::from(c_priv_arr);
        c_priv_arr.zeroize();
        let c_static_pub = X25519Public::from(&c_static_sec);

        let mut s_pub_arr = [0u8; 32];
        s_pub_arr.copy_from_slice(&s_pub_vec);
        let s_static_pub = X25519Public::from(s_pub_arr);

        let mut ck = blake2s_hash(&[WG_CONSTRUCTION]);
        let id_hash = blake2s_hash(&[&ck, WG_IDENTIFIER]);
        let mut h = blake2s_hash(&[&id_hash, s_static_pub.as_bytes()]);

        let client_idx: u32 = rand::thread_rng().gen::<u32>().max(1);
        let mut eph_bytes = [0u8; 32];
        rand::thread_rng().fill(&mut eph_bytes);
        let eph_sec = X25519Secret::from(eph_bytes);
        eph_bytes.zeroize();
        let eph_pub = X25519Public::from(&eph_sec);

        ck = wg_hkdf(&ck, eph_pub.as_bytes()).0;
        h = blake2s_hash(&[&h, eph_pub.as_bytes()]);

        let es = eph_sec.diffie_hellman(&s_static_pub);
        let (ck2, mut k1, _) = wg_hkdf(&ck, es.as_bytes());
        ck = ck2;

        let mut enc_static = c_static_pub.as_bytes().to_vec();
        let seal_st = ChaCha20Poly1305::new_from_slice(&k1)
            .unwrap()
            .encrypt_in_place(Nonce::from_slice(&wg_nonce(0)), &h, &mut enc_static);
        k1.zeroize();
        seal_st.map_err(|_| io::Error::new(io::ErrorKind::Other, "WG static seal failed"))?;
        h = blake2s_hash(&[&h, &enc_static]);

        let ss = c_static_sec.diffie_hellman(&s_static_pub);
        let (ck3, mut k2, _) = wg_hkdf(&ck, ss.as_bytes());
        ck = ck3;

        let mut enc_ts = tai64n_now().to_vec();
        let seal_ts = ChaCha20Poly1305::new_from_slice(&k2)
            .unwrap()
            .encrypt_in_place(Nonce::from_slice(&wg_nonce(0)), &h, &mut enc_ts);
        k2.zeroize();
        seal_ts.map_err(|_| io::Error::new(io::ErrorKind::Other, "WG timestamp seal failed"))?;
        h = blake2s_hash(&[&h, &enc_ts]);

        let mut msg = [0u8; 148];
        msg[0] = 1;
        msg[1..4].copy_from_slice(&reserved);
        msg[4..8].copy_from_slice(&client_idx.to_le_bytes());
        msg[8..40].copy_from_slice(eph_pub.as_bytes());
        msg[40..88].copy_from_slice(&enc_static);
        msg[88..116].copy_from_slice(&enc_ts);

        let mac1_key = blake2s_hash(&[WG_LABEL_MAC1, s_static_pub.as_bytes()]);
        let mac1 = blake2s_mac16(&mac1_key, &msg[..116]);
        msg[116..132].copy_from_slice(&mac1);

        Ok((
            WgInitiationState {
                client_idx,
                reserved,
                c_static_sec,
                eph_sec,
                psk,
                ck,
                h,
            },
            msg,
        ))
    }

    pub fn complete_handshake(state: WgInitiationState, resp92: &[u8]) -> io::Result<Self> {
        if resp92.len() < 92 || resp92[0] != 2 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid WG Type 2 response"));
        }
        let srv_idx = u32::from_le_bytes(resp92[4..8].try_into().unwrap());
        let recv_idx = u32::from_le_bytes(resp92[8..12].try_into().unwrap());
        if recv_idx != state.client_idx {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "WG receiver index mismatch"));
        }
        // Verify `mac1` over `resp92[..60]` BEFORE performing any X25519 scalar multiplication
        // so spoofed UDP Type-2 packets are rejected in constant time without CPU amplification.
        let c_static_pub = X25519Public::from(&state.c_static_sec);
        let mac1_key = blake2s_hash(&[WG_LABEL_MAC1, c_static_pub.as_bytes()]);
        let expected_mac1 = blake2s_mac16(&mac1_key, &resp92[..60]);
        if expected_mac1.ct_eq(&resp92[60..76]).unwrap_u8() != 1 {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "WG Type 2 mac1 verification failed"));
        }

        let mut s_eph_arr = [0u8; 32];
        s_eph_arr.copy_from_slice(&resp92[12..44]);
        let s_eph_pub = X25519Public::from(s_eph_arr);

        let mut ck = wg_hkdf(&state.ck, s_eph_pub.as_bytes()).0;
        let mut h = blake2s_hash(&[&state.h, s_eph_pub.as_bytes()]);

        let ee = state.eph_sec.diffie_hellman(&s_eph_pub);
        ck = wg_hkdf(&ck, ee.as_bytes()).0;
        let se = state.c_static_sec.diffie_hellman(&s_eph_pub);
        ck = wg_hkdf(&ck, se.as_bytes()).0;

        let (ck_psk, mut tau, mut k_empty) = wg_hkdf(&ck, &state.psk);
        ck = ck_psk;
        h = blake2s_hash(&[&h, &tau]);
        tau.zeroize();

        let mut empty_ct = resp92[44..60].to_vec();
        let open_res = ChaCha20Poly1305::new_from_slice(&k_empty)
            .unwrap()
            .decrypt_in_place(Nonce::from_slice(&wg_nonce(0)), &h, &mut empty_ct);
        k_empty.zeroize();
        open_res.map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "WG Type 2 AEAD auth failed"))?;

        let (mut send_key, mut recv_key, _) = wg_hkdf(&ck, &[]);
        ck.zeroize();
        h.zeroize();
        let send_cipher = ChaCha20Poly1305::new_from_slice(&send_key).unwrap();
        let recv_cipher = ChaCha20Poly1305::new_from_slice(&recv_key).unwrap();
        send_key.zeroize();
        recv_key.zeroize();
        let now = Instant::now();
        Ok(Self {
            client_idx: state.client_idx,
            server_idx: srv_idx,
            reserved: state.reserved,
            send_cipher,
            recv_cipher,
            send_counter: 0,
            replay: ReplayWindow2048::new(),
            established_at: now,
            last_tx_at: now,
        })
    }

    pub fn needs_rekey(&self) -> bool {
        self.established_at.elapsed().as_secs() >= REKEY_AFTER_TIME_SECS
            || self.send_counter >= REKEY_AFTER_MESSAGES
    }

    pub fn needs_keepalive(&self) -> bool {
        self.last_tx_at.elapsed().as_secs() >= PERSISTENT_KEEPALIVE_SECS
    }

    pub fn encapsulate_l3(&mut self, l3_ip: &[u8]) -> io::Result<Vec<u8>> {
        if self.established_at.elapsed().as_secs() >= REJECT_AFTER_TIME_SECS
            || self.send_counter >= REJECT_AFTER_MESSAGES
        {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "WG REJECT_AFTER_TIME/MESSAGES"));
        }
        let pad_len = if l3_ip.is_empty() { 0 } else { (16 - (l3_ip.len() % 16)) % 16 };
        let mut body = Vec::with_capacity(l3_ip.len() + pad_len + 16);
        body.extend_from_slice(l3_ip);
        body.resize(l3_ip.len() + pad_len, 0);

        let counter = self.send_counter;
        self.send_counter += 1;
        self.send_cipher
            .encrypt_in_place(Nonce::from_slice(&wg_nonce(counter)), b"", &mut body)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "WG Type 4 seal failed"))?;
        self.last_tx_at = Instant::now();

        let mut pkt = Vec::with_capacity(16 + body.len());
        pkt.push(4);
        pkt.extend_from_slice(&self.reserved);
        pkt.extend_from_slice(&self.server_idx.to_le_bytes());
        pkt.extend_from_slice(&counter.to_le_bytes());
        pkt.extend_from_slice(&body);
        Ok(pkt)
    }

    pub fn decapsulate_l3(&mut self, pkt: &[u8]) -> io::Result<Option<Vec<u8>>> {
        if pkt.len() < 32 || pkt[0] != 4 {
            return Ok(None);
        }
        if self.established_at.elapsed().as_secs() >= REJECT_AFTER_TIME_SECS {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "WG REJECT_AFTER_TIME"));
        }
        let recv_idx = u32::from_le_bytes(pkt[4..8].try_into().unwrap());
        if recv_idx != self.client_idx {
            return Ok(None);
        }
        let counter = u64::from_le_bytes(pkt[8..16].try_into().unwrap());
        if counter >= REJECT_AFTER_MESSAGES {
            return Ok(None);
        }
        // check (read-only) -> AEAD open -> commit: unauthenticated packets must
        // never mutate the replay window.
        if !self.replay.check(counter) {
            return Ok(None);
        }
        let mut ct = pkt[16..].to_vec();
        self.recv_cipher
            .decrypt_in_place(Nonce::from_slice(&wg_nonce(counter)), b"", &mut ct)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "WG Type 4 open failed"))?;
        if !self.replay.commit(counter) {
            return Ok(None);
        }
        if ct.is_empty() {
            return Ok(None);
        }
        let ver = ct[0] >> 4;
        if ver == 4 && ct.len() >= 20 {
            let ip_len = u16::from_be_bytes([ct[2], ct[3]]) as usize;
            if ip_len <= ct.len() {
                ct.truncate(ip_len);
            }
        } else if ver == 6 && ct.len() >= 40 {
            let plen = u16::from_be_bytes([ct[4], ct[5]]) as usize;
            if 40 + plen <= ct.len() {
                ct.truncate(40 + plen);
            }
        }
        Ok(Some(ct))
    }
}

#[derive(Clone)]
pub struct WgInitiationState {
    pub client_idx: u32,
    pub reserved: [u8; 3],
    c_static_sec: X25519Secret,
    eph_sec: X25519Secret,
    psk: [u8; 32],
    ck: [u8; 32],
    h: [u8; 32],
}

impl Drop for WgInitiationState {
    fn drop(&mut self) {
        self.psk.zeroize();
        self.ck.zeroize();
        self.h.zeroize();
    }
}

struct WgSmolPhy {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
}
struct WgRx(Vec<u8>);
impl RxToken for WgRx {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(mut self, f: F) -> R {
        f(&mut self.0)
    }
}
struct WgTx<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for WgTx<'a> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut b = vec![0u8; len];
        let r = f(&mut b);
        self.0.push_back(b);
        r
    }
}
impl Device for WgSmolPhy {
    type RxToken<'a> = WgRx where Self: 'a;
    type TxToken<'a> = WgTx<'a> where Self: 'a;
    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        Some((WgRx(self.rx.pop_front()?), WgTx(&mut self.tx)))
    }
    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(WgTx(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = self.mtu;
        c
    }
}

type WgOpenTcpInfo = (
    u64,
    mpsc::Receiver<Vec<u8>>,
    Arc<AtomicUsize>,
    Arc<parking_lot::Mutex<Option<Waker>>>,
);

enum WgPeerCmd {
    OpenTcp {
        target_ip: IpAddr,
        target_port: u16,
        reply: oneshot::Sender<io::Result<WgOpenTcpInfo>>,
    },
    TcpWrite {
        stream_id: u64,
        data: Vec<u8>,
    },
    TcpClose {
        stream_id: u64,
    },
    RegisterUdp {
        local_port: u16,
        tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    },
    SendUdp {
        local_port: u16,
        dst_sa: SocketAddr,
        payload: Vec<u8>,
    },
    UnregisterUdp {
        local_port: u16,
    },
    Shutdown,
}

struct ManagedWgTcpFlow {
    handle: SocketHandle,
    pending_tx: VecDeque<u8>,
    tx_queued: Arc<AtomicUsize>,
    tx_waker: Arc<parking_lot::Mutex<Option<Waker>>>,
    rx_to_app: Option<mpsc::Sender<Vec<u8>>>,
    pending_open: Option<(
        oneshot::Sender<io::Result<WgOpenTcpInfo>>,
        mpsc::Receiver<Vec<u8>>,
        Instant,
    )>,
    closing: bool,
}

struct ManagedWgUdpFlow {
    handle_v4: SocketHandle,
    handle_v6: SocketHandle,
    rx_to_app: mpsc::Sender<(Vec<u8>, SocketAddr)>,
}

pub struct WireGuardPeerHandle {
    cmd_tx: mpsc::Sender<WgPeerCmd>,
    alive: Arc<AtomicBool>,
}

type WgPoolKey = (SocketAddr, [u8; 32], [u8; 32], u32);
type WgKeypairId = ([u8; 32], [u8; 32]);
static WG_TUNNEL_POOL: OnceLock<AsyncMutex<HashMap<WgPoolKey, Arc<WireGuardPeerHandle>>>> = OnceLock::new();
static WG_DIAL_LOCKS: OnceLock<parking_lot::Mutex<HashMap<WgKeypairId, Arc<AsyncMutex<()>>>>> = OnceLock::new();
static WG_LAST_HANDSHAKE_AT: OnceLock<parking_lot::Mutex<HashMap<WgKeypairId, Instant>>> = OnceLock::new();

fn get_peer_dial_lock(kp: &WgKeypairId) -> Arc<AsyncMutex<()>> {
    let map = WG_DIAL_LOCKS.get_or_init(|| parking_lot::Mutex::new(HashMap::new()));
    let mut g = map.lock();
    if g.len() > 64 {
        g.retain(|_, arc| Arc::strong_count(arc) > 1);
    }
    g.entry(*kp).or_insert_with(|| Arc::new(AsyncMutex::new(()))).clone()
}

#[allow(dead_code)]
async fn evict_wg_peer_handle(key: &WgPoolKey) {
    if let Some(pool) = WG_TUNNEL_POOL.get() {
        if let Some(old) = pool.lock().await.remove(key) {
            old.alive.store(false, Ordering::SeqCst);
            let _ = old.cmd_tx.try_send(WgPeerCmd::Shutdown);
        }
    }
}

pub async fn shutdown_wireguard_pools() {
    if let Some(pool) = WG_TUNNEL_POOL.get() {
        let mut guard = pool.lock().await;
        for (_, h) in guard.drain() {
            h.alive.store(false, Ordering::SeqCst);
            let _ = h.cmd_tx.try_send(WgPeerCmd::Shutdown);
        }
    }
    if let Some(ep_cache) = WG_REACHABLE_ENDPOINT_CACHE.get() {
        ep_cache.lock().clear();
    }
    if let Some(dns_cache) = WG_IN_TUNNEL_DNS_CACHE.get() {
        dns_cache.lock().clear();
    }
}

fn ip_to_smol(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            IpAddress::v4(o[0], o[1], o[2], o[3])
        }
        IpAddr::V6(v6) => IpAddress::Ipv6(Ipv6Address::from_bytes(&v6.octets())),
    }
}

fn smol_ep_to_std(ep: IpEndpoint) -> SocketAddr {
    let ip = match ep.addr {
        IpAddress::Ipv4(v4) => {
            let o = v4.as_bytes();
            IpAddr::V4(Ipv4Addr::new(o[0], o[1], o[2], o[3]))
        }
        IpAddress::Ipv6(v6) => {
            let mut o = [0u8; 16];
            o.copy_from_slice(v6.as_bytes());
            IpAddr::V6(Ipv6Addr::from(o))
        }
    };
    SocketAddr::new(ip, ep.port)
}

/// Performs a live WireGuard Type 1 -> Type 2 handshake probe and returns the measured RTT in ms.
pub async fn probe_wireguard_handshake_rtt(
    endpoint_sa: SocketAddr,
    client_priv_b64: &str,
    server_pub_b64: &str,
    psk_b64: Option<&str>,
    fwmark: Option<u32>,
) -> io::Result<u32> {
    let start = Instant::now();
    let handle = get_or_dial_wg_peer_ext(
        endpoint_sa,
        client_priv_b64,
        server_pub_b64,
        psk_b64,
        [0, 0, 0],
        Ipv4Addr::new(10, 66, 66, 2),
        None,
        1420,
        fwmark,
    )
    .await?;
    if !handle.alive.load(Ordering::Relaxed) {
        return Err(io::Error::new(io::ErrorKind::NotConnected, "WG peer dead"));
    }
    Ok((start.elapsed().as_millis() as u32).max(1))
}

static WG_REACHABLE_ENDPOINT_CACHE: OnceLock<parking_lot::Mutex<HashMap<WgKeypairId, (SocketAddr, Instant)>>> =
    OnceLock::new();

pub fn parse_wg_fallback_endpoints_opt(raw: Option<&str>) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    if let Some(s) = raw {
        for part in s.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if let Ok(sa) = p.parse::<SocketAddr>() {
                if !out.contains(&sa) {
                    out.push(sa);
                }
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
async fn get_or_dial_wg_peer_ext(
    endpoint_sa: SocketAddr,
    client_priv_b64: &str,
    server_pub_b64: &str,
    psk_b64: Option<&str>,
    reserved: [u8; 3],
    self_ipv4: Ipv4Addr,
    self_ipv6: Option<Ipv6Addr>,
    mtu: usize,
    fwmark: Option<u32>,
) -> io::Result<Arc<WireGuardPeerHandle>> {
    get_or_dial_wg_peer_with_fallbacks(
        endpoint_sa,
        &[],
        client_priv_b64,
        server_pub_b64,
        psk_b64,
        reserved,
        self_ipv4,
        self_ipv6,
        mtu,
        fwmark,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn get_or_dial_wg_peer_with_fallbacks(
    endpoint_sa: SocketAddr,
    fallback_endpoints: &[SocketAddr],
    client_priv_b64: &str,
    server_pub_b64: &str,
    psk_b64: Option<&str>,
    reserved: [u8; 3],
    self_ipv4: Ipv4Addr,
    self_ipv6: Option<Ipv6Addr>,
    mtu: usize,
    fwmark: Option<u32>,
) -> io::Result<Arc<WireGuardPeerHandle>> {
    let c_hash = blake2s_hash(&[client_priv_b64.trim().as_bytes()]);
    let s_hash = blake2s_hash(&[server_pub_b64.trim().as_bytes()]);
    let kp_id: WgKeypairId = (c_hash, s_hash);

    // Build ordered candidate endpoints:
    // 1) Previously verified reachable endpoint for this `(client_priv, server_pub)` peer (if in `endpoint_sa` or `fallback_endpoints`)
    // 2) Configured `endpoint_sa`
    // 3) Dual-stack sibling / fallback endpoints (e.g. IPv6 `[2001:db8::10]:51820` when ISP drops IPv4 `:51820` UDP!)
    let mut candidate_eps: Vec<SocketAddr> = Vec::with_capacity(1 + fallback_endpoints.len());
    if let Some(&(cached_ep, ts)) = WG_REACHABLE_ENDPOINT_CACHE
        .get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
        .lock()
        .get(&kp_id)
    {
        if ts.elapsed() < Duration::from_secs(300)
            && (cached_ep == endpoint_sa || fallback_endpoints.contains(&cached_ep))
        {
            candidate_eps.push(cached_ep);
        }
    }
    if !candidate_eps.contains(&endpoint_sa) {
        candidate_eps.push(endpoint_sa);
    }
    for &fb in fallback_endpoints {
        if !candidate_eps.contains(&fb) {
            candidate_eps.push(fb);
        }
    }

    let ifidx = crate::carriers::get_windows_outbound_ifindex();
    let pool = WG_TUNNEL_POOL.get_or_init(|| AsyncMutex::new(HashMap::new()));
    {
        let mut guard = pool.lock().await;
        for &ep in &candidate_eps {
            let k: WgPoolKey = (ep, c_hash, s_hash, ifidx);
            if let Some(existing) = guard.get(&k) {
                if existing.alive.load(Ordering::Relaxed) {
                    return Ok(existing.clone());
                }
                guard.remove(&k);
            }
        }
    }

    // Per-keypair Singleflight across BOTH IPv4 and IPv6 endpoints of the same WireGuard server:
    // prevents dual-stack nodes sharing `(client_priv, server_pub)` from clobbering each other's Noise session!
    let dial_mutex = get_peer_dial_lock(&kp_id);
    let _singleflight_guard = dial_mutex.lock().await;

    {
        let mut guard = pool.lock().await;
        for &ep in &candidate_eps {
            let k: WgPoolKey = (ep, c_hash, s_hash, ifidx);
            if let Some(existing) = guard.get(&k) {
                if existing.alive.load(Ordering::Relaxed) {
                    return Ok(existing.clone());
                }
                guard.remove(&k);
            }
        }
        let superseded: Vec<WgPoolKey> = guard
            .keys()
            .filter(|&&(_, c_h, s_h, _)| c_h == c_hash && s_h == s_hash)
            .copied()
            .collect();
        for sk in superseded {
            if let Some(old_h) = guard.remove(&sk) {
                old_h.alive.store(false, Ordering::SeqCst);
                let _ = old_h.cmd_tx.try_send(WgPeerCmd::Shutdown);
            }
        }
    }

    let s_pub_raw = base64::engine::general_purpose::STANDARD
        .decode(server_pub_b64.trim())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("WG public-key: {e}")))?;
    if s_pub_raw.len() != 32 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "WG public-key must be 32 bytes"));
    }
    let cookie_key = blake2s_hash(&[b"cookie--", &s_pub_raw]);
    let s_mac1_key = blake2s_hash(&[WG_LABEL_MAC1, &s_pub_raw]);

    // Respect Linux kernel WireGuard's per-peer handshake flood protection (`MAX_INITIATIONS_PER_SECOND = 2` -> 520ms)
    // when re-sending to a live endpoint; Note that an ISP-blackholed Type-1 packet NEVER reached the server!
    let wait_gap = {
        let map = WG_LAST_HANDSHAKE_AT.get_or_init(|| parking_lot::Mutex::new(HashMap::new()));
        map.lock()
            .get(&kp_id)
            .and_then(|last| Duration::from_millis(520).checked_sub(last.elapsed()))
    };
    if let Some(rem) = wait_gap {
        tokio::time::sleep(rem).await;
    }

    let chosen_udp_and_wg: Option<(SocketAddr, Arc<tokio::net::UdpSocket>, WireGuardSession)> =
        if candidate_eps.len() == 1 {
            dial_single_wg_endpoint_handshake(
                candidate_eps[0],
                client_priv_b64,
                server_pub_b64,
                psk_b64,
                reserved,
                cookie_key,
                s_mac1_key,
                fwmark,
                3,
            )
            .await
            .ok()
        } else {
            // Happy-Eyeballs staggered multi-endpoint race (280ms stagger instead of 850ms sequential timeout):
            // keeps earlier sockets alive in parallel while failing over from blackholed IPv4/IPv6 in ~280ms!
            let (win_tx, mut win_rx) =
                mpsc::channel::<io::Result<(SocketAddr, Arc<tokio::net::UdpSocket>, WireGuardSession)>>(
                    candidate_eps.len(),
                );
            let mut handles = Vec::with_capacity(candidate_eps.len());
            for (ep_idx, &cand_ep) in candidate_eps.iter().enumerate() {
                let tx_c = win_tx.clone();
                let c_priv = client_priv_b64.to_string();
                let s_pub = server_pub_b64.to_string();
                let psk_owned = psk_b64.map(str::to_string);
                handles.push(tokio::spawn(async move {
                    if ep_idx > 0 {
                        tokio::time::sleep(Duration::from_millis((ep_idx as u64) * 280)).await;
                    }
                    let res = dial_single_wg_endpoint_handshake(
                        cand_ep,
                        &c_priv,
                        &s_pub,
                        psk_owned.as_deref(),
                        reserved,
                        cookie_key,
                        s_mac1_key,
                        fwmark,
                        2,
                    )
                    .await;
                    let _ = tx_c.send(res).await;
                }));
            }
            drop(win_tx);
            let mut winner = None;
            while let Some(res) = win_rx.recv().await {
                if let Ok(ok_tuple) = res {
                    winner = Some(ok_tuple);
                    break;
                }
            }
            for h in handles {
                h.abort();
            }
            winner
        };

    let Some((active_ep, udp, mut initial_wg)) = chosen_udp_and_wg else {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "WireGuard handshake timed out (no Type-2 response after 3 attempts)",
        ));
    };
    let key: WgPoolKey = (active_ep, c_hash, s_hash, ifidx);
    WG_REACHABLE_ENDPOINT_CACHE
        .get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
        .lock()
        .insert(kp_id, (active_ep, Instant::now()));
    WG_LAST_HANDSHAKE_AT
        .get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
        .lock()
        .insert(kp_id, Instant::now());

    // Per WireGuard §5.4: initiator confirms the session keypair immediately by sending an empty Type-4 keepalive
    if let Ok(confirm_pkt) = initial_wg.encapsulate_l3(&[]) {
        let _ = udp.send(&confirm_pkt).await;
    }

    let v6_addr = self_ipv6.unwrap_or_else(|| Ipv6Addr::new(0xfd00, 0x6861, 0x6a69, 0x66, 0, 0, 0, 2));
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<WgPeerCmd>(1024);
    let alive = Arc::new(AtomicBool::new(true));
    let alive_bg = alive.clone();

    let priv_owned = client_priv_b64.to_string();
    let pub_owned = server_pub_b64.to_string();
    let psk_owned = psk_b64.map(|s| s.to_string());

    tokio::spawn(async move {
        let mut cur_wg = initial_wg;
        let mut prev_wg: Option<WireGuardSession> = None;
        let mut pending_rekey: Option<(Instant, WgInitiationState)> = None;

        // Account for outer IPv4/IPv6 (20..40B) + UDP (8B) + WireGuard Type-4 header+AEAD tag (32B) = 80B overhead
        let inner_mtu = mtu.saturating_sub(80).clamp(576, 1360);
        let mut phy = WgSmolPhy {
            rx: VecDeque::with_capacity(256),
            tx: VecDeque::with_capacity(256),
            mtu: inner_mtu,
        };
        let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut phy, SmolInstant::from_millis(0));
        let self_v4_wire = {
            let o = self_ipv4.octets();
            Ipv4Address::new(o[0], o[1], o[2], o[3])
        };
        let self_v6_wire = Ipv6Address::from_bytes(&v6_addr.octets());
        let self_smol_v4 = IpAddress::Ipv4(self_v4_wire);
        let self_smol_v6 = IpAddress::Ipv6(self_v6_wire);
        // Critical `smoltcp 0.11` L3 point-to-point (`Medium::Ip`) routing requirement:
        // Prefix length MUST be `/0` (or cover the default gateway) so `iface.routes().lookup()` finds an on-link
        // `IpCidr` containing `via_router` instead of returning `ConnectError::Unaddressable`!
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(self_smol_v4, 0));
            let _ = addrs.push(IpCidr::new(self_smol_v6, 0));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(self_v4_wire);
        let _ = iface.routes_mut().add_default_ipv6_route(self_v6_wire);

        let mut sockets = SocketSet::new(Vec::with_capacity(128));
        let mut tcp_flows: HashMap<u64, ManagedWgTcpFlow> = HashMap::new();
        let mut udp_flows: HashMap<u16, ManagedWgUdpFlow> = HashMap::new();
        let mut next_sid: u64 = 1;
        let mut next_ephemeral: u16 = rand::thread_rng().gen_range(32768..60000);
        let boot = Instant::now();
        let mut ubuf = vec![0u8; 65536];
        let mut scratch = [0u8; 32768];

        loop {
            if cur_wg.needs_rekey() {
                let rekey_stale = pending_rekey
                    .as_ref()
                    .map(|(t, _)| t.elapsed() > Duration::from_secs(5))
                    .unwrap_or(true);
                if rekey_stale {
                    if let Ok((st, mut pkt)) = WireGuardSession::initiate_handshake(
                        &priv_owned,
                        &pub_owned,
                        psk_owned.as_deref(),
                        cur_wg.reserved,
                    ) {
                        let mac1 = blake2s_mac16(&s_mac1_key, &pkt[..116]);
                        pkt[116..132].copy_from_slice(&mac1);
                        let _ = udp.send(&pkt).await;
                        pending_rekey = Some((Instant::now(), st));
                    }
                }
            } else if (!tcp_flows.is_empty() || !udp_flows.is_empty()) && cur_wg.needs_keepalive() {
                if let Ok(ka_pkt) = cur_wg.encapsulate_l3(&[]) {
                    let _ = udp.send(&ka_pkt).await;
                }
            }

            let now_ms = boot.elapsed().as_millis() as i64;
            let now_smol = SmolInstant::from_millis(now_ms);
            let _ = iface.poll(now_smol, &mut phy, &mut sockets);

            // Drain standard `smoltcp` UDP sockets (`ManagedWgUdpFlow`)
            let mut dead_udp_ports = Vec::new();
            for (&lport, uflow) in udp_flows.iter_mut() {
                if uflow.rx_to_app.is_closed() {
                    dead_udp_ports.push(lport);
                    continue;
                }
                for h in [uflow.handle_v4, uflow.handle_v6] {
                    let usock = sockets.get_mut::<SmolUdpSocket>(h);
                    while usock.can_recv() {
                        if let Ok((payload, meta)) = usock.recv() {
                            let _ = uflow.rx_to_app.try_send((payload.to_vec(), smol_ep_to_std(meta.endpoint)));
                        } else {
                            break;
                        }
                    }
                }
            }
            for lp in dead_udp_ports {
                if let Some(uf) = udp_flows.remove(&lp) {
                    sockets.remove(uf.handle_v4);
                    sockets.remove(uf.handle_v6);
                }
            }

            // Drain standard `smoltcp` TCP sockets (`ManagedWgTcpFlow`)
            let mut dead_streams = Vec::new();
            for (&sid, flow) in tcp_flows.iter_mut() {
                let s = sockets.get_mut::<TcpSocket>(flow.handle);
                if flow.pending_open.is_some() {
                    if s.may_send() {
                        if let Some((reply, rx_rx, _)) = flow.pending_open.take() {
                            let _ = reply.send(Ok((
                                sid,
                                rx_rx,
                                flow.tx_queued.clone(),
                                flow.tx_waker.clone(),
                            )));
                        }
                    } else if matches!(
                        s.state(),
                        smoltcp::socket::tcp::State::Closed | smoltcp::socket::tcp::State::TimeWait
                    ) {
                        if let Some((reply, _, _)) = flow.pending_open.take() {
                            let _ = reply.send(Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                "WireGuard inner TCP connection refused/reset",
                            )));
                        }
                        dead_streams.push(sid);
                        continue;
                    } else if flow
                        .pending_open
                        .as_ref()
                        .map(|(_, _, started)| started.elapsed() >= Duration::from_millis(4800))
                        .unwrap_or(false)
                    {
                        if let Some((reply, _, _)) = flow.pending_open.take() {
                            let _ = reply.send(Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "WireGuard inner TCP SYN timed out",
                            )));
                        }
                        s.abort();
                        dead_streams.push(sid);
                        continue;
                    }
                }
                let mut drained_any = false;
                while !flow.pending_tx.is_empty() && s.can_send() {
                    let slice = flow.pending_tx.make_contiguous();
                    if let Ok(sent) = s.send_slice(slice) {
                        if sent == 0 {
                            break;
                        }
                        flow.pending_tx.drain(..sent);
                        flow.tx_queued.fetch_sub(sent, Ordering::Release);
                        drained_any = true;
                    } else {
                        break;
                    }
                }
                if drained_any && flow.tx_queued.load(Ordering::Acquire) < WG_FLOW_TX_LOW_WATER {
                    if let Some(w) = flow.tx_waker.lock().take() {
                        w.wake();
                    }
                }
                if flow.closing && flow.pending_tx.is_empty() {
                    s.close();
                }
                while s.can_recv() {
                    let Some(ref tx_chan) = flow.rx_to_app else {
                        let _ = s.recv_slice(&mut scratch);
                        break;
                    };
                    if tx_chan.is_closed() {
                        s.abort();
                        dead_streams.push(sid);
                        break;
                    }
                    if tx_chan.capacity() == 0 {
                        break;
                    }
                    match s.recv_slice(&mut scratch) {
                        Ok(got) if got > 0 => {
                            let _ = tx_chan.try_send(scratch[..got].to_vec());
                        }
                        _ => break,
                    }
                }
                if !s.can_recv()
                    && !s.may_recv()
                    && !matches!(
                        s.state(),
                        smoltcp::socket::tcp::State::SynSent | smoltcp::socket::tcp::State::SynReceived
                    )
                {
                    flow.rx_to_app = None;
                    if flow.pending_tx.is_empty() {
                        s.close();
                    }
                }
                if matches!(
                    s.state(),
                    smoltcp::socket::tcp::State::Closed | smoltcp::socket::tcp::State::TimeWait
                ) {
                    dead_streams.push(sid);
                }
            }
            for sid in dead_streams {
                if let Some(rem) = tcp_flows.remove(&sid) {
                    rem.tx_queued.store(0, Ordering::Release);
                    if let Some(w) = rem.tx_waker.lock().take() {
                        w.wake();
                    }
                    sockets.remove(rem.handle);
                }
            }

            let _ = iface.poll(now_smol, &mut phy, &mut sockets);
            while let Some(l3) = phy.tx.pop_front() {
                if let Ok(wg_pkt) = cur_wg.encapsulate_l3(&l3) {
                    let _ = udp.send(&wg_pkt).await;
                }
            }

            let any_rx_blocked = tcp_flows.values().any(|f| sockets.get::<TcpSocket>(f.handle).can_recv());
            let any_pending_open = tcp_flows.values().any(|f| f.pending_open.is_some());
            let max_poll_ms = if any_pending_open { 200 } else { 1000 };
            let sleep_dur = if any_rx_blocked {
                Duration::from_millis(1)
            } else if tcp_flows.is_empty() && udp_flows.is_empty() && pending_rekey.is_none() {
                Duration::from_secs(10)
            } else {
                iface
                    .poll_delay(now_smol, &sockets)
                    .map(|d| Duration::from_millis(d.total_millis().clamp(1, max_poll_ms)))
                    .unwrap_or_else(|| Duration::from_millis(if any_pending_open { 80 } else { 200 }))
            };
            if sleep_dur.is_zero() && !phy.rx.is_empty() {
                tokio::task::yield_now().await;
                continue;
            }

            tokio::select! {
                recv_res = udp.recv(&mut ubuf) => {
                    let Ok(mut rn) = recv_res else { break };
                    let mut batch_cnt = 0usize;
                    loop {
                        let pkt = &ubuf[..rn];
                        if pkt.len() >= 92 && pkt[0] == 2 {
                            if let Some((_, st)) = pending_rekey.take() {
                                if let Ok(mut new_sess) = WireGuardSession::complete_handshake(st, pkt) {
                                    if let Ok(confirm) = new_sess.encapsulate_l3(&[]) {
                                        let _ = udp.send(&confirm).await;
                                    }
                                    prev_wg = Some(std::mem::replace(&mut cur_wg, new_sess));
                                }
                            }
                        } else {
                            let decap = match cur_wg.decapsulate_l3(pkt) {
                                Ok(Some(p)) => Some(p),
                                Ok(None) => prev_wg.as_mut().and_then(|old| old.decapsulate_l3(pkt).ok().flatten()),
                                Err(_) => None,
                            };
                            if let Some(l3) = decap {
                                phy.rx.push_back(l3);
                            }
                        }
                        batch_cnt += 1;
                        if batch_cnt >= 64 {
                            break;
                        }
                        match udp.try_recv(&mut ubuf) {
                            Ok(next_n) if next_n > 0 => rn = next_n,
                            _ => break,
                        }
                    }
                }
                maybe_cmd = cmd_rx.recv() => {
                    let Some(first_cmd) = maybe_cmd else { break };
                    let mut cur_cmd = first_cmd;
                    let mut shutdown_now = false;
                    let mut processed = 0usize;
                    loop {
                        match cur_cmd {
                            WgPeerCmd::OpenTcp { target_ip, target_port, reply } => {
                                if tcp_flows.len() >= 512 {
                                    let _ = reply.send(Err(io::Error::new(io::ErrorKind::Other, "WG mux flow limit reached")));
                                } else {
                                    let mut tcp_sock = TcpSocket::new(
                                        TcpSocketBuffer::new(vec![0u8; 524_288]),
                                        TcpSocketBuffer::new(vec![0u8; 524_288]),
                                    );
                                    tcp_sock.set_nagle_enabled(false);
                                    tcp_sock.set_ack_delay(None);
                                    let handle = sockets.add(tcp_sock);
                                    for _ in 0..64 {
                                        next_ephemeral = if next_ephemeral >= 60999 { 32768 } else { next_ephemeral + 1 };
                                        let used = tcp_flows.values().any(|f| {
                                            sockets.get::<TcpSocket>(f.handle).local_endpoint().map(|ep| ep.port) == Some(next_ephemeral)
                                        });
                                        if !used {
                                            break;
                                        }
                                    }
                                    let remote_ep = (ip_to_smol(target_ip), target_port);
                                    let connect_res = sockets
                                        .get_mut::<TcpSocket>(handle)
                                        .connect(iface.context(), remote_ep, next_ephemeral);
                                    if let Err(e) = connect_res {
                                        sockets.remove(handle);
                                        let _ = reply.send(Err(io::Error::new(io::ErrorKind::InvalidInput, format!("WG smoltcp connect: {e}"))));
                                    } else {
                                        let sid = next_sid;
                                        next_sid += 1;
                                        let (rx_tx, rx_rx) = mpsc::channel(256);
                                        tcp_flows.insert(sid, ManagedWgTcpFlow {
                                            handle,
                                            pending_tx: VecDeque::new(),
                                            tx_queued: Arc::new(AtomicUsize::new(0)),
                                            tx_waker: Arc::new(parking_lot::Mutex::new(None)),
                                            rx_to_app: Some(rx_tx),
                                            pending_open: Some((reply, rx_rx, Instant::now())),
                                            closing: false,
                                        });
                                    }
                                }
                            }
                            WgPeerCmd::TcpWrite { stream_id, data } => {
                                if let Some(f) = tcp_flows.get_mut(&stream_id) {
                                    f.pending_tx.extend(data);
                                }
                            }
                            WgPeerCmd::TcpClose { stream_id } => {
                                if let Some(f) = tcp_flows.get_mut(&stream_id) {
                                    f.closing = true;
                                }
                            }
                            WgPeerCmd::RegisterUdp { local_port, tx } => {
                                if let Some(old) = udp_flows.remove(&local_port) {
                                    sockets.remove(old.handle_v4);
                                    sockets.remove(old.handle_v6);
                                }
                                let mut s4 = SmolUdpSocket::new(
                                    UdpSocketBuffer::new(vec![UdpPacketMetadata::EMPTY; 64], vec![0u8; 131_072]),
                                    UdpSocketBuffer::new(vec![UdpPacketMetadata::EMPTY; 64], vec![0u8; 131_072]),
                                );
                                let _ = s4.bind(IpListenEndpoint { addr: Some(self_smol_v4), port: local_port });
                                let mut s6 = SmolUdpSocket::new(
                                    UdpSocketBuffer::new(vec![UdpPacketMetadata::EMPTY; 64], vec![0u8; 131_072]),
                                    UdpSocketBuffer::new(vec![UdpPacketMetadata::EMPTY; 64], vec![0u8; 131_072]),
                                );
                                let _ = s6.bind(IpListenEndpoint { addr: Some(self_smol_v6), port: local_port });
                                let handle_v4 = sockets.add(s4);
                                let handle_v6 = sockets.add(s6);
                                udp_flows.insert(local_port, ManagedWgUdpFlow {
                                    handle_v4,
                                    handle_v6,
                                    rx_to_app: tx,
                                });
                            }
                            WgPeerCmd::SendUdp { local_port, dst_sa, payload } => {
                                if let Some(uf) = udp_flows.get(&local_port) {
                                    let h = if dst_sa.is_ipv6() { uf.handle_v6 } else { uf.handle_v4 };
                                    let usock = sockets.get_mut::<SmolUdpSocket>(h);
                                    let meta = UdpMetadata::from(IpEndpoint::new(ip_to_smol(dst_sa.ip()), dst_sa.port()));
                                    let _ = usock.send_slice(&payload, meta);
                                }
                            }
                            WgPeerCmd::UnregisterUdp { local_port } => {
                                if let Some(uf) = udp_flows.remove(&local_port) {
                                    sockets.remove(uf.handle_v4);
                                    sockets.remove(uf.handle_v6);
                                }
                            }
                            WgPeerCmd::Shutdown => {
                                shutdown_now = true;
                                break;
                            }
                        }
                        processed += 1;
                        if processed >= 64 {
                            break;
                        }
                        match cmd_rx.try_recv() {
                            Ok(next_cmd) => cur_cmd = next_cmd,
                            Err(_) => break,
                        }
                    }
                    for f in tcp_flows.values() {
                        if f.tx_queued.load(Ordering::Acquire) < WG_FLOW_TX_LOW_WATER {
                            if let Some(w) = f.tx_waker.lock().take() {
                                w.wake();
                            }
                        }
                    }
                    if shutdown_now {
                        break;
                    }
                }
                _ = tokio::time::sleep(sleep_dur) => {}
            }
        }
        alive_bg.store(false, Ordering::SeqCst);
    });

    let handle = Arc::new(WireGuardPeerHandle { cmd_tx, alive });
    {
        let mut guard = pool.lock().await;
        if guard.len() > 32 {
            guard.retain(|_, h| h.alive.load(Ordering::Relaxed));
        }
        guard.insert(key, handle.clone());
    }
    Ok(handle)
}

pub(crate) fn build_minimal_wg_dns_a_query(tx_id: u16, domain: &str) -> io::Result<Vec<u8>> {
    let norm = domain.trim().trim_end_matches('.');
    if norm.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty WG DNS domain"));
    }
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in norm.split('.') {
        let lb = label.as_bytes();
        if lb.is_empty() || lb.len() > 63 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS label"));
        }
        pkt.push(lb.len() as u8);
        pkt.extend_from_slice(lb);
    }
    pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
    Ok(pkt)
}

fn skip_dns_wire_name(wire: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0usize;
    loop {
        let b = *wire.get(pos)?;
        if b == 0 {
            return Some(pos + 1);
        }
        if (b & 0xc0) == 0xc0 {
            if pos + 1 >= wire.len() {
                return None;
            }
            return Some(pos + 2);
        }
        let len = (b & 0x3f) as usize;
        pos += 1 + len;
        jumps += 1;
        if pos > wire.len() || jumps > 64 {
            return None;
        }
    }
}

pub(crate) fn parse_first_ipv4_from_dns_reply(wire: &[u8], expected_tx_id: u16) -> Option<Ipv4Addr> {
    if wire.len() < 12 || u16::from_be_bytes([wire[0], wire[1]]) != expected_tx_id {
        return None;
    }
    let qd = u16::from_be_bytes([wire[4], wire[5]]) as usize;
    let an = u16::from_be_bytes([wire[6], wire[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qd {
        pos = skip_dns_wire_name(wire, pos)?;
        pos += 4;
        if pos > wire.len() {
            return None;
        }
    }
    for _ in 0..an {
        pos = skip_dns_wire_name(wire, pos)?;
        if pos + 10 > wire.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([wire[pos], wire[pos + 1]]);
        let rclass = u16::from_be_bytes([wire[pos + 2], wire[pos + 3]]);
        let rdlen = u16::from_be_bytes([wire[pos + 8], wire[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > wire.len() {
            return None;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            return Some(Ipv4Addr::new(wire[pos], wire[pos + 1], wire[pos + 2], wire[pos + 3]));
        }
        pos += rdlen;
    }
    None
}

static WG_IN_TUNNEL_DNS_CACHE: OnceLock<parking_lot::Mutex<HashMap<String, (Ipv4Addr, Instant)>>> = OnceLock::new();

pub fn parse_wg_dns_servers_opt(raw: Option<&str>) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if let Some(s) = raw {
        for part in s.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
            let p = part.trim();
            if let Ok(v4) = p.parse::<Ipv4Addr>() {
                if !out.contains(&v4) {
                    out.push(v4);
                }
            }
        }
    }
    out
}

#[allow(dead_code)]
async fn resolve_domain_inside_wg_peer(peer: &Arc<WireGuardPeerHandle>, domain: &str) -> io::Result<IpAddr> {
    resolve_domain_inside_wg_peer_with_dns(peer, domain, &[]).await
}

static WG_DNS_INFLIGHT: OnceLock<parking_lot::Mutex<HashMap<String, Arc<AsyncMutex<()>>>>> = OnceLock::new();

async fn resolve_domain_inside_wg_peer_with_dns(
    peer: &Arc<WireGuardPeerHandle>,
    domain: &str,
    extra_dns: &[Ipv4Addr],
) -> io::Result<IpAddr> {
    if let Ok(ip) = domain.trim().trim_matches(['[', ']']).parse::<IpAddr>() {
        return Ok(ip);
    }
    let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let cache = WG_IN_TUNNEL_DNS_CACHE.get_or_init(|| parking_lot::Mutex::new(HashMap::new()));
    if let Some(&(ip, ts)) = cache.lock().get(&key) {
        if ts.elapsed() < Duration::from_secs(300) {
            return Ok(IpAddr::V4(ip));
        }
    }

    // Per-domain singleflight deduplication: prevents 8 concurrent cold streams from flooding smoltcp with 32 UDP DNS queries!
    let dns_lock = {
        let mut g = WG_DNS_INFLIGHT
            .get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
            .lock();
        if g.len() >= 256 {
            g.retain(|_, arc| Arc::strong_count(arc) > 1);
            if g.len() >= 256 {
                g.clear();
            }
        }
        g.entry(key.clone())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    };
    let _dns_guard = dns_lock.lock().await;
    if let Some(&(ip, ts)) = cache.lock().get(&key) {
        if ts.elapsed() < Duration::from_secs(300) {
            return Ok(IpAddr::V4(ip));
        }
    }

    let tx_id: u16 = rand::thread_rng().gen::<u16>().max(1);
    let query_wire = build_minimal_wg_dns_a_query(tx_id, &key)?;

    let mut resolvers: Vec<Ipv4Addr> = Vec::with_capacity(6);
    for &custom_ip in extra_dns {
        if !resolvers.contains(&custom_ip) {
            resolvers.push(custom_ip);
        }
    }
    for std_ip in [
        Ipv4Addr::new(1, 1, 1, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        Ipv4Addr::new(223, 5, 5, 5),
        Ipv4Addr::new(9, 9, 9, 9),
    ] {
        if !resolvers.contains(&std_ip) {
            resolvers.push(std_ip);
        }
    }

    // 1. Primary: in-tunnel UDP DNS with fast 220ms second-wave retry so 1 lost UDP packet recovers in ~260ms instead of 950ms!
    let local_port: u16 = rand::thread_rng().gen_range(49152..65000);
    let (tx, mut rx) = mpsc::channel(8);
    let mut resolved = None;
    if peer.cmd_tx.send(WgPeerCmd::RegisterUdp { local_port, tx }).await.is_ok() {
        for &resolver_ip in &resolvers {
            let _ = peer
                .cmd_tx
                .send(WgPeerCmd::SendUdp {
                    local_port,
                    dst_sa: SocketAddr::new(IpAddr::V4(resolver_ip), 53),
                    payload: query_wire.clone(),
                })
                .await;
        }
        let first_wave_deadline = tokio::time::Instant::now() + Duration::from_millis(220);
        while let Ok(Some((payload, _))) = tokio::time::timeout_at(first_wave_deadline, rx.recv()).await {
            if let Some(v4) = parse_first_ipv4_from_dns_reply(&payload, tx_id) {
                resolved = Some(v4);
                break;
            }
        }
        if resolved.is_none() {
            for &resolver_ip in resolvers.iter().take(2) {
                let _ = peer
                    .cmd_tx
                    .send(WgPeerCmd::SendUdp {
                        local_port,
                        dst_sa: SocketAddr::new(IpAddr::V4(resolver_ip), 53),
                        payload: query_wire.clone(),
                    })
                    .await;
            }
            let second_wave_deadline = tokio::time::Instant::now() + Duration::from_millis(480);
            while let Ok(Some((payload, _))) = tokio::time::timeout_at(second_wave_deadline, rx.recv()).await {
                if let Some(v4) = parse_first_ipv4_from_dns_reply(&payload, tx_id) {
                    resolved = Some(v4);
                    break;
                }
            }
        }
        let _ = peer.cmd_tx.send(WgPeerCmd::UnregisterUdp { local_port }).await;
    }

    // 2. Fallback: in-tunnel RFC 1035 TCP DNS (`1.1.1.1:53`) in case WG server firewall filters UDP:53
    if resolved.is_none() {
        let tcp_dns_fut = async {
            let (rep_tx, rep_rx) = oneshot::channel();
            peer.cmd_tx
                .send(WgPeerCmd::OpenTcp {
                    target_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    target_port: 53,
                    reply: rep_tx,
                })
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WG peer closed"))?;
            let (sid, net_rx, tx_queued, tx_waker) = rep_rx
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WG TCP DNS cancelled"))??;
            let mut tcp_s = WgTcpAdapter {
                stream_id: sid,
                rx: net_rx,
                cmd_tx: peer.cmd_tx.clone(),
                tx_queued,
                tx_waker,
                stash: Vec::new(),
                pos: 0,
                closed: false,
            };
            let mut framed = Vec::with_capacity(2 + query_wire.len());
            framed.extend_from_slice(&(query_wire.len() as u16).to_be_bytes());
            framed.extend_from_slice(&query_wire);
            tcp_s.write_all(&framed).await?;
            tcp_s.flush().await?;
            let mut lb = [0u8; 2];
            tcp_s.read_exact(&mut lb).await?;
            let rlen = u16::from_be_bytes(lb) as usize;
            if !(12..=4096).contains(&rlen) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad WG TCP DNS len"));
            }
            let mut resp = vec![0u8; rlen];
            tcp_s.read_exact(&mut resp).await?;
            let _ = tcp_s.shutdown().await;
            parse_first_ipv4_from_dns_reply(&resp, tx_id)
                .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "empty WG TCP DNS reply"))
        };
        if let Ok(Ok(v4)) = tokio::time::timeout(Duration::from_millis(1600), tcp_dns_fut).await {
            resolved = Some(v4);
        }
    }

    if let Some(v4) = resolved {
        let mut g = cache.lock();
        if g.len() >= 1024 {
            g.clear();
        }
        g.insert(key, (v4, Instant::now()));
        Ok(IpAddr::V4(v4))
    } else {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("WireGuard in-tunnel DNS resolution timed out for {domain}"),
        ))
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn establish_wireguard_target_stream_dual(
    endpoint_sa: SocketAddr,
    client_priv_b64: &str,
    server_pub_b64: &str,
    psk_b64: Option<&str>,
    self_ipv4: Ipv4Addr,
    self_ipv6: Option<Ipv6Addr>,
    mtu: usize,
    target: &ProxyTargetAddr,
    fwmark: Option<u32>,
) -> io::Result<BoxedByteStream> {
    establish_wireguard_target_stream_ext(
        endpoint_sa,
        client_priv_b64,
        server_pub_b64,
        psk_b64,
        [0, 0, 0],
        self_ipv4,
        self_ipv6,
        mtu,
        target,
        fwmark,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn establish_wireguard_target_stream_ext(
    endpoint_sa: SocketAddr,
    client_priv_b64: &str,
    server_pub_b64: &str,
    psk_b64: Option<&str>,
    reserved: [u8; 3],
    self_ipv4: Ipv4Addr,
    self_ipv6: Option<Ipv6Addr>,
    mtu: usize,
    target: &ProxyTargetAddr,
    fwmark: Option<u32>,
) -> io::Result<BoxedByteStream> {
    establish_wireguard_target_stream_with_dns(
        endpoint_sa,
        client_priv_b64,
        server_pub_b64,
        psk_b64,
        reserved,
        self_ipv4,
        self_ipv6,
        mtu,
        &[],
        target,
        fwmark,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn establish_wireguard_target_stream_with_dns(
    endpoint_sa: SocketAddr,
    client_priv_b64: &str,
    server_pub_b64: &str,
    psk_b64: Option<&str>,
    reserved: [u8; 3],
    self_ipv4: Ipv4Addr,
    self_ipv6: Option<Ipv6Addr>,
    mtu: usize,
    custom_dns: &[Ipv4Addr],
    target: &ProxyTargetAddr,
    fwmark: Option<u32>,
) -> io::Result<BoxedByteStream> {
    establish_wireguard_target_stream_with_dns_and_fallbacks(
        endpoint_sa,
        &[],
        client_priv_b64,
        server_pub_b64,
        psk_b64,
        reserved,
        self_ipv4,
        self_ipv6,
        mtu,
        custom_dns,
        target,
        fwmark,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn establish_wireguard_target_stream_with_dns_and_fallbacks(
    endpoint_sa: SocketAddr,
    fallback_endpoints: &[SocketAddr],
    client_priv_b64: &str,
    server_pub_b64: &str,
    psk_b64: Option<&str>,
    reserved: [u8; 3],
    self_ipv4: Ipv4Addr,
    self_ipv6: Option<Ipv6Addr>,
    mtu: usize,
    custom_dns: &[Ipv4Addr],
    target: &ProxyTargetAddr,
    fwmark: Option<u32>,
) -> io::Result<BoxedByteStream> {
    let c_h = blake2s_hash(&[client_priv_b64.trim().as_bytes()]);
    let s_h = blake2s_hash(&[server_pub_b64.trim().as_bytes()]);
    let was_cached = WG_TUNNEL_POOL
        .get()
        .map(|m| {
            m.try_lock()
                .map(|g| g.keys().any(|&(_, ch, sh, _)| ch == c_h && sh == s_h))
                .unwrap_or(false)
        })
        .unwrap_or(false);

    let mut peer = get_or_dial_wg_peer_with_fallbacks(
        endpoint_sa,
        fallback_endpoints,
        client_priv_b64,
        server_pub_b64,
        psk_b64,
        reserved,
        self_ipv4,
        self_ipv6,
        mtu,
        fwmark,
    )
    .await?;

    let target_ip = match target {
        ProxyTargetAddr::Ip(sa) => sa.ip(),
        ProxyTargetAddr::Domain(dom, _) => match resolve_domain_inside_wg_peer_with_dns(&peer, dom, custom_dns).await {
            Ok(ip) => ip,
            Err(e) if was_cached => {
                if let Some(pool) = WG_TUNNEL_POOL.get() {
                    let mut g = pool.lock().await;
                    let stale: Vec<WgPoolKey> = g
                        .keys()
                        .filter(|&&(_, ch, sh, _)| ch == c_h && sh == s_h)
                        .copied()
                        .collect();
                    for sk in stale {
                        if let Some(old_h) = g.remove(&sk) {
                            old_h.alive.store(false, Ordering::SeqCst);
                            let _ = old_h.cmd_tx.try_send(WgPeerCmd::Shutdown);
                        }
                    }
                }
                peer = get_or_dial_wg_peer_with_fallbacks(
                    endpoint_sa,
                    fallback_endpoints,
                    client_priv_b64,
                    server_pub_b64,
                    psk_b64,
                    reserved,
                    self_ipv4,
                    self_ipv6,
                    mtu,
                    fwmark,
                )
                .await?;
                resolve_domain_inside_wg_peer_with_dns(&peer, dom, custom_dns).await.map_err(|_| e)?
            }
            Err(e) => return Err(e),
        },
    };

    let (tx, rx) = oneshot::channel();
    peer.cmd_tx
        .send(WgPeerCmd::OpenTcp {
            target_ip,
            target_port: target.port(),
            reply: tx,
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WG peer actor closed"))?;
    let (stream_id, net_rx, tx_queued, tx_waker) = rx
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WG open stream cancelled"))??;

    Ok(Box::new(WgTcpAdapter {
        stream_id,
        rx: net_rx,
        cmd_tx: peer.cmd_tx.clone(),
        tx_queued,
        tx_waker,
        stash: Vec::new(),
        pos: 0,
        closed: false,
    }))
}

#[allow(clippy::too_many_arguments)]
pub async fn establish_wireguard_tcp_stream(
    endpoint_sa: SocketAddr,
    client_priv_b64: &str,
    server_pub_b64: &str,
    psk_b64: Option<&str>,
    self_ipv4: Ipv4Addr,
    mtu: usize,
    target_ip: IpAddr,
    target_port: u16,
    fwmark: Option<u32>,
) -> io::Result<BoxedByteStream> {
    establish_wireguard_tcp_stream_dual(
        endpoint_sa,
        client_priv_b64,
        server_pub_b64,
        psk_b64,
        self_ipv4,
        None,
        mtu,
        target_ip,
        target_port,
        fwmark,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn establish_wireguard_tcp_stream_dual(
    endpoint_sa: SocketAddr,
    client_priv_b64: &str,
    server_pub_b64: &str,
    psk_b64: Option<&str>,
    self_ipv4: Ipv4Addr,
    self_ipv6: Option<Ipv6Addr>,
    mtu: usize,
    target_ip: IpAddr,
    target_port: u16,
    fwmark: Option<u32>,
) -> io::Result<BoxedByteStream> {
    let peer = get_or_dial_wg_peer_ext(
        endpoint_sa,
        client_priv_b64,
        server_pub_b64,
        psk_b64,
        [0, 0, 0],
        self_ipv4,
        self_ipv6,
        mtu,
        fwmark,
    )
    .await?;

    let (tx, rx) = oneshot::channel();
    peer.cmd_tx
        .send(WgPeerCmd::OpenTcp {
            target_ip,
            target_port,
            reply: tx,
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WG peer actor closed"))?;
    let (stream_id, net_rx, tx_queued, tx_waker) = rx
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WG open stream cancelled"))??;

    Ok(Box::new(WgTcpAdapter {
        stream_id,
        rx: net_rx,
        cmd_tx: peer.cmd_tx.clone(),
        tx_queued,
        tx_waker,
        stash: Vec::new(),
        pos: 0,
        closed: false,
    }))
}

struct WgTcpAdapter {
    stream_id: u64,
    rx: mpsc::Receiver<Vec<u8>>,
    cmd_tx: mpsc::Sender<WgPeerCmd>,
    tx_queued: Arc<AtomicUsize>,
    tx_waker: Arc<parking_lot::Mutex<Option<Waker>>>,
    stash: Vec<u8>,
    pos: usize,
    closed: bool,
}

impl Drop for WgTcpAdapter {
    fn drop(&mut self) {
        if !self.closed {
            let _ = self.cmd_tx.try_send(WgPeerCmd::TcpClose {
                stream_id: self.stream_id,
            });
        }
    }
}

impl AsyncRead for WgTcpAdapter {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.pos < self.stash.len() {
            let avail = &self.stash[self.pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.pos += n;
            if self.pos == self.stash.len() {
                self.stash.clear();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.stash = chunk;
                    self.pos = n;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for WgTcpAdapter {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.tx_queued.load(Ordering::Acquire) >= WG_FLOW_TX_HIGH_WATER {
            *self.tx_waker.lock() = Some(cx.waker().clone());
            if self.tx_queued.load(Ordering::Acquire) >= WG_FLOW_TX_HIGH_WATER {
                return Poll::Pending;
            }
        }
        let take = src.len().min(65536);
        self.tx_queued.fetch_add(take, Ordering::AcqRel);
        match self.cmd_tx.try_send(WgPeerCmd::TcpWrite {
            stream_id: self.stream_id,
            data: src[..take].to_vec(),
        }) {
            Ok(()) => Poll::Ready(Ok(take)),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.tx_queued.fetch_sub(take, Ordering::AcqRel);
                *self.tx_waker.lock() = Some(cx.waker().clone());
                Poll::Pending
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.tx_queued.fetch_sub(take, Ordering::AcqRel);
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "WG tunnel closed")))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.closed = true;
        let _ = self.cmd_tx.try_send(WgPeerCmd::TcpClose {
            stream_id: self.stream_id,
        });
        Poll::Ready(Ok(()))
    }
}

/// Native WireGuard UDP Tunnel Session (`AsyncUdpSession`) backed by standard `smoltcp::socket::udp::Socket`.
pub struct WireGuardUdpSession {
    peer: Arc<WireGuardPeerHandle>,
    local_port: u16,
    custom_dns: Vec<Ipv4Addr>,
    rx: AsyncMutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
}

impl Drop for WireGuardUdpSession {
    fn drop(&mut self) {
        let _ = self.peer.cmd_tx.try_send(WgPeerCmd::UnregisterUdp {
            local_port: self.local_port,
        });
    }
}

impl WireGuardUdpSession {
    #[allow(clippy::too_many_arguments)]
    pub async fn establish(
        endpoint_sa: SocketAddr,
        client_priv_b64: &str,
        server_pub_b64: &str,
        psk_b64: Option<&str>,
        self_ipv4: Ipv4Addr,
        self_ipv6: Option<Ipv6Addr>,
        mtu: usize,
        fwmark: Option<u32>,
    ) -> io::Result<Self> {
        Self::establish_ext(
            endpoint_sa,
            client_priv_b64,
            server_pub_b64,
            psk_b64,
            [0, 0, 0],
            self_ipv4,
            self_ipv6,
            mtu,
            fwmark,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn establish_ext(
        endpoint_sa: SocketAddr,
        client_priv_b64: &str,
        server_pub_b64: &str,
        psk_b64: Option<&str>,
        reserved: [u8; 3],
        self_ipv4: Ipv4Addr,
        self_ipv6: Option<Ipv6Addr>,
        mtu: usize,
        fwmark: Option<u32>,
    ) -> io::Result<Self> {
        Self::establish_with_fallbacks(
            endpoint_sa,
            &[],
            client_priv_b64,
            server_pub_b64,
            psk_b64,
            reserved,
            self_ipv4,
            self_ipv6,
            mtu,
            fwmark,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn establish_with_fallbacks(
        endpoint_sa: SocketAddr,
        fallback_endpoints: &[SocketAddr],
        client_priv_b64: &str,
        server_pub_b64: &str,
        psk_b64: Option<&str>,
        reserved: [u8; 3],
        self_ipv4: Ipv4Addr,
        self_ipv6: Option<Ipv6Addr>,
        mtu: usize,
        fwmark: Option<u32>,
    ) -> io::Result<Self> {
        let peer = get_or_dial_wg_peer_with_fallbacks(
            endpoint_sa,
            fallback_endpoints,
            client_priv_b64,
            server_pub_b64,
            psk_b64,
            reserved,
            self_ipv4,
            self_ipv6,
            mtu,
            fwmark,
        )
        .await?;
        let local_port: u16 = rand::thread_rng().gen_range(40000..64000);
        let (tx, rx) = mpsc::channel(256);
        peer.cmd_tx
            .send(WgPeerCmd::RegisterUdp { local_port, tx })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WG peer actor closed"))?;
        Ok(Self {
            peer,
            local_port,
            custom_dns: Vec::new(),
            rx: AsyncMutex::new(rx),
        })
    }

    pub fn with_custom_dns(mut self, custom_dns: Vec<Ipv4Addr>) -> Self {
        self.custom_dns = custom_dns;
        self
    }
}

impl AsyncUdpSession for WireGuardUdpSession {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a ProxyTargetAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let dst_sa = match target {
                ProxyTargetAddr::Ip(sa) => *sa,
                ProxyTargetAddr::Domain(d, p) => {
                    let ip = resolve_domain_inside_wg_peer_with_dns(&self.peer, d, &self.custom_dns).await?;
                    SocketAddr::new(ip, *p)
                }
            };
            self.peer
                .cmd_tx
                .send(WgPeerCmd::SendUdp {
                    local_port: self.local_port,
                    dst_sa,
                    payload: payload.to_vec(),
                })
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WG peer closed"))
        })
    }

    fn recv_from<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = io::Result<(Vec<u8>, ProxyTargetAddr)>> + Send + 'a>> {
        Box::pin(async move {
            let mut g = self.rx.lock().await;
            let (data, remote_sa) = g
                .recv()
                .await
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "WG UDP session closed"))?;
            Ok((data, ProxyTargetAddr::Ip(remote_sa)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_replay_window_check_is_read_only_and_commit_updates() {
        let mut w = ReplayWindow2048::new();
        assert!(w.commit(0));
        assert!(w.commit(1));
        // A forged huge counter only gets *checked* (bad AEAD tag => never committed).
        assert!(w.check((1u64 << 59) + 12345));
        // Subsequent legitimate low counters must still be accepted.
        assert!(w.check(2));
        assert!(w.commit(2));
        // Replays are rejected by both check and commit.
        assert!(!w.check(2));
        assert!(!w.commit(2));
        assert!(!w.check(1u64 << 60));
        // After a real advance, too-old counters fall out of the window.
        assert!(w.commit(5000));
        assert!(!w.check(3));
        assert!(w.check(4999));
    }

    #[test]
    fn test_wireguard_noise_ikpsk2_monotonic_tai64n_and_smoltcp_udp() {
        let c_sec = X25519Secret::from([0x11; 32]);
        let s_sec = X25519Secret::from([0x22; 32]);
        let s_pub = X25519Public::from(&s_sec);

        let c_b64 = base64::engine::general_purpose::STANDARD.encode(c_sec.to_bytes());
        let s_b64 = base64::engine::general_purpose::STANDARD.encode(s_pub.as_bytes());
        let (_st, pkt) = WireGuardSession::initiate_handshake(&c_b64, &s_b64, None, [1, 2, 3]).unwrap();
        assert_eq!(pkt.len(), 148);
        assert_eq!(pkt[0], 1);
        assert_eq!(&pkt[1..4], &[1, 2, 3]);

        // Verify strictly increasing TAI64N across rapid-fire calls
        let mut prev = tai64n_now();
        for _ in 0..50 {
            let cur = tai64n_now();
            assert!(cur > prev, "TAI64N must strictly increase");
            let ns = u32::from_be_bytes([cur[8], cur[9], cur[10], cur[11]]);
            assert!(ns < 1_000_000_000);
            prev = cur;
        }
    }

    #[tokio::test]
    async fn test_wireguard_full_tunnel_slash0_route_syn_ack_tcp_and_udp_roundtrip() {
        let c_sec = X25519Secret::from([0x21; 32]);
        let c_pub = X25519Public::from(&c_sec);
        let s_sec = X25519Secret::from([0x42; 32]);
        let s_pub = X25519Public::from(&s_sec);
        let psk = [0x77u8; 32];
        let b64 = base64::engine::general_purpose::STANDARD;
        let c_priv_b64 = b64.encode(c_sec.to_bytes());
        let s_pub_b64 = b64.encode(s_pub.as_bytes());
        let psk_b64 = b64.encode(psk);

        let srv_udp = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_sa = srv_udp.local_addr().unwrap();
        let srv_udp_task = srv_udp.clone();

        tokio::spawn(async move {
            let mut phy = WgSmolPhy {
                rx: VecDeque::new(),
                tx: VecDeque::new(),
                mtu: 1340,
            };
            let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut phy, SmolInstant::from_millis(0));
            // Bind `/0` so any destination routed through the WG tunnel (`203.0.113.88:80`) is accepted on-link!
            iface.update_ip_addrs(|a| {
                let _ = a.push(IpCidr::new(IpAddress::v4(203, 0, 113, 88), 0));
            });
            let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(203, 0, 113, 88));
            let mut sockets = SocketSet::new(vec![]);
            let mut ts = TcpSocket::new(
                TcpSocketBuffer::new(vec![0u8; 65536]),
                TcpSocketBuffer::new(vec![0u8; 65536]),
            );
            ts.listen(80).unwrap();
            let tcp_h = sockets.add(ts);

            let mut us = SmolUdpSocket::new(
                UdpSocketBuffer::new(vec![UdpPacketMetadata::EMPTY; 16], vec![0u8; 16384]),
                UdpSocketBuffer::new(vec![UdpPacketMetadata::EMPTY; 16], vec![0u8; 16384]),
            );
            us.bind(IpListenEndpoint { addr: None, port: 53535 }).unwrap();
            let udp_h = sockets.add(us);

            let boot = Instant::now();
            let mut rx_cipher: Option<ChaCha20Poly1305> = None;
            let mut tx_cipher: Option<ChaCha20Poly1305> = None;
            let mut cli_idx: u32 = 0;
            let srv_idx: u32 = 0x99887766;
            let mut srv_tx_ctr: u64 = 0;
            let mut buf = [0u8; 4096];

            while let Ok((n, peer)) = srv_udp_task.recv_from(&mut buf).await {
                if n == 148 && buf[0] == 1 {
                    cli_idx = u32::from_le_bytes(buf[4..8].try_into().unwrap());
                    let mut c_eph_arr = [0u8; 32];
                    c_eph_arr.copy_from_slice(&buf[8..40]);
                    let c_eph = X25519Public::from(c_eph_arr);

                    let mut ck = blake2s_hash(&[WG_CONSTRUCTION]);
                    let id_hash = blake2s_hash(&[&ck, WG_IDENTIFIER]);
                    let mut h = blake2s_hash(&[&id_hash, s_pub.as_bytes()]);
                    ck = wg_hkdf(&ck, c_eph.as_bytes()).0;
                    h = blake2s_hash(&[&h, c_eph.as_bytes()]);

                    let es = s_sec.diffie_hellman(&c_eph);
                    let (ck2, k1, _) = wg_hkdf(&ck, es.as_bytes());
                    ck = ck2;
                    let mut dec_static = buf[40..88].to_vec();
                    ChaCha20Poly1305::new_from_slice(&k1).unwrap()
                        .decrypt_in_place(Nonce::from_slice(&wg_nonce(0)), &h, &mut dec_static).unwrap();
                    assert_eq!(&dec_static[..], c_pub.as_bytes());
                    h = blake2s_hash(&[&h, &buf[40..88]]);

                    let ss = s_sec.diffie_hellman(&c_pub);
                    let (ck3, k2, _) = wg_hkdf(&ck, ss.as_bytes());
                    ck = ck3;
                    let mut dec_ts = buf[88..116].to_vec();
                    ChaCha20Poly1305::new_from_slice(&k2).unwrap()
                        .decrypt_in_place(Nonce::from_slice(&wg_nonce(0)), &h, &mut dec_ts).unwrap();
                    h = blake2s_hash(&[&h, &buf[88..116]]);

                    let s_eph_sec = X25519Secret::from([0x66; 32]);
                    let s_eph_pub = X25519Public::from(&s_eph_sec);
                    ck = wg_hkdf(&ck, s_eph_pub.as_bytes()).0;
                    h = blake2s_hash(&[&h, s_eph_pub.as_bytes()]);
                    ck = wg_hkdf(&ck, s_eph_sec.diffie_hellman(&c_eph).as_bytes()).0;
                    ck = wg_hkdf(&ck, s_eph_sec.diffie_hellman(&c_pub).as_bytes()).0;
                    let (ck_psk, tau, k_empty) = wg_hkdf(&ck, &psk);
                    ck = ck_psk;
                    h = blake2s_hash(&[&h, &tau]);

                    let mut empty_ct = Vec::new();
                    ChaCha20Poly1305::new_from_slice(&k_empty).unwrap()
                        .encrypt_in_place(Nonce::from_slice(&wg_nonce(0)), &h, &mut empty_ct).unwrap();

                    let (k_c2s, k_s2c, _) = wg_hkdf(&ck, &[]);
                    rx_cipher = Some(ChaCha20Poly1305::new_from_slice(&k_c2s).unwrap());
                    tx_cipher = Some(ChaCha20Poly1305::new_from_slice(&k_s2c).unwrap());
                    srv_tx_ctr = 0;

                    let mut resp = [0u8; 92];
                    resp[0] = 2;
                    resp[4..8].copy_from_slice(&srv_idx.to_le_bytes());
                    resp[8..12].copy_from_slice(&cli_idx.to_le_bytes());
                    resp[12..44].copy_from_slice(s_eph_pub.as_bytes());
                    resp[44..60].copy_from_slice(&empty_ct);
                    let mac1_k = blake2s_hash(&[WG_LABEL_MAC1, c_pub.as_bytes()]);
                    let mac1 = blake2s_mac16(&mac1_k, &resp[..60]);
                    resp[60..76].copy_from_slice(&mac1);
                    srv_udp_task.send_to(&resp, peer).await.unwrap();
                } else if n >= 32 && buf[0] == 4 {
                    if let Some(ref rc) = rx_cipher {
                        let ctr = u64::from_le_bytes(buf[8..16].try_into().unwrap());
                        let mut ct = buf[16..n].to_vec();
                        if rc.decrypt_in_place(Nonce::from_slice(&wg_nonce(ctr)), b"", &mut ct).is_ok() && ct.len() >= 20 {
                            let ihl_tot = u16::from_be_bytes([ct[2], ct[3]]) as usize;
                            if ihl_tot <= ct.len() {
                                phy.rx.push_back(ct[..ihl_tot].to_vec());
                            }
                        }
                    }
                }

                let now_smol = SmolInstant::from_millis(boot.elapsed().as_millis() as i64);
                let _ = iface.poll(now_smol, &mut phy, &mut sockets);
                {
                    let s = sockets.get_mut::<TcpSocket>(tcp_h);
                    if s.can_recv() {
                        let mut rtmp = [0u8; 1024];
                        let rn = s.recv_slice(&mut rtmp).unwrap_or(0);
                        if rn > 0 && s.can_send() {
                            let _ = s.send_slice(b"HTTP/1.1 204 No Content\r\nX-WG: ALIVE\r\n\r\n");
                            s.close();
                        }
                    }
                }
                {
                    let u = sockets.get_mut::<SmolUdpSocket>(udp_h);
                    if let Ok((upay, meta)) = u.recv() {
                        let mut urep = b"WG_UDP_ACK:".to_vec();
                        urep.extend_from_slice(upay);
                        let _ = u.send_slice(&urep, meta);
                    }
                }
                let _ = iface.poll(now_smol, &mut phy, &mut sockets);
                if let Some(ref tc) = tx_cipher {
                    while let Some(mut plain) = phy.tx.pop_front() {
                        let pad = (16 - (plain.len() % 16)) % 16;
                        plain.resize(plain.len() + pad, 0);
                        tc.encrypt_in_place(Nonce::from_slice(&wg_nonce(srv_tx_ctr)), b"", &mut plain).unwrap();
                        let mut pkt = Vec::with_capacity(16 + plain.len());
                        pkt.push(4);
                        pkt.extend_from_slice(&[0, 0, 0]);
                        pkt.extend_from_slice(&cli_idx.to_le_bytes());
                        pkt.extend_from_slice(&srv_tx_ctr.to_le_bytes());
                        pkt.extend_from_slice(&plain);
                        srv_tx_ctr += 1;
                        let _ = srv_udp_task.send_to(&pkt, peer).await;
                    }
                }
            }
        });

        // Dial public IP `203.0.113.88:80` from `self_ipv4 = 10.66.66.2` (`mtu = 1420`) —
        // proves `/0` CIDR + default route + SYN-ACK `pending_open` + inner TCP & UDP all succeed!
        let mut s = establish_wireguard_tcp_stream(
            srv_sa,
            &c_priv_b64,
            &s_pub_b64,
            Some(&psk_b64),
            Ipv4Addr::new(10, 66, 66, 2),
            1420,
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88)),
            80,
            None,
        )
        .await
        .expect("WireGuard inner TCP dial to external IP 203.0.113.88:80 must succeed");
        s.write_all(b"GET /generate_204 HTTP/1.1\r\nHost: 203.0.113.88\r\n\r\n").await.unwrap();
        s.flush().await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp).contains("204 No Content"));

        let wg_u = WireGuardUdpSession::establish(
            srv_sa,
            &c_priv_b64,
            &s_pub_b64,
            Some(&psk_b64),
            Ipv4Addr::new(10, 66, 66, 2),
            None,
            1420,
            None,
        )
        .await
        .unwrap();
        wg_u.send_to(b"PING53", &ProxyTargetAddr::Ip("203.0.113.88:53535".parse().unwrap())).await.unwrap();
        let (udata, _) = tokio::time::timeout(Duration::from_secs(2), wg_u.recv_from()).await.unwrap().unwrap();
        assert_eq!(udata, b"WG_UDP_ACK:PING53");
    }
}

