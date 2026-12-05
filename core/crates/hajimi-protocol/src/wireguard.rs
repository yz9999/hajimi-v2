//! Pure-Rust WireGuard (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`) Multiplexed Dual-Stack Tunnel.
//! Upgrades v0.8.0 single-stream WG to a production-grade shared peer engine:
//! - Shared `WireGuardPeerHandle` pool per `(endpoint, static_key)` so concurrent TCP/UDP flows never
//!   clobber the server's peer keypair with duplicate `Noise_IKpsk2` initiations
//! - Full IPv4 + IPv6 (`self-ip` & `self-ip-v6`) target support via `smoltcp` dual-stack routes
//! - Seamless 150s soft rekeying (`REKEY_AFTER_TIME_SECS = 150`) preventing 180s `REJECT_AFTER_TIME` drops
//! - Native L3+L4 `WireGuardUdpSession` (`AsyncUdpSession`) for DNS/QUIC over WireGuard
//! - `iface.poll_delay()` event-driven sleep (zero 15ms idle CPU wakeups)

use crate::carriers::{dial_protected_udp, BoxedByteStream};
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
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv6Address};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroize;

const WG_CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const WG_IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const WG_LABEL_MAC1: &[u8] = b"mac1----";
const REKEY_AFTER_TIME_SECS: u64 = 150;
const REJECT_AFTER_TIME_SECS: u64 = 180;

type HmacBlake2s = SimpleHmac<Blake2s256>;
type Blake2sMac128 = Blake2sMac<blake2::digest::consts::U16>;

fn blake2s_hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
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

fn tai64n_now() -> [u8; 12] {
    let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let tai_secs = 0x4000_0000_0000_000au64.wrapping_add(d.as_secs());
    let mut out = [0u8; 12];
    out[0..8].copy_from_slice(&tai_secs.to_be_bytes());
    out[8..12].copy_from_slice(&d.subsec_nanos().to_be_bytes());
    out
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
        if let Some(p_str) = psk_b64.filter(|s| !s.is_empty()) {
            let p_vec = base64::engine::general_purpose::STANDARD
                .decode(p_str.trim())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("WG psk: {e}")))?;
            if p_vec.len() == 32 {
                psk.copy_from_slice(&p_vec);
            }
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
        let (ck2, k1, _) = wg_hkdf(&ck, es.as_bytes());
        ck = ck2;

        let mut enc_static = c_static_pub.as_bytes().to_vec();
        ChaCha20Poly1305::new_from_slice(&k1)
            .unwrap()
            .encrypt_in_place(Nonce::from_slice(&wg_nonce(0)), &h, &mut enc_static)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "WG static seal failed"))?;
        h = blake2s_hash(&[&h, &enc_static]);

        let ss = c_static_sec.diffie_hellman(&s_static_pub);
        let (ck3, k2, _) = wg_hkdf(&ck, ss.as_bytes());
        ck = ck3;

        let mut enc_ts = tai64n_now().to_vec();
        ChaCha20Poly1305::new_from_slice(&k2)
            .unwrap()
            .encrypt_in_place(Nonce::from_slice(&wg_nonce(0)), &h, &mut enc_ts)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "WG timestamp seal failed"))?;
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
        let mut s_eph_arr = [0u8; 32];
        s_eph_arr.copy_from_slice(&resp92[12..44]);
        let s_eph_pub = X25519Public::from(s_eph_arr);

        let mut ck = wg_hkdf(&state.ck, s_eph_pub.as_bytes()).0;
        let mut h = blake2s_hash(&[&state.h, s_eph_pub.as_bytes()]);

        let ee = state.eph_sec.diffie_hellman(&s_eph_pub);
        ck = wg_hkdf(&ck, ee.as_bytes()).0;
        let se = state.c_static_sec.diffie_hellman(&s_eph_pub);
        ck = wg_hkdf(&ck, se.as_bytes()).0;

        let (ck_psk, tau, k_empty) = wg_hkdf(&ck, &state.psk);
        ck = ck_psk;
        h = blake2s_hash(&[&h, &tau]);

        let mut empty_ct = resp92[44..60].to_vec();
        ChaCha20Poly1305::new_from_slice(&k_empty)
            .unwrap()
            .decrypt_in_place(Nonce::from_slice(&wg_nonce(0)), &h, &mut empty_ct)
            .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "WG Type 2 AEAD auth failed"))?;

        let (send_key, recv_key, _) = wg_hkdf(&ck, &[]);
        Ok(Self {
            client_idx: state.client_idx,
            server_idx: srv_idx,
            reserved: state.reserved,
            send_cipher: ChaCha20Poly1305::new_from_slice(&send_key).unwrap(),
            recv_cipher: ChaCha20Poly1305::new_from_slice(&recv_key).unwrap(),
            send_counter: 0,
            replay: ReplayWindow2048::new(),
            established_at: Instant::now(),
        })
    }

    pub fn needs_rekey(&self) -> bool {
        self.established_at.elapsed().as_secs() >= REKEY_AFTER_TIME_SECS
    }

    pub fn encapsulate_l3(&mut self, l3_ip: &[u8]) -> io::Result<Vec<u8>> {
        if self.established_at.elapsed().as_secs() >= REJECT_AFTER_TIME_SECS {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "WG REJECT_AFTER_TIME (180s)"));
        }
        let pad_len = (16 - (l3_ip.len() % 16)) % 16;
        let mut body = Vec::with_capacity(l3_ip.len() + pad_len + 16);
        body.extend_from_slice(l3_ip);
        body.resize(l3_ip.len() + pad_len, 0);

        let counter = self.send_counter;
        self.send_counter += 1;
        self.send_cipher
            .encrypt_in_place(Nonce::from_slice(&wg_nonce(counter)), b"", &mut body)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "WG Type 4 seal failed"))?;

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
        if !self.replay.accept(counter) {
            return Ok(None);
        }
        let mut ct = pkt[16..].to_vec();
        self.recv_cipher
            .decrypt_in_place(Nonce::from_slice(&wg_nonce(counter)), b"", &mut ct)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "WG Type 4 open failed"))?;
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

pub struct WgInitiationState {
    pub client_idx: u32,
    pub reserved: [u8; 3],
    c_static_sec: X25519Secret,
    eph_sec: X25519Secret,
    psk: [u8; 32],
    ck: [u8; 32],
    h: [u8; 32],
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

enum WgPeerCmd {
    OpenTcp {
        target_ip: IpAddr,
        target_port: u16,
        reply: oneshot::Sender<io::Result<(u64, mpsc::Receiver<Vec<u8>>)>>,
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
    SendRawL3 {
        l3_pkt: Vec<u8>,
    },
    UnregisterUdp {
        local_port: u16,
    },
    Shutdown,
}

struct ManagedWgTcpFlow {
    handle: SocketHandle,
    pending_tx: VecDeque<u8>,
    rx_to_app: Option<mpsc::Sender<Vec<u8>>>,
    closing: bool,
}

pub struct WireGuardPeerHandle {
    cmd_tx: mpsc::Sender<WgPeerCmd>,
    self_ipv4: Ipv4Addr,
    self_ipv6: Ipv6Addr,
    alive: Arc<AtomicBool>,
}

type WgPoolKey = (SocketAddr, [u8; 32], [u8; 32]);
static WG_TUNNEL_POOL: OnceLock<AsyncMutex<HashMap<WgPoolKey, Arc<WireGuardPeerHandle>>>> = OnceLock::new();

pub async fn shutdown_wireguard_pools() {
    if let Some(pool) = WG_TUNNEL_POOL.get() {
        let mut guard = pool.lock().await;
        for (_, h) in guard.drain() {
            let _ = h.cmd_tx.try_send(WgPeerCmd::Shutdown);
        }
    }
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
    let handle = get_or_dial_wg_peer(
        endpoint_sa,
        client_priv_b64,
        server_pub_b64,
        psk_b64,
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

#[allow(clippy::too_many_arguments)]
async fn get_or_dial_wg_peer(
    endpoint_sa: SocketAddr,
    client_priv_b64: &str,
    server_pub_b64: &str,
    psk_b64: Option<&str>,
    self_ipv4: Ipv4Addr,
    self_ipv6: Option<Ipv6Addr>,
    mtu: usize,
    fwmark: Option<u32>,
) -> io::Result<Arc<WireGuardPeerHandle>> {
    let key: WgPoolKey = (
        endpoint_sa,
        blake2s_hash(&[client_priv_b64.trim().as_bytes()]),
        blake2s_hash(&[server_pub_b64.trim().as_bytes()]),
    );
    let pool = WG_TUNNEL_POOL.get_or_init(|| AsyncMutex::new(HashMap::new()));
    {
        let mut guard = pool.lock().await;
        if let Some(existing) = guard.get(&key) {
            if existing.alive.load(Ordering::Relaxed) {
                return Ok(existing.clone());
            }
            guard.remove(&key);
        }
    }

    let udp = Arc::new(dial_protected_udp(endpoint_sa.is_ipv6(), fwmark)?);
    udp.connect(endpoint_sa).await?;

    let (init_state, init_pkt) = WireGuardSession::initiate_handshake(client_priv_b64, server_pub_b64, psk_b64, [0, 0, 0])?;
    udp.send(&init_pkt).await?;

    let mut resp_buf = [0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(5), udp.recv(&mut resp_buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WireGuard handshake timed out"))??;
    let initial_wg = WireGuardSession::complete_handshake(init_state, &resp_buf[..n])?;

    let v6_addr = self_ipv6.unwrap_or_else(|| Ipv6Addr::new(0xfd00, 0x6861, 0x6a69, 0x66, 0, 0, 0, 2));
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<WgPeerCmd>(512);
    let alive = Arc::new(AtomicBool::new(true));
    let alive_bg = alive.clone();

    let priv_owned = client_priv_b64.to_string();
    let pub_owned = server_pub_b64.to_string();
    let psk_owned = psk_b64.map(|s| s.to_string());

    tokio::spawn(async move {
        let mut cur_wg = initial_wg;
        let mut prev_wg: Option<WireGuardSession> = None;
        let mut pending_rekey: Option<(Instant, WgInitiationState)> = None;

        let mut phy = WgSmolPhy {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu: mtu.clamp(576, 1500),
        };
        let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut phy, SmolInstant::from_millis(0));
        iface.update_ip_addrs(|addrs| {
            let v4o = self_ipv4.octets();
            let _ = addrs.push(IpCidr::new(IpAddress::v4(v4o[0], v4o[1], v4o[2], v4o[3]), 32));
            let v6o = v6_addr.octets();
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(Ipv6Address::from_bytes(&v6o)), 128));
        });
        let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(10, 0, 0, 1));
        let _ = iface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Address::new(0xfd00, 0x6861, 0x6a69, 0x66, 0, 0, 0, 1));

        let mut sockets = SocketSet::new(vec![]);
        let mut tcp_flows: HashMap<u64, ManagedWgTcpFlow> = HashMap::new();
        let mut udp_ports: HashMap<u16, mpsc::Sender<(Vec<u8>, SocketAddr)>> = HashMap::new();
        let mut next_sid: u64 = 1;
        let mut next_ephemeral: u16 = rand::thread_rng().gen_range(32768..60000);
        let boot = Instant::now();
        let mut ubuf = vec![0u8; 65536];

        loop {
            // 1. Trigger soft rekey at 150s so long-lived flows never hit 180s REJECT_AFTER_TIME
            if cur_wg.needs_rekey() {
                let rekey_stale = pending_rekey
                    .as_ref()
                    .map(|(t, _)| t.elapsed() > Duration::from_secs(5))
                    .unwrap_or(true);
                if rekey_stale {
                    if let Ok((st, pkt)) = WireGuardSession::initiate_handshake(
                        &priv_owned,
                        &pub_owned,
                        psk_owned.as_deref(),
                        cur_wg.reserved,
                    ) {
                        let _ = udp.send(&pkt).await;
                        pending_rekey = Some((Instant::now(), st));
                    }
                }
            }

            let now_ms = boot.elapsed().as_millis() as i64;
            let now_smol = SmolInstant::from_millis(now_ms);
            let _ = iface.poll(now_smol, &mut phy, &mut sockets);

            let mut dead_streams = Vec::new();
            let mut scratch = [0u8; 16384];
            for (&sid, flow) in tcp_flows.iter_mut() {
                let s = sockets.get_mut::<TcpSocket>(flow.handle);
                while !flow.pending_tx.is_empty() && s.can_send() {
                    let slice = flow.pending_tx.make_contiguous();
                    if let Ok(sent) = s.send_slice(slice) {
                        if sent == 0 {
                            break;
                        }
                        flow.pending_tx.drain(..sent);
                    } else {
                        break;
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
                        // Backpressure: leave unread bytes in smoltcp's 512 KiB receive window!
                        break;
                    }
                    match s.recv_slice(&mut scratch) {
                        Ok(got) if got > 0 => {
                            let _ = tx_chan.try_send(scratch[..got].to_vec());
                        }
                        _ => break,
                    }
                }
                // Crucial: when remote sends FIN (`CloseWait` / `LastAck` / `Closed`) and all rx bytes are drained,
                // drop `rx_to_app` immediately so `WgTcpAdapter::poll_read` receives clean EOF (`Ok(0)`)!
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
            let sleep_dur = if any_rx_blocked {
                Duration::from_millis(2)
            } else if tcp_flows.is_empty() && udp_ports.is_empty() && pending_rekey.is_none() {
                Duration::from_secs(10)
            } else {
                iface
                    .poll_delay(now_smol, &sockets)
                    .map(|d| Duration::from_millis(d.total_millis().clamp(1, 2000)))
                    .unwrap_or_else(|| Duration::from_millis(250))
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
                                if let Ok(new_sess) = WireGuardSession::complete_handshake(st, pkt) {
                                    prev_wg = Some(std::mem::replace(&mut cur_wg, new_sess));
                                }
                            }
                        } else {
                            let decap = match cur_wg.decapsulate_l3(pkt) {
                                Ok(Some(p)) => Some(p),
                                _ => prev_wg.as_mut().and_then(|old| old.decapsulate_l3(pkt).ok().flatten()),
                            };
                            if let Some(l3) = decap {
                                if let Some((dst_port, remote_sa, payload)) = parse_inbound_l3_udp(&l3) {
                                    if let Some(tx) = udp_ports.get(&dst_port) {
                                        let _ = tx.try_send((payload, remote_sa));
                                    } else {
                                        phy.rx.push_back(l3);
                                    }
                                } else {
                                    phy.rx.push_back(l3);
                                }
                            }
                        }
                        batch_cnt += 1;
                        if batch_cnt >= 32 {
                            break;
                        }
                        match udp.try_recv(&mut ubuf) {
                            Ok(next_n) if next_n > 0 => rn = next_n,
                            _ => break,
                        }
                    }
                }
                maybe_cmd = cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else { break };
                    match cmd {
                        WgPeerCmd::OpenTcp { target_ip, target_port, reply } => {
                            if tcp_flows.len() >= 256 {
                                let _ = reply.send(Err(io::Error::new(io::ErrorKind::Other, "WG mux flow limit reached")));
                                continue;
                            }
                            let mut tcp_sock = TcpSocket::new(
                                TcpSocketBuffer::new(vec![0u8; 524_288]),
                                TcpSocketBuffer::new(vec![0u8; 524_288]),
                            );
                            tcp_sock.set_nagle_enabled(false);
                            let handle = sockets.add(tcp_sock);
                            next_ephemeral = if next_ephemeral >= 60999 { 32768 } else { next_ephemeral + 1 };
                            let remote_ep = match target_ip {
                                IpAddr::V4(v4) => {
                                    let o = v4.octets();
                                    (IpAddress::v4(o[0], o[1], o[2], o[3]), target_port)
                                }
                                IpAddr::V6(v6) => {
                                    let o = v6.octets();
                                    (IpAddress::Ipv6(Ipv6Address::from_bytes(&o)), target_port)
                                }
                            };
                            let connect_res = sockets
                                .get_mut::<TcpSocket>(handle)
                                .connect(iface.context(), remote_ep, next_ephemeral);
                            if let Err(e) = connect_res {
                                sockets.remove(handle);
                                let _ = reply.send(Err(io::Error::new(io::ErrorKind::InvalidInput, format!("WG smoltcp connect: {e}"))));
                                continue;
                            }
                            let sid = next_sid;
                            next_sid += 1;
                            let (rx_tx, rx_rx) = mpsc::channel(256);
                            tcp_flows.insert(sid, ManagedWgTcpFlow {
                                handle,
                                pending_tx: VecDeque::new(),
                                rx_to_app: Some(rx_tx),
                                closing: false,
                            });
                            let _ = reply.send(Ok((sid, rx_rx)));
                        }
                        WgPeerCmd::TcpWrite { stream_id, data } => {
                            if let Some(f) = tcp_flows.get_mut(&stream_id) {
                                if f.pending_tx.len() < 2 * 1024 * 1024 {
                                    f.pending_tx.extend(data);
                                }
                            }
                        }
                        WgPeerCmd::TcpClose { stream_id } => {
                            if let Some(f) = tcp_flows.get_mut(&stream_id) {
                                f.closing = true;
                            }
                        }
                        WgPeerCmd::RegisterUdp { local_port, tx } => {
                            udp_ports.insert(local_port, tx);
                        }
                        WgPeerCmd::SendRawL3 { l3_pkt } => {
                            if let Ok(wg_pkt) = cur_wg.encapsulate_l3(&l3_pkt) {
                                let _ = udp.send(&wg_pkt).await;
                            }
                        }
                        WgPeerCmd::UnregisterUdp { local_port } => {
                            udp_ports.remove(&local_port);
                        }
                        WgPeerCmd::Shutdown => break,
                    }
                }
                _ = tokio::time::sleep(sleep_dur) => {}
            }
        }
        alive_bg.store(false, Ordering::SeqCst);
    });

    let handle = Arc::new(WireGuardPeerHandle {
        cmd_tx,
        self_ipv4,
        self_ipv6: v6_addr,
        alive,
    });
    {
        let mut guard = pool.lock().await;
        if guard.len() > 32 {
            guard.retain(|_, h| h.alive.load(Ordering::Relaxed));
        }
        guard.insert(key, handle.clone());
    }
    Ok(handle)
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
    let peer = get_or_dial_wg_peer(
        endpoint_sa,
        client_priv_b64,
        server_pub_b64,
        psk_b64,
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
    let (stream_id, net_rx) = rx
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "WG open stream cancelled"))??;

    Ok(Box::new(WgTcpAdapter {
        stream_id,
        rx: net_rx,
        cmd_tx: peer.cmd_tx.clone(),
        stash: Vec::new(),
        pos: 0,
        closed: false,
    }))
}

struct WgTcpAdapter {
    stream_id: u64,
    rx: mpsc::Receiver<Vec<u8>>,
    cmd_tx: mpsc::Sender<WgPeerCmd>,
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
        let take = src.len().min(32768);
        match self.cmd_tx.try_send(WgPeerCmd::TcpWrite {
            stream_id: self.stream_id,
            data: src[..take].to_vec(),
        }) {
            Ok(()) => Poll::Ready(Ok(take)),
            Err(mpsc::error::TrySendError::Full(_)) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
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

fn internet_checksum(chunks: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    let mut odd_byte: Option<u8> = None;
    for chunk in chunks {
        let mut s = *chunk;
        if let Some(prev) = odd_byte.take() {
            if let Some((&first, rest)) = s.split_first() {
                sum += u16::from_be_bytes([prev, first]) as u32;
                s = rest;
            } else {
                odd_byte = Some(prev);
                continue;
            }
        }
        let mut iter = s.chunks_exact(2);
        for pair in &mut iter {
            sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
        }
        if let Some(&rem) = iter.remainder().first() {
            odd_byte = Some(rem);
        }
    }
    if let Some(last) = odd_byte {
        sum += u16::from_be_bytes([last, 0]) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let res = !(sum as u16);
    if res == 0 { 0xffff } else { res }
}

fn build_outbound_l3_udp(src_ip: IpAddr, src_port: u16, dst_ip: IpAddr, dst_port: u16, payload: &[u8]) -> Option<Vec<u8>> {
    let udp_len = (8 + payload.len()) as u16;
    match (src_ip, dst_ip) {
        (IpAddr::V4(s4), IpAddr::V4(d4)) => {
            let total_len = (20 + 8 + payload.len()) as u16;
            let mut pkt = vec![0u8; total_len as usize];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
            pkt[6] = 0x40;
            pkt[8] = 64;
            pkt[9] = 17; // UDP
            pkt[12..16].copy_from_slice(&s4.octets());
            pkt[16..20].copy_from_slice(&d4.octets());
            let ip_csum = internet_checksum(&[&pkt[..20]]);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
            pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
            pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
            pkt[28..].copy_from_slice(payload);

            let mut pseudo = [0u8; 12];
            pseudo[0..4].copy_from_slice(&s4.octets());
            pseudo[4..8].copy_from_slice(&d4.octets());
            pseudo[9] = 17;
            pseudo[10..12].copy_from_slice(&udp_len.to_be_bytes());
            let u_csum = internet_checksum(&[&pseudo, &pkt[20..]]);
            pkt[26..28].copy_from_slice(&u_csum.to_be_bytes());
            Some(pkt)
        }
        (IpAddr::V6(s6), IpAddr::V6(d6)) => {
            let mut pkt = vec![0u8; 40 + 8 + payload.len()];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&udp_len.to_be_bytes());
            pkt[6] = 17; // Next Header = UDP
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&s6.octets());
            pkt[24..40].copy_from_slice(&d6.octets());

            pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
            pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
            pkt[44..46].copy_from_slice(&udp_len.to_be_bytes());
            pkt[48..].copy_from_slice(payload);

            let mut pseudo = [0u8; 40];
            pseudo[0..16].copy_from_slice(&s6.octets());
            pseudo[16..32].copy_from_slice(&d6.octets());
            pseudo[32..36].copy_from_slice(&(udp_len as u32).to_be_bytes());
            pseudo[39] = 17;
            let u_csum = internet_checksum(&[&pseudo, &pkt[40..]]);
            pkt[46..48].copy_from_slice(&u_csum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

fn parse_inbound_l3_udp(l3: &[u8]) -> Option<(u16, SocketAddr, Vec<u8>)> {
    if l3.len() < 28 {
        return None;
    }
    let ver = l3[0] >> 4;
    if ver == 4 {
        let ihl = ((l3[0] & 0x0f) as usize) * 4;
        if l3[9] != 17 || l3.len() < ihl + 8 {
            return None;
        }
        let src_ip = Ipv4Addr::new(l3[12], l3[13], l3[14], l3[15]);
        let u = &l3[ihl..];
        let src_port = u16::from_be_bytes([u[0], u[1]]);
        let dst_port = u16::from_be_bytes([u[2], u[3]]);
        let ulen = u16::from_be_bytes([u[4], u[5]]) as usize;
        if ulen < 8 || u.len() < ulen {
            return None;
        }
        Some((dst_port, SocketAddr::new(IpAddr::V4(src_ip), src_port), u[8..ulen].to_vec()))
    } else if ver == 6 && l3.len() >= 48 && l3[6] == 17 {
        let mut s_oct = [0u8; 16];
        s_oct.copy_from_slice(&l3[8..24]);
        let u = &l3[40..];
        let src_port = u16::from_be_bytes([u[0], u[1]]);
        let dst_port = u16::from_be_bytes([u[2], u[3]]);
        let ulen = u16::from_be_bytes([u[4], u[5]]) as usize;
        if ulen < 8 || u.len() < ulen {
            return None;
        }
        Some((
            dst_port,
            SocketAddr::new(IpAddr::V6(Ipv6Addr::from(s_oct)), src_port),
            u[8..ulen].to_vec(),
        ))
    } else {
        None
    }
}

/// Native WireGuard L3+L4 UDP Tunnel Session (`AsyncUdpSession`).
pub struct WireGuardUdpSession {
    peer: Arc<WireGuardPeerHandle>,
    local_port: u16,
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
        let peer = get_or_dial_wg_peer(
            endpoint_sa,
            client_priv_b64,
            server_pub_b64,
            psk_b64,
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
            rx: AsyncMutex::new(rx),
        })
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
                    tokio::net::lookup_host((d.as_str(), *p))
                        .await?
                        .next()
                        .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "WG UDP target unresolved"))?
                }
            };
            let src_ip = if dst_sa.is_ipv6() {
                IpAddr::V6(self.peer.self_ipv6)
            } else {
                IpAddr::V4(self.peer.self_ipv4)
            };
            let Some(l3_pkt) = build_outbound_l3_udp(src_ip, self.local_port, dst_sa.ip(), dst_sa.port(), payload) else {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "WG UDP IP family mismatch"));
            };
            self.peer
                .cmd_tx
                .send(WgPeerCmd::SendRawL3 { l3_pkt })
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
    fn test_wireguard_noise_ikpsk2_and_l3_udp_roundtrip() {
        let c_sec = X25519Secret::from([0x11; 32]);
        let s_sec = X25519Secret::from([0x22; 32]);
        let s_pub = X25519Public::from(&s_sec);

        let c_b64 = base64::engine::general_purpose::STANDARD.encode(c_sec.to_bytes());
        let s_b64 = base64::engine::general_purpose::STANDARD.encode(s_pub.as_bytes());
        let (_st, pkt) = WireGuardSession::initiate_handshake(&c_b64, &s_b64, None, [1, 2, 3]).unwrap();
        assert_eq!(pkt.len(), 148);
        assert_eq!(pkt[0], 1);

        let l3 = build_outbound_l3_udp(
            IpAddr::V4(Ipv4Addr::new(10, 66, 66, 2)),
            51234,
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            53,
            b"DNS_QUERY",
        )
        .unwrap();
        let (dport, rsa, body) = parse_inbound_l3_udp(&l3).unwrap();
        assert_eq!(dport, 53);
        assert_eq!(rsa, SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 66, 66, 2)), 51234));
        assert_eq!(body, b"DNS_QUERY");
    }
}
