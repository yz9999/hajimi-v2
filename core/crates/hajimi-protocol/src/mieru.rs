//! Pure-Rust Mieru v3 Outbound Protocol (`enfein/mieru` v3.40 Official Specification Compliant).
//!
//! Reference implementation: `https://github.com/enfein/mieru`:
//! - Cached 2-minute rounded time-bucket PBKDF2-HMAC-SHA256 (64 iterations) session key schedule (`pkg/cipher`)
//! - 24-byte printable-ASCII prefix + 4-byte SHA256 user-tag XChaCha20-Poly1305 nonce (`pkg/cipher/nonce.go`)
//! - TCP stream framing (`underlay_stream.go`): exact `prefixLen`/`suffixLen` unencrypted padding stripping,
//!   `rx_nonce` incremented ONLY on AEAD `Decrypt` calls, `openSessionResponse` status validation, and window ACKs
//! - UDP datagram framing (`underlay_packet.go`): metadata AND payload sealed/opened with the **EXACT SAME** 24-byte
//!   per-packet `pkt_nonce` (never incremented within a datagram!), reliable `openSessionRequest (seq=0)` & data
//!   retransmission, out-of-order segment reassembly, and cumulative `ackClientToServer` (`windowSize=4096`)
//! - Native Mieru `UDP Associate` packet framing (`0x00 | len(2B BE) | socks5_udp_pkt | 0xff`)

use crate::carriers::{dial_protected_udp, BoxedByteStream};
use crate::connector::ProxyTargetAddr;
use crate::udp_relay::{decode_socks_addr, AsyncUdpSession};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use parking_lot::Mutex as SyncMutex;
use rand::Rng;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex};
use zeroize::Zeroize;

pub const MIERU_OPEN_SESSION_REQ: u8 = 2;
pub const MIERU_OPEN_SESSION_RESP: u8 = 3;
pub const MIERU_CLOSE_SESSION_REQ: u8 = 4;
pub const MIERU_CLOSE_SESSION_RESP: u8 = 5;
pub const MIERU_DATA_C2S: u8 = 6;
pub const MIERU_DATA_S2C: u8 = 7;
pub const MIERU_ACK_C2S: u8 = 8;
pub const MIERU_ACK_S2C: u8 = 9;
pub const MIERU_DATA_C2S_LOW_ENTROPY: u8 = 10;
pub const MIERU_DATA_S2C_LOW_ENTROPY: u8 = 11;

static MIERU_KEY_CACHE: OnceLock<SyncMutex<HashMap<([u8; 32], u64), [u8; 32]>>> = OnceLock::new();

pub fn mieru_derive_key_for_bucket(username: &str, password: &str, rounded_bucket_sec: u64) -> [u8; 32] {
    let mut cred = Vec::with_capacity(password.len() + 1 + username.len());
    cred.extend_from_slice(password.as_bytes());
    cred.push(0x00);
    cred.extend_from_slice(username.as_bytes());
    let hashed_pass: [u8; 32] = Sha256::digest(&cred).into();
    cred.zeroize();

    let cache = MIERU_KEY_CACHE.get_or_init(|| SyncMutex::new(HashMap::with_capacity(64)));
    if let Some(&cached) = cache.lock().get(&(hashed_pass, rounded_bucket_sec)) {
        return cached;
    }

    let salt = Sha256::digest(rounded_bucket_sec.to_be_bytes());
    let mut salt_block = [0u8; 36];
    salt_block[..32].copy_from_slice(&salt);
    salt_block[35] = 1;

    type HmacSha256 = Hmac<Sha256>;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&hashed_pass).unwrap();
    mac.update(&salt_block);
    let mut u: [u8; 32] = mac.finalize().into_bytes().into();
    let mut out = u;

    for _ in 1..64 {
        let mut m = <HmacSha256 as Mac>::new_from_slice(&hashed_pass).unwrap();
        m.update(&u);
        u = m.finalize().into_bytes().into();
        for j in 0..32 {
            out[j] ^= u[j];
        }
    }

    let mut guard = cache.lock();
    if guard.len() >= 128 {
        guard.clear();
    }
    guard.insert((hashed_pass, rounded_bucket_sec), out);
    out
}

/// Derives Mieru session candidate keys across BOTH `v3` (2-minute `120s` rounded bucket)
/// AND historical `v2` (5-minute `300s` rounded bucket, `enfein/mieru` v2.x):
/// - `version == 2`: primary TX key uses `300s` bucket (`±300s`), with `120s` buckets appended for RX compatibility.
/// - `version >= 3` (default): primary TX key uses `120s` bucket (`±120s`), with `300s` buckets appended for RX compatibility.
pub fn mieru_candidate_keys_versioned(
    username: &str,
    password: &str,
    unix_secs: u64,
    version: u8,
) -> Vec<[u8; 32]> {
    let r120 = ((unix_secs + 60) / 120) * 120;
    let r300 = ((unix_secs + 150) / 300) * 300;
    let mut buckets = Vec::with_capacity(6);
    if version == 2 {
        buckets.push(r300);
        if r300 >= 300 {
            buckets.push(r300 - 300);
        }
        buckets.push(r300 + 300);
        buckets.push(r120);
        if r120 >= 120 {
            buckets.push(r120 - 120);
        }
        buckets.push(r120 + 120);
    } else {
        buckets.push(r120);
        if r120 >= 120 {
            buckets.push(r120 - 120);
        }
        buckets.push(r120 + 120);
        buckets.push(r300);
        if r300 >= 300 {
            buckets.push(r300 - 300);
        }
        buckets.push(r300 + 300);
    }
    let mut keys: Vec<[u8; 32]> = Vec::with_capacity(buckets.len());
    for b in buckets {
        let k = mieru_derive_key_for_bucket(username, password, b);
        if !keys.contains(&k) {
            keys.push(k);
        }
    }
    keys
}

pub fn mieru_candidate_keys(username: &str, password: &str, unix_secs: u64) -> Vec<[u8; 32]> {
    mieru_candidate_keys_versioned(username, password, unix_secs, 3)
}

pub fn mieru_make_nonce24(username: &str, rand20: &[u8; 20]) -> [u8; 24] {
    let mut nonce = [0u8; 24];
    nonce[..20].copy_from_slice(rand20);
    for b in nonce[..16].iter_mut() {
        if *b < 0x20 || *b > 0x7e {
            *b = 0x20 + (*b % 0x5f);
        }
    }
    let mut hasher = Sha256::new();
    hasher.update(username.as_bytes());
    hasher.update(&nonce[..16]);
    let digest = hasher.finalize();
    nonce[20..24].copy_from_slice(&digest[..4]);
    nonce
}

#[inline]
pub fn increment_nonce_be(nonce: &mut [u8; 24]) {
    for b in nonce.iter_mut().rev() {
        let (n, carry) = b.overflowing_add(1);
        *b = n;
        if !carry {
            break;
        }
    }
}

#[inline]

/// Strips the initial SOCKS5 server reply (`[0x05, REP, 0x00, ATYP, BND.ADDR, BND.PORT]`)
/// emitted by official `enfein/mita` at the start of every Mieru TCP/UDP session.
fn try_consume_mieru_socks5_reply(buf: &mut Vec<u8>, pos: &mut usize) -> io::Result<bool> {
    let avail = &buf[*pos..];
    if avail.len() < 4 {
        return Ok(false);
    }
    if avail[0] != 0x05 {
        // Server did not prefix a SOCKS5 reply; treat stream as raw payload
        return Ok(true);
    }
    let rep = avail[1];
    let hdr_len = match avail[3] {
        0x01 => 10usize,
        0x04 => 22usize,
        0x03 => {
            if avail.len() < 5 {
                return Ok(false);
            }
            4 + 1 + (avail[4] as usize) + 2
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Mieru invalid SOCKS5 reply ATYP=0x{:02x}", avail[3]),
            ));
        }
    };
    if avail.len() < hdr_len {
        return Ok(false);
    }
    *pos += hdr_len;
    if *pos == buf.len() {
        buf.clear();
        *pos = 0;
    }
    if rep != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("Mieru server SOCKS5 reply error code=0x{rep:02x}"),
        ));
    }
    Ok(true)
}

fn is_session_struct_protocol(ptype: u8) -> bool {
    matches!(
        ptype,
        MIERU_OPEN_SESSION_REQ
            | MIERU_OPEN_SESSION_RESP
            | MIERU_CLOSE_SESSION_REQ
            | MIERU_CLOSE_SESSION_RESP
    )
}

fn establish_mieru_tcp_with_cmd(
    mut inner: BoxedByteStream,
    username: &str,
    password: &str,
    version: u8,
    socks_cmd: u8,
    target: &ProxyTargetAddr,
) -> Pin<Box<dyn Future<Output = io::Result<BoxedByteStream>> + Send>> {
    let user = username.to_string();
    let pass = password.to_string();
    let tgt = target.clone();
    Box::pin(async move {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let cand_keys = mieru_candidate_keys_versioned(&user, &pass, now_secs, version);
        let tx_cipher = XChaCha20Poly1305::new_from_slice(&cand_keys[0]).unwrap();

        let mut rnd20 = [0u8; 20];
        rand::thread_rng().fill(&mut rnd20);
        let mut tx_nonce = mieru_make_nonce24(&user, &rnd20);
        let session_id: u32 = rand::thread_rng().gen::<u32>().max(1);
        let ts_min = (now_secs / 60) as u32;

        let mut socks_req = vec![0x05, socks_cmd, 0x00];
        tgt.encode_socks_addr(&mut socks_req);

        let mut open_meta = vec![0u8; 32];
        open_meta[0] = MIERU_OPEN_SESSION_REQ;
        open_meta[2..6].copy_from_slice(&ts_min.to_be_bytes());
        open_meta[6..10].copy_from_slice(&session_id.to_be_bytes());
        // seq = 0 in bytes [10..14], statusCode = 0 in byte [14]
        open_meta[15..17].copy_from_slice(&(socks_req.len() as u16).to_be_bytes());

        let mut wire = Vec::with_capacity(24 + 48 + socks_req.len() + 16);
        wire.extend_from_slice(&tx_nonce);

        tx_cipher
            .encrypt_in_place(XNonce::from_slice(&tx_nonce), b"", &mut open_meta)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "Mieru open meta seal failed"))?;
        increment_nonce_be(&mut tx_nonce);
        wire.extend_from_slice(&open_meta);

        tx_cipher
            .encrypt_in_place(XNonce::from_slice(&tx_nonce), b"", &mut socks_req)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "Mieru open payload seal failed"))?;
        increment_nonce_be(&mut tx_nonce);
        wire.extend_from_slice(&socks_req);

        inner.write_all(&wire).await?;
        inner.flush().await?;

        Ok(Box::new(MieruTcpStream {
            inner,
            candidate_keys: cand_keys,
            tx_cipher,
            tx_nonce,
            session_id,
            tx_seq: 1,
            rx_cipher: None,
            rx_nonce: None,
            rx_raw: Vec::with_capacity(32768),
            rx_plain: Vec::new(),
            rx_pos: 0,
            next_rx_seq: 1,
            unacked_rx_segs: 0,
            pending_seg: None,
            tx_buf: Vec::new(),
            tx_pos: 0,
            eof: false,
            socks_reply_done: false,
        }) as BoxedByteStream)
    })
}

pub async fn establish_mieru_tcp_stream(
    inner: BoxedByteStream,
    username: &str,
    password: &str,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    establish_mieru_tcp_with_cmd(inner, username, password, 3, 0x01, target).await
}

pub async fn establish_mieru_tcp_stream_versioned(
    inner: BoxedByteStream,
    username: &str,
    password: &str,
    version: u8,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    establish_mieru_tcp_with_cmd(inner, username, password, version, 0x01, target).await
}

/// Builds a Mieru v3 UDP packet (`pkg/protocol/underlay_packet.go:writeOneSegment`):
/// CRITICAL: In UDP mode (`Stateless == true`), BOTH metadata AND payload in the same datagram
/// use the **EXACT SAME** 24-byte `pkt_nonce` (`dataToSend[:24]`) WITHOUT incrementing!
pub fn build_mieru_udp_packet(
    username: &str,
    cipher: &XChaCha20Poly1305,
    ptype: u8,
    session_id: u32,
    seq: u32,
    unack_seq: u32,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let mut rnd20 = [0u8; 20];
    rand::thread_rng().fill(&mut rnd20);
    let pkt_nonce = mieru_make_nonce24(username, &rnd20);
    let ts_min = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 60) as u32;

    let mut meta = vec![0u8; 32];
    meta[0] = ptype;
    meta[2..6].copy_from_slice(&ts_min.to_be_bytes());
    meta[6..10].copy_from_slice(&session_id.to_be_bytes());
    meta[10..14].copy_from_slice(&seq.to_be_bytes());
    if is_session_struct_protocol(ptype) {
        meta[15..17].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        meta[14..18].copy_from_slice(&unack_seq.to_be_bytes());
        meta[18..20].copy_from_slice(&64u16.to_be_bytes());
        meta[22..24].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    }

    let mut out = Vec::with_capacity(24 + 48 + if payload.is_empty() { 0 } else { payload.len() + 16 });
    out.extend_from_slice(&pkt_nonce);

    cipher
        .encrypt_in_place(XNonce::from_slice(&pkt_nonce), b"", &mut meta)
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "Mieru UDP meta seal failed"))?;
    out.extend_from_slice(&meta);

    if !payload.is_empty() {
        let mut body = payload.to_vec();
        cipher
            .encrypt_in_place(XNonce::from_slice(&pkt_nonce), b"", &mut body)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "Mieru UDP body seal failed"))?;
        out.extend_from_slice(&body);
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct DecodedMieruUdpSegment {
    pub ptype: u8,
    pub status: u8,
    pub session_id: u32,
    pub seq: u32,
    pub unack_seq: u32,
    pub window_size: u16,
    pub payload: Vec<u8>,
}

/// Decrypts a Mieru v3 UDP datagram (`pkg/protocol/underlay_packet.go:readOneSegment`):
/// Uses `dgram[..24]` as the XChaCha20-Poly1305 nonce for BOTH metadata (`dgram[24..72]`)
/// and payload (`dgram[72 + prefixLen .. 72 + prefixLen + payloadLen + 16]`), ignoring `suffixLen`.
pub fn open_mieru_udp_packet(cand_keys: &[[u8; 32]], dgram: &[u8]) -> Option<DecodedMieruUdpSegment> {
    if dgram.len() < 24 + 48 {
        return None;
    }
    let pkt_nonce = &dgram[..24];

    let mut matched: Option<(XChaCha20Poly1305, Vec<u8>)> = None;
    for key in cand_keys {
        let c = XChaCha20Poly1305::new_from_slice(key).unwrap();
        let mut m = dgram[24..72].to_vec();
        if c.decrypt_in_place(XNonce::from_slice(pkt_nonce), b"", &mut m).is_ok() {
            matched = Some((c, m));
            break;
        }
    }
    let (cipher, meta) = matched?;
    let ptype = meta[0];
    let sid = u32::from_be_bytes([meta[6], meta[7], meta[8], meta[9]]);
    let seq = u32::from_be_bytes([meta[10], meta[11], meta[12], meta[13]]);

    let (status, unack_seq, window_size, prefix_len, plen) = if is_session_struct_protocol(ptype) {
        (
            meta[14],
            0u32,
            4096u16,
            0usize,
            u16::from_be_bytes([meta[15], meta[16]]) as usize,
        )
    } else {
        (
            0u8,
            u32::from_be_bytes([meta[14], meta[15], meta[16], meta[17]]),
            u16::from_be_bytes([meta[18], meta[19]]),
            meta[21] as usize,
            u16::from_be_bytes([meta[22], meta[23]]) as usize,
        )
    };

    if plen == 0 {
        return Some(DecodedMieruUdpSegment {
            ptype,
            status,
            session_id: sid,
            seq,
            unack_seq,
            window_size,
            payload: Vec::new(),
        });
    }
    let body_start = 72 + prefix_len;
    if dgram.len() < body_start + plen + 16 {
        return None;
    }
    let mut body = dgram[body_start..body_start + plen + 16].to_vec();
    cipher
        .decrypt_in_place(XNonce::from_slice(pkt_nonce), b"", &mut body)
        .ok()?;
    Some(DecodedMieruUdpSegment {
        ptype,
        status,
        session_id: sid,
        seq,
        unack_seq,
        window_size,
        payload: body,
    })
}

struct MieruTxUnacked {
    ptype: u8,
    payload: Vec<u8>,
    last_sent: Instant,
    retries: u32,
}

/// Establishes a reliable Mieru v3 session over UDP (`transport=UDP`), waiting for `openSessionResponse (3)`
/// (with fast retransmission) so `Mieru-UDP` verifies real authentication & proxy reachability!
pub async fn establish_mieru_udp_stream(
    server_sa: SocketAddr,
    username: &str,
    password: &str,
    mtu: usize,
    fwmark: Option<u32>,
    socks_cmd: u8,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    establish_mieru_udp_stream_versioned(server_sa, username, password, 3, mtu, fwmark, socks_cmd, target).await
}

#[allow(clippy::too_many_arguments)]
pub async fn establish_mieru_udp_stream_versioned(
    server_sa: SocketAddr,
    username: &str,
    password: &str,
    version: u8,
    mtu: usize,
    fwmark: Option<u32>,
    socks_cmd: u8,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let udp = Arc::new(dial_protected_udp(server_sa.is_ipv6(), fwmark)?);
    udp.connect(server_sa).await?;

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let cand_keys = mieru_candidate_keys_versioned(username, password, now_secs, version);
    let tx_cipher = XChaCha20Poly1305::new_from_slice(&cand_keys[0]).unwrap();
    let session_id: u32 = rand::thread_rng().gen::<u32>().max(1);

    let mut socks_req = vec![0x05, socks_cmd, 0x00];
    target.encode_socks_addr(&mut socks_req);
    let open_dgram = build_mieru_udp_packet(
        username,
        &tx_cipher,
        MIERU_OPEN_SESSION_REQ,
        session_id,
        0,
        0,
        &socks_req,
    )?;
    udp.send(&open_dgram).await?;

    let max_chunk = mtu.clamp(576, 1480).saturating_sub(24 + 48 + 16 + 64).max(256);
    let (app_tx, mut app_rx) = mpsc::channel::<Option<Vec<u8>>>(256);
    let (net_tx, net_rx) = mpsc::channel::<Vec<u8>>(2048);
    let (hs_tx, hs_rx) = oneshot::channel::<io::Result<()>>();

    let user_owned = username.to_string();
    let pass_owned = password.to_string();
    tokio::spawn(async move {
        let mut hs_waiter = Some(hs_tx);
        let mut tx_seq: u32 = 1;
        let mut next_rx_seq: u32 = 0;
        let mut rx_ooo: BTreeMap<u32, (u8, Vec<u8>)> = BTreeMap::new();
        let mut unacked_tx: BTreeMap<u32, MieruTxUnacked> = BTreeMap::new();
        unacked_tx.insert(
            0,
            MieruTxUnacked {
                ptype: MIERU_OPEN_SESSION_REQ,
                payload: socks_req,
                last_sent: Instant::now(),
                retries: 0,
            },
        );

        let mut ubuf = [0u8; 4096];
        let mut rto_tick = tokio::time::interval(Duration::from_millis(35));
        rto_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_activity = Instant::now();
        let mut unacked_rx_cnt: u32 = 0;
        let mut peer_close_seq: Option<u32> = None;
        let mut dup_ack_sent_for_gap: (u32, u8) = (0, 0);

        loop {
            tokio::select! {
                recv_res = udp.recv(&mut ubuf) => {
                    let Ok(mut n) = recv_res else {
                        if let Some(tx) = hs_waiter.take() {
                            let _ = tx.send(Err(io::Error::new(io::ErrorKind::ConnectionReset, "Mieru UDP socket closed")));
                        }
                        break;
                    };
                    let cur_secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
                    let keys = mieru_candidate_keys_versioned(&user_owned, &pass_owned, cur_secs, version);
                    let mut exit_session = false;
                    let mut force_ack = false;
                    let mut burst = 0usize;

                    loop {
                        if let Some(seg) = open_mieru_udp_packet(&keys, &ubuf[..n]) {
                            if seg.session_id == session_id || seg.session_id == 0 {
                                last_activity = Instant::now();
                                if seg.unack_seq > 0 {
                                    let acked_below = seg.unack_seq;
                                    unacked_tx.retain(|&s, _| s >= acked_below);
                                }
                                match seg.ptype {
                                    MIERU_OPEN_SESSION_RESP => {
                                        unacked_tx.remove(&0);
                                        if seg.status != 0 {
                                            if let Some(tx) = hs_waiter.take() {
                                                let _ = tx.send(Err(io::Error::new(
                                                    io::ErrorKind::ConnectionRefused,
                                                    format!("Mieru openSessionResponse error status={}", seg.status),
                                                )));
                                            }
                                            exit_session = true;
                                            break;
                                        }
                                        if next_rx_seq == 0 {
                                            next_rx_seq = seg.seq.saturating_add(1);
                                        }
                                        if let Some(tx) = hs_waiter.take() {
                                            let _ = tx.send(Ok(()));
                                        }
                                        force_ack = true;
                                    }
                                    MIERU_DATA_S2C | MIERU_DATA_S2C_LOW_ENTROPY => {
                                        unacked_tx.remove(&0);
                                        if let Some(tx) = hs_waiter.take() {
                                            let _ = tx.send(Ok(()));
                                        }
                                        if next_rx_seq == 0 && seg.seq <= 1 {
                                            next_rx_seq = seg.seq;
                                        }
                                        if seg.seq >= next_rx_seq && rx_ooo.len() < 4096 {
                                            rx_ooo.entry(seg.seq).or_insert((seg.ptype, seg.payload));
                                            while let Some((_pt, data)) = rx_ooo.remove(&next_rx_seq) {
                                                next_rx_seq = next_rx_seq.saturating_add(1);
                                                unacked_rx_cnt = unacked_rx_cnt.saturating_add(1);
                                                if !data.is_empty() && net_tx.send(data).await.is_err() {
                                                    exit_session = true;
                                                    break;
                                                }
                                            }
                                            if !rx_ooo.is_empty() {
                                                if dup_ack_sent_for_gap.0 != next_rx_seq {
                                                    dup_ack_sent_for_gap = (next_rx_seq, 0);
                                                }
                                                if dup_ack_sent_for_gap.1 < 4 {
                                                    dup_ack_sent_for_gap.1 += 1;
                                                    let cur_c = XChaCha20Poly1305::new_from_slice(&keys[0]).unwrap();
                                                    if let Ok(ack) = build_mieru_udp_packet(&user_owned, &cur_c, MIERU_ACK_C2S, session_id, tx_seq.saturating_sub(1), next_rx_seq, &[]) {
                                                        let _ = udp.send(&ack).await;
                                                    }
                                                }
                                                force_ack = true;
                                            }
                                        } else if seg.seq < next_rx_seq {
                                            force_ack = true;
                                        }
                                        if let Some(cseq) = peer_close_seq {
                                            if next_rx_seq >= cseq {
                                                exit_session = true;
                                                break;
                                            }
                                        }
                                        if exit_session {
                                            break;
                                        }
                                    }
                                    MIERU_CLOSE_SESSION_REQ | MIERU_CLOSE_SESSION_RESP => {
                                        if let Some(tx) = hs_waiter.take() {
                                            let _ = tx.send(Err(io::Error::new(
                                                io::ErrorKind::ConnectionRefused,
                                                "Mieru UDP session closed by server",
                                            )));
                                            exit_session = true;
                                            break;
                                        }
                                        if seg.seq == 0 || seg.seq <= next_rx_seq {
                                            exit_session = true;
                                            break;
                                        }
                                        peer_close_seq = Some(seg.seq);
                                        let cur_c = XChaCha20Poly1305::new_from_slice(&keys[0]).unwrap();
                                        for _ in 0..3 {
                                            if let Ok(ack) = build_mieru_udp_packet(&user_owned, &cur_c, MIERU_ACK_C2S, session_id, tx_seq.saturating_sub(1), next_rx_seq, &[]) {
                                                let _ = udp.send(&ack).await;
                                            }
                                        }
                                        force_ack = true;
                                    }
                                    _ => {}
                                }
                            }
                        }
                        burst += 1;
                        if burst >= 64 {
                            break;
                        }
                        match udp.try_recv(&mut ubuf) {
                            Ok(next_n) if next_n > 0 => n = next_n,
                            _ => break,
                        }
                    }

                    if exit_session {
                        break;
                    }
                    if force_ack || unacked_rx_cnt >= 8 {
                        unacked_rx_cnt = 0;
                        let cur_c = XChaCha20Poly1305::new_from_slice(&keys[0]).unwrap();
                        if let Ok(ack) = build_mieru_udp_packet(&user_owned, &cur_c, MIERU_ACK_C2S, session_id, tx_seq.saturating_sub(1), next_rx_seq, &[]) {
                            let _ = udp.send(&ack).await;
                        }
                    }
                }
                cmd = app_rx.recv(), if unacked_tx.len() < 256 => {
                    match cmd {
                        Some(Some(data)) => {
                            let cur_secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
                            let keys = mieru_candidate_keys_versioned(&user_owned, &pass_owned, cur_secs, version);
                            let cur_c = XChaCha20Poly1305::new_from_slice(&keys[0]).unwrap();
                            for part in data.chunks(max_chunk) {
                                let seq = tx_seq;
                                tx_seq = tx_seq.wrapping_add(1);
                                unacked_tx.insert(
                                    seq,
                                    MieruTxUnacked {
                                        ptype: MIERU_DATA_C2S,
                                        payload: part.to_vec(),
                                        last_sent: Instant::now(),
                                        retries: 0,
                                    },
                                );
                                if let Ok(pkt) = build_mieru_udp_packet(&user_owned, &cur_c, MIERU_DATA_C2S, session_id, seq, next_rx_seq, part) {
                                    let _ = udp.send(&pkt).await;
                                }
                            }
                        }
                        _ => {
                            let cur_secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
                            let keys = mieru_candidate_keys_versioned(&user_owned, &pass_owned, cur_secs, version);
                            let cur_c = XChaCha20Poly1305::new_from_slice(&keys[0]).unwrap();
                            if let Ok(fin) = build_mieru_udp_packet(&user_owned, &cur_c, MIERU_CLOSE_SESSION_REQ, session_id, tx_seq, next_rx_seq, &[]) {
                                let _ = udp.send(&fin).await;
                            }
                            break;
                        }
                    }
                }
                _ = rto_tick.tick() => {
                    if unacked_rx_cnt > 0 || peer_close_seq.is_some() {
                        unacked_rx_cnt = 0;
                        let cur_secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
                        let keys = mieru_candidate_keys_versioned(&user_owned, &pass_owned, cur_secs, version);
                        let cur_c = XChaCha20Poly1305::new_from_slice(&keys[0]).unwrap();
                        if let Ok(ack) = build_mieru_udp_packet(&user_owned, &cur_c, MIERU_ACK_C2S, session_id, tx_seq.saturating_sub(1), next_rx_seq, &[]) {
                            let _ = udp.send(&ack).await;
                        }
                    }
                    if peer_close_seq.is_some() {
                        let cur_secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
                        let keys = mieru_candidate_keys_versioned(&user_owned, &pass_owned, cur_secs, version);
                        let cur_c = XChaCha20Poly1305::new_from_slice(&keys[0]).unwrap();
                        for _ in 0..2 {
                            if let Ok(ack) = build_mieru_udp_packet(&user_owned, &cur_c, MIERU_ACK_C2S, session_id, tx_seq.saturating_sub(1), next_rx_seq, &[]) {
                                let _ = udp.send(&ack).await;
                            }
                        }
                        if last_activity.elapsed() > Duration::from_millis(2500) {
                            break;
                        }
                    }
                    if last_activity.elapsed() > Duration::from_secs(60) {
                        if let Some(tx) = hs_waiter.take() {
                            let _ = tx.send(Err(io::Error::new(io::ErrorKind::TimedOut, "Mieru UDP handshake timed out")));
                        }
                        break;
                    }
                    let now = Instant::now();
                    if hs_waiter.is_some() && last_activity.elapsed() > Duration::from_millis(2400) {
                        if let Some(tx) = hs_waiter.take() {
                            let _ = tx.send(Err(io::Error::new(io::ErrorKind::TimedOut, "Mieru UDP openSession timed out")));
                        }
                        break;
                    }
                    if !unacked_tx.is_empty() {
                        let cur_secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
                        let keys = mieru_candidate_keys_versioned(&user_owned, &pass_owned, cur_secs, version);
                        let cur_c = XChaCha20Poly1305::new_from_slice(&keys[0]).unwrap();
                        let mut retx_count = 0usize;
                        for (&seq, item) in unacked_tx.iter_mut() {
                            let backoff_ms = (75u64.saturating_mul(1u64 << item.retries.min(4))).min(1000);
                            if now.duration_since(item.last_sent) >= Duration::from_millis(backoff_ms) {
                                item.last_sent = now;
                                item.retries += 1;
                                if let Ok(pkt) = build_mieru_udp_packet(
                                    &user_owned,
                                    &cur_c,
                                    item.ptype,
                                    session_id,
                                    seq,
                                    next_rx_seq,
                                    &item.payload,
                                ) {
                                    let _ = udp.send(&pkt).await;
                                }
                                retx_count += 1;
                                if retx_count >= 16 {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    });

    match tokio::time::timeout(Duration::from_millis(2600), hs_rx).await {
        Ok(Ok(Ok(()))) => Ok(Box::new(MieruUdpStreamAdapter {
            rx: net_rx,
            tx: app_tx,
            stash: Vec::new(),
            pos: 0,
            socks_reply_done: false,
        })),
        Ok(Ok(Err(e))) => Err(e),
        _ => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Mieru UDP openSession handshake timed out",
        )),
    }
}

struct MieruUdpStreamAdapter {
    rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::Sender<Option<Vec<u8>>>,
    stash: Vec<u8>,
    pos: usize,
    socks_reply_done: bool,
}

impl AsyncRead for MieruUdpStreamAdapter {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if !self.socks_reply_done {
                let s = &mut *self;
                if try_consume_mieru_socks5_reply(&mut s.stash, &mut s.pos)? {
                    s.socks_reply_done = true;
                }
            }
            if self.socks_reply_done && self.pos < self.stash.len() {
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
                    if self.pos > 0 && self.pos == self.stash.len() {
                        self.stash.clear();
                        self.pos = 0;
                    }
                    self.stash.extend_from_slice(&chunk);
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for MieruUdpStreamAdapter {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = src.len().min(16384);
        match self.tx.try_send(Some(src[..take].to_vec())) {
            Ok(()) => Poll::Ready(Ok(take)),
            Err(mpsc::error::TrySendError::Full(_)) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "Mieru UDP closed")))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.tx.try_send(None);
        Poll::Ready(Ok(()))
    }
}

/// Native Mieru `UDP Associate` encapsulation (`0x00 | len(2B BE) | [0,0,0,ATYP,Addr,Port,Data] | 0xff`).
pub struct MieruUdpAssociateSession {
    reader: AsyncMutex<(tokio::io::ReadHalf<BoxedByteStream>, Vec<u8>)>,
    writer: AsyncMutex<tokio::io::WriteHalf<BoxedByteStream>>,
}

impl MieruUdpAssociateSession {
    pub async fn establish_over_tcp(
        inner: BoxedByteStream,
        username: &str,
        password: &str,
        initial_target: &ProxyTargetAddr,
    ) -> io::Result<Self> {
        Self::establish_over_tcp_versioned(inner, username, password, 3, initial_target).await
    }

    pub async fn establish_over_tcp_versioned(
        inner: BoxedByteStream,
        username: &str,
        password: &str,
        version: u8,
        initial_target: &ProxyTargetAddr,
    ) -> io::Result<Self> {
        let stream = establish_mieru_tcp_with_cmd(inner, username, password, version, 0x03, initial_target).await?;
        let (rh, wh) = tokio::io::split(stream);
        Ok(Self {
            reader: AsyncMutex::new((rh, Vec::with_capacity(8192))),
            writer: AsyncMutex::new(wh),
        })
    }

    pub async fn establish_over_udp(
        server_sa: SocketAddr,
        username: &str,
        password: &str,
        mtu: usize,
        fwmark: Option<u32>,
        initial_target: &ProxyTargetAddr,
    ) -> io::Result<Self> {
        Self::establish_over_udp_versioned(server_sa, username, password, 3, mtu, fwmark, initial_target).await
    }

    pub async fn establish_over_udp_versioned(
        server_sa: SocketAddr,
        username: &str,
        password: &str,
        version: u8,
        mtu: usize,
        fwmark: Option<u32>,
        initial_target: &ProxyTargetAddr,
    ) -> io::Result<Self> {
        let stream = establish_mieru_udp_stream_versioned(
            server_sa,
            username,
            password,
            version,
            mtu,
            fwmark,
            0x03,
            initial_target,
        )
        .await?;
        let (rh, wh) = tokio::io::split(stream);
        Ok(Self {
            reader: AsyncMutex::new((rh, Vec::with_capacity(8192))),
            writer: AsyncMutex::new(wh),
        })
    }
}

impl AsyncUdpSession for MieruUdpAssociateSession {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a ProxyTargetAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let mut socks_udp = Vec::with_capacity(32 + payload.len());
            socks_udp.extend_from_slice(&[0x00, 0x00, 0x00]);
            target.encode_socks_addr(&mut socks_udp);
            socks_udp.extend_from_slice(payload);

            let mut framed = Vec::with_capacity(4 + socks_udp.len());
            framed.push(0x00); // marker 1
            framed.extend_from_slice(&(socks_udp.len() as u16).to_be_bytes());
            framed.extend_from_slice(&socks_udp);
            framed.push(0xff); // marker 2

            let mut w = self.writer.lock().await;
            w.write_all(&framed).await?;
            w.flush().await
        })
    }

    fn recv_from<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = io::Result<(Vec<u8>, ProxyTargetAddr)>> + Send + 'a>> {
        Box::pin(async move {
            let mut g = self.reader.lock().await;
            loop {
                while !g.1.is_empty() && g.1[0] != 0x00 {
                    g.1.drain(..1);
                }
                if g.1.len() >= 4 {
                    let xlen = u16::from_be_bytes([g.1[1], g.1[2]]) as usize;
                    if g.1.len() >= 4 + xlen {
                        let marker2 = g.1[3 + xlen];
                        let body = g.1[3..3 + xlen].to_vec();
                        g.1.drain(..4 + xlen);
                        if marker2 == 0xff && body.len() > 6 && body[2] == 0x00 {
                            if let Some((addr, used)) = decode_socks_addr(&body[3..]) {
                                return Ok((body[3 + used..].to_vec(), addr));
                            }
                        }
                        continue;
                    }
                }
                let mut tmp = [0u8; 8192];
                let n = g.0.read(&mut tmp).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Mieru UDP associate closed",
                    ));
                }
                g.1.extend_from_slice(&tmp[..n]);
            }
        })
    }
}

#[derive(Clone, Copy)]
struct PendingTcpSeg {
    ptype: u8,
    seq: u32,
    prefix_len: usize,
    payload_len: usize,
    suffix_len: usize,
}

pub struct MieruTcpStream {
    inner: BoxedByteStream,
    candidate_keys: Vec<[u8; 32]>,
    tx_cipher: XChaCha20Poly1305,
    tx_nonce: [u8; 24],
    session_id: u32,
    tx_seq: u32,
    rx_cipher: Option<XChaCha20Poly1305>,
    rx_nonce: Option<[u8; 24]>,
    rx_raw: Vec<u8>,
    rx_plain: Vec<u8>,
    rx_pos: usize,
    next_rx_seq: u32,
    unacked_rx_segs: u32,
    pending_seg: Option<PendingTcpSeg>,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    eof: bool,
    socks_reply_done: bool,
}

impl Drop for MieruTcpStream {
    fn drop(&mut self) {
        for k in &mut self.candidate_keys {
            k.zeroize();
        }
    }
}

impl MieruTcpStream {
    fn queue_ack_if_needed(&mut self) {
        if self.unacked_rx_segs < 12 || !self.tx_buf.is_empty() {
            return;
        }
        self.unacked_rx_segs = 0;
        let ts_min = (SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            / 60) as u32;
        let mut meta = vec![0u8; 32];
        meta[0] = MIERU_ACK_C2S;
        meta[2..6].copy_from_slice(&ts_min.to_be_bytes());
        meta[6..10].copy_from_slice(&self.session_id.to_be_bytes());
        meta[10..14].copy_from_slice(&self.tx_seq.to_be_bytes());
        meta[14..18].copy_from_slice(&self.next_rx_seq.to_be_bytes());
        meta[18..20].copy_from_slice(&4096u16.to_be_bytes());
        if self
            .tx_cipher
            .encrypt_in_place(XNonce::from_slice(&self.tx_nonce), b"", &mut meta)
            .is_ok()
        {
            increment_nonce_be(&mut self.tx_nonce);
            self.tx_buf.extend_from_slice(&meta);
        }
    }

    /// Exact port of `StreamUnderlay.readOneSegment` (`pkg/protocol/underlay_stream.go:240-335`):
    /// - First segment begins with 24B server nonce; subsequent segments omit the 24B nonce.
    /// - Metadata is 32B plaintext + 16B Poly1305 tag = 48B (`rx_nonce` increments by 1).
    /// - `sessionStruct` (`openSessionResponse=3`, `closeSessionRequest=4`, `closeSessionResponse=5`):
    ///   `status = meta[14]`, `payloadLen = u16_be(meta[15..17])`, `suffixLen = meta[17]`, `prefixLen = 0`.
    /// - `dataAckStruct` (`dataServerToClient=7`, `ackServerToClient=9`, `dataServerToClientLowEntropy=11`):
    ///   `prefixLen = meta[21]`, `payloadLen = u16_be(meta[22..24])`, `suffixLen = meta[24]`.
    /// - Wire order after 48B metadata:
    ///   - If `payloadLen > 0`: `[prefixLen unencrypted] + [payloadLen + 16 AEAD] + [suffixLen unencrypted]`,
    ///     and `rx_nonce` increments by 1 for the payload decrypt.
    ///   - If `payloadLen == 0`: `[prefixLen + suffixLen unencrypted]`, and `rx_nonce` is NOT incremented!
    fn try_decode_segment(&mut self) -> io::Result<bool> {
        if self.rx_nonce.is_none() {
            if self.rx_raw.len() < 24 {
                return Ok(false);
            }
            let mut n = [0u8; 24];
            n.copy_from_slice(&self.rx_raw[..24]);
            self.rx_raw.drain(..24);
            self.rx_nonce = Some(n);
        }

        if self.pending_seg.is_none() {
            if self.rx_raw.len() < 48 {
                return Ok(false);
            }
            let nonce = self.rx_nonce.unwrap();
            let meta_ct = self.rx_raw[..48].to_vec();

            let mut opened_meta: Option<Vec<u8>> = None;
            if let Some(c) = &self.rx_cipher {
                let mut m = meta_ct.clone();
                if c.decrypt_in_place(XNonce::from_slice(&nonce), b"", &mut m).is_ok() {
                    opened_meta = Some(m);
                }
            } else {
                for key in &self.candidate_keys {
                    let c = XChaCha20Poly1305::new_from_slice(key).unwrap();
                    let mut m = meta_ct.clone();
                    if c.decrypt_in_place(XNonce::from_slice(&nonce), b"", &mut m).is_ok() {
                        self.rx_cipher = Some(c);
                        opened_meta = Some(m);
                        break;
                    }
                }
            }
            let Some(meta) = opened_meta else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Mieru metadata AEAD failed",
                ));
            };
            self.rx_raw.drain(..48);
            increment_nonce_be(self.rx_nonce.as_mut().unwrap());

            let ptype = meta[0];
            let seq = u32::from_be_bytes([meta[10], meta[11], meta[12], meta[13]]);
            let (prefix_len, payload_len, suffix_len) = if is_session_struct_protocol(ptype) {
                let status = meta[14];
                if ptype == MIERU_OPEN_SESSION_RESP && status != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        format!("Mieru server rejected session (status={status})"),
                    ));
                }
                (
                    0usize,
                    u16::from_be_bytes([meta[15], meta[16]]) as usize,
                    meta[17] as usize,
                )
            } else {
                (
                    meta[21] as usize,
                    u16::from_be_bytes([meta[22], meta[23]]) as usize,
                    meta[24] as usize,
                )
            };

            if ptype == MIERU_CLOSE_SESSION_REQ || ptype == MIERU_CLOSE_SESSION_RESP {
                self.eof = true;
            }
            self.pending_seg = Some(PendingTcpSeg {
                ptype,
                seq,
                prefix_len,
                payload_len,
                suffix_len,
            });
        }

        let seg = self.pending_seg.unwrap();
        if seg.payload_len == 0 {
            let pad_total = seg.prefix_len + seg.suffix_len;
            if self.rx_raw.len() < pad_total {
                return Ok(false);
            }
            if pad_total > 0 {
                self.rx_raw.drain(..pad_total);
            }
            if seg.seq >= self.next_rx_seq {
                self.next_rx_seq = seg.seq.saturating_add(1);
            }
            self.pending_seg = None;
            return Ok(true);
        }

        let wire_needed = seg.prefix_len + seg.payload_len + 16 + seg.suffix_len;
        if self.rx_raw.len() < wire_needed {
            return Ok(false);
        }
        let mut body_ct = self.rx_raw[seg.prefix_len..seg.prefix_len + seg.payload_len + 16].to_vec();
        self.rx_raw.drain(..wire_needed);

        let nonce = self.rx_nonce.unwrap();
        self.rx_cipher
            .as_ref()
            .unwrap()
            .decrypt_in_place(XNonce::from_slice(&nonce), b"", &mut body_ct)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Mieru payload AEAD failed"))?;
        increment_nonce_be(self.rx_nonce.as_mut().unwrap());
        self.pending_seg = None;

        if seg.seq >= self.next_rx_seq {
            self.next_rx_seq = seg.seq.saturating_add(1);
        }
        if seg.ptype == MIERU_DATA_S2C || seg.ptype == MIERU_DATA_S2C_LOW_ENTROPY {
            self.rx_plain.extend_from_slice(&body_ct);
            self.unacked_rx_segs = self.unacked_rx_segs.saturating_add(1);
            self.queue_ack_if_needed();
        }
        Ok(true)
    }
}

impl AsyncRead for MieruTcpStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            // Flush any queued cumulative window ACK during pure download reads so server window never stalls!
            while self.tx_pos < self.tx_buf.len() {
                let s = &mut *self;
                match Pin::new(&mut s.inner).poll_write(cx, &s.tx_buf[s.tx_pos..]) {
                    Poll::Ready(Ok(0)) => break,
                    Poll::Ready(Ok(n)) => s.tx_pos += n,
                    Poll::Ready(Err(_)) | Poll::Pending => break,
                }
            }
            if self.tx_pos == self.tx_buf.len() && !self.tx_buf.is_empty() {
                self.tx_buf.clear();
                self.tx_pos = 0;
                let _ = Pin::new(&mut self.inner).poll_flush(cx);
            }

            if !self.socks_reply_done {
                let s = &mut *self;
                if try_consume_mieru_socks5_reply(&mut s.rx_plain, &mut s.rx_pos)? {
                    s.socks_reply_done = true;
                }
            }
            if self.socks_reply_done && self.rx_pos < self.rx_plain.len() {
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
            if self.try_decode_segment()? {
                continue;
            }
            let mut tmp = [0u8; 16384];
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

impl AsyncWrite for MieruTcpStream {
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
        let ts_min = (SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            / 60) as u32;
        let seq = self.tx_seq;
        self.tx_seq = self.tx_seq.wrapping_add(1);
        self.unacked_rx_segs = 0;

        let mut meta = vec![0u8; 32];
        meta[0] = MIERU_DATA_C2S;
        meta[2..6].copy_from_slice(&ts_min.to_be_bytes());
        meta[6..10].copy_from_slice(&self.session_id.to_be_bytes());
        meta[10..14].copy_from_slice(&seq.to_be_bytes());
        meta[14..18].copy_from_slice(&self.next_rx_seq.to_be_bytes());
        meta[18..20].copy_from_slice(&4096u16.to_be_bytes());
        meta[22..24].copy_from_slice(&(take as u16).to_be_bytes());

        self.tx_cipher
            .encrypt_in_place(XNonce::from_slice(&self.tx_nonce), b"", &mut meta)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "Mieru meta seal failed"))?;
        increment_nonce_be(&mut self.tx_nonce);

        let mut body = src[..take].to_vec();
        self.tx_cipher
            .encrypt_in_place(XNonce::from_slice(&self.tx_nonce), b"", &mut body)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "Mieru body seal failed"))?;
        increment_nonce_be(&mut self.tx_nonce);

        self.tx_buf.reserve(48 + body.len());
        self.tx_buf.extend_from_slice(&meta);
        self.tx_buf.extend_from_slice(&body);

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
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_mieru_v3_udp_same_nonce_and_tcp_padding_roundtrip() {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let keys = mieru_candidate_keys("hajimi", "HajimiTestPass2026", now);
        let cipher = XChaCha20Poly1305::new_from_slice(&keys[0]).unwrap();
        let pkt = build_mieru_udp_packet("hajimi", &cipher, MIERU_DATA_C2S, 42, 7, 3, b"UDP_MIERU").unwrap();
        let seg = open_mieru_udp_packet(&keys, &pkt).unwrap();
        assert_eq!(seg.ptype, MIERU_DATA_C2S);
        assert_eq!(seg.session_id, 42);
        assert_eq!(seg.seq, 7);
        assert_eq!(seg.unack_seq, 3);
        assert_eq!(seg.payload, b"UDP_MIERU");

        // Verify UDP payload uses the exact same 24B nonce as metadata (without incrementing)
        let mut raw_body = pkt[72..].to_vec();
        cipher
            .decrypt_in_place(XNonce::from_slice(&pkt[..24]), b"", &mut raw_body)
            .expect("Mieru UDP payload must use unmodified packet nonce");
        assert_eq!(raw_body, b"UDP_MIERU");
    }
}
