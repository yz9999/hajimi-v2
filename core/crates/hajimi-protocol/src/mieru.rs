//! Pure-Rust Mieru v3 Outbound Protocol (TCP + UDP Segment Transport + `UDP Associate` Framing).
//! Implements:
//! - Cached 2-minute rounded time-bucket PBKDF2-HMAC-SHA256 (64 iterations) session key schedule
//! - 24-byte printable-ASCII prefix + 4-byte SHA256 user-tag XChaCha20-Poly1305 nonce
//! - TCP stream framing (`OpenSessionReq=2`, `DataClientToServer=6`, `CloseSessionReq=4`)
//! - UDP per-segment nonce transport (`transport=UDP`, MTU-aware datagrams)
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
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use zeroize::Zeroize;

pub const MIERU_OPEN_SESSION_REQ: u8 = 2;
pub const MIERU_OPEN_SESSION_RESP: u8 = 3;
pub const MIERU_CLOSE_SESSION_REQ: u8 = 4;
pub const MIERU_CLOSE_SESSION_RESP: u8 = 5;
pub const MIERU_DATA_C2S: u8 = 6;
pub const MIERU_DATA_S2C: u8 = 7;
pub const MIERU_ACK_C2S: u8 = 8;
pub const MIERU_ACK_S2C: u8 = 9;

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

pub fn mieru_candidate_keys(username: &str, password: &str, unix_secs: u64) -> Vec<[u8; 32]> {
    let rounded = ((unix_secs + 60) / 120) * 120;
    let mut keys = vec![mieru_derive_key_for_bucket(username, password, rounded)];
    if rounded >= 120 {
        keys.push(mieru_derive_key_for_bucket(username, password, rounded - 120));
    }
    keys.push(mieru_derive_key_for_bucket(username, password, rounded + 120));
    keys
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

fn establish_mieru_tcp_with_cmd(
    mut inner: BoxedByteStream,
    username: &str,
    password: &str,
    socks_cmd: u8,
    target: &ProxyTargetAddr,
) -> Pin<Box<dyn Future<Output = io::Result<BoxedByteStream>> + Send>> {
    let user = username.to_string();
    let pass = password.to_string();
    let tgt = target.clone();
    Box::pin(async move {
        let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let cand_keys = mieru_candidate_keys(&user, &pass, now_secs);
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
            rx_raw: Vec::with_capacity(16384),
            rx_plain: Vec::new(),
            rx_pos: 0,
            pending_payload_len: None,
            tx_buf: Vec::new(),
            tx_pos: 0,
            eof: false,
        }) as BoxedByteStream)
    })
}

pub async fn establish_mieru_tcp_stream(
    inner: BoxedByteStream,
    username: &str,
    password: &str,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    establish_mieru_tcp_with_cmd(inner, username, password, 0x01, target).await
}

fn build_mieru_udp_packet(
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
    let mut pkt_nonce = mieru_make_nonce24(username, &rnd20);
    let ts_min = (SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() / 60) as u32;

    let mut meta = vec![0u8; 32];
    meta[0] = ptype;
    meta[2..6].copy_from_slice(&ts_min.to_be_bytes());
    meta[6..10].copy_from_slice(&session_id.to_be_bytes());
    meta[10..14].copy_from_slice(&seq.to_be_bytes());
    if ptype == MIERU_OPEN_SESSION_REQ || ptype == MIERU_CLOSE_SESSION_REQ {
        meta[15..17].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        meta[14..18].copy_from_slice(&unack_seq.to_be_bytes());
        meta[18..20].copy_from_slice(&4096u16.to_be_bytes());
        meta[22..24].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    }

    let mut out = Vec::with_capacity(24 + 48 + if payload.is_empty() { 0 } else { payload.len() + 16 });
    out.extend_from_slice(&pkt_nonce);

    cipher
        .encrypt_in_place(XNonce::from_slice(&pkt_nonce), b"", &mut meta)
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "Mieru UDP meta seal failed"))?;
    out.extend_from_slice(&meta);

    if !payload.is_empty() {
        increment_nonce_be(&mut pkt_nonce);
        let mut body = payload.to_vec();
        cipher
            .encrypt_in_place(XNonce::from_slice(&pkt_nonce), b"", &mut body)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "Mieru UDP body seal failed"))?;
        out.extend_from_slice(&body);
    }
    Ok(out)
}

fn open_mieru_udp_packet(cand_keys: &[[u8; 32]], dgram: &[u8]) -> Option<(u8, u32, u32, Vec<u8>)> {
    if dgram.len() < 24 + 48 {
        return None;
    }
    let mut pkt_nonce = [0u8; 24];
    pkt_nonce.copy_from_slice(&dgram[..24]);

    let mut matched: Option<(XChaCha20Poly1305, Vec<u8>)> = None;
    for key in cand_keys {
        let c = XChaCha20Poly1305::new_from_slice(key).unwrap();
        let mut m = dgram[24..72].to_vec();
        if c.decrypt_in_place(XNonce::from_slice(&pkt_nonce), b"", &mut m).is_ok() {
            matched = Some((c, m));
            break;
        }
    }
    let (cipher, meta) = matched?;
    let ptype = meta[0];
    let sid = u32::from_be_bytes([meta[6], meta[7], meta[8], meta[9]]);
    let seq = u32::from_be_bytes([meta[10], meta[11], meta[12], meta[13]]);
    let (prefix_len, plen) = if ptype == MIERU_OPEN_SESSION_RESP || ptype == MIERU_CLOSE_SESSION_RESP {
        (0usize, u16::from_be_bytes([meta[15], meta[16]]) as usize)
    } else {
        (meta[21] as usize, u16::from_be_bytes([meta[22], meta[23]]) as usize)
    };
    if plen == 0 {
        return Some((ptype, sid, seq, Vec::new()));
    }
    let body_start = 72 + prefix_len;
    if dgram.len() < body_start + plen + 16 {
        return None;
    }
    increment_nonce_be(&mut pkt_nonce);
    let mut body = dgram[body_start..body_start + plen + 16].to_vec();
    cipher
        .decrypt_in_place(XNonce::from_slice(&pkt_nonce), b"", &mut body)
        .ok()?;
    Some((ptype, sid, seq, body))
}

/// Establishes a Mieru v3 stream over UDP (`transport=UDP`) per `enfein/mieru/docs/protocol.md`:
/// every UDP datagram carries its own 24-byte nonce + 48-byte AEAD metadata + MTU-bounded AEAD payload.
pub async fn establish_mieru_udp_stream(
    server_sa: SocketAddr,
    username: &str,
    password: &str,
    mtu: usize,
    fwmark: Option<u32>,
    socks_cmd: u8,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let udp = Arc::new(dial_protected_udp(server_sa.is_ipv6(), fwmark)?);
    udp.connect(server_sa).await?;

    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let cand_keys = mieru_candidate_keys(username, password, now_secs);
    let tx_cipher = XChaCha20Poly1305::new_from_slice(&cand_keys[0]).unwrap();
    let session_id: u32 = rand::thread_rng().gen::<u32>().max(1);

    let mut socks_req = vec![0x05, socks_cmd, 0x00];
    target.encode_socks_addr(&mut socks_req);
    let open_dgram = build_mieru_udp_packet(username, &tx_cipher, MIERU_OPEN_SESSION_REQ, session_id, 0, 0, &socks_req)?;
    udp.send(&open_dgram).await?;

    let max_chunk = mtu.clamp(576, 1480).saturating_sub(24 + 48 + 16 + 48).max(256);
    let (app_tx, mut app_rx) = mpsc::channel::<Option<Vec<u8>>>(128);
    let (net_tx, net_rx) = mpsc::channel::<Vec<u8>>(256);

    let user_owned = username.to_string();
    let pass_owned = password.to_string();
    tokio::spawn(async move {
        let mut tx_seq: u32 = 1;
        let mut highest_rx_seq: u32 = 0;
        let mut ubuf = [0u8; 4096];
        loop {
            tokio::select! {
                recv_res = udp.recv(&mut ubuf) => {
                    let Ok(n) = recv_res else { break };
                    let cur_secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
                    let keys = mieru_candidate_keys(&user_owned, &pass_owned, cur_secs);
                    if let Some((ptype, sid, seq, body)) = open_mieru_udp_packet(&keys, &ubuf[..n]) {
                        if sid != session_id && sid != 0 {
                            continue;
                        }
                        if seq >= highest_rx_seq {
                            highest_rx_seq = seq.saturating_add(1);
                        }
                        match ptype {
                            MIERU_DATA_S2C => {
                                if !body.is_empty() && net_tx.send(body).await.is_err() {
                                    break;
                                }
                                let cur_c = XChaCha20Poly1305::new_from_slice(&keys[0]).unwrap();
                                if let Ok(ack) = build_mieru_udp_packet(&user_owned, &cur_c, MIERU_ACK_C2S, session_id, tx_seq, highest_rx_seq, &[]) {
                                    let _ = udp.send(&ack).await;
                                }
                            }
                            MIERU_CLOSE_SESSION_REQ | MIERU_CLOSE_SESSION_RESP => break,
                            _ => {}
                        }
                    }
                }
                cmd = app_rx.recv() => {
                    match cmd {
                        Some(Some(data)) => {
                            let cur_secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
                            let keys = mieru_candidate_keys(&user_owned, &pass_owned, cur_secs);
                            let cur_c = XChaCha20Poly1305::new_from_slice(&keys[0]).unwrap();
                            for part in data.chunks(max_chunk) {
                                let seq = tx_seq;
                                tx_seq = tx_seq.wrapping_add(1);
                                if let Ok(pkt) = build_mieru_udp_packet(&user_owned, &cur_c, MIERU_DATA_C2S, session_id, seq, highest_rx_seq, part) {
                                    let _ = udp.send(&pkt).await;
                                }
                            }
                        }
                        _ => {
                            let cur_secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
                            let keys = mieru_candidate_keys(&user_owned, &pass_owned, cur_secs);
                            let cur_c = XChaCha20Poly1305::new_from_slice(&keys[0]).unwrap();
                            if let Ok(fin) = build_mieru_udp_packet(&user_owned, &cur_c, MIERU_CLOSE_SESSION_REQ, session_id, tx_seq, highest_rx_seq, &[]) {
                                let _ = udp.send(&fin).await;
                            }
                            break;
                        }
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(60)) => {
                    break;
                }
            }
        }
    });

    Ok(Box::new(MieruUdpStreamAdapter {
        rx: net_rx,
        tx: app_tx,
        stash: Vec::new(),
        pos: 0,
    }))
}

struct MieruUdpStreamAdapter {
    rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::Sender<Option<Vec<u8>>>,
    stash: Vec<u8>,
    pos: usize,
}

impl AsyncRead for MieruUdpStreamAdapter {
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

impl AsyncWrite for MieruUdpStreamAdapter {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = src.len().min(16384);
        match self.tx.try_send(Some(src[..take].to_vec())) {
            Ok(()) => Poll::Ready(Ok(take)),
            Err(mpsc::error::TrySendError::Full(_)) => {
                _cx.waker().wake_by_ref();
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
        let stream = establish_mieru_tcp_with_cmd(inner, username, password, 0x03, initial_target).await?;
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
        let stream = establish_mieru_udp_stream(server_sa, username, password, mtu, fwmark, 0x03, initial_target).await?;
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
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Mieru UDP associate closed"));
                }
                g.1.extend_from_slice(&tmp[..n]);
            }
        })
    }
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
    pending_payload_len: Option<(u8, usize)>,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    eof: bool,
}

impl Drop for MieruTcpStream {
    fn drop(&mut self) {
        for k in &mut self.candidate_keys {
            k.zeroize();
        }
    }
}

impl MieruTcpStream {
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

        if self.pending_payload_len.is_none() {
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
                return Err(io::Error::new(io::ErrorKind::InvalidData, "Mieru metadata AEAD failed"));
            };
            self.rx_raw.drain(..48);
            increment_nonce_be(self.rx_nonce.as_mut().unwrap());

            let ptype = meta[0];
            let plen = if ptype == MIERU_OPEN_SESSION_RESP || ptype == MIERU_CLOSE_SESSION_RESP {
                u16::from_be_bytes([meta[15], meta[16]]) as usize
            } else {
                u16::from_be_bytes([meta[22], meta[23]]) as usize
            };
            if ptype == MIERU_CLOSE_SESSION_REQ || ptype == MIERU_CLOSE_SESSION_RESP {
                self.eof = true;
            }
            self.pending_payload_len = Some((ptype, plen));
        }

        let (ptype, plen) = self.pending_payload_len.unwrap();
        if plen == 0 {
            self.pending_payload_len = None;
            return Ok(self.eof);
        }
        if self.rx_raw.len() < plen + 16 {
            return Ok(false);
        }
        let mut body_ct: Vec<u8> = self.rx_raw.drain(..plen + 16).collect();
        let nonce = self.rx_nonce.unwrap();
        self.rx_cipher
            .as_ref()
            .unwrap()
            .decrypt_in_place(XNonce::from_slice(&nonce), b"", &mut body_ct)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Mieru payload AEAD failed"))?;
        increment_nonce_be(self.rx_nonce.as_mut().unwrap());
        self.pending_payload_len = None;

        if ptype == MIERU_DATA_S2C {
            self.rx_plain.extend_from_slice(&body_ct);
            return Ok(true);
        }
        Ok(true)
    }
}

impl AsyncRead for MieruTcpStream {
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
            if self.try_decode_segment()? {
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
        let ts_min = (SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() / 60) as u32;
        let seq = self.tx_seq;
        self.tx_seq = self.tx_seq.wrapping_add(1);

        let mut meta = vec![0u8; 32];
        meta[0] = MIERU_DATA_C2S;
        meta[2..6].copy_from_slice(&ts_min.to_be_bytes());
        meta[6..10].copy_from_slice(&self.session_id.to_be_bytes());
        meta[10..14].copy_from_slice(&seq.to_be_bytes());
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
    async fn test_mieru_v3_pbkdf2_xchacha20_roundtrip_and_udp_pkt() {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let keys = mieru_candidate_keys("alice", "mieru-pass", now);
        let cipher = XChaCha20Poly1305::new_from_slice(&keys[0]).unwrap();
        let pkt = build_mieru_udp_packet("alice", &cipher, MIERU_DATA_C2S, 42, 7, 3, b"UDP_MIERU").unwrap();
        let (pt, sid, seq, body) = open_mieru_udp_packet(&keys, &pkt).unwrap();
        assert_eq!(pt, MIERU_DATA_C2S);
        assert_eq!(sid, 42);
        assert_eq!(seq, 7);
        assert_eq!(body, b"UDP_MIERU");
    }
}
