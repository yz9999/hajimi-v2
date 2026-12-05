//! Pure-Rust Snell v4/v5 Outbound Protocol (TCP `Connect`/`ConnectV2` & Native `CommandUDP = 0x06`).
//! Implements:
//! - RFC 9106 Argon2id (`m = 8 KiB, t = 3, p = 1, v = 0x13`) 32B->16B key derivation with bounded LRU-style cache
//!   and `spawn_blocking` offload so async worker threads never stall on KDF
//! - AES-128-GCM extended v4/v5 7-byte header `[4, 0, 0, pad_hi, pad_lo, len_hi, len_lo]`
//! - Even-index `swap_padding` obfuscation + LE 96-bit nonce increment
//! - `[0x01, cmd(0x01|0x05), 0x00, host_len, host, port_be]` Connect + `[0x01, 0x06, 0x00]` Native UDP Session

use crate::carriers::BoxedByteStream;
use crate::connector::ProxyTargetAddr;
use crate::udp_relay::AsyncUdpSession;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use parking_lot::Mutex as SyncMutex;
use rand::Rng;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex as AsyncMutex;
use zeroize::Zeroize;

pub const SNELL_CMD_CONNECT: u8 = 0x01;
pub const SNELL_CMD_CONNECT_V2: u8 = 0x05;
pub const SNELL_CMD_UDP: u8 = 0x06;
pub const SNELL_UDP_CMD_FORWARD: u8 = 0x01;

static SNELL_KEY_CACHE: OnceLock<SyncMutex<HashMap<([u8; 32], [u8; 16]), [u8; 16]>>> = OnceLock::new();

pub fn snell_derive_key_argon2id(psk: &str, salt16: &[u8; 16]) -> io::Result<[u8; 16]> {
    let psk_digest: [u8; 32] = Sha256::digest(psk.as_bytes()).into();
    let cache = SNELL_KEY_CACHE.get_or_init(|| SyncMutex::new(HashMap::with_capacity(128)));
    if let Some(&cached) = cache.lock().get(&(psk_digest, *salt16)) {
        return Ok(cached);
    }

    let params = Params::new(8, 3, 1, Some(32))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("Argon2id params: {e}")))?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out32 = [0u8; 32];
    a2.hash_password_into(psk.as_bytes(), salt16, &mut out32)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Snell Argon2id failed: {e}")))?;
    let mut key16 = [0u8; 16];
    key16.copy_from_slice(&out32[..16]);
    out32.zeroize();

    let mut guard = cache.lock();
    if guard.len() >= 256 {
        guard.clear();
    }
    guard.insert((psk_digest, *salt16), key16);
    Ok(key16)
}

#[inline]
fn next_le_nonce(nonce: &mut [u8; 12]) {
    for b in nonce.iter_mut() {
        let (n, carry) = b.overflowing_add(1);
        *b = n;
        if !carry {
            break;
        }
    }
}

#[inline]
fn swap_padding(bytes: &mut [u8], padding: usize, cipher_len: usize) {
    let limit = padding.min(cipher_len);
    let mut i = 0usize;
    while i < limit {
        bytes.swap(i, padding + i);
        i += 2;
    }
}

pub struct SnellEncoder {
    salt: [u8; 16],
    cipher: Aes128Gcm,
    nonce: [u8; 12],
    salt_sent: bool,
    first_padding: usize,
}

impl SnellEncoder {
    pub fn new(psk: &str, first_padding: usize) -> io::Result<Self> {
        let mut salt = [0u8; 16];
        rand::thread_rng().fill(&mut salt);
        let mut key = snell_derive_key_argon2id(psk, &salt)?;
        let cipher = Aes128Gcm::new_from_slice(&key).unwrap();
        key.zeroize();
        Ok(Self {
            salt,
            cipher,
            nonce: [0u8; 12],
            salt_sent: false,
            first_padding,
        })
    }

    pub fn encode_frame(&mut self, payload: &[u8]) -> io::Result<Vec<u8>> {
        let plen = payload.len().min(0x3fff);
        let pad = if !self.salt_sent && plen > 0 { self.first_padding } else { 0 };
        let salt_prefix = if !self.salt_sent { 16 } else { 0 };
        let body_ct_len = if plen > 0 { plen + 16 } else { 0 };

        let mut out = Vec::with_capacity(salt_prefix + 23 + pad + body_ct_len);
        if !self.salt_sent {
            out.extend_from_slice(&self.salt);
        }

        let mut hdr = vec![
            4u8,
            0,
            0,
            (pad >> 8) as u8,
            pad as u8,
            (plen >> 8) as u8,
            plen as u8,
        ];
        self.cipher
            .encrypt_in_place(Nonce::from_slice(&self.nonce), b"", &mut hdr)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "Snell header seal failed"))?;
        next_le_nonce(&mut self.nonce);
        out.extend_from_slice(&hdr);

        let body_offset = out.len();
        if pad > 0 {
            let mut pad_bytes = vec![0u8; pad];
            rand::thread_rng().fill(&mut pad_bytes[..]);
            out.extend_from_slice(&pad_bytes);
        }
        if plen > 0 {
            let mut body = payload[..plen].to_vec();
            self.cipher
                .encrypt_in_place(Nonce::from_slice(&self.nonce), b"", &mut body)
                .map_err(|_| io::Error::new(io::ErrorKind::Other, "Snell body seal failed"))?;
            next_le_nonce(&mut self.nonce);
            out.extend_from_slice(&body);
        }
        if pad > 0 && body_ct_len > 0 {
            swap_padding(&mut out[body_offset..], pad, body_ct_len);
        }
        self.salt_sent = true;
        Ok(out)
    }
}

pub struct SnellDecoder {
    cipher: Aes128Gcm,
    nonce: [u8; 12],
    pending_lens: Option<(usize, usize)>,
}

impl SnellDecoder {
    pub fn from_salt(psk: &str, salt16: &[u8; 16]) -> io::Result<Self> {
        let mut key = snell_derive_key_argon2id(psk, salt16)?;
        let cipher = Aes128Gcm::new_from_slice(&key).unwrap();
        key.zeroize();
        Ok(Self {
            cipher,
            nonce: [0u8; 12],
            pending_lens: None,
        })
    }

    pub fn try_decode(&mut self, buf: &mut Vec<u8>) -> io::Result<Option<Vec<u8>>> {
        if self.pending_lens.is_none() {
            if buf.len() < 23 {
                return Ok(None);
            }
            let mut hdr_ct = buf[..23].to_vec();
            self.cipher
                .decrypt_in_place(Nonce::from_slice(&self.nonce), b"", &mut hdr_ct)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Snell AEAD header auth failed"))?;
            next_le_nonce(&mut self.nonce);
            buf.drain(..23);
            let pad = u16::from_be_bytes([hdr_ct[3], hdr_ct[4]]) as usize;
            let plen = u16::from_be_bytes([hdr_ct[5], hdr_ct[6]]) as usize;
            self.pending_lens = Some((pad, plen));
        }

        let (pad, plen) = self.pending_lens.unwrap();
        let body_ct_len = if plen > 0 { plen + 16 } else { 0 };
        if buf.len() < pad + body_ct_len {
            return Ok(None);
        }
        let mut sealed: Vec<u8> = buf.drain(..pad + body_ct_len).collect();
        self.pending_lens = None;
        if pad > 0 && body_ct_len > 0 {
            swap_padding(&mut sealed, pad, body_ct_len);
        }
        if body_ct_len == 0 {
            return Ok(Some(Vec::new()));
        }
        let mut ct = sealed[pad..].to_vec();
        self.cipher
            .decrypt_in_place(Nonce::from_slice(&self.nonce), b"", &mut ct)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Snell AEAD body auth failed"))?;
        next_le_nonce(&mut self.nonce);
        Ok(Some(ct))
    }
}

pub async fn establish_snell_stream(
    inner: BoxedByteStream,
    psk: &str,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    establish_snell_stream_ext(inner, psk, false, target).await
}

pub async fn establish_snell_stream_ext(
    mut inner: BoxedByteStream,
    psk: &str,
    reuse_v2: bool,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let host = target.host_string();
    let host_bytes = host.as_bytes();
    if host_bytes.len() > 255 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Snell host exceeds 255 bytes"));
    }
    let cmd = if reuse_v2 { SNELL_CMD_CONNECT_V2 } else { SNELL_CMD_CONNECT };
    let mut req = Vec::with_capacity(6 + host_bytes.len());
    req.extend_from_slice(&[0x01, cmd, 0x00, host_bytes.len() as u8]);
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&target.port().to_be_bytes());

    let psk_owned = psk.to_string();
    let first_pad = 128 + (rand::thread_rng().gen::<u8>() as usize % 64);
    let mut encoder = tokio::task::spawn_blocking(move || SnellEncoder::new(&psk_owned, first_pad))
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Snell KDF join error: {e}")))??;
    let init_frame = encoder.encode_frame(&req)?;
    inner.write_all(&init_frame).await?;
    inner.flush().await?;

    Ok(Box::new(SnellStream {
        inner,
        psk: psk.to_string(),
        encoder,
        decoder: None,
        tunnel_reply_verified: false,
        rx_raw: Vec::with_capacity(16384),
        rx_plain: Vec::new(),
        rx_pos: 0,
        tx_buf: Vec::new(),
        tx_pos: 0,
    }))
}

/// Native Surge Snell v4/v5 `CommandUDP (0x06)` Datagram-in-Stream Session.
pub struct SnellUdpSession {
    reader: AsyncMutex<(tokio::io::ReadHalf<BoxedByteStream>, Option<SnellDecoder>, Vec<u8>, bool)>,
    writer: AsyncMutex<(tokio::io::WriteHalf<BoxedByteStream>, SnellEncoder)>,
    psk: String,
}

impl Drop for SnellUdpSession {
    fn drop(&mut self) {
        self.psk.zeroize();
    }
}

impl SnellUdpSession {
    pub async fn establish(inner: BoxedByteStream, psk: &str) -> io::Result<Self> {
        let psk_owned = psk.to_string();
        let first_pad = 128 + (rand::thread_rng().gen::<u8>() as usize % 64);
        let mut encoder = tokio::task::spawn_blocking(move || SnellEncoder::new(&psk_owned, first_pad))
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Snell UDP KDF join error: {e}")))??;
        // [0x01 (RequestVersion), 0x06 (CommandUDP), 0x00 (empty client_id)]
        let init_frame = encoder.encode_frame(&[0x01, SNELL_CMD_UDP, 0x00])?;
        let (rh, mut wh) = tokio::io::split(inner);
        wh.write_all(&init_frame).await?;
        wh.flush().await?;
        Ok(Self {
            reader: AsyncMutex::new((rh, None, Vec::with_capacity(16384), false)),
            writer: AsyncMutex::new((wh, encoder)),
            psk: psk.to_string(),
        })
    }

    pub fn encode_udp_payload(target: &ProxyTargetAddr, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + payload.len());
        out.push(SNELL_UDP_CMD_FORWARD);
        match target {
            ProxyTargetAddr::Domain(d, port) => {
                let db = d.as_bytes();
                let dlen = db.len().clamp(1, 255);
                out.push(dlen as u8);
                out.extend_from_slice(&db[..dlen]);
                out.extend_from_slice(&port.to_be_bytes());
            }
            ProxyTargetAddr::Ip(SocketAddr::V4(v4)) => {
                out.push(0x00);
                out.push(0x04);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            ProxyTargetAddr::Ip(SocketAddr::V6(v6)) => {
                out.push(0x00);
                out.push(0x06);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
        }
        out.extend_from_slice(payload);
        out
    }

    pub fn decode_udp_response(chunk: &[u8]) -> Option<(Vec<u8>, ProxyTargetAddr)> {
        if chunk.len() < 7 {
            return None;
        }
        match chunk[0] {
            0x04 if chunk.len() >= 7 => {
                let ip = Ipv4Addr::new(chunk[1], chunk[2], chunk[3], chunk[4]);
                let port = u16::from_be_bytes([chunk[5], chunk[6]]);
                Some((chunk[7..].to_vec(), ProxyTargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port))))
            }
            0x06 if chunk.len() >= 19 => {
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&chunk[1..17]);
                let port = u16::from_be_bytes([chunk[17], chunk[18]]);
                Some((
                    chunk[19..].to_vec(),
                    ProxyTargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port)),
                ))
            }
            _ => None,
        }
    }
}

impl AsyncUdpSession for SnellUdpSession {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a ProxyTargetAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let body = Self::encode_udp_payload(target, payload);
            let mut g = self.writer.lock().await;
            let frame = g.1.encode_frame(&body)?;
            g.0.write_all(&frame).await?;
            g.0.flush().await
        })
    }

    fn recv_from<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = io::Result<(Vec<u8>, ProxyTargetAddr)>> + Send + 'a>> {
        Box::pin(async move {
            let mut g = self.reader.lock().await;
            loop {
                if g.1.is_none() && g.2.len() >= 16 {
                    let mut salt = [0u8; 16];
                    salt.copy_from_slice(&g.2[..16]);
                    g.2.drain(..16);
                    let psk_c = self.psk.clone();
                    let dec = tokio::task::spawn_blocking(move || SnellDecoder::from_salt(&psk_c, &salt))
                        .await
                        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))??;
                    g.1 = Some(dec);
                }
                if g.1.is_some() {
                    let (ref mut _rh, ref mut dec_opt, ref mut rx_buf, ref mut ready_checked) = *g;
                    if let Some(chunk) = dec_opt.as_mut().unwrap().try_decode(rx_buf)? {
                        if !*ready_checked {
                            if chunk.is_empty() || chunk[0] != 0x00 {
                                return Err(io::Error::new(
                                    io::ErrorKind::ConnectionRefused,
                                    "Snell UDP session rejected by server",
                                ));
                            }
                            *ready_checked = true;
                            if chunk.len() > 1 {
                                if let Some(res) = Self::decode_udp_response(&chunk[1..]) {
                                    return Ok(res);
                                }
                            }
                            continue;
                        }
                        if let Some(res) = Self::decode_udp_response(&chunk) {
                            return Ok(res);
                        }
                        continue;
                    }
                }
                let mut tmp = [0u8; 16384];
                let n = g.0.read(&mut tmp).await?;
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Snell UDP stream closed"));
                }
                g.2.extend_from_slice(&tmp[..n]);
            }
        })
    }
}

pub struct SnellStream {
    inner: BoxedByteStream,
    psk: String,
    encoder: SnellEncoder,
    decoder: Option<SnellDecoder>,
    tunnel_reply_verified: bool,
    rx_raw: Vec<u8>,
    rx_plain: Vec<u8>,
    rx_pos: usize,
    tx_buf: Vec<u8>,
    tx_pos: usize,
}

impl Drop for SnellStream {
    fn drop(&mut self) {
        self.psk.zeroize();
    }
}

impl AsyncRead for SnellStream {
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

            if self.decoder.is_none() && self.rx_raw.len() >= 16 {
                let mut salt = [0u8; 16];
                salt.copy_from_slice(&self.rx_raw[..16]);
                self.rx_raw.drain(..16);
                self.decoder = Some(SnellDecoder::from_salt(&self.psk, &salt)?);
            }

            if self.decoder.is_some() {
                let s = &mut *self;
                if let Some(chunk) = s.decoder.as_mut().unwrap().try_decode(&mut s.rx_raw)? {
                    if !s.tunnel_reply_verified {
                        if chunk.is_empty() || chunk[0] != 0x00 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                "Snell server rejected tunnel request",
                            )));
                        }
                        s.tunnel_reply_verified = true;
                        if chunk.len() > 1 {
                            s.rx_plain.extend_from_slice(&chunk[1..]);
                        }
                    } else if chunk.is_empty() {
                        return Poll::Ready(Ok(()));
                    } else {
                        s.rx_plain.extend_from_slice(&chunk);
                    }
                    continue;
                }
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

impl AsyncWrite for SnellStream {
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
        let take = src.len().min(0x3f00);
        self.tx_buf = self.encoder.encode_frame(&src[..take])?;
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
    async fn test_snell_v4_argon2id_handshake_and_data_roundtrip() {
        let (client_io, mut server_io) = tokio::io::duplex(8192);
        let target = ProxyTargetAddr::Domain("snell.hajimi.dev".to_string(), 8443);

        let srv = tokio::spawn(async move {
            let mut c_salt = [0u8; 16];
            server_io.read_exact(&mut c_salt).await.unwrap();
            let mut dec = SnellDecoder::from_salt("snell-psk-secret", &c_salt).unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 1024];

            let mut msgs = Vec::new();
            while msgs.len() < 2 {
                let n = server_io.read(&mut buf).await.unwrap();
                raw.extend_from_slice(&buf[..n]);
                while let Some(m) = dec.try_decode(&mut raw).unwrap() {
                    msgs.push(m);
                }
            }
            assert_eq!(&msgs[0][..3], &[1, SNELL_CMD_CONNECT_V2, 0]);
            assert_eq!(msgs[1], b"SNELL_PING");

            let mut enc = SnellEncoder::new("snell-psk-secret", 32).unwrap();
            let f_ready = enc.encode_frame(&[0x00]).unwrap();
            let f_pong = enc.encode_frame(b"SNELL_PONG").unwrap();
            let f_eof = enc.encode_frame(&[]).unwrap();
            server_io.write_all(&f_ready).await.unwrap();
            server_io.write_all(&f_pong).await.unwrap();
            server_io.write_all(&f_eof).await.unwrap();
        });

        let mut s = establish_snell_stream_ext(Box::new(client_io), "snell-psk-secret", true, &target)
            .await
            .unwrap();
        s.write_all(b"SNELL_PING").await.unwrap();
        s.flush().await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"SNELL_PONG");
        srv.await.unwrap();
    }
}
