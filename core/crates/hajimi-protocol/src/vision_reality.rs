//! Pure-Rust VLESS `xtls-rprx-vision` Padding/Splice Codec & `REALITY` TLS 1.3 Auth Derivation.
//! Implements both `CommandPaddingEnd (1)` and zero-copy `CommandPaddingDirect (2)` raw TCP splice
//! synchronized with `RealityTls13Stream` via `VisionSpliceControl`.

use crate::carriers::BoxedByteStream;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use base64::Engine;
use hkdf::Hkdf;
use rand::Rng;
use sha2::Sha256;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroize;

/// Shared zero-copy splice coordinator between `VisionStream` and `RealityTls13Stream`.
#[derive(Default, Debug)]
pub struct VisionSpliceControl {
    tx_spliced: AtomicBool,
    rx_spliced: AtomicBool,
}

impl VisionSpliceControl {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn activate_tx_splice(&self) {
        self.tx_spliced.store(true, Ordering::Release);
    }

    #[inline]
    pub fn is_tx_spliced(&self) -> bool {
        self.tx_spliced.load(Ordering::Acquire)
    }

    #[inline]
    pub fn activate_rx_splice(&self) {
        self.rx_spliced.store(true, Ordering::Release);
    }

    #[inline]
    pub fn is_rx_spliced(&self) -> bool {
        self.rx_spliced.load(Ordering::Acquire)
    }
}

// ============================================================================
// 1. REALITY TLS 1.3 Client Ephemeral ECDH + SessionId Seal
// ============================================================================
pub struct RealityAuthArtifact {
    pub client_ephemeral_pub: [u8; 32],
    pub encrypted_session_id: [u8; 32],
}

pub fn build_reality_client_auth(
    server_public_key_b64: &str,
    short_id_hex: &str,
    client_random32: &[u8; 32],
) -> io::Result<RealityAuthArtifact> {
    let raw_pub = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(server_public_key_b64.trim())
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(server_public_key_b64.trim()))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid REALITY public-key: {e}")))?;
    if raw_pub.len() != 32 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "REALITY public-key must be 32 bytes"));
    }
    let mut srv_pk_bytes = [0u8; 32];
    srv_pk_bytes.copy_from_slice(&raw_pub);
    let server_pub = X25519Public::from(srv_pk_bytes);

    let mut priv_bytes = [0u8; 32];
    rand::thread_rng().fill(&mut priv_bytes);
    let secret = X25519Secret::from(priv_bytes);
    priv_bytes.zeroize();
    let client_pub = X25519Public::from(&secret);
    let shared = secret.diffie_hellman(&server_pub);

    let hk = Hkdf::<Sha256>::new(Some(&client_random32[..20]), shared.as_bytes());
    let mut auth_key = [0u8; 16];
    hk.expand(b"REALITY", &mut auth_key)
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "REALITY HKDF expand failed"))?;

    let mut plain16 = [0u8; 16];
    plain16[0] = 1;
    plain16[1] = 8;
    plain16[2] = 4;
    let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as u32;
    plain16[4..8].copy_from_slice(&ts.to_be_bytes());
    if !short_id_hex.is_empty() {
        let sid = hex::decode(short_id_hex.trim())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid REALITY short-id: {e}")))?;
        let copy_len = sid.len().min(8);
        plain16[8..8 + copy_len].copy_from_slice(&sid[..copy_len]);
    }

    let cipher = Aes128Gcm::new_from_slice(&auth_key).unwrap();
    auth_key.zeroize();
    let mut buf = plain16.to_vec();
    cipher
        .encrypt_in_place(Nonce::from_slice(&client_random32[20..32]), b"", &mut buf)
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "REALITY SessionId seal failed"))?;
    let mut session_id = [0u8; 32];
    session_id.copy_from_slice(&buf[..32]);

    Ok(RealityAuthArtifact {
        client_ephemeral_pub: client_pub.to_bytes(),
        encrypted_session_id: session_id,
    })
}

// ============================================================================
// 2. VLESS `xtls-rprx-vision` Codec & Async Stream
// ============================================================================
struct VisionTrafficTracker {
    packet_budget: u8,
    tls: bool,
    tls12: bool,
    direct: bool,
    server_hello: Vec<u8>,
}

impl VisionTrafficTracker {
    fn new() -> Self {
        Self {
            packet_budget: 8,
            tls: false,
            tls12: false,
            direct: false,
            server_hello: Vec::new(),
        }
    }

    fn inspect_uplink(&mut self, data: &[u8]) {
        if self.packet_budget == 0 {
            return;
        }
        self.packet_budget -= 1;
        if data.len() >= 6 && data[0] == 0x16 && data[1] == 3 && data[5] == 1 {
            self.tls = true;
        }
    }

    fn inspect_downlink(&mut self, data: &[u8]) {
        if self.packet_budget == 0 || self.direct || data.is_empty() {
            return;
        }
        self.packet_budget -= 1;
        let room = 65540usize.saturating_sub(self.server_hello.len());
        self.server_hello.extend_from_slice(&data[..data.len().min(room)]);
        let b = &self.server_hello;
        if b.len() < 6 || b[0] != 0x16 || b[1] != 3 || b[2] != 3 || b[5] != 2 {
            return;
        }
        self.tls = true;
        self.tls12 = true;
        let rec_len = u16::from_be_bytes([b[3], b[4]]) as usize;
        let rec_end = 5 + rec_len;
        if rec_end < 49 || b.len() < rec_end {
            return;
        }
        let suite_off = 44 + (b[43] as usize);
        if suite_off + 5 > rec_end {
            self.packet_budget = 0;
            return;
        }
        let suite = u16::from_be_bytes([b[suite_off], b[suite_off + 1]]);
        let ext_len = u16::from_be_bytes([b[suite_off + 3], b[suite_off + 4]]) as usize;
        let ext_start = suite_off + 5;
        let ext_end = ext_start + ext_len;
        if ext_end > rec_end {
            self.packet_budget = 0;
            return;
        }
        let mut off = ext_start;
        while off + 4 <= ext_end {
            let etype = u16::from_be_bytes([b[off], b[off + 1]]);
            let elen = u16::from_be_bytes([b[off + 2], b[off + 3]]) as usize;
            off += 4;
            if elen > ext_end - off {
                break;
            }
            if etype == 0x002b && elen == 2 && b[off] == 3 && b[off + 1] == 4 {
                self.direct = (0x1301..=0x1304).contains(&suite);
            }
            off += elen;
        }
        self.packet_budget = 0;
    }
}

fn is_complete_tls_appdata_records(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let mut off = 0usize;
    if data.len() >= 11 && data[..6] == [0x14, 0x03, 0x03, 0x00, 0x01, 0x01] && data[6] == 0x17 {
        off = 6;
    }
    let mut saw_app = false;
    while off < data.len() {
        if data.len() - off < 5 || data[off] != 0x17 || data[off + 1] != 3 || data[off + 2] != 3 {
            return false;
        }
        let rlen = u16::from_be_bytes([data[off + 3], data[off + 4]]) as usize;
        if rlen == 0 || rlen > data.len() - off - 5 {
            return false;
        }
        off += 5 + rlen;
        saw_app = true;
    }
    saw_app && off == data.len()
}

pub struct VisionCodec {
    uuid: [u8; 16],
    traffic: VisionTrafficTracker,
    can_direct: bool,
    first_write: bool,
    padding_write: bool,
    direct_write: bool,
    first_read: bool,
    padding_read: bool,
    direct_read: bool,
    rx_buf: Vec<u8>,
}

impl VisionCodec {
    pub fn new(uuid: [u8; 16], can_direct: bool) -> Self {
        Self {
            uuid,
            traffic: VisionTrafficTracker::new(),
            can_direct,
            first_write: true,
            padding_write: true,
            direct_write: false,
            first_read: true,
            padding_read: true,
            direct_read: false,
            rx_buf: Vec::new(),
        }
    }

    #[inline]
    pub fn is_direct_write(&self) -> bool {
        self.direct_write
    }

    #[inline]
    pub fn is_direct_read(&self) -> bool {
        self.direct_read
    }

    fn frame_slice(&mut self, content: &[u8], command: u8, long_padding: bool) -> Vec<u8> {
        let r: u16 = rand::thread_rng().gen();
        let mut padding = if long_padding && content.len() < 900 {
            (r as usize) % 500 + 900 - content.len()
        } else {
            (r as usize) % 256
        };
        padding = padding.min(8171usize.saturating_sub(content.len()));

        let mut out = Vec::with_capacity((if self.first_write { 16 } else { 0 }) + 5 + content.len() + padding);
        if self.first_write {
            out.extend_from_slice(&self.uuid);
            self.first_write = false;
        }
        out.push(command);
        out.extend_from_slice(&(content.len() as u16).to_be_bytes());
        out.extend_from_slice(&(padding as u16).to_be_bytes());
        out.extend_from_slice(content);
        out.resize(out.len() + padding, 0);
        out
    }

    pub fn encode(&mut self, data: &[u8]) -> Vec<u8> {
        if self.direct_write {
            return data.to_vec();
        }
        self.traffic.inspect_uplink(data);
        if !self.padding_write {
            return data.to_vec();
        }
        let tls_boundary = self.traffic.tls && is_complete_tls_appdata_records(data);
        let should_direct = self.can_direct && self.traffic.direct && tls_boundary;
        let should_end = tls_boundary || (!self.traffic.tls12 && self.traffic.packet_budget <= 1);
        let final_cmd: u8 = if should_direct {
            2
        } else if should_end {
            1
        } else {
            0
        };
        let long_pad = self.traffic.tls;

        let mut out = Vec::new();
        if data.is_empty() {
            out = self.frame_slice(&[], final_cmd, long_pad);
        } else {
            let chunks: Vec<&[u8]> = data.chunks(8171).collect();
            for (idx, ch) in chunks.iter().enumerate() {
                let cmd = if idx + 1 == chunks.len() { final_cmd } else { 0 };
                out.extend_from_slice(&self.frame_slice(ch, cmd, long_pad));
            }
        }
        if should_end {
            self.padding_write = false;
        }
        if should_direct {
            self.direct_write = true;
        }
        out
    }

    pub fn decode(&mut self, wire: &[u8]) -> io::Result<Vec<u8>> {
        if !self.padding_read {
            self.traffic.inspect_downlink(wire);
            return Ok(wire.to_vec());
        }
        self.rx_buf.extend_from_slice(wire);
        let mut cursor = 0usize;
        if self.first_read {
            if self.rx_buf.len() < 16 {
                return Ok(Vec::new());
            }
            if self.rx_buf[..16] != self.uuid {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "VLESS Vision response UUID mismatch",
                ));
            }
            cursor += 16;
            self.first_read = false;
        }

        let mut out = Vec::new();
        while self.padding_read && self.rx_buf.len() - cursor >= 5 {
            let cmd = self.rx_buf[cursor];
            if cmd > 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Vision padding command",
                ));
            }
            let len = u16::from_be_bytes([self.rx_buf[cursor + 1], self.rx_buf[cursor + 2]]) as usize;
            let pad = u16::from_be_bytes([self.rx_buf[cursor + 3], self.rx_buf[cursor + 4]]) as usize;
            let total = 5 + len + pad;
            if self.rx_buf.len() - cursor < total {
                break;
            }
            let content = &self.rx_buf[cursor + 5..cursor + 5 + len];
            if !content.is_empty() {
                self.traffic.inspect_downlink(content);
                out.extend_from_slice(content);
            }
            cursor += total;
            if cmd != 0 {
                self.padding_read = false;
                if cmd == 2 {
                    self.direct_read = true;
                }
                if cursor < self.rx_buf.len() {
                    let tail = &self.rx_buf[cursor..];
                    self.traffic.inspect_downlink(tail);
                    out.extend_from_slice(tail);
                    cursor = self.rx_buf.len();
                }
            }
        }
        self.rx_buf.drain(..cursor);
        Ok(out)
    }
}

pub struct VisionStream {
    inner: BoxedByteStream,
    codec: VisionCodec,
    splice_ctrl: Option<Arc<VisionSpliceControl>>,
    pending_tx_splice: bool,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    rx_plain: Vec<u8>,
    rx_pos: usize,
}

impl VisionStream {
    pub fn new(inner: BoxedByteStream, uuid: [u8; 16]) -> Self {
        // Without a raw splice handle (`RealityTls13Stream`), disable `cmd=2` direct splice and use `cmd=1` (`PaddingEnd`).
        Self {
            inner,
            codec: VisionCodec::new(uuid, false),
            splice_ctrl: None,
            pending_tx_splice: false,
            tx_buf: Vec::new(),
            tx_pos: 0,
            rx_plain: Vec::new(),
            rx_pos: 0,
        }
    }

    pub fn new_with_splice(
        inner: BoxedByteStream,
        uuid: [u8; 16],
        splice_ctrl: Option<Arc<VisionSpliceControl>>,
    ) -> Self {
        let can_direct = splice_ctrl.is_some();
        Self {
            inner,
            codec: VisionCodec::new(uuid, can_direct),
            splice_ctrl,
            pending_tx_splice: false,
            tx_buf: Vec::new(),
            tx_pos: 0,
            rx_plain: Vec::new(),
            rx_pos: 0,
        }
    }
}

impl AsyncRead for VisionStream {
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
            let mut tmp = [0u8; 16384];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    let was_direct = self.codec.is_direct_read();
                    let decoded = self.codec.decode(filled)?;
                    if !was_direct && self.codec.is_direct_read() {
                        if let Some(ctrl) = &self.splice_ctrl {
                            ctrl.activate_rx_splice();
                        }
                    }
                    if !decoded.is_empty() {
                        self.rx_plain.extend_from_slice(&decoded);
                    }
                }
                other => return other,
            }
        }
    }
}

impl AsyncWrite for VisionStream {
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
        if self.pending_tx_splice {
            self.pending_tx_splice = false;
            if let Some(ctrl) = &self.splice_ctrl {
                ctrl.activate_tx_splice();
            }
        }
        self.tx_buf.clear();
        self.tx_pos = 0;

        if self.codec.is_direct_write()
            && self
                .splice_ctrl
                .as_ref()
                .map(|c| c.is_tx_spliced())
                .unwrap_or(false)
        {
            return Pin::new(&mut self.inner).poll_write(cx, src);
        }

        let was_direct = self.codec.is_direct_write();
        self.tx_buf = self.codec.encode(src);
        self.tx_pos = 0;
        let switched_direct = !was_direct && self.codec.is_direct_write();
        if switched_direct {
            self.pending_tx_splice = true;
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
            if self.pending_tx_splice {
                self.pending_tx_splice = false;
                if let Some(ctrl) = &self.splice_ctrl {
                    ctrl.activate_tx_splice();
                }
            }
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
        if self.pending_tx_splice {
            self.pending_tx_splice = false;
            if let Some(ctrl) = &self.splice_ctrl {
                ctrl.activate_tx_splice();
            }
        }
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
    fn test_vision_codec_roundtrip_and_reality_auth() {
        let uid = *uuid::Uuid::new_v4().as_bytes();
        let mut enc = VisionCodec::new(uid, true);
        let mut dec = VisionCodec::new(uid, true);
        let frame = enc.encode(b"GET /vision HTTP/1.1\r\n\r\n");
        assert!(frame.len() > 40);
        let plain = dec.decode(&frame).unwrap();
        assert_eq!(plain, b"GET /vision HTTP/1.1\r\n\r\n");

        let srv_sec = X25519Secret::from([7u8; 32]);
        let srv_pub = X25519Public::from(&srv_sec);
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(srv_pub.as_bytes());
        let art = build_reality_client_auth(&b64, "01020304", &[9u8; 32]).unwrap();
        assert_eq!(art.encrypted_session_id.len(), 32);
    }
}
