//! Pure-Rust VLESS `xtls-rprx-vision` Padding/Splice Codec & `REALITY` TLS 1.3 Auth Derivation.
//! Reference: `XTLS/Xray-core/proxy/proxy.go` & `MetaCubeX/mihomo/transport/vless/vision`.
//! Implements both `CommandPaddingEnd (1)` and zero-copy `CommandPaddingDirect (2)` raw TCP splice
//! synchronized with `RealityTls13Stream` via `VisionSpliceControl`, including segmented TUN TCP
//! (`MSS = 1360`) inner TLS 1.3 `ApplicationData` boundary handling (`ReshapeBuffer`).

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
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroize;

const TLS13_SUPPORTED_VERSIONS_EXT: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
const TLS_APP_DATA_START: [u8; 3] = [0x17, 0x03, 0x03];
const XRAY_VISION_BUFFER_LIMIT: usize = 8192 - 21;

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
    cipher: u16,
    remaining_server_hello: usize,
    server_hello: Vec<u8>,
}

impl VisionTrafficTracker {
    fn new() -> Self {
        Self {
            packet_budget: 8,
            tls: false,
            tls12: false,
            direct: false,
            cipher: 0,
            remaining_server_hello: 0,
            server_hello: Vec::new(),
        }
    }

    /// Matches `mihomo/transport/vless/vision/filter.go:FilterTLS` on uplink chunks.
    fn inspect_uplink(&mut self, data: &[u8]) {
        if self.packet_budget == 0 || data.is_empty() {
            return;
        }
        self.packet_budget -= 1;
        if let Some(idx) = data.windows(2).position(|w| w == [0x16, 0x03]) {
            if data.len() > idx + 5 && data[idx + 5] == 0x01 {
                self.tls = true;
            }
        }
    }

    /// Matches `mihomo/transport/vless/vision/filter.go:FilterTLS` on downlink chunks,
    /// handling fragmented `ServerHello` records cleanly.
    fn inspect_downlink(&mut self, data: &[u8]) {
        if self.packet_budget == 0 || self.direct || data.is_empty() {
            return;
        }
        self.packet_budget -= 1;

        if self.server_hello.is_empty() {
            if data.len() >= 6 && data[0] == 0x16 && data[1] == 0x03 && (data[2] == 0x03 || data[2] == 0x01) && data[5] == 0x02 {
                self.tls = true;
                self.tls12 = true;
                let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
                self.remaining_server_hello = 5 + rec_len;
                let take = data.len().min(self.remaining_server_hello);
                self.server_hello.extend_from_slice(&data[..take]);
            } else {
                return;
            }
        } else if self.server_hello.len() < self.remaining_server_hello {
            let need = self.remaining_server_hello - self.server_hello.len();
            let take = data.len().min(need);
            self.server_hello.extend_from_slice(&data[..take]);
        }

        let b = &self.server_hello;
        if self.cipher == 0 && b.len() >= 47 {
            let sid_len = b[43] as usize;
            let cipher_off = 44 + sid_len;
            if cipher_off + 2 <= b.len() {
                self.cipher = u16::from_be_bytes([b[cipher_off], b[cipher_off + 1]]);
            }
        }

        if b.windows(TLS13_SUPPORTED_VERSIONS_EXT.len())
            .any(|w| w == TLS13_SUPPORTED_VERSIONS_EXT)
        {
            if (0x1301..=0x1304).contains(&self.cipher) {
                self.direct = true;
            }
            self.packet_budget = 0;
        } else if b.len() >= self.remaining_server_hello && self.remaining_server_hello > 0 {
            self.packet_budget = 0;
        }
    }
}

/// Checks whether a client write starts with inner TLS `ApplicationData` (`17 03 03 ...`)
/// or TLS 1.3 `ChangeCipherSpec` (`14 03 03 00 01 01`) immediately followed by `17 03 03 ...`.
/// Does NOT require the entire TLS record to fit inside a single TCP segment so TUN `MSS = 1360`
/// segmented writes still trigger `CommandPaddingDirect (2)` / `CommandPaddingEnd (1)` reliably!
fn starts_with_tls_appdata(data: &[u8]) -> bool {
    if data.len() > 6 && data[..3] == TLS_APP_DATA_START {
        return true;
    }
    if data.len() > 12 && data[..6] == [0x14, 0x03, 0x03, 0x00, 0x01, 0x01] && data[6..9] == TLS_APP_DATA_START {
        return true;
    }
    false
}

/// Splits oversized writes (`>= 8171B`) preferentially at `17 03 03` TLS record headers
/// (`mihomo/transport/vless/vision/padding.go:ReshapeBuffer`).
fn reshape_vision_slices(mut rem: &[u8]) -> Vec<&[u8]> {
    if rem.len() <= XRAY_VISION_BUFFER_LIMIT {
        return vec![rem];
    }
    let mut out = Vec::new();
    while rem.len() > XRAY_VISION_BUFFER_LIMIT {
        let search_end = XRAY_VISION_BUFFER_LIMIT;
        let mut cut_at = 4096usize;
        if search_end > 24 {
            for pos in (21..=search_end - 3).rev() {
                if rem[pos..pos + 3] == TLS_APP_DATA_START {
                    cut_at = pos;
                    break;
                }
            }
        }
        out.push(&rem[..cut_at]);
        rem = &rem[cut_at..];
    }
    if !rem.is_empty() {
        out.push(rem);
    }
    out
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
        let mut padding = if content.len() < 900 {
            if long_padding {
                (r as usize) % 500 + 900 - content.len()
            } else {
                (r as usize) % 256
            }
        } else {
            0
        };
        padding = padding.min(XRAY_VISION_BUFFER_LIMIT.saturating_sub(content.len()));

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

    /// Encodes `data` into `(outer_tls_framed_bytes, raw_spliced_tail_bytes)`.
    /// When `commandPaddingDirect (2)` fires on slice `i`, any subsequent slices `i+1..` MUST be
    /// sent directly on raw TCP after flushing `outer_tls_framed_bytes`!
    pub fn encode_split(&mut self, data: &[u8]) -> (Vec<u8>, Vec<u8>) {
        if self.direct_write {
            return (Vec::new(), data.to_vec());
        }
        if !self.padding_write {
            return (data.to_vec(), Vec::new());
        }
        if data.is_empty() {
            return (self.frame_slice(&[], 0, true), Vec::new());
        }

        self.traffic.inspect_uplink(data);
        let slices = reshape_vision_slices(data);
        let mut framed_out = Vec::new();
        let mut raw_direct_tail = Vec::new();

        for ch in slices {
            if self.direct_write {
                raw_direct_tail.extend_from_slice(ch);
                continue;
            }
            if !self.padding_write {
                framed_out.extend_from_slice(ch);
                continue;
            }
            let mut cmd: u8 = 0;
            if self.traffic.tls && starts_with_tls_appdata(ch) {
                if self.can_direct && self.traffic.direct {
                    cmd = 2;
                    self.direct_write = true;
                } else {
                    cmd = 1;
                }
                self.padding_write = false;
            } else if !self.traffic.tls12 && self.traffic.packet_budget <= 1 {
                cmd = 1;
                self.padding_write = false;
            }
            framed_out.extend_from_slice(&self.frame_slice(ch, cmd, self.traffic.tls));
        }

        (framed_out, raw_direct_tail)
    }

    pub fn encode(&mut self, data: &[u8]) -> Vec<u8> {
        let (mut a, b) = self.encode_split(data);
        if !b.is_empty() {
            a.extend_from_slice(&b);
        }
        a
    }

    pub fn decode(&mut self, wire: &[u8]) -> io::Result<Vec<u8>> {
        if !self.padding_read {
            self.traffic.inspect_downlink(wire);
            return Ok(wire.to_vec());
        }
        if self.rx_buf.len().saturating_add(wire.len()) > 262_144 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "VLESS Vision pre-splice buffer overflow",
            ));
        }
        self.rx_buf.extend_from_slice(wire);
        let mut cursor = 0usize;
        if self.first_read {
            if self.rx_buf.len() < 16 {
                return Ok(Vec::new());
            }
            if self.rx_buf[..16].ct_eq(&self.uuid).unwrap_u8() != 1 {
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
    tx_raw_after_splice: Vec<u8>,
    tx_raw_pos: usize,
    rx_plain: Vec<u8>,
    rx_pos: usize,
}

impl VisionStream {
    pub fn new(inner: BoxedByteStream, uuid: [u8; 16]) -> Self {
        Self {
            inner,
            codec: VisionCodec::new(uuid, false),
            splice_ctrl: None,
            pending_tx_splice: false,
            tx_buf: Vec::new(),
            tx_pos: 0,
            tx_raw_after_splice: Vec::new(),
            tx_raw_pos: 0,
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
            tx_raw_after_splice: Vec::new(),
            tx_raw_pos: 0,
            rx_plain: Vec::new(),
            rx_pos: 0,
        }
    }

    fn flush_pending_buffers(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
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
            match Pin::new(&mut self.inner).poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    self.pending_tx_splice = false;
                    if let Some(ctrl) = &self.splice_ctrl {
                        ctrl.activate_tx_splice();
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        while self.tx_raw_pos < self.tx_raw_after_splice.len() {
            let s = &mut *self;
            match Pin::new(&mut s.inner).poll_write(cx, &s.tx_raw_after_splice[s.tx_raw_pos..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => s.tx_raw_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_raw_after_splice.clear();
        self.tx_raw_pos = 0;
        Poll::Ready(Ok(()))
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
        match self.flush_pending_buffers(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }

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
        let (framed, raw_tail) = self.codec.encode_split(src);
        self.tx_buf = framed;
        self.tx_pos = 0;
        self.tx_raw_after_splice = raw_tail;
        self.tx_raw_pos = 0;
        if !was_direct && self.codec.is_direct_write() {
            self.pending_tx_splice = true;
        }

        let _ = self.flush_pending_buffers(cx);
        Poll::Ready(Ok(src.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_pending_buffers(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_pending_buffers(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vision_codec_roundtrip_and_segmented_tls13_splice() {
        let uid = *uuid::Uuid::new_v4().as_bytes();
        let mut enc = VisionCodec::new(uid, true);
        let mut dec = VisionCodec::new(uid, true);
        let frame = enc.encode(b"GET /vision HTTP/1.1\r\n\r\n");
        assert!(frame.len() > 40);
        let plain = dec.decode(&frame).unwrap();
        assert_eq!(plain, b"GET /vision HTTP/1.1\r\n\r\n");

        // Verify TUN MSS=1360 segmented TLS 1.3 handshake + application data triggers cmd=2 direct splice!
        let mut tls_enc = VisionCodec::new(uid, true);
        let mut ch_seg1 = vec![0x16, 0x03, 0x01, 0x07, 0x00, 0x01];
        ch_seg1.resize(1360, 0xaa);
        let _ = tls_enc.encode_split(&ch_seg1);
        assert!(!tls_enc.is_direct_write());

        // Simulate TLS 1.3 ServerHello with TLS_AES_128_GCM_SHA256 (0x1301) and supported_versions=0x0304
        let mut sh = vec![0x16, 0x03, 0x03, 0x00, 56, 0x02, 0x00, 0x00, 52, 0x03, 0x03];
        sh.extend_from_slice(&[0x11u8; 32]); // random
        sh.push(0); // sid len = 0 -> offset 43
        sh.extend_from_slice(&[0x13, 0x01, 0x00]); // cipher 0x1301 + comp 0
        sh.extend_from_slice(&[0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        tls_enc.traffic.inspect_downlink(&sh);
        assert!(tls_enc.traffic.direct);

        // Segmented CCS + partial 2400B AppData (truncated at 1360B by TUN MSS) MUST still trigger cmd=2!
        let mut app_seg1 = vec![0x14, 0x03, 0x03, 0x00, 0x01, 0x01, 0x17, 0x03, 0x03, 0x09, 0x60];
        app_seg1.resize(1360, 0xbb);
        let (framed_part, raw_part) = tls_enc.encode_split(&app_seg1);
        assert!(tls_enc.is_direct_write());
        assert_eq!(framed_part[0], 2);
        assert!(raw_part.is_empty());

        let srv_sec = X25519Secret::from([7u8; 32]);
        let srv_pub = X25519Public::from(&srv_sec);
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(srv_pub.as_bytes());
        let art = build_reality_client_auth(&b64, "01020304", &[9u8; 32]).unwrap();
        assert_eq!(art.encrypted_session_id.len(), 32);
    }
}
