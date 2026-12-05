//! Server-Agnostic Side-Channel Traffic Morphing & Record Re-Framing Layer (`v0.9.4`).
//! Inspired by `XTLS/Xray-core` Issue #7536 (Dec 2026, *"打破 1:1 映射的全周期重分帧与侧信道对抗"*):
//! Reshapes outer TLS / AEAD ciphertext record length sequences by splitting telltale inner
//! handshake & interactive bursts along seeded bimodal Web-HTTPS record sizes, while keeping
//! the decrypted plaintext byte stream 100% bit-identical and compatible with any upstream server.

use crate::carriers::BoxedByteStream;
use rand::Rng;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TrafficMorphMode {
    /// Zero overhead: direct pass-through (`1:1` record mapping)
    Off = 0,
    /// Reshapes early handshake bursts (first 12 writes) to mask TLS-in-TLS / SSH ClientHello lengths
    Balanced = 1,
    /// Full-session bimodal record slicing across the entire stream lifetime
    Stealth = 2,
}

static GLOBAL_MORPH_MODE: AtomicU8 = AtomicU8::new(TrafficMorphMode::Balanced as u8);

impl TrafficMorphMode {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Off,
            2 => Self::Stealth,
            _ => Self::Balanced,
        }
    }

    pub fn from_str_opt(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "0" | "false" => Self::Off,
            "stealth" | "full" | "strict" | "2" => Self::Stealth,
            _ => Self::Balanced,
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Off => "直通零开销 (Off)",
            Self::Balanced => "握手重分帧 (Balanced)",
            Self::Stealth => "全周期隐匿整形 (Stealth)",
        }
    }
}

pub fn global_traffic_morph_mode() -> TrafficMorphMode {
    TrafficMorphMode::from_u8(GLOBAL_MORPH_MODE.load(Ordering::Relaxed))
}

pub fn set_global_traffic_morph_mode(mode: TrafficMorphMode) {
    GLOBAL_MORPH_MODE.store(mode as u8, Ordering::Relaxed);
}

/// Wraps an encrypted transport carrier (`TLS 1.3`, `REALITY`, `AnyTLS`, `SS-2022`, `VMess-AEAD`)
/// so inner application write boundaries are sliced into pseudo-random browser-like record chunks
/// before hitting the outer record sealer.
pub fn wrap_stream_with_morphing(inner: BoxedByteStream, mode: TrafficMorphMode) -> BoxedByteStream {
    if mode == TrafficMorphMode::Off {
        return inner;
    }
    let mut seed_bytes = [0u8; 8];
    rand::thread_rng().fill(&mut seed_bytes);
    let seed = u64::from_le_bytes(seed_bytes) | 1;
    Box::new(MorphingStream {
        inner,
        mode,
        prng_state: seed,
        writes_seen: 0,
        pending_tail: Vec::new(),
        tail_pos: 0,
    })
}

pub struct MorphingStream {
    inner: BoxedByteStream,
    mode: TrafficMorphMode,
    prng_state: u64,
    writes_seen: u32,
    pending_tail: Vec<u8>,
    tail_pos: usize,
}

impl MorphingStream {
    #[inline]
    fn next_u32(&mut self) -> u32 {
        // xorshift64* fast deterministic stream shaper PRNG
        let mut x = self.prng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.prng_state = x;
        ((x.wrapping_mul(0x2545_F491_4F6C_DD1D)) >> 32) as u32
    }

    /// Samples a realistic browser HTTPS record split point (`220..580B` for small/medium records,
    /// `680..1260B` for larger bursts) to break 1:1 inner TLS ClientHello / SSH length signatures.
    fn pick_slice_len(&mut self, total_len: usize) -> usize {
        let budget_active = match self.mode {
            TrafficMorphMode::Off => false,
            TrafficMorphMode::Balanced => self.writes_seen < 12,
            TrafficMorphMode::Stealth => true,
        };
        if !budget_active || total_len < 160 {
            return total_len;
        }
        let r = self.next_u32() as usize;
        let target = if total_len <= 700 {
            140 + (r % (total_len - 96).max(1))
        } else if (r & 3) == 0 {
            260 + (r % 340)
        } else {
            640 + (r % 620)
        };
        target.clamp(96, total_len)
    }

    fn drain_pending_tail(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tail_pos < self.pending_tail.len() {
            let chunk = &self.pending_tail[self.tail_pos..];
            match Pin::new(&mut self.inner).poll_write(cx, chunk) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => {
                    self.tail_pos += n;
                    let _ = Pin::new(&mut self.inner).poll_flush(cx);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if !self.pending_tail.is_empty() {
            self.pending_tail.clear();
            self.tail_pos = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for MorphingStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for MorphingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.drain_pending_tail(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let first_slice = self.pick_slice_len(src.len());
        self.writes_seen = self.writes_seen.saturating_add(1);

        match Pin::new(&mut self.inner).poll_write(cx, &src[..first_slice]) {
            Poll::Ready(Ok(0)) => Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
            Poll::Ready(Ok(n)) => {
                if n == first_slice && first_slice < src.len() {
                    // Flush record #1 boundary, then stage or write record #2 so outer TLS/AEAD emits distinct record sizes!
                    let _ = Pin::new(&mut self.inner).poll_flush(cx);
                    let rem = &src[first_slice..];
                    self.pending_tail.extend_from_slice(rem);
                    self.tail_pos = 0;
                    let _ = self.drain_pending_tail(cx);
                    Poll::Ready(Ok(src.len()))
                } else {
                    Poll::Ready(Ok(n))
                }
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.drain_pending_tail(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.drain_pending_tail(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn test_morphing_stream_preserves_exact_bytes_across_modes() {
        for mode in [TrafficMorphMode::Balanced, TrafficMorphMode::Stealth] {
            let (c_io, mut s_io) = tokio::io::duplex(16384);
            let mut morphed = wrap_stream_with_morphing(Box::new(c_io), mode);
            let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
            let expected = payload.clone();

            let reader = tokio::spawn(async move {
                let mut rx = Vec::new();
                s_io.read_to_end(&mut rx).await.unwrap();
                rx
            });

            morphed.write_all(&payload).await.unwrap();
            morphed.flush().await.unwrap();
            morphed.shutdown().await.unwrap();
            drop(morphed);

            let got = reader.await.unwrap();
            assert_eq!(got, expected);
        }
    }
}
