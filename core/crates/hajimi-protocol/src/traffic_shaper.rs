//! Server-Agnostic Side-Channel Traffic Morphing & Record Re-Framing Layer (`v1.0.3`).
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

static GLOBAL_MORPH_MODE: AtomicU8 = AtomicU8::new(TrafficMorphMode::Off as u8);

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
        let mut x = self.prng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.prng_state = x;
        ((x.wrapping_mul(0x2545_F491_4F6C_DD1D)) >> 32) as u32
    }

    #[inline]
    fn sample_target_slice(&mut self, remaining: usize) -> usize {
        let r = self.next_u32();
        let target = if self.writes_seen < 4 {
            // Bimodal initial handshake burst: small frame (96..340B) vs medium web header (420..920B)
            if (r & 1) == 0 {
                96 + ((r >> 1) as usize % 245)
            } else {
                420 + ((r >> 1) as usize % 501)
            }
        } else if (r & 3) == 0 {
            280 + ((r >> 2) as usize % 480)
        } else {
            1180 + ((r >> 2) as usize % 2680)
        };
        target.min(remaining).max(1)
    }

    fn flush_pending_tail(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tail_pos < self.pending_tail.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending_tail[self.tail_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "morphing stream write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.tail_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.pending_tail.clear();
        self.tail_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for MorphingStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for MorphingStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        match self.flush_pending_tail(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let active = match self.mode {
            TrafficMorphMode::Off => false,
            TrafficMorphMode::Balanced => self.writes_seen < 12,
            TrafficMorphMode::Stealth => true,
        };
        self.writes_seen = self.writes_seen.saturating_add(1);

        if !active || src.len() <= 80 {
            return Pin::new(&mut self.inner).poll_write(cx, src);
        }

        let cap = src.len().min(8192);
        let mut cursor = 0usize;
        while cursor < cap {
            let chunk = self.sample_target_slice(cap - cursor);
            match Pin::new(&mut self.inner).poll_write(cx, &src[cursor..cursor + chunk]) {
                Poll::Ready(Ok(0)) => {
                    if cursor > 0 {
                        return Poll::Ready(Ok(cursor));
                    }
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(w)) => {
                    cursor += w;
                    if w < chunk {
                        break;
                    }
                }
                Poll::Ready(Err(e)) => {
                    if cursor > 0 {
                        return Poll::Ready(Ok(cursor));
                    }
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {
                    if cursor > 0 {
                        return Poll::Ready(Ok(cursor));
                    }
                    return Poll::Pending;
                }
            }
        }
        Poll::Ready(Ok(cursor))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_pending_tail(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_pending_tail(cx) {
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
    async fn test_morphing_stream_preserves_exact_byte_integrity() {
        let (client_raw, mut server_raw) = tokio::io::duplex(65536);
        let mut morphed = wrap_stream_with_morphing(Box::new(client_raw), TrafficMorphMode::Stealth);

        let payload: Vec<u8> = (0..12_345).map(|i| ((i * 73 + 19) & 0xff) as u8).collect();
        let expected = payload.clone();

        let writer = tokio::spawn(async move {
            for part in payload.chunks(1900) {
                morphed.write_all(part).await.unwrap();
            }
            morphed.flush().await.unwrap();
            morphed.shutdown().await.unwrap();
        });

        let mut received = Vec::new();
        server_raw.read_to_end(&mut received).await.unwrap();
        writer.await.unwrap();
        assert_eq!(received, expected);
    }
}
