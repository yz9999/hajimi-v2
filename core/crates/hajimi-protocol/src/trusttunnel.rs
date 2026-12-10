//! Pure-Rust TrustTunnel v1.0 (HTTP/2 + HTTP/1.1 + HTTP/3 QUIC) & RFC 9298 MASQUE Outbound Protocol.
//! Reference:
//! - `https://github.com/TrustTunnel/TrustTunnel` (`PROTOCOL.md`, `tls_demultiplexer.rs`, `http1_codec.rs`, `http2_codec.rs`)
//! - `MetaCubeX/mihomo/transport/trusttunnel` & `listener/trusttunnel`
//! Implements:
//! - §3.1 & §5.1 Multiplexed Pooled HTTP/2 `CONNECT` tunnel (`initial_window_size = 131_072`, `max_frame_size = 1_048_576`)
//! - ALPN-aware HTTP/1.1 `CONNECT` hijacked stream fallback when server negotiates `http/1.1` or omits ALPN
//!   (fixes `h2` `FRAME_SIZE_ERROR: frame with invalid size` against `mihomo` & HTTP/1.1 TrustTunnel endpoints!)
//! - §3.2 & §3.3 HTTP/3 (`h3` over `quinn` QUIC) with standard RFC 9204 QPACK + RFC 7541 Huffman header decoding
//! - §6.2–6.4 Native `_udp2` Multiplexed UDP Stream (`CONNECT _udp2`, 16B zero-padded IPv4 / raw IPv6 wire frames)
//! - RFC 9298 `/.well-known/masque/udp/{host}/{port}/` & RFC 9297 `DATAGRAM` Capsule (`0x00`)

use crate::carriers::{build_tls_connector, dial_protected_tcp, parse_tls_server_name, BoxedByteStream, H2DataStream};
use crate::connector::ProxyTargetAddr;
use base64::Engine;
use bytes::Bytes;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex as AsyncMutex;

/// High-BDP HTTP/2 initial stream window (`16 MiB`, paired with `64 MiB` connection window across 4 striped TCP+TLS sessions).
pub const TRUSTTUNNEL_H2_INITIAL_WINDOW: u32 = 16 * 1024 * 1024;
const TRUSTTUNNEL_H2_CONN_WINDOW: u32 = 64 * 1024 * 1024;
const TRUSTTUNNEL_H2_SEND_BUF: usize = 16 * 1024 * 1024;
const TRUSTTUNNEL_H2_MAX_STRIPES: usize = 4;
const TRUSTTUNNEL_H2_STREAMS_PER_STRIPE: usize = 4;
const TRUSTTUNNEL_H1_IDLE_MAX_PER_KEY: usize = 3;
const TRUSTTUNNEL_H1_IDLE_TTL: std::time::Duration = std::time::Duration::from_secs(18);

type PoolKey = (SocketAddr, String, bool, u32);

#[derive(Clone)]
struct TtH2Shard {
    id: u64,
    client: h2::client::SendRequest<Bytes>,
    active: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

struct TtIdleTlsConn {
    stream: BoxedByteStream,
    created: std::time::Instant,
}

struct TtActiveGuardStream {
    inner: BoxedByteStream,
    active: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl TtActiveGuardStream {
    fn wrap(inner: BoxedByteStream, active: std::sync::Arc<std::sync::atomic::AtomicUsize>) -> BoxedByteStream {
        active.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Box::new(Self { inner, active })
    }
}

impl Drop for TtActiveGuardStream {
    fn drop(&mut self) {
        self.active.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

impl AsyncRead for TtActiveGuardStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TtActiveGuardStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, src)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

static TRUSTTUNNEL_H2_SHARD_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
static TRUSTTUNNEL_H2_POOL: OnceLock<parking_lot::Mutex<HashMap<PoolKey, Vec<TtH2Shard>>>> = OnceLock::new();
static TRUSTTUNNEL_H2_DIAL_LOCKS: OnceLock<parking_lot::Mutex<HashMap<PoolKey, std::sync::Arc<AsyncMutex<()>>>>> =
    OnceLock::new();
static TRUSTTUNNEL_H1_ENDPOINTS: OnceLock<parking_lot::Mutex<HashMap<PoolKey, std::time::Instant>>> = OnceLock::new();
static TRUSTTUNNEL_H1_IDLE_POOL: OnceLock<parking_lot::Mutex<HashMap<PoolKey, Vec<TtIdleTlsConn>>>> = OnceLock::new();
static TRUSTTUNNEL_H3_POOL: OnceLock<AsyncMutex<HashMap<PoolKey, (quinn::Endpoint, quinn::Connection)>>> =
    OnceLock::new();
static TRUSTTUNNEL_H3_DIAL_LOCKS: OnceLock<std::sync::Mutex<HashMap<PoolKey, std::sync::Arc<AsyncMutex<()>>>>> =
    OnceLock::new();
static TRUSTTUNNEL_UDP2_UNSUPPORTED: OnceLock<std::sync::Mutex<HashMap<(SocketAddr, bool), std::time::Instant>>> =
    OnceLock::new();

fn is_trusttunnel_h1_endpoint(key: &PoolKey) -> bool {
    let Some(cache) = TRUSTTUNNEL_H1_ENDPOINTS.get() else {
        return false;
    };
    let mut g = cache.lock();
    if let Some(&ts) = g.get(key) {
        if ts.elapsed() < std::time::Duration::from_secs(600) {
            return true;
        }
        g.remove(key);
    }
    false
}

fn mark_trusttunnel_h1_endpoint(key: &PoolKey) {
    let mut g = TRUSTTUNNEL_H1_ENDPOINTS
        .get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
        .lock();
    if g.len() >= 256 {
        g.retain(|_, ts| ts.elapsed() < std::time::Duration::from_secs(600));
        if g.len() >= 256 {
            g.clear();
        }
    }
    g.insert(key.clone(), std::time::Instant::now());
}

fn pop_idle_tt_h1_tls(key: &PoolKey) -> Option<BoxedByteStream> {
    let pool = TRUSTTUNNEL_H1_IDLE_POOL.get()?;
    let mut g = pool.lock();
    let list = g.get_mut(key)?;
    while let Some(item) = list.pop() {
        if item.created.elapsed() < TRUSTTUNNEL_H1_IDLE_TTL {
            return Some(item.stream);
        }
    }
    None
}

fn push_idle_tt_h1_tls(key: PoolKey, stream: BoxedByteStream) {
    let mut g = TRUSTTUNNEL_H1_IDLE_POOL
        .get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
        .lock();
    if g.len() >= 128 && !g.contains_key(&key) {
        g.clear();
    }
    let list = g.entry(key).or_default();
    list.retain(|c| c.created.elapsed() < TRUSTTUNNEL_H1_IDLE_TTL);
    if list.len() < TRUSTTUNNEL_H1_IDLE_MAX_PER_KEY {
        list.push(TtIdleTlsConn {
            stream,
            created: std::time::Instant::now(),
        });
    }
}

async fn dial_tt_h1_tls_raw(
    server_sa: SocketAddr,
    sni_host: &str,
    skip_verify: bool,
    fwmark: Option<u32>,
) -> io::Result<BoxedByteStream> {
    let tcp = dial_protected_tcp(server_sa, fwmark).await?;
    let tls = build_tls_connector(skip_verify, vec![b"http/1.1".to_vec()]);
    let sni = parse_tls_server_name(sni_host)?;
    let tls_s = tls.connect(sni, tcp).await?;
    Ok(Box::new(tls_s))
}

fn spawn_replenish_tt_h1_idle(key: PoolKey, fwmark: Option<u32>) {
    let fresh_count = TRUSTTUNNEL_H1_IDLE_POOL
        .get()
        .map(|p| {
            let mut g = p.lock();
            if let Some(list) = g.get_mut(&key) {
                list.retain(|c| c.created.elapsed() < TRUSTTUNNEL_H1_IDLE_TTL);
                list.len()
            } else {
                0
            }
        })
        .unwrap_or(0);
    if fresh_count >= 2 {
        return;
    }
    tokio::spawn(async move {
        let (server_sa, ref sni_host, skip_verify, _) = key;
        if let Ok(Ok(tls_s)) = tokio::time::timeout(
            std::time::Duration::from_millis(2400),
            dial_tt_h1_tls_raw(server_sa, sni_host, skip_verify, fwmark),
        )
        .await
        {
            push_idle_tt_h1_tls(key, tls_s);
        }
    });
}

pub fn is_trusttunnel_udp2_unsupported(server_sa: SocketAddr, skip_verify: bool) -> bool {
    let Some(cache) = TRUSTTUNNEL_UDP2_UNSUPPORTED.get() else {
        return false;
    };
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(&ts) = guard.get(&(server_sa, skip_verify)) {
        if ts.elapsed() < std::time::Duration::from_secs(600) {
            return true;
        }
        guard.remove(&(server_sa, skip_verify));
    }
    false
}

pub fn mark_trusttunnel_udp2_unsupported(server_sa: SocketAddr, skip_verify: bool) {
    let cache = TRUSTTUNNEL_UDP2_UNSUPPORTED.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= 256 {
        guard.retain(|_, ts| ts.elapsed() < std::time::Duration::from_secs(600));
        if guard.len() >= 256 {
            guard.clear();
        }
    }
    guard.insert((server_sa, skip_verify), std::time::Instant::now());
}

pub async fn shutdown_trusttunnel_pools() {
    if let Some(pool) = TRUSTTUNNEL_H2_POOL.get() {
        pool.lock().clear();
    }
    if let Some(h1_eps) = TRUSTTUNNEL_H1_ENDPOINTS.get() {
        h1_eps.lock().clear();
    }
    if let Some(h1_idle) = TRUSTTUNNEL_H1_IDLE_POOL.get() {
        h1_idle.lock().clear();
    }
    if let Some(pool) = TRUSTTUNNEL_H3_POOL.get() {
        let mut g = pool.lock().await;
        for (_, (ep, conn)) in g.drain() {
            conn.close(0u32.into(), b"shutdown");
            ep.close(0u32.into(), b"shutdown");
        }
    }
    if let Some(learned) = TRUSTTUNNEL_LEARNED_PATHS.get() {
        learned.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
    if let Some(udp_neg) = TRUSTTUNNEL_UDP2_UNSUPPORTED.get() {
        udp_neg.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

pub fn trusttunnel_user_agent(suffix: &str) -> String {
    let os_tag = if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    };
    format!("{os_tag} {suffix}")
}

/// Encodes an `IpAddr` into TrustTunnel §11.2 16-byte format (IPv4 has 12 leading zero bytes).
pub fn encode_trusttunnel_ip16(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => {
            let mut out = [0u8; 16];
            out[12..16].copy_from_slice(&v4.octets());
            out
        }
        IpAddr::V6(v6) => v6.octets(),
    }
}

/// Decodes a TrustTunnel §11.2 16-byte IP address (`00..00 <4B>` -> IPv4 unless `::1`).
pub fn decode_trusttunnel_ip16(b: &[u8; 16]) -> IpAddr {
    if b[..12] == [0u8; 12] && b[12..16] != [0, 0, 0, 1] {
        IpAddr::V4(Ipv4Addr::new(b[12], b[13], b[14], b[15]))
    } else {
        IpAddr::V6(Ipv6Addr::from(*b))
    }
}

/// Encodes an outgoing TrustTunnel §6.3 `_udp2` packet (`Client -> Endpoint`):
/// `[Length(4B BE) | SrcIP(16B) | SrcPort(2B BE) | DstIP(16B) | DstPort(2B BE) | AppLen(1B) | AppName | Payload]`.
pub fn encode_trusttunnel_udp2_c2s(
    src_sa: SocketAddr,
    dst_sa: SocketAddr,
    app_name: &str,
    payload: &[u8],
) -> Vec<u8> {
    let app_b = app_name.as_bytes();
    let app_len = app_b.len().min(255);
    let body_len = 16 + 2 + 16 + 2 + 1 + app_len + payload.len();
    let mut out = Vec::with_capacity(4 + body_len);
    out.extend_from_slice(&(body_len as u32).to_be_bytes());
    out.extend_from_slice(&encode_trusttunnel_ip16(src_sa.ip()));
    out.extend_from_slice(&src_sa.port().to_be_bytes());
    out.extend_from_slice(&encode_trusttunnel_ip16(dst_sa.ip()));
    out.extend_from_slice(&dst_sa.port().to_be_bytes());
    out.push(app_len as u8);
    out.extend_from_slice(&app_b[..app_len]);
    out.extend_from_slice(payload);
    out
}

/// Decodes an incoming TrustTunnel §6.4 `_udp2` packet (`Endpoint -> Client`, no `AppName` field):
/// `[Length(4B BE) | SrcIP(16B) | SrcPort(2B BE) | DstIP(16B) | DstPort(2B BE) | Payload]`.
pub fn decode_trusttunnel_udp2_s2c(buf: &mut Vec<u8>) -> io::Result<Option<(Vec<u8>, SocketAddr)>> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let pkt_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if !(36..=65536).contains(&pkt_len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("TrustTunnel _udp2 invalid packet length {pkt_len}"),
        ));
    }
    if buf.len() < 4 + pkt_len {
        return Ok(None);
    }
    let mut src_ip16 = [0u8; 16];
    src_ip16.copy_from_slice(&buf[4..20]);
    let src_port = u16::from_be_bytes([buf[20], buf[21]]);
    let src_sa = SocketAddr::new(decode_trusttunnel_ip16(&src_ip16), src_port);
    let payload = buf[4 + 36..4 + pkt_len].to_vec();
    buf.drain(..4 + pkt_len);
    Ok(Some((payload, src_sa)))
}

pub fn build_masque_udp_path(target: &ProxyTargetAddr) -> String {
    let raw_host = target.host_string();
    let clean = raw_host.trim_matches(|c| c == '[' || c == ']');
    let mut encoded = String::with_capacity(clean.len() + 8);
    for ch in clean.chars() {
        if ch == ':' {
            encoded.push_str("%3A");
        } else {
            encoded.push(ch);
        }
    }
    format!("/.well-known/masque/udp/{encoded}/{}/", target.port())
}

pub fn encode_quic_varint(v: u64, out: &mut Vec<u8>) {
    if v < 64 {
        out.push(v as u8);
    } else if v < 16384 {
        out.extend_from_slice(&((0x4000u16) | (v as u16)).to_be_bytes());
    } else if v < (1 << 30) {
        out.extend_from_slice(&((0x8000_0000u32) | (v as u32)).to_be_bytes());
    } else {
        out.extend_from_slice(&((0xc000_0000_0000_0000u64) | v).to_be_bytes());
    }
}

pub fn decode_quic_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let val = match len {
        1 => (first & 0x3f) as u64,
        2 => (u16::from_be_bytes([buf[0] & 0x3f, buf[1]])) as u64,
        4 => (u32::from_be_bytes([buf[0] & 0x3f, buf[1], buf[2], buf[3]])) as u64,
        8 => u64::from_be_bytes([
            buf[0] & 0x3f,
            buf[1],
            buf[2],
            buf[3],
            buf[4],
            buf[5],
            buf[6],
            buf[7],
        ]),
        _ => return None,
    };
    Some((val, len))
}

/// RFC 9297 §3.2 & RFC 9298 §5 HTTP `DATAGRAM` Capsule (`Type = 0x00, Context ID = 0x00`).
pub fn encode_masque_datagram_capsule(udp_payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + udp_payload.len());
    encode_quic_varint(0x00, &mut out);
    encode_quic_varint(1 + (udp_payload.len() as u64), &mut out);
    encode_quic_varint(0x00, &mut out);
    out.extend_from_slice(udp_payload);
    out
}

pub fn decode_masque_datagram_capsule(buf: &[u8]) -> Option<(Vec<u8>, usize)> {
    let (ctype, c1) = decode_quic_varint(buf)?;
    let (clen, c2) = decode_quic_varint(&buf[c1..])?;
    let clen_usize = usize::try_from(clen).ok().filter(|&n| n <= 65_536)?;
    let hdr_len = c1.checked_add(c2)?;
    let total = hdr_len.checked_add(clen_usize)?;
    if buf.len() < total {
        return None;
    }
    if ctype != 0x00 {
        return Some((Vec::new(), total));
    }
    let body = &buf[hdr_len..total];
    let (ctx_id, c3) = decode_quic_varint(body)?;
    if ctx_id != 0 {
        return Some((Vec::new(), total));
    }
    Some((body[c3..].to_vec(), total))
}

// ============================================================================
// Standard RFC 9204 QPACK Field Section & RFC 7541 Huffman Decoder
// ============================================================================

/// Canonical RFC 7541 Appendix B Huffman code table `(code, bit_len)` for ASCII 0..=255 + EOS(256).
const RFC7541_HUFFMAN_CODES: [(u32, u8); 257] = [
    (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28), (0xfffffe4, 28), (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28),
    (0xfffffe8, 28), (0xffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28), (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28),
    (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28), (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28),
    (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28), (0xffffff8, 28), (0xffffff9, 28), (0xffffffa, 28), (0xffffffb, 28),
    (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12), (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11),
    (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11), (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6),
    (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6), (0x1a, 6), (0x1b, 6), (0x1c, 6), (0x1d, 6),
    (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8), (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10),
    (0x1ffa, 13), (0x21, 6), (0x5d, 7), (0x5e, 7), (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7),
    (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7), (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7),
    (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7), (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7),
    (0xfc, 8), (0x73, 7), (0xfd, 8), (0x1ffb, 13), (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),
    (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5), (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6),
    (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7), (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5),
    (0x2b, 6), (0x76, 7), (0x2c, 6), (0x8, 5), (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
    (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15), (0x7fc, 11), (0x3ffd, 14), (0x1ffd, 13), (0xffffffc, 28),
    (0xfffe6, 20), (0x3fffd2, 22), (0xfffe7, 20), (0xfffe8, 20), (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22), (0x7fffd9, 23),
    (0x3fffd6, 22), (0x7fffda, 23), (0x7fffdb, 23), (0x7fffdc, 23), (0x7fffdd, 23), (0x7fffde, 23), (0xffffeb, 24), (0x7fffdf, 23),
    (0xffffec, 24), (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23), (0xffffee, 24), (0x7fffe1, 23), (0x7fffe2, 23), (0x7fffe3, 23),
    (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22), (0x7fffe5, 23), (0x3fffd9, 22), (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24),
    (0x3fffda, 22), (0x1fffdd, 21), (0xfffe9, 20), (0x3fffdb, 22), (0x3fffdc, 22), (0x7fffe8, 23), (0x7fffe9, 23), (0x1fffde, 21),
    (0x7fffea, 23), (0x3fffdd, 22), (0x3fffde, 22), (0xfffff0, 24), (0x1fffdf, 21), (0x3fffdf, 22), (0x7fffeb, 23), (0x7fffec, 23),
    (0x1fffe0, 21), (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21), (0x7fffed, 23), (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23),
    (0xfffea, 20), (0x3fffe2, 22), (0x3fffe3, 22), (0x3fffe4, 22), (0x7ffff0, 23), (0x3fffe5, 22), (0x3fffe6, 22), (0x7ffff1, 23),
    (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20), (0x7fff1, 19), (0x3fffe7, 22), (0x7ffff2, 23), (0x3fffe8, 22), (0x1ffffec, 25),
    (0x3ffffe2, 26), (0x3ffffe3, 26), (0x3ffffe4, 26), (0x7ffffde, 27), (0x7ffffdf, 27), (0x3ffffe5, 26), (0xfffff1, 24), (0x1ffffed, 25),
    (0x7fff2, 19), (0x1fffe3, 21), (0x3ffffe6, 26), (0x7ffffe0, 27), (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27), (0xfffff2, 24),
    (0x1fffe4, 21), (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26), (0xffffffd, 28), (0x7ffffe3, 27), (0x7ffffe4, 27), (0x7ffffe5, 27),
    (0xfffec, 20), (0xfffff3, 24), (0xfffed, 20), (0x1fffe6, 21), (0x3fffe9, 22), (0x1fffe7, 21), (0x1fffe8, 21), (0x7ffff3, 23),
    (0x3fffea, 22), (0x3fffeb, 22), (0x1ffffee, 25), (0x1ffffef, 25), (0xfffff4, 24), (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23),
    (0x3ffffeb, 26), (0x7ffffe6, 27), (0x3ffffec, 26), (0x3ffffed, 26), (0x7ffffe7, 27), (0x7ffffe8, 27), (0x7ffffe9, 27), (0x7ffffea, 27),
    (0x7ffffeb, 27), (0xffffffe, 28), (0x7ffffec, 27), (0x7ffffed, 27), (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27), (0x3ffffee, 26),
    (0x3fffffff, 30),
];

#[derive(Clone, Copy)]
struct HuffNode {
    left: u16,
    right: u16,
    sym: i16,
}

fn huff_tree() -> &'static [HuffNode] {
    static TREE: OnceLock<Vec<HuffNode>> = OnceLock::new();
    TREE.get_or_init(|| {
        let mut nodes = vec![HuffNode {
            left: 0,
            right: 0,
            sym: -1,
        }];
        for (sym, &(code, nbits)) in RFC7541_HUFFMAN_CODES.iter().enumerate() {
            let mut cur = 0usize;
            for bit_idx in (0..nbits).rev() {
                let bit = (code >> bit_idx) & 1;
                let next = if bit == 0 { nodes[cur].left } else { nodes[cur].right };
                if next != 0 {
                    cur = next as usize;
                } else {
                    let new_idx = nodes.len() as u16;
                    nodes.push(HuffNode {
                        left: 0,
                        right: 0,
                        sym: -1,
                    });
                    if bit == 0 {
                        nodes[cur].left = new_idx;
                    } else {
                        nodes[cur].right = new_idx;
                    }
                    cur = new_idx as usize;
                }
            }
            nodes[cur].sym = sym as i16;
        }
        nodes
    })
}

pub fn decode_rfc7541_huffman(src: &[u8]) -> Option<Vec<u8>> {
    let tree = huff_tree();
    let mut out = Vec::with_capacity(src.len() * 2);
    let mut node = 0usize;
    let mut pad_bits = 0u8;
    let mut pad_all_ones = true;

    for &byte in src {
        for shift in (0..8).rev() {
            let bit = (byte >> shift) & 1;
            let next = if bit == 0 { tree[node].left } else { tree[node].right };
            if next == 0 {
                return None;
            }
            node = next as usize;
            if bit == 0 {
                pad_all_ones = false;
            }
            pad_bits += 1;
            if tree[node].sym >= 0 {
                if tree[node].sym == 256 {
                    return None; // EOS symbol inside string is invalid per RFC 7541 §5.2
                }
                out.push(tree[node].sym as u8);
                node = 0;
                pad_bits = 0;
                pad_all_ones = true;
            }
        }
    }
    if node != 0 && (pad_bits > 7 || !pad_all_ones) {
        return None;
    }
    Some(out)
}

fn decode_hp_prefix_int(buf: &[u8], prefix_bits: u8) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = (first & mask) as u64;
    if val < (mask as u64) {
        return Some((val, 1));
    }
    let mut idx = 1usize;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(idx)?;
        idx += 1;
        val = val.checked_add(((b & 0x7f) as u64).checked_shl(shift)?)?;
        if (b & 0x80) == 0 {
            return Some((val, idx));
        }
        shift += 7;
        if shift > 56 {
            return None;
        }
    }
}

fn decode_qpack_string(buf: &[u8], len_prefix_bits: u8) -> Option<(Vec<u8>, usize)> {
    let first = *buf.first()?;
    let huff_bit = 1u8 << len_prefix_bits;
    let is_huff = (first & huff_bit) != 0;
    let (slen_u64, hdr) = decode_hp_prefix_int(buf, len_prefix_bits)?;
    let slen = slen_u64 as usize;
    if buf.len() < hdr + slen {
        return None;
    }
    let raw = &buf[hdr..hdr + slen];
    let decoded = if is_huff {
        decode_rfc7541_huffman(raw)?
    } else {
        raw.to_vec()
    };
    Some((decoded, hdr + slen))
}

fn qpack_static_status_value(static_idx: u64) -> Option<u16> {
    // RFC 9204 Appendix A Static Table `:status` entries
    match static_idx {
        24 => Some(103),
        25 => Some(200),
        26 => Some(304),
        27 => Some(404),
        28 => Some(503),
        63 => Some(100),
        64 => Some(204),
        65 => Some(206),
        66 => Some(302),
        67 => Some(400),
        68 => Some(403),
        69 => Some(421),
        70 => Some(425),
        71 => Some(500),
        _ => None,
    }
}

fn qpack_static_is_status_name(static_idx: u64) -> bool {
    matches!(static_idx, 24..=28 | 63..=71)
}

/// Decodes `:status` HTTP status code from a raw RFC 9204 QPACK Encoded Field Section (`HEADERS` payload).
pub fn qpack_decode_status_code(qpack_block: &[u8]) -> Option<u16> {
    let (_req_insert_cnt, c1) = decode_hp_prefix_int(qpack_block, 8)?;
    let rest1 = qpack_block.get(c1..)?;
    let (_delta_base, c2) = decode_hp_prefix_int(rest1, 7)?;
    let mut pos = c1 + c2;

    while pos < qpack_block.len() {
        let b = qpack_block[pos];
        if (b & 0x80) != 0 {
            // 4.5.2 Indexed Field Line: `1 | T(1) | Index(6+)`
            let is_static = (b & 0x40) != 0;
            let (idx, used) = decode_hp_prefix_int(&qpack_block[pos..], 6)?;
            pos += used;
            if is_static {
                if let Some(code) = qpack_static_status_value(idx) {
                    return Some(code);
                }
            }
        } else if (b & 0x40) != 0 {
            // 4.5.4 Literal Field Line With Name Reference: `01 | N(1) | T(1) | NameIndex(4+) + Value(7+)`
            let is_static = (b & 0x10) != 0;
            let (name_idx, u1) = decode_hp_prefix_int(&qpack_block[pos..], 4)?;
            pos += u1;
            let (val_bytes, u2) = decode_qpack_string(qpack_block.get(pos..)?, 7)?;
            pos += u2;
            if is_static && qpack_static_is_status_name(name_idx) {
                if let Ok(s) = std::str::from_utf8(&val_bytes) {
                    if let Ok(code) = s.trim().parse::<u16>() {
                        return Some(code);
                    }
                }
            }
        } else if (b & 0x20) != 0 {
            // 4.5.6 Literal Field Line With Literal Name: `001 | N(1) | Name(3+) + Value(7+)`
            let (name_bytes, u1) = decode_qpack_string(&qpack_block[pos..], 3)?;
            pos += u1;
            let (val_bytes, u2) = decode_qpack_string(qpack_block.get(pos..)?, 7)?;
            pos += u2;
            if name_bytes.eq_ignore_ascii_case(b":status") {
                if let Ok(s) = std::str::from_utf8(&val_bytes) {
                    if let Ok(code) = s.trim().parse::<u16>() {
                        return Some(code);
                    }
                }
            }
        } else if (b & 0x10) != 0 {
            // 4.5.3 Indexed Field Line With Post-Base Index: `0001 | Index(4+)`
            let (_, used) = decode_hp_prefix_int(&qpack_block[pos..], 4)?;
            pos += used;
        } else {
            // 4.5.5 Literal Field Line With Post-Base Name Reference: `0000 | N(1) | NameIdx(3+) + Value(7+)`
            let (_, u1) = decode_hp_prefix_int(&qpack_block[pos..], 3)?;
            pos += u1;
            let (_, u2) = decode_qpack_string(qpack_block.get(pos..)?, 7)?;
            pos += u2;
        }
    }
    None
}

fn qpack_encode_literal(out: &mut Vec<u8>, name: &str, val: &str) {
    let nb = name.as_bytes();
    if nb.len() < 7 {
        out.push(0x20 | (nb.len() as u8));
    } else {
        out.push(0x27);
        let mut rem = nb.len() - 7;
        while rem >= 128 {
            out.push(0x80 | ((rem & 0x7f) as u8));
            rem >>= 7;
        }
        out.push(rem as u8);
    }
    out.extend_from_slice(nb);

    let vb = val.as_bytes();
    if vb.len() < 127 {
        out.push(vb.len() as u8);
    } else {
        out.push(0x7f);
        let mut rem = vb.len() - 127;
        while rem >= 128 {
            out.push(0x80 | ((rem & 0x7f) as u8));
            rem >>= 7;
        }
        out.push(rem as u8);
    }
    out.extend_from_slice(vb);
}

fn h3_qpack_headers_check_status(qpack_block: &[u8]) -> Result<bool, &'static str> {
    match qpack_decode_status_code(qpack_block) {
        Some(200) => Ok(true),
        Some(407) => Err("TrustTunnel 407 AUTH_REQUIRED: invalid proxy credentials"),
        Some(_) | None => Ok(false),
    }
}

// ============================================================================
// HTTP/1.1 `CONNECT` Pre-Buffered Tunnel Stream (for HTTP/1.1 or no-ALPN endpoints)
// ============================================================================
struct PreBufferedStream {
    inner: BoxedByteStream,
    pre_rx: Vec<u8>,
    pre_pos: usize,
}

impl AsyncRead for PreBufferedStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.pre_pos < self.pre_rx.len() {
            let avail = &self.pre_rx[self.pre_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.pre_pos += n;
            if self.pre_pos >= self.pre_rx.len() {
                self.pre_rx = Vec::new();
                self.pre_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PreBufferedStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, src)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn normalize_credentials<'a>(username: Option<&'a str>, password: Option<&'a str>) -> Option<(&'a str, &'a str)> {
    let u = username.map(str::trim).filter(|s| !s.is_empty())?;
    let p = password.unwrap_or("");
    Some((u, p))
}

/// Performs RFC 9110 / `TrustTunnel` `http1_codec.rs` HTTP/1.1 `CONNECT` over a stream.
pub async fn open_trusttunnel_http1_connect_authority(
    mut stream: BoxedByteStream,
    authority: &str,
    ua_suffix: &str,
    username: Option<&str>,
    password: Option<&str>,
) -> io::Result<BoxedByteStream> {
    let has_ctl = |s: &str| s.bytes().any(|b| b < 0x20 || b == 0x7f);
    if authority.is_empty()
        || authority.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || has_ctl(ua_suffix)
        || username.map(has_ctl).unwrap_or(false)
        || password.map(has_ctl).unwrap_or(false)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TrustTunnel HTTP/1.1 CONNECT authority/header contains control characters",
        ));
    }
    let is_plain_http_proxy = ua_suffix == "http-proxy-plain";
    let ua = if ua_suffix == "http-proxy" || is_plain_http_proxy {
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36".to_string()
    } else {
        trusttunnel_user_agent(ua_suffix)
    };
    let mut req = if is_plain_http_proxy {
        format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n")
    } else {
        format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\nUser-Agent: {ua}\r\n"
        )
    };
    if let Some((u, p)) = normalize_credentials(username, password) {
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
        req.push_str(&format!("Proxy-Authorization: Basic {basic}\r\n"));
    }
    req.push_str("\r\n");

    let req_bytes = req.as_bytes();
    if is_plain_http_proxy && authority.len() >= 4 {
        // Multi-segment TCP split across `CONNECT <authority>` and `Host: <authority>` on cleartext
        // `TCP_NODELAY` sockets to reduce stateless single-packet HTTP `CONNECT` DPI resets.
        let s1 = (8 + authority.len() / 2).min(req_bytes.len());
        let host_mid = (s1 + 18 + authority.len() / 2).min(req_bytes.len());
        stream.write_all(&req_bytes[..s1]).await?;
        stream.flush().await?;
        if host_mid > s1 {
            stream.write_all(&req_bytes[s1..host_mid]).await?;
            stream.flush().await?;
        }
        if host_mid < req_bytes.len() {
            stream.write_all(&req_bytes[host_mid..]).await?;
        }
        stream.flush().await?;
    } else {
        stream.write_all(req_bytes).await?;
        stream.flush().await?;
    }

    let mut hdr_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 2048];
    let hdr_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TrustTunnel HTTP/1.1 closed before response headers",
            ));
        }
        hdr_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = hdr_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if hdr_buf.len() > 16384 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TrustTunnel HTTP/1.1 response header overflow",
            ));
        }
    };

    let head_str = std::str::from_utf8(&hdr_buf[..hdr_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in HTTP/1.1 response"))?;
    let status_line = head_str.lines().next().unwrap_or("");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("bad HTTP/1.1 status: {status_line}")))?;

    if code == 407 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TrustTunnel 407 AUTH_REQUIRED: invalid proxy credentials",
        ));
    }
    if code != 200 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("TrustTunnel HTTP/1.1 CONNECT rejected: HTTP {code}"),
        ));
    }

    let tail = hdr_buf[hdr_end..].to_vec();
    Ok(Box::new(PreBufferedStream {
        inner: stream,
        pre_rx: tail,
        pre_pos: 0,
    }))
}

/// RFC 9114 HTTP/3 `CONNECT` bidirectional stream framing (`DATA` frames `0x00 | varint(len) | payload`).
pub struct TrustTunnelH3DataStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    rx_wire: Vec<u8>,
    rx_wire_pos: usize,
    rx_plain: Vec<u8>,
    rx_pos: usize,
    tx_wire: Vec<u8>,
    tx_pos: usize,
    eof: bool,
}

impl TrustTunnelH3DataStream {
    fn new(send: quinn::SendStream, recv: quinn::RecvStream, initial_rx_wire: Vec<u8>) -> Self {
        Self {
            send,
            recv,
            rx_wire: initial_rx_wire,
            rx_wire_pos: 0,
            rx_plain: Vec::with_capacity(32768),
            rx_pos: 0,
            tx_wire: Vec::with_capacity(65544),
            tx_pos: 0,
            eof: false,
        }
    }

    fn drain_h3_frames(&mut self) -> io::Result<()> {
        loop {
            let wire_avail = &self.rx_wire[self.rx_wire_pos..];
            let Some((ftype, v1)) = decode_quic_varint(wire_avail) else {
                break;
            };
            let Some((flen_u64, v2)) = decode_quic_varint(&wire_avail[v1..]) else {
                break;
            };
            let flen = flen_u64 as usize;
            if flen > 16 * 1024 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("TrustTunnel H3 frame too large: {flen}"),
                ));
            }
            let hdr_len = v1 + v2;
            if wire_avail.len() < hdr_len + flen {
                break;
            }
            if ftype == 0x00 && flen > 0 {
                self.rx_plain
                    .extend_from_slice(&wire_avail[hdr_len..hdr_len + flen]);
            }
            self.rx_wire_pos += hdr_len + flen;
        }
        if self.rx_wire_pos > 0 {
            if self.rx_wire_pos >= self.rx_wire.len() {
                self.rx_wire.clear();
                self.rx_wire_pos = 0;
            } else if self.rx_wire_pos >= 32768 {
                { let p = self.rx_wire_pos; self.rx_wire.drain(..p); }
                self.rx_wire_pos = 0;
            }
        }
        Ok(())
    }
}

impl AsyncRead for TrustTunnelH3DataStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            self.drain_h3_frames()?;
            if self.rx_pos < self.rx_plain.len() {
                let avail = &self.rx_plain[self.rx_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                self.rx_pos += n;
                if self.rx_pos >= self.rx_plain.len() {
                    self.rx_plain.clear();
                    self.rx_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            let mut tmp = [0u8; 32768];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.recv).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    self.rx_wire.extend_from_slice(filled);
                }
                other => return other,
            }
        }
    }
}

impl AsyncWrite for TrustTunnelH3DataStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        while self.tx_pos < self.tx_wire.len() {
            let s = &mut *self;
            match Pin::new(&mut s.send).poll_write(cx, &s.tx_wire[s.tx_pos..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => s.tx_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_wire.clear();
        self.tx_pos = 0;
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = src.len().min(64 * 1024);
        encode_quic_varint(0x00, &mut self.tx_wire); // H3 DATA frame type = 0x00
        encode_quic_varint(take as u64, &mut self.tx_wire);
        self.tx_wire.extend_from_slice(&src[..take]);
        self.tx_pos = 0;

        while self.tx_pos < self.tx_wire.len() {
            let s = &mut *self;
            match Pin::new(&mut s.send).poll_write(cx, &s.tx_wire[s.tx_pos..]) {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => s.tx_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))),
                Poll::Pending => break,
            }
        }
        if self.tx_pos >= self.tx_wire.len() {
            self.tx_wire.clear();
            self.tx_pos = 0;
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tx_pos < self.tx_wire.len() {
            let s = &mut *self;
            match Pin::new(&mut s.send).poll_write(cx, &s.tx_wire[s.tx_pos..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => s.tx_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_wire.clear();
        self.tx_pos = 0;
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.finish();
        Poll::Ready(Ok(()))
    }
}

async fn get_or_dial_trusttunnel_h3_conn(
    server_sa: SocketAddr,
    sni_host: &str,
    skip_verify: bool,
    fwmark: Option<u32>,
) -> io::Result<quinn::Connection> {
    let ifidx = crate::carriers::get_windows_outbound_ifindex();
    let key: PoolKey = (server_sa, sni_host.to_string(), skip_verify, ifidx);
    let pool = TRUSTTUNNEL_H3_POOL.get_or_init(|| AsyncMutex::new(HashMap::new()));
    {
        let mut guard = pool.lock().await;
        if let Some((_, existing)) = guard.get(&key) {
            if existing.close_reason().is_none() {
                return Ok(existing.clone());
            }
            guard.remove(&key);
        }
    }
    let dial_lock = {
        let map_mtx = TRUSTTUNNEL_H3_DIAL_LOCKS.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
        let mut map = map_mtx.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= 128 {
            map.clear();
        }
        map.entry(key.clone())
            .or_insert_with(|| std::sync::Arc::new(AsyncMutex::new(())))
            .clone()
    };
    let _dial_guard = dial_lock.lock().await;
    {
        let mut guard = pool.lock().await;
        if let Some((_, existing)) = guard.get(&key) {
            if existing.close_reason().is_none() {
                return Ok(existing.clone());
            }
            guard.remove(&key);
        }
    }
    let (ep, conn) =
        crate::connector::open_quic_endpoint_and_conn(server_sa, sni_host, b"h3", None, skip_verify, fwmark).await?;
    // Open RFC 9114 §6.2.1 Client Control Stream (`0x00`) + empty SETTINGS frame (`0x04, 0x00`),
    // plus QPACK encoder (`0x02`) and decoder (`0x03`) uni streams for full quiche::h3 & quic-go/http3 compatibility.
    if let Ok(mut ctrl) = conn.open_uni().await {
        let _ = ctrl.write_all(&[0x00, 0x04, 0x00]).await;
        let qenc = conn.open_uni().await.ok();
        let qdec = conn.open_uni().await.ok();
        let conn_watch = conn.clone();
        tokio::spawn(async move {
            let mut qenc_hold = qenc;
            let mut qdec_hold = qdec;
            if let Some(ref mut s) = qenc_hold {
                let _ = s.write_all(&[0x02]).await;
            }
            if let Some(ref mut s) = qdec_hold {
                let _ = s.write_all(&[0x03]).await;
            }
            conn_watch.closed().await;
            drop(ctrl);
            drop(qenc_hold);
            drop(qdec_hold);
        });
    }
    {
        let mut guard = pool.lock().await;
        if guard.len() >= 32 {
            guard.retain(|_, (_, c)| c.close_reason().is_none());
        }
        guard.insert(key, (ep, conn.clone()));
    }
    Ok(conn)
}

pub async fn open_trusttunnel_h3_connect_authority(
    server_sa: SocketAddr,
    sni_host: &str,
    skip_verify: bool,
    authority: &str,
    ua_suffix: &str,
    username: Option<&str>,
    password: Option<&str>,
) -> io::Result<BoxedByteStream> {
    open_trusttunnel_h3_connect_authority_with_fwmark(
        server_sa,
        sni_host,
        skip_verify,
        None,
        authority,
        ua_suffix,
        username,
        password,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn open_trusttunnel_h3_connect_authority_with_fwmark(
    server_sa: SocketAddr,
    sni_host: &str,
    skip_verify: bool,
    fwmark: Option<u32>,
    authority: &str,
    ua_suffix: &str,
    username: Option<&str>,
    password: Option<&str>,
) -> io::Result<BoxedByteStream> {
    let conn = get_or_dial_trusttunnel_h3_conn(server_sa, sni_host, skip_verify, fwmark).await?;
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("TrustTunnel H3 open_bi failed: {e}")))?;

    let mut qpack = vec![0x00, 0x00];
    qpack_encode_literal(&mut qpack, ":method", "CONNECT");
    qpack_encode_literal(&mut qpack, ":authority", authority);
    qpack_encode_literal(&mut qpack, "user-agent", &trusttunnel_user_agent(ua_suffix));
    if let Some((u, p)) = normalize_credentials(username, password) {
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
        qpack_encode_literal(&mut qpack, "proxy-authorization", &format!("Basic {basic}"));
    }

    let mut req_frame = Vec::with_capacity(8 + qpack.len());
    encode_quic_varint(0x01, &mut req_frame); // H3 HEADERS frame = 0x01
    encode_quic_varint(qpack.len() as u64, &mut req_frame);
    req_frame.extend_from_slice(&qpack);
    send.write_all(&req_frame)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;

    let mut rx_buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    loop {
        if let Some((ftype, v1)) = decode_quic_varint(&rx_buf) {
            if let Some((flen_u64, v2)) = decode_quic_varint(&rx_buf[v1..]) {
                let flen = usize::try_from(flen_u64).unwrap_or(usize::MAX);
                if flen > 1_048_576 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("TrustTunnel HTTP/3 response frame too large: {flen_u64}"),
                    ));
                }
                let hdr_len = v1 + v2;
                let frame_end = hdr_len.saturating_add(flen);
                if rx_buf.len() >= frame_end {
                    if ftype == 0x01 {
                        let qpack_resp = &rx_buf[hdr_len..frame_end];
                        match h3_qpack_headers_check_status(qpack_resp) {
                            Ok(true) => {
                                rx_buf.drain(..frame_end);
                                return Ok(Box::new(TrustTunnelH3DataStream::new(send, recv, rx_buf)));
                            }
                            Ok(false) => {
                                return Err(io::Error::new(
                                    io::ErrorKind::ConnectionRefused,
                                    "TrustTunnel HTTP/3 CONNECT rejected (non-200 status)",
                                ));
                            }
                            Err(auth_err) => {
                                return Err(io::Error::new(io::ErrorKind::PermissionDenied, auth_err));
                            }
                        }
                    } else {
                        rx_buf.drain(..frame_end);
                        continue;
                    }
                }
            }
        }
        if rx_buf.len() > 1_048_576 + 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TrustTunnel HTTP/3 pre-response buffer overflow",
            ));
        }
        let n = recv
            .read(&mut tmp)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::UnexpectedEof, e.to_string()))?
            .unwrap_or(0);
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TrustTunnel HTTP/3 stream closed before response headers",
            ));
        }
        rx_buf.extend_from_slice(&tmp[..n]);
    }
}

async fn send_h2_connect_on_client(
    client: h2::client::SendRequest<Bytes>,
    authority: &str,
    ua_suffix: &str,
    username: Option<&str>,
    password: Option<&str>,
) -> io::Result<BoxedByteStream> {
    let mut client = client
        .ready()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, format!("TrustTunnel H2 client not ready: {e}")))?;

    let mut builder = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(authority)
        .version(http::Version::HTTP_2)
        .header("user-agent", trusttunnel_user_agent(ua_suffix));

    if let Some((u, p)) = normalize_credentials(username, password) {
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
        builder = builder.header("proxy-authorization", format!("Basic {basic}"));
    }

    let req = builder
        .body(())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let (resp_fut, send_stream) = client
        .send_request(req, false)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
    let resp = resp_fut
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, e.to_string()))?;

    if resp.status() == http::StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TrustTunnel 407 AUTH_REQUIRED: invalid proxy credentials",
        ));
    }
    if resp.status() != http::StatusCode::OK {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("TrustTunnel HTTP/2 CONNECT rejected: {}", resp.status()),
        ));
    }

    Ok(Box::new(H2DataStream::new(send_stream, resp.into_body())))
}

async fn open_trusttunnel_connect_authority(
    tls_stream: BoxedByteStream,
    authority: &str,
    ua_suffix: &str,
    username: Option<&str>,
    password: Option<&str>,
) -> io::Result<BoxedByteStream> {
    let (client, h2_conn) = h2::client::Builder::new()
        .initial_window_size(TRUSTTUNNEL_H2_INITIAL_WINDOW)
        .initial_connection_window_size(TRUSTTUNNEL_H2_CONN_WINDOW)
        .max_frame_size(1_048_576)
        .max_send_buffer_size(TRUSTTUNNEL_H2_SEND_BUF)
        .handshake(tls_stream)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("TrustTunnel H2 handshake failed: {e}")))?;

    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    send_h2_connect_on_client(client, authority, ua_suffix, username, password).await
}

pub async fn connect_trusttunnel_over_stream(
    pre_tcp: BoxedByteStream,
    sni_host: &str,
    skip_verify: bool,
    username: Option<&str>,
    password: Option<&str>,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let authority = if target.host_string().contains(':') && !target.host_string().starts_with('[') {
        format!("[{}]:{}", target.host_string(), target.port())
    } else {
        format!("{}:{}", target.host_string(), target.port())
    };
    let clean_sni = sni_host.trim().trim_matches(['[', ']']);
    let effective_sni = if clean_sni.is_empty() || (skip_verify && clean_sni.parse::<IpAddr>().is_ok()) {
        "vpn.endpoint"
    } else {
        clean_sni
    };
    let tls = build_tls_connector(skip_verify, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let sni = parse_tls_server_name(effective_sni)?;
    let tls_s = tls.connect(sni, pre_tcp).await?;
    let alpn = tls_s.get_ref().1.alpn_protocol().map(|p| p.to_vec());
    if alpn.as_deref() == Some(b"http/1.1") {
        open_trusttunnel_http1_connect_authority(
            Box::new(tls_s),
            &authority,
            "tcp-h1-chain",
            username,
            password,
        )
        .await
    } else {
        open_trusttunnel_connect_authority(
            Box::new(tls_s),
            &authority,
            "tcp-h2-chain",
            username,
            password,
        )
        .await
    }
}

fn pick_tt_h2_shard(key: &PoolKey) -> (Option<TtH2Shard>, bool) {
    let Some(pool) = TRUSTTUNNEL_H2_POOL.get() else {
        return (None, false);
    };
    let g = pool.lock();
    let Some(shards) = g.get(key) else {
        return (None, false);
    };
    if shards.is_empty() {
        return (None, false);
    }
    let best = shards
        .iter()
        .min_by_key(|s| s.active.load(std::sync::atomic::Ordering::Relaxed))
        .cloned();
    let need_scale = best
        .as_ref()
        .map(|b| {
            b.active.load(std::sync::atomic::Ordering::Relaxed) >= TRUSTTUNNEL_H2_STREAMS_PER_STRIPE
                && shards.len() < TRUSTTUNNEL_H2_MAX_STRIPES
        })
        .unwrap_or(false);
    (best, need_scale)
}

fn evict_tt_h2_shard(key: &PoolKey, shard_id: u64) {
    if let Some(pool) = TRUSTTUNNEL_H2_POOL.get() {
        let mut g = pool.lock();
        if let Some(list) = g.get_mut(key) {
            list.retain(|s| s.id != shard_id);
            if list.is_empty() {
                g.remove(key);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn dial_trusttunnel_h1_fast(
    pool_key: &PoolKey,
    fwmark: Option<u32>,
    authority: &str,
    ua_suffix: &str,
    username: Option<&str>,
    password: Option<&str>,
) -> io::Result<BoxedByteStream> {
    if authority == "_udp2" {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TrustTunnel HTTP/1.1 endpoint does not support _udp2 UDP mux",
        ));
    }
    let warm_tls = pop_idle_tt_h1_tls(pool_key);
    spawn_replenish_tt_h1_idle(pool_key.clone(), fwmark);
    if let Some(tls_s) = warm_tls {
        match tokio::time::timeout(
            std::time::Duration::from_millis(2000),
            open_trusttunnel_http1_connect_authority(tls_s, authority, ua_suffix, username, password),
        )
        .await
        {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) if e.kind() == io::ErrorKind::PermissionDenied => return Err(e),
            _ => {}
        }
    }
    let (server_sa, ref sni_host, skip_verify, _) = *pool_key;
    let fresh_tls = tokio::time::timeout(
        std::time::Duration::from_millis(2800),
        dial_tt_h1_tls_raw(server_sa, sni_host, skip_verify, fwmark),
    )
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "TrustTunnel HTTP/1.1 TLS handshake timed out (2.8s)",
        )
    })??;
    open_trusttunnel_http1_connect_authority(fresh_tls, authority, ua_suffix, username, password).await
}

#[allow(clippy::too_many_arguments)]
async fn dial_tls_authority(
    server_sa: SocketAddr,
    sni_host: &str,
    skip_verify: bool,
    fwmark: Option<u32>,
    authority: &str,
    ua_suffix: &str,
    username: Option<&str>,
    password: Option<&str>,
) -> io::Result<BoxedByteStream> {
    let ifidx = crate::carriers::get_windows_outbound_ifindex();
    let pool_key: PoolKey = (server_sa, sni_host.to_string(), skip_verify, ifidx);

    // 0. Lock-free HTTP/1.1 fast path: endpoints that negotiated `ALPN = http/1.1` (e.g. Mihomo TrustTunnel)
    //    cannot use H2 stream multiplexing — completely bypass `TRUSTTUNNEL_H2_DIAL_LOCKS` and draw from
    //    pre-warmed idle TLS sockets / parallel lock-free dials to eliminate the 15x150ms serial queue!
    if is_trusttunnel_h1_endpoint(&pool_key) {
        return dial_trusttunnel_h1_fast(&pool_key, fwmark, authority, ua_suffix, username, password).await;
    }

    let pool = TRUSTTUNNEL_H2_POOL.get_or_init(|| parking_lot::Mutex::new(HashMap::new()));
    let dial_lock = {
        let map_mtx = TRUSTTUNNEL_H2_DIAL_LOCKS.get_or_init(|| parking_lot::Mutex::new(HashMap::new()));
        let mut map = map_mtx.lock();
        if map.len() >= 128 {
            map.retain(|_, arc| std::sync::Arc::strong_count(arc) > 1);
            if map.len() >= 128 {
                map.clear();
            }
        }
        map.entry(pool_key.clone())
            .or_insert_with(|| std::sync::Arc::new(AsyncMutex::new(())))
            .clone()
    };

    // 1. Fast path: reuse least-loaded striped HTTP/2 shard, or non-blockingly scale out up to 4 TCP+TLS stripes.
    let (cached_shard, need_scale) = pick_tt_h2_shard(&pool_key);
    let mut scale_guard = if need_scale {
        dial_lock.clone().try_lock_owned().ok()
    } else {
        None
    };
    if scale_guard.is_none() {
        if let Some(shard) = cached_shard {
            match tokio::time::timeout(
                std::time::Duration::from_millis(3200),
                send_h2_connect_on_client(shard.client.clone(), authority, ua_suffix, username, password),
            )
            .await
            {
                Ok(Ok(s)) => return Ok(TtActiveGuardStream::wrap(s, shard.active)),
                Ok(Err(e)) if e.kind() == io::ErrorKind::PermissionDenied => return Err(e),
                _ => {
                    evict_tt_h2_shard(&pool_key, shard.id);
                }
            }
        }
    }

    // Acquire singleflight lock on cold start (when no H2 shard exists and scale_guard wasn't already taken)
    let mut cold_guard = if scale_guard.is_none() {
        Some(dial_lock.lock().await)
    } else {
        None
    };

    // Re-check learned HTTP/1.1 state immediately after waking from cold-start lock so concurrent
    // streams burst in full parallel the instant stream #1 discovers `ALPN = http/1.1`!
    if is_trusttunnel_h1_endpoint(&pool_key) {
        drop(cold_guard.take());
        drop(scale_guard.take());
        return dial_trusttunnel_h1_fast(&pool_key, fwmark, authority, ua_suffix, username, password).await;
    }

    if scale_guard.is_none() {
        if let (Some(shard), _) = pick_tt_h2_shard(&pool_key) {
            drop(cold_guard.take());
            match tokio::time::timeout(
                std::time::Duration::from_millis(3200),
                send_h2_connect_on_client(shard.client.clone(), authority, ua_suffix, username, password),
            )
            .await
            {
                Ok(Ok(s)) => return Ok(TtActiveGuardStream::wrap(s, shard.active)),
                Ok(Err(e)) if e.kind() == io::ErrorKind::PermissionDenied => return Err(e),
                _ => {
                    evict_tt_h2_shard(&pool_key, shard.id);
                }
            }
        }
    }

    // 2. Dial fresh TLS (+ H2 stripe if ALPN != http/1.1) with bounded 2800ms handshake timeout,
    //    releasing singleflight guard IMMEDIATELY once transport handshake finishes!
    let hs_res: io::Result<(Option<TtH2Shard>, Option<BoxedByteStream>, Option<Vec<u8>>)> =
        tokio::time::timeout(std::time::Duration::from_millis(2800), async {
            let tcp = dial_protected_tcp(server_sa, fwmark).await?;
            let tls = build_tls_connector(skip_verify, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
            let sni = parse_tls_server_name(sni_host)?;
            let tls_s = tls.connect(sni, tcp).await?;
            let alpn = tls_s.get_ref().1.alpn_protocol().map(|p| p.to_vec());

            if alpn.as_deref() == Some(b"http/1.1") {
                mark_trusttunnel_h1_endpoint(&pool_key);
                mark_trusttunnel_udp2_unsupported(server_sa, skip_verify);
                return Ok((None, Some(Box::new(tls_s) as BoxedByteStream), alpn));
            }

            let (client, h2_conn) = h2::client::Builder::new()
                .initial_window_size(TRUSTTUNNEL_H2_INITIAL_WINDOW)
                .initial_connection_window_size(TRUSTTUNNEL_H2_CONN_WINDOW)
                .max_frame_size(1_048_576)
                .max_send_buffer_size(TRUSTTUNNEL_H2_SEND_BUF)
                .handshake(Box::new(tls_s) as BoxedByteStream)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("TrustTunnel H2 handshake failed: {e}")))?;

            let shard_id = TRUSTTUNNEL_H2_SHARD_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let shard = TtH2Shard {
                id: shard_id,
                client,
                active: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            };
            let key_cleanup = pool_key.clone();
            tokio::spawn(async move {
                let _ = h2_conn.await;
                evict_tt_h2_shard(&key_cleanup, shard_id);
            });

            {
                let mut g = pool.lock();
                if g.len() >= 64 && !g.contains_key(&pool_key) {
                    g.clear();
                }
                let entry = g.entry(pool_key.clone()).or_default();
                if entry.len() < TRUSTTUNNEL_H2_MAX_STRIPES {
                    entry.push(shard.clone());
                }
            }
            Ok((Some(shard), None, alpn))
        })
        .await
        .unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TrustTunnel TLS/H2 transport handshake timed out (2.8s)",
            ))
        });

    drop(cold_guard);
    drop(scale_guard);

    match hs_res {
        Ok((None, Some(h1_tls), _)) => {
            spawn_replenish_tt_h1_idle(pool_key, fwmark);
            if authority == "_udp2" {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "TrustTunnel HTTP/1.1 endpoint does not support _udp2 UDP mux",
                ));
            }
            open_trusttunnel_http1_connect_authority(h1_tls, authority, ua_suffix, username, password).await
        }
        Ok((Some(shard), _, alpn)) => {
            match send_h2_connect_on_client(shard.client.clone(), authority, ua_suffix, username, password).await {
                Ok(s) => Ok(TtActiveGuardStream::wrap(s, shard.active)),
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Err(e),
                Err(h2_err) if alpn.is_none() => {
                    evict_tt_h2_shard(&pool_key, shard.id);
                    if authority == "_udp2" {
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "TrustTunnel non-H2 endpoint does not support _udp2 UDP mux",
                        ));
                    }
                    let h1_fb = tokio::time::timeout(std::time::Duration::from_millis(2400), async {
                        let tls_s_fb = dial_tt_h1_tls_raw(server_sa, sni_host, skip_verify, fwmark).await?;
                        open_trusttunnel_http1_connect_authority(
                            tls_s_fb,
                            authority,
                            ua_suffix,
                            username,
                            password,
                        )
                        .await
                    })
                    .await;
                    match h1_fb {
                        Ok(Ok(s)) => {
                            mark_trusttunnel_h1_endpoint(&pool_key);
                            mark_trusttunnel_udp2_unsupported(server_sa, skip_verify);
                            spawn_replenish_tt_h1_idle(pool_key, fwmark);
                            Ok(s)
                        }
                        _ => Err(h2_err),
                    }
                }
                Err(e) => Err(e),
            }
        }
        Ok((None, None, _)) => Err(io::Error::new(io::ErrorKind::Other, "empty TrustTunnel session")),
        Err(e) => Err(e),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LearnedTtPath {
    H3Quic,
    VpnEndpointSni,
}

type LearnedPathKey = (SocketAddr, String, bool);
static TRUSTTUNNEL_LEARNED_PATHS: OnceLock<std::sync::Mutex<HashMap<LearnedPathKey, LearnedTtPath>>> =
    OnceLock::new();

#[allow(clippy::too_many_arguments)]
async fn dial_trusttunnel_smart_authority(
    server_sa: SocketAddr,
    sni_host: &str,
    prefer_quic: bool,
    skip_verify: bool,
    fwmark: Option<u32>,
    authority: &str,
    ua_suffix: &str,
    username: Option<&str>,
    password: Option<&str>,
) -> io::Result<BoxedByteStream> {
    let clean_sni = sni_host.trim().trim_matches(['[', ']']);
    let sni_is_ip = clean_sni.parse::<IpAddr>().is_ok();
    // SECURITY (SEC-C06): Partition learned transport paths by `skip_verify` and NEVER
    // allow a `VpnEndpointSni` fallback (`skip_verify = true`) when `skip_verify` is `false`.
    let learned_key: LearnedPathKey = (server_sa, clean_sni.to_string(), skip_verify);
    let learned = TRUSTTUNNEL_LEARNED_PATHS
        .get_or_init(|| std::sync::Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&learned_key)
        .copied();

    if skip_verify && learned == Some(LearnedTtPath::VpnEndpointSni) {
        if let Ok(s) = dial_tls_authority(
            server_sa,
            "vpn.endpoint",
            true,
            fwmark,
            authority,
            ua_suffix,
            username,
            password,
        )
        .await
        {
            return Ok(s);
        }
    }

    if prefer_quic || learned == Some(LearnedTtPath::H3Quic) {
        match tokio::time::timeout(
            std::time::Duration::from_millis(2200),
            open_trusttunnel_h3_connect_authority_with_fwmark(
                server_sa,
                sni_host,
                skip_verify,
                fwmark,
                authority,
                ua_suffix,
                username,
                password,
            ),
        )
        .await
        {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) if e.kind() == io::ErrorKind::PermissionDenied => return Err(e),
            _ => {}
        }
        return dial_tls_authority(server_sa, sni_host, skip_verify, fwmark, authority, ua_suffix, username, password)
            .await;
    }

    match dial_tls_authority(
        server_sa,
        sni_host,
        skip_verify,
        fwmark,
        authority,
        ua_suffix,
        username,
        password,
    )
    .await
    {
        Ok(s) => Ok(s),
        Err(tls_err) => {
            if tls_err.kind() == io::ErrorKind::PermissionDenied {
                return Err(tls_err);
            }
            // Official `trusttunnel_endpoint` drops TCP TLS connections lacking DNS SNI (`ServerName::IpAddress`),
            // while accepting QUIC (`h3`) and/or default SNI `"vpn.endpoint"`.
            if let Ok(Ok(h3_s)) = tokio::time::timeout(
                std::time::Duration::from_millis(2000),
                open_trusttunnel_h3_connect_authority_with_fwmark(
                    server_sa,
                    sni_host,
                    skip_verify,
                    fwmark,
                    authority,
                    ua_suffix,
                    username,
                    password,
                ),
            )
            .await
            {
                if let Some(m) = TRUSTTUNNEL_LEARNED_PATHS.get() {
                    m.lock().unwrap_or_else(|e| e.into_inner()).insert(learned_key, LearnedTtPath::H3Quic);
                }
                return Ok(h3_s);
            }
            if sni_is_ip && skip_verify {
                if let Ok(fb_s) = dial_tls_authority(
                    server_sa,
                    "vpn.endpoint",
                    true,
                    fwmark,
                    authority,
                    ua_suffix,
                    username,
                    password,
                )
                .await
                {
                    if let Some(m) = TRUSTTUNNEL_LEARNED_PATHS.get() {
                        m.lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(learned_key, LearnedTtPath::VpnEndpointSni);
                    }
                    return Ok(fb_s);
                }
            }
            Err(tls_err)
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn connect_trusttunnel_tcp_smart(
    server_sa: SocketAddr,
    sni_host: &str,
    prefer_quic: bool,
    skip_verify: bool,
    fwmark: Option<u32>,
    username: Option<&str>,
    password: Option<&str>,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let authority = if target.host_string().contains(':') && !target.host_string().starts_with('[') {
        format!("[{}]:{}", target.host_string(), target.port())
    } else {
        format!("{}:{}", target.host_string(), target.port())
    };
    dial_trusttunnel_smart_authority(
        server_sa,
        sni_host,
        prefer_quic,
        skip_verify,
        fwmark,
        &authority,
        "hajimi-desktop",
        username,
        password,
    )
    .await
}

pub async fn connect_trusttunnel_udp2_smart(
    server_sa: SocketAddr,
    sni_host: &str,
    prefer_quic: bool,
    skip_verify: bool,
    fwmark: Option<u32>,
    username: Option<&str>,
    password: Option<&str>,
) -> io::Result<BoxedByteStream> {
    if is_trusttunnel_udp2_unsupported(server_sa, skip_verify) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TrustTunnel _udp2 cached unsupported on HTTP/1.1 endpoint",
        ));
    }
    let res = dial_trusttunnel_smart_authority(
        server_sa,
        sni_host,
        prefer_quic,
        skip_verify,
        fwmark,
        "_udp2",
        "_udp2",
        username,
        password,
    )
    .await;
    if let Err(ref e) = res {
        if matches!(
            e.kind(),
            io::ErrorKind::Unsupported
                | io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionRefused
                | io::ErrorKind::InvalidData
        ) {
            mark_trusttunnel_udp2_unsupported(server_sa, skip_verify);
        }
    }
    res
}

pub async fn establish_trusttunnel_h2(
    tls_stream: BoxedByteStream,
    username: Option<&str>,
    password: Option<&str>,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let authority = if target.host_string().contains(':') && !target.host_string().starts_with('[') {
        format!("[{}]:{}", target.host_string(), target.port())
    } else {
        format!("{}:{}", target.host_string(), target.port())
    };
    open_trusttunnel_connect_authority(tls_stream, &authority, "hajimi-desktop", username, password).await
}

/// Opens a TrustTunnel §6.2 `_udp2` multiplexed UDP tunnel stream (`:authority = _udp2`).
pub async fn establish_trusttunnel_udp2_stream(
    tls_stream: BoxedByteStream,
    username: Option<&str>,
    password: Option<&str>,
) -> io::Result<BoxedByteStream> {
    open_trusttunnel_connect_authority(tls_stream, "_udp2", "_udp2", username, password).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn test_masque_udp_path_and_capsule_roundtrip() {
        let v4 = ProxyTargetAddr::Ip("8.8.8.8:53".parse().unwrap());
        assert_eq!(build_masque_udp_path(&v4), "/.well-known/masque/udp/8.8.8.8/53/");

        let v6 = ProxyTargetAddr::Ip("[2001:4860:4860::8888]:443".parse().unwrap());
        assert_eq!(
            build_masque_udp_path(&v6),
            "/.well-known/masque/udp/2001%3A4860%3A4860%3A%3A8888/443/"
        );

        let payload = vec![0xaa; 300];
        let cap = encode_masque_datagram_capsule(&payload);
        let (decoded, used) = decode_masque_datagram_capsule(&cap).unwrap();
        assert_eq!(used, cap.len());
        assert_eq!(decoded, payload);

        // SEC-C06 / overflow regression: max 62-bit QUIC varint length must return None cleanly without wraparound.
        let malicious_cap = [0x00u8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert!(decode_masque_datagram_capsule(&malicious_cap).is_none());

        // Learned path cache must partition `skip_verify=true` from `skip_verify=false`.
        let sa: SocketAddr = "203.0.113.10:443".parse().unwrap();
        let map = TRUSTTUNNEL_LEARNED_PATHS.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
        map.lock()
            .unwrap()
            .insert((sa, "203.0.113.10".to_string(), true), LearnedTtPath::VpnEndpointSni);
        assert_eq!(
            map.lock().unwrap().get(&(sa, "203.0.113.10".to_string(), false)),
            None
        );
    }

    #[test]
    fn test_rfc9204_qpack_and_rfc7541_huffman_status_decoder() {
        // Static indexed `:status = 200` (index 25 => 0xc0 | 25 = 0xd9)
        assert_eq!(qpack_decode_status_code(&[0x00, 0x00, 0xd9]), Some(200));
        // Static name ref `:status` (index 25 => 0x50 | 15 = 0x5f, 10) + plain "233" (`0x03, b'2', b'3', b'3'`)
        assert_eq!(
            qpack_decode_status_code(&[0x00, 0x00, 0x5f, 10, 0x03, b'2', b'3', b'3']),
            Some(233)
        );
        // Static name ref `:status` + RFC 7541 Huffman "233" (`[0x83, 0x13, 0x2c, 0xff]`)
        assert_eq!(
            qpack_decode_status_code(&[0x00, 0x00, 0x5f, 10, 0x83, 0x13, 0x2c, 0xff]),
            Some(233)
        );
        // Literal name `:status` + Huffman "407" (`[0x82, 0x64, 0xbe]`: '4'=010100(6), '0'=00000(5), '7'=11110(6? -> 0x1f=6b: 011111))
        let mut lit_407 = vec![0x00, 0x00];
        qpack_encode_literal(&mut lit_407, ":status", "407");
        assert_eq!(qpack_decode_status_code(&lit_407), Some(407));
    }

    #[test]
    fn test_trusttunnel_udp2_ip16_and_packet_wire_format() {
        let src: SocketAddr = "198.18.0.2:53210".parse().unwrap();
        let dst4: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let c2s = encode_trusttunnel_udp2_c2s(src, dst4, "hajimi", b"DNS_QUERY");
        assert_eq!(u32::from_be_bytes([c2s[0], c2s[1], c2s[2], c2s[3]]) as usize, 36 + 1 + 6 + 9);

        let mut s2c = Vec::new();
        let s2c_len: u32 = 36 + 8;
        s2c.extend_from_slice(&s2c_len.to_be_bytes());
        s2c.extend_from_slice(&encode_trusttunnel_ip16(dst4.ip()));
        s2c.extend_from_slice(&dst4.port().to_be_bytes());
        s2c.extend_from_slice(&encode_trusttunnel_ip16(src.ip()));
        s2c.extend_from_slice(&src.port().to_be_bytes());
        s2c.extend_from_slice(b"DNS_RESP");

        let (payload, parsed_src) = decode_trusttunnel_udp2_s2c(&mut s2c).unwrap().unwrap();
        assert_eq!(parsed_src, dst4);
        assert_eq!(payload, b"DNS_RESP");
        assert!(s2c.is_empty());

        let lo6 = encode_trusttunnel_ip16(IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(decode_trusttunnel_ip16(&lo6), IpAddr::V6(Ipv6Addr::LOCALHOST));
    }

    #[tokio::test]
    async fn test_trusttunnel_h2_and_http1_connect_with_basic_auth() {
        let (c_io, s_io) = tokio::io::duplex(65536);
        let srv = tokio::spawn(async move {
            let mut conn = h2::server::handshake(s_io).await.unwrap();
            let (req, mut respond) = conn.accept().await.unwrap().unwrap();
            tokio::spawn(async move {
                while let Some(Ok(_)) = conn.accept().await {}
            });
            assert_eq!(req.method(), http::Method::CONNECT);
            assert_eq!(req.uri().to_string(), "target.internal:443");
            assert!(req.headers().get("user-agent").is_some());
            assert_eq!(
                req.headers().get("proxy-authorization").unwrap().to_str().unwrap(),
                format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("alice:s3cr3t"))
            );
            let resp = http::Response::builder().status(200).body(()).unwrap();
            let mut send = respond.send_response(resp, false).unwrap();
            let mut body = req.into_body();
            let chunk = body.data().await.unwrap().unwrap();
            assert_eq!(&chunk[..], b"HELLO_TT");
            send.send_data(bytes::Bytes::from_static(b"WORLD_TT"), true).unwrap();
        });

        let target = ProxyTargetAddr::Domain("target.internal".to_string(), 443);
        let mut s = establish_trusttunnel_h2(Box::new(c_io), Some("alice"), Some("s3cr3t"), &target)
            .await
            .unwrap();
        s.write_all(b"HELLO_TT").await.unwrap();
        s.flush().await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"WORLD_TT");
        srv.await.unwrap();

        // Also verify HTTP/1.1 CONNECT fallback with pipelined server greeting
        let (c1, mut s1) = tokio::io::duplex(65536);
        let srv1 = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let n = s1.read(&mut buf).await.unwrap();
            let req_s = String::from_utf8_lossy(&buf[..n]);
            assert!(req_s.starts_with("CONNECT target.internal:443 HTTP/1.1\r\n"));
            assert!(req_s.contains("Proxy-Authorization: Basic "));
            s1.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nFIRST_BYTES")
                .await
                .unwrap();
            let mut body = [0u8; 8];
            s1.read_exact(&mut body).await.unwrap();
            assert_eq!(&body, b"PING_H1!");
            s1.write_all(b"_TAIL").await.unwrap();
            s1.shutdown().await.unwrap();
        });
        let mut h1 =
            open_trusttunnel_http1_connect_authority(Box::new(c1), "target.internal:443", "hajimi-desktop", Some("alice"), Some("s3cr3t"))
                .await
                .unwrap();
        h1.write_all(b"PING_H1!").await.unwrap();
        h1.flush().await.unwrap();
        let mut got1 = Vec::new();
        h1.read_to_end(&mut got1).await.unwrap();
        assert_eq!(got1, b"FIRST_BYTES_TAIL");
        srv1.await.unwrap();

        // Verify cleartext `http-proxy-plain` segmented CONNECT & `_udp2` negative cache
        let ep: SocketAddr = "198.51.100.77:20028".parse().unwrap();
        assert!(!is_trusttunnel_udp2_unsupported(ep, true));
        mark_trusttunnel_udp2_unsupported(ep, true);
        assert!(is_trusttunnel_udp2_unsupported(ep, true));
        assert!(!is_trusttunnel_udp2_unsupported(ep, false));

        let (cp, mut sp) = tokio::io::duplex(65536);
        let srv_p = tokio::spawn(async move {
            let mut req_acc = Vec::new();
            let mut tmp = [0u8; 128];
            while !req_acc.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sp.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                req_acc.extend_from_slice(&tmp[..n]);
            }
            let req_s = String::from_utf8_lossy(&req_acc);
            assert!(req_s.starts_with("CONNECT www.youtube.com:443 HTTP/1.1\r\n"));
            sp.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await.unwrap();
            sp.shutdown().await.unwrap();
        });
        let _hp = open_trusttunnel_http1_connect_authority(
            Box::new(cp),
            "www.youtube.com:443",
            "http-proxy-plain",
            Some("hajimi"),
            Some("secret"),
        )
        .await
        .unwrap();
        srv_p.await.unwrap();

        // Verify learned HTTP/1.1 lock-free fast path & warm idle TLS socket consumption + active guard RAII
        let h1_key: PoolKey = ("198.51.100.88:20028".parse().unwrap(), "tt.example".to_string(), true, 0);
        assert!(!is_trusttunnel_h1_endpoint(&h1_key));
        mark_trusttunnel_h1_endpoint(&h1_key);
        assert!(is_trusttunnel_h1_endpoint(&h1_key));

        let (warm_c, mut warm_s) = tokio::io::duplex(16384);
        push_idle_tt_h1_tls(h1_key.clone(), Box::new(warm_c));
        let srv_warm = tokio::spawn(async move {
            let mut req_buf = [0u8; 512];
            let n = warm_s.read(&mut req_buf).await.unwrap();
            let s = String::from_utf8_lossy(&req_buf[..n]);
            assert!(s.starts_with("CONNECT fast.example:443 HTTP/1.1\r\n"));
            warm_s
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nOK_WARM")
                .await
                .unwrap();
            warm_s.shutdown().await.unwrap();
        });
        let udp2_err = match dial_trusttunnel_h1_fast(&h1_key, None, "_udp2", "_udp2", None, None).await {
            Ok(_) => panic!("expected _udp2 Unsupported on H1 endpoint"),
            Err(e) => e,
        };
        assert_eq!(udp2_err.kind(), io::ErrorKind::Unsupported);

        let mut fast_s = dial_trusttunnel_h1_fast(
            &h1_key,
            None,
            "fast.example:443",
            "hajimi-desktop",
            Some("alice"),
            Some("s3cr3t"),
        )
        .await
        .unwrap();
        let mut warm_out = Vec::new();
        fast_s.read_to_end(&mut warm_out).await.unwrap();
        assert_eq!(warm_out, b"OK_WARM");
        srv_warm.await.unwrap();

        let active_cnt = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (gc, _gs) = tokio::io::duplex(1024);
        let guarded = TtActiveGuardStream::wrap(Box::new(gc), active_cnt.clone());
        assert_eq!(active_cnt.load(std::sync::atomic::Ordering::Relaxed), 1);
        drop(guarded);
        assert_eq!(active_cnt.load(std::sync::atomic::Ordering::Relaxed), 0);
    }
}
