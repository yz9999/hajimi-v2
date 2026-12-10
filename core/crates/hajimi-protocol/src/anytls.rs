//! Pure-Rust AnyTLS v2 Wire Protocol (`anytls/anytls-go` Official Specification Compliant).
//! Reference: `https://github.com/anytls/anytls-go/blob/main/docs/protocol.md`
//! Implements:
//! - Authentication preface: `[SHA256(password) (32B) | padding0_len (2B BE) | padding0]`
//! - Dynamic `PaddingScheme` parser & per-endpoint `CMD_UPDATE_PADDING (6)` cache (`stop=8`, `0=..`, `1=..`, `2=400-500,c,...`)
//! - Packet-1 (`cmdSettings + cmdSYN + cmdPSH + cmdWaste`) & Packet-2 TLS-in-TLS ClientHello record splitting
//! - `CMD_SYNACK (7)` error payload detection & immediate `CMD_HEART_REQ (8)` -> `CMD_HEART_RESP (9)` keepalive
//! - `sing-box` `sp.v2.udp-over-tcp.arpa` (`UoT v2`) UDP framing codec for native AnyTLS UDP relay

use crate::carriers::{build_tls_connector, dial_protected_tcp, parse_tls_server_name, BoxedByteStream};
use crate::connector::ProxyTargetAddr;
use md5::{Digest as Md5Digest, Md5};
use parking_lot::Mutex;
use rand::Rng;
use sha2::Sha256;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, Mutex as AsyncMutex};

pub const CMD_WASTE: u8 = 0;
pub const CMD_SYN: u8 = 1;
pub const CMD_PSH: u8 = 2;
pub const CMD_FIN: u8 = 3;
pub const CMD_SETTINGS: u8 = 4;
pub const CMD_ALERT: u8 = 5;
pub const CMD_UPDATE_PADDING: u8 = 6;
pub const CMD_SYNACK: u8 = 7;
pub const CMD_HEART_REQ: u8 = 8;
pub const CMD_HEART_RESP: u8 = 9;
pub const CMD_SERVER_SETTINGS: u8 = 10;

/// Magic destination domain for `sing-box` UDP-over-TCP v2 per `anytls-go/docs/protocol.md`.
pub const ANYTLS_UOT_V2_MAGIC_DOMAIN: &str = "sp.v2.udp-over-tcp.arpa";

pub const DEFAULT_PADDING_SCHEME: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

static ANYTLS_SCHEME_CACHE: OnceLock<Mutex<HashMap<String, ParsedPaddingScheme>>> = OnceLock::new();

#[derive(Debug, Clone)]
pub enum PaddingStep {
    Range(usize, usize),
    CheckEmpty,
}

#[derive(Debug, Clone)]
pub struct ParsedPaddingScheme {
    pub raw_md5: String,
    pub stop: usize,
    pub rules: HashMap<usize, Vec<PaddingStep>>,
}

impl ParsedPaddingScheme {
    pub fn parse(raw: &str) -> Self {
        let mut md5 = Md5::new();
        md5.update(raw.as_bytes());
        let raw_md5 = hex::encode(md5.finalize());

        let mut stop = 8usize;
        let mut rules: HashMap<usize, Vec<PaddingStep>> = HashMap::new();
        for token in raw.split(|c: char| c == '\n' || c == '\r' || c == ' ') {
            let line = token.trim();
            if line.is_empty() {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                let val = v.trim();
                if key == "stop" {
                    stop = val.parse::<usize>().unwrap_or(8).clamp(1, 32);
                } else if let Ok(pkt_idx) = key.parse::<usize>() {
                    let mut steps = Vec::new();
                    for part in val.split(',') {
                        let p = part.trim();
                        if p == "c" {
                            steps.push(PaddingStep::CheckEmpty);
                        } else if let Some((lo_s, hi_s)) = p.split_once('-') {
                            let lo = lo_s.trim().parse::<usize>().unwrap_or(30).min(8192);
                            let hi = hi_s.trim().parse::<usize>().unwrap_or(lo).max(lo).min(8192);
                            steps.push(PaddingStep::Range(lo, hi));
                        }
                    }
                    if !steps.is_empty() {
                        rules.insert(pkt_idx, steps);
                    }
                }
            }
        }
        Self { raw_md5, stop, rules }
    }

    pub fn sample_padding0(&self) -> u16 {
        if let Some(steps) = self.rules.get(&0) {
            for s in steps {
                if let PaddingStep::Range(lo, hi) = *s {
                    let v = if hi > lo {
                        rand::thread_rng().gen_range(lo..=hi)
                    } else {
                        lo
                    };
                    return v.min(2048) as u16;
                }
            }
        }
        30
    }

    pub fn sample_pkt1_target(&self) -> usize {
        if let Some(steps) = self.rules.get(&1) {
            for s in steps {
                if let PaddingStep::Range(lo, hi) = *s {
                    return if hi > lo {
                        rand::thread_rng().gen_range(lo..=hi)
                    } else {
                        lo
                    };
                }
            }
        }
        160
    }
}

pub fn cached_scheme_for_endpoint(endpoint_key: &str) -> ParsedPaddingScheme {
    let cache = ANYTLS_SCHEME_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(s) = cache.lock().get(endpoint_key).cloned() {
        return s;
    }
    ParsedPaddingScheme::parse(DEFAULT_PADDING_SCHEME)
}

fn store_scheme_for_endpoint(endpoint_key: &str, new_raw: &str) {
    if endpoint_key.is_empty() || new_raw.len() > 4096 {
        return;
    }
    let parsed = ParsedPaddingScheme::parse(new_raw);
    let cache = ANYTLS_SCHEME_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut g = cache.lock();
    if g.len() >= 128 {
        g.clear();
    }
    g.insert(endpoint_key.to_string(), parsed);
}

pub fn encode_anytls_frame(cmd: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len().min(u16::MAX as usize);
    let mut out = Vec::with_capacity(7 + len);
    out.push(cmd);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out.extend_from_slice(&payload[..len]);
    out
}

pub fn default_padding_md5() -> String {
    ParsedPaddingScheme::parse(DEFAULT_PADDING_SCHEME).raw_md5
}

/// Encodes a `sing-box` UDP-over-TCP v2 non-connect datagram (`ATYP: 0x00=IPv4, 0x01=IPv6, 0x02=Domain | Port(2B BE) | Len(2B BE) | Data`).
pub fn encode_uot_v2_datagram(target: &ProxyTargetAddr, payload: &[u8], include_req_hdr: bool) -> Vec<u8> {
    let plen = payload.len().min(u16::MAX as usize);
    let mut out = Vec::with_capacity(32 + plen);
    if include_req_hdr {
        // UoT v2 stream request header: [isConnect = 0x00 | SOCKS5 ATYP(target)]
        out.push(0x00);
        target.encode_socks_addr(&mut out);
    }
    match target {
        ProxyTargetAddr::Ip(SocketAddr::V4(v4)) => {
            out.push(0x00); // UoT ATYP IPv4 = 0x00
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        ProxyTargetAddr::Ip(SocketAddr::V6(v6)) => {
            out.push(0x01); // UoT ATYP IPv6 = 0x01
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
        ProxyTargetAddr::Domain(d, port) => {
            let db = d.as_bytes();
            let dlen = db.len().min(255);
            out.push(0x02); // UoT ATYP Domain = 0x02
            out.push(dlen as u8);
            out.extend_from_slice(&db[..dlen]);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    out.extend_from_slice(&(plen as u16).to_be_bytes());
    out.extend_from_slice(&payload[..plen]);
    out
}

/// Decodes a `sing-box` UDP-over-TCP v2 non-connect datagram from `buf`.
pub fn decode_uot_v2_datagram(buf: &mut Vec<u8>) -> io::Result<Option<(Vec<u8>, ProxyTargetAddr)>> {
    if buf.len() < 9 {
        return Ok(None);
    }
    let (target, hdr_len) = match buf[0] {
        0x00 => {
            if buf.len() < 9 {
                return Ok(None);
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            (ProxyTargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 7usize)
        }
        0x01 => {
            if buf.len() < 21 {
                return Ok(None);
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&buf[1..17]);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            (ProxyTargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port)), 19usize)
        }
        0x02 => {
            let dlen = buf[1] as usize;
            if buf.len() < 2 + dlen + 4 {
                return Ok(None);
            }
            let dom = String::from_utf8_lossy(&buf[2..2 + dlen]).into_owned();
            let port = u16::from_be_bytes([buf[2 + dlen], buf[3 + dlen]]);
            (ProxyTargetAddr::Domain(dom, port), 4 + dlen)
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("UoT v2 invalid ATYP 0x{other:02x}"),
            ));
        }
    };
    let dlen = u16::from_be_bytes([buf[hdr_len], buf[hdr_len + 1]]) as usize;
    if buf.len() < hdr_len + 2 + dlen {
        return Ok(None);
    }
    let payload = buf[hdr_len + 2..hdr_len + 2 + dlen].to_vec();
    buf.drain(..hdr_len + 2 + dlen);
    Ok(Some((payload, target)))
}

pub async fn establish_anytls_stream(
    inner: BoxedByteStream,
    password: &str,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    establish_anytls_stream_for_endpoint(inner, "", password, target).await
}

pub async fn establish_anytls_stream_for_endpoint(
    inner: BoxedByteStream,
    endpoint_key: &str,
    password: &str,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    establish_anytls_stream_versioned(inner, endpoint_key, password, 2, target).await
}

pub async fn establish_anytls_stream_versioned(
    inner: BoxedByteStream,
    endpoint_key: &str,
    password: &str,
    version: u8,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    establish_anytls_stream_versioned_with_init(inner, endpoint_key, password, version, target, &[]).await
}

pub async fn establish_anytls_stream_versioned_with_init(
    mut inner: BoxedByteStream,
    endpoint_key: &str,
    password: &str,
    version: u8,
    target: &ProxyTargetAddr,
    initial_payload: &[u8],
) -> io::Result<BoxedByteStream> {
    let scheme = cached_scheme_for_endpoint(endpoint_key);
    let is_v1 = version == 1;

    // 1. Authentication preface (Packet 0): SHA256(password) + 2B BE pad_len + padding0
    let mut sha = Sha256::new();
    Md5Digest::update(&mut sha, password.as_bytes());
    let pwd_hash = Md5Digest::finalize(sha);

    let auth_pad_len: u16 = if is_v1 { 0 } else { scheme.sample_padding0() };
    let mut wire_init = Vec::with_capacity(34 + (auth_pad_len as usize) + 512 + initial_payload.len().min(32768));
    wire_init.extend_from_slice(&pwd_hash);
    wire_init.extend_from_slice(&auth_pad_len.to_be_bytes());
    wire_init.resize(wire_init.len() + (auth_pad_len as usize), 0);

    // 2. Packet 1: AnyTLS v2 sends cmdSettings(stream=0) + cmdSYN(1) + cmdPSH(1, addr [+ init]) + cmdWaste;
    // historical AnyTLS v1 omits cmdSettings and sends cmdSYN(1) + cmdPSH(1, addr [+ init]).
    let pkt1_start = wire_init.len();
    if !is_v1 {
        let settings_str = format!(
            "v=2\nclient=hajimi-desktop/{}\npadding-md5={}",
            env!("CARGO_PKG_VERSION"),
            scheme.raw_md5
        );
        wire_init.extend_from_slice(&encode_anytls_frame(CMD_SETTINGS, 0, settings_str.as_bytes()));
    }
    wire_init.extend_from_slice(&encode_anytls_frame(CMD_SYN, 1, &[]));

    let init_head = initial_payload.len().min(16384);
    let mut addr_and_init = Vec::with_capacity(64 + init_head);
    target.encode_socks_addr(&mut addr_and_init);
    if init_head > 0 {
        addr_and_init.extend_from_slice(&initial_payload[..init_head]);
    }
    wire_init.extend_from_slice(&encode_anytls_frame(CMD_PSH, 1, &addr_and_init));
    let mut rem_init = &initial_payload[init_head..];
    while !rem_init.is_empty() {
        let take = rem_init.len().min(32768);
        wire_init.extend_from_slice(&encode_anytls_frame(CMD_PSH, 1, &rem_init[..take]));
        rem_init = &rem_init[take..];
    }

    let pkt1_cur = wire_init.len() - pkt1_start;
    let pkt1_target = scheme.sample_pkt1_target();
    if pkt1_target > pkt1_cur + 7 {
        let waste_len = pkt1_target - pkt1_cur - 7;
        wire_init.extend_from_slice(&encode_anytls_frame(CMD_WASTE, 0, &vec![0u8; waste_len]));
    }

    inner.write_all(&wire_init).await?;
    inner.flush().await?;

    Ok(Box::new(AnyTlsStream {
        inner,
        endpoint_key: endpoint_key.to_string(),
        scheme,
        pkt_seq: 2,
        stream_id: 1,
        rx_raw: Vec::with_capacity(16384),
        rx_plain: Vec::new(),
        rx_pos: 0,
        tx_buf: Vec::new(),
        tx_pos: 0,
        eof: false,
    }))
}

pub struct AnyTlsStream {
    inner: BoxedByteStream,
    endpoint_key: String,
    scheme: ParsedPaddingScheme,
    pkt_seq: usize,
    stream_id: u32,
    rx_raw: Vec<u8>,
    rx_plain: Vec<u8>,
    rx_pos: usize,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    eof: bool,
}

impl AnyTlsStream {
    fn encode_shaped_psh(&mut self, src: &[u8]) -> Vec<u8> {
        let seq = self.pkt_seq;
        self.pkt_seq = self.pkt_seq.saturating_add(1);

        if seq < self.scheme.stop {
            if let Some(steps) = self.scheme.rules.get(&seq).cloned() {
                let mut out = Vec::with_capacity(src.len() + 256);
                let mut cursor = 0usize;
                for step in steps {
                    match step {
                        PaddingStep::CheckEmpty => {
                            if cursor >= src.len() {
                                break;
                            }
                        }
                        PaddingStep::Range(lo, hi) => {
                            let target_sz = if hi > lo {
                                rand::thread_rng().gen_range(lo..=hi)
                            } else {
                                lo
                            };
                            let usable = target_sz.saturating_sub(7).max(1);
                            if cursor < src.len() {
                                let take = (src.len() - cursor).min(usable);
                                out.extend_from_slice(&encode_anytls_frame(
                                    CMD_PSH,
                                    self.stream_id,
                                    &src[cursor..cursor + take],
                                ));
                                cursor += take;
                                if take + 7 < target_sz {
                                    let pad = (target_sz - take - 7).saturating_sub(7);
                                    if pad > 0 {
                                        out.extend_from_slice(&encode_anytls_frame(
                                            CMD_WASTE,
                                            0,
                                            &vec![0u8; pad],
                                        ));
                                    }
                                }
                            } else {
                                out.extend_from_slice(&encode_anytls_frame(
                                    CMD_WASTE,
                                    0,
                                    &vec![0u8; usable],
                                ));
                            }
                        }
                    }
                }
                if cursor < src.len() {
                    out.extend_from_slice(&encode_anytls_frame(CMD_PSH, self.stream_id, &src[cursor..]));
                }
                return out;
            }
        }
        encode_anytls_frame(CMD_PSH, self.stream_id, src)
    }

    fn drain_tx_buf_opportunistic(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        let mut wrote_any = false;
        while self.tx_pos < self.tx_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.tx_buf[self.tx_pos..]) {
                Poll::Ready(Ok(0)) => return Err(io::ErrorKind::WriteZero.into()),
                Poll::Ready(Ok(n)) => {
                    self.tx_pos += n;
                    wrote_any = true;
                }
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Pending => break,
            }
        }
        if self.tx_pos == self.tx_buf.len() && !self.tx_buf.is_empty() {
            self.tx_buf.clear();
            self.tx_pos = 0;
        }
        if wrote_any {
            let _ = Pin::new(&mut self.inner).poll_flush(cx);
        }
        Ok(())
    }

    fn try_parse_frames(&mut self) -> io::Result<bool> {
        let mut produced = false;
        while self.rx_raw.len() >= 7 {
            let cmd = self.rx_raw[0];
            let sid = u32::from_be_bytes([self.rx_raw[1], self.rx_raw[2], self.rx_raw[3], self.rx_raw[4]]);
            let flen = u16::from_be_bytes([self.rx_raw[5], self.rx_raw[6]]) as usize;
            if self.rx_raw.len() < 7 + flen {
                break;
            }
            let payload = self.rx_raw[7..7 + flen].to_vec();
            self.rx_raw.drain(..7 + flen);

            match cmd {
                CMD_PSH if sid == self.stream_id => {
                    if !payload.is_empty() {
                        self.rx_plain.extend_from_slice(&payload);
                        produced = true;
                    }
                }
                CMD_FIN if sid == self.stream_id => {
                    self.eof = true;
                    produced = true;
                }
                CMD_SYNACK if sid == self.stream_id => {
                    // Per anytls-go v2 spec: empty data = stream dial succeeded; non-empty = remote dial error!
                    if !payload.is_empty() {
                        let msg = String::from_utf8_lossy(&payload).into_owned();
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            format!("AnyTLS remote dial rejected (SYNACK): {msg}"),
                        ));
                    }
                }
                CMD_UPDATE_PADDING => {
                    if let Ok(scheme_txt) = std::str::from_utf8(&payload) {
                        store_scheme_for_endpoint(&self.endpoint_key, scheme_txt);
                        self.scheme = ParsedPaddingScheme::parse(scheme_txt);
                    }
                }
                CMD_ALERT => {
                    let msg = String::from_utf8_lossy(&payload).into_owned();
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        format!("AnyTLS alert: {msg}"),
                    ));
                }
                CMD_HEART_REQ => {
                    let resp = encode_anytls_frame(CMD_HEART_RESP, sid, &payload);
                    self.tx_buf.extend_from_slice(&resp);
                }
                CMD_WASTE | CMD_SERVER_SETTINGS | CMD_HEART_RESP => {}
                _ => {}
            }
        }
        Ok(produced)
    }
}

impl AsyncRead for AnyTlsStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.tx_pos < self.tx_buf.len() {
                self.drain_tx_buf_opportunistic(cx)?;
            }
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
            if self.try_parse_frames()? {
                if self.tx_pos < self.tx_buf.len() {
                    self.drain_tx_buf_opportunistic(cx)?;
                }
                continue;
            }
            if self.tx_pos < self.tx_buf.len() {
                self.drain_tx_buf_opportunistic(cx)?;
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

impl AsyncWrite for AnyTlsStream {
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
        let take = src.len().min(32768);
        self.tx_buf = self.encode_shaped_psh(&src[..take]);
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
        if self.tx_buf.is_empty() {
            self.tx_buf = encode_anytls_frame(CMD_FIN, self.stream_id, &[]);
        }
        while self.tx_pos < self.tx_buf.len() {
            let s = &mut *self;
            match Pin::new(&mut s.inner).poll_write(cx, &s.tx_buf[s.tx_pos..]) {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => s.tx_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_buf.clear();
        self.tx_pos = 0;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ============================================================================
// AnyTLS v2 Multiplexed Striped Session Pool (`anytls-go/proxy/session/client.go`)
// ============================================================================
const ANYTLS_MUX_MAX_STRIPES: usize = 4;
const ANYTLS_MUX_STREAMS_PER_STRIPE: usize = 4;
const ANYTLS_FLOW_TX_HIGH_WATER: usize = 1024 * 1024;
const ANYTLS_FLOW_TX_LOW_WATER: usize = 512 * 1024;

type AnyTlsPoolKey = (SocketAddr, String, [u8; 32], bool, u32);

enum AnyTlsWriterCmd {
    OpenStream {
        sid: u32,
        first_psh: Vec<u8>,
        extra_chunks: Vec<Vec<u8>>,
    },
    Data {
        sid: u32,
        data: Vec<u8>,
        tx_queued: Arc<AtomicUsize>,
        tx_waker: Arc<Mutex<Option<Waker>>>,
    },
    Fin {
        sid: u32,
    },
    RawFrame(Vec<u8>),
    Shutdown,
}

type AnyTlsStreamRxMap = Mutex<HashMap<u32, mpsc::Sender<io::Result<Vec<u8>>>>>;

pub struct AnyTlsMuxSession {
    id: u64,
    next_sid: AtomicU32,
    active_streams: Arc<AtomicUsize>,
    alive: Arc<AtomicBool>,
    tx_cmd: mpsc::UnboundedSender<AnyTlsWriterCmd>,
    streams: Arc<AnyTlsStreamRxMap>,
}

static ANYTLS_SESSION_SEQ: AtomicU64 = AtomicU64::new(1);
static ANYTLS_MUX_POOL: OnceLock<Mutex<HashMap<AnyTlsPoolKey, Vec<Arc<AnyTlsMuxSession>>>>> = OnceLock::new();
static ANYTLS_MUX_DIAL_LOCKS: OnceLock<Mutex<HashMap<AnyTlsPoolKey, Arc<AsyncMutex<()>>>>> = OnceLock::new();

pub fn shutdown_anytls_pools() {
    if let Some(pool) = ANYTLS_MUX_POOL.get() {
        let mut g = pool.lock();
        for (_, list) in g.drain() {
            for sess in list {
                sess.alive.store(false, Ordering::Release);
                let _ = sess.tx_cmd.send(AnyTlsWriterCmd::Shutdown);
            }
        }
    }
}

fn evict_anytls_session(key: &AnyTlsPoolKey, session_id: u64) {
    if let Some(pool) = ANYTLS_MUX_POOL.get() {
        let mut g = pool.lock();
        if let Some(list) = g.get_mut(key) {
            list.retain(|s| s.id != session_id && s.alive.load(Ordering::Acquire));
            if list.is_empty() {
                g.remove(key);
            }
        }
    }
}

fn encode_shaped_session_psh(
    scheme: &ParsedPaddingScheme,
    pkt_seq: &mut usize,
    stream_id: u32,
    src: &[u8],
) -> Vec<u8> {
    let seq = *pkt_seq;
    *pkt_seq = pkt_seq.saturating_add(1);

    if seq < scheme.stop {
        if let Some(steps) = scheme.rules.get(&seq) {
            let mut out = Vec::with_capacity(src.len() + 256);
            let mut cursor = 0usize;
            for step in steps {
                match *step {
                    PaddingStep::CheckEmpty => {
                        if cursor >= src.len() {
                            break;
                        }
                    }
                    PaddingStep::Range(lo, hi) => {
                        let target_sz = if hi > lo {
                            rand::thread_rng().gen_range(lo..=hi)
                        } else {
                            lo
                        };
                        let usable = target_sz.saturating_sub(7).max(1);
                        if cursor < src.len() {
                            let take = (src.len() - cursor).min(usable);
                            out.extend_from_slice(&encode_anytls_frame(
                                CMD_PSH,
                                stream_id,
                                &src[cursor..cursor + take],
                            ));
                            cursor += take;
                            if take + 7 < target_sz {
                                let pad = (target_sz - take - 7).saturating_sub(7);
                                if pad > 0 {
                                    out.extend_from_slice(&encode_anytls_frame(
                                        CMD_WASTE,
                                        0,
                                        &vec![0u8; pad],
                                    ));
                                }
                            }
                        } else {
                            out.extend_from_slice(&encode_anytls_frame(
                                CMD_WASTE,
                                0,
                                &vec![0u8; usable],
                            ));
                        }
                    }
                }
            }
            if cursor < src.len() {
                out.extend_from_slice(&encode_anytls_frame(CMD_PSH, stream_id, &src[cursor..]));
            }
            return out;
        }
    }
    encode_anytls_frame(CMD_PSH, stream_id, src)
}

impl AnyTlsMuxSession {
    /// Establishes a multiplexed AnyTLS v2 session over `inner` AND opens `stream_id = 1` in the same
    /// Packet 0 + Packet 1 initial flight (`0 extra RTT`), returning `(session, first_stream)`.
    pub async fn establish_over_stream(
        mut inner: BoxedByteStream,
        endpoint_key: &str,
        pwd_hash: &[u8; 32],
        pool_key_cleanup: Option<AnyTlsPoolKey>,
        target: &ProxyTargetAddr,
        initial_payload: &[u8],
    ) -> io::Result<(Arc<Self>, BoxedByteStream)> {
        let initial_scheme = cached_scheme_for_endpoint(endpoint_key);
        let auth_pad_len: u16 = initial_scheme.sample_padding0();
        let init_head = initial_payload.len().min(16384);

        let mut wire_init = Vec::with_capacity(34 + (auth_pad_len as usize) + 512 + init_head);
        wire_init.extend_from_slice(pwd_hash);
        wire_init.extend_from_slice(&auth_pad_len.to_be_bytes());
        wire_init.resize(wire_init.len() + (auth_pad_len as usize), 0);

        let pkt1_start = wire_init.len();
        let settings_str = format!(
            "v=2\nclient=hajimi-desktop/{}\npadding-md5={}",
            env!("CARGO_PKG_VERSION"),
            initial_scheme.raw_md5
        );
        wire_init.extend_from_slice(&encode_anytls_frame(CMD_SETTINGS, 0, settings_str.as_bytes()));
        wire_init.extend_from_slice(&encode_anytls_frame(CMD_SYN, 1, &[]));

        let mut addr_and_init = Vec::with_capacity(64 + init_head);
        target.encode_socks_addr(&mut addr_and_init);
        if init_head > 0 {
            addr_and_init.extend_from_slice(&initial_payload[..init_head]);
        }
        wire_init.extend_from_slice(&encode_anytls_frame(CMD_PSH, 1, &addr_and_init));

        let mut rem_init = &initial_payload[init_head..];
        while !rem_init.is_empty() {
            let take = rem_init.len().min(32768);
            wire_init.extend_from_slice(&encode_anytls_frame(CMD_PSH, 1, &rem_init[..take]));
            rem_init = &rem_init[take..];
        }

        let pkt1_cur = wire_init.len() - pkt1_start;
        let pkt1_target = initial_scheme.sample_pkt1_target();
        if pkt1_target > pkt1_cur + 7 {
            let waste_len = pkt1_target - pkt1_cur - 7;
            wire_init.extend_from_slice(&encode_anytls_frame(CMD_WASTE, 0, &vec![0u8; waste_len]));
        }

        inner.write_all(&wire_init).await?;
        inner.flush().await?;

        let (mut rh, mut wh) = tokio::io::split(inner);
        let (tx_cmd, mut rx_cmd) = mpsc::unbounded_channel::<AnyTlsWriterCmd>();
        let streams: Arc<AnyTlsStreamRxMap> = Arc::new(Mutex::new(HashMap::new()));
        let (s1_tx, s1_rx) = mpsc::channel(256);
        streams.lock().insert(1, s1_tx);

        let session_id = ANYTLS_SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
        let active_streams = Arc::new(AtomicUsize::new(1));
        let alive = Arc::new(AtomicBool::new(true));
        let shared_scheme = Arc::new(Mutex::new(initial_scheme));

        // Spawn session writer + 25s keepalive / 45s idle reaper
        let alive_w = alive.clone();
        let active_w = active_streams.clone();
        let scheme_w = shared_scheme.clone();
        let cleanup_w = pool_key_cleanup.clone();
        tokio::spawn(async move {
            let mut pkt_seq: usize = 2;
            let mut last_io = Instant::now();
            let mut batch_wire = Vec::with_capacity(65536);

            loop {
                tokio::select! {
                    maybe_cmd = rx_cmd.recv() => {
                        let Some(first) = maybe_cmd else { break };
                        batch_wire.clear();
                        let mut cur = first;
                        let mut should_quit = false;
                        let mut drained_cmds = 0usize;
                        loop {
                            match cur {
                                AnyTlsWriterCmd::OpenStream { sid, first_psh, extra_chunks } => {
                                    batch_wire.extend_from_slice(&encode_anytls_frame(CMD_SYN, sid, &[]));
                                    let sch = scheme_w.lock().clone();
                                    batch_wire.extend_from_slice(&encode_shaped_session_psh(&sch, &mut pkt_seq, sid, &first_psh));
                                    for c in extra_chunks {
                                        batch_wire.extend_from_slice(&encode_shaped_session_psh(&sch, &mut pkt_seq, sid, &c));
                                    }
                                }
                                AnyTlsWriterCmd::Data { sid, data, tx_queued, tx_waker } => {
                                    let len = data.len();
                                    let sch = scheme_w.lock().clone();
                                    batch_wire.extend_from_slice(&encode_shaped_session_psh(&sch, &mut pkt_seq, sid, &data));
                                    let prev = tx_queued.fetch_sub(len, Ordering::AcqRel);
                                    if prev.saturating_sub(len) < ANYTLS_FLOW_TX_LOW_WATER {
                                        if let Some(w) = tx_waker.lock().take() {
                                            w.wake();
                                        }
                                    }
                                }
                                AnyTlsWriterCmd::Fin { sid } => {
                                    batch_wire.extend_from_slice(&encode_anytls_frame(CMD_FIN, sid, &[]));
                                }
                                AnyTlsWriterCmd::RawFrame(raw) => {
                                    batch_wire.extend_from_slice(&raw);
                                }
                                AnyTlsWriterCmd::Shutdown => {
                                    should_quit = true;
                                    break;
                                }
                            }
                            drained_cmds += 1;
                            if should_quit || drained_cmds >= 32 || batch_wire.len() >= 131_072 {
                                break;
                            }
                            match rx_cmd.try_recv() {
                                Ok(next) => cur = next,
                                Err(_) => break,
                            }
                        }
                        if !batch_wire.is_empty() {
                            if wh.write_all(&batch_wire).await.is_err() || wh.flush().await.is_err() {
                                break;
                            }
                            last_io = Instant::now();
                        }
                        if should_quit {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(20)) => {
                        if !alive_w.load(Ordering::Acquire) {
                            break;
                        }
                        if active_w.load(Ordering::Acquire) == 0 && last_io.elapsed() >= Duration::from_secs(45) {
                            break;
                        }
                        if active_w.load(Ordering::Acquire) > 0 && last_io.elapsed() >= Duration::from_secs(20) {
                            let hb = encode_anytls_frame(CMD_HEART_REQ, 0, &[]);
                            if wh.write_all(&hb).await.is_err() || wh.flush().await.is_err() {
                                break;
                            }
                            last_io = Instant::now();
                        }
                    }
                }
            }
            alive_w.store(false, Ordering::Release);
            if let Some(ref k) = cleanup_w {
                evict_anytls_session(k, session_id);
            }
            let _ = wh.shutdown().await;
        });

        // Spawn session demux reader
        let alive_r = alive.clone();
        let streams_r = streams.clone();
        let tx_cmd_r = tx_cmd.clone();
        let scheme_r = shared_scheme;
        let ep_owned = endpoint_key.to_string();
        let cleanup_r = pool_key_cleanup;
        tokio::spawn(async move {
            let mut rx_raw = Vec::with_capacity(65536);
            let mut rx_pos = 0usize;
            let mut tmp = vec![0u8; 32768];
            let mut fatal_msg: Option<String> = None;

            'read_loop: loop {
                while rx_raw.len().saturating_sub(rx_pos) >= 7 {
                    let hdr = &rx_raw[rx_pos..rx_pos + 7];
                    let cmd = hdr[0];
                    let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                    let flen = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                    if rx_raw.len() - rx_pos < 7 + flen {
                        break;
                    }
                    let p_start = rx_pos + 7;
                    let p_end = p_start + flen;
                    rx_pos = p_end;

                    match cmd {
                        CMD_PSH => {
                            if flen > 0 {
                                let sender = streams_r.lock().get(&sid).cloned();
                                if let Some(tx) = sender {
                                    let payload = rx_raw[p_start..p_end].to_vec();
                                    let _ = tx.send(Ok(payload)).await;
                                }
                            }
                        }
                        CMD_FIN => {
                            let _ = streams_r.lock().remove(&sid);
                        }
                        CMD_SYNACK => {
                            if flen > 0 {
                                let msg = String::from_utf8_lossy(&rx_raw[p_start..p_end]).into_owned();
                                let removed_tx = { streams_r.lock().remove(&sid) };
                                if let Some(tx) = removed_tx {
                                    let _ = tx
                                        .send(Err(io::Error::new(
                                            io::ErrorKind::ConnectionRefused,
                                            format!("AnyTLS remote dial rejected (SYNACK): {msg}"),
                                        )))
                                        .await;
                                }
                            }
                        }
                        CMD_UPDATE_PADDING => {
                            if let Ok(txt) = std::str::from_utf8(&rx_raw[p_start..p_end]) {
                                store_scheme_for_endpoint(&ep_owned, txt);
                                *scheme_r.lock() = ParsedPaddingScheme::parse(txt);
                            }
                        }
                        CMD_HEART_REQ => {
                            let resp = encode_anytls_frame(CMD_HEART_RESP, sid, &rx_raw[p_start..p_end]);
                            let _ = tx_cmd_r.send(AnyTlsWriterCmd::RawFrame(resp));
                        }
                        CMD_ALERT => {
                            fatal_msg = Some(String::from_utf8_lossy(&rx_raw[p_start..p_end]).into_owned());
                            break 'read_loop;
                        }
                        CMD_WASTE | CMD_SERVER_SETTINGS | CMD_HEART_RESP => {}
                        _ => {}
                    }
                }

                if rx_pos > 0 {
                    if rx_pos >= rx_raw.len() {
                        rx_raw.clear();
                        rx_pos = 0;
                    } else if rx_pos >= 32768 {
                        rx_raw.drain(..rx_pos);
                        rx_pos = 0;
                    }
                }

                match rh.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => rx_raw.extend_from_slice(&tmp[..n]),
                }
            }

            alive_r.store(false, Ordering::Release);
            if let Some(ref k) = cleanup_r {
                evict_anytls_session(k, session_id);
            }
            let _ = tx_cmd_r.send(AnyTlsWriterCmd::Shutdown);
            let remaining: Vec<mpsc::Sender<io::Result<Vec<u8>>>> =
                streams_r.lock().drain().map(|(_, tx)| tx).collect();
            for tx in remaining {
                if let Some(ref alert) = fatal_msg {
                    let _ = tx.try_send(Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        format!("AnyTLS alert: {alert}"),
                    )));
                }
            }
        });

        let session = Arc::new(Self {
            id: session_id,
            next_sid: AtomicU32::new(2),
            active_streams: active_streams.clone(),
            alive,
            tx_cmd: tx_cmd.clone(),
            streams: streams.clone(),
        });

        let first_stream = AnyTlsMuxStream {
            sid: 1,
            rx: s1_rx,
            rx_stash: Vec::new(),
            rx_pos: 0,
            tx_cmd,
            streams,
            active_streams,
            tx_queued: Arc::new(AtomicUsize::new(0)),
            tx_waker: Arc::new(Mutex::new(None)),
            fin_sent: false,
        };
        Ok((session, Box::new(first_stream)))
    }

    pub fn open_stream(&self, target: &ProxyTargetAddr, initial_payload: &[u8]) -> io::Result<BoxedByteStream> {
        if !self.alive.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "AnyTLS mux session closed"));
        }
        let sid = self.next_sid.fetch_add(1, Ordering::Relaxed);
        if sid >= u32::MAX - 16 {
            self.alive.store(false, Ordering::Release);
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "AnyTLS stream ID exhausted"));
        }

        let (rx_tx, rx_rx) = mpsc::channel(256);
        self.streams.lock().insert(sid, rx_tx);
        self.active_streams.fetch_add(1, Ordering::Relaxed);

        let init_head = initial_payload.len().min(16384);
        let mut first_psh = Vec::with_capacity(64 + init_head);
        target.encode_socks_addr(&mut first_psh);
        if init_head > 0 {
            first_psh.extend_from_slice(&initial_payload[..init_head]);
        }
        let mut extra_chunks = Vec::new();
        let mut rem = &initial_payload[init_head..];
        while !rem.is_empty() {
            let take = rem.len().min(32768);
            extra_chunks.push(rem[..take].to_vec());
            rem = &rem[take..];
        }

        if self
            .tx_cmd
            .send(AnyTlsWriterCmd::OpenStream {
                sid,
                first_psh,
                extra_chunks,
            })
            .is_err()
        {
            self.streams.lock().remove(&sid);
            self.active_streams.fetch_sub(1, Ordering::Relaxed);
            self.alive.store(false, Ordering::Release);
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "AnyTLS mux writer closed"));
        }

        Ok(Box::new(AnyTlsMuxStream {
            sid,
            rx: rx_rx,
            rx_stash: Vec::new(),
            rx_pos: 0,
            tx_cmd: self.tx_cmd.clone(),
            streams: self.streams.clone(),
            active_streams: self.active_streams.clone(),
            tx_queued: Arc::new(AtomicUsize::new(0)),
            tx_waker: Arc::new(Mutex::new(None)),
            fin_sent: false,
        }))
    }
}

struct AnyTlsMuxStream {
    sid: u32,
    rx: mpsc::Receiver<io::Result<Vec<u8>>>,
    rx_stash: Vec<u8>,
    rx_pos: usize,
    tx_cmd: mpsc::UnboundedSender<AnyTlsWriterCmd>,
    streams: Arc<AnyTlsStreamRxMap>,
    active_streams: Arc<AtomicUsize>,
    tx_queued: Arc<AtomicUsize>,
    tx_waker: Arc<Mutex<Option<Waker>>>,
    fin_sent: bool,
}

impl AnyTlsMuxStream {
    fn send_fin_once(&mut self) {
        if !self.fin_sent {
            self.fin_sent = true;
            self.active_streams.fetch_sub(1, Ordering::Relaxed);
            let _ = self.tx_cmd.send(AnyTlsWriterCmd::Fin { sid: self.sid });
        }
    }
}

impl Drop for AnyTlsMuxStream {
    fn drop(&mut self) {
        self.streams.lock().remove(&self.sid);
        self.send_fin_once();
    }
}

impl AsyncRead for AnyTlsMuxStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.rx_pos < self.rx_stash.len() {
            let avail = &self.rx_stash[self.rx_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.rx_pos += n;
            if self.rx_pos >= self.rx_stash.len() {
                self.rx_stash.clear();
                self.rx_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }

        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.rx_stash = chunk;
                    self.rx_pos = n;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(e)),
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for AnyTlsMuxStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        if self.fin_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS mux stream already shut down",
            )));
        }
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.tx_queued.load(Ordering::Acquire) >= ANYTLS_FLOW_TX_HIGH_WATER {
            *self.tx_waker.lock() = Some(cx.waker().clone());
            if self.tx_queued.load(Ordering::Acquire) >= ANYTLS_FLOW_TX_HIGH_WATER {
                return Poll::Pending;
            }
        }
        let take = src.len().min(32768);
        self.tx_queued.fetch_add(take, Ordering::AcqRel);
        if self
            .tx_cmd
            .send(AnyTlsWriterCmd::Data {
                sid: self.sid,
                data: src[..take].to_vec(),
                tx_queued: self.tx_queued.clone(),
                tx_waker: self.tx_waker.clone(),
            })
            .is_err()
        {
            self.tx_queued.fetch_sub(take, Ordering::AcqRel);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS mux session closed",
            )));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.send_fin_once();
        Poll::Ready(Ok(()))
    }
}

fn pick_anytls_mux_session(key: &AnyTlsPoolKey) -> (Option<Arc<AnyTlsMuxSession>>, bool) {
    let Some(pool) = ANYTLS_MUX_POOL.get() else {
        return (None, false);
    };
    let mut g = pool.lock();
    let Some(list) = g.get_mut(key) else {
        return (None, false);
    };
    list.retain(|s| s.alive.load(Ordering::Acquire));
    if list.is_empty() {
        g.remove(key);
        return (None, false);
    }
    let best = list
        .iter()
        .min_by_key(|s| s.active_streams.load(Ordering::Relaxed))
        .cloned();
    let need_scale = best
        .as_ref()
        .map(|b| {
            b.active_streams.load(Ordering::Relaxed) >= ANYTLS_MUX_STREAMS_PER_STRIPE
                && list.len() < ANYTLS_MUX_MAX_STRIPES
        })
        .unwrap_or(false);
    (best, need_scale)
}

async fn dial_anytls_raw_tls(
    server_sa: SocketAddr,
    sni_host: &str,
    alpn_opt: Option<&str>,
    skip_verify: bool,
    fwmark: Option<u32>,
) -> io::Result<BoxedByteStream> {
    let alpn: Vec<Vec<u8>> = if let Some(explicit) = alpn_opt {
        explicit
            .split(',')
            .map(|s| s.trim().as_bytes().to_vec())
            .filter(|v| !v.is_empty())
            .collect()
    } else {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    };
    let connector = build_tls_connector(skip_verify, alpn);
    let tcp = dial_protected_tcp(server_sa, fwmark).await?;
    let sni = parse_tls_server_name(sni_host)?;
    let is_ip_sni = matches!(sni, rustls::pki_types::ServerName::IpAddress(_));
    match connector.connect(sni, tcp).await {
        Ok(tls) => Ok(Box::new(tls)),
        Err(first_err) if is_ip_sni && skip_verify => {
            let tcp_retry = dial_protected_tcp(server_sa, fwmark).await?;
            let dns_sni = parse_tls_server_name("localhost")?;
            let tls_retry = connector.connect(dns_sni, tcp_retry).await.map_err(|_| first_err)?;
            Ok(Box::new(tls_retry))
        }
        Err(e) => Err(e),
    }
}

/// Opens a `0ms` multiplexed AnyTLS v2 stream over up to 4 striped pooled TLS sessions per endpoint!
#[allow(clippy::too_many_arguments)]
pub async fn connect_anytls_pooled_v2(
    server_sa: SocketAddr,
    sni_host: &str,
    alpn_opt: Option<&str>,
    endpoint_key: &str,
    password: &str,
    skip_verify: bool,
    fwmark: Option<u32>,
    target: &ProxyTargetAddr,
    initial_payload: &[u8],
) -> io::Result<BoxedByteStream> {
    let mut sha = Sha256::new();
    Md5Digest::update(&mut sha, password.as_bytes());
    let pwd_hash: [u8; 32] = Md5Digest::finalize(sha).into();
    let ifidx = crate::carriers::get_windows_outbound_ifindex();
    let pool_key: AnyTlsPoolKey = (
        server_sa,
        format!("{endpoint_key}|{sni_host}|{}", alpn_opt.unwrap_or("")),
        pwd_hash,
        skip_verify,
        ifidx,
    );

    let dial_lock = {
        let mut map = ANYTLS_MUX_DIAL_LOCKS
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock();
        if map.len() >= 128 {
            map.retain(|_, arc| Arc::strong_count(arc) > 1);
            if map.len() >= 128 {
                map.clear();
            }
        }
        map.entry(pool_key.clone())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    };

    let (cached, need_scale) = pick_anytls_mux_session(&pool_key);
    let scale_guard = if need_scale {
        dial_lock.clone().try_lock_owned().ok()
    } else {
        None
    };
    if scale_guard.is_none() {
        if let Some(sess) = cached {
            if let Ok(s) = sess.open_stream(target, initial_payload) {
                return Ok(s);
            }
            evict_anytls_session(&pool_key, sess.id);
        }
    }

    let mut cold_guard = if scale_guard.is_none() {
        Some(dial_lock.lock().await)
    } else {
        None
    };

    if scale_guard.is_none() {
        if let (Some(sess), _) = pick_anytls_mux_session(&pool_key) {
            drop(cold_guard.take());
            if let Ok(s) = sess.open_stream(target, initial_payload) {
                return Ok(s);
            }
            evict_anytls_session(&pool_key, sess.id);
        }
    }

    let tls = dial_anytls_raw_tls(server_sa, sni_host, alpn_opt, skip_verify, fwmark).await?;
    let (sess, first_stream) = AnyTlsMuxSession::establish_over_stream(
        tls,
        endpoint_key,
        &pwd_hash,
        Some(pool_key.clone()),
        target,
        initial_payload,
    )
    .await?;

    {
        let mut g = ANYTLS_MUX_POOL
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock();
        if g.len() >= 64 && !g.contains_key(&pool_key) {
            g.clear();
        }
        let list = g.entry(pool_key).or_default();
        list.retain(|s| s.alive.load(Ordering::Acquire));
        if list.len() < ANYTLS_MUX_MAX_STRIPES {
            list.push(sess);
        }
    }
    drop(cold_guard);
    drop(scale_guard);
    Ok(first_stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn test_anytls_default_padding_md5_and_uot_v2_codec() {
        let m = default_padding_md5();
        assert_eq!(m.len(), 32);

        let dst = ProxyTargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
        let mut wire = encode_uot_v2_datagram(&dst, b"DNS_UOT_V2", false);
        let (pay, parsed_dst) = decode_uot_v2_datagram(&mut wire).unwrap().unwrap();
        assert_eq!(parsed_dst, dst);
        assert_eq!(pay, b"DNS_UOT_V2");
        assert!(wire.is_empty());
    }

    #[tokio::test]
    async fn test_anytls_stream_framing_padding_update_and_heartbeat_reply() {
        let (client_io, mut server_io) = tokio::io::duplex(16384);
        let target = ProxyTargetAddr::Domain("example.com".to_string(), 443);

        let server_task = tokio::spawn(async move {
            let mut preface = [0u8; 64];
            server_io.read_exact(&mut preface).await.unwrap();
            assert_eq!(u16::from_be_bytes([preface[32], preface[33]]), 30);

            let mut rest = [0u8; 1024];
            let n = server_io.read(&mut rest).await.unwrap();
            assert!(n >= 100);

            let new_scheme = b"stop=4\n0=24-24\n1=120-160\n2=300-400,c,500-600";
            let mut out = encode_anytls_frame(CMD_UPDATE_PADDING, 0, new_scheme);
            out.extend_from_slice(&encode_anytls_frame(CMD_SYNACK, 1, &[]));
            out.extend_from_slice(&encode_anytls_frame(CMD_HEART_REQ, 0, b"hb1"));
            out.extend_from_slice(&encode_anytls_frame(CMD_PSH, 1, b"PONG_ANYTLS"));
            out.extend_from_slice(&encode_anytls_frame(CMD_FIN, 1, &[]));
            server_io.write_all(&out).await.unwrap();

            let mut hb_reply = [0u8; 10];
            server_io.read_exact(&mut hb_reply).await.unwrap();
            assert_eq!(hb_reply[0], CMD_HEART_RESP);
            assert_eq!(&hb_reply[7..10], b"hb1");
        });

        let mut stream = establish_anytls_stream_for_endpoint(
            Box::new(client_io),
            "anytls-test.local:443",
            "secret123",
            &target,
        )
        .await
        .unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"PONG_ANYTLS");
        assert_eq!(cached_scheme_for_endpoint("anytls-test.local:443").sample_padding0(), 24);
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_anytls_v2_mux_session_multiplexes_concurrent_streams_in_zero_rtt() {
        let (client_io, mut server_io) = tokio::io::duplex(65536);
        let mut sha = Sha256::new();
        Md5Digest::update(&mut sha, b"mux-secret");
        let pwd_hash: [u8; 32] = Md5Digest::finalize(sha).into();

        let srv = tokio::spawn(async move {
            // Read Packet 0 auth preface (32B hash + 2B pad_len + pad)
            let mut hdr34 = [0u8; 34];
            server_io.read_exact(&mut hdr34).await.unwrap();
            let pad0 = u16::from_be_bytes([hdr34[32], hdr34[33]]) as usize;
            let mut pad_buf = vec![0u8; pad0];
            server_io.read_exact(&mut pad_buf).await.unwrap();

            // Demux frames from client for streams 1, 2, 3 and reply interleaved!
            let mut raw = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut seen_psh: HashMap<u32, Vec<u8>> = HashMap::new();
            while seen_psh.len() < 3
                || seen_psh.get(&1).map(|v| v.len()).unwrap_or(0) < 15
                || seen_psh.get(&2).map(|v| v.len()).unwrap_or(0) < 15
                || seen_psh.get(&3).map(|v| v.len()).unwrap_or(0) < 10
            {
                let n = server_io.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                raw.extend_from_slice(&tmp[..n]);
                while raw.len() >= 7 {
                    let cmd = raw[0];
                    let sid = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]);
                    let flen = u16::from_be_bytes([raw[5], raw[6]]) as usize;
                    if raw.len() < 7 + flen {
                        break;
                    }
                    let pay = raw[7..7 + flen].to_vec();
                    raw.drain(..7 + flen);
                    if cmd == CMD_PSH {
                        seen_psh.entry(sid).or_default().extend_from_slice(&pay);
                    }
                }
            }

            // Stream 3 rejected via non-empty CMD_SYNACK; Streams 2 & 1 succeed interleaved!
            let mut out = Vec::new();
            out.extend_from_slice(&encode_anytls_frame(CMD_SYNACK, 3, b"target port closed"));
            out.extend_from_slice(&encode_anytls_frame(CMD_SYNACK, 2, &[]));
            out.extend_from_slice(&encode_anytls_frame(CMD_PSH, 2, b"REPLY_STREAM_2"));
            out.extend_from_slice(&encode_anytls_frame(CMD_PSH, 1, b"REPLY_STREAM_1"));
            out.extend_from_slice(&encode_anytls_frame(CMD_FIN, 2, &[]));
            out.extend_from_slice(&encode_anytls_frame(CMD_FIN, 1, &[]));
            server_io.write_all(&out).await.unwrap();
        });

        let t1 = ProxyTargetAddr::Domain("one.example".to_string(), 443);
        let t2 = ProxyTargetAddr::Domain("two.example".to_string(), 443);
        let t3 = ProxyTargetAddr::Domain("bad.example".to_string(), 443);

        let (sess, mut s1) = AnyTlsMuxSession::establish_over_stream(
            Box::new(client_io),
            "mux-test.local:443",
            &pwd_hash,
            None,
            &t1,
            b"INIT_1",
        )
        .await
        .unwrap();

        let mut s2 = sess.open_stream(&t2, b"INIT_2").unwrap();
        let mut s3 = sess.open_stream(&t3, b"").unwrap();
        s1.write_all(b"_MORE1").await.unwrap();
        s2.write_all(b"_MORE2").await.unwrap();

        let mut r3 = [0u8; 16];
        let err3 = s3.read(&mut r3).await.unwrap_err();
        assert_eq!(err3.kind(), io::ErrorKind::ConnectionRefused);

        let mut r2 = Vec::new();
        s2.read_to_end(&mut r2).await.unwrap();
        assert_eq!(r2, b"REPLY_STREAM_2");

        let mut r1 = Vec::new();
        s1.read_to_end(&mut r1).await.unwrap();
        assert_eq!(r1, b"REPLY_STREAM_1");

        drop(s1);
        drop(s2);
        drop(s3);
        assert_eq!(sess.active_streams.load(Ordering::Relaxed), 0);
        srv.await.unwrap();
    }
}
