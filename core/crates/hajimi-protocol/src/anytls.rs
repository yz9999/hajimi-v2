//! Pure-Rust AnyTLS v2 Wire Protocol (`anytls/anytls-go` Official Specification Compliant).
//! Reference: `https://github.com/anytls/anytls-go/blob/main/docs/protocol.md`
//! Implements:
//! - Authentication preface: `[SHA256(password) (32B) | padding0_len (2B BE) | padding0]`
//! - Dynamic `PaddingScheme` parser & per-endpoint `CMD_UPDATE_PADDING (6)` cache (`stop=8`, `0=..`, `1=..`, `2=400-500,c,...`)
//! - Packet-1 (`cmdSettings + cmdSYN + cmdPSH + cmdWaste`) & Packet-2 TLS-in-TLS ClientHello record splitting
//! - `CMD_SYNACK (7)` error payload detection & immediate `CMD_HEART_REQ (8)` -> `CMD_HEART_RESP (9)` keepalive
//! - `sing-box` `sp.v2.udp-over-tcp.arpa` (`UoT v2`) UDP framing codec for native AnyTLS UDP relay

use crate::carriers::BoxedByteStream;
use crate::connector::ProxyTargetAddr;
use md5::{Digest as Md5Digest, Md5};
use parking_lot::Mutex;
use rand::Rng;
use sha2::Sha256;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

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
    mut inner: BoxedByteStream,
    endpoint_key: &str,
    password: &str,
    version: u8,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let scheme = cached_scheme_for_endpoint(endpoint_key);
    let is_v1 = version == 1;

    // 1. Authentication preface (Packet 0): SHA256(password) + 2B BE pad_len + padding0
    let mut sha = Sha256::new();
    Md5Digest::update(&mut sha, password.as_bytes());
    let pwd_hash = Md5Digest::finalize(sha);

    let auth_pad_len: u16 = if is_v1 { 0 } else { scheme.sample_padding0() };
    let mut wire_init = Vec::with_capacity(34 + (auth_pad_len as usize) + 512);
    wire_init.extend_from_slice(&pwd_hash);
    wire_init.extend_from_slice(&auth_pad_len.to_be_bytes());
    wire_init.resize(wire_init.len() + (auth_pad_len as usize), 0);

    // 2. Packet 1: AnyTLS v2 sends cmdSettings(stream=0) + cmdSYN(1) + cmdPSH(1, addr) + cmdWaste;
    // historical AnyTLS v1 omits cmdSettings and sends cmdSYN(1) + cmdPSH(1, addr).
    let pkt1_start = wire_init.len();
    if !is_v1 {
        let settings_str = format!("v=2\nclient=hajimi-desktop/0.9.4\npadding-md5={}", scheme.raw_md5);
        wire_init.extend_from_slice(&encode_anytls_frame(CMD_SETTINGS, 0, settings_str.as_bytes()));
    }
    wire_init.extend_from_slice(&encode_anytls_frame(CMD_SYN, 1, &[]));

    let mut addr = Vec::with_capacity(64);
    target.encode_socks_addr(&mut addr);
    wire_init.extend_from_slice(&encode_anytls_frame(CMD_PSH, 1, &addr));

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
}
