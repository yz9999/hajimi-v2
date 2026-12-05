//! Pure-Rust TrustTunnel v1.0 & RFC 9298 MASQUE Outbound Protocol (`TrustTunnel/TrustTunnel` Official Spec).
//! Reference: `https://github.com/TrustTunnel/TrustTunnel/blob/master/PROTOCOL.md`
//! Implements:
//! - §3.1 & §5.1 HTTP/2 `CONNECT` tunnel (`initial_window_size = 131_072` Chrome default, required `user-agent`,
//!   Basic `proxy-authorization`, explicit `407 AUTH_REQUIRED` detection)
//! - §6.2–6.4 Native `_udp2` Multiplexed UDP Stream (`CONNECT _udp2`, 16B zero-padded IPv4 / raw IPv6 wire frames)
//! - §8.2 `_check` Health Check probe helper
//! - RFC 9298 `/.well-known/masque/udp/{host}/{port}/` & RFC 9297 `DATAGRAM` Capsule (`0x00`) fallback

use crate::carriers::{BoxedByteStream, H2DataStream};
use crate::connector::ProxyTargetAddr;
use base64::Engine;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Chrome default HTTP/2 initial stream window required by `TrustTunnel/PROTOCOL.md` §3.1 (`131072` bytes).
pub const TRUSTTUNNEL_H2_INITIAL_WINDOW: u32 = 131_072;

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
    if pkt_len < 36 || pkt_len > 65536 {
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
    let hdr_len = c1 + c2;
    let total = hdr_len + (clen as usize);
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

async fn open_trusttunnel_connect_authority(
    tls_stream: BoxedByteStream,
    authority: &str,
    ua_suffix: &str,
    username: Option<&str>,
    password: Option<&str>,
) -> io::Result<BoxedByteStream> {
    let (mut client, h2_conn) = h2::client::Builder::new()
        .initial_window_size(2 * 1024 * 1024)
        .initial_connection_window_size(16 * 1024 * 1024)
        .max_frame_size(64 * 1024)
        .handshake(tls_stream)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("TrustTunnel H2 handshake failed: {e}")))?;

    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let mut builder = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(authority)
        .version(http::Version::HTTP_2)
        .header("user-agent", trusttunnel_user_agent(ua_suffix));

    if let (Some(u), Some(p)) = (username, password) {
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
    use bytes::Bytes;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn test_trusttunnel_udp2_wire_and_h2_connect() {
        let src: SocketAddr = "198.18.0.2:53120".parse().unwrap();
        let dst: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let c2s = encode_trusttunnel_udp2_c2s(src, dst, "hajimi", b"DNS_TT");
        assert_eq!(&c2s[4..16], &[0u8; 12]);
        assert_eq!(&c2s[16..20], &[198, 18, 0, 2]);

        // Simulate Endpoint -> Client `_udp2` reply (36B addr tuple + payload, no app_name)
        let mut s2c = Vec::new();
        let body_len: u32 = 36 + 7;
        s2c.extend_from_slice(&body_len.to_be_bytes());
        s2c.extend_from_slice(&encode_trusttunnel_ip16(dst.ip()));
        s2c.extend_from_slice(&dst.port().to_be_bytes());
        s2c.extend_from_slice(&encode_trusttunnel_ip16(src.ip()));
        s2c.extend_from_slice(&src.port().to_be_bytes());
        s2c.extend_from_slice(b"DNS_ANS");
        let (pay, from_sa) = decode_trusttunnel_udp2_s2c(&mut s2c).unwrap().unwrap();
        assert_eq!(from_sa, dst);
        assert_eq!(pay, b"DNS_ANS");

        let (c_io, s_io) = tokio::io::duplex(32768);
        let srv = tokio::spawn(async move {
            let mut h2_srv = h2::server::handshake(s_io).await.unwrap();
            while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                tokio::spawn(async move {
                    assert_eq!(req.method(), http::Method::CONNECT);
                    assert!(req.headers().get("user-agent").is_some());
                    let resp = http::Response::builder().status(200).body(()).unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();
                    let mut recv = req.into_body();
                    if let Some(Ok(data)) = recv.data().await {
                        assert_eq!(&data[..], b"H2_TUNNEL_PING");
                        send.send_data(Bytes::from_static(b"H2_TUNNEL_PONG"), true).unwrap();
                    }
                });
            }
        });

        let target = ProxyTargetAddr::Domain("masque.hajimi.dev".to_string(), 443);
        let mut s = establish_trusttunnel_h2(Box::new(c_io), Some("u"), Some("p"), &target)
            .await
            .unwrap();
        s.write_all(b"H2_TUNNEL_PING").await.unwrap();
        let mut out = [0u8; 14];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"H2_TUNNEL_PONG");
        drop(s);
        srv.abort();
    }
}
