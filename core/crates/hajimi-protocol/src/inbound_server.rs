//! Real Async SOCKS5 (TCP + UDP ASSOCIATE) & HTTP/HTTPS Proxy Inbound Servers.

use crate::carriers::BoxedByteStream;
use crate::connector::ProxyTargetAddr;
use crate::inbound::{verify_inbound_domain, verify_inbound_target};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

/// P5: upper bound for the SOCKS5 / HTTP proxy handshake phase (slowloris guard).
const INBOUND_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

fn handshake_timeout_err() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "inbound proxy handshake timed out")
}

/// Anti-reflection policy for both IP and domain targets.
fn target_allowed(target: &ProxyTargetAddr, block_reflection: bool) -> bool {
    match target {
        ProxyTargetAddr::Ip(sa) => verify_inbound_target(sa.ip(), block_reflection).is_ok(),
        ProxyTargetAddr::Domain(d, _) => verify_inbound_domain(d, block_reflection).is_ok(),
    }
}

/// Normalises IPv4-mapped IPv6 so `::ffff:127.0.0.1` and `127.0.0.1` compare equal.
fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

#[derive(Debug, Clone)]
pub struct InboundRequestContext {
    pub client_addr: SocketAddr,
    pub inbound_proto: &'static str,
    pub target: ProxyTargetAddr,
    pub initial_payload: Vec<u8>,
}

pub type StreamHandlerFn =
    Arc<dyn Fn(InboundRequestContext, BoxedByteStream) + Send + Sync + 'static>;

pub type UdpRelayFn = Arc<
    dyn Fn(SocketAddr, ProxyTargetAddr, Vec<u8>, Arc<UdpSocket>, SocketAddr) + Send + Sync + 'static,
>;

#[derive(Debug, Clone)]
pub enum InboundEvent {
    Bound { socks_addr: SocketAddr, http_addr: SocketAddr },
}

pub struct InboundServersHandle {
    shutdown_tx: watch::Sender<bool>,
    pub socks_addr: SocketAddr,
    pub http_addr: SocketAddr,
}

impl InboundServersHandle {
    pub async fn bind_and_serve(
        socks_bind: SocketAddr,
        http_bind: SocketAddr,
        block_reflection: bool,
        handler: StreamHandlerFn,
    ) -> io::Result<Self> {
        Self::bind_and_serve_with_udp(socks_bind, http_bind, block_reflection, handler, None).await
    }

    pub async fn bind_and_serve_with_udp(
        socks_bind: SocketAddr,
        http_bind: SocketAddr,
        block_reflection: bool,
        handler: StreamHandlerFn,
        udp_handler: Option<UdpRelayFn>,
    ) -> io::Result<Self> {
        let socks_listener = TcpListener::bind(socks_bind).await?;
        let http_listener = TcpListener::bind(http_bind).await?;
        let actual_socks = socks_listener.local_addr()?;
        let actual_http = http_listener.local_addr()?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let h_socks = handler.clone();
        let mut rx1 = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = rx1.changed() => break,
                    acc = socks_listener.accept() => {
                        if let Ok((stream, peer)) = acc {
                            let _ = stream.set_nodelay(true);
                            let h = h_socks.clone();
                            let uh = udp_handler.clone();
                            tokio::spawn(async move {
                                let _ = handle_socks5_client(stream, peer, block_reflection, h, uh).await;
                            });
                        }
                    }
                }
            }
        });

        let h_http = handler;
        let mut rx2 = shutdown_rx;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = rx2.changed() => break,
                    acc = http_listener.accept() => {
                        if let Ok((stream, peer)) = acc {
                            let _ = stream.set_nodelay(true);
                            let h = h_http.clone();
                            tokio::spawn(async move {
                                let _ = handle_http_proxy_client(stream, peer, block_reflection, h).await;
                            });
                        }
                    }
                }
            }
        });

        Ok(Self {
            shutdown_tx,
            socks_addr: actual_socks,
            http_addr: actual_http,
        })
    }

    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

async fn socks5_handshake(stream: &mut TcpStream) -> io::Result<(u8, ProxyTargetAddr)> {
    let mut ver_nmethods = [0u8; 2];
    stream.read_exact(&mut ver_nmethods).await?;
    if ver_nmethods[0] != 0x05 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not SOCKS5"));
    }
    let mut methods = vec![0u8; ver_nmethods[1] as usize];
    stream.read_exact(&mut methods).await?;
    // NOTE (P0-5 / audit item d): NO-AUTH only. RFC 1929 cannot be enforced here
    // because no inbound credential configuration is plumbed into this server.
    stream.write_all(&[0x05, 0x00]).await?; // NO AUTHENTICATION REQUIRED on local loopback

    let mut req_hdr = [0u8; 4];
    stream.read_exact(&mut req_hdr).await?;
    if req_hdr[0] != 0x05 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid SOCKS5 req"));
    }
    let cmd = req_hdr[1];
    let target = read_socks5_target(stream, req_hdr[3]).await?;
    Ok((cmd, target))
}

async fn handle_socks5_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    block_reflection: bool,
    handler: StreamHandlerFn,
    udp_handler: Option<UdpRelayFn>,
) -> io::Result<()> {
    let (cmd, target) = tokio::time::timeout(INBOUND_HANDSHAKE_TIMEOUT, socks5_handshake(&mut stream))
        .await
        .map_err(|_| handshake_timeout_err())??;

    // For TCP CONNECT (`0x01`), `target` is the outbound destination; for UDP ASSOCIATE (`0x03`),
    // RFC 1928 §6 specifies `DST.ADDR` is the client's own expected UDP address (typically `0.0.0.0:0`),
    // while each datagram's destination is checked individually in the `0x03` loop below.
    if cmd != 0x03 && !target_allowed(&target, block_reflection) {
        let _ = stream.write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
        return Ok(());
    }

    match cmd {
        0x01 => {
            // TCP CONNECT
            tokio::time::timeout(INBOUND_HANDSHAKE_TIMEOUT, async {
                stream
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await?;
                stream.flush().await?;
                Ok::<(), io::Error>(())
            })
            .await
            .map_err(|_| handshake_timeout_err())??;
            let ctx = InboundRequestContext {
                client_addr: peer,
                inbound_proto: "SOCKS5",
                target,
                initial_payload: Vec::new(),
            };
            handler(ctx, Box::new(stream));
            Ok(())
        }
        0x03 => {
            // SOCKS5 UDP ASSOCIATE (RFC 1928 Section 7) — supports IPv4, IPv6, and Domain ATYPs + Outbound Proxy Relay!
            // P4: without an outbound UDP relay handler we must NOT fall back to a
            // direct (unproxied) UDP socket — that leaks traffic. Reply 0x07.
            let Some(uh) = udp_handler else {
                let _ = stream.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                return Ok(());
            };
            let udp_relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
            let relay_port = udp_relay.local_addr()?.port();
            let mut reply = vec![0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1];
            reply.extend_from_slice(&relay_port.to_be_bytes());
            stream.write_all(&reply).await?;
            stream.flush().await?;

            // P4: only accept datagrams coming from the TCP control connection's IP.
            let peer_ip = canonical_ip(peer.ip());
            let mut buf_in = vec![0u8; 65535];
            let mut tcp_eof = [0u8; 1];

            loop {
                tokio::select! {
                    n_tcp = stream.read(&mut tcp_eof) => {
                        if n_tcp.unwrap_or(0) == 0 {
                            break;
                        }
                    }
                    recv_in = udp_relay.recv_from(&mut buf_in) => {
                        if let Ok((n, src_sa)) = recv_in {
                            let src_ip = canonical_ip(src_sa.ip());
                            // The relay socket is bound to 127.0.0.1, so a client on `::1`
                            // legitimately sends from 127.0.0.1: treat loopback↔loopback as equal.
                            if src_ip != peer_ip && !(src_ip.is_loopback() && peer_ip.is_loopback()) {
                                continue;
                            }
                            if n > 6 && buf_in[2] == 0 {
                                if let Some((dst_target, used)) = crate::udp_relay::decode_socks_addr(&buf_in[3..n]) {
                                    if !target_allowed(&dst_target, block_reflection) {
                                        continue;
                                    }
                                    let payload = buf_in[3 + used..n].to_vec();
                                    uh(peer, dst_target, payload, udp_relay.clone(), src_sa);
                                }
                            }
                        }
                    }
                }
            }
            Ok(())
        }
        _ => {
            let _ = stream.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            Ok(())
        }
    }
}

async fn read_socks5_target(stream: &mut TcpStream, atyp: u8) -> io::Result<ProxyTargetAddr> {
    match atyp {
        0x01 => {
            let mut b = [0u8; 6];
            stream.read_exact(&mut b).await?;
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            let port = u16::from_be_bytes([b[4], b[5]]);
            Ok(ProxyTargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)))
        }
        0x03 => {
            let mut len_b = [0u8; 1];
            stream.read_exact(&mut len_b).await?;
            let len = len_b[0] as usize;
            if len == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "empty SOCKS5 domain target"));
            }
            let mut buf = vec![0u8; len + 2];
            stream.read_exact(&mut buf).await?;
            if buf[..len].iter().any(|&b| b <= 0x20 || b == 0x7f) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SOCKS5 domain contains control or whitespace bytes",
                ));
            }
            let domain = std::str::from_utf8(&buf[..len])
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 SOCKS5 domain"))?
                .to_string();
            let port = u16::from_be_bytes([buf[len], buf[len + 1]]);
            Ok(ProxyTargetAddr::Domain(domain, port))
        }
        0x04 => {
            let mut b = [0u8; 18];
            stream.read_exact(&mut b).await?;
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&b[..16]);
            let port = u16::from_be_bytes([b[16], b[17]]);
            Ok(ProxyTargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port)))
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, "unsupported SOCKS5 ATYP")),
    }
}

#[allow(dead_code)]
fn parse_socks5_udp_header(pkt: &[u8]) -> Option<(SocketAddr, usize)> {
    if pkt.len() < 10 {
        return None;
    }
    match pkt[3] {
        0x01 if pkt.len() >= 10 => {
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            Some((SocketAddr::new(IpAddr::V4(ip), port), 10))
        }
        0x04 if pkt.len() >= 22 => {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&pkt[4..20]);
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            Some((SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port), 22))
        }
        _ => None,
    }
}

async fn handle_http_proxy_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    block_reflection: bool,
    handler: StreamHandlerFn,
) -> io::Result<()> {
    let mut hdr = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    // P5: bound the header read phase with a timeout (slowloris guard).
    let hdr_end = match tokio::time::timeout(INBOUND_HANDSHAKE_TIMEOUT, async {
        loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Ok::<Option<usize>, io::Error>(None);
            }
            hdr.extend_from_slice(&tmp[..n]);
            if let Some(pos) = hdr.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok(Some(pos + 4));
            }
            if hdr.len() > 16384 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP proxy header too large"));
            }
        }
    })
    .await
    .map_err(|_| handshake_timeout_err())??
    {
        Some(end) => end,
        None => return Ok(()),
    };

    let head_str = String::from_utf8_lossy(&hdr[..hdr_end]);
    let first_line = head_str.lines().next().unwrap_or("");
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 3 {
        return Ok(());
    }
    let method = parts[0];
    let raw_uri = parts[1];

    if method.eq_ignore_ascii_case("CONNECT") {
        let target = parse_authority_target(raw_uri, 443)?;
        if !target_allowed(&target, block_reflection) {
            let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
            return Ok(());
        }
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        stream.flush().await?;
        let ctx = InboundRequestContext {
            client_addr: peer,
            inbound_proto: "HTTP-CONNECT",
            target,
            initial_payload: hdr[hdr_end..].to_vec(),
        };
        handler(ctx, Box::new(stream));
    } else if raw_uri.len() >= 7 && raw_uri[..7].eq_ignore_ascii_case("http://") {
        let rest = &raw_uri[7..];
        let (authority, path_part) = match rest.split_once('/') {
            Some((a, p)) => (a, format!("/{p}")),
            None => (rest, "/".to_string()),
        };
        let target = parse_authority_target(authority, 80)?;
        if !target_allowed(&target, block_reflection) {
            let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
            return Ok(());
        }
        let mut rewritten = format!("{method} {path_part} {}\r\n", parts[2]);
        for line in head_str.lines().skip(1) {
            if line.is_empty() {
                break;
            }
            let ll = line.to_ascii_lowercase();
            if ll.starts_with("proxy-connection:") || ll.starts_with("proxy-authorization:") {
                continue;
            }
            rewritten.push_str(line);
            rewritten.push_str("\r\n");
        }
        rewritten.push_str("Connection: close\r\n\r\n");
        let mut init_payload = rewritten.into_bytes();
        init_payload.extend_from_slice(&hdr[hdr_end..]);

        let ctx = InboundRequestContext {
            client_addr: peer,
            inbound_proto: "HTTP",
            target,
            initial_payload: init_payload,
        };
        handler(ctx, Box::new(stream));
    }
    Ok(())
}

fn parse_authority_target(authority: &str, default_port: u16) -> io::Result<ProxyTargetAddr> {
    if authority.is_empty() || authority.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP proxy authority"));
    }
    if let Ok(sa) = authority.parse::<SocketAddr>() {
        return Ok(ProxyTargetAddr::Ip(sa));
    }
    if let Some((host, port_s)) = authority.rsplit_once(':') {
        if let Ok(port) = port_s.parse::<u16>() {
            let clean = host.trim_matches(['[', ']']);
            if let Ok(ip) = clean.parse::<IpAddr>() {
                return Ok(ProxyTargetAddr::Ip(SocketAddr::new(ip, port)));
            }
            return Ok(ProxyTargetAddr::Domain(clean.to_string(), port));
        }
    }
    if let Ok(ip) = authority.parse::<IpAddr>() {
        return Ok(ProxyTargetAddr::Ip(SocketAddr::new(ip, default_port)));
    }
    Ok(ProxyTargetAddr::Domain(authority.to_string(), default_port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn test_udp_associate_rejects_without_handler_and_enforces_reflection_policy() {
        let noop_tcp: StreamHandlerFn = Arc::new(|_ctx, _s| {});

        // 1. Without `udp_handler`, UDP ASSOCIATE must reply `0x07` (Command not supported).
        let inb_no_udp = InboundServersHandle::bind_and_serve(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            true,
            noop_tcp.clone(),
        )
        .await
        .unwrap();

        let mut c1 = TcpStream::connect(inb_no_udp.socks_addr).await.unwrap();
        c1.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut mrep = [0u8; 2];
        c1.read_exact(&mut mrep).await.unwrap();
        assert_eq!(mrep, [0x05, 0x00]);
        c1.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut rep1 = [0u8; 10];
        c1.read_exact(&mut rep1).await.unwrap();
        assert_eq!(rep1[1], 0x07);
        inb_no_udp.stop();

        // 2. With `udp_handler` and `block_reflection = true`, UDP ASSOCIATE (`0.0.0.0:0`) succeeds,
        //    blocks `localhost` / `127.0.0.1` datagrams, and forwards public targets (`192.0.2.10:53`).
        let (tx, mut rx) = mpsc::channel::<(ProxyTargetAddr, Vec<u8>)>(8);
        let inb_udp = InboundServersHandle::bind_and_serve_with_udp(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            true,
            noop_tcp,
            Some(Arc::new(move |_peer, dst, payload, _sock, _src| {
                let _ = tx.try_send((dst, payload));
            })),
        )
        .await
        .unwrap();

        let mut c2 = TcpStream::connect(inb_udp.socks_addr).await.unwrap();
        c2.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        c2.read_exact(&mut mrep).await.unwrap();
        c2.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut rep2 = [0u8; 10];
        c2.read_exact(&mut rep2).await.unwrap();
        assert_eq!(rep2[1], 0x00);
        let relay_port = u16::from_be_bytes([rep2[8], rep2[9]]);
        let relay_sa = SocketAddr::from(([127, 0, 0, 1], relay_port));

        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // Blocked domain datagram (`localhost:53`)
        let mut bad_dom = vec![0x00, 0x00, 0x00];
        ProxyTargetAddr::Domain("localhost".to_string(), 53).encode_socks_addr(&mut bad_dom);
        bad_dom.extend_from_slice(b"BAD");
        cli_udp.send_to(&bad_dom, relay_sa).await.unwrap();

        // Allowed public IP datagram (`192.0.2.10:53`)
        let allowed_dst = ProxyTargetAddr::Ip("192.0.2.10:53".parse().unwrap());
        let mut ok_pkt = vec![0x00, 0x00, 0x00];
        allowed_dst.encode_socks_addr(&mut ok_pkt);
        ok_pkt.extend_from_slice(b"GOOD_DNS");
        cli_udp.send_to(&ok_pkt, relay_sa).await.unwrap();

        let (got_dst, got_pay) = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_dst, allowed_dst);
        assert_eq!(got_pay, b"GOOD_DNS");

        // Also verify TCP CONNECT to `foo.localhost:80` is rejected with `0x02`.
        let mut c3 = TcpStream::connect(inb_udp.socks_addr).await.unwrap();
        c3.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        c3.read_exact(&mut mrep).await.unwrap();
        let mut creq = vec![0x05, 0x01, 0x00];
        ProxyTargetAddr::Domain("foo.localhost".to_string(), 80).encode_socks_addr(&mut creq);
        c3.write_all(&creq).await.unwrap();
        let mut rep3 = [0u8; 10];
        c3.read_exact(&mut rep3).await.unwrap();
        assert_eq!(rep3[1], 0x02);

        inb_udp.stop();
    }
}
