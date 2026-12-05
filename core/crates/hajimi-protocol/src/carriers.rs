//! Anti-Loop Physical Socket Dialer & Full Transport Carrier Suite:
//! - TCP (`SO_MARK = 0x1a71` anti-loop on Linux, `IP_UNICAST_IF` on Windows)
//! - TLS 1.2 / 1.3 (`tokio-rustls`)
//! - WebSocket (`SwarWebSocketStream` with 32-byte SWAR single-pass XOR masking)
//! - HTTP/2 (`h2::client` multiplexed bidirectional stream carrier)
//! - gRPC `GunService/Tun` (`content-type: application/grpc` + 5B gRPC frame + Protobuf `0x0a` varint `Hunk`)
//! - XHTTP / SplitHTTP (dual-request streaming GET downlink + packetized POST uplink)
//! - mKCP (UDP ARQ KCP segment stream carrier)

use crate::swar_ws::ws_encode_masked_frame;
use base64::Engine;
use bytes::Bytes;
use rand::Rng;
use rustls::pki_types::ServerName;
use socket2::{Domain, Protocol, Socket, Type};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;

static WINDOWS_OUTBOUND_IFINDEX: AtomicU32 = AtomicU32::new(0);
static WINDOWS_OUTBOUND_IPV4_BITS: AtomicU32 = AtomicU32::new(0);

/// Sets the physical Windows network interface index (`IP_UNICAST_IF`) and physical IPv4 address
/// so all outbound proxy/direct TCP & UDP sockets strictly bind to the physical NIC and never loop into Wintun.
pub fn set_windows_outbound_ifindex(if_index: u32) {
    WINDOWS_OUTBOUND_IFINDEX.store(if_index, AtomicOrdering::SeqCst);
    if if_index == 0 {
        WINDOWS_OUTBOUND_IPV4_BITS.store(0, AtomicOrdering::SeqCst);
    }
}

pub fn set_windows_outbound_binding(if_index: u32, phys_v4: Option<std::net::Ipv4Addr>) {
    WINDOWS_OUTBOUND_IFINDEX.store(if_index, AtomicOrdering::SeqCst);
    WINDOWS_OUTBOUND_IPV4_BITS.store(phys_v4.map(u32::from).unwrap_or(0), AtomicOrdering::SeqCst);
}

pub fn get_windows_outbound_ifindex() -> u32 {
    WINDOWS_OUTBOUND_IFINDEX.load(AtomicOrdering::Relaxed)
}

pub fn get_windows_outbound_ipv4() -> Option<std::net::Ipv4Addr> {
    let bits = WINDOWS_OUTBOUND_IPV4_BITS.load(AtomicOrdering::Relaxed);
    if bits == 0 {
        None
    } else {
        Some(std::net::Ipv4Addr::from(bits))
    }
}

fn tune_socket_buffers(sock: &Socket, recv_bytes: usize, send_bytes: usize) {
    if sock.set_recv_buffer_size(recv_bytes).is_err() {
        let _ = sock.set_recv_buffer_size(2 * 1024 * 1024);
    }
    if sock.set_send_buffer_size(send_bytes).is_err() {
        let _ = sock.set_send_buffer_size(2 * 1024 * 1024);
    }
}

#[cfg(windows)]
fn apply_windows_ip_unicast_if_after_bind(sock: &Socket, is_ipv6: bool, is_loopback: bool) {
    use std::os::windows::io::AsRawSocket;
    let idx = get_windows_outbound_ifindex();
    if idx == 0 || is_loopback {
        return;
    }
    unsafe {
        #[link(name = "ws2_32")]
        extern "system" {
            fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
        }
        let raw = sock.as_raw_socket() as usize;
        if !is_ipv6 {
            let idx_be = idx.to_be_bytes();
            let _ = setsockopt(raw, 0, 31, idx_be.as_ptr(), 4);
        } else {
            let idx_ne = idx.to_ne_bytes();
            let _ = setsockopt(raw, 41, 31, idx_ne.as_ptr(), 4);
        }
    }
}

pub trait AsyncByteStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncByteStream for T {}

pub type BoxedByteStream = Box<dyn AsyncByteStream>;

pub fn parse_tls_server_name(raw_sni: &str) -> io::Result<ServerName<'static>> {
    let clean = raw_sni.trim().trim_matches(['[', ']']);
    let effective = if clean.is_empty() { "localhost" } else { clean };
    ServerName::try_from(effective.to_string())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid TLS SNI '{raw_sni}': {e}")))
}

pub fn shared_root_cert_store() -> Arc<rustls::RootCertStore> {
    static ROOTS: std::sync::OnceLock<Arc<rustls::RootCertStore>> = std::sync::OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            Arc::new(roots)
        })
        .clone()
}

pub async fn dial_protected_tcp(addr: SocketAddr, fwmark: Option<u32>) -> io::Result<TcpStream> {
    let domain = if addr.is_ipv6() { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    let _ = sock.set_nodelay(true);
    tune_socket_buffers(&sock, 4 * 1024 * 1024, 4 * 1024 * 1024);

    #[cfg(target_os = "linux")]
    if let Some(mark) = fwmark {
        let _ = sock.set_mark(mark);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = fwmark;

    #[cfg(windows)]
    {
        let is_loop = addr.ip().is_loopback();
        if !is_loop {
            let bind_sa: SocketAddr = if addr.is_ipv6() {
                "[::]:0".parse().unwrap()
            } else if let Some(phys_v4) = get_windows_outbound_ipv4() {
                SocketAddr::new(std::net::IpAddr::V4(phys_v4), 0)
            } else {
                "0.0.0.0:0".parse().unwrap()
            };
            let _ = sock.bind(&bind_sa.into());
            apply_windows_ip_unicast_if_after_bind(&sock, addr.is_ipv6(), false);
        }
    }

    match sock.connect(&addr.into()) {
        Ok(()) => {}
        Err(e)
            if e.raw_os_error() == Some(115)
                || e.kind() == io::ErrorKind::WouldBlock
                || e.raw_os_error() == Some(10035)
                || e.raw_os_error() == Some(36) => {}
        Err(e) => return Err(e),
    }

    let std_stream: std::net::TcpStream = sock.into();
    let stream = TcpStream::from_std(std_stream)?;
    stream.writable().await?;
    if let Some(err) = stream.take_error()? {
        return Err(err);
    }
    Ok(stream)
}

pub fn dial_protected_udp(is_ipv6: bool, fwmark: Option<u32>) -> io::Result<UdpSocket> {
    let domain = if is_ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    tune_socket_buffers(&sock, 8 * 1024 * 1024, 8 * 1024 * 1024);

    #[cfg(target_os = "linux")]
    if let Some(mark) = fwmark {
        let _ = sock.set_mark(mark);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = fwmark;

    let bind_sa: SocketAddr = if is_ipv6 {
        "[::]:0".parse().unwrap()
    } else if let Some(phys_v4) = get_windows_outbound_ipv4() {
        SocketAddr::new(std::net::IpAddr::V4(phys_v4), 0)
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    if sock.bind(&bind_sa.into()).is_err() {
        let fallback_sa: SocketAddr = if is_ipv6 { "[::]:0".parse().unwrap() } else { "0.0.0.0:0".parse().unwrap() };
        sock.bind(&fallback_sa.into())?;
    }
    #[cfg(windows)]
    apply_windows_ip_unicast_if_after_bind(&sock, is_ipv6, false);

    let std_udp: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_udp)
}

pub fn build_tls_connector(skip_cert_verify: bool, alpn: Vec<Vec<u8>>) -> TlsConnector {
    use parking_lot::Mutex;
    use std::collections::HashMap;
    use std::sync::OnceLock;

    type CacheKey = (bool, Vec<Vec<u8>>);
    static TLS_CONNECTOR_CACHE: OnceLock<Mutex<HashMap<CacheKey, TlsConnector>>> = OnceLock::new();
    let cache = TLS_CONNECTOR_CACHE.get_or_init(|| Mutex::new(HashMap::with_capacity(16)));
    let key = (skip_cert_verify, alpn.clone());
    if let Some(existing) = cache.lock().get(&key) {
        return existing.clone();
    }

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = if skip_cert_verify {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("TLS 1.2/1.3")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureSkipVerifier))
            .with_no_client_auth()
    } else {
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("TLS 1.2/1.3")
            .with_root_certificates(shared_root_cert_store())
            .with_no_client_auth()
    };
    cfg.alpn_protocols = alpn;
    cfg.resumption = rustls::client::Resumption::in_memory_sessions(256);
    let connector = TlsConnector::from(Arc::new(cfg));
    let mut guard = cache.lock();
    if guard.len() < 32 {
        guard.insert(key, connector.clone());
    }
    connector
}

#[derive(Debug)]
struct InsecureSkipVerifier;

impl rustls::client::danger::ServerCertVerifier for InsecureSkipVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    #[allow(deprecated)]
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Performs an RFC 6455 HTTP/1.1 WebSocket client upgrade with 32-byte SWAR frame masking.
pub async fn upgrade_websocket_client<S: AsyncByteStream + 'static>(
    mut inner: S,
    host: &str,
    path: &str,
) -> io::Result<BoxedByteStream> {
    let mut nonce = [0u8; 16];
    rand::thread_rng().fill(&mut nonce);
    let ws_key = base64::engine::general_purpose::STANDARD.encode(nonce);
    let ws_path = if path.is_empty() { "/" } else { path };
    let host_hdr = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };

    let req = format!(
        "GET {ws_path} HTTP/1.1\r\nHost: {host_hdr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    inner.write_all(req.as_bytes()).await?;
    inner.flush().await?;

    let mut hdr_buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while !hdr_buf.ends_with(b"\r\n\r\n") {
        if hdr_buf.len() > 8192 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "WS handshake header overflow"));
        }
        inner.read_exact(&mut byte).await?;
        hdr_buf.push(byte[0]);
    }
    let status_line = String::from_utf8_lossy(&hdr_buf);
    if !status_line.starts_with("HTTP/1.1 101") {
        return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "WebSocket 101 Switching Protocols rejected"));
    }

    Ok(Box::new(SwarWebSocketStream::new(inner)))
}

pub struct SwarWebSocketStream<S> {
    inner: S,
    rx_raw: Vec<u8>,
    rx_decoded: Vec<u8>,
    rx_cursor: usize,
    tx_framed: Vec<u8>,
    tx_cursor: usize,
}

impl<S> SwarWebSocketStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            rx_raw: Vec::with_capacity(16384),
            rx_decoded: Vec::new(),
            rx_cursor: 0,
            tx_framed: Vec::new(),
            tx_cursor: 0,
        }
    }

    fn try_decode_frame(&mut self) -> io::Result<bool> {
        if self.rx_raw.len() < 2 {
            return Ok(false);
        }
        let b1 = self.rx_raw[1];
        let masked = (b1 & 0x80) != 0;
        let mut len = (b1 & 0x7f) as usize;
        let mut hdr_len = 2usize;

        if len == 126 {
            if self.rx_raw.len() < 4 {
                return Ok(false);
            }
            len = u16::from_be_bytes([self.rx_raw[2], self.rx_raw[3]]) as usize;
            hdr_len = 4;
        } else if len == 127 {
            if self.rx_raw.len() < 10 {
                return Ok(false);
            }
            len = u64::from_be_bytes(self.rx_raw[2..10].try_into().unwrap()) as usize;
            hdr_len = 10;
        }
        let mask_len = if masked { 4 } else { 0 };
        if self.rx_raw.len() < hdr_len + mask_len + len {
            return Ok(false);
        }
        let opcode = self.rx_raw[0] & 0x0f;
        let payload_start = hdr_len + mask_len;
        if opcode == 0x08 {
            self.rx_raw.drain(..payload_start + len);
            return Ok(false);
        }
        if opcode == 0x09 || opcode == 0x0a {
            // Ping/Pong control frame: consume without polluting application payload
            self.rx_raw.drain(..payload_start + len);
            return Ok(true);
        }
        if masked {
            let mut key = [0u8; 4];
            key.copy_from_slice(&self.rx_raw[hdr_len..hdr_len + 4]);
            let old_len = self.rx_decoded.len();
            self.rx_decoded.resize(old_len + len, 0);
            crate::swar_ws::swar_copy_and_mask(
                &self.rx_raw[payload_start..payload_start + len],
                &mut self.rx_decoded[old_len..old_len + len],
                key,
            );
        } else {
            self.rx_decoded.extend_from_slice(&self.rx_raw[payload_start..payload_start + len]);
        }
        self.rx_raw.drain(..payload_start + len);
        Ok(true)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SwarWebSocketStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.rx_cursor < self.rx_decoded.len() {
                let avail = &self.rx_decoded[self.rx_cursor..];
                let to_copy = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..to_copy]);
                self.rx_cursor += to_copy;
                if self.rx_cursor == self.rx_decoded.len() {
                    self.rx_decoded.clear();
                    self.rx_cursor = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.try_decode_frame()? {
                continue;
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
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SwarWebSocketStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        if self.tx_cursor < self.tx_framed.len() {
            while self.tx_cursor < self.tx_framed.len() {
                let s = &mut *self;
                match Pin::new(&mut s.inner).poll_write(cx, &s.tx_framed[s.tx_cursor..]) {
                    Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Poll::Ready(Ok(n)) => s.tx_cursor += n,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            self.tx_framed.clear();
            self.tx_cursor = 0;
        }
        let chunk_len = src.len().min(32 * 1024);
        let mask_key: [u8; 4] = rand::thread_rng().gen();
        let mut frame = Vec::with_capacity(14 + chunk_len);
        ws_encode_masked_frame(0x02, true, mask_key, &src[..chunk_len], &mut frame);
        self.tx_framed = frame;
        self.tx_cursor = 0;
        while self.tx_cursor < self.tx_framed.len() {
            let s = &mut *self;
            match Pin::new(&mut s.inner).poll_write(cx, &s.tx_framed[s.tx_cursor..]) {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => s.tx_cursor += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => break,
            }
        }
        if self.tx_cursor == self.tx_framed.len() {
            self.tx_framed.clear();
            self.tx_cursor = 0;
        }
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tx_cursor < self.tx_framed.len() {
            let s = &mut *self;
            match Pin::new(&mut s.inner).poll_write(cx, &s.tx_framed[s.tx_cursor..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => s.tx_cursor += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_framed.clear();
        self.tx_cursor = 0;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ============================================================================
// HTTP/2 Bidirectional Stream Carrier & gRPC `GunService/Tun` Protobuf Carrier
// ============================================================================
pub struct H2DataStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    stash: Bytes,
}

impl H2DataStream {
    pub fn new(send: h2::SendStream<Bytes>, recv: h2::RecvStream) -> Self {
        Self {
            send,
            recv,
            stash: Bytes::new(),
        }
    }
}

impl AsyncRead for H2DataStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if !self.stash.is_empty() {
            let n = self.stash.len().min(buf.remaining());
            buf.put_slice(&self.stash[..n]);
            self.stash = self.stash.slice(n..);
            return Poll::Ready(Ok(()));
        }
        match self.recv.poll_data(cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                let _ = self.recv.flow_control().release_capacity(chunk.len());
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.stash = chunk.slice(n..);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string()))),
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for H2DataStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.send.reserve_capacity(src.len());
        match self.send.poll_capacity(cx) {
            Poll::Ready(Some(Ok(cap))) => {
                let n = src.len().min(cap).max(1).min(src.len());
                self.send
                    .send_data(Bytes::copy_from_slice(&src[..n]), false)
                    .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))),
            Poll::Ready(None) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

fn format_authority_host(host: &str) -> String {
    let clean = host.trim().trim_matches(['[', ']']);
    if clean.contains(':') {
        format!("[{clean}]")
    } else if clean.is_empty() {
        "localhost".to_string()
    } else {
        clean.to_string()
    }
}

pub async fn upgrade_h2_carrier(
    stream: BoxedByteStream,
    host: &str,
    path: &str,
) -> io::Result<BoxedByteStream> {
    let (mut client, h2_conn) = h2::client::Builder::new()
        .initial_window_size(4 * 1024 * 1024)
        .initial_connection_window_size(16 * 1024 * 1024)
        .max_frame_size(64 * 1024)
        .handshake(stream)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("H2 handshake failed: {e}")))?;
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });
    let auth = format_authority_host(host);
    let norm_path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let uri = format!("https://{auth}{norm_path}");
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .version(http::Version::HTTP_2)
        .body(())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let (resp_fut, send_stream) = client
        .send_request(req, false)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
    let resp = resp_fut
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, e.to_string()))?;
    Ok(Box::new(H2DataStream::new(send_stream, resp.into_body())))
}

/// Encodes a payload slice into Xray/sing-box gRPC `GunService/Tun` wire framing:
/// `[0x00 | grpc_len(4B BE) | 0x0a (Protobuf field 1 bytes) | varint(payload_len) | payload]`.
pub fn encode_grpc_gun_hunk(payload: &[u8]) -> Vec<u8> {
    let mut varint = [0u8; 10];
    let mut vlen = 0usize;
    let mut rem = payload.len();
    loop {
        let mut byte = (rem & 0x7f) as u8;
        rem >>= 7;
        if rem != 0 {
            byte |= 0x80;
        }
        varint[vlen] = byte;
        vlen += 1;
        if rem == 0 {
            break;
        }
    }
    let grpc_body_len = 1 + vlen + payload.len();
    let mut out = Vec::with_capacity(5 + grpc_body_len);
    out.push(0x00); // uncompressed gRPC frame
    out.extend_from_slice(&(grpc_body_len as u32).to_be_bytes());
    out.push(0x0a); // Protobuf `bytes data = 1`
    out.extend_from_slice(&varint[..vlen]);
    out.extend_from_slice(payload);
    out
}

pub fn try_decode_grpc_gun_hunk(rx_wire: &mut Vec<u8>) -> io::Result<Option<Vec<u8>>> {
    if rx_wire.len() < 5 {
        return Ok(None);
    }
    let compressed = rx_wire[0];
    if compressed != 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "compressed gRPC Gun frame unsupported"));
    }
    let frame_len = u32::from_be_bytes([rx_wire[1], rx_wire[2], rx_wire[3], rx_wire[4]]) as usize;
    if frame_len > 4 * 1024 * 1024 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "gRPC Gun frame exceeds 4 MiB"));
    }
    if rx_wire.len() < 5 + frame_len {
        return Ok(None);
    }
    let body: Vec<u8> = rx_wire.drain(..5 + frame_len).skip(5).collect();
    if body.is_empty() {
        return Ok(Some(Vec::new()));
    }
    if body[0] != 0x0a {
        return Ok(Some(body));
    }
    let mut pos = 1usize;
    let mut shift = 0u32;
    let mut plen = 0usize;
    while pos < body.len() {
        let b = body[pos];
        pos += 1;
        plen |= ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            break;
        }
        shift += 7;
        if shift > 28 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid gRPC Gun protobuf varint"));
        }
    }
    let end = (pos + plen).min(body.len());
    Ok(Some(body[pos..end].to_vec()))
}

pub struct GrpcGunStream {
    send: h2::SendStream<Bytes>,
    resp_fut: Option<Pin<Box<h2::client::ResponseFuture>>>,
    recv: Option<h2::RecvStream>,
    rx_wire: Vec<u8>,
    rx_plain: Vec<u8>,
    rx_pos: usize,
    eof: bool,
}

impl AsyncRead for GrpcGunStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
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
            if let Some(chunk) = try_decode_grpc_gun_hunk(&mut self.rx_wire)? {
                if !chunk.is_empty() {
                    self.rx_plain.extend_from_slice(&chunk);
                    continue;
                }
            }
            if self.recv.is_none() {
                if let Some(mut fut) = self.resp_fut.take() {
                    match fut.as_mut().poll(cx) {
                        Poll::Ready(Ok(resp)) => {
                            if !resp.status().is_success() {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::ConnectionRefused,
                                    format!("gRPC Gun HTTP status {}", resp.status()),
                                )));
                            }
                            self.recv = Some(resp.into_body());
                        }
                        Poll::Ready(Err(e)) => {
                            return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionRefused, e.to_string())));
                        }
                        Poll::Pending => {
                            self.resp_fut = Some(fut);
                            return Poll::Pending;
                        }
                    }
                } else {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
            }
            let recv = self.recv.as_mut().unwrap();
            match recv.poll_data(cx) {
                Poll::Ready(Some(Ok(data))) => {
                    let _ = recv.flow_control().release_capacity(data.len());
                    if data.is_empty() {
                        continue;
                    }
                    self.rx_wire.extend_from_slice(&data);
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())));
                }
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for GrpcGunStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = src.len().min(32 * 1024);
        let framed = encode_grpc_gun_hunk(&src[..take]);
        self.send.reserve_capacity(framed.len());
        match self.send.poll_capacity(cx) {
            Poll::Ready(Some(Ok(_))) => {
                self.send
                    .send_data(Bytes::from(framed), false)
                    .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                Poll::Ready(Ok(take))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))),
            Poll::Ready(None) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

/// Upgrades a TLS/REALITY connection into an Xray/sing-box-compatible gRPC `GunService/Tun` stream!
/// Note: Unlike plain H2, gRPC servers often send response headers ONLY after receiving the first
/// `Hunk` message (`VLESS`/`VMess`/`Trojan` header), so we MUST NOT block awaiting `resp_fut` before returning!
pub async fn upgrade_grpc_gun_carrier(
    stream: BoxedByteStream,
    host: &str,
    path: &str,
) -> io::Result<BoxedByteStream> {
    let (mut client, h2_conn) = h2::client::Builder::new()
        .initial_window_size(4 * 1024 * 1024)
        .initial_connection_window_size(16 * 1024 * 1024)
        .max_frame_size(64 * 1024)
        .handshake(stream)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("gRPC H2 handshake failed: {e}")))?;
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let auth = format_authority_host(host);
    let clean_p = path.trim();
    let gun_path = if clean_p.is_empty() || clean_p == "/" {
        "/GunService/Tun".to_string()
    } else if clean_p.contains('/') {
        if clean_p.starts_with('/') {
            clean_p.to_string()
        } else {
            format!("/{clean_p}")
        }
    } else {
        format!("/{clean_p}/Tun")
    };

    let uri = format!("https://{auth}{gun_path}");
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .version(http::Version::HTTP_2)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", "grpc-go/1.64.0")
        .body(())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let (resp_fut, send_stream) = client
        .send_request(req, false)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;

    Ok(Box::new(GrpcGunStream {
        send: send_stream,
        resp_fut: Some(Box::pin(resp_fut)),
        recv: None,
        rx_wire: Vec::with_capacity(16384),
        rx_plain: Vec::new(),
        rx_pos: 0,
        eof: false,
    }))
}

// ============================================================================
// XHTTP / SplitHTTP Carrier (Dual-stream GET downlink + sequenced POST uplink)
// ============================================================================
fn build_xhttp_padding_referer(host: &str, path: &str) -> String {
    let pad_len: usize = rand::thread_rng().gen_range(120..=760);
    let auth = format_authority_host(host);
    let mut s = String::with_capacity(32 + auth.len() + path.len() + pad_len);
    s.push_str("https://");
    s.push_str(&auth);
    s.push_str(path);
    s.push_str("?x_padding=");
    for _ in 0..pad_len {
        s.push('X');
    }
    s
}

/// Upgrades an already-established TLS 1.3 or REALITY stream into an Xray-core `XHTTP` (`XMUX` HTTP/2)
/// split carrier: 1 streaming `GET /{root}/{session_id}` downlink + sequenced `POST /{root}/{session_id}/{seq}`
/// uplinks multiplexed over the SAME HTTP/2 connection with `Referer: ...?x_padding=XXX...` anti-DPI header padding!
pub async fn upgrade_xhttp_h2_xmux_carrier(
    stream: BoxedByteStream,
    host: &str,
    base_path: &str,
) -> io::Result<BoxedByteStream> {
    let (mut client, h2_conn) = h2::client::Builder::new()
        .initial_window_size(4 * 1024 * 1024)
        .initial_connection_window_size(16 * 1024 * 1024)
        .max_frame_size(64 * 1024)
        .handshake(stream)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("XHTTP H2 XMUX handshake failed: {e}")))?;
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let session_id = uuid::Uuid::new_v4().to_string();
    let root = base_path.trim_end_matches('/');
    let clean_root = if root.is_empty() { "/xhttp" } else if root.starts_with('/') { root } else { "/xhttp" };
    let auth = format_authority_host(host);
    let get_uri = format!("https://{auth}{clean_root}/{session_id}");
    let get_req = http::Request::builder()
        .method(http::Method::GET)
        .uri(&get_uri)
        .version(http::Version::HTTP_2)
        .header("referer", build_xhttp_padding_referer(host, clean_root))
        .header("accept", "*/*")
        .body(())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

    let (resp_fut, _unused_get_send) = client
        .send_request(get_req, true)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;

    let (up_tx, mut up_rx) = mpsc::channel::<Vec<u8>>(128);
    let host_owned = host.to_string();
    let root_owned = clean_root.to_string();
    tokio::spawn(async move {
        let mut seq = 0u64;
        while let Some(chunk) = up_rx.recv().await {
            let post_uri = format!("https://{auth}{root_owned}/{session_id}/{seq}");
            seq += 1;
            let Ok(req) = http::Request::builder()
                .method(http::Method::POST)
                .uri(&post_uri)
                .version(http::Version::HTTP_2)
                .header("referer", build_xhttp_padding_referer(&host_owned, &root_owned))
                .header("content-type", "application/octet-stream")
                .body(())
            else {
                break;
            };
            let Ok((post_resp, mut post_send)) = client.send_request(req, false) else {
                break;
            };
            if post_send.send_data(Bytes::from(chunk), true).is_err() {
                break;
            }
            tokio::spawn(async move {
                let _ = post_resp.await;
            });
        }
    });

    Ok(Box::new(XhttpH2DownlinkStream {
        resp_fut: Some(Box::pin(resp_fut)),
        recv: None,
        rx_buf: Vec::new(),
        rx_pos: 0,
        eof: false,
        up_tx,
    }))
}

struct XhttpH2DownlinkStream {
    resp_fut: Option<Pin<Box<h2::client::ResponseFuture>>>,
    recv: Option<h2::RecvStream>,
    rx_buf: Vec<u8>,
    rx_pos: usize,
    eof: bool,
    up_tx: mpsc::Sender<Vec<u8>>,
}

impl AsyncRead for XhttpH2DownlinkStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.rx_pos < self.rx_buf.len() {
                let avail = &self.rx_buf[self.rx_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                self.rx_pos += n;
                if self.rx_pos == self.rx_buf.len() {
                    self.rx_buf.clear();
                    self.rx_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            if self.recv.is_none() {
                if let Some(mut fut) = self.resp_fut.take() {
                    match fut.as_mut().poll(cx) {
                        Poll::Ready(Ok(resp)) => {
                            if !resp.status().is_success() {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::ConnectionRefused,
                                    format!("XHTTP GET rejected: {}", resp.status()),
                                )));
                            }
                            self.recv = Some(resp.into_body());
                        }
                        Poll::Ready(Err(e)) => {
                            return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionRefused, e.to_string())));
                        }
                        Poll::Pending => {
                            self.resp_fut = Some(fut);
                            return Poll::Pending;
                        }
                    }
                } else {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
            }
            let recv = self.recv.as_mut().unwrap();
            match recv.poll_data(cx) {
                Poll::Ready(Some(Ok(data))) => {
                    let _ = recv.flow_control().release_capacity(data.len());
                    if data.is_empty() {
                        continue;
                    }
                    self.rx_buf.extend_from_slice(&data);
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())));
                }
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for XhttpH2DownlinkStream {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.up_tx.try_send(src.to_vec()) {
            Ok(()) => Poll::Ready(Ok(src.len())),
            Err(mpsc::error::TrySendError::Full(_)) => Poll::Pending,
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "XHTTP H2 uplink closed")))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

pub async fn dial_xhttp_split_carrier(
    server_sa: SocketAddr,
    host: &str,
    base_path: &str,
    use_tls: bool,
    skip_verify: bool,
    fwmark: Option<u32>,
) -> io::Result<BoxedByteStream> {
    if use_tls {
        let tcp = dial_protected_tcp(server_sa, fwmark).await?;
        let tls = build_tls_connector(skip_verify, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        let sni = parse_tls_server_name(host)?;
        let tls_s = tls.connect(sni, tcp).await?;
        if tls_s.get_ref().1.alpn_protocol() == Some(b"h2") {
            return upgrade_xhttp_h2_xmux_carrier(Box::new(tls_s), host, base_path).await;
        }
    }

    let session_id = uuid::Uuid::new_v4().to_string();
    let root = base_path.trim_end_matches('/');
    let clean_root = if root.is_empty() { "/xhttp" } else { root };
    let get_path = format!("{clean_root}/{session_id}");

    let tcp_down = dial_protected_tcp(server_sa, fwmark).await?;
    let mut down_stream: BoxedByteStream = if use_tls {
        let tls = build_tls_connector(skip_verify, vec![b"http/1.1".to_vec()]);
        let sni = parse_tls_server_name(host)?;
        Box::new(tls.connect(sni, tcp_down).await?)
    } else {
        Box::new(tcp_down)
    };
    let host_hdr = format_authority_host(host);
    let referer = build_xhttp_padding_referer(host, clean_root);
    let get_req = format!(
        "GET {get_path} HTTP/1.1\r\nHost: {host_hdr}\r\nReferer: {referer}\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n"
    );
    down_stream.write_all(get_req.as_bytes()).await?;
    down_stream.flush().await?;

    let mut hdr = Vec::with_capacity(256);
    let mut b = [0u8; 1];
    while !hdr.ends_with(b"\r\n\r\n") && hdr.len() < 8192 {
        down_stream.read_exact(&mut b).await?;
        hdr.push(b[0]);
    }
    let hdr_lower = String::from_utf8_lossy(&hdr).to_ascii_lowercase();
    let is_chunked = hdr_lower.contains("transfer-encoding: chunked");

    let (up_tx, mut up_rx) = mpsc::channel::<Vec<u8>>(128);
    let host_owned = host.to_string();
    let root_owned = clean_root.to_string();
    tokio::spawn(async move {
        let mut seq = 0u64;
        let host_hdr_up = format_authority_host(&host_owned);
        let mut keepalive_conn: Option<BoxedByteStream> = None;

        while let Some(chunk) = up_rx.recv().await {
            if keepalive_conn.is_none() {
                let Ok(tcp_up) = dial_protected_tcp(server_sa, fwmark).await else { break };
                let s: BoxedByteStream = if use_tls {
                    let tls = build_tls_connector(skip_verify, vec![b"http/1.1".to_vec()]);
                    let Ok(sni) = parse_tls_server_name(&host_owned) else { break };
                    let Ok(ts) = tls.connect(sni, tcp_up).await else { break };
                    Box::new(ts)
                } else {
                    Box::new(tcp_up)
                };
                keepalive_conn = Some(s);
            }
            let s = keepalive_conn.as_mut().unwrap();
            let ref_up = build_xhttp_padding_referer(&host_owned, &root_owned);
            let post_req = format!(
                "POST {root_owned}/{session_id}/{seq} HTTP/1.1\r\nHost: {host_hdr_up}\r\nReferer: {ref_up}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                chunk.len()
            );
            seq += 1;
            if s.write_all(post_req.as_bytes()).await.is_err()
                || s.write_all(&chunk).await.is_err()
                || s.flush().await.is_err()
            {
                keepalive_conn = None;
                continue;
            }
            // Drain HTTP 200 response headers so keep-alive socket stays clean without TCP RST!
            let mut rhdr = Vec::with_capacity(128);
            let mut rb = [0u8; 1];
            let mut ok_resp = true;
            while !rhdr.ends_with(b"\r\n\r\n") && rhdr.len() < 4096 {
                if s.read_exact(&mut rb).await.is_err() {
                    ok_resp = false;
                    break;
                }
                rhdr.push(rb[0]);
            }
            if !ok_resp {
                keepalive_conn = None;
            }
        }
    });

    Ok(Box::new(XhttpSplitStream {
        down: down_stream,
        is_chunked,
        raw_rx: Vec::new(),
        plain_rx: Vec::new(),
        plain_pos: 0,
        chunk_eof: false,
        up_tx,
    }))
}

struct XhttpSplitStream {
    down: BoxedByteStream,
    is_chunked: bool,
    raw_rx: Vec<u8>,
    plain_rx: Vec<u8>,
    plain_pos: usize,
    chunk_eof: bool,
    up_tx: mpsc::Sender<Vec<u8>>,
}

impl XhttpSplitStream {
    fn try_decode_chunked(&mut self) -> io::Result<bool> {
        let mut produced = false;
        loop {
            let Some(crlf) = self.raw_rx.windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let line = String::from_utf8_lossy(&self.raw_rx[..crlf]);
            let hex_part = line.split(';').next().unwrap_or("").trim();
            let csize = usize::from_str_radix(hex_part, 16)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "XHTTP bad chunked hex size"))?;
            if csize == 0 {
                if self.raw_rx.len() < crlf + 4 {
                    break;
                }
                self.raw_rx.drain(..crlf + 4);
                self.chunk_eof = true;
                return Ok(true);
            }
            if self.raw_rx.len() < crlf + 2 + csize + 2 {
                break;
            }
            self.plain_rx.extend_from_slice(&self.raw_rx[crlf + 2..crlf + 2 + csize]);
            self.raw_rx.drain(..crlf + 2 + csize + 2);
            produced = true;
        }
        Ok(produced)
    }
}

impl AsyncRead for XhttpSplitStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if !self.is_chunked {
            return Pin::new(&mut self.down).poll_read(cx, buf);
        }
        loop {
            if self.plain_pos < self.plain_rx.len() {
                let avail = &self.plain_rx[self.plain_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                self.plain_pos += n;
                if self.plain_pos == self.plain_rx.len() {
                    self.plain_rx.clear();
                    self.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.chunk_eof {
                return Poll::Ready(Ok(()));
            }
            if self.try_decode_chunked()? && !self.plain_rx.is_empty() {
                continue;
            }
            let mut tmp = [0u8; 8192];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.down).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    self.raw_rx.extend_from_slice(filled);
                }
                other => return other,
            }
        }
    }
}

impl AsyncWrite for XhttpSplitStream {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.up_tx.try_send(src.to_vec()) {
            Ok(()) => Poll::Ready(Ok(src.len())),
            Err(mpsc::error::TrySendError::Full(_)) => Poll::Pending,
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "XHTTP uplink closed")))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

// ============================================================================
// mKCP UDP ARQ Segment Carrier (Bounded Channels & Zero Task/Socket Leak on Drop!)
// ============================================================================
pub async fn dial_mkcp_carrier(server_sa: SocketAddr, fwmark: Option<u32>) -> io::Result<BoxedByteStream> {
    let udp = Arc::new(dial_protected_udp(server_sa.is_ipv6(), fwmark)?);
    udp.connect(server_sa).await?;
    let conv: u32 = rand::thread_rng().gen();
    let (tx_in, rx_in) = mpsc::channel::<Vec<u8>>(256);
    let (tx_out, mut rx_out) = mpsc::channel::<Vec<u8>>(256);
    let (close_tx, mut close_rx) = tokio::sync::watch::channel(false);

    let udp_rx = udp.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            tokio::select! {
                _ = close_rx.changed() => break,
                res = udp_rx.recv(&mut buf) => {
                    let Ok(n) = res else { break };
                    if n >= 24 {
                        let cmd = buf[4];
                        let ts = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
                        let sn = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
                        let seg_len = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]) as usize;
                        if cmd == 81 && 24 + seg_len <= n {
                            let mut ack = [0u8; 24];
                            ack[0..4].copy_from_slice(&conv.to_le_bytes());
                            ack[4] = 82;
                            ack[6..8].copy_from_slice(&128u16.to_le_bytes());
                            ack[8..12].copy_from_slice(&ts.to_le_bytes());
                            ack[12..16].copy_from_slice(&sn.to_le_bytes());
                            ack[16..20].copy_from_slice(&(sn.wrapping_add(1)).to_le_bytes());
                            let _ = udp_rx.send(&ack).await;
                            if tx_in.send(buf[24..24 + seg_len].to_vec()).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });

    tokio::spawn(async move {
        let mut sn = 0u32;
        while let Some(data) = rx_out.recv().await {
            for chunk in data.chunks(1350) {
                let ts = (SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() & 0xffff_ffff) as u32;
                let mut pkt = Vec::with_capacity(24 + chunk.len());
                pkt.extend_from_slice(&conv.to_le_bytes());
                pkt.push(81);
                pkt.push(0);
                pkt.extend_from_slice(&128u16.to_le_bytes());
                pkt.extend_from_slice(&ts.to_le_bytes());
                pkt.extend_from_slice(&sn.to_le_bytes());
                pkt.extend_from_slice(&0u32.to_le_bytes());
                pkt.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
                pkt.extend_from_slice(chunk);
                sn = sn.wrapping_add(1);
                if udp.send(&pkt).await.is_err() {
                    return;
                }
            }
        }
    });

    Ok(Box::new(MkcpStream {
        rx: rx_in,
        tx: tx_out,
        _close_tx: close_tx,
        stash: Vec::new(),
        pos: 0,
    }))
}

struct MkcpStream {
    rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::Sender<Vec<u8>>,
    _close_tx: tokio::sync::watch::Sender<bool>,
    stash: Vec<u8>,
    pos: usize,
}

impl AsyncRead for MkcpStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.pos < self.stash.len() {
            let avail = &self.stash[self.pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.pos += n;
            if self.pos == self.stash.len() {
                self.stash.clear();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.stash = chunk;
                    self.pos = n;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for MkcpStream {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.tx.try_send(src.to_vec()) {
            Ok(()) => Poll::Ready(Ok(src.len())),
            Err(mpsc::error::TrySendError::Full(_)) => Poll::Pending,
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "mKCP closed")))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self._close_tx.send(true);
        Poll::Ready(Ok(()))
    }
}
