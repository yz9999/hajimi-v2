//! Anti-Loop Physical Socket Dialer & Full Standard Transport Carrier Suite:
//! - TCP (`SO_MARK = 0x1a71` anti-loop on Linux, `IP_UNICAST_IF` on Windows, `IP_BOUND_IF` on macOS)
//! - TLS 1.2 / 1.3 (`tokio-rustls` with 256-slot session resumption cache)
//! - WebSocket (`SwarWebSocketStream` — full RFC 6455 `Ping -> Pong` auto-reply, `Close` EOF, fragmentation,
//!   32-byte SWAR XOR masking, and `O(1)` cursor-compacted 32 KiB read buffers)
//! - HTTP/2 & gRPC `GunService/Tun` (`CARRIER_H2_POOL` multiplexed HTTP/2 connection pooling + 256 KiB frames)
//! - XHTTP / SplitHTTP (`XMUX` HTTP/2 & HTTP/1.1 keep-alive streaming carrier)
//! - Standard KCP ARQ (`skywind3000/kcp` wire-compatible sliding window, SRTT/RTTVAR RTO retransmission,
//!   fast-retransmit, compound UDP datagram parsing, and `BTreeMap` out-of-order segment reassembly)

use crate::swar_ws::ws_encode_masked_frame;
use base64::Engine;
use bytes::Bytes;
use rand::Rng;
use rustls::pki_types::ServerName;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tokio_rustls::TlsConnector;

static WINDOWS_OUTBOUND_IFINDEX: AtomicU32 = AtomicU32::new(0);
static WINDOWS_OUTBOUND_IPV4_BITS: AtomicU32 = AtomicU32::new(0);
#[cfg(target_os = "linux")]
const LINUX_BYPASS_SPORT_LO: u16 = 28672;
#[cfg(target_os = "linux")]
const LINUX_BYPASS_SPORT_HI: u16 = 29695;
#[cfg(target_os = "linux")]
static LINUX_BYPASS_SPORT_CURSOR: AtomicU32 = AtomicU32::new(0);

type CarrierH2Key = (SocketAddr, String, bool, u32, u32);

const H2_POOL_MAX_CONNS_PER_KEY: usize = 4;
const H2_STREAMS_PER_CONN_SCALE_THRESHOLD: usize = 4;

struct PooledH2Shard {
    id: u64,
    sender: h2::client::SendRequest<Bytes>,
    streams_opened: usize,
}

#[derive(Default)]
struct PooledH2Group {
    shards: Vec<PooledH2Shard>,
    rr_cursor: usize,
}

static NEXT_H2_SHARD_ID: AtomicU64 = AtomicU64::new(1);
static CARRIER_H2_POOL: OnceLock<parking_lot::Mutex<HashMap<CarrierH2Key, PooledH2Group>>> =
    OnceLock::new();
static CARRIER_H2_DIAL_LOCKS: OnceLock<parking_lot::Mutex<HashMap<CarrierH2Key, Arc<AsyncMutex<()>>>>> =
    OnceLock::new();
static TCP_SYN_TIMEOUT_TRACKER: OnceLock<parking_lot::Mutex<HashMap<SocketAddr, (u32, Instant)>>> =
    OnceLock::new();

pub async fn shutdown_carrier_h2_pool() {
    if let Some(pool) = CARRIER_H2_POOL.get() {
        pool.lock().clear();
    }
    if let Some(locks) = CARRIER_H2_DIAL_LOCKS.get() {
        locks.lock().clear();
    }
    if let Some(syn_tr) = TCP_SYN_TIMEOUT_TRACKER.get() {
        syn_tr.lock().clear();
    }
}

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

#[cfg(target_os = "macos")]
fn apply_macos_ip_bound_if(sock: &Socket, is_ipv6: bool, is_loopback: bool) {
    use std::os::fd::AsRawFd;
    let idx = get_windows_outbound_ifindex();
    if idx == 0 || is_loopback {
        return;
    }
    unsafe {
        let raw = sock.as_raw_fd();
        let idx_val: libc::c_uint = idx;
        if !is_ipv6 {
            let _ = libc::setsockopt(
                raw,
                0,
                25,
                &idx_val as *const libc::c_uint as *const libc::c_void,
                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
            );
        } else {
            let _ = libc::setsockopt(
                raw,
                41,
                125,
                &idx_val as *const libc::c_uint as *const libc::c_void,
                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
            );
        }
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
    static ROOTS: OnceLock<Arc<rustls::RootCertStore>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            Arc::new(roots)
        })
        .clone()
}

/// Linux unprivileged `SCM_RIGHTS` TUN anti-loop helper:
/// When `fwmark` is requested (`Some(mark)`) because TUN is active, tries `SO_MARK` first; if that fails
/// with `EPERM` (GUI running unprivileged without `CAP_NET_ADMIN`), constrains source port to `28672..=29695`
/// matching `hajimi-daemon`'s `ip [-6] rule add sport 28672-29695 lookup main priority 8990` rule.
#[cfg(target_os = "linux")]
fn apply_linux_outbound_bypass(
    sock: &Socket,
    fwmark: Option<u32>,
    is_ipv6: bool,
    is_tcp: bool,
    is_loopback: bool,
) -> bool {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::os::fd::AsRawFd;

    let Some(mark) = fwmark else {
        return false;
    };
    if is_loopback {
        return false;
    }
    if sock.set_mark(mark).is_ok() {
        return false;
    }
    let bind_v4 = get_windows_outbound_ipv4();
    let range_val: u32 = ((LINUX_BYPASS_SPORT_HI as u32) << 16) | (LINUX_BYPASS_SPORT_LO as u32);
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IP,
            51, // IP_LOCAL_PORT_RANGE (Linux 6.3+, valid for AF_INET & AF_INET6)
            &range_val as *const u32 as *const libc::c_void,
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if is_tcp && rc == 0 {
        if !is_ipv6 {
            if let Some(v4) = bind_v4 {
                let _ = sock.bind(&SocketAddr::new(IpAddr::V4(v4), 0).into());
            }
        }
        return true;
    }
    let span = (LINUX_BYPASS_SPORT_HI - LINUX_BYPASS_SPORT_LO + 1) as u32;
    let base = LINUX_BYPASS_SPORT_CURSOR.fetch_add(1, AtomicOrdering::Relaxed);
    let bind_ip = if is_ipv6 {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(bind_v4.unwrap_or(Ipv4Addr::UNSPECIFIED))
    };
    for step in 0..64u32 {
        let p = LINUX_BYPASS_SPORT_LO + ((base.wrapping_add(step)) % span) as u16;
        if sock.bind(&SocketAddr::new(bind_ip, p).into()).is_ok() {
            return true;
        }
    }
    false
}

pub async fn dial_protected_tcp(addr: SocketAddr, fwmark: Option<u32>) -> io::Result<TcpStream> {
    let domain = if addr.is_ipv6() { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    let _ = sock.set_nodelay(true);
    // PERF-02.2: Never call `SO_RCVBUF`/`SO_SNDBUF` on Linux TCP sockets — setting them sets
    // `SOCK_RCVBUF_LOCK` in the kernel, disabling `tcp_moderate_rcvbuf` 6 MiB BDP autotuning!
    #[cfg(not(target_os = "linux"))]
    tune_socket_buffers(&sock, 4 * 1024 * 1024, 4 * 1024 * 1024);

    let is_loop = addr.ip().is_loopback();
    #[cfg(target_os = "linux")]
    let linux_bound = apply_linux_outbound_bypass(&sock, fwmark, addr.is_ipv6(), true, is_loop);
    #[cfg(not(target_os = "linux"))]
    let linux_bound = {
        let _ = fwmark;
        false
    };

    if !is_loop && !linux_bound {
        #[cfg(windows)]
        {
            let bind_sa: SocketAddr = if addr.is_ipv6() {
                "[::]:0".parse().unwrap()
            } else if let Some(phys_v4) = get_windows_outbound_ipv4() {
                SocketAddr::new(std::net::IpAddr::V4(phys_v4), 0)
            } else {
                "0.0.0.0:0".parse().unwrap()
            };
            if sock.bind(&bind_sa.into()).is_err() {
                let fb: SocketAddr = if addr.is_ipv6() { "[::]:0".parse().unwrap() } else { "0.0.0.0:0".parse().unwrap() };
                let _ = sock.bind(&fb.into());
            }
            apply_windows_ip_unicast_if_after_bind(&sock, addr.is_ipv6(), false);
        }
        #[cfg(not(windows))]
        {
            if !addr.is_ipv6() {
                if let Some(phys_v4) = get_windows_outbound_ipv4() {
                    let bind_sa = SocketAddr::new(std::net::IpAddr::V4(phys_v4), 0);
                    let _ = sock.bind(&bind_sa.into());
                }
            }
            #[cfg(target_os = "macos")]
            apply_macos_ip_bound_if(&sock, addr.is_ipv6(), false);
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
    let syn_tracker = TCP_SYN_TIMEOUT_TRACKER.get_or_init(|| parking_lot::Mutex::new(HashMap::new()));
    let syn_budget = {
        let g = syn_tracker.lock();
        match g.get(&addr) {
            Some(&(fails, ts)) if fails >= 2 && ts.elapsed() < Duration::from_secs(8) => {
                Duration::from_millis(1600)
            }
            _ => Duration::from_millis(4200),
        }
    };
    match tokio::time::timeout(syn_budget, stream.writable()).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            let mut g = syn_tracker.lock();
            if g.len() >= 512 {
                g.retain(|_, (_, ts)| ts.elapsed() < Duration::from_secs(15));
                if g.len() >= 512 {
                    g.clear();
                }
            }
            let prev = g
                .get(&addr)
                .filter(|(_, ts)| ts.elapsed() < Duration::from_secs(15))
                .map(|(c, _)| *c)
                .unwrap_or(0);
            g.insert(addr, (prev.saturating_add(1), Instant::now()));
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("node server TCP connect to {addr} timed out"),
            ));
        }
    }
    if let Some(err) = stream.take_error()? {
        return Err(err);
    }
    syn_tracker.lock().remove(&addr);
    Ok(stream)
}

pub fn dial_protected_udp(is_ipv6: bool, fwmark: Option<u32>) -> io::Result<UdpSocket> {
    dial_protected_udp_ext(is_ipv6, false, fwmark)
}

pub fn dial_protected_udp_for_peer(peer_sa: SocketAddr, fwmark: Option<u32>) -> io::Result<UdpSocket> {
    dial_protected_udp_ext(peer_sa.is_ipv6(), peer_sa.ip().is_loopback(), fwmark)
}

pub fn dial_protected_udp_ext(is_ipv6: bool, is_loopback: bool, fwmark: Option<u32>) -> io::Result<UdpSocket> {
    let domain = if is_ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    tune_socket_buffers(&sock, 8 * 1024 * 1024, 8 * 1024 * 1024);

    #[cfg(target_os = "linux")]
    let linux_bound = apply_linux_outbound_bypass(&sock, fwmark, is_ipv6, false, is_loopback);
    #[cfg(not(target_os = "linux"))]
    let linux_bound = {
        let _ = fwmark;
        false
    };

    if !linux_bound {
        let bind_sa: SocketAddr = if is_ipv6 {
            "[::]:0".parse().unwrap()
        } else if !is_loopback {
            if let Some(phys_v4) = get_windows_outbound_ipv4() {
                SocketAddr::new(std::net::IpAddr::V4(phys_v4), 0)
            } else {
                "0.0.0.0:0".parse().unwrap()
            }
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        if sock.bind(&bind_sa.into()).is_err() {
            let fallback_sa: SocketAddr = if is_ipv6 { "[::]:0".parse().unwrap() } else { "0.0.0.0:0".parse().unwrap() };
            sock.bind(&fallback_sa.into())?;
        }
    }
    #[cfg(windows)]
    apply_windows_ip_unicast_if_after_bind(&sock, is_ipv6, is_loopback);
    #[cfg(target_os = "macos")]
    apply_macos_ip_bound_if(&sock, is_ipv6, is_loopback);

    let std_udp: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_udp)
}

pub fn build_tls_connector(skip_cert_verify: bool, alpn: Vec<Vec<u8>>) -> TlsConnector {
    use parking_lot::Mutex;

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

/// Parses Xray / V2Ray / Mihomo / sing-box WebSocket 0-RTT Early Data options from `raw_path`
/// (`?ed=2048`) and explicit `ws-opts` (`max-early-data`, `early-data-header-name`), stripping
/// `ed=<N>` from the clean HTTP request URI path.
pub fn parse_ws_early_data_spec(
    raw_path: &str,
    opt_max_ed: Option<usize>,
    opt_hdr_name: Option<&str>,
) -> (String, usize, String) {
    let normalized = if raw_path.trim().is_empty() { "/" } else { raw_path.trim() };
    let mut uri_ed: Option<usize> = None;
    let clean_path = if let Some((base, query)) = normalized.split_once('?') {
        let mut kept = Vec::new();
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            if let Some((k, v)) = pair.split_once('=') {
                if k.eq_ignore_ascii_case("ed") {
                    if let Ok(n) = v.trim().parse::<usize>() {
                        if n > 0 {
                            uri_ed = Some(n);
                        }
                    }
                    continue;
                }
            }
            kept.push(pair);
        }
        let b = if base.is_empty() { "/" } else { base };
        if kept.is_empty() {
            b.to_string()
        } else {
            format!("{b}?{}", kept.join("&"))
        }
    } else {
        normalized.to_string()
    };

    let max_ed = opt_max_ed.or(uri_ed).unwrap_or(0).min(8192);
    let raw_hdr = opt_hdr_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Sec-WebSocket-Protocol");
    let safe_hdr = if raw_hdr
        .bytes()
        .all(|b| b > 0x20 && b < 0x7f && b != b':')
    {
        raw_hdr.to_string()
    } else {
        "Sec-WebSocket-Protocol".to_string()
    };
    (clean_path, max_ed, safe_hdr)
}

/// Performs an RFC 6455 HTTP/1.1 WebSocket client upgrade with optional Xray/Mihomo/sing-box
/// `0-RTT Early Data (?ed=2048 / Sec-WebSocket-Protocol)` coalescing and 32-byte SWAR masking.
pub async fn upgrade_websocket_client_ext(
    inner: BoxedByteStream,
    host: &str,
    raw_path: &str,
    opt_max_ed: Option<usize>,
    opt_hdr_name: Option<&str>,
) -> io::Result<BoxedByteStream> {
    let (clean_path, max_ed, hdr_name) = parse_ws_early_data_spec(raw_path, opt_max_ed, opt_hdr_name);
    if host.bytes().any(|b| b <= 0x20 || b == 0x7f) || clean_path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "WebSocket host or path contains illegal control/whitespace characters",
        ));
    }
    if max_ed == 0 {
        return upgrade_websocket_client(inner, host, &clean_path).await;
    }
    Ok(Box::new(EarlyDataWebSocketStream::new(
        inner,
        host.to_string(),
        clean_path,
        max_ed,
        hdr_name,
    )))
}

type WsHandshakeBoxFut =
    Pin<Box<dyn std::future::Future<Output = io::Result<SwarWebSocketStream<BoxedByteStream>>> + Send>>;

enum EarlyWsPhase {
    WaitingFirstWrite(Option<BoxedByteStream>),
    Handshaking(WsHandshakeBoxFut),
    Active(SwarWebSocketStream<BoxedByteStream>),
}

struct EarlyDataWebSocketStream {
    host: String,
    clean_path: String,
    max_ed: usize,
    hdr_name: String,
    phase: EarlyWsPhase,
}

impl EarlyDataWebSocketStream {
    fn new(
        inner: BoxedByteStream,
        host: String,
        clean_path: String,
        max_ed: usize,
        hdr_name: String,
    ) -> Self {
        Self {
            host,
            clean_path,
            max_ed,
            hdr_name,
            phase: EarlyWsPhase::WaitingFirstWrite(Some(inner)),
        }
    }

    fn begin_handshake(&mut self, first_plain: &[u8]) {
        let EarlyWsPhase::WaitingFirstWrite(ref mut slot) = self.phase else {
            return;
        };
        let Some(mut inner) = slot.take() else {
            return;
        };
        let take_ed = first_plain.len().min(self.max_ed);
        let ed_part = first_plain[..take_ed].to_vec();
        let rem_part = first_plain[take_ed..].to_vec();
        let host = self.host.clone();
        let ws_path = if self.clean_path.is_empty() {
            "/".to_string()
        } else {
            self.clean_path.clone()
        };
        let hdr_name = self.hdr_name.clone();

        let fut: WsHandshakeBoxFut = Box::pin(async move {
            let nonce: [u8; 16] = rand::random();
            let ws_key = base64::engine::general_purpose::STANDARD.encode(nonce);
            let host_hdr = if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]")
            } else {
                host
            };
            let mut req = format!(
                "GET {ws_path} HTTP/1.1\r\nHost: {host_hdr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n"
            );
            if !ed_part.is_empty() {
                let b64_ed = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&ed_part);
                req.push_str(&format!("{hdr_name}: {b64_ed}\r\n"));
            }
            req.push_str("\r\n");

            inner.write_all(req.as_bytes()).await?;
            inner.flush().await?;

            let mut hdr_buf = Vec::with_capacity(512);
            let mut tmp = [0u8; 1024];
            let hdr_end = loop {
                let n = inner.read(&mut tmp).await?;
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "WS 0-RTT handshake EOF"));
                }
                hdr_buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = hdr_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if hdr_buf.len() > 16384 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "WS 0-RTT handshake header overflow"));
                }
            };
            let status_line = String::from_utf8_lossy(&hdr_buf[..hdr_end]);
            if !status_line.starts_with("HTTP/1.1 101") && !status_line.starts_with("HTTP/1.0 101") {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "WebSocket 101 Switching Protocols rejected",
                ));
            }

            let mut ws = SwarWebSocketStream::new(inner);
            if hdr_end < hdr_buf.len() {
                ws.rx_raw.extend_from_slice(&hdr_buf[hdr_end..]);
            }
            if !rem_part.is_empty() {
                for chunk in rem_part.chunks(32768) {
                    let mask: [u8; 4] = rand::random();
                    ws_encode_masked_frame(0x02, true, mask, chunk, &mut ws.tx_framed);
                }
                ws.flush().await?;
            }
            Ok(ws)
        });
        self.phase = EarlyWsPhase::Handshaking(fut);
    }
}

impl AsyncRead for EarlyDataWebSocketStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if matches!(self.phase, EarlyWsPhase::WaitingFirstWrite(_)) {
            self.begin_handshake(&[]);
        }
        if let EarlyWsPhase::Handshaking(ref mut fut) = self.phase {
            match std::future::Future::poll(fut.as_mut(), cx) {
                Poll::Ready(Ok(ws)) => {
                    self.phase = EarlyWsPhase::Active(ws);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if let EarlyWsPhase::Active(ref mut ws) = self.phase {
            return Pin::new(ws).poll_read(cx, buf);
        }
        Poll::Pending
    }
}

impl AsyncWrite for EarlyDataWebSocketStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if matches!(self.phase, EarlyWsPhase::WaitingFirstWrite(_)) {
            self.begin_handshake(src);
            if let EarlyWsPhase::Handshaking(ref mut fut) = self.phase {
                match std::future::Future::poll(fut.as_mut(), cx) {
                    Poll::Ready(Ok(ws)) => {
                        self.phase = EarlyWsPhase::Active(ws);
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => {}
                }
            }
            return Poll::Ready(Ok(src.len()));
        }
        if let EarlyWsPhase::Handshaking(ref mut fut) = self.phase {
            match std::future::Future::poll(fut.as_mut(), cx) {
                Poll::Ready(Ok(ws)) => {
                    self.phase = EarlyWsPhase::Active(ws);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if let EarlyWsPhase::Active(ref mut ws) = self.phase {
            return Pin::new(ws).poll_write(cx, src);
        }
        Poll::Pending
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.phase, EarlyWsPhase::WaitingFirstWrite(_)) {
            self.begin_handshake(&[]);
        }
        if let EarlyWsPhase::Handshaking(ref mut fut) = self.phase {
            match std::future::Future::poll(fut.as_mut(), cx) {
                Poll::Ready(Ok(ws)) => {
                    self.phase = EarlyWsPhase::Active(ws);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if let EarlyWsPhase::Active(ref mut ws) = self.phase {
            return Pin::new(ws).poll_flush(cx);
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.phase, EarlyWsPhase::WaitingFirstWrite(_)) {
            return Poll::Ready(Ok(()));
        }
        if let EarlyWsPhase::Handshaking(ref mut fut) = self.phase {
            match std::future::Future::poll(fut.as_mut(), cx) {
                Poll::Ready(Ok(ws)) => {
                    self.phase = EarlyWsPhase::Active(ws);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if let EarlyWsPhase::Active(ref mut ws) = self.phase {
            return Pin::new(ws).poll_shutdown(cx);
        }
        Poll::Ready(Ok(()))
    }
}

/// Performs an RFC 6455 HTTP/1.1 WebSocket client upgrade with 32-byte SWAR frame masking.
pub async fn upgrade_websocket_client<S: AsyncByteStream + 'static>(
    mut inner: S,
    host: &str,
    path: &str,
) -> io::Result<BoxedByteStream> {
    if host.bytes().any(|b| b <= 0x20 || b == 0x7f) || path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "WebSocket host or path contains illegal control/whitespace characters",
        ));
    }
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
    let mut tmp = [0u8; 1024];
    let hdr_end = loop {
        let n = inner.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "WS handshake EOF"));
        }
        hdr_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = hdr_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if hdr_buf.len() > 16384 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "WS handshake header overflow"));
        }
    };
    let status_line = String::from_utf8_lossy(&hdr_buf[..hdr_end]);
    if !status_line.starts_with("HTTP/1.1 101") && !status_line.starts_with("HTTP/1.0 101") {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "WebSocket 101 Switching Protocols rejected",
        ));
    }

    let mut ws = SwarWebSocketStream::new(inner);
    if hdr_end < hdr_buf.len() {
        ws.rx_raw.extend_from_slice(&hdr_buf[hdr_end..]);
    }
    Ok(Box::new(ws))
}

pub struct SwarWebSocketStream<S> {
    inner: S,
    rx_raw: Vec<u8>,
    rx_raw_pos: usize,
    rx_decoded: Vec<u8>,
    rx_cursor: usize,
    tx_framed: Vec<u8>,
    tx_cursor: usize,
    pending_pong: Vec<u8>,
    peer_closed: bool,
}

impl<S> SwarWebSocketStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            rx_raw: Vec::with_capacity(32768),
            rx_raw_pos: 0,
            rx_decoded: Vec::with_capacity(32768),
            rx_cursor: 0,
            tx_framed: Vec::with_capacity(65550),
            tx_cursor: 0,
            pending_pong: Vec::new(),
            peer_closed: false,
        }
    }

    pub fn with_initial_rx(inner: S, initial_rx: &[u8]) -> Self {
        let mut s = Self::new(inner);
        if !initial_rx.is_empty() {
            s.rx_raw.extend_from_slice(initial_rx);
        }
        s
    }

    fn compact_rx_raw(&mut self) {
        if self.rx_raw_pos == 0 {
            return;
        }
        if self.rx_raw_pos >= self.rx_raw.len() {
            self.rx_raw.clear();
            self.rx_raw_pos = 0;
        } else if self.rx_raw_pos >= 32768 {
            { let p = self.rx_raw_pos; self.rx_raw.drain(..p); }
            self.rx_raw_pos = 0;
        }
    }

    fn try_decode_frame(&mut self) -> io::Result<bool> {
        let avail = &self.rx_raw[self.rx_raw_pos..];
        if avail.len() < 2 {
            return Ok(false);
        }
        let b0 = avail[0];
        let b1 = avail[1];
        let masked = (b1 & 0x80) != 0;
        let mut len = (b1 & 0x7f) as usize;
        let mut hdr_len = 2usize;

        if len == 126 {
            if avail.len() < 4 {
                return Ok(false);
            }
            len = u16::from_be_bytes([avail[2], avail[3]]) as usize;
            hdr_len = 4;
        } else if len == 127 {
            if avail.len() < 10 {
                return Ok(false);
            }
            let raw_u64 = u64::from_be_bytes(avail[2..10].try_into().unwrap());
            if raw_u64 > 16 * 1024 * 1024 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "WS frame exceeds 16 MiB"));
            }
            len = raw_u64 as usize;
            hdr_len = 10;
        }
        let mask_len = if masked { 4 } else { 0 };
        let frame_total = hdr_len + mask_len + len;
        if avail.len() < frame_total {
            return Ok(false);
        }

        let opcode = b0 & 0x0f;
        let payload_start = hdr_len + mask_len;

        match opcode {
            0x08 => {
                // RFC 6455 Close frame: mark clean EOF immediately!
                self.rx_raw_pos += frame_total;
                self.compact_rx_raw();
                self.peer_closed = true;
                return Ok(true);
            }
            0x09 => {
                // RFC 6455 Ping frame: reply with masked Pong (0x0a) echoing payload (<= 125B)!
                let mut ping_body = avail[payload_start..payload_start + len.min(125)].to_vec();
                if masked && !ping_body.is_empty() {
                    let mut key = [0u8; 4];
                    key.copy_from_slice(&avail[hdr_len..hdr_len + 4]);
                    let mut unmasked = vec![0u8; ping_body.len()];
                    crate::swar_ws::swar_copy_and_mask(&ping_body, &mut unmasked, key);
                    ping_body = unmasked;
                }
                if self.pending_pong.len() < 1024 {
                    let pong_mask: [u8; 4] = rand::thread_rng().gen();
                    ws_encode_masked_frame(0x0a, true, pong_mask, &ping_body, &mut self.pending_pong);
                }
                self.rx_raw_pos += frame_total;
                self.compact_rx_raw();
                return Ok(true);
            }
            0x0a => {
                // Pong frame
                self.rx_raw_pos += frame_total;
                self.compact_rx_raw();
                return Ok(true);
            }
            0x00 | 0x01 | 0x02 => {
                // Continuation (0x00), Text (0x01), or Binary (0x02) data frame
                if len > 0 {
                    if masked {
                        let mut key = [0u8; 4];
                        key.copy_from_slice(&avail[hdr_len..hdr_len + 4]);
                        let old_len = self.rx_decoded.len();
                        self.rx_decoded.resize(old_len + len, 0);
                        crate::swar_ws::swar_copy_and_mask(
                            &avail[payload_start..payload_start + len],
                            &mut self.rx_decoded[old_len..old_len + len],
                            key,
                        );
                    } else {
                        self.rx_decoded
                            .extend_from_slice(&avail[payload_start..payload_start + len]);
                    }
                }
                self.rx_raw_pos += frame_total;
                self.compact_rx_raw();
                return Ok(true);
            }
            _ => {
                self.rx_raw_pos += frame_total;
                self.compact_rx_raw();
                return Ok(true);
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for SwarWebSocketStream<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if !self.pending_pong.is_empty() && self.tx_cursor == self.tx_framed.len() {
                let s = &mut *self;
                if let Poll::Ready(Ok(n)) = Pin::new(&mut s.inner).poll_write(cx, &s.pending_pong) {
                    if n > 0 {
                        s.pending_pong.drain(..n);
                        let _ = Pin::new(&mut s.inner).poll_flush(cx);
                    }
                }
            }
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
            if self.peer_closed {
                return Poll::Ready(Ok(()));
            }
            if self.try_decode_frame()? {
                continue;
            }
            let mut tmp = [0u8; 32768];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        self.peer_closed = true;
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
        if !self.pending_pong.is_empty() {
            let pong = std::mem::take(&mut self.pending_pong);
            self.tx_framed.extend_from_slice(&pong);
        }
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk_len = src.len().min(64 * 1024);
        let mask_key: [u8; 4] = rand::thread_rng().gen();
        ws_encode_masked_frame(0x02, true, mask_key, &src[..chunk_len], &mut self.tx_framed);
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
        if !self.pending_pong.is_empty() && self.tx_cursor == self.tx_framed.len() {
            let pong = std::mem::take(&mut self.pending_pong);
            self.tx_framed = pong;
            self.tx_cursor = 0;
        }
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
// HTTP/2 Bidirectional Stream Carrier & Pooled gRPC `GunService/Tun` Carrier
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
        let mut copied_any = false;
        if !self.stash.is_empty() {
            let n = self.stash.len().min(buf.remaining());
            buf.put_slice(&self.stash[..n]);
            self.stash = self.stash.slice(n..);
            if !self.stash.is_empty() || buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            copied_any = true;
        }
        while buf.remaining() > 0 {
            match self.recv.poll_data(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let _ = self.recv.flow_control().release_capacity(chunk.len());
                    let n = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..n]);
                    copied_any = true;
                    if n < chunk.len() {
                        self.stash = chunk.slice(n..);
                        break;
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    if copied_any {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => {
                    return if copied_any {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    };
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H2DataStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let want = src.len().min(128 * 1024);
        self.send.reserve_capacity(want);
        for _ in 0..2 {
            match self.send.poll_capacity(cx) {
                Poll::Ready(Some(Ok(cap))) if cap > 0 => {
                    let n = want.min(cap);
                    self.send
                        .send_data(Bytes::copy_from_slice(&src[..n]), false)
                        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                    return Poll::Ready(Ok(n));
                }
                Poll::Ready(Some(Ok(_))) => {
                    self.send.reserve_capacity(want);
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e.to_string())));
                }
                Poll::Ready(None) => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                Poll::Pending => return Poll::Pending,
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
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

fn get_h2_dial_key_lock(key: &CarrierH2Key) -> Arc<AsyncMutex<()>> {
    let locks = CARRIER_H2_DIAL_LOCKS.get_or_init(|| parking_lot::Mutex::new(HashMap::new()));
    let mut g = locks.lock();
    if g.len() >= 128 && !g.contains_key(key) {
        g.retain(|_, v| Arc::strong_count(v) > 1);
    }
    g.entry(key.clone())
        .or_insert_with(|| Arc::new(AsyncMutex::new(())))
        .clone()
}

fn remove_pooled_h2_shard(key: &CarrierH2Key, shard_id: u64) {
    if let Some(pool) = CARRIER_H2_POOL.get() {
        let mut g = pool.lock();
        if let Some(grp) = g.get_mut(key) {
            grp.shards.retain(|s| s.id != shard_id);
            if grp.shards.is_empty() {
                g.remove(key);
            }
        }
    }
}

async fn dial_and_register_h2_shard(
    key: CarrierH2Key,
    server_sa: SocketAddr,
    sni_host: &str,
    skip_verify: bool,
    fwmark: Option<u32>,
    initial_streams: usize,
) -> io::Result<h2::client::SendRequest<Bytes>> {
    let tcp = dial_protected_tcp(server_sa, fwmark).await?;
    let tls = build_tls_connector(skip_verify, vec![b"h2".to_vec()]);
    let sni = parse_tls_server_name(sni_host)?;
    let tls_s = tls.connect(sni, tcp).await?;

    let (client, h2_conn) = h2::client::Builder::new()
        .initial_window_size(16 * 1024 * 1024)
        .initial_connection_window_size(64 * 1024 * 1024)
        .max_frame_size(256 * 1024)
        .max_send_buffer_size(16 * 1024 * 1024)
        .handshake(Box::new(tls_s) as BoxedByteStream)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Pooled H2 handshake failed: {e}")))?;

    let shard_id = NEXT_H2_SHARD_ID.fetch_add(1, AtomicOrdering::Relaxed);
    let key_cleanup = key.clone();
    tokio::spawn(async move {
        let _ = h2_conn.await;
        remove_pooled_h2_shard(&key_cleanup, shard_id);
    });

    let ready_client = client
        .ready()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
    {
        let pool = CARRIER_H2_POOL.get_or_init(|| parking_lot::Mutex::new(HashMap::new()));
        let mut g = pool.lock();
        if g.len() >= 48 && !g.contains_key(&key) {
            g.clear();
        }
        let grp = g.entry(key).or_default();
        if grp.shards.len() < H2_POOL_MAX_CONNS_PER_KEY {
            grp.shards.push(PooledH2Shard {
                id: shard_id,
                sender: ready_client.clone(),
                streams_opened: initial_streams,
            });
        }
    }
    Ok(ready_client)
}

async fn get_or_dial_pooled_h2_client(
    server_sa: SocketAddr,
    sni_host: &str,
    skip_verify: bool,
    fwmark: Option<u32>,
) -> io::Result<h2::client::SendRequest<Bytes>> {
    let key: CarrierH2Key = (
        server_sa,
        sni_host.to_string(),
        skip_verify,
        get_windows_outbound_ifindex(),
        WINDOWS_OUTBOUND_IPV4_BITS.load(AtomicOrdering::Relaxed),
    );
    let pool = CARRIER_H2_POOL.get_or_init(|| parking_lot::Mutex::new(HashMap::new()));

    // Lock-free-across-await round-robin selection across up to 4 striped TCP+TLS+H2 tunnels
    loop {
        let picked = {
            let mut g = pool.lock();
            if let Some(grp) = g.get_mut(&key) {
                if grp.shards.is_empty() {
                    None
                } else {
                    let idx = grp.rr_cursor % grp.shards.len();
                    grp.rr_cursor = grp.rr_cursor.wrapping_add(1);
                    grp.shards[idx].streams_opened = grp.shards[idx].streams_opened.saturating_add(1);
                    let sid = grp.shards[idx].id;
                    let cli = grp.shards[idx].sender.clone();
                    let should_scale = grp.shards.len() < H2_POOL_MAX_CONNS_PER_KEY
                        && grp
                            .shards
                            .iter()
                            .all(|s| s.streams_opened >= H2_STREAMS_PER_CONN_SCALE_THRESHOLD);
                    Some((sid, cli, should_scale))
                }
            } else {
                None
            }
        };

        let Some((sid, cli, should_scale)) = picked else {
            break;
        };

        if should_scale {
            let key_bg = key.clone();
            let sni_bg = sni_host.to_string();
            let lock_bg = get_h2_dial_key_lock(&key_bg);
            if let Ok(owned_guard) = lock_bg.try_lock_owned() {
                tokio::spawn(async move {
                    let _g = owned_guard;
                    let still_under_cap = CARRIER_H2_POOL
                        .get()
                        .and_then(|p| p.lock().get(&key_bg).map(|grp| grp.shards.len()))
                        .unwrap_or(0)
                        < H2_POOL_MAX_CONNS_PER_KEY;
                    if still_under_cap {
                        let _ = dial_and_register_h2_shard(
                            key_bg, server_sa, &sni_bg, skip_verify, fwmark, 0,
                        )
                        .await;
                    }
                });
            }
        }

        if let Ok(ready_cli) = cli.ready().await {
            return Ok(ready_cli);
        }
        remove_pooled_h2_shard(&key, sid);
    }

    // Per-key singleflight lock prevents 20 concurrent cold-start streams from dialing 20 redundant TLS+H2 tunnels!
    let key_lock = get_h2_dial_key_lock(&key);
    let _dial_guard = key_lock.lock().await;
    loop {
        let rechecked = {
            let mut g = pool.lock();
            g.get_mut(&key).and_then(|grp| {
                if grp.shards.is_empty() {
                    None
                } else {
                    let idx = grp.rr_cursor % grp.shards.len();
                    grp.rr_cursor = grp.rr_cursor.wrapping_add(1);
                    grp.shards[idx].streams_opened = grp.shards[idx].streams_opened.saturating_add(1);
                    Some((grp.shards[idx].id, grp.shards[idx].sender.clone()))
                }
            })
        };
        let Some((sid, cli)) = rechecked else {
            break;
        };
        if let Ok(ready_cli) = cli.ready().await {
            return Ok(ready_cli);
        }
        remove_pooled_h2_shard(&key, sid);
    }

    dial_and_register_h2_shard(key, server_sa, sni_host, skip_verify, fwmark, 1).await
}

pub async fn dial_pooled_h2_tls_carrier(
    server_sa: SocketAddr,
    sni_host: &str,
    path: &str,
    skip_verify: bool,
    fwmark: Option<u32>,
) -> io::Result<BoxedByteStream> {
    let mut client = get_or_dial_pooled_h2_client(server_sa, sni_host, skip_verify, fwmark).await?;
    let auth = format_authority_host(sni_host);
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

pub async fn dial_pooled_grpc_gun_tls_carrier(
    server_sa: SocketAddr,
    sni_host: &str,
    path: &str,
    skip_verify: bool,
    fwmark: Option<u32>,
) -> io::Result<BoxedByteStream> {
    let mut client = get_or_dial_pooled_h2_client(server_sa, sni_host, skip_verify, fwmark).await?;
    open_grpc_gun_on_h2_client(&mut client, sni_host, path)
}

pub async fn upgrade_h2_carrier(
    stream: BoxedByteStream,
    host: &str,
    path: &str,
) -> io::Result<BoxedByteStream> {
    let (mut client, h2_conn) = h2::client::Builder::new()
        .initial_window_size(16 * 1024 * 1024)
        .initial_connection_window_size(64 * 1024 * 1024)
        .max_frame_size(256 * 1024)
        .max_send_buffer_size(16 * 1024 * 1024)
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

pub fn try_decode_grpc_gun_hunk_slice(rx_wire: &[u8]) -> io::Result<Option<(&[u8], usize)>> {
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
    let total = 5 + frame_len;
    if rx_wire.len() < total {
        return Ok(None);
    }
    let body = &rx_wire[5..total];
    if body.is_empty() {
        return Ok(Some((&[], total)));
    }
    if body[0] != 0x0a {
        return Ok(Some((body, total)));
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
    Ok(Some((&body[pos..end], total)))
}

pub fn try_decode_grpc_gun_hunk(rx_wire: &mut Vec<u8>) -> io::Result<Option<Vec<u8>>> {
    if let Some((slice, consumed)) = try_decode_grpc_gun_hunk_slice(rx_wire)? {
        let out = slice.to_vec();
        rx_wire.drain(..consumed);
        Ok(Some(out))
    } else {
        Ok(None)
    }
}

pub struct GrpcGunStream {
    send: h2::SendStream<Bytes>,
    resp_fut: Option<Pin<Box<h2::client::ResponseFuture>>>,
    recv: Option<h2::RecvStream>,
    rx_wire: Vec<u8>,
    rx_wire_pos: usize,
    rx_plain: Vec<u8>,
    rx_pos: usize,
    pending_tx: Bytes,
    pending_plain_len: usize,
    eof: bool,
}

impl AsyncRead for GrpcGunStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            {
                let this = &mut *self;
                while let Some((slice, consumed)) =
                    try_decode_grpc_gun_hunk_slice(&this.rx_wire[this.rx_wire_pos..])?
                {
                    if !slice.is_empty() {
                        this.rx_plain.extend_from_slice(slice);
                    }
                    this.rx_wire_pos += consumed;
                }
                if this.rx_wire_pos > 0 {
                    if this.rx_wire_pos >= this.rx_wire.len() {
                        this.rx_wire.clear();
                        this.rx_wire_pos = 0;
                    } else if this.rx_wire_pos >= 65536 {
                        let p = this.rx_wire_pos;
                        this.rx_wire.drain(..p);
                        this.rx_wire_pos = 0;
                    }
                }
            }

            // If we already have enough decoded bytes to satisfy `buf` (or reached EOF), return immediately.
            // Otherwise try a non-blocking drain of any additional ready HTTP/2 DATA frames queued in `h2`
            // so a single `poll_read` delivers full 64-128 KiB bursts instead of 16 KiB single-frame drips!
            let have_plain = self.rx_plain.len().saturating_sub(self.rx_pos);
            if have_plain >= buf.remaining() || (have_plain > 0 && self.eof) {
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
                            if have_plain > 0 {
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
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                e.to_string(),
                            )));
                        }
                        Poll::Pending => {
                            self.resp_fut = Some(fut);
                            if have_plain > 0 {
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
                            return Poll::Pending;
                        }
                    }
                } else {
                    self.eof = true;
                    continue;
                }
            }

            let mut pulled_wire = false;
            while self.rx_wire.len().saturating_sub(self.rx_wire_pos) < 131_072 {
                let recv = self.recv.as_mut().unwrap();
                match recv.poll_data(cx) {
                    Poll::Ready(Some(Ok(data))) => {
                        let _ = recv.flow_control().release_capacity(data.len());
                        if data.is_empty() {
                            continue;
                        }
                        self.rx_wire.extend_from_slice(&data);
                        pulled_wire = true;
                    }
                    Poll::Ready(Some(Err(e))) => {
                        if pulled_wire || self.rx_pos < self.rx_plain.len() {
                            break;
                        }
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())));
                    }
                    Poll::Ready(None) => {
                        self.eof = true;
                        break;
                    }
                    Poll::Pending => {
                        if pulled_wire {
                            break;
                        }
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
                        return Poll::Pending;
                    }
                }
            }
        }
    }
}

impl GrpcGunStream {
    fn flush_pending_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending_tx.is_empty() {
            let rem = self.pending_tx.len();
            self.send.reserve_capacity(rem);
            match self.send.poll_capacity(cx) {
                Poll::Ready(Some(Ok(cap))) if cap > 0 => {
                    let step = rem.min(cap);
                    let chunk = self.pending_tx.split_to(step);
                    self.send
                        .send_data(chunk, false)
                        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                }
                Poll::Ready(Some(Ok(_))) => {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e.to_string())));
                }
                Poll::Ready(None) => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for GrpcGunStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        if !self.pending_tx.is_empty() {
            match self.flush_pending_tx(cx) {
                Poll::Ready(Ok(())) => {
                    let done = self.pending_plain_len.min(src.len());
                    self.pending_plain_len = 0;
                    return Poll::Ready(Ok(done));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let max_plain = src.len().min(65_600);
        let max_wire = max_plain + 10;
        self.send.reserve_capacity(max_wire);
        match self.send.poll_capacity(cx) {
            Poll::Ready(Some(Ok(cap))) if cap >= 24 => {
                // Size the gRPC Gun hunk to fit 100% inside the granted HTTP/2 window `cap`
                // with zero redundant re-encoding and zero send-buffer overflow!
                let take = max_plain.min(cap - 10);
                let framed = encode_grpc_gun_hunk(&src[..take]);
                self.send
                    .send_data(Bytes::from(framed), false)
                    .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                Poll::Ready(Ok(take))
            }
            Poll::Ready(Some(Ok(cap))) => {
                // Tiny tail window (< 24 bytes): stage a small hunk in `pending_tx` and stream across window updates
                let take = src.len().min(1024);
                self.pending_tx = Bytes::from(encode_grpc_gun_hunk(&src[..take]));
                self.pending_plain_len = take;
                if cap > 0 {
                    let step = self.pending_tx.len().min(cap);
                    let chunk = self.pending_tx.split_to(step);
                    self.send
                        .send_data(chunk, false)
                        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
                }
                match self.flush_pending_tx(cx) {
                    Poll::Ready(Ok(())) => {
                        self.pending_plain_len = 0;
                        Poll::Ready(Ok(take))
                    }
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Pending => Poll::Pending,
                }
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))),
            Poll::Ready(None) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flush_pending_tx(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_pending_tx(cx) {
            Poll::Ready(Ok(())) => {
                let _ = self.send.send_data(Bytes::new(), true);
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

fn open_grpc_gun_on_h2_client(
    client: &mut h2::client::SendRequest<Bytes>,
    host: &str,
    path: &str,
) -> io::Result<BoxedByteStream> {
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
        rx_wire: Vec::with_capacity(65536),
        rx_wire_pos: 0,
        rx_plain: Vec::with_capacity(65536),
        rx_pos: 0,
        pending_tx: Bytes::new(),
        pending_plain_len: 0,
        eof: false,
    }))
}

pub async fn upgrade_grpc_gun_carrier(
    stream: BoxedByteStream,
    host: &str,
    path: &str,
) -> io::Result<BoxedByteStream> {
    let (mut client, h2_conn) = h2::client::Builder::new()
        .initial_window_size(16 * 1024 * 1024)
        .initial_connection_window_size(64 * 1024 * 1024)
        .max_frame_size(256 * 1024)
        .max_send_buffer_size(16 * 1024 * 1024)
        .handshake(stream)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("gRPC H2 handshake failed: {e}")))?;
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });
    open_grpc_gun_on_h2_client(&mut client, host, path)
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

pub async fn upgrade_xhttp_h2_xmux_carrier(
    stream: BoxedByteStream,
    host: &str,
    base_path: &str,
) -> io::Result<BoxedByteStream> {
    let (mut client, h2_conn) = h2::client::Builder::new()
        .initial_window_size(4 * 1024 * 1024)
        .initial_connection_window_size(32 * 1024 * 1024)
        .max_frame_size(256 * 1024)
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
        up_reserve: None,
    }))
}

type MpscPermitFut =
    Pin<Box<dyn Future<Output = Result<mpsc::OwnedPermit<Vec<u8>>, mpsc::error::SendError<()>>> + Send>>;

struct XhttpH2DownlinkStream {
    resp_fut: Option<Pin<Box<h2::client::ResponseFuture>>>,
    recv: Option<h2::RecvStream>,
    rx_buf: Vec<u8>,
    rx_pos: usize,
    eof: bool,
    up_tx: mpsc::Sender<Vec<u8>>,
    up_reserve: Option<MpscPermitFut>,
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
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            if let Some(mut fut) = self.up_reserve.take() {
                match fut.as_mut().poll(cx) {
                    Poll::Ready(Ok(permit)) => {
                        let take = src.len().min(256 * 1024);
                        permit.send(src[..take].to_vec());
                        return Poll::Ready(Ok(take));
                    }
                    Poll::Ready(Err(_)) => {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "XHTTP H2 uplink closed")));
                    }
                    Poll::Pending => {
                        self.up_reserve = Some(fut);
                        return Poll::Pending;
                    }
                }
            }
            let take = src.len().min(256 * 1024);
            match self.up_tx.try_send(src[..take].to_vec()) {
                Ok(()) => return Poll::Ready(Ok(take)),
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.up_reserve = Some(Box::pin(self.up_tx.clone().reserve_owned()));
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "XHTTP H2 uplink closed")));
                }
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
        up_reserve: None,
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
    up_reserve: Option<MpscPermitFut>,
}

impl XhttpSplitStream {
    fn try_decode_chunked(&mut self) -> io::Result<bool> {
        const MAX_XHTTP_CHUNK_BYTES: usize = 16 * 1024 * 1024;
        let mut produced = false;
        loop {
            let Some(crlf) = self.raw_rx.windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let line = String::from_utf8_lossy(&self.raw_rx[..crlf]);
            let hex_part = line.split(';').next().unwrap_or("").trim();
            let csize = usize::from_str_radix(hex_part, 16)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "XHTTP bad chunked hex size"))?;
            if csize > MAX_XHTTP_CHUNK_BYTES {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "XHTTP chunk exceeds 16 MiB limit"));
            }
            if csize == 0 {
                let Some(end_zero) = crlf.checked_add(4) else {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "XHTTP chunk trailer overflow"));
                };
                if self.raw_rx.len() < end_zero {
                    break;
                }
                self.raw_rx.drain(..end_zero);
                self.chunk_eof = true;
                return Ok(true);
            }
            let Some(data_start) = crlf.checked_add(2) else {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "XHTTP chunk offset overflow"));
            };
            let Some(data_end) = data_start.checked_add(csize) else {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "XHTTP chunk length overflow"));
            };
            let Some(frame_end) = data_end.checked_add(2) else {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "XHTTP chunk frame overflow"));
            };
            if self.raw_rx.len() < frame_end {
                break;
            }
            self.plain_rx.extend_from_slice(&self.raw_rx[data_start..data_end]);
            self.raw_rx.drain(..frame_end);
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
            let mut tmp = [0u8; 32768];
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
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            if let Some(mut fut) = self.up_reserve.take() {
                match fut.as_mut().poll(cx) {
                    Poll::Ready(Ok(permit)) => {
                        let take = src.len().min(256 * 1024);
                        permit.send(src[..take].to_vec());
                        return Poll::Ready(Ok(take));
                    }
                    Poll::Ready(Err(_)) => {
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "XHTTP uplink closed")));
                    }
                    Poll::Pending => {
                        self.up_reserve = Some(fut);
                        return Poll::Pending;
                    }
                }
            }
            let take = src.len().min(256 * 1024);
            match self.up_tx.try_send(src[..take].to_vec()) {
                Ok(()) => return Poll::Ready(Ok(take)),
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.up_reserve = Some(Box::pin(self.up_tx.clone().reserve_owned()));
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "XHTTP uplink closed")));
                }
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
// Standard KCP ARQ Protocol Stack (`skywind3000/kcp` wire-compatible)
// ============================================================================
const IKCP_CMD_PUSH: u8 = 81;
const IKCP_CMD_ACK: u8 = 82;
const IKCP_CMD_WASK: u8 = 83;
const IKCP_CMD_WINS: u8 = 84;
const IKCP_OVERHEAD: usize = 24;
const IKCP_MSS: usize = 1350;
const IKCP_WND_SND: u32 = 256;
const IKCP_WND_RCV: u16 = 256;
const IKCP_RTO_MIN: u32 = 30;
const IKCP_RTO_DEF: u32 = 200;
const IKCP_RTO_MAX: u32 = 60_000;

struct KcpTxSeg {
    sn: u32,
    frg: u8,
    ts: u32,
    resend_ts: u32,
    rto: u32,
    fastack: u32,
    xmit: u32,
    data: Vec<u8>,
}

struct KcpArqState {
    conv: u32,
    snd_una: u32,
    snd_nxt: u32,
    rcv_nxt: u32,
    rmt_wnd: u32,
    rx_srtt: i32,
    rx_rttval: i32,
    rx_rto: u32,
    snd_queue: VecDeque<Vec<u8>>,
    snd_buf: VecDeque<KcpTxSeg>,
    rcv_buf: BTreeMap<u32, (u8, Vec<u8>)>,
    ack_list: Vec<(u32, u32)>,
    probe_wins_reply: bool,
}

impl KcpArqState {
    fn new(conv: u32) -> Self {
        Self {
            conv,
            snd_una: 0,
            snd_nxt: 0,
            rcv_nxt: 0,
            rmt_wnd: IKCP_WND_RCV as u32,
            rx_srtt: 0,
            rx_rttval: 0,
            rx_rto: IKCP_RTO_DEF,
            snd_queue: VecDeque::new(),
            snd_buf: VecDeque::new(),
            rcv_buf: BTreeMap::new(),
            ack_list: Vec::new(),
            probe_wins_reply: false,
        }
    }

    fn wnd_unused(&self) -> u16 {
        let used = self.rcv_buf.len() as u16;
        IKCP_WND_RCV.saturating_sub(used)
    }

    fn update_ack_rtt(&mut self, rtt: i32) {
        if rtt < 0 {
            return;
        }
        if self.rx_srtt == 0 {
            self.rx_srtt = rtt;
            self.rx_rttval = rtt / 2;
        } else {
            let delta = (rtt - self.rx_srtt).abs();
            self.rx_rttval = (3 * self.rx_rttval + delta) / 4;
            self.rx_srtt = ((7 * self.rx_srtt + rtt) / 8).max(1);
        }
        let rto = self.rx_srtt + (4 * self.rx_rttval).max(10);
        self.rx_rto = (rto as u32).clamp(IKCP_RTO_MIN, IKCP_RTO_MAX);
    }

    fn shrink_snd_una(&mut self) {
        self.snd_una = self.snd_buf.front().map(|s| s.sn).unwrap_or(self.snd_nxt);
    }

    fn enqueue_send(&mut self, payload: &[u8]) {
        for chunk in payload.chunks(IKCP_MSS) {
            self.snd_queue.push_back(chunk.to_vec());
        }
    }

    /// Parses a compound UDP datagram containing one or more 24-byte KCP headers + segments.
    fn input_udp_datagram(&mut self, mut wire: &[u8], now_ms: u32, delivered: &mut Vec<Vec<u8>>) {
        let mut max_ack: Option<u32> = None;
        while wire.len() >= IKCP_OVERHEAD {
            let conv = u32::from_le_bytes([wire[0], wire[1], wire[2], wire[3]]);
            let cmd = wire[4];
            let frg = wire[5];
            let wnd = u16::from_le_bytes([wire[6], wire[7]]);
            let ts = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
            let sn = u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
            let una = u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
            let seg_len = u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]) as usize;

            if wire.len() < IKCP_OVERHEAD + seg_len {
                break;
            }
            let seg_data = &wire[IKCP_OVERHEAD..IKCP_OVERHEAD + seg_len];
            wire = &wire[IKCP_OVERHEAD + seg_len..];

            if conv != self.conv {
                continue;
            }
            self.rmt_wnd = (wnd as u32).max(1);

            // Retire all segments `< una`
            while let Some(front) = self.snd_buf.front() {
                if (una.wrapping_sub(front.sn) as i32) > 0 {
                    self.snd_buf.pop_front();
                } else {
                    break;
                }
            }
            self.shrink_snd_una();

            match cmd {
                IKCP_CMD_ACK => {
                    let rtt = now_ms.wrapping_sub(ts) as i32;
                    if rtt >= 0 {
                        self.update_ack_rtt(rtt);
                    }
                    if let Some(pos) = self.snd_buf.iter().position(|s| s.sn == sn) {
                        self.snd_buf.remove(pos);
                        self.shrink_snd_una();
                    }
                    max_ack = Some(match max_ack {
                        Some(m) if (sn.wrapping_sub(m) as i32) <= 0 => m,
                        _ => sn,
                    });
                }
                IKCP_CMD_PUSH => {
                    if (sn.wrapping_sub(self.rcv_nxt.wrapping_add(IKCP_WND_RCV as u32)) as i32) < 0 {
                        self.ack_list.push((sn, ts));
                        if (sn.wrapping_sub(self.rcv_nxt) as i32) >= 0 {
                            self.rcv_buf
                                .entry(sn)
                                .or_insert_with(|| (frg, seg_data.to_vec()));
                            while let Some((_seg_frg, seg_bytes)) = self.rcv_buf.remove(&self.rcv_nxt) {
                                self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                                if !seg_bytes.is_empty() {
                                    delivered.push(seg_bytes);
                                }
                            }
                        }
                    }
                }
                IKCP_CMD_WASK => {
                    self.probe_wins_reply = true;
                }
                IKCP_CMD_WINS => {}
                _ => break,
            }
        }

        if let Some(mack) = max_ack {
            for seg in &mut self.snd_buf {
                if (mack.wrapping_sub(seg.sn) as i32) > 0 {
                    seg.fastack = seg.fastack.saturating_add(1);
                }
            }
        }
    }

    fn flush_outbound(&mut self, now_ms: u32, out_datagrams: &mut Vec<Vec<u8>>) -> bool {
        let mut cur_pkt = Vec::with_capacity(1400);
        let wnd_unused = self.wnd_unused();

        let push_hdr = |buf: &mut Vec<u8>, conv: u32, cmd: u8, frg: u8, wnd: u16, ts: u32, sn: u32, una: u32, len: u32| {
            buf.extend_from_slice(&conv.to_le_bytes());
            buf.push(cmd);
            buf.push(frg);
            buf.extend_from_slice(&wnd.to_le_bytes());
            buf.extend_from_slice(&ts.to_le_bytes());
            buf.extend_from_slice(&sn.to_le_bytes());
            buf.extend_from_slice(&una.to_le_bytes());
            buf.extend_from_slice(&len.to_le_bytes());
        };

        // 1. Flush queued ACKs
        for &(sn, ts) in &self.ack_list {
            if cur_pkt.len() + IKCP_OVERHEAD > 1400 {
                out_datagrams.push(std::mem::replace(&mut cur_pkt, Vec::with_capacity(1400)));
            }
            push_hdr(&mut cur_pkt, self.conv, IKCP_CMD_ACK, 0, wnd_unused, ts, sn, self.rcv_nxt, 0);
        }
        self.ack_list.clear();

        // 2. Reply to remote window probe if requested
        if self.probe_wins_reply {
            self.probe_wins_reply = false;
            if cur_pkt.len() + IKCP_OVERHEAD > 1400 {
                out_datagrams.push(std::mem::replace(&mut cur_pkt, Vec::with_capacity(1400)));
            }
            push_hdr(&mut cur_pkt, self.conv, IKCP_CMD_WINS, 0, wnd_unused, 0, 0, self.rcv_nxt, 0);
        }

        // 3. Move queued application chunks into `snd_buf` within sliding window
        let cwnd = IKCP_WND_SND.min(self.rmt_wnd);
        while (self.snd_nxt.wrapping_sub(self.snd_una) as u32) < cwnd {
            let Some(data) = self.snd_queue.pop_front() else { break };
            let sn = self.snd_nxt;
            self.snd_nxt = self.snd_nxt.wrapping_add(1);
            self.snd_buf.push_back(KcpTxSeg {
                sn,
                frg: 0,
                ts: now_ms,
                resend_ts: now_ms,
                rto: self.rx_rto,
                fastack: 0,
                xmit: 0,
                data,
            });
        }

        // 4. Transmit new segments + RTO / Fast-Retransmit segments
        for seg in &mut self.snd_buf {
            let mut need_send = false;
            if seg.xmit == 0 {
                need_send = true;
                seg.xmit = 1;
                seg.rto = self.rx_rto;
                seg.resend_ts = now_ms.wrapping_add(seg.rto);
            } else if (now_ms.wrapping_sub(seg.resend_ts) as i32) >= 0 {
                need_send = true;
                seg.xmit += 1;
                seg.rto = (seg.rto + (seg.rto / 2).max(IKCP_RTO_MIN)).min(IKCP_RTO_MAX);
                seg.resend_ts = now_ms.wrapping_add(seg.rto);
            } else if seg.fastack >= 2 {
                need_send = true;
                seg.xmit += 1;
                seg.fastack = 0;
                seg.resend_ts = now_ms.wrapping_add(seg.rto);
            }
            if seg.xmit > 20 {
                return false; // Dead link
            }
            if need_send {
                seg.ts = now_ms;
                let need_bytes = IKCP_OVERHEAD + seg.data.len();
                if !cur_pkt.is_empty() && cur_pkt.len() + need_bytes > 1400 {
                    out_datagrams.push(std::mem::replace(&mut cur_pkt, Vec::with_capacity(1400)));
                }
                push_hdr(
                    &mut cur_pkt,
                    self.conv,
                    IKCP_CMD_PUSH,
                    seg.frg,
                    wnd_unused,
                    seg.ts,
                    seg.sn,
                    self.rcv_nxt,
                    seg.data.len() as u32,
                );
                cur_pkt.extend_from_slice(&seg.data);
            }
        }

        if !cur_pkt.is_empty() {
            out_datagrams.push(cur_pkt);
        }
        true
    }
}

pub async fn dial_mkcp_carrier(server_sa: SocketAddr, fwmark: Option<u32>) -> io::Result<BoxedByteStream> {
    let udp = Arc::new(dial_protected_udp(server_sa.is_ipv6(), fwmark)?);
    udp.connect(server_sa).await?;
    let conv: u32 = rand::thread_rng().gen::<u32>().max(1);
    let (tx_in, rx_in) = mpsc::channel::<Vec<u8>>(256);
    let (tx_out, mut rx_out) = mpsc::channel::<Vec<u8>>(256);
    let (close_tx, mut close_rx) = tokio::sync::watch::channel(false);

    tokio::spawn(async move {
        let boot = Instant::now();
        let mut kcp = KcpArqState::new(conv);
        let mut ubuf = [0u8; 4096];
        let mut delivered = Vec::new();
        let mut out_pkts = Vec::new();

        loop {
            let has_inflight = !kcp.snd_buf.is_empty() || !kcp.snd_queue.is_empty() || !kcp.ack_list.is_empty();
            let tick_dur = if has_inflight {
                Duration::from_millis(15)
            } else {
                Duration::from_millis(200)
            };

            tokio::select! {
                _ = close_rx.changed() => break,
                recv_res = udp.recv(&mut ubuf) => {
                    let Ok(n) = recv_res else { break };
                    let now_ms = (boot.elapsed().as_millis() & 0xffff_ffff) as u32;
                    kcp.input_udp_datagram(&ubuf[..n], now_ms, &mut delivered);
                    while let Ok(more_n) = udp.try_recv(&mut ubuf) {
                        if more_n == 0 { break; }
                        kcp.input_udp_datagram(&ubuf[..more_n], now_ms, &mut delivered);
                    }
                    for chunk in delivered.drain(..) {
                        if tx_in.send(chunk).await.is_err() {
                            return;
                        }
                    }
                }
                maybe_out = rx_out.recv() => {
                    let Some(data) = maybe_out else { break };
                    kcp.enqueue_send(&data);
                    while let Ok(more) = rx_out.try_recv() {
                        kcp.enqueue_send(&more);
                    }
                }
                _ = tokio::time::sleep(tick_dur) => {}
            }

            let now_ms = (boot.elapsed().as_millis() & 0xffff_ffff) as u32;
            if !kcp.flush_outbound(now_ms, &mut out_pkts) {
                break;
            }
            for pkt in out_pkts.drain(..) {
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
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.tx.try_send(src.to_vec()) {
            Ok(()) => Poll::Ready(Ok(src.len())),
            Err(mpsc::error::TrySendError::Full(_)) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_standard_kcp_arq_out_of_order_reassembly_and_retransmit() {
        let mut sender = KcpArqState::new(0x1234_5678);
        let mut receiver = KcpArqState::new(0x1234_5678);
        sender.enqueue_send(&vec![0xaa; 3000]); // 3 segments (1350 + 1350 + 300)

        let mut pkts = Vec::new();
        assert!(sender.flush_outbound(100, &mut pkts));
        assert!(!pkts.is_empty());

        // Simulate packet loss on first datagram, then RTO retransmission at t = 350ms
        let mut retry_pkts = Vec::new();
        assert!(sender.flush_outbound(350, &mut retry_pkts));
        assert!(!retry_pkts.is_empty());

        let mut delivered = Vec::new();
        for p in retry_pkts.iter().rev() {
            receiver.input_udp_datagram(p, 360, &mut delivered);
        }
        let total: usize = delivered.iter().map(|c| c.len()).sum();
        assert_eq!(total, 3000);
    }

    #[tokio::test]
    async fn test_websocket_rfc6455_ping_pong_and_close_eof() {
        let (c_io, mut s_io) = tokio::io::duplex(65536);
        let mut ws = SwarWebSocketStream::new(c_io);

        let srv = tokio::spawn(async move {
            // Server sends unmasked Ping ("hb") + unmasked Binary ("OK") + unmasked Close (0x88, 0x00)
            s_io.write_all(&[0x89, 0x02, b'h', b'b', 0x82, 0x02, b'O', b'K', 0x88, 0x00])
                .await
                .unwrap();
            let mut pong_hdr = [0u8; 8];
            s_io.read_exact(&mut pong_hdr).await.unwrap();
            assert_eq!(pong_hdr[0], 0x8a); // FIN + Pong opcode
            assert_eq!(pong_hdr[1] & 0x80, 0x80); // Client Pong MUST be masked per RFC 6455 §5.1
            assert_eq!(pong_hdr[1] & 0x7f, 2);
        });

        let mut out = Vec::new();
        ws.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"OK");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn test_websocket_0rtt_early_data_query_strip_and_header_coalesce() {
        let (clean1, ed1, hdr1) = parse_ws_early_data_spec("/vless-ws?ed=2048", None, None);
        assert_eq!(clean1, "/vless-ws");
        assert_eq!(ed1, 2048);
        assert_eq!(hdr1, "Sec-WebSocket-Protocol");

        let (clean2, ed2, hdr2) = parse_ws_early_data_spec("/ws?token=abc&ed=2048&v=2", None, Some("X-Early-Data"));
        assert_eq!(clean2, "/ws?token=abc&v=2");
        assert_eq!(ed2, 2048);
        assert_eq!(hdr2, "X-Early-Data");

        let (c_io, mut s_io) = tokio::io::duplex(65536);
        let srv = tokio::spawn(async move {
            let mut hdr_buf = Vec::new();
            let mut tmp = [0u8; 1024];
            let hdr_end = loop {
                let n = s_io.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                hdr_buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = hdr_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let req_txt = String::from_utf8_lossy(&hdr_buf[..hdr_end]);
            assert!(req_txt.starts_with("GET /vless-ws HTTP/1.1\r\n"), "got: {req_txt}");
            let proto_line = req_txt
                .lines()
                .find(|l| l.starts_with("Sec-WebSocket-Protocol: "))
                .expect("missing 0-RTT Sec-WebSocket-Protocol header");
            let b64_val = proto_line.trim_start_matches("Sec-WebSocket-Protocol: ").trim();
            let early_decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(b64_val)
                .unwrap();
            assert_eq!(early_decoded, b"VLESS_HDR_AND_CLIENT_HELLO");

            // Reply 101 Switching Protocols + pipelined server binary WS frame (`0x82, 0x07, "PONG_ED"`)
            let mut resp = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".to_vec();
            resp.extend_from_slice(&[0x82, 0x07, b'P', b'O', b'N', b'G', b'_', b'E', b'D', 0x88, 0x00]);
            s_io.write_all(&resp).await.unwrap();
        });

        let mut ws = upgrade_websocket_client_ext(
            Box::new(c_io),
            "cdn.example.com",
            "/vless-ws?ed=2048",
            None,
            None,
        )
        .await
        .unwrap();
        ws.write_all(b"VLESS_HDR_AND_CLIENT_HELLO").await.unwrap();
        ws.flush().await.unwrap();

        let mut got = Vec::new();
        ws.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"PONG_ED");
        srv.await.unwrap();
    }
}
