//! Real Async Multi-Protocol DNS Resolver Engine (UDP + TCP + DoT TLS 1.3 + DoH HTTP/2 + DoQ QUIC).
//! Integrates CoW Wire Cache, RFC 2308 Authoritative SOA Negative Cache, RFC 8767 Serve-Stale,
//! 256-bucket Shannon Entropy Tunneling Detection, Fake-IP allocation, and Anti-Loop Physical Socket Binding
//! (`SO_MARK = 0x1a71` on Linux & `IP_UNICAST_IF` on Windows so client DNS never loops into TUN).
//!
//! Anti-Loop & Happy Eyeballs Hardening (v0.7.0):
//! - `DNS_TUN_ACTIVE` atomic guard: strictly disables OS `getaddrinfo` (`tokio::net::lookup_host`) when TUN is active
//!   so Windows `svchost.exe` (`Dnscache`) NEVER loops queries back into `HajimiTun`!
//! - IPv4-first (`A` before `AAAA`) candidate ordering so dual-stack hosts never stall on IPv4-only links.

use crate::cache::CoWDnsQueryCache;
use crate::codec::{build_dns_query, parse_dns_response, response_matches_query, QTYPE_A, QTYPE_AAAA};
use crate::happy_eyeballs::FakeIpPool;
use crate::wire_analyzer::{check_qname_tunnel_anomaly, verify_soa_is_ancestor};
use bytes::Bytes;
use parking_lot::{Mutex, RwLock};
use rustls::pki_types::ServerName;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

static DNS_WINDOWS_OUTBOUND_IFINDEX: AtomicU32 = AtomicU32::new(0);
static DNS_WINDOWS_OUTBOUND_IPV4: AtomicU32 = AtomicU32::new(0);
static DNS_TUN_ACTIVE: AtomicBool = AtomicBool::new(false);
#[cfg(target_os = "linux")]
const DNS_LINUX_SO_MARK: u32 = 0x1a71;
#[cfg(target_os = "linux")]
const LINUX_BYPASS_SPORT_LO: u16 = 28672;
#[cfg(target_os = "linux")]
const LINUX_BYPASS_SPORT_HI: u16 = 29695;
#[cfg(target_os = "linux")]
static LINUX_BYPASS_SPORT_CURSOR: AtomicU32 = AtomicU32::new(0);

/// Linux unprivileged `SCM_RIGHTS` TUN anti-loop helper:
/// When `SO_MARK` fails (`EPERM` without `CAP_NET_ADMIN`) while TUN is active, binds or constrains
/// the socket's source port into `28672..=29695` matching `hajimi-daemon`'s `ip [-6] rule add sport
/// 28672-29695 lookup main priority 8990` rule for both IPv4 and IPv6!
#[cfg(target_os = "linux")]
fn apply_linux_dns_bypass(sock: &Socket, is_ipv6: bool, is_tcp: bool, bind_v4: Option<Ipv4Addr>) -> bool {
    use std::net::Ipv6Addr;
    use std::os::fd::AsRawFd;

    if sock.set_mark(DNS_LINUX_SO_MARK).is_ok() {
        return false;
    }
    if !is_dns_tun_active() {
        return false;
    }
    // 1) Linux 6.3+: `IP_LOCAL_PORT_RANGE` (level IPPROTO_IP = 0, optname = 51) works for both
    //    AF_INET and AF_INET6 TCP connect() and UDP auto-bind while preserving full 4-tuple sharing.
    let range_val: u32 = ((LINUX_BYPASS_SPORT_HI as u32) << 16) | (LINUX_BYPASS_SPORT_LO as u32);
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IP,
            51,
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
    // 2) Fallback for Linux 4.17..6.2 (or explicit UDP bind): pick a free port in 28672..=29695.
    let span = (LINUX_BYPASS_SPORT_HI - LINUX_BYPASS_SPORT_LO + 1) as u32;
    let base = LINUX_BYPASS_SPORT_CURSOR.fetch_add(1, Ordering::Relaxed);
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

pub fn set_dns_windows_outbound_ifindex(if_index: u32) {
    DNS_WINDOWS_OUTBOUND_IFINDEX.store(if_index, Ordering::SeqCst);
    if if_index == 0 {
        DNS_WINDOWS_OUTBOUND_IPV4.store(0, Ordering::SeqCst);
    }
}

pub fn set_dns_windows_outbound_binding(if_index: u32, phys_v4: Option<Ipv4Addr>) {
    DNS_WINDOWS_OUTBOUND_IFINDEX.store(if_index, Ordering::SeqCst);
    DNS_WINDOWS_OUTBOUND_IPV4.store(phys_v4.map(u32::from).unwrap_or(0), Ordering::SeqCst);
}

pub fn get_dns_windows_outbound_ifindex() -> u32 {
    DNS_WINDOWS_OUTBOUND_IFINDEX.load(Ordering::Relaxed)
}

pub fn get_dns_windows_outbound_ipv4() -> Option<Ipv4Addr> {
    let b = DNS_WINDOWS_OUTBOUND_IPV4.load(Ordering::Relaxed);
    if b == 0 { None } else { Some(Ipv4Addr::from(b)) }
}

pub fn set_dns_tun_active(active: bool) {
    DNS_TUN_ACTIVE.store(active, Ordering::SeqCst);
}

pub fn is_dns_tun_active() -> bool {
    DNS_TUN_ACTIVE.load(Ordering::Relaxed)
}

#[cfg(target_os = "macos")]
fn bind_dns_socket_macos(sock: &Socket, is_ipv6: bool, is_loopback: bool) {
    use std::os::fd::AsRawFd;
    let idx = get_dns_windows_outbound_ifindex();
    if idx == 0 || is_loopback {
        return;
    }
    unsafe {
        let raw = sock.as_raw_fd();
        let idx_val: libc::c_uint = idx;
        let (lvl, opt) = if !is_ipv6 { (0, 25) } else { (41, 125) };
        let _ = libc::setsockopt(
            raw,
            lvl,
            opt,
            &idx_val as *const libc::c_uint as *const libc::c_void,
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        );
    }
}

#[cfg(windows)]
fn bind_dns_socket_windows(sock: &Socket, is_ipv6: bool, is_loopback: bool) {
    use std::os::windows::io::AsRawSocket;
    let idx = get_dns_windows_outbound_ifindex();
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

fn bind_protected_dns_std_udp(is_ipv6: bool, is_loopback: bool) -> io::Result<std::net::UdpSocket> {
    let domain = if is_ipv6 { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    let _ = sock.set_recv_buffer_size(512 * 1024);
    #[allow(unused_mut)]
    let mut already_bound = false;
    #[cfg(target_os = "linux")]
    if !is_loopback {
        already_bound = apply_linux_dns_bypass(&sock, is_ipv6, false, get_dns_windows_outbound_ipv4());
    }

    if !already_bound {
        let bind_sa: SocketAddr = if is_ipv6 {
            "[::]:0".parse().unwrap()
        } else if !is_loopback {
            if let Some(v4) = get_dns_windows_outbound_ipv4() {
                SocketAddr::new(IpAddr::V4(v4), 0)
            } else {
                "0.0.0.0:0".parse().unwrap()
            }
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        if sock.bind(&bind_sa.into()).is_err() {
            let fb: SocketAddr = if is_ipv6 { "[::]:0".parse().unwrap() } else { "0.0.0.0:0".parse().unwrap() };
            sock.bind(&fb.into())?;
        }
    }
    #[cfg(windows)]
    bind_dns_socket_windows(&sock, is_ipv6, is_loopback);
    #[cfg(target_os = "macos")]
    bind_dns_socket_macos(&sock, is_ipv6, is_loopback);
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    let _ = is_loopback;
    Ok(sock.into())
}

async fn dial_protected_dns_tcp(addr: SocketAddr) -> io::Result<TcpStream> {
    let domain = if addr.is_ipv6() { Domain::IPV6 } else { Domain::IPV4 };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    let _ = sock.set_nodelay(true);
    let is_loopback = addr.ip().is_loopback();
    #[allow(unused_mut)]
    let mut linux_bound = false;
    #[cfg(target_os = "linux")]
    if !is_loopback {
        linux_bound = apply_linux_dns_bypass(&sock, addr.is_ipv6(), true, get_dns_windows_outbound_ipv4());
    }
    if !is_loopback && !linux_bound {
        #[cfg(windows)]
        {
            let bind_sa: SocketAddr = if addr.is_ipv6() {
                "[::]:0".parse().unwrap()
            } else if let Some(v4) = get_dns_windows_outbound_ipv4() {
                SocketAddr::new(IpAddr::V4(v4), 0)
            } else {
                "0.0.0.0:0".parse().unwrap()
            };
            let _ = sock.bind(&bind_sa.into());
            bind_dns_socket_windows(&sock, addr.is_ipv6(), false);
        }
        #[cfg(not(windows))]
        {
            if !addr.is_ipv6() {
                if let Some(v4) = get_dns_windows_outbound_ipv4() {
                    let _ = sock.bind(&SocketAddr::new(IpAddr::V4(v4), 0).into());
                }
            }
            #[cfg(target_os = "macos")]
            bind_dns_socket_macos(&sock, addr.is_ipv6(), false);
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

pub fn is_fake_ip_v4(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            oct[0] == 198 && (oct[1] == 18 || oct[1] == 19)
        }
        IpAddr::V6(_) => false,
    }
}

#[derive(Debug, Clone)]
pub enum UpstreamDnsSpec {
    Udp(SocketAddr),
    Tcp(SocketAddr),
    Dot { server_addr: SocketAddr, server_name: String },
    Doh { server_addr: SocketAddr, server_name: String, path: String },
    Doq { server_addr: SocketAddr, server_name: String },
}

impl UpstreamDnsSpec {
    /// `true` for DoT / DoH / DoQ upstreams (queries are not observable on the wire).
    pub fn is_encrypted(&self) -> bool {
        matches!(self, Self::Dot { .. } | Self::Doh { .. } | Self::Doq { .. })
    }

    pub fn is_loopback_server(&self) -> bool {
        let sa = match self {
            Self::Udp(a) | Self::Tcp(a) => *a,
            Self::Dot { server_addr, .. }
            | Self::Doh { server_addr, .. }
            | Self::Doq { server_addr, .. } => *server_addr,
        };
        sa.ip().is_loopback()
    }

    fn is_domestic_cn_resolver(&self) -> bool {
        match self {
            Self::Udp(a) | Self::Tcp(a) => matches!(
                a.ip(),
                IpAddr::V4(v4) if v4 == Ipv4Addr::new(223, 5, 5, 5)
                    || v4 == Ipv4Addr::new(223, 6, 6, 6)
                    || v4 == Ipv4Addr::new(119, 29, 29, 29)
                    || v4 == Ipv4Addr::new(114, 114, 114, 114)
                    || v4 == Ipv4Addr::new(1, 12, 12, 12)
            ),
            Self::Dot { server_name, .. }
            | Self::Doh { server_name, .. }
            | Self::Doq { server_name, .. } => {
                let s = server_name.to_ascii_lowercase();
                s.contains("alidns") || s.ends_with(".pub") || s == "doh.pub" || s == "dot.pub"
            }
        }
    }

    pub fn parse_endpoint(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        if let Some(rest) = s.strip_prefix("tls://") {
            let host_only = rest.split('/').next().unwrap_or(rest);
            let (host, port) = split_host_port(host_only, 853);
            let ip = bootstrap_known_doh_ip(host).unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            Some(Self::Dot {
                server_addr: SocketAddr::new(ip, port),
                server_name: host.to_string(),
            })
        } else if let Some(rest) = s.strip_prefix("https://") {
            let (authority, path_part) = match rest.split_once('/') {
                Some((a, p)) => (a, format!("/{p}")),
                None => (rest, "/dns-query".to_string()),
            };
            let (host, port) = split_host_port(authority, 443);
            let ip = bootstrap_known_doh_ip(host).unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            Some(Self::Doh {
                server_addr: SocketAddr::new(ip, port),
                server_name: host.to_string(),
                path: path_part,
            })
        } else if let Some(rest) = s.strip_prefix("quic://") {
            let host_only = rest.split('/').next().unwrap_or(rest);
            let (host, port) = split_host_port(host_only, 853);
            let ip = bootstrap_known_doh_ip(host).unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            Some(Self::Doq {
                server_addr: SocketAddr::new(ip, port),
                server_name: host.to_string(),
            })
        } else if let Some(rest) = s.strip_prefix("tcp://") {
            let (host, port) = split_host_port(rest, 53);
            let ip: IpAddr = host.trim_matches(['[', ']']).parse().ok()?;
            Some(Self::Tcp(SocketAddr::new(ip, port)))
        } else {
            let clean = s.strip_prefix("udp://").unwrap_or(s);
            let (host, port) = split_host_port(clean, 53);
            let ip: IpAddr = host.trim_matches(['[', ']']).parse().ok()?;
            Some(Self::Udp(SocketAddr::new(ip, port)))
        }
    }
}

fn split_host_port(input: &str, default_port: u16) -> (&str, u16) {
    if let Some(rest) = input.strip_prefix('[') {
        if let Some((v6, after)) = rest.split_once(']') {
            if let Some(p_str) = after.strip_prefix(':') {
                if let Ok(port) = p_str.parse::<u16>() {
                    return (v6, port);
                }
            }
            return (v6, default_port);
        }
    }
    if input.matches(':').count() == 1 {
        if let Some((h, p)) = input.rsplit_once(':') {
            if let Ok(port) = p.parse::<u16>() {
                return (h, port);
            }
        }
    }
    (input, default_port)
}

fn bootstrap_known_doh_ip(host: &str) -> Option<IpAddr> {
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        return Some(ip);
    }
    match host.trim_end_matches('.').to_ascii_lowercase().as_str() {
        "dns.cloudflare.com" | "cloudflare-dns.com" | "one.one.one.one" => {
            Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
        }
        "dns.google" | "dns.google.com" => Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
        "dns.quad9.net" => Some(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))),
        "dns.alidns.com" | "alidns.com" => Some(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))),
        "doh.pub" | "dot.pub" | "dns.pub" => Some(IpAddr::V4(Ipv4Addr::new(1, 12, 12, 12))),
        "dns.adguard-dns.com" | "dns.adguard.com" => Some(IpAddr::V4(Ipv4Addr::new(94, 140, 14, 14))),
        "doh.opendns.com" => Some(IpAddr::V4(Ipv4Addr::new(208, 67, 222, 222))),
        "doh.sb" | "dot.sb" => Some(IpAddr::V4(Ipv4Addr::new(185, 222, 222, 222))),
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub struct DnsResolverConfig {
    pub upstreams: Vec<UpstreamDnsSpec>,
    pub timeout: Duration,
    pub serve_stale_secs: u64,
    pub ipv6_enabled: bool,
}

impl Default for DnsResolverConfig {
    fn default() -> Self {
        Self {
            upstreams: vec![
                UpstreamDnsSpec::Doh {
                    server_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)), 443),
                    server_name: "dns.alidns.com".to_string(),
                    path: "/dns-query".to_string(),
                },
                UpstreamDnsSpec::Doh {
                    server_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443),
                    server_name: "cloudflare-dns.com".to_string(),
                    path: "/dns-query".to_string(),
                },
                UpstreamDnsSpec::Udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)), 53)),
                UpstreamDnsSpec::Udp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)),
            ],
            timeout: Duration::from_millis(1800),
            serve_stale_secs: 3600,
            ipv6_enabled: false,
        }
    }
}

/// Cache key for DoQ endpoints: (is_ipv6, is_loopback, outbound ifindex, outbound bound IPv4).
/// The binding parts are included so a network / TUN state change never reuses a socket bound to a
/// stale (or TUN-looping) interface.
type DoqEndpointKey = (bool, bool, u32, u32);

/// Max number of hostile/unrelated UDP datagrams ignored per UDP DNS exchange (audit C8).
const MAX_IGNORED_UDP_DATAGRAMS: usize = 32;
/// Explicit recursion bound on `resolve_host` (audit C11).
const MAX_RESOLVE_HOST_DEPTH: u8 = 4;
/// TTL for bootstrapped DoH/DoT/DoQ server hostname IPs.
const BOOTSTRAP_CACHE_TTL: Duration = Duration::from_secs(600);

type DotConnStream = tokio_rustls::client::TlsStream<TcpStream>;

pub struct DnsResolverEngine {
    cfg: RwLock<DnsResolverConfig>,
    pub wire_cache: CoWDnsQueryCache,
    negative_cache: Mutex<HashMap<(String, u16), Instant>>,
    fake_ip: RwLock<FakeIpPool>,
    tls_connector: TlsConnector,
    dot_tls_connector: TlsConnector,
    doh_h2_pool: Mutex<HashMap<(DoqEndpointKey, SocketAddr, String), h2::client::SendRequest<Bytes>>>,
    dot_pool: Mutex<HashMap<(DoqEndpointKey, SocketAddr, String), Vec<DotConnStream>>>,
    /// Audit C1: when `true` (default) and at least one encrypted upstream (DoH/DoT/DoQ) is configured,
    /// user queries are NEVER sent over plaintext UDP/TCP (no hardcoded plaintext fallback, no OS resolver).
    strict_encrypted: AtomicBool,
    /// Audit C15: pre-built DoQ QUIC client configuration + cached QUIC endpoints and connections.
    doq_client_cfg: quinn::ClientConfig,
    doq_endpoints: Mutex<HashMap<DoqEndpointKey, quinn::Endpoint>>,
    doq_conns: Mutex<HashMap<(DoqEndpointKey, SocketAddr, String), quinn::Connection>>,
    /// Cached plaintext-bootstrapped IPs exclusively for DoH/DoT/DoQ upstream server hostnames.
    bootstrap_cache: Mutex<HashMap<String, (IpAddr, Instant)>>,
}

impl DnsResolverEngine {
    pub fn new(cfg: DnsResolverConfig) -> Self {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let roots = Arc::new(roots);
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .expect("valid TLS 1.2/1.3 baseline")
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        tls_cfg.resumption = rustls::client::Resumption::in_memory_sessions(64);

        // RFC 7858 DNS-over-TLS (port 853): must NOT advertise `h2` / `http/1.1` ALPN!
        let mut dot_tls_cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .expect("valid TLS 1.2/1.3 baseline")
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        dot_tls_cfg.alpn_protocols = Vec::new();
        dot_tls_cfg.resumption = rustls::client::Resumption::in_memory_sessions(64);

        let mut doq_tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid TLS 1.2/1.3 baseline")
            .with_root_certificates(roots)
            .with_no_client_auth();
        doq_tls_cfg.alpn_protocols = vec![b"doq".to_vec()];
        doq_tls_cfg.resumption = rustls::client::Resumption::in_memory_sessions(32);
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(doq_tls_cfg)
            .expect("ring provider supports QUIC TLS 1.3");
        let doq_client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));

        Self {
            cfg: RwLock::new(cfg),
            wire_cache: CoWDnsQueryCache::new(),
            negative_cache: Mutex::new(HashMap::new()),
            fake_ip: RwLock::new(FakeIpPool::new()),
            tls_connector: TlsConnector::from(Arc::new(tls_cfg)),
            dot_tls_connector: TlsConnector::from(Arc::new(dot_tls_cfg)),
            doh_h2_pool: Mutex::new(HashMap::new()),
            dot_pool: Mutex::new(HashMap::new()),
            strict_encrypted: AtomicBool::new(true),
            doq_client_cfg,
            doq_endpoints: Mutex::new(HashMap::new()),
            doq_conns: Mutex::new(HashMap::new()),
            bootstrap_cache: Mutex::new(HashMap::new()),
        }
    }

    /// Enables/disables strict encrypted DNS (default: enabled). See `strict_encrypted` field docs.
    pub fn set_strict_encrypted(&self, strict: bool) {
        self.strict_encrypted.store(strict, Ordering::SeqCst);
    }

    pub fn strict_encrypted(&self) -> bool {
        self.strict_encrypted.load(Ordering::Relaxed)
    }

    /// `true` when strict mode is on AND at least one encrypted upstream is configured, i.e. plaintext
    /// DNS must not be used for user queries.
    pub fn strict_encrypted_active(&self) -> bool {
        self.strict_encrypted() && self.cfg.read().upstreams.iter().any(UpstreamDnsSpec::is_encrypted)
    }

    /// Upstreams allowed for user queries (+ timeout and serve-stale window).
    ///
    /// In strict mode plaintext upstreams are dropped for user queries; DoH/DoT/DoQ server hostnames
    /// are bootstrapped separately via `bootstrap_known_doh_ip` / `resolve_encrypted_server_addr`.
    fn user_query_upstreams(&self) -> (Vec<UpstreamDnsSpec>, Duration, u64) {
        let g = self.cfg.read();
        let strict = self.strict_encrypted() && g.upstreams.iter().any(UpstreamDnsSpec::is_encrypted);
        let ups: Vec<UpstreamDnsSpec> = if strict {
            g.upstreams.iter().filter(|u| u.is_encrypted()).cloned().collect()
        } else {
            g.upstreams.clone()
        };
        (ups, g.timeout, g.serve_stale_secs)
    }

    pub fn update_config(&self, cfg: DnsResolverConfig) {
        *self.cfg.write() = cfg;
    }

    pub fn config_snapshot(&self) -> DnsResolverConfig {
        self.cfg.read().clone()
    }

    /// Flushes the answer caches and pooled transport connections (e.g. across network roams).
    /// Audit C10: the Fake-IP pool is intentionally NOT reset here (apps keep using cached
    /// `198.18.x.x` answers across network changes); use `reset_fake_ip_pool`.
    pub fn flush_caches(&self) {
        self.wire_cache.clear();
        self.negative_cache.lock().clear();
        self.bootstrap_cache.lock().clear();
        self.doh_h2_pool.lock().clear();
        self.dot_pool.lock().clear();
        self.doq_conns.lock().clear();
        self.doq_endpoints.lock().clear();
    }

    /// Returns `true` when `host` is the configured `server_name` of a DoT/DoH/DoQ upstream (not an IP literal).
    fn is_encrypted_upstream_hostname(&self, host: &str) -> bool {
        let norm = host.trim().trim_matches(['[', ']']).trim_end_matches('.');
        if norm.is_empty() || norm.parse::<IpAddr>().is_ok() {
            return false;
        }
        let g = self.cfg.read();
        g.upstreams.iter().any(|u| match u {
            UpstreamDnsSpec::Dot { server_name, .. }
            | UpstreamDnsSpec::Doh { server_name, .. }
            | UpstreamDnsSpec::Doq { server_name, .. } => {
                server_name.trim_end_matches('.').eq_ignore_ascii_case(norm)
            }
            UpstreamDnsSpec::Udp(_) | UpstreamDnsSpec::Tcp(_) => false,
        })
    }

    /// Acyclic plaintext bootstrap resolver used ONLY for DoH/DoT/DoQ server hostnames (or when
    /// `strict_encrypted_active()` is false). Never calls `resolve_host`, `query_qtype`, or any
    /// encrypted upstream, so bootstrap resolution can never recurse.
    async fn bootstrap_resolve_plaintext(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        let clean = host.trim().trim_matches(['[', ']']).trim_end_matches('.');
        if let Ok(ip) = clean.parse::<IpAddr>() {
            if !ip.is_unspecified() && !is_fake_ip_v4(ip) {
                return Ok(vec![ip]);
            }
        }
        let tx_id: u16 = rand::random();
        let qwire = build_dns_query(tx_id, clean, QTYPE_A)?;

        let configured_plain: Vec<(SocketAddr, bool)> = {
            let g = self.cfg.read();
            g.upstreams
                .iter()
                .filter_map(|u| match u {
                    UpstreamDnsSpec::Udp(addr) => Some((*addr, false)),
                    UpstreamDnsSpec::Tcp(addr) => Some((*addr, true)),
                    _ => None,
                })
                .collect()
        };

        for &(addr, is_tcp) in &configured_plain {
            if let Ok(Ok(resp)) = tokio::time::timeout(
                Duration::from_millis(900),
                self.exchange_wire_plaintext(addr, is_tcp, &qwire),
            )
            .await
            {
                if let Ok(parsed) = parse_dns_response(&resp) {
                    let real_ips: Vec<IpAddr> = parsed
                        .ips
                        .into_iter()
                        .filter(|&ip| !ip.is_unspecified() && !is_fake_ip_v4(ip))
                        .collect();
                    if !real_ips.is_empty() {
                        return Ok(real_ips);
                    }
                }
            }
        }

        // Protected physical-NIC bootstrap UDP & TCP fallback (strictly bound to physical NIC!)
        for boot_ip in [
            Ipv4Addr::new(223, 5, 5, 5),
            Ipv4Addr::new(119, 29, 29, 29),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(8, 8, 8, 8),
        ] {
            let boot_sa = SocketAddr::new(IpAddr::V4(boot_ip), 53);
            if let Ok(Ok(resp)) = tokio::time::timeout(
                Duration::from_millis(900),
                self.exchange_wire_plaintext(boot_sa, false, &qwire),
            )
            .await
            {
                if let Ok(parsed) = parse_dns_response(&resp) {
                    let real_ips: Vec<IpAddr> = parsed
                        .ips
                        .into_iter()
                        .filter(|&ip| !ip.is_unspecified() && !is_fake_ip_v4(ip))
                        .collect();
                    if !real_ips.is_empty() {
                        return Ok(real_ips);
                    }
                }
            }
            if let Ok(Ok(resp)) = tokio::time::timeout(
                Duration::from_millis(1000),
                self.exchange_wire_plaintext(boot_sa, true, &qwire),
            )
            .await
            {
                if let Ok(parsed) = parse_dns_response(&resp) {
                    let real_ips: Vec<IpAddr> = parsed
                        .ips
                        .into_iter()
                        .filter(|&ip| !ip.is_unspecified() && !is_fake_ip_v4(ip))
                        .collect();
                    if !real_ips.is_empty() {
                        return Ok(real_ips);
                    }
                }
            }
        }
        Err(format!("bootstrap plaintext DNS resolution failed for {clean}"))
    }

    /// Resolves `server_addr` for a DoT/DoH/DoQ upstream when `parse_endpoint` left an unspecified IP
    /// (`0.0.0.0`) for a custom hostname, caching the bootstrapped IP without ever leaking user queries.
    async fn resolve_encrypted_server_addr(
        &self,
        server_addr: SocketAddr,
        server_name: &str,
    ) -> Result<SocketAddr, String> {
        if !server_addr.ip().is_unspecified() {
            return Ok(server_addr);
        }
        if let Some(ip) = bootstrap_known_doh_ip(server_name) {
            return Ok(SocketAddr::new(ip, server_addr.port()));
        }
        let key = server_name.trim().trim_end_matches('.').to_ascii_lowercase();
        {
            let now = Instant::now();
            let guard = self.bootstrap_cache.lock();
            if let Some(&(ip, exp)) = guard.get(&key) {
                if now < exp {
                    return Ok(SocketAddr::new(ip, server_addr.port()));
                }
            }
        }
        let ips = self.bootstrap_resolve_plaintext(&key).await?;
        let ip = *ips
            .first()
            .ok_or_else(|| format!("no bootstrap IP resolved for encrypted DNS host {server_name}"))?;
        {
            let now = Instant::now();
            let mut guard = self.bootstrap_cache.lock();
            if guard.len() >= 64 {
                guard.retain(|_, &mut (_, exp)| exp > now);
                if guard.len() >= 64 {
                    guard.clear();
                }
            }
            guard.insert(key, (ip, now + BOOTSTRAP_CACHE_TTL));
        }
        Ok(SocketAddr::new(ip, server_addr.port()))
    }

    /// Explicitly drops every Fake-IP mapping (e.g. on full engine restart).
    pub fn reset_fake_ip_pool(&self) {
        *self.fake_ip.write() = FakeIpPool::new();
    }

    pub fn allocate_fake_ip(&self, domain: &str) -> Ipv4Addr {
        self.fake_ip.write().allocate(domain)
    }

    /// Like `allocate_fake_ip`, but returns `None` for IP-literal qnames (no mapping is created).
    pub fn try_allocate_fake_ip(&self, domain: &str) -> Option<Ipv4Addr> {
        self.fake_ip.write().try_allocate(domain)
    }

    pub fn lookup_fake_ip_domain(&self, ip: Ipv4Addr) -> Option<String> {
        // Fast read-lock miss check (e.g. when probing non-Fake-IP addresses) before acquiring write lock to touch LRU.
        if !self.fake_ip.read().contains_ip(ip) {
            return None;
        }
        self.fake_ip.write().reverse_lookup_touch(ip)
    }

    pub async fn resolve_host(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        self.resolve_host_with_depth(host, 0).await
    }

    async fn resolve_host_with_depth(&self, host: &str, depth: u8) -> Result<Vec<IpAddr>, String> {
        if depth > MAX_RESOLVE_HOST_DEPTH {
            return Err(format!("DNS resolve_host recursion depth exceeded for {host}"));
        }
        let clean_host = host.trim().trim_matches(['[', ']']);
        if let Ok(ip) = clean_host.parse::<IpAddr>() {
            if let IpAddr::V4(v4) = ip {
                if let Some(real_domain) = self.lookup_fake_ip_domain(v4) {
                    // Recursion guard (audit C11): a fake mapping must point at a real domain name; if it
                    // were an IP literal the recursive call could loop forever.
                    if real_domain.trim().trim_matches(['[', ']']).parse::<IpAddr>().is_ok() {
                        return Err(format!("Fake-IP {v4} maps to IP literal {real_domain}"));
                    }
                    return Box::pin(self.resolve_host_with_depth(&real_domain, depth + 1)).await;
                }
            }
            return Ok(vec![ip]);
        }

        check_qname_tunnel_anomaly(clean_host).map_err(|e| e.to_string())?;

        let ipv6_on = self.cfg.read().ipv6_enabled;
        let mut addrs = Vec::new();
        if ipv6_on {
            let (v4_res, v6_res) = tokio::join!(
                self.query_qtype(clean_host, QTYPE_A),
                self.query_qtype(clean_host, QTYPE_AAAA)
            );
            // Always place IPv4 (`A`) candidates BEFORE IPv6 (`AAAA`) candidates!
            if let Ok(v4) = v4_res {
                addrs.extend(v4.into_iter().filter(|&ip| ip.is_ipv4() && !is_fake_ip_v4(ip)));
            }
            if let Ok(v6) = v6_res {
                addrs.extend(v6.into_iter().filter(|&ip| ip.is_ipv6()));
            }
        } else if let Ok(v4) = self.query_qtype(clean_host, QTYPE_A).await {
            addrs.extend(v4.into_iter().filter(|&ip| !is_fake_ip_v4(ip)));
        }

        if !addrs.is_empty() {
            return Ok(addrs);
        }

        // Audit C1: with strict encrypted DNS and at least one encrypted upstream configured, never
        // fall back to hardcoded plaintext resolvers or the OS resolver for user queries (both leak
        // the qname). Bootstrap resolution is permitted ONLY for configured DoH/DoT/DoQ server hostnames.
        if self.strict_encrypted_active() && !self.is_encrypted_upstream_hostname(clean_host) {
            return Err(format!(
                "encrypted DNS resolution failed for {clean_host} (strict mode, no plaintext fallback)"
            ));
        }

        if let Ok(boot_ips) = self.bootstrap_resolve_plaintext(clean_host).await {
            return Ok(boot_ips);
        }

        // CRITICAL ANTI-LOOP: When TUN is active, NEVER call `tokio::net::lookup_host` (`getaddrinfo`),
        // because Windows `Dnscache` (`svchost.exe`) sends DNS queries right back into `HajimiTun`!
        if is_dns_tun_active() {
            return Err(format!("protected physical-NIC DNS resolution timed out for {clean_host}"));
        }

        let fallback = tokio::net::lookup_host((clean_host, 0))
            .await
            .map_err(|e| format!("DNS resolution failed for {clean_host}: {e}"))?;
        let mut v4_list = Vec::new();
        let mut v6_list = Vec::new();
        for sa in fallback {
            let ip = sa.ip();
            if is_fake_ip_v4(ip) {
                continue;
            }
            if ip.is_ipv4() {
                v4_list.push(ip);
            } else if ipv6_on {
                v6_list.push(ip);
            }
        }
        v4_list.extend(v6_list);
        if v4_list.is_empty() {
            Err(format!("no non-FakeIP DNS records found for {clean_host}"))
        } else {
            Ok(v4_list)
        }
    }

    pub async fn exchange_raw_dns_query(&self, query_wire: &[u8]) -> Result<Vec<u8>, String> {
        let (upstreams, timeout, _) = self.user_query_upstreams();
        let mut last_err = "no DNS upstreams configured".to_string();
        for upstream in &upstreams {
            match tokio::time::timeout(timeout, self.exchange_wire(upstream, query_wire)).await {
                Ok(Ok(resp)) => return Ok(resp),
                Ok(Err(e)) => last_err = e,
                Err(_) => last_err = "DNS upstream query timed out".to_string(),
            }
        }
        Err(last_err)
    }

    pub async fn query_qtype(&self, qname: &str, qtype: u16) -> Result<Vec<IpAddr>, String> {
        self.query_qtype_ext(qname, qtype, false).await
    }

    /// Resolves `A` records specifically for `GEOIP` / `IP-CIDR` routing rule evaluation using ONLY the
    /// user's configured DNS upstreams (honoring `strict_encrypted_active()` so zero plaintext UDP leaks occur),
    /// preferring configured encrypted domestic DoH/DoT/DoQ resolvers first so dual-CDN Chinese domains
    /// (e.g. `www.zhihu.com`, `pss.bdstatic.com`, `baidu.com`) resolve to Mainland China CDN IPs rather than
    /// overseas anycast CDN IPs, without polluting `wire_cache` for non-CN domains.
    pub async fn resolve_for_routing_geoip(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        let clean = host.trim().trim_matches(['[', ']']).trim_end_matches('.');
        if let Ok(ip) = clean.parse::<IpAddr>() {
            if !ip.is_unspecified() && !is_fake_ip_v4(ip) {
                return Ok(vec![ip]);
            }
            return Err("invalid IP literal for GeoIP routing".to_string());
        }
        check_qname_tunnel_anomaly(clean).map_err(|e| e.to_string())?;
        self.query_qtype_ext(clean, QTYPE_A, true).await
    }

    async fn query_qtype_ext(
        &self,
        qname: &str,
        qtype: u16,
        prefer_domestic_for_geoip: bool,
    ) -> Result<Vec<IpAddr>, String> {
        let norm = qname.trim_end_matches('.').to_ascii_lowercase();
        let neg_key = (norm.clone(), qtype);
        {
            let guard = self.negative_cache.lock();
            if let Some(&exp) = guard.get(&neg_key) {
                if Instant::now() < exp {
                    return Ok(Vec::new());
                }
            }
        }

        let tx_id: u16 = rand::random();
        if let Some((cached_wire, _stale)) = self.wire_cache.lookup(&norm, qtype, tx_id, false) {
            if let Ok(parsed) = parse_dns_response(&cached_wire) {
                return Ok(parsed.ips);
            }
        }

        let query_wire = build_dns_query(tx_id, &norm, qtype)?;
        let (mut upstreams, timeout, serve_stale_secs) = self.user_query_upstreams();
        let matches_domain = |d: &str| -> bool {
            norm == d || (norm.len() > d.len() && norm.ends_with(d) && norm.as_bytes()[norm.len() - d.len() - 1] == b'.')
        };
        // Prefer domestic DoH/DNS for `.cn` & known domestic domains and non-domestic DoH/DNS first for other
        // domains while ALWAYS keeping encrypted upstreams ahead of plaintext upstreams.
        let is_likely_cn = norm.ends_with(".cn")
            || [
                "baidu.com",
                "bdstatic.com",
                "bcebos.com",
                "qq.com",
                "gtimg.cn",
                "myqcloud.com",
                "taobao.com",
                "tmall.com",
                "alicdn.com",
                "aliyun.com",
                "bilibili.com",
                "hdslb.com",
                "zhihu.com",
                "zhimg.com",
                "163.com",
                "126.net",
                "jd.com",
                "360buyimg.com",
                "weibo.com",
                "douyin.com",
                "bytedance.com",
            ]
            .iter()
            .any(|d| matches_domain(d));
        if upstreams.len() > 1 {
            let want_domestic = prefer_domestic_for_geoip || is_likely_cn;
            if upstreams.iter().any(UpstreamDnsSpec::is_domestic_cn_resolver)
                && upstreams.iter().any(|u| !u.is_domestic_cn_resolver())
            {
                upstreams.sort_by_key(|u| {
                    let enc_rank = u8::from(!u.is_encrypted());
                    let dom_rank = if want_domestic {
                        u8::from(!u.is_domestic_cn_resolver())
                    } else {
                        u8::from(u.is_domestic_cn_resolver())
                    };
                    (enc_rank, dom_rank)
                });
            }
        }
        let is_localhost_q = norm == "localhost" || norm.ends_with(".localhost");

        let mut last_err = String::from("no DNS upstreams configured");
        for upstream in &upstreams {
            match tokio::time::timeout(timeout, self.exchange_wire(upstream, &query_wire)).await {
                Ok(Ok(resp_wire)) => {
                    let parsed = parse_dns_response(&resp_wire)?;
                    if parsed.tx_id != tx_id
                        && !matches!(
                            upstream,
                            UpstreamDnsSpec::Doh { .. } | UpstreamDnsSpec::Doq { .. }
                        )
                    {
                        last_err = "DNS TxID mismatch".to_string();
                        continue;
                    }
                    // Filter sinkhole / bogon answers (`0.0.0.0`, `::`, Fake-IP `198.18.0.0/15`, and loopback
                    // `127.0.0.0/8` / `::1` from non-loopback public resolvers on non-localhost queries).
                    let allow_loopback_ans = is_localhost_q || upstream.is_loopback_server();
                    let clean_ips: Vec<IpAddr> = parsed
                        .ips
                        .iter()
                        .copied()
                        .filter(|&ip| {
                            !ip.is_unspecified()
                                && !is_fake_ip_v4(ip)
                                && (allow_loopback_ans || !ip.is_loopback())
                        })
                        .collect();
                    if !parsed.ips.is_empty() && clean_ips.is_empty() {
                        last_err = "DNS upstream returned sinkhole/bogon IP".to_string();
                        continue;
                    }
                    if parsed.rcode == 3 || (parsed.rcode == 0 && clean_ips.is_empty()) {
                        if !prefer_domestic_for_geoip {
                            if let (Some(soa_zone), Some(neg_ttl)) =
                                (&parsed.authority_soa_zone, parsed.authority_soa_ttl)
                            {
                                verify_soa_is_ancestor(&norm, soa_zone).map_err(|e| e.to_string())?;
                                {
                                    let now = Instant::now();
                                    let mut ng = self.negative_cache.lock();
                                    if ng.len() >= 1024 {
                                        ng.retain(|_, &mut exp| exp > now);
                                    }
                                    if ng.len() < 2048 {
                                        ng.insert(neg_key, now + Duration::from_secs(neg_ttl as u64));
                                    }
                                }
                            }
                        }
                        return Ok(Vec::new());
                    }
                    if parsed.rcode == 0 && !clean_ips.is_empty() {
                        if !prefer_domestic_for_geoip || is_likely_cn || !upstream.is_domestic_cn_resolver() {
                            self.wire_cache.insert(
                                &norm,
                                qtype,
                                resp_wire,
                                parsed.ttl_offsets,
                                parsed.min_ttl,
                                serve_stale_secs,
                            );
                        }
                        return Ok(clean_ips);
                    }
                }
                Ok(Err(e)) => last_err = e,
                Err(_) => last_err = "DNS upstream query timed out".to_string(),
            }
        }

        if let Some((stale_wire, _)) = self.wire_cache.lookup(&norm, qtype, tx_id, true) {
            if let Ok(parsed) = parse_dns_response(&stale_wire) {
                return Ok(parsed.ips);
            }
        }
        Err(last_err)
    }

    #[inline]
    fn doq_endpoint_key(server_addr: &SocketAddr) -> DoqEndpointKey {
        (
            server_addr.is_ipv6(),
            server_addr.ip().is_loopback(),
            get_dns_windows_outbound_ifindex(),
            DNS_WINDOWS_OUTBOUND_IPV4.load(Ordering::Relaxed),
        )
    }

    /// Returns a cached QUIC endpoint for DoQ (audit C15), creating it on first use.
    fn doq_endpoint(&self, server_addr: &SocketAddr) -> Result<(DoqEndpointKey, quinn::Endpoint), String> {
        let key = Self::doq_endpoint_key(server_addr);
        if let Some(ep) = self.doq_endpoints.lock().get(&key) {
            return Ok((key, ep.clone()));
        }

        let std_udp = bind_protected_dns_std_udp(key.0, key.1).map_err(|e| e.to_string())?;
        let mut endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            std_udp,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|e| e.to_string())?;
        endpoint.set_default_client_config(self.doq_client_cfg.clone());

        let mut guard = self.doq_endpoints.lock();
        if guard.len() >= 8 {
            // Old keys belong to previous network bindings; drop them.
            guard.clear();
        }
        guard.insert(key, endpoint.clone());
        Ok((key, endpoint))
    }

    /// Returns a cached live QUIC connection to `(server_addr, server_name)` for DoQ (audit C15).
    async fn doq_connection(&self, server_addr: SocketAddr, server_name: &str) -> Result<quinn::Connection, String> {
        let (ep_key, endpoint) = self.doq_endpoint(&server_addr)?;
        let conn_key = (ep_key, server_addr, server_name.to_string());
        {
            let mut guard = self.doq_conns.lock();
            if let Some(existing) = guard.get(&conn_key) {
                if existing.close_reason().is_none() {
                    return Ok(existing.clone());
                }
                guard.remove(&conn_key);
            }
        }
        let conn = endpoint
            .connect(server_addr, server_name)
            .map_err(|e| e.to_string())?
            .await
            .map_err(|e| e.to_string())?;
        {
            let mut guard = self.doq_conns.lock();
            guard.retain(|_, c| c.close_reason().is_none());
            if guard.len() >= 16 {
                guard.clear();
            }
            guard.insert(conn_key, conn.clone());
        }
        Ok(conn)
    }

    /// Performs one plaintext UDP or TCP DNS exchange and validates the answer against `query_wire`
    /// (audit C8). Kept separate from `exchange_wire` so `bootstrap_resolve_plaintext` is statically acyclic.
    async fn exchange_wire_plaintext(
        &self,
        addr: SocketAddr,
        is_tcp: bool,
        query_wire: &[u8],
    ) -> Result<Vec<u8>, String> {
        let resp = if is_tcp {
            let mut stream = dial_protected_dns_tcp(addr).await.map_err(|e| e.to_string())?;
            send_tcp_dns_frame(&mut stream, query_wire).await?
        } else {
            let std_udp = bind_protected_dns_std_udp(addr.is_ipv6(), addr.ip().is_loopback())
                .map_err(|e| e.to_string())?;
            let sock = UdpSocket::from_std(std_udp).map_err(|e| e.to_string())?;
            sock.send_to(query_wire, addr).await.map_err(|e| e.to_string())?;
            let mut buf = [0u8; 4096];
            // Audit C8: ignore datagrams from other sources or not answering our question
            // (off-path spoofing); keep waiting – callers bound this with a timeout.
            let mut matched = None;
            for _ in 0..MAX_IGNORED_UDP_DATAGRAMS {
                let (n, src) = sock.recv_from(&mut buf).await.map_err(|e| e.to_string())?;
                if src.ip() != addr.ip() || src.port() != addr.port() {
                    continue;
                }
                if !response_matches_query(query_wire, &buf[..n]) {
                    continue;
                }
                matched = Some(buf[..n].to_vec());
                break;
            }
            matched.ok_or_else(|| "too many unmatched UDP DNS datagrams".to_string())?
        };
        if !response_matches_query(query_wire, &resp) {
            return Err("DNS response does not match query (TxID/question mismatch)".to_string());
        }
        Ok(resp)
    }

    /// Performs one exchange and validates the answer against the query (audit C8): the response must
    /// be a reply (QR=1) with the same TxID and the same question (case-insensitive QNAME + QTYPE).
    async fn exchange_wire(&self, upstream: &UpstreamDnsSpec, query_wire: &[u8]) -> Result<Vec<u8>, String> {
        let resp = self.exchange_wire_unchecked(upstream, query_wire).await?;
        if !response_matches_query(query_wire, &resp) {
            return Err("DNS response does not match query (TxID/question mismatch)".to_string());
        }
        Ok(resp)
    }

    async fn exchange_wire_unchecked(
        &self,
        upstream: &UpstreamDnsSpec,
        query_wire: &[u8],
    ) -> Result<Vec<u8>, String> {
        match upstream {
            UpstreamDnsSpec::Udp(addr) => self.exchange_wire_plaintext(*addr, false, query_wire).await,
            UpstreamDnsSpec::Tcp(addr) => self.exchange_wire_plaintext(*addr, true, query_wire).await,
            UpstreamDnsSpec::Dot {
                server_addr,
                server_name,
            } => {
                let resolved_addr = self.resolve_encrypted_server_addr(*server_addr, server_name).await?;
                let ep_key = Self::doq_endpoint_key(&resolved_addr);
                let pool_key = (ep_key, resolved_addr, server_name.clone());
                let cached_dot = self.dot_pool.lock().get_mut(&pool_key).and_then(Vec::pop);
                if let Some(mut tls) = cached_dot {
                    if let Ok(resp) = send_tcp_dns_frame(&mut tls, query_wire).await {
                        let mut g = self.dot_pool.lock();
                        let bucket = g.entry(pool_key).or_default();
                        if bucket.len() < 4 {
                            bucket.push(tls);
                        }
                        return Ok(resp);
                    }
                }
                let tcp = dial_protected_dns_tcp(resolved_addr)
                    .await
                    .map_err(|e| e.to_string())?;
                let sni = ServerName::try_from(server_name.clone()).map_err(|e| e.to_string())?;
                let mut tls = self
                    .dot_tls_connector
                    .connect(sni, tcp)
                    .await
                    .map_err(|e| e.to_string())?;
                let resp = send_tcp_dns_frame(&mut tls, query_wire).await?;
                {
                    let mut g = self.dot_pool.lock();
                    if g.len() >= 16 && !g.contains_key(&pool_key) {
                        g.clear();
                    }
                    let bucket = g.entry(pool_key).or_default();
                    if bucket.len() < 4 {
                        bucket.push(tls);
                    }
                }
                Ok(resp)
            }
            UpstreamDnsSpec::Doh {
                server_addr,
                server_name,
                path,
            } => {
                let resolved_addr = self.resolve_encrypted_server_addr(*server_addr, server_name).await?;
                let ep_key = Self::doq_endpoint_key(&resolved_addr);
                let pool_key = (ep_key, resolved_addr, server_name.clone());
                let cached_h2 = self.doh_h2_pool.lock().get(&pool_key).cloned();
                let mut h2_client = match cached_h2 {
                    Some(c) if c.clone().ready().await.is_ok() => c,
                    _ => {
                        let tcp = dial_protected_dns_tcp(resolved_addr)
                            .await
                            .map_err(|e| e.to_string())?;
                        let sni = ServerName::try_from(server_name.clone()).map_err(|e| e.to_string())?;
                        let tls = self
                            .tls_connector
                            .connect(sni, tcp)
                            .await
                            .map_err(|e| e.to_string())?;
                        let (c, h2_conn) = h2::client::Builder::new()
                            .initial_window_size(1_048_576)
                            .initial_connection_window_size(2_097_152)
                            .handshake(tls)
                            .await
                            .map_err(|e| e.to_string())?;
                        tokio::spawn(async move {
                            let _ = h2_conn.await;
                        });
                        let mut guard = self.doh_h2_pool.lock();
                        if guard.len() >= 16 {
                            guard.clear();
                        }
                        guard.insert(pool_key, c.clone());
                        c
                    }
                };

                let mut doh_body = query_wire.to_vec();
                if doh_body.len() >= 2 {
                    doh_body[0] = 0;
                    doh_body[1] = 0;
                }
                let uri = format!("https://{server_name}{path}");
                let req = http::Request::builder()
                    .method(http::Method::POST)
                    .uri(uri)
                    .header("content-type", "application/dns-message")
                    .header("accept", "application/dns-message")
                    .body(())
                    .map_err(|e| e.to_string())?;
                let (response_fut, mut send_stream) =
                    h2_client.send_request(req, false).map_err(|e| e.to_string())?;
                send_stream
                    .send_data(Bytes::from(doh_body), true)
                    .map_err(|e| e.to_string())?;
                let resp = response_fut.await.map_err(|e| e.to_string())?;
                if !resp.status().is_success() {
                    return Err(format!("DoH upstream returned HTTP {}", resp.status()));
                }
                let mut body = resp.into_body();
                let mut out = Vec::with_capacity(512);
                while let Some(chunk_res) = body.data().await {
                    let chunk = chunk_res.map_err(|e| e.to_string())?;
                    // PERF-02.1: MUST release HTTP/2 stream & connection receive window capacity!
                    // Without this, h2's 65,535-byte flow-control window permanently deadlocks the pooled DoH connection!
                    let _ = body.flow_control().release_capacity(chunk.len());
                    if out.len() + chunk.len() > 65_535 {
                        return Err("DoH response exceeded 64 KiB DNS wire limit".to_string());
                    }
                    out.extend_from_slice(&chunk);
                }
                if out.len() >= 2 && query_wire.len() >= 2 {
                    out[0] = query_wire[0];
                    out[1] = query_wire[1];
                }
                Ok(out)
            }
            UpstreamDnsSpec::Doq {
                server_addr,
                server_name,
            } => {
                let resolved_addr = self.resolve_encrypted_server_addr(*server_addr, server_name).await?;
                let conn = self.doq_connection(resolved_addr, server_name).await?;
                let (mut send_s, mut recv_s) = match conn.open_bi().await {
                    Ok(bi) => bi,
                    Err(_) => {
                        let ep_key = Self::doq_endpoint_key(&resolved_addr);
                        self.doq_conns
                            .lock()
                            .remove(&(ep_key, resolved_addr, server_name.clone()));
                        let fresh = self.doq_connection(resolved_addr, server_name).await?;
                        fresh.open_bi().await.map_err(|e| e.to_string())?
                    }
                };
                let mut doq_frame = Vec::with_capacity(2 + query_wire.len());
                doq_frame.extend_from_slice(&(query_wire.len() as u16).to_be_bytes());
                doq_frame.extend_from_slice(query_wire);
                if doq_frame.len() >= 4 {
                    doq_frame[2] = 0;
                    doq_frame[3] = 0;
                }
                send_s.write_all(&doq_frame).await.map_err(|e| e.to_string())?;
                send_s.finish().map_err(|e| e.to_string())?;
                let resp_all = recv_s.read_to_end(65535).await.map_err(|e| e.to_string())?;
                if resp_all.len() < 14 {
                    return Err("truncated DoQ response".to_string());
                }
                let msg_len = u16::from_be_bytes([resp_all[0], resp_all[1]]) as usize;
                let mut out = resp_all[2..(2 + msg_len).min(resp_all.len())].to_vec();
                if out.len() >= 2 && query_wire.len() >= 2 {
                    out[0] = query_wire[0];
                    out[1] = query_wire[1];
                }
                Ok(out)
            }
        }
    }
}

async fn send_tcp_dns_frame<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    query_wire: &[u8],
) -> Result<Vec<u8>, String> {
    let mut framed = Vec::with_capacity(2 + query_wire.len());
    framed.extend_from_slice(&(query_wire.len() as u16).to_be_bytes());
    framed.extend_from_slice(query_wire);
    stream.write_all(&framed).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;
    let mut len_hdr = [0u8; 2];
    stream.read_exact(&mut len_hdr).await.map_err(|e| e.to_string())?;
    let resp_len = u16::from_be_bytes(len_hdr) as usize;
    let mut resp = vec![0u8; resp_len];
    stream.read_exact(&mut resp).await.map_err(|e| e.to_string())?;
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::build_fake_ip_a_reply;

    #[tokio::test]
    async fn test_real_udp_dns_loopback_and_cow_cache() {
        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();

        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = server_sock.recv_from(&mut buf).await {
                if let Some(reply) = build_fake_ip_a_reply(&buf[..n], Ipv4Addr::new(93, 184, 216, 34), 120) {
                    let _ = server_sock.send_to(&reply, peer).await;
                }
            }
        });

        let resolver = DnsResolverEngine::new(DnsResolverConfig {
            upstreams: vec![UpstreamDnsSpec::Udp(server_addr)],
            timeout: Duration::from_secs(2),
            serve_stale_secs: 60,
            ipv6_enabled: false,
        });
        let ips = resolver.query_qtype("example.com", QTYPE_A).await.unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);

        let cached_ips = resolver.query_qtype("example.com", QTYPE_A).await.unwrap();
        assert_eq!(cached_ips, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    }

    #[tokio::test]
    async fn test_udp_ignores_mismatched_question_then_accepts_valid() {
        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();

        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = server_sock.recv_from(&mut buf).await {
                // 1) Spoofed answer for a different name, same TxID: must be ignored.
                let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
                let other_q = build_dns_query(tx_id, "evil.example", QTYPE_A).unwrap();
                if let Some(bad) = build_fake_ip_a_reply(&other_q, Ipv4Addr::new(6, 6, 6, 6), 120) {
                    let _ = server_sock.send_to(&bad, peer).await;
                }
                // 2) Genuine answer.
                if let Some(reply) = build_fake_ip_a_reply(&buf[..n], Ipv4Addr::new(93, 184, 216, 34), 120) {
                    let _ = server_sock.send_to(&reply, peer).await;
                }
            }
        });

        let resolver = DnsResolverEngine::new(DnsResolverConfig {
            upstreams: vec![UpstreamDnsSpec::Udp(server_addr)],
            timeout: Duration::from_secs(2),
            serve_stale_secs: 60,
            ipv6_enabled: false,
        });
        let ips = resolver.query_qtype("example.com", QTYPE_A).await.unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    }

    #[test]
    fn test_strict_encrypted_filters_plaintext_upstreams() {
        let resolver = DnsResolverEngine::new(DnsResolverConfig::default());
        assert!(resolver.strict_encrypted());
        assert!(resolver.strict_encrypted_active());
        let (ups, _, _) = resolver.user_query_upstreams();
        assert!(!ups.is_empty());
        assert!(ups.iter().all(UpstreamDnsSpec::is_encrypted));

        resolver.set_strict_encrypted(false);
        assert!(!resolver.strict_encrypted_active());
        let (ups, _, _) = resolver.user_query_upstreams();
        assert!(ups.iter().any(|u| !u.is_encrypted()));

        // Plaintext-only configuration keeps working even in strict mode.
        resolver.set_strict_encrypted(true);
        resolver.update_config(DnsResolverConfig {
            upstreams: vec![UpstreamDnsSpec::Udp("127.0.0.1:53".parse().unwrap())],
            timeout: Duration::from_secs(1),
            serve_stale_secs: 0,
            ipv6_enabled: false,
        });
        assert!(!resolver.strict_encrypted_active());
        assert_eq!(resolver.user_query_upstreams().0.len(), 1);
    }

    #[test]
    fn test_flush_caches_keeps_fake_ip_mappings() {
        fn assert_send_sync<T: Send + Sync>() {}
        fn assert_send<T: Send>(_: T) {}
        assert_send_sync::<DnsResolverEngine>();

        let resolver = DnsResolverEngine::new(DnsResolverConfig::default());
        assert_send(resolver.resolve_host("example.com"));
        assert_send(resolver.exchange_raw_dns_query(b""));
        let ip = resolver.allocate_fake_ip("keep.example.com");
        resolver.flush_caches();
        assert_eq!(resolver.lookup_fake_ip_domain(ip).as_deref(), Some("keep.example.com"));
        resolver.reset_fake_ip_pool();
        assert_eq!(resolver.lookup_fake_ip_domain(ip), None);
        assert_eq!(resolver.try_allocate_fake_ip("198.18.0.9"), None);
    }

    #[tokio::test]
    async fn test_udp_ignores_spoofed_source_addr() {
        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let spoof_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = server_sock.recv_from(&mut buf).await {
                // 1) Matching TxID & QNAME, but sent from an unrelated UDP source port -> must be rejected.
                if let Some(spoofed) = build_fake_ip_a_reply(&buf[..n], Ipv4Addr::new(6, 6, 6, 6), 120) {
                    let _ = spoof_sock.send_to(&spoofed, peer).await;
                }
                // 2) Authentic response from `server_addr`.
                if let Some(reply) = build_fake_ip_a_reply(&buf[..n], Ipv4Addr::new(93, 184, 216, 34), 120) {
                    let _ = server_sock.send_to(&reply, peer).await;
                }
            }
        });

        let resolver = DnsResolverEngine::new(DnsResolverConfig {
            upstreams: vec![UpstreamDnsSpec::Udp(server_addr)],
            timeout: Duration::from_secs(2),
            serve_stale_secs: 60,
            ipv6_enabled: false,
        });
        let ips = resolver.query_qtype("example.com", QTYPE_A).await.unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    }

    #[tokio::test]
    async fn test_strict_encrypted_bootstraps_doh_host_without_leaking_user_query() {
        use crate::codec::parse_dns_question;

        let boot_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let boot_addr = boot_sock.local_addr().unwrap();
        let seen_qnames: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = seen_qnames.clone();

        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = boot_sock.recv_from(&mut buf).await {
                if let Some((_, qname, _)) = parse_dns_question(&buf[..n]) {
                    seen_clone.lock().push(qname.clone());
                    let ans_ip = if qname == "my-doh.example.test" {
                        Ipv4Addr::LOCALHOST
                    } else {
                        Ipv4Addr::new(203, 0, 113, 99)
                    };
                    if let Some(reply) = build_fake_ip_a_reply(&buf[..n], ans_ip, 120) {
                        let _ = boot_sock.send_to(&reply, peer).await;
                    }
                }
            }
        });

        // Pick an ephemeral port guaranteed to refuse TCP connections immediately.
        let closed_tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed_tcp.local_addr().unwrap().port();
        drop(closed_tcp);

        let doh_spec =
            UpstreamDnsSpec::parse_endpoint(&format!("https://my-doh.example.test:{closed_port}/dns-query")).unwrap();
        let resolver = DnsResolverEngine::new(DnsResolverConfig {
            upstreams: vec![doh_spec, UpstreamDnsSpec::Udp(boot_addr)],
            timeout: Duration::from_millis(500),
            serve_stale_secs: 0,
            ipv6_enabled: false,
        });
        assert!(resolver.strict_encrypted_active());

        // 1) User query: DoH server hostname IS bootstrapped via `boot_sock`, DoH TCP fails on `closed_port`,
        //    and strict mode MUST NOT leak `"secret-user.example"` to `boot_sock`.
        let err = resolver.resolve_host("secret-user.example").await.unwrap_err();
        assert!(err.contains("strict mode"), "unexpected error: {err}");
        {
            let seen = seen_qnames.lock();
            assert!(seen.iter().any(|q| q == "my-doh.example.test"));
            assert!(!seen.iter().any(|q| q == "secret-user.example"));
        }

        // 2) Resolving the configured DoH upstream's own hostname succeeds via bootstrap without recursion.
        let boot_ips = resolver.resolve_host("my-doh.example.test").await.unwrap();
        assert_eq!(boot_ips, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    }
}
