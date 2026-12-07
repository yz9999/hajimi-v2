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
use crate::codec::{build_dns_query, parse_dns_response, QTYPE_A, QTYPE_AAAA};
use crate::happy_eyeballs::FakeIpPool;
use crate::wire_analyzer::{check_qname_tunnel_anomaly, verify_soa_is_ancestor};
use bytes::Bytes;
use parking_lot::{Mutex, RwLock};
use rand::Rng;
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
    #[cfg(target_os = "linux")]
    if !is_loopback {
        let _ = sock.set_mark(DNS_LINUX_SO_MARK);
    }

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
    #[cfg(target_os = "linux")]
    if !is_loopback {
        let _ = sock.set_mark(DNS_LINUX_SO_MARK);
    }
    if !is_loopback {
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
    pub fn parse_endpoint(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        if let Some(rest) = s.strip_prefix("tls://") {
            let host_only = rest.split('/').next().unwrap_or(rest);
            let (host, port) = split_host_port(host_only, 853);
            let ip = bootstrap_known_doh_ip(host).unwrap_or(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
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
            let ip = bootstrap_known_doh_ip(host).unwrap_or(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
            Some(Self::Doh {
                server_addr: SocketAddr::new(ip, port),
                server_name: host.to_string(),
                path: path_part,
            })
        } else if let Some(rest) = s.strip_prefix("quic://") {
            let host_only = rest.split('/').next().unwrap_or(rest);
            let (host, port) = split_host_port(host_only, 853);
            let ip = bootstrap_known_doh_ip(host).unwrap_or(IpAddr::V4(Ipv4Addr::new(94, 140, 14, 14)));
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
    match host.to_ascii_lowercase().as_str() {
        "dns.cloudflare.com" | "cloudflare-dns.com" | "one.one.one.one" => {
            Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
        }
        "dns.google" | "dns.google.com" => Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
        "dns.quad9.net" => Some(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))),
        "dns.alidns.com" | "alidns.com" => Some(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))),
        "doh.pub" | "dot.pub" => Some(IpAddr::V4(Ipv4Addr::new(1, 12, 12, 12))),
        "dns.adguard-dns.com" | "dns.adguard.com" => Some(IpAddr::V4(Ipv4Addr::new(94, 140, 14, 14))),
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

pub struct DnsResolverEngine {
    cfg: RwLock<DnsResolverConfig>,
    pub wire_cache: CoWDnsQueryCache,
    negative_cache: Mutex<HashMap<(String, u16), Instant>>,
    pub fake_ip: Mutex<FakeIpPool>,
    tls_connector: TlsConnector,
    doh_h2_pool: tokio::sync::Mutex<HashMap<(SocketAddr, String), h2::client::SendRequest<Bytes>>>,
}

impl DnsResolverEngine {
    pub fn new(cfg: DnsResolverConfig) -> Self {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("valid TLS 1.2/1.3 baseline")
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        tls_cfg.resumption = rustls::client::Resumption::in_memory_sessions(64);

        Self {
            cfg: RwLock::new(cfg),
            wire_cache: CoWDnsQueryCache::new(),
            negative_cache: Mutex::new(HashMap::new()),
            fake_ip: Mutex::new(FakeIpPool::new()),
            tls_connector: TlsConnector::from(Arc::new(tls_cfg)),
            doh_h2_pool: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    pub fn update_config(&self, cfg: DnsResolverConfig) {
        *self.cfg.write() = cfg;
    }

    pub fn config_snapshot(&self) -> DnsResolverConfig {
        self.cfg.read().clone()
    }

    pub fn flush_caches(&self) {
        self.wire_cache.clear();
        self.negative_cache.lock().clear();
        *self.fake_ip.lock() = FakeIpPool::new();
    }

    pub fn allocate_fake_ip(&self, domain: &str) -> Ipv4Addr {
        self.fake_ip.lock().allocate(domain)
    }

    pub fn lookup_fake_ip_domain(&self, ip: Ipv4Addr) -> Option<String> {
        self.fake_ip.lock().reverse_lookup(ip)
    }

    pub async fn resolve_host(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        let clean_host = host.trim().trim_matches(['[', ']']);
        if let Ok(ip) = clean_host.parse::<IpAddr>() {
            if let IpAddr::V4(v4) = ip {
                if let Some(real_domain) = self.lookup_fake_ip_domain(v4) {
                    return Box::pin(self.resolve_host(&real_domain)).await;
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

        // Protected physical-NIC bootstrap UDP & TCP fallback (strictly bound to physical NIC!)
        let tx_id: u16 = rand::thread_rng().gen();
        if let Ok(qwire) = build_dns_query(tx_id, clean_host.trim_end_matches('.'), QTYPE_A) {
            for boot_ip in [
                Ipv4Addr::new(223, 5, 5, 5),
                Ipv4Addr::new(119, 29, 29, 29),
                Ipv4Addr::new(1, 1, 1, 1),
                Ipv4Addr::new(8, 8, 8, 8),
            ] {
                let boot_udp = UpstreamDnsSpec::Udp(SocketAddr::new(IpAddr::V4(boot_ip), 53));
                if let Ok(Ok(resp)) =
                    tokio::time::timeout(Duration::from_millis(900), self.exchange_wire(&boot_udp, &qwire)).await
                {
                    if let Ok(parsed) = parse_dns_response(&resp) {
                        let real_ips: Vec<IpAddr> =
                            parsed.ips.into_iter().filter(|&ip| !is_fake_ip_v4(ip)).collect();
                        if !real_ips.is_empty() {
                            return Ok(real_ips);
                        }
                    }
                }
                let boot_tcp = UpstreamDnsSpec::Tcp(SocketAddr::new(IpAddr::V4(boot_ip), 53));
                if let Ok(Ok(resp)) =
                    tokio::time::timeout(Duration::from_millis(1000), self.exchange_wire(&boot_tcp, &qwire)).await
                {
                    if let Ok(parsed) = parse_dns_response(&resp) {
                        let real_ips: Vec<IpAddr> =
                            parsed.ips.into_iter().filter(|&ip| !is_fake_ip_v4(ip)).collect();
                        if !real_ips.is_empty() {
                            return Ok(real_ips);
                        }
                    }
                }
            }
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
        let (upstreams, timeout) = {
            let g = self.cfg.read();
            (g.upstreams.clone(), g.timeout)
        };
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
        let norm = qname.trim_end_matches('.').to_ascii_lowercase();
        let neg_key = (norm.clone(), qtype);
        if let Some(&exp) = self.negative_cache.lock().get(&neg_key) {
            if Instant::now() < exp {
                return Ok(Vec::new());
            }
        }

        let tx_id: u16 = rand::thread_rng().gen();
        if let Some((cached_wire, _stale)) = self.wire_cache.lookup(&norm, qtype, tx_id, false) {
            if let Ok(parsed) = parse_dns_response(&cached_wire) {
                return Ok(parsed.ips);
            }
        }

        let query_wire = build_dns_query(tx_id, &norm, qtype)?;
        let (upstreams, timeout, serve_stale_secs) = {
            let g = self.cfg.read();
            (g.upstreams.clone(), g.timeout, g.serve_stale_secs)
        };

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
                    if parsed.rcode == 3 || (parsed.rcode == 0 && parsed.ips.is_empty()) {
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
                        return Ok(Vec::new());
                    }
                    if parsed.rcode == 0 && !parsed.ips.is_empty() {
                        self.wire_cache.insert(
                            &norm,
                            qtype,
                            resp_wire,
                            parsed.ttl_offsets,
                            parsed.min_ttl,
                            serve_stale_secs,
                        );
                        return Ok(parsed.ips);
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

    async fn exchange_wire(&self, upstream: &UpstreamDnsSpec, query_wire: &[u8]) -> Result<Vec<u8>, String> {
        match upstream {
            UpstreamDnsSpec::Udp(addr) => {
                let std_udp = bind_protected_dns_std_udp(addr.is_ipv6(), addr.ip().is_loopback())
                    .map_err(|e| e.to_string())?;
                let sock = UdpSocket::from_std(std_udp).map_err(|e| e.to_string())?;
                sock.send_to(query_wire, addr).await.map_err(|e| e.to_string())?;
                let mut buf = [0u8; 4096];
                let (n, _) = sock.recv_from(&mut buf).await.map_err(|e| e.to_string())?;
                Ok(buf[..n].to_vec())
            }
            UpstreamDnsSpec::Tcp(addr) => {
                let mut stream = dial_protected_dns_tcp(*addr).await.map_err(|e| e.to_string())?;
                send_tcp_dns_frame(&mut stream, query_wire).await
            }
            UpstreamDnsSpec::Dot {
                server_addr,
                server_name,
            } => {
                let tcp = dial_protected_dns_tcp(*server_addr)
                    .await
                    .map_err(|e| e.to_string())?;
                let sni = ServerName::try_from(server_name.clone()).map_err(|e| e.to_string())?;
                let mut tls = self
                    .tls_connector
                    .connect(sni, tcp)
                    .await
                    .map_err(|e| e.to_string())?;
                send_tcp_dns_frame(&mut tls, query_wire).await
            }
            UpstreamDnsSpec::Doh {
                server_addr,
                server_name,
                path,
            } => {
                let pool_key = (*server_addr, server_name.clone());
                let cached_h2 = {
                    let guard = self.doh_h2_pool.lock().await;
                    guard.get(&pool_key).cloned()
                };
                let mut h2_client = match cached_h2 {
                    Some(c) if c.clone().ready().await.is_ok() => c,
                    _ => {
                        let tcp = dial_protected_dns_tcp(*server_addr)
                            .await
                            .map_err(|e| e.to_string())?;
                        let sni = ServerName::try_from(server_name.clone()).map_err(|e| e.to_string())?;
                        let tls = self
                            .tls_connector
                            .connect(sni, tcp)
                            .await
                            .map_err(|e| e.to_string())?;
                        let (c, h2_conn) = h2::client::handshake(tls).await.map_err(|e| e.to_string())?;
                        tokio::spawn(async move {
                            let _ = h2_conn.await;
                        });
                        let mut guard = self.doh_h2_pool.lock().await;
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
                let mut roots = rustls::RootCertStore::empty();
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                #[allow(deprecated)]
                let provider = Arc::new(rustls::crypto::ring::default_provider());
                let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|e| e.to_string())?
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                tls_cfg.alpn_protocols = vec![b"doq".to_vec()];
                let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
                    .map_err(|e| e.to_string())?;
                let client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
                let std_udp = bind_protected_dns_std_udp(
                    server_addr.is_ipv6(),
                    server_addr.ip().is_loopback(),
                )
                .map_err(|e| e.to_string())?;
                let mut endpoint = quinn::Endpoint::new(
                    quinn::EndpointConfig::default(),
                    None,
                    std_udp,
                    Arc::new(quinn::TokioRuntime),
                )
                .map_err(|e| e.to_string())?;
                endpoint.set_default_client_config(client_cfg);
                let conn = endpoint
                    .connect(*server_addr, server_name)
                    .map_err(|e| e.to_string())?
                    .await
                    .map_err(|e| e.to_string())?;
                let (mut send_s, mut recv_s) = conn.open_bi().await.map_err(|e| e.to_string())?;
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
}
