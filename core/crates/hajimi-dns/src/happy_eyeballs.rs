use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpStream;

pub const CONNECTION_ATTEMPT_DELAY: Duration = Duration::from_millis(250);

pub fn interleave_dual_stack(addrs: &[IpAddr]) -> Vec<IpAddr> {
    let (mut v6, mut v4) = (Vec::new(), Vec::new());
    for &ip in addrs {
        if ip.is_ipv6() {
            v6.push(ip);
        } else {
            v4.push(ip);
        }
    }
    let mut out = Vec::with_capacity(addrs.len());
    for i in 0..v6.len().max(v4.len()) {
        if let Some(&a) = v6.get(i) {
            out.push(a);
        }
        if let Some(&a) = v4.get(i) {
            out.push(a);
        }
    }
    out
}

pub async fn race_tcp_happy_eyeballs(candidates: &[IpAddr], port: u16) -> std::io::Result<TcpStream> {
    let ordered = interleave_dual_stack(candidates);
    let mut last_err = std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no candidate IPs");
    for ip in ordered {
        match tokio::time::timeout(CONNECTION_ATTEMPT_DELAY, TcpStream::connect(SocketAddr::new(ip, port))).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(e)) => last_err = e,
            Err(_) => last_err = std::io::Error::new(std::io::ErrorKind::TimedOut, "attempt staggered timeout"),
        }
    }
    Err(last_err)
}

pub struct FakeIpPool {
    next_offset: u32,
    ip_to_domain: parking_lot::RwLock<std::collections::HashMap<Ipv4Addr, String>>,
    domain_to_ip: parking_lot::RwLock<std::collections::HashMap<String, Ipv4Addr>>,
}

impl Default for FakeIpPool {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeIpPool {
    pub fn new() -> Self {
        Self {
            next_offset: 2,
            ip_to_domain: parking_lot::RwLock::new(std::collections::HashMap::new()),
            domain_to_ip: parking_lot::RwLock::new(std::collections::HashMap::new()),
        }
    }

    pub fn allocate(&mut self, domain: &str) -> Ipv4Addr {
        let norm = domain.trim_end_matches('.').to_ascii_lowercase();
        if let Some(&existing) = self.domain_to_ip.read().get(&norm) {
            return existing;
        }
        let base = u32::from(Ipv4Addr::new(198, 18, 0, 0));
        let offset = (self.next_offset % 131_000).max(2);
        self.next_offset = self.next_offset.wrapping_add(1);
        let ip = Ipv4Addr::from(base + offset);

        let mut d2i = self.domain_to_ip.write();
        let mut i2d = self.ip_to_domain.write();
        if let Some(evicted_domain) = i2d.insert(ip, norm.clone()) {
            if evicted_domain != norm {
                d2i.remove(&evicted_domain);
            }
        }
        d2i.insert(norm, ip);
        ip
    }

    pub fn reverse_lookup(&self, ip: Ipv4Addr) -> Option<String> {
        self.ip_to_domain.read().get(&ip).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fake_ip_wraparound_evicts_stale_domain_without_leak() {
        let mut pool = FakeIpPool::new();
        let ip_first = pool.allocate("first.example.com");
        pool.next_offset = 131_002; // wraps to offset 2 -> same IP as `first.example.com`
        let ip_wrapped = pool.allocate("wrapped.example.com");
        assert_eq!(ip_first, ip_wrapped);
        assert_eq!(pool.reverse_lookup(ip_first).as_deref(), Some("wrapped.example.com"));
        assert!(!pool.domain_to_ip.read().contains_key("first.example.com"));
    }
}
