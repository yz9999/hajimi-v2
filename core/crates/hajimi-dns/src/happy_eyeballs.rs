use std::collections::{BTreeMap, HashMap};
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

/// First usable offset inside `198.18.0.0/15` (`.0` network and `.1` gateway are reserved).
const FAKE_IP_FIRST_OFFSET: u32 = 2;
/// Exclusive upper bound of offsets (stays inside the /15, which has 131_072 addresses).
const FAKE_IP_OFFSET_END: u32 = 131_000;

#[derive(Debug, Clone)]
struct FakeIpEntry {
    domain: String,
    /// LRU tick of the last allocation/lookup touching this entry (key into `lru`).
    tick: u64,
}

/// Fake-IP allocator for `198.18.0.0/15`.
///
/// Audit C11: the pool used to wrap around with `% 131_000` and blindly overwrite whatever lived at
/// the next offset (possibly a very active mapping). It now hands out never-used offsets first and,
/// once exhausted, evicts the **least-recently-used** mapping. All state lives in plain maps guarded
/// by the single outer `Mutex` held by `DnsResolverEngine` (no nested locks).
pub struct FakeIpPool {
    /// Next never-allocated offset; once it reaches `offset_end` the pool recycles via LRU.
    next_offset: u32,
    offset_end: u32,
    tick: u64,
    ip_to_domain: HashMap<Ipv4Addr, FakeIpEntry>,
    domain_to_ip: HashMap<String, Ipv4Addr>,
    /// LRU order: tick -> ip (smallest tick = least recently used).
    lru: BTreeMap<u64, Ipv4Addr>,
}

impl Default for FakeIpPool {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeIpPool {
    pub fn new() -> Self {
        Self::with_offset_end(FAKE_IP_OFFSET_END)
    }

    fn with_offset_end(offset_end: u32) -> Self {
        Self {
            next_offset: FAKE_IP_FIRST_OFFSET,
            offset_end: offset_end.clamp(FAKE_IP_FIRST_OFFSET + 1, FAKE_IP_OFFSET_END),
            tick: 0,
            ip_to_domain: HashMap::new(),
            domain_to_ip: HashMap::new(),
            lru: BTreeMap::new(),
        }
    }

    /// Number of live mappings.
    pub fn len(&self) -> usize {
        self.ip_to_domain.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ip_to_domain.is_empty()
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    /// Moves `ip` to the most-recently-used position.
    fn touch(&mut self, ip: Ipv4Addr) {
        if let Some(entry) = self.ip_to_domain.get(&ip) {
            if entry.tick == self.tick {
                return;
            }
        } else {
            return;
        }
        let new_tick = self.next_tick();
        if let Some(entry) = self.ip_to_domain.get_mut(&ip) {
            self.lru.remove(&entry.tick);
            entry.tick = new_tick;
            self.lru.insert(new_tick, ip);
        }
    }

    #[inline]
    pub fn contains_ip(&self, ip: Ipv4Addr) -> bool {
        self.ip_to_domain.contains_key(&ip)
    }

    /// Allocates (or returns the existing) Fake-IP for `domain`.
    ///
    /// Returns `None` when `domain` is an IP literal: mapping a literal (e.g. `198.18.0.5`) would create
    /// self-referential fake entries and resolver recursion (audit C11).
    pub fn try_allocate(&mut self, domain: &str) -> Option<Ipv4Addr> {
        let norm = domain
            .trim()
            .trim_end_matches('.')
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if norm.is_empty() || norm.parse::<IpAddr>().is_ok() {
            return None;
        }
        if let Some(&existing) = self.domain_to_ip.get(&norm) {
            self.touch(existing);
            return Some(existing);
        }

        let base = u32::from(Ipv4Addr::new(198, 18, 0, 0));
        let ip = if self.next_offset < self.offset_end {
            let ip = Ipv4Addr::from(base + self.next_offset);
            self.next_offset += 1;
            ip
        } else {
            // Pool exhausted: evict the least-recently-used mapping and recycle its address.
            let (_, lru_ip) = self.lru.pop_first()?;
            if let Some(evicted) = self.ip_to_domain.remove(&lru_ip) {
                self.domain_to_ip.remove(&evicted.domain);
            }
            lru_ip
        };

        let tick = self.next_tick();
        if let Some(stale) = self.ip_to_domain.insert(ip, FakeIpEntry { domain: norm.clone(), tick }) {
            // Defensive: keep all three maps consistent even if `ip` was somehow still mapped.
            self.lru.remove(&stale.tick);
            self.domain_to_ip.remove(&stale.domain);
        }
        self.lru.insert(tick, ip);
        self.domain_to_ip.insert(norm, ip);
        Some(ip)
    }

    /// Backward-compatible allocator. For IP-literal "domains" no fake mapping is created:
    /// an IPv4 literal is returned unchanged and an IPv6 literal yields `0.0.0.0`.
    pub fn allocate(&mut self, domain: &str) -> Ipv4Addr {
        if let Some(ip) = self.try_allocate(domain) {
            return ip;
        }
        let clean = domain
            .trim()
            .trim_end_matches('.')
            .trim_matches(['[', ']'])
            .trim_end_matches('.');
        match clean.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) => v4,
            _ => Ipv4Addr::UNSPECIFIED,
        }
    }

    pub fn reverse_lookup(&self, ip: Ipv4Addr) -> Option<String> {
        self.ip_to_domain.get(&ip).map(|e| e.domain.clone())
    }

    /// Like `reverse_lookup`, but also refreshes the mapping's LRU position (an in-use fake IP).
    pub fn reverse_lookup_touch(&mut self, ip: Ipv4Addr) -> Option<String> {
        let domain = self.ip_to_domain.get(&ip).map(|e| e.domain.clone())?;
        self.touch(ip);
        Some(domain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fake_ip_exhaustion_evicts_lru_not_active() {
        // Offsets 2, 3, 4 -> capacity 3.
        let mut pool = FakeIpPool::with_offset_end(5);
        let a = pool.allocate("a.example.com");
        let b = pool.allocate("b.example.com");
        let c = pool.allocate("c.example.com");
        assert_eq!(pool.len(), 3);

        // Touch `a` (DNS re-query) and `b` (connection reverse lookup); `c` becomes LRU.
        assert_eq!(pool.allocate("A.example.com."), a);
        assert_eq!(pool.reverse_lookup_touch(b).as_deref(), Some("b.example.com"));

        let d = pool.allocate("d.example.com");
        assert_eq!(d, c, "LRU entry's address must be recycled");
        assert_eq!(pool.reverse_lookup(c).as_deref(), Some("d.example.com"));
        assert_eq!(pool.reverse_lookup(a).as_deref(), Some("a.example.com"));
        assert_eq!(pool.reverse_lookup(b).as_deref(), Some("b.example.com"));
        assert!(!pool.domain_to_ip.contains_key("c.example.com"));
        assert_eq!(pool.len(), 3);
        assert_eq!(pool.lru.len(), 3);
    }

    #[test]
    fn test_fake_ip_rejects_ip_literals() {
        let mut pool = FakeIpPool::new();
        assert_eq!(pool.try_allocate(""), None);
        assert_eq!(pool.try_allocate("."), None);
        assert_eq!(pool.try_allocate("198.18.0.2"), None);
        assert_eq!(pool.try_allocate("::1"), None);
        assert_eq!(pool.try_allocate("[::1]."), None);
        assert_eq!(pool.allocate("8.8.8.8"), Ipv4Addr::new(8, 8, 8, 8));
        assert_eq!(pool.allocate("[::1]"), Ipv4Addr::UNSPECIFIED);
        assert!(pool.is_empty());
        let ip = pool.allocate("example.com");
        assert_eq!(ip, Ipv4Addr::new(198, 18, 0, 2));
    }
}
