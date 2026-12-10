use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_DNS_CACHE_ENTRIES: usize = 4096;

#[derive(Clone)]
struct CachedDnsWireEntry {
    wire_packet: Arc<Vec<u8>>,
    ttl_offsets: Arc<Vec<usize>>,
    original_ttl: u32,
    inserted_at: Instant,
    stale_grace: Duration,
}

impl CachedDnsWireEntry {
    #[inline]
    fn is_completely_expired(&self) -> bool {
        self.inserted_at.elapsed() >= Duration::from_secs(self.original_ttl as u64) + self.stale_grace
    }
}

pub struct CoWDnsQueryCache {
    entries: RwLock<(HashMap<(String, u16), CachedDnsWireEntry>, Instant)>,
}

impl Default for CoWDnsQueryCache {
    fn default() -> Self {
        Self::new()
    }
}

impl CoWDnsQueryCache {
    pub fn new() -> Self {
        Self {
            entries: RwLock::new((HashMap::with_capacity(256), Instant::now())),
        }
    }

    pub fn clear(&self) {
        let mut g = self.entries.write();
        g.0.clear();
        g.1 = Instant::now();
    }

    pub fn len(&self) -> usize {
        self.entries.read().0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.read().0.is_empty()
    }

    pub fn insert(
        &self,
        qname: &str,
        qtype: u16,
        wire_packet: Vec<u8>,
        ttl_offsets: Vec<usize>,
        min_ttl_secs: u32,
        serve_stale_secs: u64,
    ) {
        let key = (qname.trim_end_matches('.').to_ascii_lowercase(), qtype);
        let now = Instant::now();
        let mut guard = self.entries.write();
        // Throttle O(N) expiry sweeps to at most once per 30s unless the cache hits hard capacity.
        if (guard.0.len() >= MAX_DNS_CACHE_ENTRIES / 2 && now.duration_since(guard.1) >= Duration::from_secs(30))
            || guard.0.len() >= MAX_DNS_CACHE_ENTRIES
        {
            guard.0.retain(|_, v| !v.is_completely_expired());
            guard.1 = now;
        }
        if guard.0.len() >= MAX_DNS_CACHE_ENTRIES && !guard.0.contains_key(&key) {
            if let Some(oldest_k) = guard
                .0
                .iter()
                .min_by_key(|(_, v)| v.inserted_at)
                .map(|(k, _)| k.clone())
            {
                guard.0.remove(&oldest_k);
            }
        }
        guard.0.insert(
            key,
            CachedDnsWireEntry {
                wire_packet: Arc::new(wire_packet),
                ttl_offsets: Arc::new(ttl_offsets),
                // C9: callers outside this crate may pass raw TTLs; clamp to [1, 86400].
                original_ttl: crate::codec::clamp_positive_ttl(min_ttl_secs),
                inserted_at: now,
                stale_grace: Duration::from_secs(serve_stale_secs),
            },
        );
    }

    pub fn lookup(&self, qname: &str, qtype: u16, tx_id: u16, allow_stale: bool) -> Option<(Vec<u8>, bool)> {
        let key = (qname.trim_end_matches('.').to_ascii_lowercase(), qtype);
        let (wire_arc, offs_arc, ttl, is_stale) = {
            let guard = self.entries.read();
            let entry = guard.0.get(&key)?;
            let elapsed = entry.inserted_at.elapsed();
            let fresh = Duration::from_secs(entry.original_ttl as u64);

            if elapsed < fresh {
                (
                    entry.wire_packet.clone(),
                    entry.ttl_offsets.clone(),
                    (fresh - elapsed).as_secs().max(1) as u32,
                    false,
                )
            } else if elapsed < fresh + entry.stale_grace {
                if !allow_stale {
                    return None;
                }
                (entry.wire_packet.clone(), entry.ttl_offsets.clone(), 30u32, true)
            } else {
                drop(guard);
                self.entries.write().0.remove(&key);
                return None;
            }
        };

        let mut cow = (*wire_arc).clone();
        if cow.len() >= 2 {
            cow[0..2].copy_from_slice(&tx_id.to_be_bytes());
        }
        let ttl_bytes = ttl.to_be_bytes();
        for &off in offs_arc.iter() {
            if off + 4 <= cow.len() {
                cow[off..off + 4].copy_from_slice(&ttl_bytes);
            }
        }
        Some((cow, is_stale))
    }
}
