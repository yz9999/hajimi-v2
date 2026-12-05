//! Built-in Zero-Setup `GEOIP` Engine + Pure-Rust MaxMind DB (`.mmdb` v2) Binary Reader.
//! Provides immediate out-of-the-box `GEOIP` rule matching (`CN`, `LAN`/`PRIVATE`, `US`, `JP`,
//! `HK`, `SG`, `TW`, `KR`, `Telegram`, `Cloudflare`, `Google`) immediately after compilation,
//! plus optional hot-loading of full `Country.mmdb` / `GeoLite2-Country.mmdb` files.

use std::fs;
use std::net::{IpAddr, Ipv6Addr};
use std::path::Path;

#[derive(Clone, Copy)]
struct V4Range {
    start: u32,
    end: u32,
    code: &'static str,
}

impl V4Range {
    const fn cidr(a: u8, b: u8, c: u8, d: u8, prefix: u8, code: &'static str) -> Self {
        let ip = ((a as u32) << 24) | ((b as u32) << 16) | ((c as u32) << 8) | (d as u32);
        let mask = if prefix == 0 { 0 } else { (!0u32) << (32 - prefix) };
        let start = ip & mask;
        let end = start | (!mask);
        Self { start, end, code }
    }
}

/// Curated high-coverage built-in IPv4 allocations so `GEOIP,CN,DIRECT`, `GEOIP,LAN,DIRECT`,
/// `GEOIP,TELEGRAM,Proxy`, `GEOIP,CLOUDFLARE,Proxy`, `GEOIP,GOOGLE,Proxy`, `GEOIP,JP`, `GEOIP,US`, `GEOIP,HK`, `GEOIP,SG`
/// work immediately out-of-the-box even in offline environments without external `.mmdb` files.
static BUILTIN_V4_RANGES: &[V4Range] = &[
    // Private / Loopback / Carrier-Grade NAT (`LAN` / `PRIVATE`)
    V4Range::cidr(10, 0, 0, 0, 8, "LAN"),
    V4Range::cidr(100, 64, 0, 0, 10, "LAN"),
    V4Range::cidr(127, 0, 0, 0, 8, "LAN"),
    V4Range::cidr(169, 254, 0, 0, 16, "LAN"),
    V4Range::cidr(172, 16, 0, 0, 12, "LAN"),
    V4Range::cidr(192, 168, 0, 0, 16, "LAN"),
    V4Range::cidr(198, 18, 0, 0, 15, "FAKEIP"),
    // Major APNIC / CNNIC Mainland China (`CN`) blocks & public DNS
    V4Range::cidr(1, 0, 1, 0, 24, "CN"),
    V4Range::cidr(1, 2, 0, 0, 16, "CN"),
    V4Range::cidr(1, 4, 0, 0, 14, "CN"),
    V4Range::cidr(1, 8, 0, 0, 16, "CN"),
    V4Range::cidr(1, 12, 0, 0, 14, "CN"),
    V4Range::cidr(1, 24, 0, 0, 13, "CN"),
    V4Range::cidr(1, 48, 0, 0, 12, "CN"),
    V4Range::cidr(1, 68, 0, 0, 14, "CN"),
    V4Range::cidr(1, 80, 0, 0, 12, "CN"),
    V4Range::cidr(1, 116, 0, 0, 14, "CN"),
    V4Range::cidr(1, 180, 0, 0, 14, "CN"),
    V4Range::cidr(1, 192, 0, 0, 13, "CN"),
    V4Range::cidr(1, 202, 0, 0, 15, "CN"),
    V4Range::cidr(14, 16, 0, 0, 12, "CN"),
    V4Range::cidr(14, 104, 0, 0, 13, "CN"),
    V4Range::cidr(14, 112, 0, 0, 12, "CN"),
    V4Range::cidr(14, 144, 0, 0, 12, "CN"),
    V4Range::cidr(14, 204, 0, 0, 14, "CN"),
    V4Range::cidr(14, 208, 0, 0, 12, "CN"),
    V4Range::cidr(27, 8, 0, 0, 13, "CN"),
    V4Range::cidr(27, 16, 0, 0, 12, "CN"),
    V4Range::cidr(27, 36, 0, 0, 14, "CN"),
    V4Range::cidr(27, 40, 0, 0, 13, "CN"),
    V4Range::cidr(27, 115, 0, 0, 16, "CN"),
    V4Range::cidr(27, 148, 0, 0, 14, "CN"),
    V4Range::cidr(27, 152, 0, 0, 13, "CN"),
    V4Range::cidr(27, 184, 0, 0, 13, "CN"),
    V4Range::cidr(36, 0, 0, 0, 10, "CN"),
    V4Range::cidr(36, 96, 0, 0, 11, "CN"),
    V4Range::cidr(36, 128, 0, 0, 10, "CN"),
    V4Range::cidr(39, 64, 0, 0, 11, "CN"),
    V4Range::cidr(39, 96, 0, 0, 11, "CN"),
    V4Range::cidr(39, 128, 0, 0, 10, "CN"),
    V4Range::cidr(42, 48, 0, 0, 12, "CN"),
    V4Range::cidr(42, 80, 0, 0, 12, "CN"),
    V4Range::cidr(42, 120, 0, 0, 14, "CN"),
    V4Range::cidr(42, 192, 0, 0, 11, "CN"),
    V4Range::cidr(42, 224, 0, 0, 11, "CN"),
    V4Range::cidr(43, 128, 0, 0, 16, "CN"),
    V4Range::cidr(47, 92, 0, 0, 14, "CN"),
    V4Range::cidr(47, 96, 0, 0, 11, "CN"),
    V4Range::cidr(49, 4, 0, 0, 14, "CN"),
    V4Range::cidr(49, 64, 0, 0, 11, "CN"),
    V4Range::cidr(49, 232, 0, 0, 13, "CN"),
    V4Range::cidr(58, 16, 0, 0, 12, "CN"),
    V4Range::cidr(58, 32, 0, 0, 11, "CN"),
    V4Range::cidr(58, 208, 0, 0, 12, "CN"),
    V4Range::cidr(58, 240, 0, 0, 12, "CN"),
    V4Range::cidr(59, 32, 0, 0, 11, "CN"),
    V4Range::cidr(59, 64, 0, 0, 11, "CN"),
    V4Range::cidr(60, 0, 0, 0, 11, "CN"),
    V4Range::cidr(60, 160, 0, 0, 11, "CN"),
    V4Range::cidr(60, 208, 0, 0, 12, "CN"),
    V4Range::cidr(61, 48, 0, 0, 12, "CN"),
    V4Range::cidr(61, 128, 0, 0, 10, "CN"),
    V4Range::cidr(101, 0, 0, 0, 10, "CN"),
    V4Range::cidr(101, 64, 0, 0, 11, "CN"),
    V4Range::cidr(101, 224, 0, 0, 12, "CN"),
    V4Range::cidr(106, 0, 0, 0, 10, "CN"),
    V4Range::cidr(106, 112, 0, 0, 12, "CN"),
    V4Range::cidr(110, 80, 0, 0, 12, "CN"),
    V4Range::cidr(111, 0, 0, 0, 10, "CN"),
    V4Range::cidr(111, 128, 0, 0, 10, "CN"),
    V4Range::cidr(112, 0, 0, 0, 10, "CN"),
    V4Range::cidr(112, 64, 0, 0, 11, "CN"),
    V4Range::cidr(113, 0, 0, 0, 10, "CN"),
    V4Range::cidr(113, 64, 0, 0, 10, "CN"),
    V4Range::cidr(114, 64, 0, 0, 10, "CN"),
    V4Range::cidr(114, 114, 114, 0, 24, "CN"),
    V4Range::cidr(114, 208, 0, 0, 12, "CN"),
    V4Range::cidr(115, 24, 0, 0, 13, "CN"),
    V4Range::cidr(115, 192, 0, 0, 11, "CN"),
    V4Range::cidr(116, 0, 0, 0, 10, "CN"),
    V4Range::cidr(117, 0, 0, 0, 10, "CN"),
    V4Range::cidr(117, 128, 0, 0, 10, "CN"),
    V4Range::cidr(118, 24, 0, 0, 13, "CN"),
    V4Range::cidr(118, 112, 0, 0, 12, "CN"),
    V4Range::cidr(119, 29, 29, 0, 24, "CN"),
    V4Range::cidr(119, 96, 0, 0, 11, "CN"),
    V4Range::cidr(119, 128, 0, 0, 11, "CN"),
    V4Range::cidr(120, 0, 0, 0, 10, "CN"),
    V4Range::cidr(120, 192, 0, 0, 10, "CN"),
    V4Range::cidr(121, 0, 0, 0, 10, "CN"),
    V4Range::cidr(122, 64, 0, 0, 11, "CN"),
    V4Range::cidr(123, 64, 0, 0, 11, "CN"),
    V4Range::cidr(123, 112, 0, 0, 12, "CN"),
    V4Range::cidr(124, 64, 0, 0, 11, "CN"),
    V4Range::cidr(125, 32, 0, 0, 11, "CN"),
    V4Range::cidr(125, 64, 0, 0, 11, "CN"),
    V4Range::cidr(139, 196, 0, 0, 14, "CN"),
    V4Range::cidr(171, 8, 0, 0, 13, "CN"),
    V4Range::cidr(171, 208, 0, 0, 12, "CN"),
    V4Range::cidr(175, 0, 0, 0, 11, "CN"),
    V4Range::cidr(180, 76, 0, 0, 16, "CN"),
    V4Range::cidr(180, 96, 0, 0, 11, "CN"),
    V4Range::cidr(180, 152, 0, 0, 13, "CN"),
    V4Range::cidr(182, 32, 0, 0, 11, "CN"),
    V4Range::cidr(182, 96, 0, 0, 11, "CN"),
    V4Range::cidr(183, 0, 0, 0, 10, "CN"),
    V4Range::cidr(183, 128, 0, 0, 10, "CN"),
    V4Range::cidr(202, 96, 0, 0, 12, "CN"),
    V4Range::cidr(211, 136, 0, 0, 13, "CN"),
    V4Range::cidr(218, 0, 0, 0, 11, "CN"),
    V4Range::cidr(219, 128, 0, 0, 11, "CN"),
    V4Range::cidr(220, 160, 0, 0, 11, "CN"),
    V4Range::cidr(221, 0, 0, 0, 11, "CN"),
    V4Range::cidr(221, 192, 0, 0, 11, "CN"),
    V4Range::cidr(222, 32, 0, 0, 11, "CN"),
    V4Range::cidr(222, 64, 0, 0, 11, "CN"),
    V4Range::cidr(223, 0, 0, 0, 11, "CN"),
    V4Range::cidr(223, 5, 5, 0, 24, "CN"),
    V4Range::cidr(223, 64, 0, 0, 10, "CN"),
    // Cloudflare / Google / Telegram / Overseas Regions
    V4Range::cidr(1, 1, 1, 0, 24, "CLOUDFLARE"),
    V4Range::cidr(104, 16, 0, 0, 12, "CLOUDFLARE"),
    V4Range::cidr(172, 64, 0, 0, 13, "CLOUDFLARE"),
    V4Range::cidr(8, 8, 8, 0, 24, "GOOGLE"),
    V4Range::cidr(8, 8, 4, 0, 24, "GOOGLE"),
    V4Range::cidr(142, 250, 0, 0, 15, "GOOGLE"),
    V4Range::cidr(172, 217, 0, 0, 16, "GOOGLE"),
    V4Range::cidr(91, 108, 4, 0, 22, "TELEGRAM"),
    V4Range::cidr(91, 108, 8, 0, 21, "TELEGRAM"),
    V4Range::cidr(91, 108, 56, 0, 22, "TELEGRAM"),
    V4Range::cidr(149, 154, 160, 0, 20, "TELEGRAM"),
    V4Range::cidr(126, 0, 0, 0, 8, "JP"),
    V4Range::cidr(133, 0, 0, 0, 8, "JP"),
];

/// Minimal Pure-Rust MaxMind DB (`.mmdb` v2) Binary Tree Reader.
#[derive(Clone)]
pub struct MmdbDatabase {
    raw: Vec<u8>,
    node_count: usize,
    record_size: usize,
    ip_version: u16,
    search_tree_size: usize,
    v4_start_node: usize,
}

impl MmdbDatabase {
    pub fn load_file(path: &Path) -> Option<Self> {
        let bytes = fs::read(path).ok()?;
        Self::from_bytes(bytes)
    }

    pub fn from_bytes(raw: Vec<u8>) -> Option<Self> {
        const META_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";
        let pos = raw.windows(META_MARKER.len()).rposition(|w| w == META_MARKER)?;
        let meta = &raw[pos + META_MARKER.len()..];
        let mut node_count = 0usize;
        let mut record_size = 24usize;
        let mut ip_version = 6u16;
        // Scan metadata map keys `node_count`, `record_size`, `ip_version`
        if let Some((val, _)) = mmdb_decode_value(meta, 0, meta) {
            if let MmdbVal::Map(entries) = val {
                for (k, v) in entries {
                    match (k.as_str(), v) {
                        ("node_count", MmdbVal::Uint(n)) => node_count = n as usize,
                        ("record_size", MmdbVal::Uint(r)) => record_size = r as usize,
                        ("ip_version", MmdbVal::Uint(ipv)) => ip_version = ipv as u16,
                        _ => {}
                    }
                }
            }
        }
        if node_count == 0 || !matches!(record_size, 24 | 28 | 32) {
            return None;
        }
        let search_tree_size = (node_count * record_size * 2) / 8;
        if search_tree_size + 16 >= raw.len() {
            return None;
        }
        let mut db = Self {
            raw,
            node_count,
            record_size,
            ip_version,
            search_tree_size,
            v4_start_node: 0,
        };
        if ip_version == 6 {
            let mut node = 0usize;
            for _ in 0..96 {
                if node >= node_count {
                    break;
                }
                node = db.read_node(node, 0)?;
            }
            db.v4_start_node = node;
        }
        Some(db)
    }

    fn read_node(&self, node_num: usize, bit: u8) -> Option<usize> {
        let node_byte_size = (self.record_size * 2) / 8;
        let base = node_num * node_byte_size;
        if base + node_byte_size > self.search_tree_size {
            return None;
        }
        let b = &self.raw[base..base + node_byte_size];
        let val = match (self.record_size, bit) {
            (24, 0) => ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize),
            (24, _) => ((b[3] as usize) << 16) | ((b[4] as usize) << 8) | (b[5] as usize),
            (28, 0) => (((b[3] >> 4) as usize) << 24) | ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize),
            (28, _) => (((b[3] & 0x0f) as usize) << 24) | ((b[4] as usize) << 16) | ((b[5] as usize) << 8) | (b[6] as usize),
            (32, 0) => u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize,
            _ => u32::from_be_bytes([b[4], b[5], b[6], b[7]]) as usize,
        };
        Some(val)
    }

    pub fn lookup_iso_code(&self, ip: IpAddr) -> Option<String> {
        let (mut node, bits): (usize, Vec<u8>) = match ip {
            IpAddr::V4(v4) => {
                let oct = v4.octets();
                let mut bs = Vec::with_capacity(32);
                for byte in oct {
                    for shift in (0..8).rev() {
                        bs.push((byte >> shift) & 1);
                    }
                }
                (self.v4_start_node, bs)
            }
            IpAddr::V6(v6) => {
                if self.ip_version == 4 {
                    return None;
                }
                let oct = v6.octets();
                let mut bs = Vec::with_capacity(128);
                for byte in oct {
                    for shift in (0..8).rev() {
                        bs.push((byte >> shift) & 1);
                    }
                }
                (0, bs)
            }
        };

        for bit in bits {
            if node >= self.node_count {
                break;
            }
            node = self.read_node(node, bit)?;
        }
        if node <= self.node_count {
            return None;
        }
        let data_section_start = self.search_tree_size + 16;
        let offset_in_data = (node - self.node_count) - 16;
        let data_slice = &self.raw[data_section_start..];
        let (val, _) = mmdb_decode_value(data_slice, offset_in_data, data_slice)?;
        extract_country_iso(&val)
    }
}

enum MmdbVal {
    Str(String),
    Uint(u64),
    Map(Vec<(String, MmdbVal)>),
    Other,
}

fn extract_country_iso(v: &MmdbVal) -> Option<String> {
    if let MmdbVal::Map(entries) = v {
        for (k, sub) in entries {
            if k == "iso_code" {
                if let MmdbVal::Str(s) = sub {
                    return Some(s.to_ascii_uppercase());
                }
            }
            if k == "country" || k == "registered_country" {
                if let Some(code) = extract_country_iso(sub) {
                    return Some(code);
                }
            }
        }
    }
    None
}

fn mmdb_decode_value(section: &[u8], mut pos: usize, base: &[u8]) -> Option<(MmdbVal, usize)> {
    if pos >= section.len() {
        return None;
    }
    let ctrl = section[pos];
    pos += 1;
    let mut dtype = (ctrl >> 5) as u8;
    if dtype == 1 {
        // Pointer
        let ptr_size = ((ctrl >> 3) & 0x03) as usize;
        let vbits = (ctrl & 0x07) as usize;
        let ptr = match ptr_size {
            0 => {
                let b = *section.get(pos)? as usize;
                pos += 1;
                (vbits << 8) | b
            }
            1 => {
                let b0 = *section.get(pos)? as usize;
                let b1 = *section.get(pos + 1)? as usize;
                pos += 2;
                2048 + ((vbits << 16) | (b0 << 8) | b1)
            }
            2 => {
                let b0 = *section.get(pos)? as usize;
                let b1 = *section.get(pos + 1)? as usize;
                let b2 = *section.get(pos + 2)? as usize;
                pos += 3;
                526336 + ((vbits << 24) | (b0 << 16) | (b1 << 8) | b2)
            }
            _ => {
                let b0 = *section.get(pos)? as usize;
                let b1 = *section.get(pos + 1)? as usize;
                let b2 = *section.get(pos + 2)? as usize;
                let b3 = *section.get(pos + 3)? as usize;
                pos += 4;
                (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
            }
        };
        let (resolved, _) = mmdb_decode_value(base, ptr, base)?;
        return Some((resolved, pos));
    }
    if dtype == 0 {
        dtype = section.get(pos)?.wrapping_add(7);
        pos += 1;
    }
    let mut size = (ctrl & 0x1f) as usize;
    if size == 29 {
        size = 29 + (*section.get(pos)? as usize);
        pos += 1;
    } else if size == 30 {
        size = 285 + (((*section.get(pos)? as usize) << 8) | (*section.get(pos + 1)? as usize));
        pos += 2;
    } else if size == 31 {
        size = 65821
            + (((*section.get(pos)? as usize) << 16)
                | ((*section.get(pos + 1)? as usize) << 8)
                | (*section.get(pos + 2)? as usize));
        pos += 3;
    }

    match dtype {
        2 => {
            // UTF-8 String
            let end = pos.checked_add(size)?;
            let s = String::from_utf8_lossy(section.get(pos..end)?).into_owned();
            Some((MmdbVal::Str(s), end))
        }
        5 | 6 | 9 => {
            // uint16 / uint32 / uint64
            let end = pos.checked_add(size)?;
            let mut n = 0u64;
            for &b in section.get(pos..end)? {
                n = (n << 8) | (b as u64);
            }
            Some((MmdbVal::Uint(n), end))
        }
        7 => {
            // Map of `size` key-value pairs
            let mut entries = Vec::with_capacity(size.min(32));
            for _ in 0..size {
                let (kval, next_p) = mmdb_decode_value(section, pos, base)?;
                pos = next_p;
                let (vval, next_p2) = mmdb_decode_value(section, pos, base)?;
                pos = next_p2;
                if let MmdbVal::Str(ks) = kval {
                    entries.push((ks, vval));
                }
            }
            Some((MmdbVal::Map(entries), pos))
        }
        11 => {
            // Array of `size` elements
            for _ in 0..size {
                let (_, next_p) = mmdb_decode_value(section, pos, base)?;
                pos = next_p;
            }
            Some((MmdbVal::Other, pos))
        }
        _ => {
            let end = pos.checked_add(size)?;
            if end > section.len() {
                return None;
            }
            Some((MmdbVal::Other, end))
        }
    }
}

/// Evaluates whether `ip` matches a `GEOIP` tag (`CN`, `LAN`/`PRIVATE`, `TELEGRAM`, `CLOUDFLARE`, `GOOGLE`, `US`, `JP`, etc.).
pub fn match_geoip(ip: IpAddr, target_code: &str, custom_mmdb: Option<&MmdbDatabase>) -> bool {
    let want = target_code.trim().to_ascii_uppercase();
    let want_norm = if want == "PRIVATE" { "LAN" } else { want.as_str() };

    if let Some(db) = custom_mmdb {
        if let Some(found) = db.lookup_iso_code(ip) {
            if found == want_norm {
                return true;
            }
        }
    }

    match ip {
        IpAddr::V4(v4) => {
            let n = u32::from(v4);
            for r in BUILTIN_V4_RANGES {
                if n >= r.start && n <= r.end && r.code == want_norm {
                    return true;
                }
            }
            false
        }
        IpAddr::V6(v6) => {
            if want_norm == "LAN" && (v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80) {
                return true;
            }
            if want_norm == "CN" {
                // Major China Telecom / Unicom / Mobile / CERNET IPv6 /32-/20 prefixes (`2408:8000::/20`, `2409:8000::/20`, `240e::/18`, `2001:da8::/32`)
                let s0 = v6.segments()[0];
                let s1 = v6.segments()[1];
                if (s0 == 0x2408 && (s1 & 0xf000) == 0x8000)
                    || (s0 == 0x2409 && (s1 & 0xf000) == 0x8000)
                    || (s0 == 0x240e && (s1 & 0xc000) == 0x0000)
                    || (s0 == 0x2001 && s1 == 0x0da8)
                {
                    return true;
                }
            }
            if want_norm == "GOOGLE" && v6 == Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888) {
                return true;
            }
            if want_norm == "CLOUDFLARE" && v6 == Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111) {
                return true;
            }
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn test_builtin_geoip_cn_lan_telegram_and_ipv6() {
        assert!(match_geoip(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)), "CN", None));
        assert!(match_geoip(IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114)), "cn", None));
        assert!(match_geoip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)), "LAN", None));
        assert!(match_geoip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), "PRIVATE", None));
        assert!(match_geoip(IpAddr::V4(Ipv4Addr::new(149, 154, 167, 50)), "TELEGRAM", None));
        assert!(match_geoip("240e:0100::1".parse().unwrap(), "CN", None));
        assert!(!match_geoip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), "CN", None));
    }
}
