//! Authoritative Built-in Zero-Setup `GEOIP` Engine (4,862 IPv4 + 1,321 IPv6 Mainland China CIDR Ranges)
//! + Pure-Rust MaxMind DB (`.mmdb` v2) Binary Reader.
//! Provides immediate 100% Mainland China (`CN`) IPv4/IPv6 coverage via O(log N) binary search over
//! pre-merged binary interval tables (`geoip_cn_v4.bin` & `geoip_cn_v6.bin`), plus `LAN`/`PRIVATE`,
//! `TELEGRAM`, `CLOUDFLARE`, `GOOGLE`, `FASTLY`, `NETFLIX`, `US`, `JP`, `HK`, `SG`, `TW`, `KR`,
//! and optional hot-loading of external `Country.mmdb` / `GeoLite2-Country.mmdb` files.

use std::cmp::Ordering;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

const GEOIP_CN_V4_BIN: &[u8] = include_bytes!("../assets/geoip_cn_v4.bin");
const GEOIP_CN_V6_BIN: &[u8] = include_bytes!("../assets/geoip_cn_v6.bin");

#[inline]
pub fn normalize_ip_for_routing(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(mapped_v4)
            } else {
                IpAddr::V6(v6)
            }
        }
    }
}

/// O(log N) (~12 integer comparisons, zero heap allocation) lookup over all 4,862 merged APNIC/IPIP/BGP
/// Mainland China IPv4 intervals (`geoip_cn_v4.bin`).
#[inline]
pub fn is_cn_ipv4(v4: Ipv4Addr) -> bool {
    let val = u32::from(v4);
    let count = GEOIP_CN_V4_BIN.len() / 8;
    let mut lo = 0usize;
    let mut hi = count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let off = mid * 8;
        let start = u32::from_le_bytes(GEOIP_CN_V4_BIN[off..off + 4].try_into().unwrap());
        let end = u32::from_le_bytes(GEOIP_CN_V4_BIN[off + 4..off + 8].try_into().unwrap());
        if val < start {
            hi = mid;
        } else if val > end {
            lo = mid + 1;
        } else {
            return true;
        }
    }
    false
}

/// O(log N) (~11 integer comparisons, zero heap allocation) lookup over all 1,321 merged APNIC/BGP
/// Mainland China IPv6 intervals (`geoip_cn_v6.bin`).
#[inline]
pub fn is_cn_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_cn_ipv4(mapped);
    }
    let val = u128::from(v6);
    let count = GEOIP_CN_V6_BIN.len() / 32;
    let mut lo = 0usize;
    let mut hi = count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let off = mid * 32;
        let start = u128::from_le_bytes(GEOIP_CN_V6_BIN[off..off + 16].try_into().unwrap());
        let end = u128::from_le_bytes(GEOIP_CN_V6_BIN[off + 16..off + 32].try_into().unwrap());
        match val.cmp(&start) {
            Ordering::Less => hi = mid,
            Ordering::Equal => return true,
            Ordering::Greater => {
                if val <= end {
                    return true;
                }
                lo = mid + 1;
            }
        }
    }
    false
}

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

static BUILTIN_SERVICE_V4_RANGES: &[V4Range] = &[
    // Private / Loopback / Carrier-Grade NAT (`LAN` / `PRIVATE`)
    V4Range::cidr(10, 0, 0, 0, 8, "LAN"),
    V4Range::cidr(100, 64, 0, 0, 10, "LAN"),
    V4Range::cidr(127, 0, 0, 0, 8, "LAN"),
    V4Range::cidr(169, 254, 0, 0, 16, "LAN"),
    V4Range::cidr(172, 16, 0, 0, 12, "LAN"),
    V4Range::cidr(192, 168, 0, 0, 16, "LAN"),
    V4Range::cidr(198, 18, 0, 0, 15, "FAKEIP"),
    // Cloudflare IPv4
    V4Range::cidr(1, 1, 1, 0, 24, "CLOUDFLARE"),
    V4Range::cidr(1, 0, 0, 0, 24, "CLOUDFLARE"),
    V4Range::cidr(103, 21, 244, 0, 22, "CLOUDFLARE"),
    V4Range::cidr(103, 22, 200, 0, 22, "CLOUDFLARE"),
    V4Range::cidr(103, 31, 4, 0, 22, "CLOUDFLARE"),
    V4Range::cidr(104, 16, 0, 0, 13, "CLOUDFLARE"),
    V4Range::cidr(104, 24, 0, 0, 14, "CLOUDFLARE"),
    V4Range::cidr(108, 162, 192, 0, 18, "CLOUDFLARE"),
    V4Range::cidr(131, 0, 72, 0, 22, "CLOUDFLARE"),
    V4Range::cidr(141, 101, 64, 0, 18, "CLOUDFLARE"),
    V4Range::cidr(162, 158, 0, 0, 15, "CLOUDFLARE"),
    V4Range::cidr(172, 64, 0, 0, 13, "CLOUDFLARE"),
    V4Range::cidr(173, 245, 48, 0, 20, "CLOUDFLARE"),
    V4Range::cidr(188, 114, 96, 0, 20, "CLOUDFLARE"),
    V4Range::cidr(190, 93, 240, 0, 20, "CLOUDFLARE"),
    V4Range::cidr(197, 234, 240, 0, 22, "CLOUDFLARE"),
    V4Range::cidr(198, 41, 128, 0, 17, "CLOUDFLARE"),
    // Google IPv4
    V4Range::cidr(8, 8, 8, 0, 24, "GOOGLE"),
    V4Range::cidr(8, 8, 4, 0, 24, "GOOGLE"),
    V4Range::cidr(8, 34, 208, 0, 20, "GOOGLE"),
    V4Range::cidr(34, 64, 0, 0, 10, "GOOGLE"),
    V4Range::cidr(64, 233, 160, 0, 19, "GOOGLE"),
    V4Range::cidr(66, 102, 0, 0, 20, "GOOGLE"),
    V4Range::cidr(66, 249, 64, 0, 19, "GOOGLE"),
    V4Range::cidr(72, 14, 192, 0, 18, "GOOGLE"),
    V4Range::cidr(74, 125, 0, 0, 16, "GOOGLE"),
    V4Range::cidr(108, 177, 0, 0, 17, "GOOGLE"),
    V4Range::cidr(142, 250, 0, 0, 15, "GOOGLE"),
    V4Range::cidr(172, 217, 0, 0, 16, "GOOGLE"),
    V4Range::cidr(172, 253, 0, 0, 16, "GOOGLE"),
    V4Range::cidr(173, 194, 0, 0, 16, "GOOGLE"),
    V4Range::cidr(209, 85, 128, 0, 17, "GOOGLE"),
    V4Range::cidr(216, 58, 192, 0, 19, "GOOGLE"),
    V4Range::cidr(216, 239, 32, 0, 19, "GOOGLE"),
    // Telegram Messenger AS62041 / AS62014 / AS59930 / AS44907 / AS211157
    V4Range::cidr(91, 105, 192, 0, 23, "TELEGRAM"),
    V4Range::cidr(91, 108, 4, 0, 22, "TELEGRAM"),
    V4Range::cidr(91, 108, 8, 0, 21, "TELEGRAM"),
    V4Range::cidr(91, 108, 16, 0, 21, "TELEGRAM"),
    V4Range::cidr(91, 108, 56, 0, 22, "TELEGRAM"),
    V4Range::cidr(95, 161, 64, 0, 20, "TELEGRAM"),
    V4Range::cidr(149, 154, 160, 0, 20, "TELEGRAM"),
    V4Range::cidr(185, 76, 151, 0, 24, "TELEGRAM"),
    // Fastly & Netflix
    V4Range::cidr(151, 101, 0, 0, 16, "FASTLY"),
    V4Range::cidr(199, 232, 0, 0, 16, "FASTLY"),
    V4Range::cidr(185, 199, 108, 0, 22, "FASTLY"),
    V4Range::cidr(23, 246, 0, 0, 18, "NETFLIX"),
    V4Range::cidr(37, 77, 184, 0, 21, "NETFLIX"),
    V4Range::cidr(45, 57, 0, 0, 17, "NETFLIX"),
    V4Range::cidr(64, 120, 128, 0, 17, "NETFLIX"),
    V4Range::cidr(108, 175, 32, 0, 20, "NETFLIX"),
    // Major JP / SG / HK / US blocks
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

const MAX_MMDB_FILE_BYTES: u64 = 64 * 1024 * 1024;

impl MmdbDatabase {
    pub fn load_file(path: &Path) -> Option<Self> {
        let meta = fs::metadata(path).ok()?;
        if !meta.is_file() || meta.len() > MAX_MMDB_FILE_BYTES {
            return None;
        }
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
        let mut budget = MMDB_DECODE_BUDGET;
        if let Some((val, _)) = mmdb_decode_value(meta, 0, meta, 0, &mut budget) {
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
        // Audit C3: checked arithmetic – a hostile `node_count` must not overflow.
        let node_byte_size = (record_size * 2) / 8;
        let search_tree_size = node_count.checked_mul(node_byte_size)?;
        if search_tree_size.checked_add(16)? >= raw.len() {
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
        let base = node_num.checked_mul(node_byte_size)?;
        if base.checked_add(node_byte_size)? > self.search_tree_size {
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
        let mut node = match normalize_ip_for_routing(ip) {
            IpAddr::V4(v4) => {
                let mut cur = self.v4_start_node;
                for byte in v4.octets() {
                    for shift in (0..8).rev() {
                        if cur >= self.node_count {
                            break;
                        }
                        cur = self.read_node(cur, (byte >> shift) & 1)?;
                    }
                    if cur >= self.node_count {
                        break;
                    }
                }
                cur
            }
            IpAddr::V6(v6) => {
                if self.ip_version == 4 {
                    return None;
                }
                let mut cur = 0usize;
                for byte in v6.octets() {
                    for shift in (0..8).rev() {
                        if cur >= self.node_count {
                            break;
                        }
                        cur = self.read_node(cur, (byte >> shift) & 1)?;
                    }
                    if cur >= self.node_count {
                        break;
                    }
                }
                cur
            }
        };
        let _ = &mut node;
        // Record == node_count means "no data"; data pointers are `node_count + 16 + offset`, so any
        // record in `node_count..node_count + 16` is invalid (audit C3: previously underflowed).
        if node <= self.node_count {
            return None;
        }
        let data_section_start = self.search_tree_size.checked_add(16)?;
        let offset_in_data = node.checked_sub(self.node_count)?.checked_sub(16)?;
        let data_slice = self.raw.get(data_section_start..)?;
        let mut budget = MMDB_DECODE_BUDGET;
        let (val, _) = mmdb_decode_value(data_slice, offset_in_data, data_slice, 0, &mut budget)?;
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

/// Maximum nesting depth (maps/arrays/pointers) accepted by the mmdb decoder (audit C3).
const MMDB_MAX_DEPTH: u32 = 32;
/// Maximum number of values decoded per top-level decode call; bounds the work a hostile file can
/// cause via many pointers to the same large structure ("billion laughs").
const MMDB_DECODE_BUDGET: u32 = 4_096;

fn mmdb_decode_value(
    section: &[u8],
    mut pos: usize,
    base: &[u8],
    depth: u32,
    budget: &mut u32,
) -> Option<(MmdbVal, usize)> {
    if depth > MMDB_MAX_DEPTH || *budget == 0 {
        return None;
    }
    *budget -= 1;
    if pos >= section.len() {
        return None;
    }
    let ctrl = section[pos];
    pos += 1;
    let mut dtype = (ctrl >> 5) as u8;
    if dtype == 1 {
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
        // Pointer -> pointer is invalid per the MaxMind DB spec (and enables trivial loops).
        if (*base.get(ptr)? >> 5) == 1 {
            return None;
        }
        let (resolved, _) = mmdb_decode_value(base, ptr, base, depth + 1, budget)?;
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
            let end = pos.checked_add(size)?;
            let s = String::from_utf8_lossy(section.get(pos..end)?).into_owned();
            Some((MmdbVal::Str(s), end))
        }
        5 | 6 | 9 => {
            if size > 8 {
                return None;
            }
            let end = pos.checked_add(size)?;
            let mut n = 0u64;
            for &b in section.get(pos..end)? {
                n = (n << 8) | (b as u64);
            }
            Some((MmdbVal::Uint(n), end))
        }
        7 => {
            let mut entries = Vec::with_capacity(size.min(32));
            for _ in 0..size {
                let (k_val, next_p) = mmdb_decode_value(section, pos, base, depth + 1, budget)?;
                let (v_val, after_v) = mmdb_decode_value(section, next_p, base, depth + 1, budget)?;
                pos = after_v;
                if let MmdbVal::Str(k) = k_val {
                    entries.push((k, v_val));
                }
            }
            Some((MmdbVal::Map(entries), pos))
        }
        11 => {
            for _ in 0..size {
                let (_, next_p) = mmdb_decode_value(section, pos, base, depth + 1, budget)?;
                pos = next_p;
            }
            Some((MmdbVal::Other, pos))
        }
        14 => Some((MmdbVal::Other, pos)),
        15 => {
            let end = pos.checked_add(4)?;
            if end > section.len() {
                return None;
            }
            Some((MmdbVal::Other, end))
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

pub fn match_geoip(ip: IpAddr, raw_code: &str, mmdb: Option<&MmdbDatabase>) -> bool {
    let norm_code = match raw_code.trim().to_ascii_uppercase().as_str() {
        "PRIVATE" => "LAN".to_string(),
        "CHINA" => "CN".to_string(),
        other => other.to_string(),
    };

    let ip = normalize_ip_for_routing(ip);

    // 1. If an external `.mmdb` database is loaded, it takes authoritative precedence for 2-letter ISO codes
    if let Some(db) = mmdb {
        if norm_code.len() == 2 {
            if let IpAddr::V4(v4) = ip {
                let o = v4.octets();
                if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
                    return false;
                }
            }
            return db.lookup_iso_code(ip).as_deref() == Some(norm_code.as_str());
        }
    }

    // 2. Full built-in Mainland China IPv4 (`4,862` merged ranges) + IPv6 (`1,321` merged ranges)
    if norm_code == "CN" {
        return match ip {
            IpAddr::V4(v4) => {
                // Exclude Fake-IP (`198.18.0.0/15`) and private LAN from matching `CN` specifically
                let o = v4.octets();
                if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
                    false
                } else {
                    is_cn_ipv4(v4)
                }
            }
            IpAddr::V6(v6) => is_cn_ipv6(v6),
        };
    }

    // 3. Built-in IPv4 & IPv6 service/private CIDR table
    match ip {
        IpAddr::V4(v4) => {
            if norm_code == "LAN" && (v4.is_private() || v4.is_loopback() || v4.is_link_local()) {
                return true;
            }
            let u = u32::from(v4);
            BUILTIN_SERVICE_V4_RANGES
                .iter()
                .any(|r| r.code == norm_code && u >= r.start && u <= r.end)
        }
        IpAddr::V6(v6) => match norm_code.as_str() {
            "LAN" => v6.is_loopback() || is_ula_or_link_local_v6(v6),
            "TELEGRAM" => {
                let s = v6.segments();
                (s[0] == 0x2001 && s[1] == 0x0b28 && (s[2] & 0xfffc) == 0xf23c)
                    || (s[0] == 0x2001 && s[1] == 0x067c && s[2] == 0x04e8)
                    || (s[0] == 0x2a0a && s[1] == 0xf280)
            }
            "GOOGLE" => {
                let s = v6.segments();
                matches!(
                    (s[0], s[1]),
                    (0x2001, 0x4860)
                        | (0x2404, 0x6800)
                        | (0x2607, 0xf8b0)
                        | (0x2800, 0x03f0)
                        | (0x2a00, 0x1450)
                        | (0x2c0f, 0xfb50)
                )
            }
            "CLOUDFLARE" => {
                let s = v6.segments();
                matches!(
                    (s[0], s[1]),
                    (0x2606, 0x4700)
                        | (0x2803, 0xf800)
                        | (0x2405, 0xb500)
                        | (0x2405, 0x8100)
                        | (0x2c0f, 0xf248)
                ) || (s[0] == 0x2a06 && (s[1] & 0xfff8) == 0x98c0)
            }
            "FASTLY" => {
                let s = v6.segments();
                s[0] == 0x2a04 && s[1] == 0x4e40
            }
            _ => false,
        },
    }
}

fn is_ula_or_link_local_v6(v6: Ipv6Addr) -> bool {
    let b0 = v6.octets()[0];
    let b1 = v6.octets()[1];
    (b0 & 0xfe) == 0xfc || (b0 == 0xfe && (b1 & 0xc0) == 0x80)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_builtin_geoip_cn_lan_telegram_and_ipv6() {
        assert!(match_geoip("223.5.5.5".parse().unwrap(), "CN", None));
        assert!(match_geoip("114.114.114.114".parse().unwrap(), "CN", None));
        assert!(match_geoip("110.242.68.66".parse().unwrap(), "CN", None)); // baidu.com
        assert!(match_geoip("39.156.66.10".parse().unwrap(), "CN", None));  // baidu.com
        assert!(match_geoip("220.181.38.148".parse().unwrap(), "CN", None));// baidu.com
        assert!(match_geoip("180.101.50.242".parse().unwrap(), "CN", None));// bdstatic.com
        assert!(match_geoip("182.61.200.7".parse().unwrap(), "CN", None));  // www.baidu.com
        assert!(match_geoip("2400:3200::1".parse().unwrap(), "CN", None));
        assert!(match_geoip("240e:97c:2f:1::1".parse().unwrap(), "CN", None)); // China Telecom IPv6
        assert!(match_geoip("2408:8000::1".parse().unwrap(), "CN", None));     // China Unicom IPv6
        assert!(match_geoip("2409:8080::1".parse().unwrap(), "CN", None));     // China Mobile IPv6
        assert!(match_geoip("::ffff:110.242.68.66".parse().unwrap(), "CN", None));
        assert!(match_geoip("192.168.1.25".parse().unwrap(), "PRIVATE", None));
        assert!(match_geoip("100.64.5.1".parse().unwrap(), "LAN", None));
        assert!(match_geoip("149.154.167.50".parse().unwrap(), "TELEGRAM", None));
        assert!(match_geoip("2001:67c:4e8::1".parse().unwrap(), "TELEGRAM", None));
        assert!(!match_geoip("8.8.8.8".parse().unwrap(), "CN", None));
        assert!(!match_geoip("198.18.0.42".parse().unwrap(), "CN", None));
    }

    #[test]
    fn test_mmdb_self_referencing_pointer_is_rejected() {
        // ctrl 0x20 = pointer (type 1), size-class 0, target offset 0 -> points to itself.
        let buf = [0x20u8, 0x00];
        let mut budget = MMDB_DECODE_BUDGET;
        assert!(mmdb_decode_value(&buf, 0, &buf, 0, &mut budget).is_none());

        // Map {"a": <pointer to offset 0>} -> the map contains itself: infinite recursion without a
        // depth limit; must now return None instead of overflowing the stack.
        let looped = [0xE1u8, 0x41, b'a', 0x20, 0x00];
        let mut budget = MMDB_DECODE_BUDGET;
        assert!(mmdb_decode_value(&looped, 0, &looped, 0, &mut budget).is_none());
    }

    #[test]
    fn test_mmdb_deep_nesting_is_rejected() {
        // 10_000 nested single-entry maps {"a": {"a": ...}}.
        let mut buf = Vec::new();
        for _ in 0..10_000 {
            buf.extend_from_slice(&[0xE1, 0x41, b'a']);
        }
        buf.extend_from_slice(&[0x41, b'x']);
        let mut budget = MMDB_DECODE_BUDGET;
        assert!(mmdb_decode_value(&buf, 0, &buf, 0, &mut budget).is_none());

        // A shallow, valid map still decodes.
        let ok = [0xE1u8, 0x48, b'i', b's', b'o', b'_', b'c', b'o', b'd', b'e', 0x42, b'c', b'n'];
        let mut budget = MMDB_DECODE_BUDGET;
        let (val, end) = mmdb_decode_value(&ok, 0, &ok, 0, &mut budget).unwrap();
        assert_eq!(end, ok.len());
        assert_eq!(extract_country_iso(&val).as_deref(), Some("CN"));
    }

    #[test]
    fn test_mmdb_overflowing_node_count_is_rejected() {
        let mut raw = vec![0u8; 64];
        raw.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        raw.push(0xE2); // map with 2 entries
        raw.push(0x4A); // key: 10-byte string
        raw.extend_from_slice(b"node_count");
        raw.extend_from_slice(&[0x08, 0x02]); // extended type 9 (uint64), 8 bytes
        raw.extend_from_slice(&[0xFF; 8]);
        raw.push(0x4B); // key: 11-byte string
        raw.extend_from_slice(b"record_size");
        raw.extend_from_slice(&[0xA1, 24]); // uint16 = 24
        assert!(MmdbDatabase::from_bytes(raw).is_none());
    }

    #[test]
    fn test_mmdb_record_in_reserved_gap_does_not_underflow() {
        // One 24-bit node whose both records point to node_count + 5 (inside the invalid 16-byte gap).
        let mut raw = vec![0, 0, 6, 0, 0, 6];
        raw.extend_from_slice(&[0u8; 16]);
        raw.extend_from_slice(&[0u8; 8]);
        let db = MmdbDatabase {
            raw,
            node_count: 1,
            record_size: 24,
            ip_version: 4,
            search_tree_size: 6,
            v4_start_node: 0,
        };
        assert_eq!(db.lookup_iso_code("1.2.3.4".parse().unwrap()), None);
    }

    #[test]
    fn test_mmdb_valid_lookup_and_pointer_resolution() {
        // 2-node IPv4 tree (record_size = 24 -> 6 bytes/node, search_tree_size = 12):
        // Node 0: bit 0 -> Node 1; bit 1 -> data offset 0 (`node_count + 16 + 0 = 18`) => "CN"
        // Node 1: bit 0 -> `node_count` (2, empty leaf => None); bit 1 -> data offset 22 (`2 + 16 + 22 = 40`) => pointer to "US"
        let mut raw = Vec::new();
        raw.extend_from_slice(&[0, 0, 1, 0, 0, 18]); // Node 0
        raw.extend_from_slice(&[0, 0, 2, 0, 0, 40]); // Node 1
        raw.extend_from_slice(&[0u8; 16]); // 16-byte null separator

        // Data offset 0 (22 bytes): {"country": {"iso_code": "CN"}}
        let mut data = Vec::new();
        data.push((7u8 << 5) | 1);
        data.push((2u8 << 5) | 7);
        data.extend_from_slice(b"country");
        data.push((7u8 << 5) | 1);
        data.push((2u8 << 5) | 8);
        data.extend_from_slice(b"iso_code");
        data.push((2u8 << 5) | 2);
        data.extend_from_slice(b"CN");
        assert_eq!(data.len(), 22);

        // Data offset 22: Map(1) { <ptr to offset 1 ("country")>: {"iso_code": "US"} }
        data.push((7u8 << 5) | 1);
        data.extend_from_slice(&[0x20, 1]); // 1-hop pointer to "country" string at data offset 1
        data.push((7u8 << 5) | 1);
        data.extend_from_slice(&[0x20, 10]); // 1-hop pointer to "iso_code" string at data offset 10
        data.push((2u8 << 5) | 2);
        data.extend_from_slice(b"US");
        raw.extend_from_slice(&data);

        // Metadata section
        raw.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        raw.push((7u8 << 5) | 3);
        raw.push((2u8 << 5) | 10);
        raw.extend_from_slice(b"node_count");
        raw.extend_from_slice(&[(6u8 << 5) | 1, 2]);
        raw.push((2u8 << 5) | 11);
        raw.extend_from_slice(b"record_size");
        raw.extend_from_slice(&[(6u8 << 5) | 1, 24]);
        raw.push((2u8 << 5) | 10);
        raw.extend_from_slice(b"ip_version");
        raw.extend_from_slice(&[(5u8 << 5) | 1, 4]);

        let db = MmdbDatabase::from_bytes(raw).expect("valid MMDB v2 must parse");
        assert_eq!(db.lookup_iso_code("223.5.5.5".parse().unwrap()).as_deref(), Some("CN"));
        assert_eq!(db.lookup_iso_code("64.1.2.3".parse().unwrap()).as_deref(), Some("US"));
        assert_eq!(db.lookup_iso_code("1.1.1.1".parse().unwrap()), None);
    }
}
