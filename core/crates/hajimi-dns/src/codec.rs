//! Pure-Rust RFC 1035 DNS Wire Encoder & Zero-Copy-Friendly Parser.
//! Extracts `A`, `AAAA`, Authority `SOA` owner & minimum TTL, and exact RR TTL byte offsets for CoW aging.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const QTYPE_A: u16 = 1;
pub const QTYPE_CNAME: u16 = 5;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_SOA: u16 = 6;
pub const QTYPE_ANY: u16 = 255;

/// Upper bound (1 day) for positive cache TTLs (audit C9).
pub const MAX_POSITIVE_TTL_SECS: u32 = 86_400;

/// Clamps a positive-answer TTL into `[1, MAX_POSITIVE_TTL_SECS]`.
#[inline]
pub fn clamp_positive_ttl(ttl: u32) -> u32 {
    ttl.clamp(1, MAX_POSITIVE_TTL_SECS)
}

/// Parses only the header TxID and the first question (`qname` lower-cased without trailing dot, `qtype`).
/// Returns `None` if the message has no (parsable) question.
pub fn parse_dns_question(wire: &[u8]) -> Option<(u16, String, u16)> {
    if wire.len() < 12 {
        return None;
    }
    let tx_id = u16::from_be_bytes([wire[0], wire[1]]);
    let qdcount = u16::from_be_bytes([wire[4], wire[5]]);
    if qdcount == 0 {
        return None;
    }
    let (name, next_pos) = read_dns_name(wire, 12).ok()?;
    if next_pos + 4 > wire.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([wire[next_pos], wire[next_pos + 1]]);
    Some((tx_id, name.trim_end_matches('.').to_ascii_lowercase(), qtype))
}

/// Audit C8: verifies that `resp` is a DNS *response* (QR=1) to `query`: same TxID and, if the query
/// carries a question, the same (case-insensitive) QNAME and QTYPE in the response question section.
pub fn response_matches_query(query: &[u8], resp: &[u8]) -> bool {
    if resp.len() < 12 || query.len() < 12 {
        return false;
    }
    if resp[0..2] != query[0..2] {
        return false;
    }
    if resp[2] & 0x80 == 0 {
        // QR bit not set: this is a query, not a response.
        return false;
    }
    match parse_dns_question(query) {
        None => parse_dns_question(resp).is_none(),
        Some((_, q_name, q_type)) => match parse_dns_question(resp) {
            Some((_, r_name, r_type)) => r_type == q_type && r_name.eq_ignore_ascii_case(&q_name),
            None => false,
        },
    }
}

#[derive(Debug, Clone)]
pub struct ParsedDnsMessage {
    pub tx_id: u16,
    pub rcode: u8,
    pub qname: String,
    pub qtype: u16,
    pub ips: Vec<IpAddr>,
    pub ttl_offsets: Vec<usize>,
    pub min_ttl: u32,
    pub authority_soa_zone: Option<String>,
    pub authority_soa_ttl: Option<u32>,
}

pub fn build_dns_query(tx_id: u16, domain: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let norm = domain.trim_end_matches('.');
    if norm.is_empty() {
        return Err("empty DNS QNAME".to_string());
    }
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1 standard query
    pkt.extend_from_slice(&1u16.to_be_bytes());      // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes());      // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes());      // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes());      // ARCOUNT=0

    for label in norm.split('.') {
        let lb = label.as_bytes();
        if lb.is_empty() || lb.len() > 63 {
            return Err(format!("invalid DNS label length: {}", lb.len()));
        }
        pkt.push(lb.len() as u8);
        pkt.extend_from_slice(lb);
    }
    pkt.push(0); // Root label
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    Ok(pkt)
}

/// Synthesizes an immediate RFC 1035 Fake-IP `A` DNS response for TUN mode DNS hijacking.
pub fn build_fake_ip_a_reply(query_wire: &[u8], fake_v4: Ipv4Addr, ttl_secs: u32) -> Option<Vec<u8>> {
    if query_wire.len() < 12 {
        return None;
    }
    let (_, q_end) = read_dns_name(query_wire, 12).ok()?;
    if q_end + 4 > query_wire.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([query_wire[q_end], query_wire[q_end + 1]]);
    let question_slice = &query_wire[12..q_end + 4];

    let mut resp = Vec::with_capacity(12 + question_slice.len() + 16);
    resp.extend_from_slice(&query_wire[0..2]); // TxID
    resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, NOERROR
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    let ancount: u16 = if qtype == QTYPE_A { 1 } else { 0 };
    resp.extend_from_slice(&ancount.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(question_slice);

    if qtype == QTYPE_A {
        resp.extend_from_slice(&0xc00cu16.to_be_bytes()); // Pointer to offset 12 QNAME
        resp.extend_from_slice(&QTYPE_A.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes()); // IN
        resp.extend_from_slice(&ttl_secs.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&fake_v4.octets());
    }
    Some(resp)
}

pub fn parse_dns_response(wire: &[u8]) -> Result<ParsedDnsMessage, String> {
    if wire.len() < 12 {
        return Err("DNS message shorter than 12-byte header".to_string());
    }
    let tx_id = u16::from_be_bytes([wire[0], wire[1]]);
    let flags = u16::from_be_bytes([wire[2], wire[3]]);
    let rcode = (flags & 0x000f) as u8;
    let qdcount = u16::from_be_bytes([wire[4], wire[5]]) as usize;
    let ancount = u16::from_be_bytes([wire[6], wire[7]]) as usize;
    let nscount = u16::from_be_bytes([wire[8], wire[9]]) as usize;
    let arcount = u16::from_be_bytes([wire[10], wire[11]]) as usize;

    let mut pos = 12usize;
    let mut qname = String::new();
    let mut qtype = 0u16;

    for idx in 0..qdcount {
        let (name, next_pos) = read_dns_name(wire, pos)?;
        if next_pos + 4 > wire.len() {
            return Err("truncated DNS question".to_string());
        }
        if idx == 0 {
            qname = name;
            qtype = u16::from_be_bytes([wire[next_pos], wire[next_pos + 1]]);
        }
        pos = next_pos + 4;
    }

    let mut ips = Vec::new();
    let mut answer_addrs: Vec<(String, u16, IpAddr)> = Vec::new();
    let mut answer_cnames: Vec<(String, String)> = Vec::new();
    let mut ttl_offsets = Vec::new();
    let mut min_ttl = u32::MAX;
    let mut authority_soa_zone = None;
    let mut authority_soa_ttl = None;

    let total_rrs = ancount + nscount + arcount;
    for rr_idx in 0..total_rrs {
        if pos >= wire.len() {
            break;
        }
        let (owner_name, after_name) = read_dns_name(wire, pos)?;
        if after_name + 10 > wire.len() {
            return Err("truncated DNS RR header".to_string());
        }
        let rtype = u16::from_be_bytes([wire[after_name], wire[after_name + 1]]);
        let rclass = u16::from_be_bytes([wire[after_name + 2], wire[after_name + 3]]);
        let ttl_off = after_name + 4;
        let ttl = u32::from_be_bytes([
            wire[ttl_off],
            wire[ttl_off + 1],
            wire[ttl_off + 2],
            wire[ttl_off + 3],
        ]);
        let rdlen = u16::from_be_bytes([wire[after_name + 8], wire[after_name + 9]]) as usize;
        let rdata_pos = after_name + 10;
        if rdata_pos + rdlen > wire.len() {
            return Err("truncated DNS RDATA".to_string());
        }

        if rtype != 41 {
            // Skip EDNS0 OPT pseudo-RR TTL
            ttl_offsets.push(ttl_off);
            min_ttl = min_ttl.min(ttl);
        }

        let in_answer = rr_idx < ancount;
        let in_authority = rr_idx >= ancount && rr_idx < ancount + nscount;

        if in_answer && rclass == 1 {
            let norm_owner = owner_name.trim_end_matches('.').to_ascii_lowercase();
            if rtype == QTYPE_CNAME {
                if let Ok((cname_target, _)) = read_dns_name(wire, rdata_pos) {
                    let norm_target = cname_target.trim_end_matches('.').to_ascii_lowercase();
                    if !norm_target.is_empty() {
                        answer_cnames.push((norm_owner, norm_target));
                    }
                }
            } else if rtype == QTYPE_A && rdlen == 4 {
                answer_addrs.push((
                    norm_owner,
                    QTYPE_A,
                    IpAddr::V4(Ipv4Addr::new(
                        wire[rdata_pos],
                        wire[rdata_pos + 1],
                        wire[rdata_pos + 2],
                        wire[rdata_pos + 3],
                    )),
                ));
            } else if rtype == QTYPE_AAAA && rdlen == 16 {
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&wire[rdata_pos..rdata_pos + 16]);
                answer_addrs.push((norm_owner, QTYPE_AAAA, IpAddr::V6(Ipv6Addr::from(oct))));
            }
        } else if in_authority && rclass == 1 && rtype == QTYPE_SOA {
            authority_soa_zone = Some(owner_name);
            // Parse SOA MNAME + RNAME to read MINIMUM TTL at the end of SOA RDATA
            if let Ok((_, p1)) = read_dns_name(wire, rdata_pos) {
                if let Ok((_, p2)) = read_dns_name(wire, p1) {
                    if p2 + 20 <= rdata_pos + rdlen {
                        let soa_min = u32::from_be_bytes([
                            wire[p2 + 16],
                            wire[p2 + 17],
                            wire[p2 + 18],
                            wire[p2 + 19],
                        ]);
                        authority_soa_ttl = Some(ttl.min(soa_min).min(300));
                    } else {
                        authority_soa_ttl = Some(ttl.min(300));
                    }
                }
            }
        }
        pos = rdata_pos + rdlen;
    }

    // SEC-M04: Validate bailiwick / CNAME chain ownership and requested QTYPE so out-of-bailiwick
    // or wrong-qtype records injected into the Answer section are never accepted.
    if qdcount == 0 {
        for (_, _, ip) in answer_addrs {
            ips.push(ip);
        }
    } else {
        let mut accepted_owners = vec![qname.trim_end_matches('.').to_ascii_lowercase()];
        for _ in 0..8 {
            let mut progressed = false;
            for (src, dst) in &answer_cnames {
                if accepted_owners.iter().any(|o| o == src) && !accepted_owners.iter().any(|o| o == dst) {
                    accepted_owners.push(dst.clone());
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
        for (owner, rtype, ip) in answer_addrs {
            let type_ok = qtype == 0 || qtype == QTYPE_ANY || rtype == qtype;
            if type_ok && accepted_owners.iter().any(|o| o == &owner) {
                ips.push(ip);
            }
        }
    }

    if min_ttl == u32::MAX {
        min_ttl = 60;
    }
    // C9: clamp positive TTL into [1, MAX_POSITIVE_TTL_SECS] so a hostile/buggy upstream cannot pin
    // a (possibly poisoned) record in the cache for years.
    min_ttl = clamp_positive_ttl(min_ttl);

    Ok(ParsedDnsMessage {
        tx_id,
        rcode,
        qname,
        qtype,
        ips,
        ttl_offsets,
        min_ttl,
        authority_soa_zone,
        authority_soa_ttl,
    })
}

fn read_dns_name(wire: &[u8], mut pos: usize) -> Result<(String, usize), String> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end_pos = pos;
    let mut hops = 0usize;

    loop {
        if pos >= wire.len() {
            return Err("DNS name out of bounds".to_string());
        }
        let b = wire[pos];
        if b == 0 {
            if !jumped {
                end_pos = pos + 1;
            }
            break;
        }
        if (b & 0xc0) == 0xc0 {
            if pos + 1 >= wire.len() {
                return Err("truncated DNS compression pointer".to_string());
            }
            if !jumped {
                end_pos = pos + 2;
                jumped = true;
            }
            let ptr = (((b & 0x3f) as usize) << 8) | (wire[pos + 1] as usize);
            if ptr >= wire.len() {
                return Err("invalid DNS compression target".to_string());
            }
            pos = ptr;
            hops += 1;
            if hops > 16 {
                return Err("DNS compression pointer loop detected".to_string());
            }
            continue;
        }
        if (b & 0xc0) != 0 {
            return Err("unsupported DNS label bits".to_string());
        }
        let len = b as usize;
        pos += 1;
        if pos + len > wire.len() {
            return Err("truncated DNS label".to_string());
        }
        let label = std::str::from_utf8(&wire[pos..pos + len]).map_err(|_| "non-UTF8 DNS label")?;
        labels.push(label.to_ascii_lowercase());
        pos += len;
        if !jumped {
            end_pos = pos;
        }
    }

    Ok((labels.join("."), end_pos))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_response_question_validation() {
        let q = build_dns_query(0x1234, "Example.COM.", QTYPE_A).unwrap();
        let lower_q = build_dns_query(0x1234, "example.com", QTYPE_A).unwrap();
        let good = build_fake_ip_a_reply(&lower_q, Ipv4Addr::new(1, 2, 3, 4), 60).unwrap();
        assert!(response_matches_query(&q, &good));

        // A query echoed back (QR=0) is not a valid response.
        assert!(!response_matches_query(&q, &q));

        // Wrong TxID.
        let mut bad_id = good.clone();
        bad_id[1] ^= 0xff;
        assert!(!response_matches_query(&q, &bad_id));

        // Different qname (poisoning attempt for another name).
        let other_q = build_dns_query(0x1234, "evil.com", QTYPE_A).unwrap();
        let other = build_fake_ip_a_reply(&other_q, Ipv4Addr::new(6, 6, 6, 6), 60).unwrap();
        assert!(!response_matches_query(&q, &other));

        // Different qtype.
        let aaaa_q = build_dns_query(0x1234, "example.com", QTYPE_AAAA).unwrap();
        let aaaa = build_fake_ip_a_reply(&aaaa_q, Ipv4Addr::UNSPECIFIED, 60).unwrap();
        assert!(!response_matches_query(&q, &aaaa));
    }

    #[test]
    fn test_positive_ttl_is_clamped() {
        let q = build_dns_query(7, "example.com", QTYPE_A).unwrap();
        let huge = build_fake_ip_a_reply(&q, Ipv4Addr::new(1, 2, 3, 4), u32::MAX - 1).unwrap();
        assert_eq!(parse_dns_response(&huge).unwrap().min_ttl, MAX_POSITIVE_TTL_SECS);
        let zero = build_fake_ip_a_reply(&q, Ipv4Addr::new(1, 2, 3, 4), 0).unwrap();
        assert_eq!(parse_dns_response(&zero).unwrap().min_ttl, 1);
    }
}
