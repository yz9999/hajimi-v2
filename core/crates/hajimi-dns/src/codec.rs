//! Pure-Rust RFC 1035 DNS Wire Encoder & Zero-Copy-Friendly Parser.
//! Extracts `A`, `AAAA`, Authority `SOA` owner & minimum TTL, and exact RR TTL byte offsets for CoW aging.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_SOA: u16 = 6;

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
            if rtype == QTYPE_A && rdlen == 4 {
                ips.push(IpAddr::V4(Ipv4Addr::new(
                    wire[rdata_pos],
                    wire[rdata_pos + 1],
                    wire[rdata_pos + 2],
                    wire[rdata_pos + 3],
                )));
            } else if rtype == QTYPE_AAAA && rdlen == 16 {
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&wire[rdata_pos..rdata_pos + 16]);
                ips.push(IpAddr::V6(Ipv6Addr::from(oct)));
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

    if min_ttl == u32::MAX {
        min_ttl = 60;
    }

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
