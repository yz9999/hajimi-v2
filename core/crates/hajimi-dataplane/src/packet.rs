use std::net::{Ipv4Addr, Ipv6Addr};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PacketError {
    #[error("packet truncated: expected at least {expected} bytes, got {actual}")]
    Truncated { expected: usize, actual: usize },
    #[error("unsupported IP version: {0}")]
    UnsupportedVersion(u8),
    #[error("malformed IPv4 header length (IHL={0})")]
    MalformedIpv4Header(usize),
    #[error("RFC 8200 IPv6 extension header chain exceeded depth limit ({0})")]
    ExtensionChainTooDeep(usize),
    #[error("IP packet is fragmented and lacks a complete L4 datagram")]
    FragmentedPacket,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpVersion {
    V4,
    V6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L4Protocol {
    Tcp,
    Udp,
    Icmpv4,
    Icmpv6,
    Other(u8),
}

impl From<u8> for L4Protocol {
    fn from(proto: u8) -> Self {
        match proto {
            6 => Self::Tcp,
            17 => Self::Udp,
            1 => Self::Icmpv4,
            58 => Self::Icmpv6,
            other => Self::Other(other),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportHeaderView<'a> {
    Tcp {
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        payload: &'a [u8],
    },
    Udp {
        src_port: u16,
        dst_port: u16,
        payload: &'a [u8],
    },
    Other {
        protocol: L4Protocol,
        payload: &'a [u8],
    },
}

#[derive(Debug, Clone, Copy)]
pub struct IpPacketView<'a> {
    raw: &'a [u8],
    pub version: IpVersion,
    pub l4_protocol: L4Protocol,
    pub l4_offset: usize,
    pub payload_len: usize,
    ipv6_frag_off_m: u16,
}

const MAX_IPV6_EXT_HEADERS: usize = 8;

impl<'a> IpPacketView<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, PacketError> {
        if raw.is_empty() {
            return Err(PacketError::Truncated { expected: 1, actual: 0 });
        }
        match raw[0] >> 4 {
            4 => Self::parse_ipv4(raw),
            6 => Self::parse_ipv6(raw),
            v => Err(PacketError::UnsupportedVersion(v)),
        }
    }

    fn parse_ipv4(raw: &'a [u8]) -> Result<Self, PacketError> {
        if raw.len() < 20 {
            return Err(PacketError::Truncated { expected: 20, actual: raw.len() });
        }
        let ihl = ((raw[0] & 0x0f) as usize) * 4;
        if ihl < 20 {
            return Err(PacketError::MalformedIpv4Header(ihl));
        }
        let total_len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
        let effective_len = total_len.min(raw.len());
        if effective_len < ihl {
            return Err(PacketError::Truncated { expected: ihl, actual: effective_len });
        }
        Ok(Self {
            raw: &raw[..effective_len],
            version: IpVersion::V4,
            l4_protocol: L4Protocol::from(raw[9]),
            l4_offset: ihl,
            payload_len: effective_len - ihl,
            ipv6_frag_off_m: 0,
        })
    }

    /// Zero-copy RFC 8200 IPv6 extension header walker (Hop-by-Hop=0, Routing=43, Fragment=44,
    /// Auth=51, Destination Options=60).
    fn parse_ipv6(raw: &'a [u8]) -> Result<Self, PacketError> {
        if raw.len() < 40 {
            return Err(PacketError::Truncated { expected: 40, actual: raw.len() });
        }
        let declared_payload = u16::from_be_bytes([raw[4], raw[5]]) as usize;
        let effective_len = (40 + declared_payload).min(raw.len());
        let mut next_header = raw[6];
        let mut offset = 40usize;
        let mut hops = 0usize;
        let mut ipv6_frag_off_m = 0u16;

        loop {
            match next_header {
                0 | 43 | 60 => {
                    hops += 1;
                    if hops > MAX_IPV6_EXT_HEADERS {
                        return Err(PacketError::ExtensionChainTooDeep(hops));
                    }
                    if offset + 2 > effective_len {
                        return Err(PacketError::Truncated { expected: offset + 2, actual: effective_len });
                    }
                    let hdr_ext_len = (raw[offset + 1] as usize + 1) * 8;
                    next_header = raw[offset];
                    offset += hdr_ext_len;
                }
                44 => {
                    hops += 1;
                    if hops > MAX_IPV6_EXT_HEADERS {
                        return Err(PacketError::ExtensionChainTooDeep(hops));
                    }
                    if offset + 8 > effective_len {
                        return Err(PacketError::Truncated { expected: offset + 8, actual: effective_len });
                    }
                    ipv6_frag_off_m |= u16::from_be_bytes([raw[offset + 2], raw[offset + 3]]) & 0xfff9;
                    next_header = raw[offset];
                    offset += 8;
                }
                51 => {
                    hops += 1;
                    if hops > MAX_IPV6_EXT_HEADERS {
                        return Err(PacketError::ExtensionChainTooDeep(hops));
                    }
                    if offset + 2 > effective_len {
                        return Err(PacketError::Truncated { expected: offset + 2, actual: effective_len });
                    }
                    let ah_len = (raw[offset + 1] as usize + 2) * 4;
                    next_header = raw[offset];
                    offset += ah_len;
                }
                _ => break,
            }
            if offset > effective_len {
                return Err(PacketError::Truncated { expected: offset, actual: effective_len });
            }
        }

        Ok(Self {
            raw: &raw[..effective_len],
            version: IpVersion::V6,
            l4_protocol: L4Protocol::from(next_header),
            l4_offset: offset,
            payload_len: effective_len - offset,
            ipv6_frag_off_m,
        })
    }

    pub fn ipv4_addrs(&self) -> Option<(Ipv4Addr, Ipv4Addr)> {
        if self.version != IpVersion::V4 {
            return None;
        }
        Some((
            Ipv4Addr::new(self.raw[12], self.raw[13], self.raw[14], self.raw[15]),
            Ipv4Addr::new(self.raw[16], self.raw[17], self.raw[18], self.raw[19]),
        ))
    }

    pub fn ipv6_addrs(&self) -> Option<(Ipv6Addr, Ipv6Addr)> {
        if self.version != IpVersion::V6 {
            return None;
        }
        let mut s = [0u8; 16];
        let mut d = [0u8; 16];
        s.copy_from_slice(&self.raw[8..24]);
        d.copy_from_slice(&self.raw[24..40]);
        Some((Ipv6Addr::from(s), Ipv6Addr::from(d)))
    }

    /// Audit C17: returns `true` when this is an IPv4 non-initial fragment (`frag_offset != 0`, mask `0x1fff`).
    /// Non-initial fragments carry raw continuation bytes at `l4_offset`, NOT an L4 TCP/UDP/ICMP header.
    #[inline]
    pub fn is_ipv4_non_initial_fragment(&self) -> bool {
        if self.version != IpVersion::V4 || self.raw.len() < 8 {
            return false;
        }
        let flags_frag = u16::from_be_bytes([self.raw[6], self.raw[7]]);
        (flags_frag & 0x1fff) != 0
    }

    /// Audit C17: returns `true` when this is a fragmented IPv4 packet (`MF` `0x2000` set or non-zero
    /// fragment offset `0x1fff`). The `DF` flag (`0x4000`) is NOT treated as fragmentation.
    #[inline]
    pub fn is_ipv4_fragment(&self) -> bool {
        if self.version != IpVersion::V4 || self.raw.len() < 8 {
            return false;
        }
        let flags_frag = u16::from_be_bytes([self.raw[6], self.raw[7]]);
        (flags_frag & 0x3fff) != 0
    }

    /// Returns `true` for any IPv4 or IPv6 non-initial fragment (`frag_offset != 0`).
    #[inline]
    pub fn is_non_initial_fragment(&self) -> bool {
        self.is_ipv4_non_initial_fragment()
            || (self.version == IpVersion::V6 && (self.ipv6_frag_off_m & 0xfff8) != 0)
    }

    /// Returns `true` for any fragmented IPv4 or IPv6 packet (`MF`/`M` set or `frag_offset != 0`).
    /// Note: RFC 8200 atomic IPv6 fragment headers (`offset=0, M=0`) return `false`.
    #[inline]
    pub fn is_fragmented(&self) -> bool {
        self.is_ipv4_fragment() || (self.version == IpVersion::V6 && self.ipv6_frag_off_m != 0)
    }

    pub fn transport(&self) -> Result<TransportHeaderView<'a>, PacketError> {
        if self.is_non_initial_fragment() {
            return Err(PacketError::FragmentedPacket);
        }
        let l4 = &self.raw[self.l4_offset..];
        match self.l4_protocol {
            L4Protocol::Tcp => {
                if l4.len() < 20 {
                    return Err(PacketError::Truncated { expected: 20, actual: l4.len() });
                }
                let data_offset = ((l4[12] >> 4) as usize) * 4;
                if data_offset < 20 || l4.len() < data_offset {
                    return Err(PacketError::Truncated { expected: data_offset.max(20), actual: l4.len() });
                }
                Ok(TransportHeaderView::Tcp {
                    src_port: u16::from_be_bytes([l4[0], l4[1]]),
                    dst_port: u16::from_be_bytes([l4[2], l4[3]]),
                    seq: u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]),
                    ack: u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]),
                    flags: l4[13],
                    window: u16::from_be_bytes([l4[14], l4[15]]),
                    payload: &l4[data_offset..],
                })
            }
            L4Protocol::Udp => {
                if l4.len() < 8 {
                    return Err(PacketError::Truncated { expected: 8, actual: l4.len() });
                }
                Ok(TransportHeaderView::Udp {
                    src_port: u16::from_be_bytes([l4[0], l4[1]]),
                    dst_port: u16::from_be_bytes([l4[2], l4[3]]),
                    payload: &l4[8..],
                })
            }
            other => Ok(TransportHeaderView::Other { protocol: other, payload: l4 }),
        }
    }
}

pub fn rfc1071_checksum(data: &[u8], initial_sum: u32) -> u16 {
    let mut sum = initial_sum as u64;
    let mut chunks = data.chunks_exact(2);
    for pair in &mut chunks {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u64;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += ((rem as u16) << 8) as u64;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ipv4_checksum_and_udp_parse() {
        let mut pkt = vec![
            0x45, 0x00, 0x00, 0x20, 0x12, 0x34, 0x40, 0x00,
            0x40, 0x11, 0x00, 0x00, 192, 168, 1, 10,
            198, 18, 0, 2,
            // UDP header: 53000 -> 53, len 12
            0xcf, 0x08, 0x00, 0x35, 0x00, 0x0c, 0x00, 0x00,
            b'p', b'i', b'n', b'g',
        ];
        let csum = rfc1071_checksum(&pkt[..20], 0);
        pkt[10..12].copy_from_slice(&csum.to_be_bytes());
        assert_eq!(rfc1071_checksum(&pkt[..20], 0), 0);

        let view = IpPacketView::parse(&pkt).expect("valid IPv4 packet");
        assert_eq!(view.version, IpVersion::V4);
        assert_eq!(view.l4_protocol, L4Protocol::Udp);
        match view.transport().expect("valid UDP") {
            TransportHeaderView::Udp { src_port, dst_port, payload } => {
                assert_eq!(src_port, 53000);
                assert_eq!(dst_port, 53);
                assert_eq!(payload, b"ping");
            }
            _ => panic!("expected UDP"),
        }
    }

    #[test]
    fn test_ipv6_rfc8200_extension_headers() {
        // IPv6 (40B) + Hop-by-Hop (8B, Next=44) + Fragment (8B, Next=17 UDP) + UDP (8B) = 64B
        let mut raw = vec![0u8; 64];
        raw[0] = 0x60;
        raw[4..6].copy_from_slice(&24u16.to_be_bytes()); // Payload len = 24
        raw[6] = 0; // Hop-by-Hop
        raw[7] = 64;
        // Hop-by-Hop @ 40: NextHeader = 44 (Fragment), HdrExtLen = 0 -> 8 bytes
        raw[40] = 44;
        raw[41] = 0;
        // Fragment @ 48: NextHeader = 17 (UDP), fixed 8 bytes
        raw[48] = 17;
        // UDP @ 56: src=443, dst=8443, len=8
        raw[56..58].copy_from_slice(&443u16.to_be_bytes());
        raw[58..60].copy_from_slice(&8443u16.to_be_bytes());
        raw[60..62].copy_from_slice(&8u16.to_be_bytes());

        let view = IpPacketView::parse(&raw).expect("valid IPv6 ext chain");
        assert_eq!(view.version, IpVersion::V6);
        assert_eq!(view.l4_offset, 56);
        assert_eq!(view.l4_protocol, L4Protocol::Udp);
        assert!(!view.is_fragmented());
    }

    #[test]
    fn test_ipv4_df_passes_while_mf_and_nonzero_offset_are_detected() {
        let base_pkt = vec![
            0x45, 0x00, 0x00, 0x20, 0x12, 0x34, 0x40, 0x00, // flags_frag = 0x4000 (DF)
            0x40, 0x11, 0x00, 0x00, 192, 168, 1, 10,
            198, 18, 0, 2,
            // Payload/UDP header: 53000 -> 53, len 12
            0xcf, 0x08, 0x00, 0x35, 0x00, 0x0c, 0x00, 0x00,
            b'p', b'i', b'n', b'g',
        ];

        // 1) DF (0x4000) is NOT fragmented and parses L4 cleanly.
        let df_view = IpPacketView::parse(&base_pkt).unwrap();
        assert!(!df_view.is_ipv4_non_initial_fragment());
        assert!(!df_view.is_ipv4_fragment());
        assert!(!df_view.is_fragmented());
        assert!(df_view.transport().is_ok());

        // 2) MF (0x2000) with offset 0: initial fragment -> `is_ipv4_fragment()` & `is_fragmented()` are true,
        //    `is_ipv4_non_initial_fragment()` is false.
        let mut mf_pkt = base_pkt.clone();
        mf_pkt[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        let mf_view = IpPacketView::parse(&mf_pkt).unwrap();
        assert!(!mf_view.is_ipv4_non_initial_fragment());
        assert!(mf_view.is_ipv4_fragment());
        assert!(mf_view.is_fragmented());

        // 3) Non-zero fragment offset (0x0001 and 0x2001): non-initial fragment -> must NOT parse bytes 20.. as UDP!
        for flags_frag in [0x0001u16, 0x2001u16] {
            let mut frag_pkt = base_pkt.clone();
            frag_pkt[6..8].copy_from_slice(&flags_frag.to_be_bytes());
            let frag_view = IpPacketView::parse(&frag_pkt).unwrap();
            assert!(frag_view.is_ipv4_non_initial_fragment());
            assert!(frag_view.is_ipv4_fragment());
            assert!(frag_view.is_fragmented());
            assert_eq!(frag_view.transport(), Err(PacketError::FragmentedPacket));
        }
    }
}
