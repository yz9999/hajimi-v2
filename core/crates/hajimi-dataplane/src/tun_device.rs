use crate::packet::{IpPacketView, L4Protocol, TransportHeaderView};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunConfig {
    pub interface_name: String,
    pub mtu: u16,
    pub ipv4_addr: Ipv4Addr,
    pub ipv4_prefix: u8,
    pub ipv6_addr: Option<Ipv6Addr>,
    pub fake_ip_range_v4: (Ipv4Addr, u8),
    pub auto_route: bool,
    pub strict_route: bool,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            interface_name: if cfg!(target_os = "macos") {
                "utun99".to_string()
            } else if cfg!(target_os = "windows") {
                "HajimiTun".to_string()
            } else {
                "hajimi0".to_string()
            },
            mtu: 1500,
            ipv4_addr: Ipv4Addr::new(198, 18, 0, 1),
            ipv4_prefix: 15,
            ipv6_addr: Some(Ipv6Addr::new(0xfd00, 0x1a71, 0, 0, 0, 0, 0, 1)),
            fake_ip_range_v4: (Ipv4Addr::new(198, 18, 0, 0), 15),
            auto_route: true,
            strict_route: false,
        }
    }
}

pub trait TunFrameIo: Send + Sync {
    fn recv_l3_packet(&mut self, out: &mut [u8]) -> std::io::Result<usize>;
    fn send_l3_packet(&mut self, packet: &[u8]) -> std::io::Result<()>;
    fn mtu(&self) -> u16;
}

#[derive(Debug, Default)]
pub struct TunTelemetry {
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub tcp_sessions_nat: u64,
    pub udp_flows: u64,
    pub icmp_echo_replied: u64,
}

pub struct VirtualTunEngine {
    pub config: TunConfig,
    pub telemetry: TunTelemetry,
}

impl VirtualTunEngine {
    pub fn new(config: TunConfig) -> Self {
        Self {
            config,
            telemetry: TunTelemetry::default(),
        }
    }

    pub fn classify_inbound<'a>(&mut self, frame: &'a [u8]) -> Result<TransportHeaderView<'a>, String> {
        let pkt = IpPacketView::parse(frame).map_err(|e| e.to_string())?;
        self.telemetry.rx_packets += 1;
        let transport = pkt.transport().map_err(|e| e.to_string())?;
        match pkt.l4_protocol {
            L4Protocol::Tcp => self.telemetry.tcp_sessions_nat += 1,
            L4Protocol::Udp => self.telemetry.udp_flows += 1,
            L4Protocol::Icmpv4 | L4Protocol::Icmpv6 => self.telemetry.icmp_echo_replied += 1,
            L4Protocol::Other(_) => {}
        }
        Ok(transport)
    }
}
