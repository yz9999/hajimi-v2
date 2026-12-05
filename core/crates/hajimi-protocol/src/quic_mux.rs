use crate::pqc_tls::PqcPolicy;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const QUIC_VERSION_V1: u32 = 0x0000_0001;
pub const QUIC_VERSION_V2: u32 = 0x6b33_43cf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QuicVersionPolicy {
    Auto,
    V1,
    V2,
}

impl Default for QuicVersionPolicy {
    fn default() -> Self {
        Self::Auto
    }
}

impl QuicVersionPolicy {
    pub fn version_schedule(self) -> (u32, Vec<u32>) {
        match self {
            Self::Auto => (QUIC_VERSION_V1, vec![QUIC_VERSION_V2, QUIC_VERSION_V1]),
            Self::V1 => (QUIC_VERSION_V1, vec![QUIC_VERSION_V1]),
            Self::V2 => (QUIC_VERSION_V2, vec![QUIC_VERSION_V2]),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OutboundProtocolKind {
    QVeil,
    Hysteria,
    Hysteria2,
    TuicV5,
    TrustTunnelMasque,
    VlessRealityVision,
    Trojan,
    VmessAead,
    Shadowsocks2022,
    ShadowsocksAead,
    ShadowsocksR,
    Socks5Out,
    HttpOut,
    WireGuard,
    SshV2,
    SnellV5,
    AnyTls,
    Sudoku,
    Mieru,
    Direct,
    Reject,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundNodeSpec {
    pub name: String,
    pub kind: OutboundProtocolKind,
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub cipher: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub credential: Option<String>,
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub skip_cert_verify: bool,
    #[serde(default)]
    pub ws_path: Option<String>,
    #[serde(default)]
    pub pqc: PqcPolicy,
    #[serde(default)]
    pub quic_version: QuicVersionPolicy,
    #[serde(default = "default_true")]
    pub quic_bit_greasing: bool,
    #[serde(default = "default_true")]
    pub dplpmtud_dontfrag: bool,
    #[serde(default = "default_true")]
    pub h2_ext_priority: bool,
    #[serde(default)]
    pub extra: BTreeMap<String, String>,
}

impl OutboundNodeSpec {
    pub fn opt<'a>(&'a self, key: &str) -> Option<&'a str> {
        self.extra.get(key).map(|s| s.as_str())
    }

    pub fn flag(&self, key: &str, default: bool) -> bool {
        match self.opt(key) {
            Some(v) => matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            ),
            None => default,
        }
    }
}

fn default_true() -> bool {
    true
}
