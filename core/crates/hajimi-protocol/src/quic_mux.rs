use crate::pqc_tls::PqcPolicy;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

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

#[derive(Clone, Serialize, Deserialize)]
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

fn is_sensitive_extra_key(key: &str) -> bool {
    let kl = key.to_ascii_lowercase();
    kl.contains("psk")
        || kl.contains("password")
        || kl.contains("secret")
        || kl.contains("token")
        || kl.contains("cred")
        || kl.contains("private")
        || kl.contains("pre-shared-key")
        || matches!(
            kl.as_str(),
            "key" | "userkey" | "user-key" | "obfs-param" | "protocol-param" | "short-id" | "reality-short-id"
        )
}

struct RedactedExtra<'a>(&'a BTreeMap<String, String>);

impl fmt::Debug for RedactedExtra<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut map = f.debug_map();
        for (k, v) in self.0 {
            if is_sensitive_extra_key(k) {
                map.entry(k, &"<redacted>");
            } else {
                map.entry(k, v);
            }
        }
        map.finish()
    }
}

impl fmt::Debug for OutboundNodeSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_cred = self.credential.as_ref().map(|_| "<redacted>");
        let redacted_uuid = self.uuid.as_ref().map(|_| "<redacted>");
        f.debug_struct("OutboundNodeSpec")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("cipher", &self.cipher)
            .field("username", &self.username)
            .field("credential", &redacted_cred)
            .field("uuid", &redacted_uuid)
            .field("tls", &self.tls)
            .field("sni", &self.sni)
            .field("skip_cert_verify", &self.skip_cert_verify)
            .field("ws_path", &self.ws_path)
            .field("pqc", &self.pqc)
            .field("quic_version", &self.quic_version)
            .field("quic_bit_greasing", &self.quic_bit_greasing)
            .field("dplpmtud_dontfrag", &self.dplpmtud_dontfrag)
            .field("h2_ext_priority", &self.h2_ext_priority)
            .field("extra", &RedactedExtra(&self.extra))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_outbound_node_spec_debug_redacts_secrets() {
        let mut extra = BTreeMap::new();
        extra.insert("psk".to_string(), "TopSecretPsk123".to_string());
        extra.insert("private-key".to_string(), "WgPrivateKeyBase64".to_string());
        extra.insert("obfs-password".to_string(), "SalamanderSecret".to_string());
        extra.insert("network".to_string(), "ws".to_string());

        let spec = OutboundNodeSpec {
            name: "Node-A".to_string(),
            kind: OutboundProtocolKind::Hysteria2,
            server: "192.0.2.10".to_string(),
            port: 443,
            cipher: Some("2022-blake3-aes-256-gcm".to_string()),
            username: Some("alice".to_string()),
            credential: Some("SuperSecretPassword999".to_string()),
            uuid: Some("00000000-0000-4000-8000-000000000002".to_string()),
            tls: true,
            sni: Some("example.com".to_string()),
            skip_cert_verify: false,
            ws_path: None,
            pqc: PqcPolicy::Auto,
            quic_version: QuicVersionPolicy::Auto,
            quic_bit_greasing: true,
            dplpmtud_dontfrag: true,
            h2_ext_priority: true,
            extra,
        };

        let dbg = format!("{spec:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(dbg.contains("192.0.2.10"));
        assert!(dbg.contains("ws"));
        assert!(!dbg.contains("SuperSecretPassword999"));
        assert!(!dbg.contains("00000000-0000-4000-8000-000000000002"));
        assert!(!dbg.contains("TopSecretPsk123"));
        assert!(!dbg.contains("WgPrivateKeyBase64"));
        assert!(!dbg.contains("SalamanderSecret"));
    }
}
