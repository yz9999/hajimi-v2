use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const NAMED_GROUP_X25519_MLKEM768: u16 = 0x11EC;
pub const NAMED_GROUP_X25519: u16 = 0x001D;
pub const MAX_CERT_UNCOMPRESSED_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PqcPolicy {
    Auto,
    True,
    False,
}

impl Default for PqcPolicy {
    fn default() -> Self {
        Self::Auto
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TlsSecurityError {
    #[error("RFC 8996 violation: TLS version 0x{0:04x} below baseline")]
    DowngradeRejected(u16),
    #[error("RFC 8879 CompressedCertificate bomb blocked: declared {declared}, limit {limit}")]
    CertDecompressionBomb { declared: usize, limit: usize },
    #[error("RFC 8879 CompressedCertificate length mismatch: declared {declared}, decoded {actual}")]
    CertLengthMismatch { declared: usize, actual: usize },
}

impl PqcPolicy {
    pub fn key_share_groups(self) -> Vec<u16> {
        match self {
            Self::Auto => vec![NAMED_GROUP_X25519_MLKEM768, NAMED_GROUP_X25519],
            Self::True => vec![NAMED_GROUP_X25519_MLKEM768],
            Self::False => vec![NAMED_GROUP_X25519],
        }
    }
}

pub fn verify_tls_version_floor(negotiated_version: u16, requires_tls13: bool) -> Result<(), TlsSecurityError> {
    let min_ver = if requires_tls13 { 0x0304 } else { 0x0303 };
    if negotiated_version < min_ver {
        return Err(TlsSecurityError::DowngradeRejected(negotiated_version));
    }
    Ok(())
}

pub fn verify_decompressed_certificate_bounds(
    declared_uncompressed_len: usize,
    bounded_read_bytes: &[u8],
) -> Result<(), TlsSecurityError> {
    if declared_uncompressed_len > MAX_CERT_UNCOMPRESSED_BYTES {
        return Err(TlsSecurityError::CertDecompressionBomb {
            declared: declared_uncompressed_len,
            limit: MAX_CERT_UNCOMPRESSED_BYTES,
        });
    }
    if bounded_read_bytes.len() > declared_uncompressed_len {
        return Err(TlsSecurityError::CertDecompressionBomb {
            declared: declared_uncompressed_len,
            limit: declared_uncompressed_len,
        });
    }
    if bounded_read_bytes.len() != declared_uncompressed_len {
        return Err(TlsSecurityError::CertLengthMismatch {
            declared: declared_uncompressed_len,
            actual: bounded_read_bytes.len(),
        });
    }
    Ok(())
}
