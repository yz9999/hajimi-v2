use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EphemeralSecretBuffer {
    bytes: Vec<u8>,
}

impl EphemeralSecretBuffer {
    pub fn new(raw: Vec<u8>) -> Self {
        Self { bytes: raw }
    }

    pub fn expose_secret(&self) -> &[u8] {
        &self.bytes
    }

    pub fn cleanse_now(&mut self) {
        self.bytes.zeroize();
    }
}

impl std::fmt::Debug for EphemeralSecretBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EphemeralSecretBuffer([REDACTED])")
    }
}
