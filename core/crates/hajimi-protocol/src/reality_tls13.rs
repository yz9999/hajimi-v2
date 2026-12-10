//! Pure-Rust Wire-Level TLS 1.3 Engine for XTLS `REALITY`, Browser Fingerprinting (`HelloChrome_133`),
//! Hybrid Post-Quantum `X25519MLKEM768` (`0x11EC`, RFC 10024 / FIPS-203), and RFC 8879 Certificate Compression (`brotli` & `zlib`).
//!
//! 1:1 port of `RealityTLS.swift` + `TLS13Fingerprint.swift` + `TLS13.swift` + `TLS13CertificatesAndCompression.swift`:
//! - BoringSSL 5-category GREASE + authentic `0x0301` initial record header + GREASE ECH (`0xfe0d`)
//! - Exact byte offset `39..71` `legacy_session_id` sealed with `AES-256-GCM(authKey, nonce=random[20..32], aad=hello_zero_sid)`
//! - Genuine NIST FIPS-203 `ML-KEM-768` (`1184B` pubkey / `1088B` ciphertext) + `X25519` (`32B`) hybrid key exchange
//! - RFC 8879 `CompressedCertificate` (msg type `25`) decompression (`brotli` & `zlib` with Adler-32 + decompression-bomb guard)
//! - Xray `REALITY` Ed25519 temporary certificate `HMAC-SHA512(authKey, leaf.publicKey) == leaf.signature` + `CertificateVerify`
//! - Full TLS 1.3 `SHA-256` / `SHA-384` `KeySchedule` & AEAD `RecordProtector` (`AES-128-GCM`, `AES-256-GCM`, `ChaCha20-Poly1305`)

use crate::carriers::BoxedByteStream;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce as AesNonce};
use base64::Engine;
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaNonce};
use ed25519_dalek::{Signature as EdSignature, Verifier, VerifyingKey as EdVerifyingKey};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, KeyGen, SerDes};
use flate2::read::DeflateDecoder;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::Rng;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::io::{self, Read};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroize;

pub const SESSION_ID_OFFSET: usize = 39;
pub const NAMED_GROUP_X25519: u16 = 0x001D;
pub const NAMED_GROUP_X25519_MLKEM768: u16 = 0x11EC;
pub const MAX_TLS_PLAINTEXT: usize = 16384;
pub const MAX_HANDSHAKE_LEN: usize = 262_144;
pub const DUMMY_CCS_RECORD: [u8; 6] = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tls13Suite {
    Aes128GcmSha256,       // 0x1301
    Aes256GcmSha384,       // 0x1302
    ChaCha20Poly1305Sha256, // 0x1303
}

impl Tls13Suite {
    pub fn from_u16(id: u16) -> io::Result<Self> {
        match id {
            0x1301 => Ok(Self::Aes128GcmSha256),
            0x1302 => Ok(Self::Aes256GcmSha384),
            0x1303 => Ok(Self::ChaCha20Poly1305Sha256),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported TLS 1.3 cipher suite: 0x{other:04x}"),
            )),
        }
    }

    pub fn uses_sha384(self) -> bool {
        matches!(self, Self::Aes256GcmSha384)
    }

    pub fn hash_len(self) -> usize {
        if self.uses_sha384() { 48 } else { 32 }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }
}

#[derive(Clone)]
pub struct Tls13Transcript {
    use_384: bool,
    h256: Sha256,
    h384: Sha384,
}

impl Tls13Transcript {
    pub fn new(suite: Tls13Suite) -> Self {
        Self {
            use_384: suite.uses_sha384(),
            h256: Sha256::new(),
            h384: Sha384::new(),
        }
    }

    pub fn update(&mut self, bytes: &[u8]) {
        if self.use_384 {
            self.h384.update(bytes);
        } else {
            self.h256.update(bytes);
        }
    }

    pub fn current_hash(&self) -> Vec<u8> {
        if self.use_384 {
            self.h384.clone().finalize().to_vec()
        } else {
            self.h256.clone().finalize().to_vec()
        }
    }
}

pub fn hkdf_extract_tls(suite: Tls13Suite, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let hlen = suite.hash_len();
    let zero_salt;
    let zero_ikm;
    let s = if salt.is_empty() {
        zero_salt = vec![0u8; hlen];
        &zero_salt[..]
    } else {
        salt
    };
    let k = if ikm.is_empty() {
        zero_ikm = vec![0u8; hlen];
        &zero_ikm[..]
    } else {
        ikm
    };
    if suite.uses_sha384() {
        let (prk, _) = Hkdf::<Sha384>::extract(Some(s), k);
        prk.to_vec()
    } else {
        let (prk, _) = Hkdf::<Sha256>::extract(Some(s), k);
        prk.to_vec()
    }
}

pub fn hkdf_expand_label(suite: Tls13Suite, secret: &[u8], label: &str, context: &[u8], out_len: usize) -> Vec<u8> {
    let full_label = format!("tls13 {label}");
    let mut info = Vec::with_capacity(4 + full_label.len() + context.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_label.len() as u8);
    info.extend_from_slice(full_label.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    let mut out = vec![0u8; out_len];
    if suite.uses_sha384() {
        let hk = Hkdf::<Sha384>::from_prk(secret).expect("TLS 1.3 SHA384 PRK");
        hk.expand(&info, &mut out).expect("TLS 1.3 HKDF-Expand-Label");
    } else {
        let hk = Hkdf::<Sha256>::from_prk(secret).expect("TLS 1.3 SHA256 PRK");
        hk.expand(&info, &mut out).expect("TLS 1.3 HKDF-Expand-Label");
    }
    out
}

pub struct Tls13KeySchedule {
    pub suite: Tls13Suite,
    pub handshake_secret: Vec<u8>,
    pub master_secret: Vec<u8>,
}

impl Drop for Tls13KeySchedule {
    fn drop(&mut self) {
        self.handshake_secret.zeroize();
        self.master_secret.zeroize();
    }
}

impl Tls13KeySchedule {
    pub fn new(suite: Tls13Suite, shared_secret: &[u8]) -> Self {
        let hlen = suite.hash_len();
        let empty_hash = if suite.uses_sha384() {
            Sha384::digest(b"").to_vec()
        } else {
            Sha256::digest(b"").to_vec()
        };
        let early_secret = hkdf_extract_tls(suite, &[], &[]);
        let derived1 = hkdf_expand_label(suite, &early_secret, "derived", &empty_hash, hlen);
        let handshake_secret = hkdf_extract_tls(suite, &derived1, shared_secret);
        let derived2 = hkdf_expand_label(suite, &handshake_secret, "derived", &empty_hash, hlen);
        let master_secret = hkdf_extract_tls(suite, &derived2, &[]);
        Self {
            suite,
            handshake_secret,
            master_secret,
        }
    }

    pub fn server_handshake_secret(&self, hello_hash: &[u8]) -> Vec<u8> {
        hkdf_expand_label(self.suite, &self.handshake_secret, "s hs traffic", hello_hash, self.suite.hash_len())
    }

    pub fn client_handshake_secret(&self, hello_hash: &[u8]) -> Vec<u8> {
        hkdf_expand_label(self.suite, &self.handshake_secret, "c hs traffic", hello_hash, self.suite.hash_len())
    }

    pub fn server_app_secret(&self, sf_hash: &[u8]) -> Vec<u8> {
        hkdf_expand_label(self.suite, &self.master_secret, "s ap traffic", sf_hash, self.suite.hash_len())
    }

    pub fn client_app_secret(&self, sf_hash: &[u8]) -> Vec<u8> {
        hkdf_expand_label(self.suite, &self.master_secret, "c ap traffic", sf_hash, self.suite.hash_len())
    }

    pub fn finished_verify_data(&self, base_secret: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
        let mut finished_key = hkdf_expand_label(self.suite, base_secret, "finished", &[], self.suite.hash_len());
        let out = if self.suite.uses_sha384() {
            let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(&finished_key).unwrap();
            mac.update(transcript_hash);
            mac.finalize().into_bytes().to_vec()
        } else {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&finished_key).unwrap();
            mac.update(transcript_hash);
            mac.finalize().into_bytes().to_vec()
        };
        finished_key.zeroize();
        out
    }
}

enum PreKeyedTls13Cipher {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha20(Box<ChaCha20Poly1305>),
}

impl PreKeyedTls13Cipher {
    fn new(suite: Tls13Suite, key: &[u8]) -> Self {
        match suite {
            Tls13Suite::Aes128GcmSha256 => {
                Self::Aes128(Box::new(Aes128Gcm::new_from_slice(key).expect("TLS 1.3 AES-128-GCM key")))
            }
            Tls13Suite::Aes256GcmSha384 => {
                Self::Aes256(Box::new(Aes256Gcm::new_from_slice(key).expect("TLS 1.3 AES-256-GCM key")))
            }
            Tls13Suite::ChaCha20Poly1305Sha256 => Self::ChaCha20(Box::new(
                ChaCha20Poly1305::new_from_slice(key).expect("TLS 1.3 ChaCha20-Poly1305 key"),
            )),
        }
    }
}

pub struct Tls13RecordProtector {
    suite: Tls13Suite,
    traffic_secret: Vec<u8>,
    cipher: PreKeyedTls13Cipher,
    iv: [u8; 12],
    seq: u64,
}

impl Drop for Tls13RecordProtector {
    fn drop(&mut self) {
        self.traffic_secret.zeroize();
        self.iv.zeroize();
    }
}

impl Tls13RecordProtector {
    pub fn new(suite: Tls13Suite, traffic_secret: Vec<u8>) -> Self {
        let mut key = hkdf_expand_label(suite, &traffic_secret, "key", &[], suite.key_len());
        let cipher = PreKeyedTls13Cipher::new(suite, &key);
        key.zeroize();
        let mut iv_vec = hkdf_expand_label(suite, &traffic_secret, "iv", &[], 12);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec);
        iv_vec.zeroize();
        Self {
            suite,
            traffic_secret,
            cipher,
            iv,
            seq: 0,
        }
    }

    pub fn update_keys(&mut self) {
        let next = hkdf_expand_label(self.suite, &self.traffic_secret, "traffic upd", &[], self.suite.hash_len());
        let mut next_key = hkdf_expand_label(self.suite, &next, "key", &[], self.suite.key_len());
        let mut next_iv = hkdf_expand_label(self.suite, &next, "iv", &[], 12);
        self.cipher = PreKeyedTls13Cipher::new(self.suite, &next_key);
        next_key.zeroize();
        self.traffic_secret.zeroize();
        self.traffic_secret = next;
        self.iv.copy_from_slice(&next_iv);
        next_iv.zeroize();
        self.seq = 0;
    }

    fn current_nonce(&self) -> [u8; 12] {
        let mut nonce = self.iv;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        nonce
    }

    pub fn protect(&mut self, inner_content_type: u8, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let mut inner = Vec::with_capacity(plaintext.len() + 1 + 16);
        inner.extend_from_slice(plaintext);
        inner.push(inner_content_type);
        let ct_len = (inner.len() + 16) as u16;
        let aad = [0x17u8, 0x03, 0x03, (ct_len >> 8) as u8, (ct_len & 0xff) as u8];
        let nonce = self.current_nonce();
        self.seq = self.seq.checked_add(1).ok_or_else(|| io::Error::new(io::ErrorKind::Other, "TLS seq overflow"))?;

        match &self.cipher {
            PreKeyedTls13Cipher::Aes128(c) => {
                c.encrypt_in_place(AesNonce::from_slice(&nonce), &aad, &mut inner)
                    .map_err(|_| io::Error::new(io::ErrorKind::Other, "TLS 1.3 AES-128-GCM seal failed"))?;
            }
            PreKeyedTls13Cipher::Aes256(c) => {
                c.encrypt_in_place(AesNonce::from_slice(&nonce), &aad, &mut inner)
                    .map_err(|_| io::Error::new(io::ErrorKind::Other, "TLS 1.3 AES-256-GCM seal failed"))?;
            }
            PreKeyedTls13Cipher::ChaCha20(c) => {
                c.encrypt_in_place(ChaNonce::from_slice(&nonce), &aad, &mut inner)
                    .map_err(|_| io::Error::new(io::ErrorKind::Other, "TLS 1.3 ChaCha20 seal failed"))?;
            }
        }

        let mut rec = Vec::with_capacity(5 + inner.len());
        rec.extend_from_slice(&aad);
        rec.extend_from_slice(&inner);
        Ok(rec)
    }

    pub fn unprotect(&mut self, header5: &[u8; 5], fragment: &[u8]) -> io::Result<(u8, Vec<u8>)> {
        if fragment.len() < 17 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 ciphertext too short"));
        }
        let mut buf = fragment.to_vec();
        let nonce = self.current_nonce();
        self.seq = self.seq.checked_add(1).ok_or_else(|| io::Error::new(io::ErrorKind::Other, "TLS seq overflow"))?;

        match &self.cipher {
            PreKeyedTls13Cipher::Aes128(c) => {
                c.decrypt_in_place(AesNonce::from_slice(&nonce), header5, &mut buf)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 AES-128-GCM open failed"))?;
            }
            PreKeyedTls13Cipher::Aes256(c) => {
                c.decrypt_in_place(AesNonce::from_slice(&nonce), header5, &mut buf)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 AES-256-GCM open failed"))?;
            }
            PreKeyedTls13Cipher::ChaCha20(c) => {
                c.decrypt_in_place(ChaNonce::from_slice(&nonce), header5, &mut buf)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 ChaCha20 open failed"))?;
            }
        }

        // Strip trailing zero padding per RFC 8446 §5.2
        while buf.last() == Some(&0) {
            buf.pop();
        }
        let content_type = buf
            .pop()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 inner record missing ContentType"))?;
        Ok((content_type, buf))
    }
}

/// RFC 8879 §4 & §5 `CompressedCertificate` codec (`zlib=1`, `brotli=2`) with strict decompression-bomb bounds.
pub fn decompress_rfc8879_certificate(body: &[u8]) -> io::Result<(u16, Vec<u8>)> {
    if body.len() < 8 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "CompressedCertificate body < 8B"));
    }
    let alg = u16::from_be_bytes([body[0], body[1]]);
    let uncomp_len = ((body[2] as usize) << 16) | ((body[3] as usize) << 8) | (body[4] as usize);
    let comp_len = ((body[5] as usize) << 16) | ((body[6] as usize) << 8) | (body[7] as usize);
    if uncomp_len < 4 || uncomp_len > MAX_HANDSHAKE_LEN || 8 + comp_len != body.len() || comp_len == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "CompressedCertificate length bounds violation"));
    }
    let compressed = &body[8..];
    let mut out = Vec::with_capacity(uncomp_len + 1);

    match alg {
        0x0002 => {
            // Brotli (RFC 7932)
            let mut reader = brotli::Decompressor::new(compressed, 4096).take((uncomp_len + 1) as u64);
            reader.read_to_end(&mut out)?;
        }
        0x0001 => {
            // Zlib (RFC 1950 header + raw DEFLATE + Adler-32)
            if compressed.len() < 6 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "RFC 8879 zlib < 6B"));
            }
            let cmf = compressed[0];
            let flg = compressed[1];
            let hdr_u16 = ((cmf as u16) << 8) | (flg as u16);
            if (cmf & 0x0f) != 8 || (cmf >> 4) > 7 || (hdr_u16 % 31) != 0 || (flg & 0x20) != 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid RFC 1950 zlib header"));
            }
            let raw_deflate = &compressed[2..compressed.len() - 4];
            let mut dec = DeflateDecoder::new(raw_deflate).take((uncomp_len + 1) as u64);
            dec.read_to_end(&mut out)?;
            let expected_adler = u32::from_be_bytes([
                compressed[compressed.len() - 4],
                compressed[compressed.len() - 3],
                compressed[compressed.len() - 2],
                compressed[compressed.len() - 1],
            ]);
            if compute_adler32(&out) != expected_adler {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "RFC 8879 zlib Adler-32 mismatch"));
            }
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported RFC 8879 compression algorithm 0x{other:04x}"),
            ));
        }
    }

    if out.len() != uncomp_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("RFC 8879 decompressed length {} != declared {}", out.len(), uncomp_len),
        ));
    }
    Ok((alg, out))
}

pub fn encode_rfc8879_brotli_certificate(cert_msg_body: &[u8]) -> io::Result<Vec<u8>> {
    let mut comp = Vec::new();
    {
        let mut writer = brotli::CompressorWriter::new(&mut comp, 4096, 5, 22);
        std::io::Write::write_all(&mut writer, cert_msg_body)?;
    }
    let ulen = cert_msg_body.len();
    let clen = comp.len();
    let mut out = Vec::with_capacity(8 + clen);
    out.extend_from_slice(&0x0002u16.to_be_bytes());
    out.extend_from_slice(&[(ulen >> 16) as u8, (ulen >> 8) as u8, (ulen & 0xff) as u8]);
    out.extend_from_slice(&[(clen >> 16) as u8, (clen >> 8) as u8, (clen & 0xff) as u8]);
    out.extend_from_slice(&comp);
    Ok(out)
}

fn compute_adler32(data: &[u8]) -> u32 {
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for chunk in data.chunks(5552) {
        for &b in chunk {
            s1 = s1.wrapping_add(b as u32);
            s2 = s2.wrapping_add(s1);
        }
        s1 %= 65521;
        s2 %= 65521;
    }
    (s2 << 16) | s1
}

fn boring_grease_values() -> [u16; 5] {
    let mut seed = [0u8; 10];
    rand::thread_rng().fill(&mut seed);
    let mut words = [0u16; 5];
    for i in 0..5 {
        words[i] = u16::from_le_bytes([seed[2 * i], seed[2 * i + 1]]);
    }
    let to_grease = |w: u16| -> u16 {
        let low = (w & 0x00f0) | 0x000a;
        low | (low << 8)
    };
    if to_grease(words[2]) == to_grease(words[3]) {
        words[3] ^= 0x1010;
    }
    [
        to_grease(words[0]), // cipher
        to_grease(words[1]), // group
        to_grease(words[2]), // ext1
        to_grease(words[3]), // ext2
        to_grease(words[4]), // version
    ]
}

fn push_ext(exts: &mut Vec<u8>, ext_type: u16, body: &[u8]) {
    exts.extend_from_slice(&ext_type.to_be_bytes());
    exts.extend_from_slice(&(body.len() as u16).to_be_bytes());
    exts.extend_from_slice(body);
}

/// Builds a Chrome-fingerprinted TLS 1.3 `ClientHello` handshake message (4-byte header included)
/// with `legacy_session_id` at byte offset `39..71`, optional `X25519MLKEM768` (`0x11EC`) hybrid key share,
/// and RFC 8879 `compress_certificate` (`brotli`, `zlib`).
pub fn build_chrome_tls13_client_hello(
    sni: &str,
    random: &[u8; 32],
    x25519_pub: &[u8; 32],
    hybrid_mlkem_x25519_share: Option<&[u8]>,
    alpn_list: &[&str],
) -> Vec<u8> {
    let grease = boring_grease_values();
    let mut exts = Vec::with_capacity(1600);

    // 1. GREASE extension #1 (empty)
    push_ext(&mut exts, grease[2], &[]);

    // 2. server_name (0x0000)
    let sni_bytes = sni.as_bytes();
    let mut sni_ext = Vec::with_capacity(5 + sni_bytes.len());
    sni_ext.extend_from_slice(&((3 + sni_bytes.len()) as u16).to_be_bytes());
    sni_ext.push(0x00);
    sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(sni_bytes);
    push_ext(&mut exts, 0x0000, &sni_ext);

    // 3. extended_master_secret (0x0017) & renegotiation_info (0xff01)
    push_ext(&mut exts, 0x0017, &[]);
    push_ext(&mut exts, 0xff01, &[0x00]);

    // 4. supported_groups (0x000a)
    let mut groups = Vec::with_capacity(14);
    groups.extend_from_slice(&grease[1].to_be_bytes());
    if hybrid_mlkem_x25519_share.is_some() {
        groups.extend_from_slice(&NAMED_GROUP_X25519_MLKEM768.to_be_bytes());
    }
    groups.extend_from_slice(&NAMED_GROUP_X25519.to_be_bytes());
    groups.extend_from_slice(&0x0017u16.to_be_bytes()); // secp256r1
    groups.extend_from_slice(&0x0018u16.to_be_bytes()); // secp384r1
    let mut grp_ext = Vec::with_capacity(2 + groups.len());
    grp_ext.extend_from_slice(&(groups.len() as u16).to_be_bytes());
    grp_ext.extend_from_slice(&groups);
    push_ext(&mut exts, 0x000a, &grp_ext);

    // 5. ec_point_formats (0x000b)
    push_ext(&mut exts, 0x000b, &[0x01, 0x00]);

    // 6. ALPN (0x0010)
    let mut alpn_entries = Vec::new();
    for proto in alpn_list {
        let pb = proto.as_bytes();
        alpn_entries.push(pb.len() as u8);
        alpn_entries.extend_from_slice(pb);
    }
    let mut alpn_ext = Vec::with_capacity(2 + alpn_entries.len());
    alpn_ext.extend_from_slice(&(alpn_entries.len() as u16).to_be_bytes());
    alpn_ext.extend_from_slice(&alpn_entries);
    push_ext(&mut exts, 0x0010, &alpn_ext);

    // 7. status_request (0x0005)
    push_ext(&mut exts, 0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00]);

    // 8. signature_algorithms (0x000d) including ed25519 (0x0807), ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256
    let sig_algs: [u16; 6] = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0807];
    let mut sig_ext = Vec::with_capacity(2 + sig_algs.len() * 2);
    sig_ext.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
    for s in sig_algs {
        sig_ext.extend_from_slice(&s.to_be_bytes());
    }
    push_ext(&mut exts, 0x000d, &sig_ext);

    // 9. signed_certificate_timestamp (0x0012)
    push_ext(&mut exts, 0x0012, &[]);

    // 10. key_share (0x0033)
    let mut shares = Vec::with_capacity(1300);
    // GREASE 1-byte share
    shares.extend_from_slice(&grease[1].to_be_bytes());
    shares.extend_from_slice(&1u16.to_be_bytes());
    shares.push(0x00);
    if let Some(hyb) = hybrid_mlkem_x25519_share {
        shares.extend_from_slice(&NAMED_GROUP_X25519_MLKEM768.to_be_bytes());
        shares.extend_from_slice(&(hyb.len() as u16).to_be_bytes());
        shares.extend_from_slice(hyb);
    }
    shares.extend_from_slice(&NAMED_GROUP_X25519.to_be_bytes());
    shares.extend_from_slice(&32u16.to_be_bytes());
    shares.extend_from_slice(x25519_pub);
    let mut ks_ext = Vec::with_capacity(2 + shares.len());
    ks_ext.extend_from_slice(&(shares.len() as u16).to_be_bytes());
    ks_ext.extend_from_slice(&shares);
    push_ext(&mut exts, 0x0033, &ks_ext);

    // 11. psk_key_exchange_modes (0x002d) -> psk_dhe_ke (1)
    push_ext(&mut exts, 0x002d, &[0x01, 0x01]);

    // 12. supported_versions (0x002b) -> [GREASE, TLS 1.3 (0x0304), TLS 1.2 (0x0303)]
    let mut sv = Vec::with_capacity(7);
    sv.push(6);
    sv.extend_from_slice(&grease[4].to_be_bytes());
    sv.extend_from_slice(&0x0304u16.to_be_bytes());
    sv.extend_from_slice(&0x0303u16.to_be_bytes());
    push_ext(&mut exts, 0x002b, &sv);

    // 13. RFC 8879 compress_certificate (0x001b) -> [brotli (0x0002), zlib (0x0001)]
    push_ext(&mut exts, 0x001b, &[0x04, 0x00, 0x02, 0x00, 0x01]);

    // 14. BoringSSL GREASE ECH (0xfe0d) with genuine X25519 ephemeral key
    let ech_secret = X25519Secret::random_from_rng(rand::thread_rng());
    let ech_pub = X25519Public::from(&ech_secret);
    let mut ech_payload = [0u8; 144];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut ech_payload);
    let config_id: u8 = rand::thread_rng().gen();
    let mut ech_ext = Vec::with_capacity(1 + 4 + 1 + 2 + 32 + 2 + ech_payload.len());
    ech_ext.push(0x00); // outer ClientHello
    ech_ext.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // HKDF-SHA256 + AES-128-GCM
    ech_ext.push(config_id);
    ech_ext.extend_from_slice(&32u16.to_be_bytes());
    ech_ext.extend_from_slice(ech_pub.as_bytes());
    ech_ext.extend_from_slice(&(ech_payload.len() as u16).to_be_bytes());
    ech_ext.extend_from_slice(&ech_payload);
    push_ext(&mut exts, 0xfe0d, &ech_ext);

    // 15. GREASE extension #2 (1 zero byte)
    push_ext(&mut exts, grease[3], &[0x00]);

    // Assemble ClientHello body
    let ciphers: [u16; 7] = [
        grease[0],
        0x1301,
        0x1302,
        0x1303,
        0xc02b,
        0xc02f,
        0xcca9,
    ];
    let mut body = Vec::with_capacity(70 + ciphers.len() * 2 + exts.len());
    body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy_version
    body.extend_from_slice(random);                   // 32B random
    body.push(32);                                    // session_id length = 32 -> starts at msg offset 39!
    body.extend_from_slice(&[0u8; 32]);               // zeroed placeholder for REALITY AAD
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods = null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut msg = Vec::with_capacity(4 + body.len());
    msg.push(0x01); // HandshakeType::client_hello
    let blen = body.len();
    msg.extend_from_slice(&[(blen >> 16) as u8, (blen >> 8) as u8, (blen & 0xff) as u8]);
    msg.extend_from_slice(&body);
    debug_assert_eq!(msg[38], 32);
    msg
}

fn decode_base64_url_32(s: &str) -> io::Result<[u8; 32]> {
    let mut norm = s.trim().replace('-', "+").replace('_', "/");
    while norm.len() % 4 != 0 {
        norm.push('=');
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(norm.as_bytes())
        .or_else(|_| hex::decode(s.trim()))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid REALITY public key: {e}")))?;
    if raw.len() != 32 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "REALITY public key must be 32 bytes"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn parse_server_hello(body: &[u8]) -> io::Result<([u8; 32], Tls13Suite, u16, Vec<u8>)> {
    if body.len() < 38 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "ServerHello too short"));
    }
    let server_random = &body[2..34];
    // Reject HelloRetryRequest magic random
    const HRR_RANDOM: [u8; 32] = [
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
    ];
    if server_random == HRR_RANDOM {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "REALITY received HelloRetryRequest (likely fell back to real site)",
        ));
    }
    let sid_len = body[34] as usize;
    if sid_len != 32 || body.len() < 35 + sid_len + 5 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "ServerHello session_id mismatch"));
    }
    let mut sid = [0u8; 32];
    sid.copy_from_slice(&body[35..67]);
    let suite = Tls13Suite::from_u16(u16::from_be_bytes([body[67], body[68]]))?;
    let ext_total = u16::from_be_bytes([body[70], body[71]]) as usize;
    if 72 + ext_total > body.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "ServerHello extensions truncated"));
    }
    let mut pos = 72;
    let end = 72 + ext_total;
    let mut ks_group = 0u16;
    let mut ks_data = Vec::new();
    while pos + 4 <= end {
        let etype = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let elen = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > end {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "ServerHello ext overflow"));
        }
        if etype == 0x0033 && elen >= 4 {
            ks_group = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let klen = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            if 4 + klen == elen {
                ks_data = body[pos + 4..pos + 4 + klen].to_vec();
            }
        }
        pos += elen;
    }
    if ks_data.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "ServerHello missing key_share"));
    }
    Ok((sid, suite, ks_group, ks_data))
}

/// Minimal ASN.1 DER walker extracting the Ed25519 32B SubjectPublicKey and 64B Certificate signature
/// from a REALITY forged X.509v3 leaf certificate (`OID 1.3.101.112` = `[0x2B, 0x65, 0x70]`).
pub fn extract_ed25519_leaf_pub_and_sig(cert_msg_body: &[u8]) -> io::Result<([u8; 32], Vec<u8>)> {
    if cert_msg_body.len() < 8 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Certificate message too short"));
    }
    let ctx_len = cert_msg_body[0] as usize;
    let list_off = 1 + ctx_len;
    if list_off + 7 > cert_msg_body.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Certificate list header truncated"));
    }
    let cert_len = ((cert_msg_body[list_off + 3] as usize) << 16)
        | ((cert_msg_body[list_off + 4] as usize) << 8)
        | (cert_msg_body[list_off + 5] as usize);
    let der_start = list_off + 6;
    if der_start + cert_len > cert_msg_body.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Leaf DER truncated"));
    }
    let der = &cert_msg_body[der_start..der_start + cert_len];
    let outer = der_read_elem(der, 0)?;
    if outer.0 != 0x30 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "X.509 outer not SEQUENCE"));
    }
    let tbs = der_read_elem(der, outer.1)?;
    let sig_alg = der_read_elem(der, tbs.2)?;
    let sig_bits = der_read_elem(der, sig_alg.2)?;
    if sig_bits.0 != 0x03 || sig_bits.2 <= sig_bits.1 + 1 || der[sig_bits.1] != 0x00 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "X.509 signature BIT STRING invalid"));
    }
    let cert_signature = der[sig_bits.1 + 1..sig_bits.2].to_vec();

    // Find Ed25519 SubjectPublicKeyInfo (`30 2a 30 05 06 03 2b 65 70 03 21 00 <32B pub>`) inside TBSCertificate
    let tbs_bytes = &der[tbs.1..tbs.2];
    const ED25519_SPKI_PREFIX: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    let pos = tbs_bytes
        .windows(ED25519_SPKI_PREFIX.len())
        .position(|w| w == ED25519_SPKI_PREFIX)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "REALITY leaf certificate is not Ed25519 (connection fell back to masquerade target)",
            )
        })?;
    let pk_start = pos + ED25519_SPKI_PREFIX.len();
    if pk_start + 32 > tbs_bytes.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Ed25519 SPKI truncated"));
    }
    let mut pub32 = [0u8; 32];
    pub32.copy_from_slice(&tbs_bytes[pk_start..pk_start + 32]);
    Ok((pub32, cert_signature))
}

fn der_read_elem(buf: &[u8], off: usize) -> io::Result<(u8, usize, usize)> {
    if off + 2 > buf.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "DER EOF"));
    }
    let tag = buf[off];
    let b1 = buf[off + 1];
    let (c_start, len) = if (b1 & 0x80) == 0 {
        (off + 2, b1 as usize)
    } else {
        let n = (b1 & 0x7f) as usize;
        if n == 0 || n > 4 || off + 2 + n > buf.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "DER bad length"));
        }
        let mut l = 0usize;
        for i in 0..n {
            l = (l << 8) | (buf[off + 2 + i] as usize);
        }
        (off + 2 + n, l)
    };
    if c_start + len > buf.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "DER element out of bounds"));
    }
    Ok((tag, c_start, c_start + len))
}

fn verify_tls13_ed25519_cert_verify(
    body: &[u8],
    leaf_pub: &[u8; 32],
    transcript_hash: &[u8],
) -> io::Result<()> {
    if body.len() < 4 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "CertificateVerify < 4B"));
    }
    let scheme = u16::from_be_bytes([body[0], body[1]]);
    let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
    if scheme != 0x0807 || 4 + sig_len != body.len() || sig_len != 64 {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "CertificateVerify not Ed25519"));
    }
    let mut signed = Vec::with_capacity(64 + 34 + transcript_hash.len());
    signed.extend_from_slice(&[0x20u8; 64]);
    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
    signed.extend_from_slice(transcript_hash);

    let vk = EdVerifyingKey::from_bytes(leaf_pub)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid leaf Ed25519 key"))?;
    let sig = EdSignature::from_slice(&body[4..68])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid Ed25519 signature"))?;
    vk.verify(&signed, &sig)
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "REALITY CertificateVerify signature invalid"))
}

async fn read_tls_record(io: &mut BoxedByteStream) -> io::Result<([u8; 5], Vec<u8>)> {
    let mut hdr = [0u8; 5];
    io.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > MAX_TLS_PLAINTEXT + 256 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "TLS record exceeds RFC 8446 §5.2 max"));
    }
    let mut frag = vec![0u8; len];
    io.read_exact(&mut frag).await?;
    Ok((hdr, frag))
}

/// Establishes a genuine wire-level XTLS `REALITY` TLS 1.3 connection over `raw_tcp`.
pub async fn establish_reality_tls13_stream(
    raw_tcp: BoxedByteStream,
    sni: &str,
    reality_pub_b64: &str,
    short_id_hex: &str,
    alpn_list: &[&str],
    enable_pqc: bool,
) -> io::Result<BoxedByteStream> {
    establish_reality_tls13_stream_with_splice(
        raw_tcp,
        sni,
        reality_pub_b64,
        short_id_hex,
        alpn_list,
        enable_pqc,
        None,
    )
    .await
}

/// Establishes a wire-level `REALITY` TLS 1.3 stream with optional `VisionSpliceControl`
/// so `xtls-rprx-vision` `CommandPaddingDirect (cmd = 2)` transitions cleanly to raw TCP splice.
pub async fn establish_reality_tls13_stream_with_splice(
    mut raw_tcp: BoxedByteStream,
    sni: &str,
    reality_pub_b64: &str,
    short_id_hex: &str,
    alpn_list: &[&str],
    enable_pqc: bool,
    vision_splice: Option<std::sync::Arc<crate::vision_reality::VisionSpliceControl>>,
) -> io::Result<BoxedByteStream> {
    let server_pub_bytes = decode_base64_url_32(reality_pub_b64)?;
    let server_pub = X25519Public::from(server_pub_bytes);
    let sid_clean = short_id_hex.trim();
    let short_id = if sid_clean.is_empty() {
        Vec::new()
    } else {
        hex::decode(sid_clean)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid REALITY short-id hex: {e}")))?
    };
    if short_id.len() > 8 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "REALITY short-id > 8 bytes"));
    }

    let ephemeral_x25519 = X25519Secret::random_from_rng(rand::thread_rng());
    let ephemeral_x25519_pub = X25519Public::from(&ephemeral_x25519);
    let mut client_random = [0u8; 32];
    rand::thread_rng().fill(&mut client_random);

    // Derive 32-byte REALITY authKey = HKDF-SHA256(salt=random[0..20], ikm=ECDH, info="REALITY")
    let reality_ecdh = ephemeral_x25519.diffie_hellman(&server_pub);
    let hk = Hkdf::<Sha256>::new(Some(&client_random[0..20]), reality_ecdh.as_bytes());
    let mut auth_key = [0u8; 32];
    hk.expand(b"REALITY", &mut auth_key)
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "REALITY HKDF failed"))?;

    // Optional FIPS-203 ML-KEM-768 + X25519 hybrid key share (`0x11EC`, 1184B + 32B = 1216B)
    let mut mlkem_dk: Option<ml_kem_768::DecapsKey> = None;
    let mut hybrid_share_buf = Vec::new();
    if enable_pqc {
        if let Ok((ek, dk)) = ml_kem_768::KG::try_keygen() {
            let ek_bytes = ek.into_bytes();
            hybrid_share_buf.reserve(ek_bytes.len() + 32);
            hybrid_share_buf.extend_from_slice(&ek_bytes);
            hybrid_share_buf.extend_from_slice(ephemeral_x25519_pub.as_bytes());
            mlkem_dk = Some(dk);
        }
    }

    let alpns: Vec<&str> = if alpn_list.is_empty() {
        vec!["h2", "http/1.1"]
    } else {
        alpn_list.to_vec()
    };
    let mut hello_msg = build_chrome_tls13_client_hello(
        sni,
        &client_random,
        ephemeral_x25519_pub.as_bytes(),
        if hybrid_share_buf.is_empty() { None } else { Some(&hybrid_share_buf) },
        &alpns,
    );

    // Seal 16-byte clear_session with AES-256-GCM(authKey, nonce=random[20..32], aad=hello_msg_with_zero_sid)
    let mut clear_session = [0u8; 16];
    clear_session[0..4].copy_from_slice(&[25, 3, 6, 0]); // Xray v25.3.6 client version marker
    let now_sec = (SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() & 0xffff_ffff) as u32;
    clear_session[4..8].copy_from_slice(&now_sec.to_be_bytes());
    clear_session[8..8 + short_id.len()].copy_from_slice(&short_id);

    let mut sealed_sid = clear_session.to_vec();
    Aes256Gcm::new_from_slice(&auth_key)
        .unwrap()
        .encrypt_in_place(AesNonce::from_slice(&client_random[20..32]), &hello_msg, &mut sealed_sid)
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "REALITY SessionId seal failed"))?;
    let mut expected_sid = [0u8; 32];
    expected_sid.copy_from_slice(&sealed_sid);
    hello_msg[SESSION_ID_OFFSET..SESSION_ID_OFFSET + 32].copy_from_slice(&expected_sid);

    // Send initial plaintext ClientHello record (`16 03 01 <u16 len>`)
    let mut first_record = Vec::with_capacity(5 + hello_msg.len());
    first_record.extend_from_slice(&[0x16, 0x03, 0x01]);
    first_record.extend_from_slice(&(hello_msg.len() as u16).to_be_bytes());
    first_record.extend_from_slice(&hello_msg);
    raw_tcp.write_all(&first_record).await?;
    raw_tcp.flush().await?;

    // Read ServerHello plaintext record
    let (sh_rec_hdr, sh_frag) = loop {
        let (h, f) = read_tls_record(&mut raw_tcp).await?;
        if h[0] == 20 {
            continue; // ignore dummy CCS
        }
        break (h, f);
    };
    if sh_rec_hdr[0] != 22 || sh_frag.len() < 4 || sh_frag[0] != 2 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "REALITY expected plaintext ServerHello"));
    }
    let sh_body_len = ((sh_frag[1] as usize) << 16) | ((sh_frag[2] as usize) << 8) | (sh_frag[3] as usize);
    if 4 + sh_body_len > sh_frag.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "ServerHello message fragmented across first record"));
    }
    let sh_raw = &sh_frag[..4 + sh_body_len];
    let (echo_sid, suite, ks_group, ks_data) = parse_server_hello(&sh_frag[4..4 + sh_body_len])?;
    if echo_sid.ct_eq(&expected_sid).unwrap_u8() != 1 {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "REALITY ServerHello session_id echo mismatch"));
    }

    // Derive TLS 1.3 shared secret (either X25519 or hybrid X25519MLKEM768)
    let mut tls_shared_secret = match ks_group {
        NAMED_GROUP_X25519 => {
            if ks_data.len() != 32 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "X25519 server share != 32B"));
            }
            let mut spk = [0u8; 32];
            spk.copy_from_slice(&ks_data);
            ephemeral_x25519.diffie_hellman(&X25519Public::from(spk)).as_bytes().to_vec()
        }
        NAMED_GROUP_X25519_MLKEM768 => {
            let dk = mlkem_dk.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unsolicited ML-KEM-768 share"))?;
            if ks_data.len() != 1088 + 32 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "X25519MLKEM768 server share != 1120B"));
            }
            let mut ct_arr = [0u8; 1088];
            ct_arr.copy_from_slice(&ks_data[..1088]);
            let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ML-KEM-768 ciphertext"))?;
            let mlkem_ss = dk
                .try_decaps(&ct)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "ML-KEM-768 decaps failed"))?;
            let mut spk = [0u8; 32];
            spk.copy_from_slice(&ks_data[1088..1120]);
            let x_ss = ephemeral_x25519.diffie_hellman(&X25519Public::from(spk));
            let mut combined = Vec::with_capacity(64);
            combined.extend_from_slice(&mlkem_ss.into_bytes());
            combined.extend_from_slice(x_ss.as_bytes());
            combined
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported ServerHello group 0x{other:04x}"),
            ));
        }
    };

    let mut transcript = Tls13Transcript::new(suite);
    transcript.update(&hello_msg);
    transcript.update(sh_raw);
    let hello_hash = transcript.current_hash();

    let schedule = Tls13KeySchedule::new(suite, &tls_shared_secret);
    tls_shared_secret.zeroize();
    let mut srv_hs_prot = Tls13RecordProtector::new(suite, schedule.server_handshake_secret(&hello_hash));

    let mut hs_buf = Vec::new();
    let mut leaf_ed_pub: Option<[u8; 32]> = None;
    // SECURITY (P0-5): Server Finished alone only proves the peer completed the
    // (EC)DH exchange — any MITM can do that. Authentication comes from the
    // HMAC-bound leaf certificate *plus* a valid CertificateVerify over the
    // transcript. `cert_verified` is set only after both succeeded, and
    // Finished is rejected unless it is true.
    let mut cert_verified = false;
    let mut server_finished_ok = false;

    while !server_finished_ok {
        let (rhdr, rfrag) = read_tls_record(&mut raw_tcp).await?;
        if rhdr[0] == 20 {
            continue; // ignore middlebox CCS
        }
        if rhdr[0] != 23 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "expected encrypted TLS 1.3 handshake record"));
        }
        let (inner_ct, plain) = srv_hs_prot.unprotect(&rhdr, &rfrag)?;
        if inner_ct == 21 {
            return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "REALITY peer sent TLS alert"));
        }
        if inner_ct != 22 {
            continue;
        }
        hs_buf.extend_from_slice(&plain);

        while hs_buf.len() >= 4 {
            let mtype = hs_buf[0];
            let mlen = ((hs_buf[1] as usize) << 16) | ((hs_buf[2] as usize) << 8) | (hs_buf[3] as usize);
            if mlen > MAX_HANDSHAKE_LEN {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "handshake message too large"));
            }
            if hs_buf.len() < 4 + mlen {
                break;
            }
            let msg_raw: Vec<u8> = hs_buf.drain(..4 + mlen).collect();
            let msg_body = &msg_raw[4..];

            match mtype {
                8 => {
                    // EncryptedExtensions
                    transcript.update(&msg_raw);
                }
                11 => {
                    // Certificate
                    if leaf_ed_pub.is_some() {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "REALITY duplicate Certificate message"));
                    }
                    let (pk32, cert_sig) = extract_ed25519_leaf_pub_and_sig(msg_body)?;
                    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&auth_key).unwrap();
                    mac.update(&pk32);
                    let expected_hmac = mac.finalize().into_bytes();
                    if cert_sig.len() != 64 || expected_hmac[..].ct_eq(&cert_sig).unwrap_u8() != 1 {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "REALITY leaf certificate HMAC-SHA512 mismatch",
                        ));
                    }
                    leaf_ed_pub = Some(pk32);
                    transcript.update(&msg_raw);
                }
                25 => {
                    // RFC 8879 CompressedCertificate
                    if leaf_ed_pub.is_some() {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "REALITY duplicate Certificate message"));
                    }
                    let (_alg, decomp_cert_body) = decompress_rfc8879_certificate(msg_body)?;
                    let (pk32, cert_sig) = extract_ed25519_leaf_pub_and_sig(&decomp_cert_body)?;
                    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&auth_key).unwrap();
                    mac.update(&pk32);
                    let expected_hmac = mac.finalize().into_bytes();
                    if cert_sig.len() != 64 || expected_hmac[..].ct_eq(&cert_sig).unwrap_u8() != 1 {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "REALITY compressed leaf certificate HMAC-SHA512 mismatch",
                        ));
                    }
                    leaf_ed_pub = Some(pk32);
                    // Per RFC 8879 §4, transcript hashes the wire CompressedCertificate message!
                    transcript.update(&msg_raw);
                }
                15 => {
                    // CertificateVerify
                    if cert_verified {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "REALITY duplicate CertificateVerify"));
                    }
                    let pk = leaf_ed_pub.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "CertVerify before Cert"))?;
                    let cur_hash = transcript.current_hash();
                    verify_tls13_ed25519_cert_verify(msg_body, &pk, &cur_hash)?;
                    transcript.update(&msg_raw);
                    // Leaf HMAC was validated in the Certificate arm (leaf_ed_pub is
                    // only set after that check) and the signature just verified.
                    cert_verified = true;
                }
                20 => {
                    // Server Finished
                    if !cert_verified {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "REALITY Server Finished received before a verified Certificate/CertificateVerify",
                        ));
                    }
                    let mut srv_hs_sec = schedule.server_handshake_secret(&hello_hash);
                    let expected_fin = schedule.finished_verify_data(&srv_hs_sec, &transcript.current_hash());
                    srv_hs_sec.zeroize();
                    if msg_body.len() != expected_fin.len() || msg_body.ct_eq(&expected_fin).unwrap_u8() != 1 {
                        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "REALITY Server Finished invalid"));
                    }
                    transcript.update(&msg_raw);
                    server_finished_ok = true;
                    break;
                }
                _ => {
                    transcript.update(&msg_raw);
                }
            }
        }
    }

    auth_key.zeroize();

    // Build & send Client Second Flight: Dummy CCS + Encrypted Client Finished
    let sf_hash = transcript.current_hash();
    let cli_hs_sec = schedule.client_handshake_secret(&hello_hash);
    let cli_verify = schedule.finished_verify_data(&cli_hs_sec, &sf_hash);
    let mut cli_fin_msg = Vec::with_capacity(4 + cli_verify.len());
    cli_fin_msg.extend_from_slice(&[20, 0, 0, cli_verify.len() as u8]);
    cli_fin_msg.extend_from_slice(&cli_verify);

    let mut cli_hs_prot = Tls13RecordProtector::new(suite, cli_hs_sec);
    let enc_cli_fin = cli_hs_prot.protect(22, &cli_fin_msg)?;
    let mut second_flight = Vec::with_capacity(DUMMY_CCS_RECORD.len() + enc_cli_fin.len());
    second_flight.extend_from_slice(&DUMMY_CCS_RECORD);
    second_flight.extend_from_slice(&enc_cli_fin);
    raw_tcp.write_all(&second_flight).await?;
    raw_tcp.flush().await?;

    let tx_app = Tls13RecordProtector::new(suite, schedule.client_app_secret(&sf_hash));
    let rx_app = Tls13RecordProtector::new(suite, schedule.server_app_secret(&sf_hash));

    Ok(Box::new(RealityTls13Stream {
        inner: raw_tcp,
        tx_prot: tx_app,
        rx_prot: rx_app,
        vision_splice,
        rx_wire: Vec::with_capacity(32768),
        rx_wire_pos: 0,
        rx_plain: Vec::new(),
        rx_pos: 0,
        tx_wire: Vec::new(),
        tx_pos: 0,
        eof: false,
    }))
}

pub struct RealityTls13Stream {
    inner: BoxedByteStream,
    tx_prot: Tls13RecordProtector,
    rx_prot: Tls13RecordProtector,
    vision_splice: Option<std::sync::Arc<crate::vision_reality::VisionSpliceControl>>,
    rx_wire: Vec<u8>,
    rx_wire_pos: usize,
    rx_plain: Vec<u8>,
    rx_pos: usize,
    tx_wire: Vec<u8>,
    tx_pos: usize,
    eof: bool,
}

impl RealityTls13Stream {
    fn try_decrypt_records(&mut self) -> io::Result<()> {
        while self.rx_wire.len().saturating_sub(self.rx_wire_pos) >= 5 {
            if self.vision_splice.is_some() && !self.rx_plain.is_empty() {
                // Decrypt one outer TLS 1.3 record at a time until Vision decides whether `cmd == 2`
                // switched subsequent TCP bytes to raw inner TLS 1.3 splice!
                break;
            }
            let base = self.rx_wire_pos;
            let rtype = self.rx_wire[base];
            let rlen = u16::from_be_bytes([self.rx_wire[base + 3], self.rx_wire[base + 4]]) as usize;
            if rlen > MAX_TLS_PLAINTEXT + 256 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 app record overflow"));
            }
            if self.rx_wire.len() - base < 5 + rlen {
                break;
            }
            let mut hdr = [0u8; 5];
            hdr.copy_from_slice(&self.rx_wire[base..base + 5]);
            let frag_start = base + 5;
            let frag_end = frag_start + rlen;
            self.rx_wire_pos = frag_end;
            if rtype == 20 {
                continue;
            }
            if rtype != 23 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected plaintext record in TLS 1.3 app phase"));
            }
            let (inner_ct, plain) = self.rx_prot.unprotect(&hdr, &self.rx_wire[frag_start..frag_end])?;
            match inner_ct {
                23 => {
                    // Note: zero-length application_data records are valid REALITY padding; do NOT treat as EOF!
                    if !plain.is_empty() {
                        self.rx_plain.extend_from_slice(&plain);
                    }
                }
                21 => {
                    if plain.len() >= 2 && plain[1] == 0 {
                        self.eof = true;
                        break;
                    }
                    return Err(io::Error::new(io::ErrorKind::ConnectionReset, "TLS 1.3 fatal alert"));
                }
                22 => {
                    // Post-handshake messages: NewSessionTicket (4) or KeyUpdate (24)
                    if plain.len() >= 5 && plain[0] == 24 {
                        let req_update = plain[4];
                        self.rx_prot.update_keys();
                        if req_update == 1 {
                            let ku_resp = self.tx_prot.protect(22, &[24, 0, 0, 1, 0])?;
                            self.tx_wire.extend_from_slice(&ku_resp);
                            self.tx_prot.update_keys();
                        }
                    }
                }
                _ => {}
            }
        }
        if self.rx_wire_pos > 0 {
            if self.rx_wire_pos >= self.rx_wire.len() {
                self.rx_wire.clear();
                self.rx_wire_pos = 0;
            } else if self.rx_wire_pos >= 32768 {
                let p = self.rx_wire_pos;
                self.rx_wire.drain(..p);
                self.rx_wire_pos = 0;
            }
        }
        Ok(())
    }
}

impl AsyncRead for RealityTls13Stream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            while self.tx_pos < self.tx_wire.len() {
                let Self {
                    inner,
                    tx_wire,
                    tx_pos,
                    ..
                } = &mut *self;
                match Pin::new(inner).poll_write(cx, &tx_wire[*tx_pos..]) {
                    Poll::Ready(Ok(0)) => break,
                    Poll::Ready(Ok(w)) => *tx_pos += w,
                    Poll::Ready(Err(_)) | Poll::Pending => break,
                }
            }
            if self.tx_pos >= self.tx_wire.len() && !self.tx_wire.is_empty() {
                self.tx_wire.clear();
                self.tx_pos = 0;
                let _ = Pin::new(&mut self.inner).poll_flush(cx);
            }
            if self.rx_pos < self.rx_plain.len() {
                let avail = &self.rx_plain[self.rx_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                self.rx_pos += n;
                if self.rx_pos >= self.rx_plain.len() {
                    self.rx_plain.clear();
                    self.rx_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self
                .vision_splice
                .as_ref()
                .map(|c| c.is_rx_spliced())
                .unwrap_or(false)
            {
                if self.rx_wire_pos < self.rx_wire.len() {
                    let avail = &self.rx_wire[self.rx_wire_pos..];
                    let n = avail.len().min(buf.remaining());
                    buf.put_slice(&avail[..n]);
                    self.rx_wire_pos += n;
                    if self.rx_wire_pos >= self.rx_wire.len() {
                        self.rx_wire.clear();
                        self.rx_wire_pos = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut self.inner).poll_read(cx, buf);
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            self.try_decrypt_records()?;
            if !self.rx_plain.is_empty() || self.eof {
                continue;
            }
            let mut tmp = [0u8; 16384];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    self.rx_wire.extend_from_slice(filled);
                }
                other => return other,
            }
        }
    }
}

impl AsyncWrite for RealityTls13Stream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        while self.tx_pos < self.tx_wire.len() {
            let Self {
                inner,
                tx_wire,
                tx_pos,
                ..
            } = &mut *self;
            match Pin::new(inner).poll_write(cx, &tx_wire[*tx_pos..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, "REALITY EOF"))),
                Poll::Ready(Ok(n)) => *tx_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_wire.clear();
        self.tx_pos = 0;

        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self
            .vision_splice
            .as_ref()
            .map(|c| c.is_tx_spliced())
            .unwrap_or(false)
        {
            return Pin::new(&mut self.inner).poll_write(cx, src);
        }
        let n = src.len().min(MAX_TLS_PLAINTEXT);
        let rec = self.tx_prot.protect(23, &src[..n])?;
        self.tx_wire = rec;
        self.tx_pos = 0;

        while self.tx_pos < self.tx_wire.len() {
            let Self {
                inner,
                tx_wire,
                tx_pos,
                ..
            } = &mut *self;
            match Pin::new(inner).poll_write(cx, &tx_wire[*tx_pos..]) {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(w)) => *tx_pos += w,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => break,
            }
        }
        if self.tx_pos >= self.tx_wire.len() {
            self.tx_wire.clear();
            self.tx_pos = 0;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tx_pos < self.tx_wire.len() {
            let Self {
                inner,
                tx_wire,
                tx_pos,
                ..
            } = &mut *self;
            match Pin::new(inner).poll_write(cx, &tx_wire[*tx_pos..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, "REALITY flush EOF"))),
                Poll::Ready(Ok(w)) => *tx_pos += w,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_wire.clear();
        self.tx_pos = 0;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey as EdSigningKey};
    use fips203::traits::Encaps;

    fn build_forged_reality_ed25519_der(ed_pub: &[u8; 32], hmac_sig64: &[u8; 64]) -> Vec<u8> {
        // Minimal valid DER X.509v3 structure: SEQUENCE { tbsCertificate SEQUENCE { SPKI }, sigAlg, BIT STRING(sig) }
        let mut spki = vec![0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
        spki.extend_from_slice(ed_pub);
        let mut tbs = vec![0x30, spki.len() as u8];
        tbs.extend_from_slice(&spki);
        let sig_alg = [0x30u8, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
        let mut sig_bits = vec![0x03u8, 65, 0x00];
        sig_bits.extend_from_slice(hmac_sig64);

        let inner_len = tbs.len() + sig_alg.len() + sig_bits.len();
        let mut der = vec![0x30, 0x81, inner_len as u8];
        der.extend_from_slice(&tbs);
        der.extend_from_slice(&sig_alg);
        der.extend_from_slice(&sig_bits);
        der
    }

    #[tokio::test]
    async fn test_full_reality_tls13_handshake_with_mlkem768_and_rfc8879_brotli() {
        let srv_static_secret = X25519Secret::from([0x55u8; 32]);
        let srv_static_pub = X25519Public::from(&srv_static_secret);
        let srv_pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(srv_static_pub.as_bytes());

        let (c_io, mut s_io) = tokio::io::duplex(65536);

        let srv_task = tokio::spawn(async move {
            // 1. Read ClientHello record (`16 03 01 <len>`)
            let mut rhdr = [0u8; 5];
            s_io.read_exact(&mut rhdr).await.unwrap();
            assert_eq!(&rhdr[0..3], &[0x16, 0x03, 0x01]);
            let rlen = u16::from_be_bytes([rhdr[3], rhdr[4]]) as usize;
            let mut ch_msg = vec![0u8; rlen];
            s_io.read_exact(&mut ch_msg).await.unwrap();

            let client_random: [u8; 32] = ch_msg[6..38].try_into().unwrap();
            let rx_sid: [u8; 32] = ch_msg[39..71].try_into().unwrap();

            // Parse extensions to extract client's `0x11EC` (`1184B` ML-KEM-768 + `32B` X25519) key_share
            let cs_len = u16::from_be_bytes([ch_msg[71], ch_msg[72]]) as usize;
            let comp_off = 73 + cs_len;
            let ext_off = comp_off + 2;
            let ext_total = u16::from_be_bytes([ch_msg[ext_off], ch_msg[ext_off + 1]]) as usize;
            let mut p = ext_off + 2;
            let mut client_hyb_share = Vec::new();
            while p + 4 <= ext_off + 2 + ext_total {
                let et = u16::from_be_bytes([ch_msg[p], ch_msg[p + 1]]);
                let el = u16::from_be_bytes([ch_msg[p + 2], ch_msg[p + 3]]) as usize;
                p += 4;
                if et == 0x0033 {
                    let mut sp = p + 2;
                    while sp + 4 <= p + el {
                        let g = u16::from_be_bytes([ch_msg[sp], ch_msg[sp + 1]]);
                        let kl = u16::from_be_bytes([ch_msg[sp + 2], ch_msg[sp + 3]]) as usize;
                        sp += 4;
                        if g == NAMED_GROUP_X25519_MLKEM768 {
                            client_hyb_share = ch_msg[sp..sp + kl].to_vec();
                        }
                        sp += kl;
                    }
                }
                p += el;
            }
            assert_eq!(client_hyb_share.len(), 1184 + 32);
            let cli_x_pub: [u8; 32] = client_hyb_share[1184..1216].try_into().unwrap();

            // Authenticate REALITY SessionId!
            let ecdh = srv_static_secret.diffie_hellman(&X25519Public::from(cli_x_pub));
            let hk = Hkdf::<Sha256>::new(Some(&client_random[0..20]), ecdh.as_bytes());
            let mut auth_key = [0u8; 32];
            hk.expand(b"REALITY", &mut auth_key).unwrap();

            let mut aad_hello = ch_msg.clone();
            aad_hello[39..71].fill(0);
            let mut sid_open = rx_sid.to_vec();
            Aes256Gcm::new_from_slice(&auth_key)
                .unwrap()
                .decrypt_in_place(AesNonce::from_slice(&client_random[20..32]), &aad_hello, &mut sid_open)
                .expect("REALITY server authenticated ClientHello SessionId!");
            assert_eq!(&sid_open[8..12], &[0x01, 0x02, 0x03, 0x04]);

            // Encapsulate ML-KEM-768 + X25519 (`0x11EC`)
            let ek = ml_kem_768::EncapsKey::try_from_bytes(client_hyb_share[..1184].try_into().unwrap()).unwrap();
            let (mlkem_ss, mlkem_ct) = ek.try_encaps().unwrap();
            let srv_eph = X25519Secret::random_from_rng(rand::thread_rng());
            let srv_eph_pub = X25519Public::from(&srv_eph);
            let x_ss = srv_eph.diffie_hellman(&X25519Public::from(cli_x_pub));
            let mut combined_ss = Vec::with_capacity(64);
            combined_ss.extend_from_slice(&mlkem_ss.into_bytes());
            combined_ss.extend_from_slice(x_ss.as_bytes());

            // Build ServerHello with `0x11EC` 1120B share
            let mut srv_ks_ext = Vec::new();
            // supported_versions = 0x0304
            push_ext(&mut srv_ks_ext, 0x002b, &[0x03, 0x04]);
            let mut ks_body = Vec::with_capacity(4 + 1120);
            ks_body.extend_from_slice(&NAMED_GROUP_X25519_MLKEM768.to_be_bytes());
            ks_body.extend_from_slice(&1120u16.to_be_bytes());
            ks_body.extend_from_slice(&mlkem_ct.into_bytes());
            ks_body.extend_from_slice(srv_eph_pub.as_bytes());
            push_ext(&mut srv_ks_ext, 0x0033, &ks_body);

            let mut sh_body = Vec::new();
            sh_body.extend_from_slice(&0x0303u16.to_be_bytes());
            sh_body.extend_from_slice(&[0x77u8; 32]);
            sh_body.push(32);
            sh_body.extend_from_slice(&rx_sid);
            sh_body.extend_from_slice(&0x1301u16.to_be_bytes());
            sh_body.push(0x00);
            sh_body.extend_from_slice(&(srv_ks_ext.len() as u16).to_be_bytes());
            sh_body.extend_from_slice(&srv_ks_ext);

            let mut sh_msg = vec![2u8, 0, (sh_body.len() >> 8) as u8, (sh_body.len() & 0xff) as u8];
            sh_msg.extend_from_slice(&sh_body);

            let mut sh_rec = vec![0x16, 0x03, 0x03];
            sh_rec.extend_from_slice(&(sh_msg.len() as u16).to_be_bytes());
            sh_rec.extend_from_slice(&sh_msg);
            sh_rec.extend_from_slice(&DUMMY_CCS_RECORD);
            s_io.write_all(&sh_rec).await.unwrap();

            let suite = Tls13Suite::Aes128GcmSha256;
            let mut tr = Tls13Transcript::new(suite);
            tr.update(&ch_msg);
            tr.update(&sh_msg);
            let hello_hash = tr.current_hash();
            let sched = Tls13KeySchedule::new(suite, &combined_ss);
            let mut srv_hs_prot = Tls13RecordProtector::new(suite, sched.server_handshake_secret(&hello_hash));

            // EncryptedExtensions
            let ee_msg = [8u8, 0, 0, 2, 0, 0];
            tr.update(&ee_msg);

            // Forged Ed25519 Certificate compressed with RFC 8879 Brotli (`HandshakeType = 25`)!
            let ed_sk = EdSigningKey::from_bytes(&[0x33u8; 32]);
            let ed_pk_bytes = ed_sk.verifying_key().to_bytes();
            let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&auth_key).unwrap();
            mac.update(&ed_pk_bytes);
            let hmac_sig: [u8; 64] = mac.finalize().into_bytes().into();
            let der = build_forged_reality_ed25519_der(&ed_pk_bytes, &hmac_sig);
            let mut cert_body = vec![0u8]; // empty context
            let list_len = der.len() + 5;
            cert_body.extend_from_slice(&[0, (list_len >> 8) as u8, (list_len & 0xff) as u8]);
            cert_body.extend_from_slice(&[0, (der.len() >> 8) as u8, (der.len() & 0xff) as u8]);
            cert_body.extend_from_slice(&der);
            cert_body.extend_from_slice(&[0, 0]); // empty cert extensions

            let comp_body = encode_rfc8879_brotli_certificate(&cert_body).unwrap();
            let mut comp_cert_msg = vec![25u8, 0, (comp_body.len() >> 8) as u8, (comp_body.len() & 0xff) as u8];
            comp_cert_msg.extend_from_slice(&comp_body);
            tr.update(&comp_cert_msg);

            // CertificateVerify
            let cv_hash = tr.current_hash();
            let mut to_sign = vec![0x20u8; 64];
            to_sign.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
            to_sign.extend_from_slice(&cv_hash);
            let sig = ed_sk.sign(&to_sign).to_bytes();
            let mut cv_msg = vec![15u8, 0, 0, 68, 0x08, 0x07, 0x00, 64];
            cv_msg.extend_from_slice(&sig);
            tr.update(&cv_msg);

            // Server Finished
            let sfin_data = sched.finished_verify_data(&sched.server_handshake_secret(&hello_hash), &tr.current_hash());
            let mut sfin_msg = vec![20u8, 0, 0, sfin_data.len() as u8];
            sfin_msg.extend_from_slice(&sfin_data);
            tr.update(&sfin_msg);
            let sf_hash = tr.current_hash();

            let mut flight = Vec::new();
            flight.extend_from_slice(&ee_msg);
            flight.extend_from_slice(&comp_cert_msg);
            flight.extend_from_slice(&cv_msg);
            flight.extend_from_slice(&sfin_msg);
            let enc_flight = srv_hs_prot.protect(22, &flight).unwrap();
            s_io.write_all(&enc_flight).await.unwrap();

            // Read Client CCS + Client Finished
            let mut ccs = [0u8; 6];
            s_io.read_exact(&mut ccs).await.unwrap();
            assert_eq!(ccs, DUMMY_CCS_RECORD);
            let mut cf_hdr = [0u8; 5];
            s_io.read_exact(&mut cf_hdr).await.unwrap();
            let cf_len = u16::from_be_bytes([cf_hdr[3], cf_hdr[4]]) as usize;
            let mut cf_frag = vec![0u8; cf_len];
            s_io.read_exact(&mut cf_frag).await.unwrap();
            let mut cli_hs_prot = Tls13RecordProtector::new(suite, sched.client_handshake_secret(&hello_hash));
            let (ct, cf_plain) = cli_hs_prot.unprotect(&cf_hdr, &cf_frag).unwrap();
            assert_eq!(ct, 22);
            let expected_cf = sched.finished_verify_data(&sched.client_handshake_secret(&hello_hash), &sf_hash);
            assert_eq!(&cf_plain[4..], &expected_cf[..]);

            // Exchange encrypted application data (including a 0-length REALITY padding record!)
            let mut srv_app_rx = Tls13RecordProtector::new(suite, sched.client_app_secret(&sf_hash));
            let mut srv_app_tx = Tls13RecordProtector::new(suite, sched.server_app_secret(&sf_hash));

            let mut app_hdr = [0u8; 5];
            s_io.read_exact(&mut app_hdr).await.unwrap();
            let app_len = u16::from_be_bytes([app_hdr[3], app_hdr[4]]) as usize;
            let mut app_frag = vec![0u8; app_len];
            s_io.read_exact(&mut app_frag).await.unwrap();
            let (_, req_data) = srv_app_rx.unprotect(&app_hdr, &app_frag).unwrap();
            assert_eq!(req_data, b"REALITY_MLKEM768_PING");

            let empty_pad = srv_app_tx.protect(23, b"").unwrap();
            let pong_rec = srv_app_tx.protect(23, b"REALITY_MLKEM768_PONG").unwrap();
            s_io.write_all(&empty_pad).await.unwrap();
            s_io.write_all(&pong_rec).await.unwrap();
        });

        let mut client_stream = establish_reality_tls13_stream(
            Box::new(c_io),
            "www.microsoft.com",
            &srv_pub_b64,
            "01020304",
            &["h2"],
            true,
        )
        .await
        .unwrap();

        client_stream.write_all(b"REALITY_MLKEM768_PING").await.unwrap();
        client_stream.flush().await.unwrap();
        let mut resp = [0u8; 21];
        client_stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"REALITY_MLKEM768_PONG");
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_reality_tls13_rejects_mitm_finished_without_certificate_verify() {
        let srv_static_secret = X25519Secret::from([0x77u8; 32]);
        let srv_static_pub = X25519Public::from(&srv_static_secret);
        let srv_pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(srv_static_pub.as_bytes());

        let (c_io, mut s_io) = tokio::io::duplex(65536);

        // MITM does NOT know `srv_static_secret`: echoes `session_id`, performs fresh X25519 ECDH,
        // and sends EncryptedExtensions + valid Finished skipping Certificate & CertificateVerify.
        let mitm_task = tokio::spawn(async move {
            let mut rhdr = [0u8; 5];
            s_io.read_exact(&mut rhdr).await.unwrap();
            let rlen = u16::from_be_bytes([rhdr[3], rhdr[4]]) as usize;
            let mut ch_msg = vec![0u8; rlen];
            s_io.read_exact(&mut ch_msg).await.unwrap();

            let rx_sid: [u8; 32] = ch_msg[39..71].try_into().unwrap();
            let cs_len = u16::from_be_bytes([ch_msg[71], ch_msg[72]]) as usize;
            let ext_off = 73 + cs_len + 2;
            let ext_total = u16::from_be_bytes([ch_msg[ext_off], ch_msg[ext_off + 1]]) as usize;
            let mut p = ext_off + 2;
            let mut cli_x_pub = [0u8; 32];
            while p + 4 <= ext_off + 2 + ext_total {
                let et = u16::from_be_bytes([ch_msg[p], ch_msg[p + 1]]);
                let el = u16::from_be_bytes([ch_msg[p + 2], ch_msg[p + 3]]) as usize;
                p += 4;
                if et == 0x0033 {
                    let mut sp = p + 2;
                    while sp + 4 <= p + el {
                        let g = u16::from_be_bytes([ch_msg[sp], ch_msg[sp + 1]]);
                        let kl = u16::from_be_bytes([ch_msg[sp + 2], ch_msg[sp + 3]]) as usize;
                        sp += 4;
                        if g == NAMED_GROUP_X25519 && kl == 32 {
                            cli_x_pub.copy_from_slice(&ch_msg[sp..sp + 32]);
                        }
                        sp += kl;
                    }
                }
                p += el;
            }

            let mitm_eph = X25519Secret::from([0x99u8; 32]);
            let mitm_eph_pub = X25519Public::from(&mitm_eph);
            let x_ss = mitm_eph.diffie_hellman(&X25519Public::from(cli_x_pub));

            let mut srv_ks_ext = Vec::new();
            push_ext(&mut srv_ks_ext, 0x002b, &[0x03, 0x04]);
            let mut ks_body = Vec::with_capacity(36);
            ks_body.extend_from_slice(&NAMED_GROUP_X25519.to_be_bytes());
            ks_body.extend_from_slice(&32u16.to_be_bytes());
            ks_body.extend_from_slice(mitm_eph_pub.as_bytes());
            push_ext(&mut srv_ks_ext, 0x0033, &ks_body);

            let mut sh_body = Vec::new();
            sh_body.extend_from_slice(&0x0303u16.to_be_bytes());
            sh_body.extend_from_slice(&[0x44u8; 32]);
            sh_body.push(32);
            sh_body.extend_from_slice(&rx_sid);
            sh_body.extend_from_slice(&0x1301u16.to_be_bytes());
            sh_body.push(0x00);
            sh_body.extend_from_slice(&(srv_ks_ext.len() as u16).to_be_bytes());
            sh_body.extend_from_slice(&srv_ks_ext);

            let mut sh_msg = vec![2u8, 0, (sh_body.len() >> 8) as u8, (sh_body.len() & 0xff) as u8];
            sh_msg.extend_from_slice(&sh_body);

            let mut sh_rec = vec![0x16, 0x03, 0x03];
            sh_rec.extend_from_slice(&(sh_msg.len() as u16).to_be_bytes());
            sh_rec.extend_from_slice(&sh_msg);
            s_io.write_all(&sh_rec).await.unwrap();

            let suite = Tls13Suite::Aes128GcmSha256;
            let mut tr = Tls13Transcript::new(suite);
            tr.update(&ch_msg);
            tr.update(&sh_msg);
            let hello_hash = tr.current_hash();
            let sched = Tls13KeySchedule::new(suite, x_ss.as_bytes());
            let mut srv_hs_prot = Tls13RecordProtector::new(suite, sched.server_handshake_secret(&hello_hash));

            let ee_msg = [8u8, 0, 0, 2, 0, 0];
            tr.update(&ee_msg);
            let sfin_data = sched.finished_verify_data(&sched.server_handshake_secret(&hello_hash), &tr.current_hash());
            let mut sfin_msg = vec![20u8, 0, 0, sfin_data.len() as u8];
            sfin_msg.extend_from_slice(&sfin_data);

            let mut flight = Vec::new();
            flight.extend_from_slice(&ee_msg);
            flight.extend_from_slice(&sfin_msg);
            let enc_flight = srv_hs_prot.protect(22, &flight).unwrap();
            let _ = s_io.write_all(&enc_flight).await;
        });

        let err = establish_reality_tls13_stream(
            Box::new(c_io),
            "www.microsoft.com",
            &srv_pub_b64,
            "01020304",
            &["h2"],
            false,
        )
        .await
        .err()
        .expect("MITM Finished without Certificate+CertificateVerify MUST be rejected");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        mitm_task.await.unwrap();
    }
}
