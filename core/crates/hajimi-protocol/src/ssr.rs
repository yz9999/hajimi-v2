//! Pure-Rust Shadowsocks Legacy Stream Ciphers & ShadowsocksR (SSR) Outbound Protocol.
//! Supports:
//! - OpenSSL `EVP_BytesToKey` MD5 key schedule
//! - Full Historical Stream Ciphers (TCP & UDP): `aes-128-cfb`, `aes-192-cfb`, `aes-256-cfb`,
//!   `aes-128-ctr`, `aes-192-ctr`, `aes-256-ctr`, `chacha20-ietf`, and `rc4-md5`
//! - SSR Protocols: `origin`, `auth_sha1_v4`, `auth_aes128_md5`, `auth_aes128_sha1`
//! - SSR Obfs: `plain`, `http_simple`, `http_post`, `tls1.2_ticket_auth`

use crate::carriers::BoxedByteStream;
use crate::connector::ProxyTargetAddr;
use aes::cipher::{BlockEncrypt, KeyInit, KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use rand::Rng;
use sha1::Sha1;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zeroize::Zeroize;

type Aes128Ctr = ctr::Ctr128BE<aes::Aes128>;
type Aes192Ctr = ctr::Ctr128BE<aes::Aes192>;
type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;

enum AesBlockCipher {
    Aes128(aes::Aes128),
    Aes192(aes::Aes192),
    Aes256(aes::Aes256),
}

pub struct AesCfb128 {
    cipher: AesBlockCipher,
    ivec: [u8; 16],
    num: usize,
}

impl AesCfb128 {
    pub fn new_128(key: &[u8], iv: &[u8]) -> io::Result<Self> {
        let c = aes::Aes128::new_from_slice(&key[..16])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid AES-128-CFB key"))?;
        let mut ivec = [0u8; 16];
        ivec.copy_from_slice(&iv[..16]);
        Ok(Self {
            cipher: AesBlockCipher::Aes128(c),
            ivec,
            num: 0,
        })
    }

    pub fn new_192(key: &[u8], iv: &[u8]) -> io::Result<Self> {
        let c = aes::Aes192::new_from_slice(&key[..24])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid AES-192-CFB key"))?;
        let mut ivec = [0u8; 16];
        ivec.copy_from_slice(&iv[..16]);
        Ok(Self {
            cipher: AesBlockCipher::Aes192(c),
            ivec,
            num: 0,
        })
    }

    pub fn new_256(key: &[u8], iv: &[u8]) -> io::Result<Self> {
        let c = aes::Aes256::new_from_slice(&key[..32])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid AES-256-CFB key"))?;
        let mut ivec = [0u8; 16];
        ivec.copy_from_slice(&iv[..16]);
        Ok(Self {
            cipher: AesBlockCipher::Aes256(c),
            ivec,
            num: 0,
        })
    }

    #[inline]
    fn encrypt_ivec(&mut self) {
        let mut blk = aes::Block::clone_from_slice(&self.ivec);
        match &self.cipher {
            AesBlockCipher::Aes128(c) => c.encrypt_block(&mut blk),
            AesBlockCipher::Aes192(c) => c.encrypt_block(&mut blk),
            AesBlockCipher::Aes256(c) => c.encrypt_block(&mut blk),
        }
        self.ivec.copy_from_slice(&blk);
    }

    pub fn encrypt_stream(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.num == 0 {
                self.encrypt_ivec();
            }
            let c = *b ^ self.ivec[self.num];
            self.ivec[self.num] = c;
            *b = c;
            self.num = (self.num + 1) & 15;
        }
    }

    pub fn decrypt_stream(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.num == 0 {
                self.encrypt_ivec();
            }
            let cc = *b;
            let v = self.ivec[self.num];
            self.ivec[self.num] = cc;
            *b = cc ^ v;
            self.num = (self.num + 1) & 15;
        }
    }
}

/// Classic Shadowsocks / SSR `rc4-md5` stream cipher (`RC4(MD5(master_key || iv))`).
pub struct Rc4Md5State {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4Md5State {
    pub fn new(master_key: &[u8], iv: &[u8]) -> Self {
        let mut md5 = Md5::new();
        md5.update(master_key);
        md5.update(iv);
        let rc4_key = md5.finalize();

        let mut s = [0u8; 256];
        for (idx, slot) in s.iter_mut().enumerate() {
            *slot = idx as u8;
        }
        let mut j = 0u8;
        for i in 0..256usize {
            j = j.wrapping_add(s[i]).wrapping_add(rc4_key[i & 15]);
            s.swap(i, j as usize);
        }
        Self { s, i: 0, j: 0 }
    }

    pub fn apply(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.s[self.i as usize]);
            self.s.swap(self.i as usize, self.j as usize);
            let k = self.s[(self.s[self.i as usize].wrapping_add(self.s[self.j as usize])) as usize];
            *b ^= k;
        }
    }
}

pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(key_len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < key_len {
        let mut md5 = Md5::new();
        md5.update(&prev);
        md5.update(password);
        let digest = md5.finalize();
        prev = digest.to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(key_len);
    out
}

pub fn is_ss_legacy_stream_cipher(cipher_name: &str) -> bool {
    matches!(
        cipher_name.trim().to_ascii_lowercase().as_str(),
        "aes-128-cfb"
            | "aes-192-cfb"
            | "aes-256-cfb"
            | "aes-128-ctr"
            | "aes-192-ctr"
            | "aes-256-ctr"
            | "chacha20-ietf"
            | "rc4-md5"
    )
}

enum SsrStreamEncryptor {
    Aes128Cfb(AesCfb128),
    Aes192Cfb(AesCfb128),
    Aes256Cfb(AesCfb128),
    Aes128Ctr(Aes128Ctr),
    Aes192Ctr(Aes192Ctr),
    Aes256Ctr(Aes256Ctr),
    ChaCha20Ietf(ChaCha20),
    Rc4Md5(Rc4Md5State),
}

impl SsrStreamEncryptor {
    fn new(method: &str, key: &[u8], iv: &[u8]) -> io::Result<Self> {
        match method.trim().to_ascii_lowercase().as_str() {
            "aes-128-cfb" => Ok(Self::Aes128Cfb(AesCfb128::new_128(key, iv)?)),
            "aes-192-cfb" => Ok(Self::Aes192Cfb(AesCfb128::new_192(key, iv)?)),
            "aes-256-cfb" => Ok(Self::Aes256Cfb(AesCfb128::new_256(key, iv)?)),
            "aes-128-ctr" => Ok(Self::Aes128Ctr(Aes128Ctr::new_from_slices(&key[..16], &iv[..16]).unwrap())),
            "aes-192-ctr" => Ok(Self::Aes192Ctr(Aes192Ctr::new_from_slices(&key[..24], &iv[..16]).unwrap())),
            "aes-256-ctr" => Ok(Self::Aes256Ctr(Aes256Ctr::new_from_slices(&key[..32], &iv[..16]).unwrap())),
            "chacha20-ietf" => Ok(Self::ChaCha20Ietf(ChaCha20::new_from_slices(&key[..32], &iv[..12]).unwrap())),
            "rc4-md5" => Ok(Self::Rc4Md5(Rc4Md5State::new(key, iv))),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported stream cipher: {other}"),
            )),
        }
    }

    fn apply(&mut self, data: &mut [u8]) {
        match self {
            Self::Aes128Cfb(c) | Self::Aes192Cfb(c) | Self::Aes256Cfb(c) => c.encrypt_stream(data),
            Self::Aes128Ctr(c) => c.apply_keystream(data),
            Self::Aes192Ctr(c) => c.apply_keystream(data),
            Self::Aes256Ctr(c) => c.apply_keystream(data),
            Self::ChaCha20Ietf(c) => c.apply_keystream(data),
            Self::Rc4Md5(c) => c.apply(data),
        }
    }
}

enum SsrStreamDecryptor {
    Aes128Cfb(AesCfb128),
    Aes192Cfb(AesCfb128),
    Aes256Cfb(AesCfb128),
    Aes128Ctr(Aes128Ctr),
    Aes192Ctr(Aes192Ctr),
    Aes256Ctr(Aes256Ctr),
    ChaCha20Ietf(ChaCha20),
    Rc4Md5(Rc4Md5State),
}

impl SsrStreamDecryptor {
    fn new(method: &str, key: &[u8], iv: &[u8]) -> io::Result<Self> {
        match method.trim().to_ascii_lowercase().as_str() {
            "aes-128-cfb" => Ok(Self::Aes128Cfb(AesCfb128::new_128(key, iv)?)),
            "aes-192-cfb" => Ok(Self::Aes192Cfb(AesCfb128::new_192(key, iv)?)),
            "aes-256-cfb" => Ok(Self::Aes256Cfb(AesCfb128::new_256(key, iv)?)),
            "aes-128-ctr" => Ok(Self::Aes128Ctr(Aes128Ctr::new_from_slices(&key[..16], &iv[..16]).unwrap())),
            "aes-192-ctr" => Ok(Self::Aes192Ctr(Aes192Ctr::new_from_slices(&key[..24], &iv[..16]).unwrap())),
            "aes-256-ctr" => Ok(Self::Aes256Ctr(Aes256Ctr::new_from_slices(&key[..32], &iv[..16]).unwrap())),
            "chacha20-ietf" => Ok(Self::ChaCha20Ietf(ChaCha20::new_from_slices(&key[..32], &iv[..12]).unwrap())),
            "rc4-md5" => Ok(Self::Rc4Md5(Rc4Md5State::new(key, iv))),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported stream cipher: {other}"),
            )),
        }
    }

    fn apply(&mut self, data: &mut [u8]) {
        match self {
            Self::Aes128Cfb(c) | Self::Aes192Cfb(c) | Self::Aes256Cfb(c) => c.decrypt_stream(data),
            Self::Aes128Ctr(c) => c.apply_keystream(data),
            Self::Aes192Ctr(c) => c.apply_keystream(data),
            Self::Aes256Ctr(c) => c.apply_keystream(data),
            Self::ChaCha20Ietf(c) => c.apply_keystream(data),
            Self::Rc4Md5(c) => c.apply(data),
        }
    }
}

pub fn ssr_key_iv_lens(method: &str) -> io::Result<(usize, usize)> {
    match method.trim().to_ascii_lowercase().as_str() {
        "aes-128-cfb" | "aes-128-ctr" | "rc4-md5" => Ok((16, 16)),
        "aes-192-cfb" | "aes-192-ctr" => Ok((24, 16)),
        "aes-256-cfb" | "aes-256-ctr" => Ok((32, 16)),
        "chacha20-ietf" => Ok((32, 12)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported stream cipher method: {other}"),
        )),
    }
}

/// Encrypts a legacy Shadowsocks stream-cipher UDP datagram (`[IV | StreamCipher(ATYP+Addr+Port+Payload)]`).
pub fn ss_legacy_encrypt_datagram(
    cipher_method: &str,
    password: &str,
    target: &ProxyTargetAddr,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let (key_len, iv_len) = ssr_key_iv_lens(cipher_method)?;
    let key = evp_bytes_to_key(password.as_bytes(), key_len);
    let mut iv = vec![0u8; iv_len];
    rand::thread_rng().fill(&mut iv[..]);
    let mut enc = SsrStreamEncryptor::new(cipher_method, &key, &iv)?;

    let mut body = Vec::with_capacity(32 + payload.len());
    target.encode_socks_addr(&mut body);
    body.extend_from_slice(payload);
    enc.apply(&mut body);

    let mut out = Vec::with_capacity(iv_len + body.len());
    out.extend_from_slice(&iv);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Decrypts a legacy Shadowsocks stream-cipher UDP datagram (`[IV | StreamCipher(ATYP+Addr+Port+Payload)]`).
pub fn ss_legacy_decrypt_datagram(cipher_method: &str, password: &str, wire: &[u8]) -> io::Result<Vec<u8>> {
    let (key_len, iv_len) = ssr_key_iv_lens(cipher_method)?;
    if wire.len() < iv_len + 7 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "SS stream UDP packet too short"));
    }
    let key = evp_bytes_to_key(password.as_bytes(), key_len);
    let mut dec = SsrStreamDecryptor::new(cipher_method, &key, &wire[..iv_len])?;
    let mut body = wire[iv_len..].to_vec();
    dec.apply(&mut body);
    Ok(body)
}

fn adler32_checksum(data: &[u8]) -> u32 {
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + (byte as u32)) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

fn build_auth_sha1_v4_preface(master_key: &[u8], iv: &[u8], socks_target: &[u8]) -> Vec<u8> {
    let mut hmac_key = Vec::with_capacity(iv.len() + master_key.len());
    hmac_key.extend_from_slice(iv);
    hmac_key.extend_from_slice(master_key);

    let utc = (SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()) as u32;
    let cid: u32 = rand::thread_rng().gen_range(1..0x00ff_ffff);
    let total_len = (2 + 4 + 1 + 8 + socks_target.len() + 10) as u16;

    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(&total_len.to_be_bytes());
    let mut crc_in = Vec::with_capacity(18);
    crc_in.extend_from_slice(&out);
    crc_in.extend_from_slice(b"auth_sha1_v4");
    crc_in.extend_from_slice(master_key);
    let crc = crc32fast::hash(&crc_in);
    out.extend_from_slice(&crc.to_le_bytes());
    out.push(0x00); // rand_len = 0
    out.extend_from_slice(&utc.to_le_bytes());
    out.extend_from_slice(&cid.to_le_bytes());
    out.extend_from_slice(socks_target);
    let adler = adler32_checksum(&out);
    out.extend_from_slice(&adler.to_le_bytes());
    let h = compute_ssr_hmac(true, &hmac_key, &out);
    out.extend_from_slice(&h[..10]);
    out
}

fn build_auth_aes128_preface(
    use_sha1: bool,
    master_key: &[u8],
    iv: &[u8],
    protocol_name: &str,
    socks_target: &[u8],
) -> Vec<u8> {
    let mut hmac_key = Vec::with_capacity(iv.len() + master_key.len());
    hmac_key.extend_from_slice(iv);
    hmac_key.extend_from_slice(master_key);

    let utc = (SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()) as u32;
    let cid: u32 = rand::thread_rng().gen_range(1..0x00ff_ffff);
    let uid = [0u8; 4];
    let pack_len = (7 + 24 + socks_target.len() + 4) as u16;

    let mut plain16 = [0u8; 16];
    plain16[0..4].copy_from_slice(&utc.to_le_bytes());
    plain16[4..8].copy_from_slice(&cid.to_le_bytes());
    plain16[8..12].copy_from_slice(&1u32.to_le_bytes());
    plain16[12..14].copy_from_slice(&pack_len.to_le_bytes());
    plain16[14..16].copy_from_slice(&0u16.to_le_bytes());

    let mut key_mat = master_key.to_vec();
    key_mat.extend_from_slice(protocol_name.as_bytes());
    let derived_aes_key = evp_bytes_to_key(&key_mat, 16);
    let mut enc_blk = aes::Block::clone_from_slice(&plain16);
    aes::Aes128::new_from_slice(&derived_aes_key)
        .unwrap()
        .encrypt_block(&mut enc_blk);

    let mut out = Vec::with_capacity(pack_len as usize);
    out.push(rand::thread_rng().gen());
    let h0 = compute_ssr_hmac(use_sha1, &hmac_key, &out[..1]);
    out.extend_from_slice(&h0[..6]);
    out.extend_from_slice(&uid);
    out.extend_from_slice(&enc_blk);
    let h1 = compute_ssr_hmac(use_sha1, &hmac_key, &out[7..27]);
    out.extend_from_slice(&h1[..4]);
    out.extend_from_slice(socks_target);
    let h2 = compute_ssr_hmac(use_sha1, &hmac_key, &out);
    out.extend_from_slice(&h2[..4]);
    out
}

fn compute_ssr_hmac(use_sha1: bool, key: &[u8], msg: &[u8]) -> Vec<u8> {
    if use_sha1 {
        let mut m = <Hmac<Sha1> as Mac>::new_from_slice(key).unwrap();
        m.update(msg);
        m.finalize().into_bytes().to_vec()
    } else {
        let mut m = <Hmac<Md5> as Mac>::new_from_slice(key).unwrap();
        m.update(msg);
        m.finalize().into_bytes().to_vec()
    }
}

fn build_ssr_tls12_ticket_client_hello(master_key: &[u8], client_id32: &[u8; 32], sni_host: &str) -> Vec<u8> {
    let mut hmac_key = Vec::with_capacity(master_key.len() + 32);
    hmac_key.extend_from_slice(master_key);
    hmac_key.extend_from_slice(client_id32);

    let utc = (SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()) as u32;
    let mut rand32 = [0u8; 32];
    rand32[0..4].copy_from_slice(&utc.to_be_bytes());
    rand::thread_rng().fill(&mut rand32[4..22]);
    let digest = compute_ssr_hmac(true, &hmac_key, &rand32[..22]);
    rand32[22..32].copy_from_slice(&digest[..10]);

    let host_b = if sni_host.trim().is_empty() {
        b"www.cloudflare.com".as_slice()
    } else {
        sni_host.trim().split(',').next().unwrap_or("www.cloudflare.com").trim().as_bytes()
    };
    let mut ticket = vec![0u8; 64];
    rand::thread_rng().fill(&mut ticket[..]);

    let mut exts = Vec::with_capacity(128 + host_b.len());
    exts.extend_from_slice(&[0xff, 0x01, 0x00, 0x01, 0x00]);
    if host_b.len() <= 250 {
        let sni_list_len = 3 + host_b.len();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&((2 + sni_list_len) as u16).to_be_bytes());
        exts.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(host_b.len() as u16).to_be_bytes());
        exts.extend_from_slice(host_b);
    }
    exts.extend_from_slice(&0x0023u16.to_be_bytes());
    exts.extend_from_slice(&(ticket.len() as u16).to_be_bytes());
    exts.extend_from_slice(&ticket);
    exts.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);

    let mut ch = Vec::with_capacity(128 + exts.len());
    ch.extend_from_slice(&[0x03, 0x03]);
    ch.extend_from_slice(&rand32);
    ch.push(32);
    ch.extend_from_slice(client_id32);
    let suites: &[u8] = &[
        0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30, 0xcc, 0xa9, 0xcc, 0xa8, 0xc0, 0x13, 0xc0, 0x14,
    ];
    ch.extend_from_slice(&(suites.len() as u16).to_be_bytes());
    ch.extend_from_slice(suites);
    ch.extend_from_slice(&[0x01, 0x00]);
    ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch.extend_from_slice(&exts);

    let hs_len = ch.len();
    let rec_len = 4 + hs_len;
    let mut out = Vec::with_capacity(5 + rec_len);
    out.extend_from_slice(&[0x16, 0x03, 0x01]);
    out.extend_from_slice(&(rec_len as u16).to_be_bytes());
    out.push(0x01);
    out.push(((hs_len >> 16) & 0xff) as u8);
    out.extend_from_slice(&((hs_len & 0xffff) as u16).to_be_bytes());
    out.extend_from_slice(&ch);
    out
}

pub async fn establish_ss_legacy_stream(
    inner: BoxedByteStream,
    cipher_method: &str,
    password: &str,
    obfs_mode: Option<&str>,
    obfs_host: Option<&str>,
    server_port: u16,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let wrapped = crate::snell::wrap_simple_obfs_if_configured(inner, obfs_mode, obfs_host, server_port);
    establish_ssr_stream(wrapped, cipher_method, password, "origin", "plain", "", target).await
}

pub async fn establish_ssr_stream(
    mut inner: BoxedByteStream,
    cipher_method: &str,
    password: &str,
    ssr_protocol: &str,
    ssr_obfs: &str,
    obfs_param: &str,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let (key_len, iv_len) = ssr_key_iv_lens(cipher_method)?;
    let master_key = evp_bytes_to_key(password.as_bytes(), key_len);
    let mut tx_iv = vec![0u8; iv_len];
    rand::thread_rng().fill(&mut tx_iv[..]);

    let mut enc = SsrStreamEncryptor::new(cipher_method, &master_key, &tx_iv)?;

    let mut target_hdr = Vec::with_capacity(64);
    target.encode_socks_addr(&mut target_hdr);

    let proto_norm = ssr_protocol.trim().trim_end_matches("_compatible").to_ascii_lowercase();
    let mut first_plain = match proto_norm.as_str() {
        "auth_aes128_md5" => build_auth_aes128_preface(false, &master_key, &tx_iv, "auth_aes128_md5", &target_hdr),
        "auth_aes128_sha1" => build_auth_aes128_preface(true, &master_key, &tx_iv, "auth_aes128_sha1", &target_hdr),
        "auth_sha1_v4" => build_auth_sha1_v4_preface(&master_key, &tx_iv, &target_hdr),
        _ => target_hdr,
    };
    enc.apply(&mut first_plain);

    let mut wire_init = Vec::with_capacity(tx_iv.len() + first_plain.len() + 256);
    wire_init.extend_from_slice(&tx_iv);
    wire_init.extend_from_slice(&first_plain);

    let obfs_norm = ssr_obfs.trim().trim_end_matches("_compatible").to_ascii_lowercase();
    if obfs_norm == "tls1.2_ticket_auth" || obfs_norm == "tls1.2_ticket_fastauth" {
        let mut cid32 = [0u8; 32];
        rand::thread_rng().fill(&mut cid32);
        let ch = build_ssr_tls12_ticket_client_hello(&master_key, &cid32, obfs_param);
        inner.write_all(&ch).await?;
        inner.flush().await?;

        // Read ServerHello..ChangeCipherSpec..Finished until server handshake ends, OR fastauth immediately sends CCS+AppData
        let mut hs_rx = Vec::with_capacity(1024);
        let mut tmp = [0u8; 1024];
        let mut ccs_seen = false;
        while !ccs_seen {
            let n = inner.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "SSR tls1.2_ticket_auth handshake EOF"));
            }
            hs_rx.extend_from_slice(&tmp[..n]);
            while hs_rx.len() >= 5 {
                let rtype = hs_rx[0];
                let rlen = u16::from_be_bytes([hs_rx[3], hs_rx[4]]) as usize;
                if hs_rx.len() < 5 + rlen {
                    break;
                }
                hs_rx.drain(..5 + rlen);
                if rtype == 0x14 {
                    ccs_seen = true;
                }
            }
        }
        // Drain trailing Finished (0x16) if already buffered
        if hs_rx.len() >= 5 && hs_rx[0] == 0x16 {
            let rlen = u16::from_be_bytes([hs_rx[3], hs_rx[4]]) as usize;
            if hs_rx.len() >= 5 + rlen {
                hs_rx.drain(..5 + rlen);
            }
        }

        // Send Client ChangeCipherSpec + Finished (32B HMAC-verified random) + AppData(wire_init)
        let mut hmac_key = Vec::with_capacity(master_key.len() + 32);
        hmac_key.extend_from_slice(&master_key);
        hmac_key.extend_from_slice(&cid32);
        let utc = (SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()) as u32;
        let mut fin32 = [0u8; 32];
        fin32[0..4].copy_from_slice(&utc.to_be_bytes());
        rand::thread_rng().fill(&mut fin32[4..22]);
        let h_fin = compute_ssr_hmac(true, &hmac_key, &fin32[..22]);
        fin32[22..32].copy_from_slice(&h_fin[..10]);

        let mut ccs_and_data = Vec::with_capacity(6 + 37 + 5 + wire_init.len());
        ccs_and_data.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        ccs_and_data.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 32]);
        ccs_and_data.extend_from_slice(&fin32);
        ccs_and_data.extend_from_slice(&[0x17, 0x03, 0x03]);
        ccs_and_data.extend_from_slice(&(wire_init.len() as u16).to_be_bytes());
        ccs_and_data.extend_from_slice(&wire_init);
        inner.write_all(&ccs_and_data).await?;
        inner.flush().await?;

        return Ok(Box::new(SsrStream {
            inner,
            method: cipher_method.to_string(),
            master_key,
            iv_len,
            obfs_strip_http: false,
            obfs_tls_records: true,
            enc,
            dec: None,
            rx_wire: hs_rx,
            rx_raw: Vec::new(),
            tx_buf: Vec::new(),
            tx_pos: 0,
        }));
    }

    let out_bytes = if obfs_norm == "http_simple" || obfs_norm == "http" {
        let host = if obfs_param.is_empty() { "www.bing.com" } else { obfs_param };
        let hex_pct: String = wire_init.iter().map(|b| format!("%{b:02x}")).collect();
        format!(
            "GET /{hex_pct} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n"
        )
        .into_bytes()
    } else if obfs_norm == "http_post" {
        let host = if obfs_param.is_empty() { "www.bing.com" } else { obfs_param };
        let mut head = format!(
            "POST / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
            wire_init.len()
        )
        .into_bytes();
        head.extend_from_slice(&wire_init);
        head
    } else {
        wire_init
    };

    inner.write_all(&out_bytes).await?;
    inner.flush().await?;

    Ok(Box::new(SsrStream {
        inner,
        method: cipher_method.to_string(),
        master_key,
        iv_len,
        obfs_strip_http: matches!(obfs_norm.as_str(), "http_simple" | "http" | "http_post"),
        obfs_tls_records: false,
        enc,
        dec: None,
        rx_wire: Vec::new(),
        rx_raw: Vec::new(),
        tx_buf: Vec::new(),
        tx_pos: 0,
    }))
}

pub struct SsrStream {
    inner: BoxedByteStream,
    method: String,
    master_key: Vec<u8>,
    iv_len: usize,
    obfs_strip_http: bool,
    obfs_tls_records: bool,
    enc: SsrStreamEncryptor,
    dec: Option<SsrStreamDecryptor>,
    rx_wire: Vec<u8>,
    rx_raw: Vec<u8>,
    tx_buf: Vec<u8>,
    tx_pos: usize,
}

impl Drop for SsrStream {
    fn drop(&mut self) {
        self.master_key.zeroize();
    }
}

impl SsrStream {
    fn drain_tls_records(&mut self) {
        while self.rx_wire.len() >= 5 {
            let rtype = self.rx_wire[0];
            let rlen = u16::from_be_bytes([self.rx_wire[3], self.rx_wire[4]]) as usize;
            if self.rx_wire.len() < 5 + rlen {
                break;
            }
            if rtype == 0x17 {
                self.rx_raw.extend_from_slice(&self.rx_wire[5..5 + rlen]);
            }
            self.rx_wire.drain(..5 + rlen);
        }
    }
}

impl AsyncRead for SsrStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.obfs_tls_records {
                self.drain_tls_records();
            }
            if self.dec.is_none() && !self.obfs_strip_http && self.rx_raw.len() >= self.iv_len {
                let iv_len = self.iv_len;
                let rx_iv = self.rx_raw[..iv_len].to_vec();
                self.rx_raw.drain(..iv_len);
                let d = SsrStreamDecryptor::new(&self.method, &self.master_key, &rx_iv)?;
                self.dec = Some(d);
            }
            if self.dec.is_some() && !self.rx_raw.is_empty() {
                let n = self.rx_raw.len().min(buf.remaining());
                let mut chunk = self.rx_raw[..n].to_vec();
                self.rx_raw.drain(..n);
                self.dec.as_mut().unwrap().apply(&mut chunk);
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }

            let mut tmp = [0u8; 8192];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    if self.obfs_tls_records {
                        self.rx_wire.extend_from_slice(filled);
                        self.drain_tls_records();
                    } else {
                        let prev_len = self.rx_raw.len();
                        self.rx_raw.extend_from_slice(filled);
                        if self.obfs_strip_http {
                            let scan_from = prev_len.saturating_sub(3);
                            if let Some(rel) = self.rx_raw[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
                                let hdr_end = scan_from + rel + 4;
                                if hdr_end > 16384 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "SSR HTTP obfs response header exceeds 16 KiB limit",
                                    )));
                                }
                                self.rx_raw.drain(..hdr_end);
                                self.obfs_strip_http = false;
                            } else {
                                if self.rx_raw.len() > 16384 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "SSR HTTP obfs response header exceeds 16 KiB limit",
                                    )));
                                }
                                continue;
                            }
                        }
                    }
                    if self.dec.is_none() && self.rx_raw.len() >= self.iv_len {
                        let iv_len = self.iv_len;
                        let rx_iv = self.rx_raw[..iv_len].to_vec();
                        self.rx_raw.drain(..iv_len);
                        let d = SsrStreamDecryptor::new(&self.method, &self.master_key, &rx_iv)?;
                        self.dec = Some(d);
                    }
                }
                other => return other,
            }
        }
    }
}

impl AsyncWrite for SsrStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        while self.tx_pos < self.tx_buf.len() {
            let s = &mut *self;
            match Pin::new(&mut s.inner).poll_write(cx, &s.tx_buf[s.tx_pos..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => s.tx_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_buf.clear();
        self.tx_pos = 0;

        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = src.len().min(16000);
        let mut encrypted = src[..take].to_vec();
        self.enc.apply(&mut encrypted);
        if self.obfs_tls_records {
            self.tx_buf.reserve(5 + encrypted.len());
            self.tx_buf.extend_from_slice(&[0x17, 0x03, 0x03]);
            self.tx_buf.extend_from_slice(&(encrypted.len() as u16).to_be_bytes());
            self.tx_buf.extend_from_slice(&encrypted);
        } else {
            self.tx_buf = encrypted;
        }

        while self.tx_pos < self.tx_buf.len() {
            let s = &mut *self;
            match Pin::new(&mut s.inner).poll_write(cx, &s.tx_buf[s.tx_pos..]) {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => s.tx_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => break,
            }
        }
        if self.tx_pos == self.tx_buf.len() {
            self.tx_buf.clear();
            self.tx_pos = 0;
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tx_pos < self.tx_buf.len() {
            let s = &mut *self;
            match Pin::new(&mut s.inner).poll_write(cx, &s.tx_buf[s.tx_pos..]) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => s.tx_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_buf.clear();
        self.tx_pos = 0;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tx_pos < self.tx_buf.len() {
            let s = &mut *self;
            match Pin::new(&mut s.inner).poll_write(cx, &s.tx_buf[s.tx_pos..]) {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => s.tx_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_buf.clear();
        self.tx_pos = 0;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_ssr_and_rc4_md5_legacy_ciphers_roundtrip() {
        for cipher_m in ["aes-128-cfb", "aes-192-cfb", "aes-256-ctr", "chacha20-ietf", "rc4-md5"] {
            let (client_io, mut server_io) = tokio::io::duplex(512);
            let target = ProxyTargetAddr::Domain("ssr.hajimi.dev".to_string(), 443);

            let srv = tokio::spawn(async move {
                let (klen, ivlen) = ssr_key_iv_lens(cipher_m).unwrap();
                let key = evp_bytes_to_key(b"ssr-pass", klen);
                let mut rx_iv = vec![0u8; ivlen];
                server_io.read_exact(&mut rx_iv).await.unwrap();
                let mut dec = SsrStreamDecryptor::new(cipher_m, &key, &rx_iv).unwrap();
                let mut req_buf = vec![0u8; 1 + 1 + 14 + 2 + 128];
                server_io.read_exact(&mut req_buf).await.unwrap();
                dec.apply(&mut req_buf);
                assert_eq!(req_buf[0], 0x03);
                assert_eq!(&req_buf[18..], &[0x5au8; 128]);

                let tx_iv = vec![0x22u8; ivlen];
                let mut enc = SsrStreamEncryptor::new(cipher_m, &key, &tx_iv).unwrap();
                let mut reply = b"PONG!".to_vec();
                enc.apply(&mut reply);
                server_io.write_all(&tx_iv).await.unwrap();
                server_io.write_all(&reply).await.unwrap();
            });

            let mut ssr = establish_ssr_stream(
                Box::new(client_io),
                cipher_m,
                "ssr-pass",
                "origin",
                "plain",
                "",
                &target,
            )
            .await
            .unwrap();
            ssr.write_all(&[0x5au8; 128]).await.unwrap();
            ssr.flush().await.unwrap();
            let mut out = [0u8; 5];
            ssr.read_exact(&mut out).await.unwrap();
            assert_eq!(&out, b"PONG!");
            srv.await.unwrap();
        }
    }

    #[tokio::test]
    async fn test_ssr_http_obfs_header_16kib_cap_and_split_crlf() {
        let target = ProxyTargetAddr::Domain("ssr.hajimi.dev".to_string(), 443);

        // 1. Oversized HTTP obfs response header (>16 KiB without `\r\n\r\n`) must fail with InvalidData.
        let (c_bad, mut s_bad) = tokio::io::duplex(65536);
        tokio::spawn(async move {
            let mut sink = [0u8; 1024];
            let _ = s_bad.read(&mut sink).await;
            let _ = s_bad.write_all(&vec![b'X'; 17_000]).await;
        });
        let mut ssr_bad = establish_ssr_stream(
            Box::new(c_bad),
            "aes-128-cfb",
            "ssr-pass",
            "origin",
            "http_simple",
            "www.bing.com",
            &target,
        )
        .await
        .unwrap();
        let mut buf = [0u8; 16];
        let err = ssr_bad.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // 2. Valid HTTP obfs header split across `\r\n` + `\r\n` must strip cleanly.
        let (c_ok, mut s_ok) = tokio::io::duplex(65536);
        tokio::spawn(async move {
            let mut sink = [0u8; 1024];
            let _ = s_ok.read(&mut sink).await;
            let (klen, ivlen) = ssr_key_iv_lens("aes-128-cfb").unwrap();
            let key = evp_bytes_to_key(b"ssr-pass", klen);
            let tx_iv = vec![0x33u8; ivlen];
            let mut enc = SsrStreamEncryptor::new("aes-128-cfb", &key, &tx_iv).unwrap();
            let mut reply = b"HTTP_OBFS_OK".to_vec();
            enc.apply(&mut reply);

            s_ok.write_all(b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r").await.unwrap();
            s_ok.flush().await.unwrap();
            s_ok.write_all(b"\n\r\n").await.unwrap();
            s_ok.write_all(&tx_iv).await.unwrap();
            s_ok.write_all(&reply).await.unwrap();
        });
        let mut ssr_ok = establish_ssr_stream(
            Box::new(c_ok),
            "aes-128-cfb",
            "ssr-pass",
            "origin",
            "http_simple",
            "www.bing.com",
            &target,
        )
        .await
        .unwrap();
        let mut got = [0u8; 12];
        ssr_ok.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"HTTP_OBFS_OK");
    }
}
