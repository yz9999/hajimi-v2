//! Pure-Rust ShadowsocksR (SSR) Outbound Stream Protocol (`Sources/HajimiProtocolsCXX/SSR.cpp` port).
//! Supports:
//! - OpenSSL `EVP_BytesToKey` MD5 key schedule
//! - Stream ciphers: `aes-128-cfb`, `aes-256-cfb`, `aes-128-ctr`, `aes-256-ctr`, `chacha20-ietf`
//! - Protocols: `origin`, `auth_aes128_md5`, `auth_aes128_sha1`
//! - Obfs: `plain`, `http_simple`
//! - Partial-write-safe buffered `AsyncWrite` (`tx_buf` / `tx_pos`) preventing stream-cipher desync.

use crate::carriers::BoxedByteStream;
use crate::connector::ProxyTargetAddr;
use aes::cipher::{BlockEncrypt, KeyInit, KeyIvInit, StreamCipher};
use base64::Engine;
use chacha20::ChaCha20;
use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use rand::Rng;
use sha1::Sha1;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use zeroize::Zeroize;

type Aes128Ctr = ctr::Ctr128BE<aes::Aes128>;
type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;

enum AesBlockCipher {
    Aes128(aes::Aes128),
    Aes256(aes::Aes256),
}

/// Stateful OpenSSL `CRYPTO_cfb128_encrypt`-compatible CFB-128 stream cipher
/// preserving byte-level feedback offset (`num` in `0..16`) across arbitrary TCP chunks.
struct AesCfb128 {
    cipher: AesBlockCipher,
    ivec: [u8; 16],
    num: usize,
}

impl AesCfb128 {
    fn new_128(key: &[u8], iv: &[u8]) -> io::Result<Self> {
        let c = aes::Aes128::new_from_slice(&key[..16]).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid AES-128-CFB key")
        })?;
        let mut ivec = [0u8; 16];
        ivec.copy_from_slice(&iv[..16]);
        Ok(Self {
            cipher: AesBlockCipher::Aes128(c),
            ivec,
            num: 0,
        })
    }

    fn new_256(key: &[u8], iv: &[u8]) -> io::Result<Self> {
        let c = aes::Aes256::new_from_slice(&key[..32]).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid AES-256-CFB key")
        })?;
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
            AesBlockCipher::Aes256(c) => c.encrypt_block(&mut blk),
        }
        self.ivec.copy_from_slice(&blk);
    }

    fn encrypt_stream(&mut self, data: &mut [u8]) {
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

    fn decrypt_stream(&mut self, data: &mut [u8]) {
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

enum SsrStreamEncryptor {
    Aes128Cfb(AesCfb128),
    Aes256Cfb(AesCfb128),
    Aes128Ctr(Aes128Ctr),
    Aes256Ctr(Aes256Ctr),
    ChaCha20Ietf(ChaCha20),
}

impl SsrStreamEncryptor {
    fn new(method: &str, key: &[u8], iv: &[u8]) -> io::Result<Self> {
        match method {
            "aes-128-cfb" => Ok(Self::Aes128Cfb(AesCfb128::new_128(key, iv)?)),
            "aes-256-cfb" => Ok(Self::Aes256Cfb(AesCfb128::new_256(key, iv)?)),
            "aes-128-ctr" => Ok(Self::Aes128Ctr(Aes128Ctr::new_from_slices(&key[..16], &iv[..16]).unwrap())),
            "aes-256-ctr" => Ok(Self::Aes256Ctr(Aes256Ctr::new_from_slices(&key[..32], &iv[..16]).unwrap())),
            "chacha20-ietf" => Ok(Self::ChaCha20Ietf(ChaCha20::new_from_slices(&key[..32], &iv[..12]).unwrap())),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported SSR cipher: {other}"),
            )),
        }
    }

    fn apply(&mut self, data: &mut [u8]) {
        match self {
            Self::Aes128Cfb(c) | Self::Aes256Cfb(c) => c.encrypt_stream(data),
            Self::Aes128Ctr(c) => c.apply_keystream(data),
            Self::Aes256Ctr(c) => c.apply_keystream(data),
            Self::ChaCha20Ietf(c) => c.apply_keystream(data),
        }
    }
}

enum SsrStreamDecryptor {
    Aes128Cfb(AesCfb128),
    Aes256Cfb(AesCfb128),
    Aes128Ctr(Aes128Ctr),
    Aes256Ctr(Aes256Ctr),
    ChaCha20Ietf(ChaCha20),
}

impl SsrStreamDecryptor {
    fn new(method: &str, key: &[u8], iv: &[u8]) -> io::Result<Self> {
        match method {
            "aes-128-cfb" => Ok(Self::Aes128Cfb(AesCfb128::new_128(key, iv)?)),
            "aes-256-cfb" => Ok(Self::Aes256Cfb(AesCfb128::new_256(key, iv)?)),
            "aes-128-ctr" => Ok(Self::Aes128Ctr(Aes128Ctr::new_from_slices(&key[..16], &iv[..16]).unwrap())),
            "aes-256-ctr" => Ok(Self::Aes256Ctr(Aes256Ctr::new_from_slices(&key[..32], &iv[..16]).unwrap())),
            "chacha20-ietf" => Ok(Self::ChaCha20Ietf(ChaCha20::new_from_slices(&key[..32], &iv[..12]).unwrap())),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported SSR cipher: {other}"),
            )),
        }
    }

    fn apply(&mut self, data: &mut [u8]) {
        match self {
            Self::Aes128Cfb(c) | Self::Aes256Cfb(c) => c.decrypt_stream(data),
            Self::Aes128Ctr(c) => c.apply_keystream(data),
            Self::Aes256Ctr(c) => c.apply_keystream(data),
            Self::ChaCha20Ietf(c) => c.apply_keystream(data),
        }
    }
}

fn ssr_key_iv_lens(method: &str) -> io::Result<(usize, usize)> {
    match method {
        "aes-128-cfb" | "aes-128-ctr" => Ok((16, 16)),
        "aes-256-cfb" | "aes-256-ctr" => Ok((32, 16)),
        "chacha20-ietf" => Ok((32, 12)),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported SSR method: {other}"),
        )),
    }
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

    let mut first_plain = match ssr_protocol {
        "auth_aes128_md5" => build_auth_aes128_preface(false, &master_key, &tx_iv, "auth_aes128_md5", &target_hdr),
        "auth_aes128_sha1" => build_auth_aes128_preface(true, &master_key, &tx_iv, "auth_aes128_sha1", &target_hdr),
        _ => target_hdr,
    };
    enc.apply(&mut first_plain);

    let mut wire_init = Vec::with_capacity(tx_iv.len() + first_plain.len() + 256);
    wire_init.extend_from_slice(&tx_iv);
    wire_init.extend_from_slice(&first_plain);

    let out_bytes = if ssr_obfs == "http_simple" || ssr_obfs == "http" {
        let host = if obfs_param.is_empty() { "www.bing.com" } else { obfs_param };
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&wire_init);
        format!(
            "GET /?data={b64} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n"
        )
        .into_bytes()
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
        obfs_strip_http: matches!(ssr_obfs, "http_simple" | "http"),
        enc,
        dec: None,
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
    enc: SsrStreamEncryptor,
    dec: Option<SsrStreamDecryptor>,
    rx_raw: Vec<u8>,
    tx_buf: Vec<u8>,
    tx_pos: usize,
}

impl Drop for SsrStream {
    fn drop(&mut self) {
        self.master_key.zeroize();
    }
}

impl AsyncRead for SsrStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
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
                    self.rx_raw.extend_from_slice(filled);
                    if self.obfs_strip_http {
                        if let Some(pos) = self.rx_raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            self.rx_raw.drain(..pos + 4);
                            self.obfs_strip_http = false;
                        } else {
                            continue;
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
        let take = src.len().min(32768);
        let mut encrypted = src[..take].to_vec();
        self.enc.apply(&mut encrypted);
        self.tx_buf = encrypted;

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
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn test_ssr_aes128_cfb_origin_roundtrip_and_backpressure() {
        let (client_io, mut server_io) = tokio::io::duplex(64);
        let target = ProxyTargetAddr::Domain("ssr.hajimi.dev".to_string(), 443);

        let srv = tokio::spawn(async move {
            let key = evp_bytes_to_key(b"ssr-pass", 16);
            let mut rx_iv = [0u8; 16];
            server_io.read_exact(&mut rx_iv).await.unwrap();
            let mut dec = SsrStreamDecryptor::new("aes-128-cfb", &key, &rx_iv).unwrap();
            let mut req_buf = vec![0u8; 1 + 1 + 14 + 2 + 256];
            server_io.read_exact(&mut req_buf).await.unwrap();
            dec.apply(&mut req_buf);
            assert_eq!(req_buf[0], 0x03);
            assert_eq!(&req_buf[18..], &[0x5au8; 256]);

            let tx_iv = [0x22u8; 16];
            let mut enc = SsrStreamEncryptor::new("aes-128-cfb", &key, &tx_iv).unwrap();
            let mut reply = b"PONG!".to_vec();
            enc.apply(&mut reply);
            server_io.write_all(&tx_iv).await.unwrap();
            server_io.write_all(&reply).await.unwrap();
        });

        let mut ssr = establish_ssr_stream(
            Box::new(client_io),
            "aes-128-cfb",
            "ssr-pass",
            "origin",
            "plain",
            "",
            &target,
        )
        .await
        .unwrap();
        ssr.write_all(&[0x5au8; 256]).await.unwrap();
        ssr.flush().await.unwrap();
        let mut out = [0u8; 5];
        ssr.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"PONG!");
        srv.await.unwrap();
    }
}
