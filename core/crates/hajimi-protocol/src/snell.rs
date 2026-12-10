//! Pure-Rust Snell `v1` / `v2` / `v3` / `v4` / `v5` + `simple-obfs` (`http` / `tls`) Outbound Protocol.
//! Reference: `MetaCubeX/mihomo/transport/snell` (`snell.go`, `cipher.go`, `v4.go`) & Surge Official Spec.
//! Implements:
//! - `v1`: Argon2id (`m=8 KiB, t=3, p=1`) 32B key + `ChaCha20-Poly1305` `shadowaead` framing (`[16B salt]`, `[2B len+16B tag][payload+16B tag]`), `CommandConnect (0x01)`
//! - `v2`: Argon2id 16B key + `AES-128-GCM` `shadowaead` framing, `CommandConnectV2 (0x05)`
//! - `v3`: Argon2id 16B key + `AES-128-GCM` `shadowaead` framing, `CommandConnect (0x01 | 0x05)` + `CommandUDP (0x06)`
//! - `v4` / `v5`: Argon2id 16B key + `AES-128-GCM` 7-byte encrypted header + `make_v4_padding` (`ratio <= 0.5 || ratio >= 1.6`) + `swap_padding` + `CommandUDP (0x06)`
//! - `simple-obfs` (`obfs: http` & `obfs: tls`) carrier wrapper for legacy Snell v1–v3 & Shadowsocks `obfs-local`

use crate::carriers::BoxedByteStream;
use crate::connector::ProxyTargetAddr;
use crate::udp_relay::AsyncUdpSession;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use blake2::digest::consts::U32 as Blake2U32;
use blake2::Blake2b;
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaNonce};
use parking_lot::Mutex as SyncMutex;
use rand::Rng;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex as AsyncMutex;
use zeroize::Zeroize;

pub const SNELL_CMD_PING: u8 = 0x00;
pub const SNELL_CMD_CONNECT: u8 = 0x01;
pub const SNELL_CMD_CONNECT_V2: u8 = 0x05;
pub const SNELL_CMD_UDP: u8 = 0x06;
pub const SNELL_UDP_CMD_FORWARD: u8 = 0x01;
pub const SNELL_REP_TUNNEL: u8 = 0x00;
pub const SNELL_REP_PONG: u8 = 0x01;
pub const SNELL_REP_ERROR: u8 = 0x02;

const SNELL_MAX_LENGTH: usize = 0x3fff;
const SNELL_RX_MAX_FRAME: usize = 0xffff;
const SNELL_V4_FRAME_SIZE: usize = 1460;
const SNELL_V4_INITIAL_PAD_MIN: usize = 0x100;
const SNELL_V4_INITIAL_PAD_SPAN: usize = 0x100;

/// Compatibility framing & Argon2id KDF flavors covering both official Surge `snell-server` (v1–v6)
/// and `hajimi` / third-party Snell v4 endpoints (`Standard`, `StandardZeroPad`, `Compat16Std32`, `Compat16Rfc16`, `Compat16Pool7`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SnellCompatFlavor {
    Standard,
    StandardZeroPad,
    Compat16Std32,
    Compat16Rfc16,
    Compat16Pool7,
}

static SNELL_KEY32_CACHE: OnceLock<SyncMutex<HashMap<([u8; 32], [u8; 16]), [u8; 32]>>> = OnceLock::new();
static SNELL_KEY16_VAR_CACHE: OnceLock<SyncMutex<HashMap<([u8; 32], [u8; 16], u8), [u8; 16]>>> = OnceLock::new();

pub fn snell_derive_key32_argon2id(psk: &str, salt16: &[u8; 16]) -> io::Result<[u8; 32]> {
    let psk_digest: [u8; 32] = Sha256::digest(psk.as_bytes()).into();
    let cache = SNELL_KEY32_CACHE.get_or_init(|| SyncMutex::new(HashMap::with_capacity(128)));
    if let Some(&cached) = cache.lock().get(&(psk_digest, *salt16)) {
        return Ok(cached);
    }

    let params = Params::new(8, 3, 1, Some(32))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("Argon2id params: {e}")))?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out32 = [0u8; 32];
    a2.hash_password_into(psk.as_bytes(), salt16, &mut out32)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Snell Argon2id failed: {e}")))?;

    let mut guard = cache.lock();
    if guard.len() >= 256 {
        guard.clear();
    }
    guard.insert((psk_digest, *salt16), out32);
    Ok(out32)
}

pub fn snell_derive_key_argon2id(psk: &str, salt16: &[u8; 16]) -> io::Result<[u8; 16]> {
    let mut out32 = snell_derive_key32_argon2id(psk, salt16)?;
    let mut key16 = [0u8; 16];
    key16.copy_from_slice(&out32[..16]);
    out32.zeroize();
    Ok(key16)
}

fn blake2b_rfc7693_var(out: &mut [u8], input: &[u8]) {
    const IV: [u64; 8] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ];
    const SIGMA: [[usize; 16]; 12] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    ];
    let outlen = out.len();
    debug_assert!((1..=64).contains(&outlen));
    let mut h = IV;
    h[0] ^= 0x0101_0000 ^ (outlen as u64);
    let mut t0: u64 = 0;
    let mut t1: u64 = 0;

    let compress = |h: &mut [u64; 8], block: &[u8; 128], t0: u64, t1: u64, last: bool| {
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= t0;
        v[13] ^= t1;
        if last {
            v[14] = !v[14];
        }
        let mut m = [0u64; 16];
        for i in 0..16 {
            m[i] = u64::from_le_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
        }
        #[inline]
        fn g_step(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(32);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(24);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(63);
        }
        for s in &SIGMA {
            g_step(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g_step(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g_step(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g_step(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g_step(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g_step(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g_step(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g_step(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
    };

    let mut offset = 0usize;
    while input.len().saturating_sub(offset) > 128 {
        let (nt0, carry) = t0.overflowing_add(128);
        t0 = nt0;
        if carry {
            t1 = t1.wrapping_add(1);
        }
        let blk: &[u8; 128] = input[offset..offset + 128].try_into().unwrap();
        compress(&mut h, blk, t0, t1, false);
        offset += 128;
    }
    let rem = input.len() - offset;
    let mut last_blk = [0u8; 128];
    if rem > 0 {
        last_blk[..rem].copy_from_slice(&input[offset..]);
    }
    let (nt0, carry) = t0.overflowing_add(rem as u64);
    t0 = nt0;
    if carry {
        t1 = t1.wrapping_add(1);
    }
    compress(&mut h, &last_blk, t0, t1, true);
    let mut digest = [0u8; 64];
    for i in 0..8 {
        digest[i * 8..i * 8 + 8].copy_from_slice(&h[i].to_le_bytes());
    }
    out.copy_from_slice(&digest[..outlen]);
    digest.zeroize();
}

fn argon2_h_prime(out: &mut [u8], input: &[u8]) {
    let outlen = out.len() as u32;
    let mut buf = Vec::with_capacity(4 + input.len());
    buf.extend_from_slice(&outlen.to_le_bytes());
    buf.extend_from_slice(input);
    if out.len() <= 64 {
        blake2b_rfc7693_var(out, &buf);
        buf.zeroize();
        return;
    }
    let mut v = [0u8; 64];
    blake2b_rfc7693_var(&mut v, &buf);
    buf.zeroize();
    out[..32].copy_from_slice(&v[..32]);
    let mut pos = 32usize;
    let r = (outlen + 31) / 32 - 2;
    for _ in 1..r {
        let prev = v;
        blake2b_rfc7693_var(&mut v, &prev);
        out[pos..pos + 32].copy_from_slice(&v[..32]);
        pos += 32;
    }
    let last_len = (outlen as usize) - 32 * (r as usize);
    let prev = v;
    blake2b_rfc7693_var(&mut out[pos..pos + last_len], &prev);
    v.zeroize();
}

pub fn derive_snell_argon2id_rfc9106_custom(
    psk: &str,
    salt16: &[u8; 16],
    tag_len: usize,
    pool7_variant: bool,
) -> Vec<u8> {
    type ArgonBlock = [u64; 128];
    #[inline]
    fn f_blamka(x: u64, y: u64) -> u64 {
        let m = ((x as u32) as u64).wrapping_mul((y as u32) as u64);
        x.wrapping_add(y).wrapping_add(m.wrapping_mul(2))
    }
    #[inline]
    fn gb(a: &mut u64, b: &mut u64, c: &mut u64, d: &mut u64) {
        *a = f_blamka(*a, *b);
        *d = (*d ^ *a).rotate_right(32);
        *c = f_blamka(*c, *d);
        *b = (*b ^ *c).rotate_right(24);
        *a = f_blamka(*a, *b);
        *d = (*d ^ *a).rotate_right(16);
        *c = f_blamka(*c, *d);
        *b = (*b ^ *c).rotate_right(63);
    }
    fn permute_p(v: &mut ArgonBlock, idx: [usize; 16]) {
        let mut t = [0u64; 16];
        for (i, &ix) in idx.iter().enumerate() {
            t[i] = v[ix];
        }
        let pairs = [
            (0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
            (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14),
        ];
        for (a, b, c, d) in pairs {
            let (mut va, mut vb, mut vc, mut vd) = (t[a], t[b], t[c], t[d]);
            gb(&mut va, &mut vb, &mut vc, &mut vd);
            t[a] = va;
            t[b] = vb;
            t[c] = vc;
            t[d] = vd;
        }
        for (i, &ix) in idx.iter().enumerate() {
            v[ix] = t[i];
        }
    }
    fn compress_g(x: &ArgonBlock, y: &ArgonBlock) -> ArgonBlock {
        let mut r = [0u64; 128];
        let mut z = [0u64; 128];
        for i in 0..128 {
            r[i] = x[i] ^ y[i];
            z[i] = r[i];
        }
        for i in 0..8 {
            let base = i * 16;
            let mut row = [0usize; 16];
            for j in 0..16 {
                row[j] = base + j;
            }
            permute_p(&mut z, row);
        }
        for i in 0..8 {
            let col = i * 2;
            let mut cols = [0usize; 16];
            for j in 0..8 {
                cols[j * 2] = col + j * 16;
                cols[j * 2 + 1] = col + j * 16 + 1;
            }
            permute_p(&mut z, cols);
        }
        for i in 0..128 {
            z[i] ^= r[i];
        }
        z
    }

    let psk_b = psk.as_bytes();
    let mut h0_in = Vec::with_capacity(40 + psk_b.len() + 16);
    for v in [1u32, tag_len as u32, 8u32, 3u32, 0x13u32, 2u32] {
        h0_in.extend_from_slice(&v.to_le_bytes());
    }
    h0_in.extend_from_slice(&(psk_b.len() as u32).to_le_bytes());
    h0_in.extend_from_slice(psk_b);
    h0_in.extend_from_slice(&16u32.to_le_bytes());
    h0_in.extend_from_slice(salt16);
    h0_in.extend_from_slice(&0u32.to_le_bytes());
    h0_in.extend_from_slice(&0u32.to_le_bytes());

    let mut h0 = [0u8; 72];
    blake2b_rfc7693_var(&mut h0[..64], &h0_in);
    h0_in.zeroize();

    let mut memory = [[0u64; 128]; 8];
    for j in 0..2u32 {
        h0[64..68].copy_from_slice(&j.to_le_bytes());
        h0[68..72].copy_from_slice(&0u32.to_le_bytes());
        let mut raw = [0u8; 1024];
        argon2_h_prime(&mut raw, &h0);
        for k in 0..128 {
            memory[j as usize][k] = u64::from_le_bytes(raw[k * 8..k * 8 + 8].try_into().unwrap());
        }
        raw.zeroize();
    }

    let q: u32 = 8;
    let sl: u32 = 2;
    let zero = [0u64; 128];
    for pass in 0..3u32 {
        for slice in 0..4u32 {
            let mut addresses = [0u64; 128];
            if pass == 0 && slice < 2 {
                let mut input = [0u64; 128];
                input[0] = pass as u64;
                input[1] = 0;
                input[2] = slice as u64;
                input[3] = q as u64;
                input[4] = 3;
                input[5] = 2;
                input[6] = 1;
                addresses = compress_g(&zero, &compress_g(&zero, &input));
            }
            let start_idx = if pass == 0 && slice == 0 { 2u32 } else { 0u32 };
            for idx in start_idx..sl {
                let curr = slice * sl + idx;
                let prev = if curr == 0 { q - 1 } else { curr - 1 };
                let pseudo_rand = if pass == 0 && slice < 2 {
                    addresses[idx as usize]
                } else {
                    memory[prev as usize][0]
                };
                let j1 = pseudo_rand as u32;
                let ref_area_size = if pass == 0 {
                    if slice == 0 {
                        idx - 1
                    } else {
                        slice * sl + idx - 1
                    }
                } else if pool7_variant {
                    q - sl + idx - if idx == 0 { 1 } else { 0 }
                } else {
                    q - sl + idx - 1
                };
                let mut rel_pos = ((j1 as u64) * (j1 as u64)) >> 32;
                rel_pos = (ref_area_size as u64) - 1 - (((ref_area_size as u64) * rel_pos) >> 32);
                let start_pos = if pass == 0 { 0 } else { ((slice + 1) % 4) * sl };
                let ref_idx = (start_pos + (rel_pos as u32)) % q;
                let next_blk = compress_g(&memory[prev as usize], &memory[ref_idx as usize]);
                if pass == 0 {
                    memory[curr as usize] = next_blk;
                } else {
                    for k in 0..128 {
                        memory[curr as usize][k] ^= next_blk[k];
                    }
                }
            }
        }
    }

    let mut final_blk = [0u8; 1024];
    for k in 0..128 {
        final_blk[k * 8..k * 8 + 8].copy_from_slice(&memory[(q - 1) as usize][k].to_le_bytes());
    }
    let mut out = vec![0u8; tag_len];
    argon2_h_prime(&mut out, &final_blk);
    for blk in &mut memory {
        blk.zeroize();
    }
    final_blk.zeroize();
    h0.zeroize();
    out
}

pub fn snell_derive_key16_for_flavor(
    psk: &str,
    salt16: &[u8; 16],
    flavor: SnellCompatFlavor,
) -> io::Result<[u8; 16]> {
    match flavor {
        SnellCompatFlavor::Standard
        | SnellCompatFlavor::StandardZeroPad
        | SnellCompatFlavor::Compat16Std32 => snell_derive_key_argon2id(psk, salt16),
        SnellCompatFlavor::Compat16Rfc16 | SnellCompatFlavor::Compat16Pool7 => {
            let variant_id = if flavor == SnellCompatFlavor::Compat16Pool7 { 2u8 } else { 1u8 };
            let psk_digest: [u8; 32] = Sha256::digest(psk.as_bytes()).into();
            let cache = SNELL_KEY16_VAR_CACHE.get_or_init(|| SyncMutex::new(HashMap::with_capacity(128)));
            if let Some(&cached) = cache.lock().get(&(psk_digest, *salt16, variant_id)) {
                return Ok(cached);
            }
            let mut key16 = [0u8; 16];
            if flavor == SnellCompatFlavor::Compat16Rfc16 {
                let params = Params::new(8, 3, 1, Some(16)).map_err(|e| {
                    io::Error::new(io::ErrorKind::InvalidInput, format!("Argon2id T=16 params: {e}"))
                })?;
                let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
                a2.hash_password_into(psk.as_bytes(), salt16, &mut key16)
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Snell Argon2id T=16 failed: {e}")))?;
            } else {
                let mut raw = derive_snell_argon2id_rfc9106_custom(psk, salt16, 16, true);
                key16.copy_from_slice(&raw[..16]);
                raw.zeroize();
            }
            let mut guard = cache.lock();
            if guard.len() >= 256 {
                guard.clear();
            }
            guard.insert((psk_digest, *salt16, variant_id), key16);
            Ok(key16)
        }
    }
}

#[inline]
fn next_le_nonce(nonce: &mut [u8; 12]) {
    for b in nonce.iter_mut() {
        let (n, carry) = b.overflowing_add(1);
        *b = n;
        if !carry {
            break;
        }
    }
}

#[inline]
fn swap_padding(bytes: &mut [u8], padding: usize, cipher_len: usize) {
    let limit = padding.min(cipher_len);
    let mut i = 0usize;
    while i < limit {
        bytes.swap(i, padding + i);
        i += 2;
    }
}

#[inline]
fn sample_v4_initial_padding() -> usize {
    SNELL_V4_INITIAL_PAD_MIN + (rand::thread_rng().gen_range(0..SNELL_V4_INITIAL_PAD_SPAN))
}

#[inline]
fn count_v4_payload_ones(payload_cipher: &[u8]) -> usize {
    let aligned = payload_cipher.len() & !3;
    payload_cipher[..aligned]
        .iter()
        .map(|&b| b.count_ones() as usize)
        .sum()
}

/// Surge Snell v4/v5 padding bit-ratio shaping (`opensnell/v4.go` & Surge 6.x):
/// Counts 1-bits over `payload_cipher[..len & !3]`, compares against `8 * payload_cipher.len() - ones`.
/// When `ratio <= 0.5 || ratio >= 1.6`, returns uniform random padding; otherwise shapes combined
/// `(padding + payload_cipher)` toward `(if zeros < ones { 0.4 } else { 1.6 }) + jitter/10`.
pub fn make_v4_padding(payload_cipher: &[u8], padding_length: usize) -> Vec<u8> {
    if padding_length == 0 {
        return Vec::new();
    }
    let mut rng = rand::thread_rng();
    let aligned_len = payload_cipher.len() & !3;
    let aligned_ones = count_v4_payload_ones(payload_cipher);
    let aligned_zeros = (aligned_len * 8).saturating_sub(aligned_ones);
    if aligned_len > 0 {
        let ratio = if aligned_zeros == 0 {
            f64::INFINITY
        } else {
            (aligned_ones as f64) / (aligned_zeros as f64)
        };
        if ratio <= 0.5 || ratio >= 1.6 {
            let mut padding = vec![0u8; padding_length];
            rng.fill(&mut padding[..]);
            return padding;
        }
    }

    let full_payload_ones: usize = payload_cipher.iter().map(|&b| b.count_ones() as usize).sum();
    let total_bits = 8 * (padding_length + payload_cipher.len());
    let pad_bits = 8 * padding_length;
    let prefer_low = aligned_zeros < aligned_ones;
    let jitter: f64 = rng.gen::<f64>();
    let low_r = 0.40 + jitter * 0.08;
    let high_r = 1.62 + jitter * 0.08;
    let low_wanted = ((total_bits as f64) * (low_r / (low_r + 1.0))).floor() as isize - (full_payload_ones as isize);
    let high_wanted = ((total_bits as f64) * (high_r / (high_r + 1.0))).ceil() as isize - (full_payload_ones as isize);
    let candidates = if prefer_low {
        [low_wanted, high_wanted]
    } else {
        [high_wanted, low_wanted]
    };
    let one_bits = candidates
        .into_iter()
        .find(|&w| w >= 0 && (w as usize) <= pad_bits)
        .map(|w| w as usize)
        .unwrap_or(if prefer_low { 0 } else { pad_bits });

    let mut bitset = vec![0u8; pad_bits];
    bitset[..one_bits].fill(1);
    for i in (1..pad_bits).rev() {
        let j = rng.gen_range(0..=i);
        bitset.swap(i, j);
    }

    let mut padding = vec![0u8; padding_length];
    for (i, &bit) in bitset.iter().enumerate() {
        if bit == 1 {
            padding[i / 8] |= 1u8 << (i % 8);
        }
    }
    padding
}

// ============================================================================
// `simple-obfs` (`obfs: http` & `obfs: tls`) Stream Wrapper (Snell v1-v3 & SS)
// ============================================================================

/// Surge 6.4.4 / `simple-obfs` exact TLS ClientHello layout:
/// - `0x0038` (56 bytes = 28 cipher suites) places `SessionTicket (0x0023)` payload at exact byte offset `0x8e`
/// - Followed by `server_name (0x0000)` and `0x42` (66 bytes) fixed trailing extensions.
fn build_simple_obfs_tls_client_hello(sni_host: &str, first_payload: &[u8]) -> Vec<u8> {
    const SURGE_OBFS_TLS_SUITES: [u8; 0x38] = [
        0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0, 0x2f,
        0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67, 0xc0, 0x0a,
        0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00, 0x9c, 0x00, 0x3d,
        0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
    ];
    const SURGE_OBFS_TLS_TAIL_EXTS: [u8; 0x42] = [
        // ec_point_formats (0x000b, 8B)
        0x00, 0x0b, 0x00, 0x04, 0x03, 0x00, 0x01, 0x02,
        // supported_groups (0x000a, 14B)
        0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18,
        // signature_algorithms (0x000d, 36B)
        0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e,
        0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05, 0x01, 0x05, 0x02, 0x05, 0x03,
        0x04, 0x01, 0x04, 0x02, 0x04, 0x03, 0x03, 0x01, 0x03, 0x02, 0x03, 0x03,
        0x02, 0x01, 0x02, 0x02, 0x02, 0x03,
        // encrypt_then_mac (0x0016, 4B)
        0x00, 0x16, 0x00, 0x00,
        // extended_master_secret (0x0017, 4B)
        0x00, 0x17, 0x00, 0x00,
    ];

    let trimmed_host = sni_host.trim();
    let host_bytes = if trimmed_host.is_empty() {
        b"www.bing.com".as_slice()
    } else {
        trimmed_host.as_bytes()
    };
    let ts = (SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()) as u32;
    let mut random32 = [0u8; 32];
    random32[0..4].copy_from_slice(&ts.to_be_bytes());
    rand::thread_rng().fill(&mut random32[4..]);
    let mut sess_id = [0u8; 32];
    rand::thread_rng().fill(&mut sess_id);

    let mut exts = Vec::with_capacity(4 + first_payload.len() + 9 + host_bytes.len() + SURGE_OBFS_TLS_TAIL_EXTS.len());
    // 0x0023 SessionTicket TLS (payload starts at record offset 0x8e)
    exts.extend_from_slice(&0x0023u16.to_be_bytes());
    exts.extend_from_slice(&(first_payload.len() as u16).to_be_bytes());
    exts.extend_from_slice(first_payload);
    // 0x0000 server_name
    if !host_bytes.is_empty() && host_bytes.len() <= 250 {
        let sni_list_len = 3 + host_bytes.len();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&((2 + sni_list_len) as u16).to_be_bytes());
        exts.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
        exts.extend_from_slice(host_bytes);
    }
    exts.extend_from_slice(&SURGE_OBFS_TLS_TAIL_EXTS);

    let mut ch_body = Vec::with_capacity(134 + exts.len());
    ch_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    ch_body.extend_from_slice(&random32);
    ch_body.push(32);
    ch_body.extend_from_slice(&sess_id);
    ch_body.extend_from_slice(&(SURGE_OBFS_TLS_SUITES.len() as u16).to_be_bytes()); // 0x0038
    ch_body.extend_from_slice(&SURGE_OBFS_TLS_SUITES);
    ch_body.extend_from_slice(&[0x01, 0x00]); // compression methods: null
    ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    ch_body.extend_from_slice(&exts);

    let hs_len = ch_body.len();
    let rec_len = 4 + hs_len;
    let mut record = Vec::with_capacity(5 + rec_len);
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&(rec_len as u16).to_be_bytes());
    record.push(0x01); // ClientHello
    record.push(((hs_len >> 16) & 0xff) as u8);
    record.extend_from_slice(&((hs_len & 0xffff) as u16).to_be_bytes());
    record.extend_from_slice(&ch_body);
    debug_assert_eq!(&record[0x8e..0x8e + first_payload.len()], first_payload);
    record
}

const MAX_SIMPLE_OBFS_HTTP_HDR_BYTES: usize = 16384;

pub struct SimpleObfsStream {
    inner: BoxedByteStream,
    is_tls: bool,
    host: String,
    uri: String,
    port: u16,
    first_tx_done: bool,
    first_rx_stripped: bool,
    http_scan_cursor: usize,
    rx_raw: Vec<u8>,
    rx_plain: Vec<u8>,
    rx_pos: usize,
    tx_buf: Vec<u8>,
    tx_pos: usize,
}

impl SimpleObfsStream {
    pub fn new(inner: BoxedByteStream, is_tls: bool, host: &str, port: u16) -> Self {
        Self::new_with_uri(inner, is_tls, host, None, port)
    }

    pub fn new_with_uri(
        inner: BoxedByteStream,
        is_tls: bool,
        host: &str,
        uri: Option<&str>,
        port: u16,
    ) -> Self {
        let clean: String = host
            .trim()
            .chars()
            .filter(|c| !c.is_control() && !c.is_whitespace())
            .collect();
        let raw_uri: String = uri
            .unwrap_or("/")
            .trim()
            .chars()
            .filter(|c| !c.is_control() && !c.is_whitespace())
            .collect();
        let norm_uri = if raw_uri.is_empty() {
            "/".to_string()
        } else if raw_uri.starts_with('/') {
            raw_uri
        } else {
            format!("/{raw_uri}")
        };
        Self {
            inner,
            is_tls,
            host: if clean.is_empty() {
                "www.bing.com".to_string()
            } else {
                clean.to_string()
            },
            uri: norm_uri,
            port,
            first_tx_done: false,
            first_rx_stripped: false,
            http_scan_cursor: 0,
            rx_raw: Vec::with_capacity(16384),
            rx_plain: Vec::with_capacity(16384),
            rx_pos: 0,
            tx_buf: Vec::with_capacity(16420),
            tx_pos: 0,
        }
    }

    fn drain_tls_obfs_rx(&mut self) -> io::Result<()> {
        while self.rx_raw.len() >= 5 {
            let rtype = self.rx_raw[0];
            let rlen = u16::from_be_bytes([self.rx_raw[3], self.rx_raw[4]]) as usize;
            if self.rx_raw.len() < 5 + rlen {
                break;
            }
            if !self.first_rx_stripped && rtype == 0x16 {
                // ServerHello (0x16): skip record!
                self.rx_raw.drain(..5 + rlen);
                continue;
            }
            if !self.first_rx_stripped && rtype == 0x14 {
                // ChangeCipherSpec (0x14): in `simple-obfs` tls, ServerHello is followed by `[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]`
                // and then `[0x16, 0x03, 0x03, len(2B), first_payload]` (or `0x17` AppData)!
                self.rx_raw.drain(..5 + rlen);
                self.first_rx_stripped = true;
                continue;
            }
            if rtype == 0x17 || (self.first_rx_stripped && rtype == 0x16) {
                self.first_rx_stripped = true;
                self.rx_plain.extend_from_slice(&self.rx_raw[5..5 + rlen]);
                self.rx_raw.drain(..5 + rlen);
            } else {
                self.rx_raw.drain(..5 + rlen);
            }
        }
        Ok(())
    }
}

impl AsyncRead for SimpleObfsStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.is_tls {
                self.drain_tls_obfs_rx()?;
            } else if !self.first_rx_stripped {
                let this = &mut *self;
                let scan_from = this.http_scan_cursor;
                if let Some(rel) = this.rx_raw[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdr_end = scan_from + rel + 4;
                    if hdr_end > MAX_SIMPLE_OBFS_HTTP_HDR_BYTES {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "simple-obfs HTTP response header exceeds 16 KiB limit",
                        )));
                    }
                    this.rx_plain.extend_from_slice(&this.rx_raw[hdr_end..]);
                    this.rx_raw.clear();
                    this.http_scan_cursor = 0;
                    this.first_rx_stripped = true;
                } else if this.rx_raw.len() > MAX_SIMPLE_OBFS_HTTP_HDR_BYTES {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "simple-obfs HTTP response header exceeds 16 KiB limit",
                    )));
                } else {
                    this.http_scan_cursor = this.rx_raw.len().saturating_sub(3);
                }
            } else if !self.rx_raw.is_empty() {
                let this = &mut *self;
                this.rx_plain.extend_from_slice(&this.rx_raw);
                this.rx_raw.clear();
            }

            if self.rx_pos < self.rx_plain.len() {
                let avail = &self.rx_plain[self.rx_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                self.rx_pos += n;
                if self.rx_pos == self.rx_plain.len() {
                    self.rx_plain.clear();
                    self.rx_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            let mut tmp = [0u8; 32768];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    if self.rx_raw.len().saturating_add(filled.len()) > 512 * 1024 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Snell stream frame buffer overflow",
                        )));
                    }
                    self.rx_raw.extend_from_slice(filled);
                }
                other => return other,
            }
        }
    }
}

impl AsyncWrite for SimpleObfsStream {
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
        if !self.first_tx_done {
            self.first_tx_done = true;
            if self.is_tls {
                self.tx_buf = build_simple_obfs_tls_client_hello(&self.host, &src[..take]);
            } else {
                let mut key_rnd = [0u8; 16];
                rand::thread_rng().fill(&mut key_rnd);
                let ws_key = base64::engine::general_purpose::STANDARD.encode(key_rnd);
                let host_hdr = if self.port == 80 || self.port == 0 {
                    self.host.clone()
                } else {
                    format!("{}:{}", self.host, self.port)
                };
                let head = format!(
                    "GET {} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: curl/7.88.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nContent-Length: {}\r\n\r\n",
                    self.uri, take
                );
                self.tx_buf.extend_from_slice(head.as_bytes());
                self.tx_buf.extend_from_slice(&src[..take]);
            }
        } else if self.is_tls {
            self.tx_buf.extend_from_slice(&[0x17, 0x03, 0x03]);
            self.tx_buf.extend_from_slice(&(take as u16).to_be_bytes());
            self.tx_buf.extend_from_slice(&src[..take]);
        } else {
            self.tx_buf.extend_from_slice(&src[..take]);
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
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub fn wrap_simple_obfs_if_configured(
    inner: BoxedByteStream,
    obfs_mode: Option<&str>,
    obfs_host: Option<&str>,
    server_port: u16,
) -> BoxedByteStream {
    wrap_simple_obfs_if_configured_ext(inner, obfs_mode, obfs_host, None, server_port)
}

pub fn wrap_simple_obfs_if_configured_ext(
    inner: BoxedByteStream,
    obfs_mode: Option<&str>,
    obfs_host: Option<&str>,
    obfs_uri: Option<&str>,
    server_port: u16,
) -> BoxedByteStream {
    let mode = obfs_mode.unwrap_or("").trim().to_ascii_lowercase();
    match mode.as_str() {
        "http" | "simple_obfs_http" => Box::new(SimpleObfsStream::new_with_uri(
            inner,
            false,
            obfs_host.unwrap_or("www.bing.com"),
            obfs_uri,
            server_port,
        )),
        "tls" | "simple_obfs_tls" => Box::new(SimpleObfsStream::new_with_uri(
            inner,
            true,
            obfs_host.unwrap_or("www.bing.com"),
            None,
            server_port,
        )),
        _ => inner,
    }
}

// ============================================================================
// Snell `v6` PSK-Derived Shaping Profile (`MetaCubeX/mihomo/transport/snell/v6*.go`)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SnellV6Mode {
    Default,
    Unshaped,
    UnsafeRaw,
}

impl SnellV6Mode {
    pub fn parse_opt(raw: Option<&str>) -> Self {
        match raw.unwrap_or("").trim().to_ascii_lowercase().as_str() {
            "unshaped" => Self::Unshaped,
            "unsafe-raw" | "unsaferaw" | "raw" => Self::UnsafeRaw,
            _ => Self::Default,
        }
    }
}

const V6_GOLDEN_GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;
const V6_LABEL_PADDING: u32 = 0;
const V6_LABEL_BIT_PERCENT: u32 = 1;
const V6_LABEL_MOTIF: u32 = 2;
const V6_LABEL_MIX_OFFSET: u32 = 3;
const V6_LABEL_SALT: u32 = 3;
const V6_LABEL_PROFILE_ID: u32 = 5;
const V6_LABEL_GENERATOR: u32 = 6;
const V6_LABEL_PAD_MIN: u32 = 7;
const V6_LABEL_PAD_MAX: u32 = 8;
const V6_LABEL_PAD_COUNT: u32 = 9;
const V6_LABEL_PAD_INTERVAL: u32 = 10;
const V6_LABEL_SMALL_LIMIT: u32 = 11;
const V6_LABEL_BIT_MIN: u32 = 12;
const V6_LABEL_BIT_MAX: u32 = 13;
const V6_LABEL_PREFIX_MIN: u32 = 14;
const V6_LABEL_PREFIX_MAX: u32 = 15;
const V6_LABEL_MIX_MODE: u32 = 16;
const V6_LABEL_MIX_ROUNDS: u32 = 17;
const V6_LABEL_MIX_STRIDE: u32 = 18;
const V6_LABEL_MIX_OFFSET_BASE: u32 = 19;
const V6_LABEL_MIX_BLOCK: u32 = 20;
const V6_LABEL_CHUNK_POLICY: u32 = 21;
const V6_LABEL_CHUNK_INITIAL: u32 = 22;
const V6_LABEL_CHUNK_FIRST_CAP: u32 = 22;
const V6_LABEL_CHUNK_MAX: u32 = 23;
const V6_LABEL_CHUNK_STEP: u32 = 24;
const V6_LABEL_CHUNK_JITTER: u32 = 25;
const V6_LABEL_CHUNK_BUCKET: u32 = 26;
const V6_LABEL_IDLE_RESET: u32 = 27;
const V6_LABEL_WRITE_POLICY: u32 = 28;
const V6_LABEL_WRITE_FIRST: u32 = 29;
const V6_LABEL_WRITE_BUCKET: u32 = 30;
const V6_LABEL_WRITE_SEQ: u32 = 31;
const V6_LABEL_WRITE_JITTER: u32 = 32;
const V6_LABEL_RECORD_PREFIX: u32 = 33;
const V6_LABEL_PAYLOAD_PAD: u32 = 34;
const V6_LABEL_WRITE_TARGET: u32 = 35;
const V6_LABEL_WRITE_JITTER_V: u32 = 36;
const V6_LABEL_WRITE_NEXT: u32 = 37;
const V6_LABEL_CHUNK_SIZE: u32 = 38;
const V6_LABEL_CHUNK_JITTER_V: u32 = 39;

const V6_HANDSHAKE_DOMAIN: u32 = 0x7053;
const V6_MIX_HANDSHAKE_DOMAIN: u32 = 0x51a7;
const V6_CHUNK_INITIAL_DOMAIN: u32 = 0xf17c;

const V6_NS_SEED_PROFILE: u64 = 0xb46c_2e7d_9a15_38f1;
const V6_NS_SEED_PREFIX: u64 = 0x5d92_17c0_83e6_4ab9;
const V6_NS_SEED_MOTIF: u64 = 0xa71f_0c54_d839_6e2b;
const V6_NS_SEED_SALT: u64 = 0x3e8a_91b5_2740_f6cd;
const V6_NS_SEED_MIX: u64 = 0xc9f4_260b_7d1e_835a;
const V6_NS_SEED_CHUNK: u64 = 0x62d0_b5e1_9c4a_783f;
const V6_NS_SEED_WRITE: u64 = 0x917b_3c48_e6a2_05d4;

const V6_DOMAIN_MUL: u64 = 0xd6e8_feb8_6659_fd93;
const V6_NAMESPACE_ADD: u64 = 0xa076_1d64_78bd_642f;
const V6_COEF_B: u64 = 0x5899_65cc_7537_4cc3;
const V6_ADD_B: u64 = 0x33a2_13ec_50ff_e2e9;
const V6_COEF_A: u64 = 0xe703_7ed1_a0b4_28db;
const V6_ADD_A: u64 = 0x8f39_07f7_b2b8_0c35;
const V6_SALT_NS_XOR: u64 = 0xdaa6_6d2c_7ddf_743f;
const V6_MAX_EXTRA_PADDING: usize = 0x02da;
const V6_MAX_PAYLOAD: usize = 0xffff;

const V6_PROFILE_SEED: [u8; 24] = [
    0x8d, 0x41, 0xa7, 0x13, 0x5c, 0xe2, 0x09, 0xbb, 0x70, 0x2f, 0xd6, 0x94,
    0x33, 0x18, 0xc0, 0x6e, 0x4a, 0x91, 0x25, 0xfd, 0xb8, 0x03, 0x77, 0xac,
];

const V6_BIT_ROTATE_TABLE: [u8; 128] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
    0x03, 0x05, 0x09, 0x11, 0x21, 0x41, 0x81, 0x06, 0x0a, 0x12, 0x22, 0x42, 0x82, 0x0c, 0x18, 0x24,
    0x07, 0x0b, 0x13, 0x23, 0x43, 0x83, 0x0d, 0x19, 0x31, 0x61, 0xc1, 0x0e, 0x1c, 0x38, 0x70, 0xe0,
    0x0f, 0x17, 0x27, 0x47, 0x87, 0x1b, 0x33, 0x63, 0xc3, 0x1d, 0x39, 0x71, 0xe1, 0x3c, 0x78, 0xf0,
    0xf8, 0xf4, 0xec, 0xdc, 0xbc, 0x7c, 0xf2, 0xe6, 0xce, 0x9e, 0x3e, 0xf1, 0xe3, 0xc7, 0x8f, 0x1f,
    0xfc, 0xfa, 0xf6, 0xee, 0xde, 0xbe, 0x7e, 0xf9, 0xf5, 0xed, 0xdd, 0xbd, 0x7d, 0xf3, 0xe7, 0xdb,
    0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f, 0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f,
];

#[inline]
fn v6_splitmix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    x
}

#[inline]
fn v6_prf32_fold(namespace: u64, label: u32, a: u64, b: u64) -> u32 {
    let x = namespace
        ^ b.wrapping_mul(V6_COEF_B).wrapping_add(V6_ADD_B)
        ^ (label as u64).wrapping_mul(V6_GOLDEN_GAMMA)
        ^ a.wrapping_mul(V6_COEF_A).wrapping_add(V6_ADD_A);
    let y = v6_splitmix64(x);
    (y ^ (y >> 32)) as u32
}

#[inline]
fn v6_pick(raw: u32, lo: usize, hi: usize) -> usize {
    let span = (hi - lo + 1) as u64;
    lo + ((raw as u64) % span) as usize
}

#[inline]
fn v6_pick_u32(raw: u32, lo: u32, hi: u32) -> u32 {
    let span = (hi - lo) as u64 + 1;
    lo + ((raw as u64) % span) as u32
}

#[derive(Clone, Copy)]
struct SnellV6Namespaces {
    profile: u64,
    prefix: u64,
    motif: u64,
    salt: u64,
    mix: u64,
    chunk: u64,
    write: u64,
}

fn v6_derive_namespace(secret: &[u8; 32], label: u32, seed_const: u64) -> u64 {
    let s0 = u64::from_le_bytes(secret[0..8].try_into().unwrap());
    let s1 = u64::from_le_bytes(secret[8..16].try_into().unwrap());
    let s2 = u64::from_le_bytes(secret[16..24].try_into().unwrap());
    let s3 = u64::from_le_bytes(secret[24..32].try_into().unwrap());
    let mixed = (label as u64).wrapping_mul(V6_DOMAIN_MUL)
        ^ seed_const.wrapping_add(V6_NAMESPACE_ADD)
        ^ s0
        ^ s1.wrapping_add(V6_GOLDEN_GAMMA)
        ^ s2.rotate_left(17)
        ^ s3.rotate_right(11);
    v6_splitmix64(mixed)
}

impl SnellV6Namespaces {
    fn new(secret: &[u8; 32]) -> Self {
        Self {
            profile: v6_derive_namespace(secret, V6_LABEL_PROFILE_ID, V6_NS_SEED_PROFILE),
            prefix: v6_derive_namespace(secret, V6_LABEL_PADDING, V6_NS_SEED_PREFIX),
            motif: v6_derive_namespace(secret, V6_LABEL_MOTIF, V6_NS_SEED_MOTIF),
            salt: v6_derive_namespace(secret, V6_LABEL_SALT, V6_NS_SEED_SALT),
            mix: v6_derive_namespace(secret, V6_LABEL_MIX_MODE, V6_NS_SEED_MIX),
            chunk: v6_derive_namespace(secret, V6_LABEL_CHUNK_POLICY, V6_NS_SEED_CHUNK),
            write: v6_derive_namespace(secret, V6_LABEL_WRITE_POLICY, V6_NS_SEED_WRITE),
        }
    }

    fn for_label(&self, label: u32) -> u64 {
        match label {
            V6_LABEL_PADDING
            | V6_LABEL_BIT_PERCENT
            | V6_LABEL_PREFIX_MIN
            | V6_LABEL_PREFIX_MAX
            | V6_LABEL_RECORD_PREFIX
            | V6_LABEL_PAYLOAD_PAD => self.prefix,
            V6_LABEL_MOTIF => self.motif,
            V6_LABEL_MIX_OFFSET
            | V6_LABEL_MIX_MODE
            | V6_LABEL_MIX_ROUNDS
            | V6_LABEL_MIX_STRIDE
            | V6_LABEL_MIX_OFFSET_BASE
            | V6_LABEL_MIX_BLOCK => self.mix,
            V6_LABEL_CHUNK_POLICY
            | V6_LABEL_CHUNK_INITIAL
            | V6_LABEL_CHUNK_MAX
            | V6_LABEL_CHUNK_STEP
            | V6_LABEL_CHUNK_JITTER
            | V6_LABEL_CHUNK_BUCKET
            | V6_LABEL_CHUNK_SIZE
            | V6_LABEL_CHUNK_JITTER_V => self.chunk,
            V6_LABEL_WRITE_POLICY
            | V6_LABEL_WRITE_FIRST
            | V6_LABEL_WRITE_BUCKET
            | V6_LABEL_WRITE_SEQ
            | V6_LABEL_WRITE_JITTER
            | V6_LABEL_WRITE_TARGET
            | V6_LABEL_WRITE_JITTER_V
            | V6_LABEL_WRITE_NEXT => self.write,
            _ => self.profile,
        }
    }

    #[inline]
    fn prf32(&self, label: u32, a: u32, b: u32) -> u32 {
        v6_prf32_fold(self.for_label(label), label, a as u64, b as u64)
    }

    #[inline]
    fn prf_static(&self, label: u32, domain: u32) -> u32 {
        v6_prf32_fold(self.for_label(label), label, 0, domain as u64)
    }

    fn prf_bytes(&self, label: u32, a: u32, output: &mut [u8]) {
        let mut seed = self.for_label(label)
            ^ (a as u64).wrapping_mul(V6_DOMAIN_MUL).wrapping_add(0xb57d_e1f3_f82c_b33f)
            ^ (label as u64).wrapping_mul(0xa24b_aed4_963e_e407)
            ^ (output.len() as u64).wrapping_mul(0x1656_67b1_9e37_79f9).wrapping_add(0x0d4c_d3e7_b14a_36d7);
        let mut offset = 0usize;
        while offset < output.len() {
            seed = seed.wrapping_add(V6_GOLDEN_GAMMA);
            let block = v6_splitmix64(seed);
            let mut shift = 0u32;
            while shift < 64 && offset < output.len() {
                output[offset] = (block >> shift) as u8;
                offset += 1;
                shift += 8;
            }
        }
    }
}

#[derive(Clone)]
pub struct SnellV6Profile {
    namespaces: SnellV6Namespaces,
    generator: u32,
    pad_min: usize,
    pad_max: usize,
    pad_count: u32,
    pad_interval: u32,
    small_limit: usize,
    bit_min: u32,
    bit_max: u32,
    prefix_min_record: usize,
    prefix_max_record: usize,
    mix_mode: u32,
    mix_rounds: u32,
    mix_stride: usize,
    mix_offset_base: usize,
    mix_block: usize,
    chunk_policy: u32,
    chunk_initial: usize,
    first_record_cap: usize,
    chunk_max: usize,
    chunk_step: usize,
    chunk_jitter: usize,
    idle_reset_sec: i64,
    write_policy: u32,
    write_first: u32,
    chunk_buckets: [usize; 8],
    write_buckets: [usize; 8],
    write_seq: [usize; 8],
    write_jitter: usize,
    write_jitter_pct: usize,
    g1: usize,
    g2: usize,
    g3: usize,
    g4: usize,
    g5: usize,
    g6: usize,
    pub salt_block_len: usize,
    mix_stride_handshake: u8,
    mix_rounds_handshake: u8,
}

impl SnellV6Profile {
    pub fn derive(psk: &[u8]) -> Self {
        type Blake2b256 = Blake2b<Blake2U32>;
        let mut hasher = Blake2b256::new();
        hasher.update(V6_PROFILE_SEED);
        hasher.update(psk);
        let secret: [u8; 32] = hasher.finalize().into();
        let ns = SnellV6Namespaces::new(&secret);

        let pad_min = v6_pick(ns.prf_static(V6_LABEL_PAD_MIN, 0), 0x18, 0xa0);
        let pad_max = (pad_min + v6_pick(ns.prf_static(V6_LABEL_PAD_MAX, 0), 0xa0, 0x3c0)).min(V6_MAX_EXTRA_PADDING);

        let mut prefix_min_hs = v6_pick(ns.prf_static(V6_LABEL_PREFIX_MIN, V6_HANDSHAKE_DOMAIN), 0x10, 0x60);
        let prefix_max_hs =
            (prefix_min_hs + v6_pick(ns.prf_static(V6_LABEL_PREFIX_MAX, V6_HANDSHAKE_DOMAIN), 0x10, 0xa0)).min(0x80);
        prefix_min_hs = prefix_min_hs.min(prefix_max_hs);
        let salt_prefix_len =
            v6_pick(ns.prf_static(V6_LABEL_RECORD_PREFIX, V6_HANDSHAKE_DOMAIN), prefix_min_hs, prefix_max_hs);
        let salt_block_len = 16 + salt_prefix_len;

        let mix_rounds_hs = v6_pick_u32(ns.prf_static(V6_LABEL_MIX_ROUNDS, V6_MIX_HANDSHAKE_DOMAIN), 1, 4) as u8;
        let mix_stride_hs = v6_pick(ns.prf_static(V6_LABEL_MIX_STRIDE, V6_MIX_HANDSHAKE_DOMAIN), 0x11, 0xfb) as u8;

        let mut prefix_min_record = v6_pick(ns.prf_static(V6_LABEL_PREFIX_MIN, 0), 0x08, 0x50);
        let prefix_max_record =
            (prefix_min_record + v6_pick(ns.prf_static(V6_LABEL_PREFIX_MAX, 0), 0x10, 0xa0)).min(0x80);
        prefix_min_record = prefix_min_record.min(prefix_max_record);

        let chunk_initial = v6_pick(ns.prf_static(V6_LABEL_CHUNK_INITIAL, 0), 0x200, 0x05b4).clamp(0x60, 0x05b4);
        let first_record_cap = v6_pick(ns.prf_static(V6_LABEL_CHUNK_FIRST_CAP, V6_CHUNK_INITIAL_DOMAIN), 0x100, 0x300)
            .min(chunk_initial.min(0x300))
            .max(0x100);
        let chunk_max = v6_pick(ns.prf_static(V6_LABEL_CHUNK_MAX, 0), 0x2000, 0x3fff).max(chunk_initial);

        let mut chunk_buckets = [0usize; 8];
        let mut write_buckets = [0usize; 8];
        let mut write_seq = [0usize; 8];
        for index in 0..8usize {
            chunk_buckets[index] = v6_pick(ns.prf_static(V6_LABEL_CHUNK_BUCKET, index as u32), 0x1000, chunk_max);
            write_buckets[index] = v6_pick(ns.prf_static(V6_LABEL_WRITE_BUCKET, index as u32), 0x140, 0x05b4);
            write_seq[index] = v6_pick(ns.prf_static(V6_LABEL_WRITE_SEQ, index as u32), 0x168, 0x05b4);
        }

        Self {
            namespaces: ns,
            generator: ns.prf_static(V6_LABEL_GENERATOR, 0) & 3,
            pad_min,
            pad_max,
            pad_count: v6_pick_u32(ns.prf_static(V6_LABEL_PAD_COUNT, 0), 2, 8),
            pad_interval: v6_pick_u32(ns.prf_static(V6_LABEL_PAD_INTERVAL, 0), 2, 0x0b),
            small_limit: v6_pick(ns.prf_static(V6_LABEL_SMALL_LIMIT, 0), 0x60, 0x300),
            bit_min: v6_pick_u32(ns.prf_static(V6_LABEL_BIT_MIN, 0), 0x18, 0x29),
            bit_max: v6_pick_u32(ns.prf_static(V6_LABEL_BIT_MAX, 0), 0x3a, 0x4c),
            prefix_min_record,
            prefix_max_record,
            mix_mode: ns.prf_static(V6_LABEL_MIX_MODE, 0) % 3,
            mix_rounds: v6_pick_u32(ns.prf_static(V6_LABEL_MIX_ROUNDS, 0), 1, 3),
            mix_stride: v6_pick(ns.prf_static(V6_LABEL_MIX_STRIDE, 0), 2, 13),
            mix_offset_base: v6_pick(ns.prf_static(V6_LABEL_MIX_OFFSET_BASE, 0), 0, 15),
            mix_block: v6_pick(ns.prf_static(V6_LABEL_MIX_BLOCK, 0), 8, 0x40),
            chunk_policy: ns.prf_static(V6_LABEL_CHUNK_POLICY, 0) % 3,
            chunk_initial,
            first_record_cap,
            chunk_max,
            chunk_step: v6_pick(ns.prf_static(V6_LABEL_CHUNK_STEP, 0), 0x400, 0x1000).min(0x0b68),
            chunk_jitter: v6_pick(ns.prf_static(V6_LABEL_CHUNK_JITTER, 0), 0x10, 0xc0).min(0x0b6),
            idle_reset_sec: v6_pick(ns.prf_static(V6_LABEL_IDLE_RESET, 0), 0x0c, 0x5a) as i64,
            write_policy: ns.prf_static(V6_LABEL_WRITE_POLICY, 0) % 3,
            write_first: v6_pick_u32(ns.prf_static(V6_LABEL_WRITE_FIRST, 0), 4, 8),
            chunk_buckets,
            write_buckets,
            write_seq,
            write_jitter: v6_pick(ns.prf_static(V6_LABEL_WRITE_JITTER, 0), 0x08, 0x60),
            write_jitter_pct: v6_pick(ns.prf_static(V6_LABEL_WRITE_POLICY, 0x504c), 8, 0x30),
            g1: v6_pick(ns.prf_static(V6_LABEL_GENERATOR, 1), 0x18, 0x80),
            g2: v6_pick(ns.prf_static(V6_LABEL_GENERATOR, 2), 0x10, 0x60),
            g3: v6_pick(ns.prf_static(V6_LABEL_GENERATOR, 3), 0x10, 0x60),
            g4: v6_pick(ns.prf_static(V6_LABEL_GENERATOR, 4), 0x00, 0x09),
            g5: v6_pick(ns.prf_static(V6_LABEL_GENERATOR, 5), 0x01, 0x08),
            g6: v6_pick(ns.prf_static(V6_LABEL_GENERATOR, 6), 0x07, 0x17),
            salt_block_len,
            mix_stride_handshake: mix_stride_hs,
            mix_rounds_handshake: mix_rounds_hs,
        }
    }

    pub fn record_prefix_len(&self, seq: u32) -> usize {
        v6_pick(
            self.namespaces.prf32(V6_LABEL_RECORD_PREFIX, seq, 0),
            self.prefix_min_record,
            self.prefix_max_record,
        )
    }

    pub fn chunk_payload_limit(&self, seq: u32, mut chunk_size: usize) -> usize {
        if chunk_size == 0 {
            chunk_size = self.chunk_initial;
        }
        match self.chunk_policy {
            1 => {
                let idx = (self.namespaces.prf32(V6_LABEL_CHUNK_SIZE, seq, chunk_size as u32) as usize)
                    % self.chunk_buckets.len();
                chunk_size = self.chunk_buckets[idx];
            }
            2 => {
                let raw_jitter = self.namespaces.prf32(V6_LABEL_CHUNK_JITTER_V, seq, chunk_size as u32) as isize;
                let span = (self.chunk_jitter * 2 + 1) as isize;
                let signed = (raw_jitter % span) - (self.chunk_jitter as isize);
                chunk_size = ((chunk_size as isize) + signed).max(1) as usize;
            }
            _ => {}
        }
        chunk_size.min(self.chunk_max).max(0x40)
    }

    pub fn next_chunk_size(&self, chunk_size: usize) -> usize {
        if chunk_size == 0 {
            return self.chunk_initial;
        }
        (chunk_size + self.chunk_step).min(self.chunk_max)
    }

    fn write_target(&self, seq: u32, frame_len: usize) -> usize {
        if frame_len > 0x05b3 {
            return frame_len.min(0xffff);
        }
        let mut target_len = if seq < self.write_first {
            self.write_seq[seq as usize]
        } else {
            let idx = (self.namespaces.prf32(V6_LABEL_WRITE_TARGET, seq, frame_len as u32) as usize)
                % self.write_buckets.len();
            self.write_buckets[idx]
        };
        if self.write_policy == 2 {
            let raw_jitter = self.namespaces.prf32(V6_LABEL_WRITE_JITTER_V, seq, 0) as isize;
            let span = (self.write_jitter * 2 + 1) as isize;
            let jitter = (raw_jitter % span) - (self.write_jitter as isize);
            target_len = ((target_len as isize) + jitter).max(1) as usize;
        }
        let spread = V6_MAX_EXTRA_PADDING.min(((frame_len as u64) * (self.write_jitter_pct as u64) / 100) as usize);
        if (self.namespaces.prf32(V6_LABEL_WRITE_TARGET, seq, spread as u32) & 1) == 0 {
            target_len = (target_len + spread).min(0xffff);
        } else {
            let half_spread = spread >> 1;
            if target_len > half_spread {
                target_len -= half_spread;
            }
        }
        while frame_len > target_len {
            let idx = (self.namespaces.prf32(V6_LABEL_WRITE_NEXT, seq, target_len as u32) as usize)
                % self.write_buckets.len();
            let mut next_len = self.write_buckets[idx];
            if next_len <= target_len {
                next_len = target_len + self.pad_max;
                if next_len > 0xffff {
                    return 0xffff;
                }
            }
            target_len = next_len;
        }
        target_len
    }

    fn first_record_padding_len(
        &self,
        padding_len: usize,
        prefix_len: usize,
        salt_prefix_len: usize,
        payload_len: usize,
    ) -> usize {
        let overhead_len = salt_prefix_len + prefix_len + padding_len;
        let threshold_input = if payload_len == 0 {
            payload_len + 0x27
        } else {
            payload_len + 0x37
        };
        let threshold = ((threshold_input * 25 + 0x4a) / 75).max(0xc0);
        if overhead_len >= threshold {
            return padding_len;
        }
        let mut target_padding_len = threshold - salt_prefix_len - prefix_len;
        let max_padding_len = self.pad_max + V6_MAX_EXTRA_PADDING;
        if max_padding_len <= target_padding_len {
            target_padding_len = max_padding_len;
        }
        if target_padding_len > 0xfffe {
            return padding_len;
        }
        target_padding_len
    }

    pub fn padding_len(
        &self,
        seq: u32,
        payload_len: usize,
        prefix_len: usize,
        salt_prefix_len: usize,
        total_len: usize,
    ) -> usize {
        let mut pad_len = 0usize;
        if seq < self.pad_count
            || (payload_len > 0 && payload_len <= self.small_limit)
            || (self.pad_interval > 0 && seq % self.pad_interval == 0)
        {
            pad_len = v6_pick(
                self.namespaces.prf32(V6_LABEL_PAYLOAD_PAD, seq, payload_len as u32),
                self.pad_min,
                self.pad_max,
            );
        }
        let payload_tag_len = if payload_len > 0 { 16 } else { 0 };
        let frame_len = total_len + prefix_len + 23 + pad_len + payload_len + payload_tag_len;
        let target_len = self.write_target(seq, frame_len);
        if target_len > frame_len {
            pad_len += (target_len - frame_len).min(V6_MAX_EXTRA_PADDING);
        }
        if total_len > 0 {
            pad_len = self.first_record_padding_len(pad_len, prefix_len, salt_prefix_len, payload_len);
        }
        pad_len.min(0xffff)
    }

    pub fn fill_padding(&self, seq: u32, output: &mut [u8]) {
        if output.is_empty() {
            return;
        }
        self.namespaces.prf_bytes(V6_LABEL_PADDING, seq, output);
        match self.generator {
            0 => {
                let bit_count = v6_pick_u32(
                    self.namespaces.prf32(V6_LABEL_BIT_PERCENT, seq, 0),
                    self.bit_min,
                    self.bit_max,
                );
                let mut rotate = 1usize;
                let scaled = (bit_count as usize) * 8;
                if scaled > 0x31 {
                    rotate = 7;
                    if scaled <= 0x02ed {
                        rotate = (scaled + 0x32) / 100;
                    }
                }
                let table_row = rotate.max(1);
                for (index, slot) in output.iter_mut().enumerate() {
                    let value = *slot;
                    let raw = (value as usize).wrapping_add(index) as u8;
                    let table_val = V6_BIT_ROTATE_TABLE[table_row * 16 + ((raw ^ value) & 0x0f) as usize];
                    *slot = table_val.rotate_left(((raw ^ (value >> 4)) & 7) as u32);
                }
            }
            1 => {
                let sum_g = self.g1 + self.g2 + self.g3;
                for (index, slot) in output.iter_mut().enumerate() {
                    let value = *slot;
                    let bucket = (value as usize) % sum_g;
                    *slot = if bucket < self.g1 {
                        v6_pick(((value as usize).wrapping_add(index) as u8) as u32, 0x20, 0x7e) as u8
                    } else if bucket < self.g1 + self.g2 {
                        v6_pick((((value as usize) ^ index) as u8) as u32, 0x80, 0xbf) as u8
                    } else {
                        v6_pick(((value as usize).wrapping_add(index.wrapping_mul(7)) as u8) as u32, 0xc0, 0xff) as u8
                    };
                }
            }
            2 => {
                for (index, slot) in output.iter_mut().enumerate() {
                    let value = *slot;
                    let low = (((value & 0x0f) as usize) + self.g4 + (index & 1)) % 10;
                    let high = ((value as usize) + ((index & 3) << 4) + 0x30) & 0xf0;
                    *slot = (high | low) as u8;
                }
            }
            _ => {
                let mut motif = [0u8; 32];
                self.namespaces.prf_bytes(V6_LABEL_MOTIF, seq, &mut motif);
                let motif_len = if self.g5 == 0 { 4 } else { self.g5 * 4 };
                let period = self.g6.max(5);
                let mut block_offset = 0usize;
                let mut motif_offset = 0usize;
                for (index, slot) in output.iter_mut().enumerate() {
                    let value = *slot;
                    if block_offset < period - 3 {
                        *slot = (((self.g5 + 3).wrapping_mul(index)) as u8) ^ motif[motif_offset % 32];
                    } else if block_offset < period - 1 {
                        *slot = 0x30 | (value % 10);
                    }
                    block_offset += 1;
                    if block_offset == period {
                        block_offset = 0;
                    }
                    motif_offset += 1;
                    if motif_offset == motif_len {
                        motif_offset = 0;
                    }
                }
            }
        }
    }

    fn shuffle_perm(&self, length: usize) -> Vec<u8> {
        let mut out: Vec<u8> = (0..length).map(|i| i as u8).collect();
        if length == 0 {
            return out;
        }
        let rounds = self.mix_rounds_handshake.max(1) as u32;
        for round in 0..rounds {
            let domain = V6_MIX_HANDSHAKE_DOMAIN.wrapping_add(round);
            for i in 0..length {
                let span = (length - i) as u64;
                let rdx = (i as u64).wrapping_mul(V6_COEF_B).wrapping_add(V6_ADD_B);
                let rdi = self.namespaces.salt ^ V6_SALT_NS_XOR;
                let rsi = (domain as u64).wrapping_mul(V6_COEF_A).wrapping_add(V6_ADD_A);
                let y = v6_splitmix64((rdx ^ rdi) ^ rsi);
                let raw = ((y ^ (y >> 32)) as u32) as u64;
                let j = i + ((raw % span) as usize);
                out.swap(i, j);
            }
        }
        out
    }

    #[inline]
    fn salt_mask(&self, index: u32) -> u8 {
        let prf = v6_prf32_fold(self.namespaces.salt, V6_LABEL_MOTIF, V6_MIX_HANDSHAKE_DOMAIN as u64, index as u64);
        (index as u8).wrapping_mul(self.mix_stride_handshake) ^ (prf as u8)
    }

    pub fn extract_salt(&self, block: &[u8]) -> [u8; 16] {
        let perm = self.shuffle_perm(block.len());
        let mut out = [0u8; 16];
        for i in 0..16usize {
            out[i] = self.salt_mask(i as u32) ^ block[perm[i] as usize];
        }
        out
    }

    pub fn write_salt_block(&self, salt: &[u8; 16], block: &mut [u8]) {
        let perm = self.shuffle_perm(block.len());
        for i in 0..16usize {
            block[perm[i] as usize] = self.salt_mask(i as u32) ^ salt[i];
        }
    }

    pub fn mix_padding_payload(&self, seq: u32, padding: &mut [u8], payload_cipher: &mut [u8]) {
        let n = padding.len().min(payload_cipher.len());
        if n == 0 {
            return;
        }
        for round in 0..self.mix_rounds {
            match self.mix_mode {
                0 => {
                    let stride = (self.mix_stride + (round as usize % 3)).max(1);
                    let mut off = if stride == 1 { 0 } else { self.mix_offset_base % stride };
                    while off < n {
                        std::mem::swap(&mut padding[off], &mut payload_cipher[off]);
                        off += stride;
                    }
                }
                1 => {
                    let block = self.mix_block;
                    let mut off = ((round as usize) & 1) * block;
                    while off + block <= n {
                        for i in off..off + block {
                            std::mem::swap(&mut padding[i], &mut payload_cipher[i]);
                        }
                        off += block * 2;
                    }
                }
                _ => {
                    let stride = (self.mix_stride + (round as usize % 3)).max(1);
                    let mut off = if stride == 1 {
                        0
                    } else {
                        (((self.namespaces.prf32(V6_LABEL_MIX_OFFSET, seq, round) as u64)
                            + (self.mix_offset_base as u64))
                            % (stride as u64)) as usize
                    };
                    while off < n {
                        std::mem::swap(&mut padding[off], &mut payload_cipher[off]);
                        off += stride;
                    }
                }
            }
        }
    }
}

static SNELL_V6_PROFILE_CACHE: OnceLock<SyncMutex<HashMap<[u8; 32], std::sync::Arc<SnellV6Profile>>>> = OnceLock::new();

pub fn get_cached_v6_profile(psk: &str) -> std::sync::Arc<SnellV6Profile> {
    let digest: [u8; 32] = Sha256::digest(psk.as_bytes()).into();
    let cache = SNELL_V6_PROFILE_CACHE.get_or_init(|| SyncMutex::new(HashMap::with_capacity(32)));
    if let Some(hit) = cache.lock().get(&digest) {
        return hit.clone();
    }
    let prof = std::sync::Arc::new(SnellV6Profile::derive(psk.as_bytes()));
    let mut g = cache.lock();
    if g.len() >= 128 {
        g.clear();
    }
    g.insert(digest, prof.clone());
    prof
}

// ============================================================================
// Multi-Version Snell Record Codecs (`v1`, `v2`, `v3`, `v4`, `v5`, `v6`)
// ============================================================================

#[derive(Clone)]
enum SnellRecordCipher {
    None,
    Aes128(Aes128Gcm),
    ChaCha(ChaCha20Poly1305),
}

impl SnellRecordCipher {
    fn seal_in_place_aad(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::None => Ok(()),
            Self::Aes128(c) => c
                .encrypt_in_place(Nonce::from_slice(nonce), aad, buf)
                .map_err(|_| io::Error::new(io::ErrorKind::Other, "Snell AES-128-GCM seal failed")),
            Self::ChaCha(c) => c
                .encrypt_in_place(ChaNonce::from_slice(nonce), aad, buf)
                .map_err(|_| io::Error::new(io::ErrorKind::Other, "Snell ChaCha20-Poly1305 seal failed")),
        }
    }

    fn open_in_place_aad(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::None => Ok(()),
            Self::Aes128(c) => c
                .decrypt_in_place(Nonce::from_slice(nonce), aad, buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Snell AES-128-GCM auth failed")),
            Self::ChaCha(c) => c
                .decrypt_in_place(ChaNonce::from_slice(nonce), aad, buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Snell ChaCha20-Poly1305 auth failed")),
        }
    }

    fn seal_in_place(&self, nonce: &[u8; 12], buf: &mut Vec<u8>) -> io::Result<()> {
        self.seal_in_place_aad(nonce, b"", buf)
    }

    fn open_in_place(&self, nonce: &[u8; 12], buf: &mut Vec<u8>) -> io::Result<()> {
        self.open_in_place_aad(nonce, b"", buf)
    }
}

pub struct SnellEncoder {
    version: u8,
    compat: SnellCompatFlavor,
    v6_mode: SnellV6Mode,
    v6_profile: Option<std::sync::Arc<SnellV6Profile>>,
    v6_seq: u32,
    v6_chunk_size: usize,
    v6_last_write_unix: i64,
    salt: [u8; 16],
    cipher: SnellRecordCipher,
    nonce: [u8; 12],
    salt_sent: bool,
    first_padding: usize,
    payload_limit: usize,
    last_write: Option<Instant>,
}

impl SnellEncoder {
    pub fn new(psk: &str, first_padding: usize) -> io::Result<Self> {
        Self::new_versioned(psk, 4, first_padding)
    }

    pub fn new_versioned(psk: &str, version: u8, first_padding: usize) -> io::Result<Self> {
        Self::new_full(psk, version, SnellV6Mode::Default, first_padding)
    }

    pub fn new_full(psk: &str, version: u8, v6_mode: SnellV6Mode, first_padding: usize) -> io::Result<Self> {
        Self::new_with_compat(psk, version, SnellCompatFlavor::Standard, v6_mode, first_padding)
    }

    pub fn new_with_compat(
        psk: &str,
        version: u8,
        compat: SnellCompatFlavor,
        v6_mode: SnellV6Mode,
        first_padding: usize,
    ) -> io::Result<Self> {
        let ver = version.clamp(1, 6);
        let mut salt = [0u8; 16];
        rand::thread_rng().fill(&mut salt);
        let cipher = if ver == 6 && v6_mode == SnellV6Mode::UnsafeRaw {
            SnellRecordCipher::None
        } else if ver == 1 {
            let mut key32 = snell_derive_key32_argon2id(psk, &salt)?;
            let c = SnellRecordCipher::ChaCha(ChaCha20Poly1305::new_from_slice(&key32).unwrap());
            key32.zeroize();
            c
        } else {
            let mut key16 = snell_derive_key16_for_flavor(psk, &salt, compat)?;
            let c = SnellRecordCipher::Aes128(Aes128Gcm::new_from_slice(&key16).unwrap());
            key16.zeroize();
            c
        };
        let v6_profile = if ver == 6 && v6_mode == SnellV6Mode::Default {
            Some(get_cached_v6_profile(psk))
        } else {
            None
        };
        let effective_pad = if (ver == 4 || ver == 5) && compat == SnellCompatFlavor::Standard {
            first_padding
        } else {
            0
        };
        Ok(Self {
            version: ver,
            compat,
            v6_mode,
            v6_profile,
            v6_seq: 0,
            v6_chunk_size: 0,
            v6_last_write_unix: 0,
            salt,
            cipher,
            nonce: [0u8; 12],
            salt_sent: false,
            first_padding: effective_pad,
            payload_limit: 0,
            last_write: None,
        })
    }

    #[inline]
    fn uses_shadowaead_18b_header(&self) -> bool {
        self.version < 4
            || matches!(
                self.compat,
                SnellCompatFlavor::Compat16Std32
                    | SnellCompatFlavor::Compat16Rfc16
                    | SnellCompatFlavor::Compat16Pool7
            )
    }

    #[inline]
    pub fn supports_zero_chunk_half_close(&self) -> bool {
        self.version == 2 || (self.version >= 4 && !self.uses_shadowaead_18b_header())
    }

    pub fn next_payload_limit(&mut self) -> usize {
        if self.uses_shadowaead_18b_header() {
            return SNELL_MAX_LENGTH;
        }
        if self.version == 6 {
            return match self.v6_mode {
                SnellV6Mode::Default => {
                    let prof = self.v6_profile.as_ref().unwrap();
                    let now_unix = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as i64;
                    if self.v6_last_write_unix == 0 || now_unix - self.v6_last_write_unix > prof.idle_reset_sec {
                        self.v6_chunk_size = prof.chunk_initial;
                    }
                    if self.v6_chunk_size == 0 {
                        self.v6_chunk_size = prof.chunk_initial;
                    }
                    let mut lim = prof.chunk_payload_limit(self.v6_seq, self.v6_chunk_size);
                    if self.v6_seq == 0 {
                        lim = lim.min(prof.first_record_cap);
                    }
                    self.v6_chunk_size = prof.next_chunk_size(self.v6_chunk_size);
                    self.v6_last_write_unix = now_unix;
                    lim.clamp(1, V6_MAX_PAYLOAD)
                }
                _ => V6_MAX_PAYLOAD,
            };
        }
        let now = Instant::now();
        let limit = match self.last_write {
            None => SNELL_V4_FRAME_SIZE
                .saturating_sub(55)
                .saturating_sub(self.first_padding)
                .max(256),
            Some(prev) if now.duration_since(prev) > Duration::from_secs(30) => SNELL_V4_FRAME_SIZE - 39,
            Some(_) => self.payload_limit.max(256),
        };
        self.last_write = Some(now);
        self.payload_limit = (limit + (SNELL_V4_FRAME_SIZE - 39)).min(SNELL_MAX_LENGTH);
        limit.min(SNELL_MAX_LENGTH)
    }

    pub fn encode_frame(&mut self, payload: &[u8]) -> io::Result<Vec<u8>> {
        if self.version == 6 && !self.uses_shadowaead_18b_header() {
            let plen = payload.len().min(V6_MAX_PAYLOAD);
            return match self.v6_mode {
                SnellV6Mode::UnsafeRaw => {
                    let mut out = Vec::with_capacity(7 + plen);
                    out.extend_from_slice(&[4, 0, 0, 0, 0, (plen >> 8) as u8, plen as u8]);
                    out.extend_from_slice(&payload[..plen]);
                    self.salt_sent = true;
                    Ok(out)
                }
                SnellV6Mode::Unshaped => {
                    let salt_len = if !self.salt_sent { 16 } else { 0 };
                    let body_ct_len = if plen > 0 { plen + 16 } else { 0 };
                    let mut out = Vec::with_capacity(salt_len + 23 + body_ct_len);
                    if !self.salt_sent {
                        out.extend_from_slice(&self.salt);
                        self.salt_sent = true;
                    }
                    let mut hdr = vec![4u8, 0, 0, 0, 0, (plen >> 8) as u8, plen as u8];
                    self.cipher.seal_in_place(&self.nonce, &mut hdr)?;
                    next_le_nonce(&mut self.nonce);
                    out.extend_from_slice(&hdr);
                    if plen > 0 {
                        let mut body = payload[..plen].to_vec();
                        self.cipher.seal_in_place(&self.nonce, &mut body)?;
                        next_le_nonce(&mut self.nonce);
                        out.extend_from_slice(&body);
                    }
                    Ok(out)
                }
                SnellV6Mode::Default => {
                    let prof = self.v6_profile.as_ref().unwrap().clone();
                    let seq = self.v6_seq;
                    let prefix_len = prof.record_prefix_len(seq);
                    let (salt_block_len, salt_prefix_len) = if !self.salt_sent {
                        (prof.salt_block_len, prof.salt_block_len - 16)
                    } else {
                        (0, 0)
                    };
                    let padding_len = prof.padding_len(seq, plen, prefix_len, salt_prefix_len, salt_block_len);
                    let body_ct_len = if plen > 0 { plen + 16 } else { 0 };
                    let mut out = Vec::with_capacity(salt_block_len + prefix_len + 23 + padding_len + body_ct_len);

                    if salt_block_len > 0 {
                        let mut block = vec![0u8; salt_block_len];
                        prof.fill_padding(0xffff_ffff, &mut block);
                        prof.write_salt_block(&self.salt, &mut block);
                        out.extend_from_slice(&block);
                        self.salt_sent = true;
                    }

                    let mut prefix = vec![0u8; prefix_len];
                    prof.fill_padding(seq, &mut prefix);
                    let mut hdr = vec![
                        4u8,
                        0,
                        0,
                        (padding_len >> 8) as u8,
                        padding_len as u8,
                        (plen >> 8) as u8,
                        plen as u8,
                    ];
                    self.cipher.seal_in_place_aad(&self.nonce, &prefix, &mut hdr)?;
                    next_le_nonce(&mut self.nonce);
                    out.extend_from_slice(&prefix);
                    out.extend_from_slice(&hdr);

                    let mut padding = vec![0u8; padding_len];
                    prof.fill_padding(seq, &mut padding);
                    if plen > 0 {
                        let mut body = payload[..plen].to_vec();
                        self.cipher.seal_in_place_aad(&self.nonce, &padding, &mut body)?;
                        next_le_nonce(&mut self.nonce);
                        prof.mix_padding_payload(seq, &mut padding, &mut body);
                        out.extend_from_slice(&padding);
                        out.extend_from_slice(&body);
                    } else if padding_len > 0 {
                        out.extend_from_slice(&padding);
                    }
                    self.v6_seq = self.v6_seq.wrapping_add(1);
                    Ok(out)
                }
            };
        }

        let max_enc = if self.uses_shadowaead_18b_header() {
            SNELL_MAX_LENGTH
        } else {
            SNELL_RX_MAX_FRAME
        };
        let plen = payload.len().min(max_enc);
        let salt_prefix = if !self.salt_sent { 16 } else { 0 };

        if self.uses_shadowaead_18b_header() {
            let body_ct_len = if plen > 0 { plen + 16 } else { 0 };
            let mut out = Vec::with_capacity(salt_prefix + 18 + body_ct_len);
            if !self.salt_sent {
                out.extend_from_slice(&self.salt);
                self.salt_sent = true;
            }
            let mut len_blk = (plen as u16).to_be_bytes().to_vec();
            self.cipher.seal_in_place(&self.nonce, &mut len_blk)?;
            next_le_nonce(&mut self.nonce);
            out.extend_from_slice(&len_blk);

            if plen > 0 {
                let mut body = payload[..plen].to_vec();
                self.cipher.seal_in_place(&self.nonce, &mut body)?;
                next_le_nonce(&mut self.nonce);
                out.extend_from_slice(&body);
            }
            return Ok(out);
        }

        // Snell v4 / v5: 7-byte encrypted header + `make_v4_padding` + `swap_padding`
        let pad = if !self.salt_sent && plen > 0 { self.first_padding } else { 0 };
        let body_ct_len = if plen > 0 { plen + 16 } else { 0 };

        let mut out = Vec::with_capacity(salt_prefix + 23 + pad + body_ct_len);
        if !self.salt_sent {
            out.extend_from_slice(&self.salt);
        }

        let mut hdr = vec![
            4u8,
            0,
            0,
            (pad >> 8) as u8,
            pad as u8,
            (plen >> 8) as u8,
            plen as u8,
        ];
        self.cipher.seal_in_place(&self.nonce, &mut hdr)?;
        next_le_nonce(&mut self.nonce);
        out.extend_from_slice(&hdr);

        if plen > 0 {
            let mut body = payload[..plen].to_vec();
            self.cipher.seal_in_place(&self.nonce, &mut body)?;
            next_le_nonce(&mut self.nonce);

            if pad > 0 {
                let mut pad_bytes = make_v4_padding(&body, pad);
                let limit = pad.min(body.len());
                let mut i = 0usize;
                while i < limit {
                    std::mem::swap(&mut pad_bytes[i], &mut body[i]);
                    i += 2;
                }
                out.extend_from_slice(&pad_bytes);
            }
            out.extend_from_slice(&body);
        }
        self.salt_sent = true;
        Ok(out)
    }
}

pub struct SnellDecoder {
    version: u8,
    compat: SnellCompatFlavor,
    v6_mode: SnellV6Mode,
    v6_profile: Option<std::sync::Arc<SnellV6Profile>>,
    v6_seq: u32,
    cipher: SnellRecordCipher,
    alt_compat_ciphers: Vec<SnellRecordCipher>,
    locked: bool,
    nonce: [u8; 12],
    pending_lens: Option<(usize, usize)>,
}

impl SnellDecoder {
    pub fn from_salt(psk: &str, salt16: &[u8; 16]) -> io::Result<Self> {
        Self::from_salt_versioned(psk, salt16, 4)
    }

    pub fn from_salt_versioned(psk: &str, salt16: &[u8; 16], version: u8) -> io::Result<Self> {
        Self::from_salt_full(psk, salt16, version, SnellV6Mode::Default)
    }

    pub fn new_v6_unsafe_raw() -> Self {
        Self {
            version: 6,
            compat: SnellCompatFlavor::Standard,
            v6_mode: SnellV6Mode::UnsafeRaw,
            v6_profile: None,
            v6_seq: 0,
            cipher: SnellRecordCipher::None,
            alt_compat_ciphers: Vec::new(),
            locked: true,
            nonce: [0u8; 12],
            pending_lens: None,
        }
    }

    pub fn from_salt_full(psk: &str, salt16: &[u8; 16], version: u8, v6_mode: SnellV6Mode) -> io::Result<Self> {
        Self::from_salt_with_compat(psk, salt16, version, SnellCompatFlavor::Standard, v6_mode)
    }

    pub fn from_salt_with_compat(
        psk: &str,
        salt16: &[u8; 16],
        version: u8,
        compat: SnellCompatFlavor,
        v6_mode: SnellV6Mode,
    ) -> io::Result<Self> {
        let ver = version.clamp(1, 6);
        if ver == 6 && compat == SnellCompatFlavor::Standard && v6_mode == SnellV6Mode::UnsafeRaw {
            return Ok(Self::new_v6_unsafe_raw());
        }
        let mut alt_compat_ciphers = Vec::new();
        let cipher = if ver == 1 {
            let mut key32 = snell_derive_key32_argon2id(psk, salt16)?;
            let c = SnellRecordCipher::ChaCha(ChaCha20Poly1305::new_from_slice(&key32).unwrap());
            key32.zeroize();
            c
        } else {
            let mut key16 = snell_derive_key16_for_flavor(psk, salt16, compat)?;
            let c = SnellRecordCipher::Aes128(Aes128Gcm::new_from_slice(&key16).unwrap());
            key16.zeroize();
            if matches!(
                compat,
                SnellCompatFlavor::Compat16Std32
                    | SnellCompatFlavor::Compat16Rfc16
                    | SnellCompatFlavor::Compat16Pool7
            ) {
                for cand in [
                    SnellCompatFlavor::Compat16Std32,
                    SnellCompatFlavor::Compat16Rfc16,
                    SnellCompatFlavor::Compat16Pool7,
                ] {
                    if cand != compat {
                        if let Ok(mut k) = snell_derive_key16_for_flavor(psk, salt16, cand) {
                            alt_compat_ciphers.push(SnellRecordCipher::Aes128(Aes128Gcm::new_from_slice(&k).unwrap()));
                            k.zeroize();
                        }
                    }
                }
            }
            c
        };
        let v6_profile = if ver == 6 && compat == SnellCompatFlavor::Standard && v6_mode == SnellV6Mode::Default {
            Some(get_cached_v6_profile(psk))
        } else {
            None
        };
        Ok(Self {
            version: ver,
            compat,
            v6_mode,
            v6_profile,
            v6_seq: 0,
            cipher,
            alt_compat_ciphers,
            locked: false,
            nonce: [0u8; 12],
            pending_lens: None,
        })
    }

    #[inline]
    fn uses_shadowaead_18b_header(&self) -> bool {
        self.version < 4
            || matches!(
                self.compat,
                SnellCompatFlavor::Compat16Std32
                    | SnellCompatFlavor::Compat16Rfc16
                    | SnellCompatFlavor::Compat16Pool7
            )
    }

    pub fn required_salt_bytes(psk: &str, version: u8, v6_mode: SnellV6Mode) -> usize {
        Self::required_salt_bytes_with_compat(psk, version, SnellCompatFlavor::Standard, v6_mode)
    }

    pub fn required_salt_bytes_with_compat(
        psk: &str,
        version: u8,
        compat: SnellCompatFlavor,
        v6_mode: SnellV6Mode,
    ) -> usize {
        if version == 6 && compat == SnellCompatFlavor::Standard {
            match v6_mode {
                SnellV6Mode::UnsafeRaw => 0,
                SnellV6Mode::Unshaped => 16,
                SnellV6Mode::Default => get_cached_v6_profile(psk).salt_block_len,
            }
        } else {
            16
        }
    }

    pub fn init_from_rx_buffer(psk: &str, rx: &mut Vec<u8>, version: u8, v6_mode: SnellV6Mode) -> io::Result<Option<Self>> {
        Self::init_from_rx_buffer_with_compat(psk, rx, version, SnellCompatFlavor::Standard, v6_mode)
    }

    pub fn init_from_rx_buffer_with_compat(
        psk: &str,
        rx: &mut Vec<u8>,
        version: u8,
        compat: SnellCompatFlavor,
        v6_mode: SnellV6Mode,
    ) -> io::Result<Option<Self>> {
        let need = Self::required_salt_bytes_with_compat(psk, version, compat, v6_mode);
        if rx.len() < need {
            return Ok(None);
        }
        if version == 6 && compat == SnellCompatFlavor::Standard && v6_mode == SnellV6Mode::UnsafeRaw {
            return Ok(Some(Self::new_v6_unsafe_raw()));
        }
        let salt = if version == 6 && compat == SnellCompatFlavor::Standard && v6_mode == SnellV6Mode::Default {
            let prof = get_cached_v6_profile(psk);
            let s = prof.extract_salt(&rx[..need]);
            rx.drain(..need);
            s
        } else {
            let mut s = [0u8; 16];
            s.copy_from_slice(&rx[..16]);
            rx.drain(..16);
            s
        };
        Self::from_salt_with_compat(psk, &salt, version, compat, v6_mode).map(Some)
    }

    pub fn try_decode(&mut self, buf: &mut Vec<u8>) -> io::Result<Option<Vec<u8>>> {
        if self.version == 6 && !self.uses_shadowaead_18b_header() {
            return match self.v6_mode {
                SnellV6Mode::UnsafeRaw => {
                    if self.pending_lens.is_none() {
                        if buf.len() < 7 {
                            return Ok(None);
                        }
                        if buf[0] != 4 || buf[1] != 0 || buf[2] != 0 {
                            return Err(io::Error::new(io::ErrorKind::InvalidData, "Snell v6 raw bad header"));
                        }
                        let pad = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                        let plen = u16::from_be_bytes([buf[5], buf[6]]) as usize;
                        if pad != 0 {
                            return Err(io::Error::new(io::ErrorKind::InvalidData, "Snell v6 raw unexpected padding"));
                        }
                        buf.drain(..7);
                        self.pending_lens = Some((0, plen));
                    }
                    let (_, plen) = self.pending_lens.unwrap();
                    if plen == 0 {
                        self.pending_lens = None;
                        return Ok(Some(Vec::new()));
                    }
                    if buf.len() < plen {
                        return Ok(None);
                    }
                    let plain: Vec<u8> = buf.drain(..plen).collect();
                    self.pending_lens = None;
                    Ok(Some(plain))
                }
                SnellV6Mode::Unshaped => {
                    if self.pending_lens.is_none() {
                        if buf.len() < 23 {
                            return Ok(None);
                        }
                        let mut hdr_ct = buf[..23].to_vec();
                        self.cipher.open_in_place(&self.nonce, &mut hdr_ct)?;
                        self.locked = true;
                        next_le_nonce(&mut self.nonce);
                        if hdr_ct[0] != 4 || hdr_ct[1] != 0 || hdr_ct[2] != 0 {
                            return Err(io::Error::new(io::ErrorKind::InvalidData, "Snell v6 unshaped bad header"));
                        }
                        let pad = u16::from_be_bytes([hdr_ct[3], hdr_ct[4]]) as usize;
                        let plen = u16::from_be_bytes([hdr_ct[5], hdr_ct[6]]) as usize;
                        if pad != 0 {
                            return Err(io::Error::new(io::ErrorKind::InvalidData, "Snell v6 unshaped unexpected padding"));
                        }
                        buf.drain(..23);
                        self.pending_lens = Some((0, plen));
                    }
                    let (_, plen) = self.pending_lens.unwrap();
                    if plen == 0 {
                        self.pending_lens = None;
                        return Ok(Some(Vec::new()));
                    }
                    if buf.len() < plen + 16 {
                        return Ok(None);
                    }
                    let mut body_ct: Vec<u8> = buf.drain(..plen + 16).collect();
                    self.pending_lens = None;
                    self.cipher.open_in_place(&self.nonce, &mut body_ct)?;
                    next_le_nonce(&mut self.nonce);
                    Ok(Some(body_ct))
                }
                SnellV6Mode::Default => {
                    let prof = self.v6_profile.as_ref().unwrap().clone();
                    if self.pending_lens.is_none() {
                        let prefix_len = prof.record_prefix_len(self.v6_seq);
                        if buf.len() < prefix_len + 23 {
                            return Ok(None);
                        }
                        let prefix = buf[..prefix_len].to_vec();
                        let mut hdr_ct = buf[prefix_len..prefix_len + 23].to_vec();
                        self.cipher.open_in_place_aad(&self.nonce, &prefix, &mut hdr_ct)?;
                        self.locked = true;
                        next_le_nonce(&mut self.nonce);
                        if hdr_ct[0] != 4 {
                            return Err(io::Error::new(io::ErrorKind::InvalidData, "Snell v6 bad header version"));
                        }
                        buf.drain(..prefix_len + 23);
                        let pad = u16::from_be_bytes([hdr_ct[3], hdr_ct[4]]) as usize;
                        let plen = u16::from_be_bytes([hdr_ct[5], hdr_ct[6]]) as usize;
                        self.pending_lens = Some((pad, plen));
                    }
                    let (pad, plen) = self.pending_lens.unwrap();
                    let body_ct_len = if plen > 0 { plen + 16 } else { 0 };
                    if buf.len() < pad + body_ct_len {
                        return Ok(None);
                    }
                    let seq = self.v6_seq;
                    self.v6_seq = self.v6_seq.wrapping_add(1);
                    self.pending_lens = None;
                    if plen == 0 {
                        if pad > 0 {
                            buf.drain(..pad);
                        }
                        return Ok(Some(Vec::new()));
                    }
                    let mut padding: Vec<u8> = buf.drain(..pad).collect();
                    let mut body_ct: Vec<u8> = buf.drain(..body_ct_len).collect();
                    prof.mix_padding_payload(seq, &mut padding, &mut body_ct);
                    self.cipher.open_in_place_aad(&self.nonce, &padding, &mut body_ct)?;
                    next_le_nonce(&mut self.nonce);
                    Ok(Some(body_ct))
                }
            };
        }

        if self.uses_shadowaead_18b_header() {
            if self.pending_lens.is_none() {
                if buf.len() < 18 {
                    return Ok(None);
                }
                let mut len_ct = buf[..18].to_vec();
                if let Err(primary_err) = self.cipher.open_in_place(&self.nonce, &mut len_ct) {
                    if self.locked || self.alt_compat_ciphers.is_empty() {
                        return Err(primary_err);
                    }
                    let mut opened_alt = None;
                    for alt in &self.alt_compat_ciphers {
                        let mut trial = buf[..18].to_vec();
                        if alt.open_in_place(&self.nonce, &mut trial).is_ok() {
                            opened_alt = Some((alt.clone(), trial));
                            break;
                        }
                    }
                    if let Some((good_cipher, plain_len)) = opened_alt {
                        self.cipher = good_cipher;
                        len_ct = plain_len;
                    } else {
                        return Err(primary_err);
                    }
                }
                self.locked = true;
                self.alt_compat_ciphers.clear();
                next_le_nonce(&mut self.nonce);
                buf.drain(..18);
                let plen = u16::from_be_bytes([len_ct[0], len_ct[1]]) as usize;
                self.pending_lens = Some((0, plen));
            }
            let (_, plen) = self.pending_lens.unwrap();
            if plen == 0 {
                self.pending_lens = None;
                return Ok(Some(Vec::new()));
            }
            if buf.len() < plen + 16 {
                return Ok(None);
            }
            let mut body_ct: Vec<u8> = buf.drain(..plen + 16).collect();
            self.pending_lens = None;
            self.cipher.open_in_place(&self.nonce, &mut body_ct)?;
            next_le_nonce(&mut self.nonce);
            return Ok(Some(body_ct));
        }

        if self.pending_lens.is_none() {
            if buf.len() < 23 {
                return Ok(None);
            }
            let mut hdr_ct = buf[..23].to_vec();
            self.cipher.open_in_place(&self.nonce, &mut hdr_ct)?;
            self.locked = true;
            next_le_nonce(&mut self.nonce);
            if hdr_ct[0] != 4 && hdr_ct[0] != self.version {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Snell v4 unexpected frame header version {}", hdr_ct[0]),
                ));
            }
            buf.drain(..23);
            let pad = u16::from_be_bytes([hdr_ct[3], hdr_ct[4]]) as usize;
            let plen = u16::from_be_bytes([hdr_ct[5], hdr_ct[6]]) as usize;
            self.pending_lens = Some((pad, plen));
        }

        let (pad, plen) = self.pending_lens.unwrap();
        let body_ct_len = if plen > 0 { plen + 16 } else { 0 };
        if buf.len() < pad + body_ct_len {
            return Ok(None);
        }
        let mut sealed: Vec<u8> = buf.drain(..pad + body_ct_len).collect();
        self.pending_lens = None;
        if pad > 0 && body_ct_len > 0 {
            swap_padding(&mut sealed, pad, body_ct_len);
        }
        if body_ct_len == 0 {
            return Ok(Some(Vec::new()));
        }
        let mut ct = sealed[pad..].to_vec();
        self.cipher.open_in_place(&self.nonce, &mut ct)?;
        next_le_nonce(&mut self.nonce);
        Ok(Some(ct))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum SnellObfsKind {
    None,
    Http,
    Tls,
}

impl SnellObfsKind {
    fn from_opt(raw: Option<&str>) -> Self {
        match raw.unwrap_or("").trim().to_ascii_lowercase().as_str() {
            "http" | "simple_obfs_http" => Self::Http,
            "tls" | "simple_obfs_tls" => Self::Tls,
            _ => Self::None,
        }
    }

    fn as_str(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Http => Some("http"),
            Self::Tls => Some("tls"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct LearnedSnellMode {
    version: u8,
    compat: SnellCompatFlavor,
    v6_mode: SnellV6Mode,
    obfs: SnellObfsKind,
    allow_reuse_v2: bool,
}

static SNELL_LEARNED_MODES: OnceLock<SyncMutex<HashMap<(SocketAddr, [u8; 32]), (LearnedSnellMode, Instant)>>> =
    OnceLock::new();
static SNELL_UDP_UNSUPPORTED: OnceLock<SyncMutex<HashMap<(SocketAddr, [u8; 32]), Instant>>> = OnceLock::new();

fn snell_psk_key(server_sa: SocketAddr, psk: &str) -> (SocketAddr, [u8; 32]) {
    (server_sa, Sha256::digest(psk.as_bytes()).into())
}

fn get_learned_snell_mode(server_sa: SocketAddr, psk: &str) -> Option<LearnedSnellMode> {
    let key = snell_psk_key(server_sa, psk);
    let cache = SNELL_LEARNED_MODES.get_or_init(|| SyncMutex::new(HashMap::new()));
    let mut g = cache.lock();
    if let Some(&(m, ts)) = g.get(&key) {
        if ts.elapsed() < Duration::from_secs(3600) {
            return Some(m);
        }
        g.remove(&key);
    }
    None
}

fn set_learned_snell_mode(server_sa: SocketAddr, psk: &str, mode: LearnedSnellMode) {
    let key = snell_psk_key(server_sa, psk);
    let cache = SNELL_LEARNED_MODES.get_or_init(|| SyncMutex::new(HashMap::new()));
    let changed = {
        let mut g = cache.lock();
        let prev = g.get(&key).map(|(m, _)| *m);
        if g.len() >= 256 && prev.is_none() {
            g.clear();
        }
        g.insert(key, (mode, Instant::now()));
        prev != Some(mode)
    };
    if changed {
        if let Some(udp_neg) = SNELL_UDP_UNSUPPORTED.get() {
            udp_neg.lock().remove(&key);
        }
    }
}

pub fn clear_learned_snell_mode(server_sa: SocketAddr, psk: &str) {
    let key = snell_psk_key(server_sa, psk);
    if let Some(cache) = SNELL_LEARNED_MODES.get() {
        cache.lock().remove(&key);
    }
}

fn is_snell_udp_marked_unsupported(server_sa: SocketAddr, psk: &str) -> bool {
    let key = snell_psk_key(server_sa, psk);
    let cache = SNELL_UDP_UNSUPPORTED.get_or_init(|| SyncMutex::new(HashMap::new()));
    let mut g = cache.lock();
    if let Some(&ts) = g.get(&key) {
        if ts.elapsed() < Duration::from_secs(180) {
            return true;
        }
        g.remove(&key);
    }
    false
}

fn mark_snell_udp_unsupported(server_sa: SocketAddr, psk: &str) {
    let key = snell_psk_key(server_sa, psk);
    let cache = SNELL_UDP_UNSUPPORTED.get_or_init(|| SyncMutex::new(HashMap::new()));
    let mut g = cache.lock();
    if g.len() >= 256 {
        g.clear();
    }
    g.insert(key, Instant::now());
}

fn sanitize_obfs_for_version(ver: u8, obfs: SnellObfsKind) -> SnellObfsKind {
    match ver {
        6 => SnellObfsKind::None,
        4 | 5 => match obfs {
            SnellObfsKind::Http => SnellObfsKind::Http,
            _ => SnellObfsKind::None,
        },
        _ => obfs,
    }
}

fn build_snell_candidates_ext(
    configured_ver: u8,
    version_was_omitted: bool,
    configured_v6_mode: SnellV6Mode,
    configured_obfs: SnellObfsKind,
    _configured_reuse: bool,
    psk: &str,
) -> Vec<LearnedSnellMode> {
    let mut out = Vec::with_capacity(12);
    let mut push_u = |m: LearnedSnellMode| {
        if m.version == 6
            && m.compat == SnellCompatFlavor::Standard
            && m.v6_mode != SnellV6Mode::UnsafeRaw
            && !(12..=255).contains(&psk.len())
        {
            return;
        }
        if !out.contains(&m) {
            out.push(m);
        }
    };

    let cver = if version_was_omitted {
        1
    } else if configured_ver == 5 {
        4
    } else {
        configured_ver.clamp(1, 6)
    };

    // 1. Primary configured mode per Surge Official Manual:
    //    - v1/v3/v4/v5/v6 new single-request streams use CommandConnect (0x01)
    //    - v2 uses CommandConnectV2 (0x05)
    //    - v6 disables obfs; v4/v5 only support `obfs=http` (if user explicitly set `obfs=tls` on v4, try both configured and plain)
    if (configured_ver == 4 || configured_ver == 5) && configured_obfs == SnellObfsKind::Tls {
        push_u(LearnedSnellMode {
            version: 4,
            compat: SnellCompatFlavor::Standard,
            v6_mode: SnellV6Mode::Default,
            obfs: SnellObfsKind::Tls,
            allow_reuse_v2: false,
        });
        push_u(LearnedSnellMode {
            version: 3,
            compat: SnellCompatFlavor::Standard,
            v6_mode: SnellV6Mode::Default,
            obfs: SnellObfsKind::Tls,
            allow_reuse_v2: false,
        });
    }

    let primary_obfs = sanitize_obfs_for_version(cver, configured_obfs);
    push_u(LearnedSnellMode {
        version: cver,
        compat: SnellCompatFlavor::Standard,
        v6_mode: if cver == 6 { configured_v6_mode } else { SnellV6Mode::Default },
        obfs: primary_obfs,
        allow_reuse_v2: cver == 2,
    });

    // 2. Full Snell v4 CompatMode chain (`Snell.cpp`: StandardZeroPad -> Compat16Std32 -> Compat16Rfc16 -> Compat16Pool7)
    if cver == 4 || version_was_omitted {
        if version_was_omitted {
            push_u(LearnedSnellMode {
                version: 4,
                compat: SnellCompatFlavor::Standard,
                v6_mode: SnellV6Mode::Default,
                obfs: sanitize_obfs_for_version(4, configured_obfs),
                allow_reuse_v2: false,
            });
        }
        let v4_obfs = sanitize_obfs_for_version(4, configured_obfs);
        for compat in [
            SnellCompatFlavor::StandardZeroPad,
            SnellCompatFlavor::Compat16Std32,
            SnellCompatFlavor::Compat16Rfc16,
            SnellCompatFlavor::Compat16Pool7,
        ] {
            push_u(LearnedSnellMode {
                version: 4,
                compat,
                v6_mode: SnellV6Mode::Default,
                obfs: v4_obfs,
                allow_reuse_v2: false,
            });
        }
    }

    // 3. Cross-version compatibility fallbacks (`v6`, `v4`, `v3`, `v1`, `v2`)
    if configured_obfs == SnellObfsKind::None {
        push_u(LearnedSnellMode {
            version: 6,
            compat: SnellCompatFlavor::Standard,
            v6_mode: if cver == 6 { configured_v6_mode } else { SnellV6Mode::Default },
            obfs: SnellObfsKind::None,
            allow_reuse_v2: false,
        });
        if cver == 6 {
            push_u(LearnedSnellMode {
                version: 6,
                compat: SnellCompatFlavor::Standard,
                v6_mode: SnellV6Mode::Unshaped,
                obfs: SnellObfsKind::None,
                allow_reuse_v2: false,
            });
        }
    }
    push_u(LearnedSnellMode {
        version: 4,
        compat: SnellCompatFlavor::Standard,
        v6_mode: SnellV6Mode::Default,
        obfs: sanitize_obfs_for_version(4, configured_obfs),
        allow_reuse_v2: false,
    });
    push_u(LearnedSnellMode {
        version: 3,
        compat: SnellCompatFlavor::Standard,
        v6_mode: SnellV6Mode::Default,
        obfs: configured_obfs,
        allow_reuse_v2: false,
    });
    push_u(LearnedSnellMode {
        version: 1,
        compat: SnellCompatFlavor::Standard,
        v6_mode: SnellV6Mode::Default,
        obfs: configured_obfs,
        allow_reuse_v2: false,
    });
    push_u(LearnedSnellMode {
        version: 2,
        compat: SnellCompatFlavor::Standard,
        v6_mode: SnellV6Mode::Default,
        obfs: configured_obfs,
        allow_reuse_v2: true,
    });

    // 4. Optional simple-obfs auto-discovery (`http` for v4, `tls`/`http` for v3; never `tls` on v4!)
    if configured_obfs == SnellObfsKind::None && cver != 6 {
        push_u(LearnedSnellMode {
            version: 4,
            compat: SnellCompatFlavor::Standard,
            v6_mode: SnellV6Mode::Default,
            obfs: SnellObfsKind::Http,
            allow_reuse_v2: false,
        });
        for ob in [SnellObfsKind::Tls, SnellObfsKind::Http] {
            push_u(LearnedSnellMode {
                version: 3,
                compat: SnellCompatFlavor::Standard,
                v6_mode: SnellV6Mode::Default,
                obfs: ob,
                allow_reuse_v2: false,
            });
        }
    }
    out
}

/// Probes a Snell server candidate using 3-byte `CommandPing ([0x01, 0x00, 0x00]) -> CommandPong ([0x01])`
/// (including `ClientIDLen = 0x00`). Kept as an explicit diagnostic helper; smart dialers connect 0-RTT directly.
#[allow(dead_code)]
pub async fn verify_snell_candidate_ping(
    raw: BoxedByteStream,
    psk: &str,
    cand_version: u8,
    cand_v6_mode: SnellV6Mode,
    obfs_mode: Option<&str>,
    obfs_host: Option<&str>,
    server_port: u16,
) -> io::Result<()> {
    let ver = if cand_version == 5 { 4 } else { cand_version.clamp(1, 6) };
    let mut conn = if ver == 6 {
        raw
    } else {
        wrap_simple_obfs_if_configured(raw, obfs_mode, obfs_host, server_port)
    };
    let psk_owned = psk.to_string();
    let first_pad = if ver == 4 { sample_v4_initial_padding() } else { 0 };
    let mut enc = tokio::task::spawn_blocking(move || {
        SnellEncoder::new_full(&psk_owned, ver, cand_v6_mode, first_pad)
    })
    .await
    .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))??;
    let _ = enc.next_payload_limit();
    let ping_frame = enc.encode_frame(&[0x01, SNELL_CMD_PING, 0x00])?;
    conn.write_all(&ping_frame).await?;
    conn.flush().await?;

    let mut rx = Vec::with_capacity(512);
    let mut dec_opt: Option<SnellDecoder> = None;
    let mut tmp = [0u8; 512];
    loop {
        if dec_opt.is_none() {
            let need = SnellDecoder::required_salt_bytes(psk, ver, cand_v6_mode);
            if rx.len() >= need {
                let psk_d = psk.to_string();
                let mut rx_take = std::mem::take(&mut rx);
                let (built, rem) = tokio::task::spawn_blocking(move || {
                    let d = SnellDecoder::init_from_rx_buffer(&psk_d, &mut rx_take, ver, cand_v6_mode)?;
                    Ok::<_, io::Error>((d, rx_take))
                })
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))??;
                rx = rem;
                dec_opt = built;
            }
        }
        if let Some(ref mut dec) = dec_opt {
            if let Some(chunk) = dec.try_decode(&mut rx)? {
                if !chunk.is_empty() && (chunk[0] == SNELL_REP_PONG || chunk[0] == SNELL_REP_TUNNEL) {
                    return Ok(());
                }
                return Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected Snell ping reply"));
            }
        }
        let n = conn.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Snell ping EOF"));
        }
        rx.extend_from_slice(&tmp[..n]);
        if rx.len() > 8192 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Snell ping response overflow"));
        }
    }
}

pub async fn establish_snell_stream(
    inner: BoxedByteStream,
    psk: &str,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    establish_snell_stream_ext(inner, psk, false, target).await
}

pub async fn establish_snell_stream_ext(
    inner: BoxedByteStream,
    psk: &str,
    reuse_v2: bool,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    establish_snell_stream_versioned(inner, psk, 4, reuse_v2, None, None, 0, target).await
}

#[allow(clippy::too_many_arguments)]
pub async fn establish_snell_stream_versioned(
    inner: BoxedByteStream,
    psk: &str,
    version: u8,
    reuse_v2: bool,
    obfs_mode: Option<&str>,
    obfs_host: Option<&str>,
    server_port: u16,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    establish_snell_stream_full(
        inner,
        psk,
        None,
        version,
        SnellV6Mode::Default,
        reuse_v2,
        obfs_mode,
        obfs_host,
        server_port,
        target,
    )
    .await
}

type SnellDialCarrierFn =
    std::sync::Arc<dyn Fn() -> Pin<Box<dyn Future<Output = io::Result<BoxedByteStream>> + Send>> + Send + Sync>;
type SnellFallbackFuture =
    Pin<Box<dyn Future<Output = io::Result<(BoxedByteStream, SnellEncoder, LearnedSnellMode)>> + Send>>;

struct SnellFallbackState {
    server_sa: SocketAddr,
    user_key: Option<String>,
    obfs_host: Option<String>,
    obfs_uri: Option<String>,
    server_port: u16,
    target: ProxyTargetAddr,
    remaining: std::collections::VecDeque<LearnedSnellMode>,
    dial_fn: SnellDialCarrierFn,
    connecting_fut: Option<SnellFallbackFuture>,
}

#[allow(clippy::too_many_arguments)]
async fn send_snell_connect_init(
    inner: BoxedByteStream,
    psk: &str,
    user_key: Option<&str>,
    version: u8,
    compat: SnellCompatFlavor,
    v6_mode: SnellV6Mode,
    use_cmd_v2: bool,
    obfs_mode: Option<&str>,
    obfs_host: Option<&str>,
    obfs_uri: Option<&str>,
    server_port: u16,
    target: &ProxyTargetAddr,
) -> io::Result<(BoxedByteStream, SnellEncoder, u8, bool)> {
    let ver = if version == 5 { 4 } else { version.clamp(1, 6) };
    let mut inner = if ver == 6 && compat == SnellCompatFlavor::Standard {
        inner
    } else {
        wrap_simple_obfs_if_configured_ext(inner, obfs_mode, obfs_host, obfs_uri, server_port)
    };

    let host = target.host_string();
    let clean_host = host.trim_matches(['[', ']']);
    let host_bytes = clean_host.as_bytes();
    if host_bytes.is_empty() || host_bytes.len() > 255 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Snell host invalid or exceeds 255 bytes"));
    }
    let client_id: &[u8] = if ver == 6 && compat == SnellCompatFlavor::Standard {
        let b = user_key.unwrap_or("").as_bytes();
        if b.len() > 255 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Snell v6 userkey exceeds 255 bytes"));
        }
        b
    } else {
        &[]
    };

    // Only Snell v2 defaults to CommandConnectV2 (0x05); v1/v3/v4/v5/v6 new single-request streams use CommandConnect (0x01).
    let is_v2_reuse = ver == 2 || (use_cmd_v2 && ver == 2);
    let cmd = if is_v2_reuse {
        SNELL_CMD_CONNECT_V2
    } else {
        SNELL_CMD_CONNECT
    };
    let mut req = Vec::with_capacity(6 + client_id.len() + host_bytes.len());
    req.extend_from_slice(&[0x01, cmd, client_id.len() as u8]);
    req.extend_from_slice(client_id);
    req.push(host_bytes.len() as u8);
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&target.port().to_be_bytes());

    let psk_owned = psk.to_string();
    let first_pad = if ver == 4 && compat == SnellCompatFlavor::Standard {
        sample_v4_initial_padding()
    } else {
        0
    };
    let mut encoder = tokio::task::spawn_blocking(move || {
        SnellEncoder::new_with_compat(&psk_owned, ver, compat, v6_mode, first_pad)
    })
    .await
    .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Snell KDF join error: {e}")))??;
    let _ = encoder.next_payload_limit();
    let init_frame = encoder.encode_frame(&req)?;
    inner.write_all(&init_frame).await?;
    inner.flush().await?;
    Ok((inner, encoder, ver, is_v2_reuse))
}

#[allow(clippy::too_many_arguments)]
pub async fn establish_snell_stream_full(
    inner: BoxedByteStream,
    psk: &str,
    user_key: Option<&str>,
    version: u8,
    v6_mode: SnellV6Mode,
    reuse_v2: bool,
    obfs_mode: Option<&str>,
    obfs_host: Option<&str>,
    server_port: u16,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let (inner, encoder, ver, is_v2_reuse) = send_snell_connect_init(
        inner,
        psk,
        user_key,
        version,
        SnellCompatFlavor::Standard,
        v6_mode,
        reuse_v2,
        obfs_mode,
        obfs_host,
        None,
        server_port,
        target,
    )
    .await?;

    Ok(Box::new(SnellStream {
        inner,
        version: ver,
        compat: SnellCompatFlavor::Standard,
        v6_mode,
        is_v2_reuse,
        psk: psk.to_string(),
        encoder,
        decoder: None,
        tunnel_reply_verified: false,
        rx_raw: Vec::with_capacity(32768),
        rx_plain: Vec::new(),
        rx_pos: 0,
        tx_buf: Vec::new(),
        tx_pos: 0,
        tx_replay_buf: Vec::new(),
        tx_dead_before_reply: false,
        active_mode: None,
        fallback: None,
        eof_chunk_queued: false,
        shutdown_requested: false,
        rx_eof: false,
    }))
}

/// Smart 0-RTT multi-version Snell TCP dialer (`v1` / `v2` / `v3` / `v4` / `v5` / `v6` + `CompatMode` + `simple-obfs`).
#[allow(clippy::too_many_arguments)]
pub async fn dial_snell_smart_tcp<F, Fut>(
    server_sa: SocketAddr,
    psk: &str,
    user_key: Option<&str>,
    configured_ver: u8,
    v6_mode_str: Option<&str>,
    reuse_v2: bool,
    obfs_mode: Option<&str>,
    obfs_host: Option<&str>,
    server_port: u16,
    target: &ProxyTargetAddr,
    dial_carrier: F,
) -> io::Result<BoxedByteStream>
where
    F: Fn() -> Fut + Send + Sync + Clone + 'static,
    Fut: Future<Output = io::Result<BoxedByteStream>> + Send + 'static,
{
    dial_snell_smart_tcp_ext(
        server_sa,
        psk,
        user_key,
        configured_ver,
        false,
        v6_mode_str,
        reuse_v2,
        obfs_mode,
        obfs_host,
        None,
        server_port,
        target,
        dial_carrier,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn dial_snell_smart_tcp_ext<F, Fut>(
    server_sa: SocketAddr,
    psk: &str,
    user_key: Option<&str>,
    configured_ver: u8,
    version_was_omitted: bool,
    v6_mode_str: Option<&str>,
    reuse_v2: bool,
    obfs_mode: Option<&str>,
    obfs_host: Option<&str>,
    obfs_uri: Option<&str>,
    server_port: u16,
    target: &ProxyTargetAddr,
    dial_carrier: F,
) -> io::Result<BoxedByteStream>
where
    F: Fn() -> Fut + Send + Sync + Clone + 'static,
    Fut: Future<Output = io::Result<BoxedByteStream>> + Send + 'static,
{
    if psk.trim().is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Snell requires non-empty psk"));
    }
    let v6_mode = SnellV6Mode::parse_opt(v6_mode_str);
    let obfs = SnellObfsKind::from_opt(obfs_mode);

    let mut candidates = build_snell_candidates_ext(
        configured_ver,
        version_was_omitted,
        v6_mode,
        obfs,
        reuse_v2,
        psk,
    );
    if let Some(learned) = get_learned_snell_mode(server_sa, psk) {
        candidates.retain(|c| *c != learned);
        candidates.insert(0, learned);
    }

    let first = candidates[0];
    let remaining: std::collections::VecDeque<LearnedSnellMode> = candidates.into_iter().skip(1).collect();

    let raw = dial_carrier().await?;
    let (inner, encoder, ver, is_v2_reuse) = send_snell_connect_init(
        raw,
        psk,
        user_key,
        first.version,
        first.compat,
        first.v6_mode,
        first.allow_reuse_v2,
        first.obfs.as_str(),
        obfs_host,
        obfs_uri,
        server_port,
        target,
    )
    .await?;

    let dial_fn: SnellDialCarrierFn = std::sync::Arc::new(move || {
        let dc = dial_carrier.clone();
        Box::pin(async move { dc().await })
    });

    Ok(Box::new(SnellStream {
        inner,
        version: ver,
        compat: first.compat,
        v6_mode: first.v6_mode,
        is_v2_reuse,
        psk: psk.to_string(),
        encoder,
        decoder: None,
        tunnel_reply_verified: false,
        rx_raw: Vec::with_capacity(32768),
        rx_plain: Vec::new(),
        rx_pos: 0,
        tx_buf: Vec::new(),
        tx_pos: 0,
        tx_replay_buf: Vec::new(),
        tx_dead_before_reply: false,
        active_mode: Some((server_sa, first)),
        fallback: if remaining.is_empty() {
            None
        } else {
            Some(SnellFallbackState {
                server_sa,
                user_key: user_key.map(str::to_string),
                obfs_host: obfs_host.map(str::to_string),
                obfs_uri: obfs_uri.map(str::to_string),
                server_port,
                target: target.clone(),
                remaining,
                dial_fn,
                connecting_fut: None,
            })
        },
        eof_chunk_queued: false,
        shutdown_requested: false,
        rx_eof: false,
    }))
}

/// Native Surge Snell `v3` / `v4` / `v5` / `v6` `CommandUDP (0x06)` Datagram-in-Stream Session.
pub struct SnellUdpSession {
    version: u8,
    compat: SnellCompatFlavor,
    v6_mode: SnellV6Mode,
    reader: AsyncMutex<(tokio::io::ReadHalf<BoxedByteStream>, Option<SnellDecoder>, Vec<u8>, bool)>,
    writer: AsyncMutex<(tokio::io::WriteHalf<BoxedByteStream>, SnellEncoder)>,
    psk: String,
}

impl Drop for SnellUdpSession {
    fn drop(&mut self) {
        self.psk.zeroize();
    }
}

impl SnellUdpSession {
    pub async fn establish(inner: BoxedByteStream, psk: &str) -> io::Result<Self> {
        Self::establish_versioned(inner, psk, 4, None, None, 0).await
    }

    pub async fn establish_versioned(
        inner: BoxedByteStream,
        psk: &str,
        version: u8,
        obfs_mode: Option<&str>,
        obfs_host: Option<&str>,
        server_port: u16,
    ) -> io::Result<Self> {
        Self::establish_full(inner, psk, None, version, SnellV6Mode::Default, obfs_mode, obfs_host, server_port).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn establish_full(
        inner: BoxedByteStream,
        psk: &str,
        user_key: Option<&str>,
        version: u8,
        v6_mode: SnellV6Mode,
        obfs_mode: Option<&str>,
        obfs_host: Option<&str>,
        server_port: u16,
    ) -> io::Result<Self> {
        Self::establish_with_compat(
            inner,
            psk,
            user_key,
            version,
            SnellCompatFlavor::Standard,
            v6_mode,
            obfs_mode,
            obfs_host,
            None,
            server_port,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn establish_with_compat(
        inner: BoxedByteStream,
        psk: &str,
        user_key: Option<&str>,
        version: u8,
        compat: SnellCompatFlavor,
        v6_mode: SnellV6Mode,
        obfs_mode: Option<&str>,
        obfs_host: Option<&str>,
        obfs_uri: Option<&str>,
        server_port: u16,
    ) -> io::Result<Self> {
        if version < 3 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Snell v1/v2 does not support UDP relay",
            ));
        }
        let ver = if version == 5 { 4 } else { version.clamp(3, 6) };
        let inner = if ver == 6 && compat == SnellCompatFlavor::Standard {
            inner
        } else {
            wrap_simple_obfs_if_configured_ext(inner, obfs_mode, obfs_host, obfs_uri, server_port)
        };
        let client_id: &[u8] = if ver == 6 && compat == SnellCompatFlavor::Standard {
            let b = user_key.unwrap_or("").as_bytes();
            if b.len() > 255 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "Snell v6 userkey > 255B"));
            }
            b
        } else {
            &[]
        };

        let psk_owned = psk.to_string();
        let first_pad = if ver == 4 && compat == SnellCompatFlavor::Standard {
            sample_v4_initial_padding()
        } else {
            0
        };
        let mut encoder = tokio::task::spawn_blocking(move || {
            SnellEncoder::new_with_compat(&psk_owned, ver, compat, v6_mode, first_pad)
        })
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("Snell UDP KDF join error: {e}")))??;
        let _ = encoder.next_payload_limit();
        let mut udp_req = Vec::with_capacity(3 + client_id.len());
        udp_req.extend_from_slice(&[0x01, SNELL_CMD_UDP, client_id.len() as u8]);
        udp_req.extend_from_slice(client_id);
        let init_frame = encoder.encode_frame(&udp_req)?;
        let (mut rh, mut wh) = tokio::io::split(inner);
        wh.write_all(&init_frame).await?;
        wh.flush().await?;
        let mut init_dec: Option<SnellDecoder> = None;
        let mut init_rx = Vec::with_capacity(16384);
        let mut init_ready = false;

        if ver >= 4 {
            let psk_r = psk.to_string();
            let wait_reply = async {
                let mut tmp = [0u8; 4096];
                loop {
                    if init_dec.is_none() {
                        let need = SnellDecoder::required_salt_bytes_with_compat(&psk_r, ver, compat, v6_mode);
                        if init_rx.len() >= need {
                            let psk_c = psk_r.clone();
                            let mut rx_take = std::mem::take(&mut init_rx);
                            let (built, rem) = tokio::task::spawn_blocking(move || {
                                let d = SnellDecoder::init_from_rx_buffer_with_compat(
                                    &psk_c,
                                    &mut rx_take,
                                    ver,
                                    compat,
                                    v6_mode,
                                )?;
                                Ok::<_, io::Error>((d, rx_take))
                            })
                            .await
                            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))??;
                            init_rx = rem;
                            init_dec = built;
                        }
                    }
                    if let Some(ref mut dec) = init_dec {
                        if let Some(chunk) = dec.try_decode(&mut init_rx)? {
                            if chunk.is_empty() || chunk[0] != 0x00 {
                                return Err(io::Error::new(
                                    io::ErrorKind::Unsupported,
                                    "Snell UDP session rejected by server",
                                ));
                            }
                            init_ready = true;
                            return Ok::<(), io::Error>(());
                        }
                    }
                    let n = rh.read(&mut tmp).await?;
                    if n == 0 {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Snell UDP closed before ready"));
                    }
                    init_rx.extend_from_slice(&tmp[..n]);
                }
            };
            tokio::time::timeout(Duration::from_millis(1200), wait_reply)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Snell UDP ready reply timed out (1.2s)"))??;
        }
        Ok(Self {
            version: ver,
            compat,
            v6_mode,
            reader: AsyncMutex::new((rh, init_dec, init_rx, init_ready)),
            writer: AsyncMutex::new((wh, encoder)),
            psk: psk.to_string(),
        })
    }

    pub fn encode_udp_payload(target: &ProxyTargetAddr, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + payload.len());
        out.push(SNELL_UDP_CMD_FORWARD);
        match target {
            ProxyTargetAddr::Domain(d, port) => {
                let clean = d.trim_matches(['[', ']']);
                if let Ok(v4) = clean.parse::<Ipv4Addr>() {
                    out.push(0x00);
                    out.push(0x04);
                    out.extend_from_slice(&v4.octets());
                    out.extend_from_slice(&port.to_be_bytes());
                } else if let Ok(v6) = clean.parse::<Ipv6Addr>() {
                    out.push(0x00);
                    out.push(0x06);
                    out.extend_from_slice(&v6.octets());
                    out.extend_from_slice(&port.to_be_bytes());
                } else {
                    let db = clean.as_bytes();
                    let dlen = db.len().clamp(1, 255);
                    out.push(dlen as u8);
                    out.extend_from_slice(&db[..dlen]);
                    out.extend_from_slice(&port.to_be_bytes());
                }
            }
            ProxyTargetAddr::Ip(SocketAddr::V4(v4)) => {
                out.push(0x00);
                out.push(0x04);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            ProxyTargetAddr::Ip(SocketAddr::V6(v6)) => {
                out.push(0x00);
                out.push(0x06);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
        }
        out.extend_from_slice(payload);
        out
    }

    pub fn decode_udp_response(chunk: &[u8]) -> Option<(Vec<u8>, ProxyTargetAddr)> {
        if chunk.len() < 7 {
            return None;
        }
        match chunk[0] {
            0x04 if chunk.len() >= 7 => {
                let ip = Ipv4Addr::new(chunk[1], chunk[2], chunk[3], chunk[4]);
                let port = u16::from_be_bytes([chunk[5], chunk[6]]);
                Some((chunk[7..].to_vec(), ProxyTargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port))))
            }
            0x06 if chunk.len() >= 19 => {
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&chunk[1..17]);
                let port = u16::from_be_bytes([chunk[17], chunk[18]]);
                Some((
                    chunk[19..].to_vec(),
                    ProxyTargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port)),
                ))
            }
            _ => None,
        }
    }
}

/// Smart Snell UDP session dialer with version/CompatMode auto-learning and negative-caching when
/// server genuinely has UDP disabled (returns `io::ErrorKind::Unsupported` so QUIC falls back cleanly to TCP/H2!).
#[allow(clippy::too_many_arguments)]
pub async fn dial_snell_smart_udp<F, Fut>(
    server_sa: SocketAddr,
    psk: &str,
    user_key: Option<&str>,
    configured_ver: u8,
    v6_mode_str: Option<&str>,
    obfs_mode: Option<&str>,
    obfs_host: Option<&str>,
    server_port: u16,
    dial_carrier: F,
) -> io::Result<SnellUdpSession>
where
    F: Fn() -> Fut + Send + Sync + Clone + 'static,
    Fut: Future<Output = io::Result<BoxedByteStream>> + Send,
{
    dial_snell_smart_udp_ext(
        server_sa,
        psk,
        user_key,
        configured_ver,
        false,
        v6_mode_str,
        obfs_mode,
        obfs_host,
        None,
        server_port,
        dial_carrier,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn dial_snell_smart_udp_ext<F, Fut>(
    server_sa: SocketAddr,
    psk: &str,
    user_key: Option<&str>,
    configured_ver: u8,
    version_was_omitted: bool,
    v6_mode_str: Option<&str>,
    obfs_mode: Option<&str>,
    obfs_host: Option<&str>,
    obfs_uri: Option<&str>,
    server_port: u16,
    dial_carrier: F,
) -> io::Result<SnellUdpSession>
where
    F: Fn() -> Fut + Send + Sync + Clone + 'static,
    Fut: Future<Output = io::Result<BoxedByteStream>> + Send,
{
    if psk.trim().is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Snell UDP requires non-empty psk"));
    }
    if is_snell_udp_marked_unsupported(server_sa, psk) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Snell server has UDP relay disabled",
        ));
    }

    let v6_mode = SnellV6Mode::parse_opt(v6_mode_str);
    let obfs = SnellObfsKind::from_opt(obfs_mode);

    // Case 1: Endpoint mode was already verified over TCP/UDP -> try that exact mode once!
    if let Some(learned) = get_learned_snell_mode(server_sa, psk) {
        if learned.version < 3 {
            mark_snell_udp_unsupported(server_sa, psk);
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Snell v1/v2 server does not support UDP",
            ));
        }
        let raw = dial_carrier().await?;
        return match SnellUdpSession::establish_with_compat(
            raw,
            psk,
            user_key,
            learned.version,
            learned.compat,
            learned.v6_mode,
            learned.obfs.as_str(),
            obfs_host,
            obfs_uri,
            server_port,
        )
        .await
        {
            Ok(sess) => Ok(sess),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::Unsupported
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::BrokenPipe
                        | io::ErrorKind::InvalidData
                ) =>
            {
                mark_snell_udp_unsupported(server_sa, psk);
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "Snell server rejected or timed out UDP tunnel (marked unsupported)",
                ))
            }
            Err(e) => Err(e),
        };
    }

    // Case 2: Unlearned endpoint (e.g. QUIC UDP raced simultaneously with first TCP stream).
    // If explicitly configured as v1 or v2, UDP is unsupported by protocol definition.
    if !version_was_omitted && configured_ver < 3 {
        mark_snell_udp_unsupported(server_sa, psk);
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Snell v1/v2 does not support UDP",
        ));
    }

    let all_cands = build_snell_candidates_ext(
        if version_was_omitted { 4 } else { configured_ver },
        false,
        v6_mode,
        obfs,
        false,
        psk,
    );
    let udp_cands: Vec<LearnedSnellMode> = all_cands
        .into_iter()
        .filter(|c| c.version >= 3)
        .take(6)
        .collect();

    let mut last_err: Option<io::Error> = None;
    for cand in udp_cands {
        // Re-check if a concurrent TCP stream learned the endpoint mode while we were probing
        if let Some(just_learned) = get_learned_snell_mode(server_sa, psk) {
            if just_learned.version >= 3 && just_learned != cand {
                let raw = dial_carrier().await?;
                if let Ok(sess) = SnellUdpSession::establish_with_compat(
                    raw,
                    psk,
                    user_key,
                    just_learned.version,
                    just_learned.compat,
                    just_learned.v6_mode,
                    just_learned.obfs.as_str(),
                    obfs_host,
                    obfs_uri,
                    server_port,
                )
                .await
                {
                    return Ok(sess);
                }
            }
        }

        let raw = match dial_carrier().await {
            Ok(r) => r,
            Err(e) => return Err(e),
        };
        match SnellUdpSession::establish_with_compat(
            raw,
            psk,
            user_key,
            cand.version,
            cand.compat,
            cand.v6_mode,
            cand.obfs.as_str(),
            obfs_host,
            obfs_uri,
            server_port,
        )
        .await
        {
            Ok(sess) => {
                set_learned_snell_mode(server_sa, psk, cand);
                return Ok(sess);
            }
            Err(e) => {
                last_err = Some(e);
            }
        }
    }

    mark_snell_udp_unsupported(server_sa, psk);
    let detail = last_err
        .map(|e| e.to_string())
        .unwrap_or_else(|| "no working Snell UDP candidate".to_string());
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!("Snell server rejected or timed out UDP tunnel ({detail})"),
    ))
}

impl AsyncUdpSession for SnellUdpSession {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a ProxyTargetAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            let body = Self::encode_udp_payload(target, payload);
            let mut g = self.writer.lock().await;
            let _ = g.1.next_payload_limit();
            let frame = g.1.encode_frame(&body)?;
            g.0.write_all(&frame).await?;
            g.0.flush().await
        })
    }

    fn recv_from<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = io::Result<(Vec<u8>, ProxyTargetAddr)>> + Send + 'a>> {
        Box::pin(async move {
            let mut g = self.reader.lock().await;
            let ver = self.version;
            let compat = self.compat;
            let v6m = self.v6_mode;
            loop {
                if g.1.is_none() {
                    let need = SnellDecoder::required_salt_bytes_with_compat(&self.psk, ver, compat, v6m);
                    if g.2.len() >= need {
                        let psk_c = self.psk.clone();
                        let mut rx_take = std::mem::take(&mut g.2);
                        let (built, rem) = tokio::task::spawn_blocking(move || {
                            let d = SnellDecoder::init_from_rx_buffer_with_compat(
                                &psk_c,
                                &mut rx_take,
                                ver,
                                compat,
                                v6m,
                            )?;
                            Ok::<_, io::Error>((d, rx_take))
                        })
                        .await
                        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))??;
                        g.2 = rem;
                        g.1 = built;
                    }
                }
                if g.1.is_some() {
                    let (ref mut _rh, ref mut dec_opt, ref mut rx_buf, ref mut ready_checked) = *g;
                    if let Some(chunk) = dec_opt.as_mut().unwrap().try_decode(rx_buf)? {
                        if !*ready_checked {
                            if chunk.is_empty() || chunk[0] != 0x00 {
                                return Err(io::Error::new(
                                    io::ErrorKind::Unsupported,
                                    "Snell UDP session rejected by server",
                                ));
                            }
                            *ready_checked = true;
                            if chunk.len() > 1 {
                                if let Some(res) = Self::decode_udp_response(&chunk[1..]) {
                                    return Ok(res);
                                }
                            }
                            continue;
                        }
                        if let Some(res) = Self::decode_udp_response(&chunk) {
                            return Ok(res);
                        }
                        continue;
                    }
                }
                let mut tmp = [0u8; 32768];
                let n = g.0.read(&mut tmp).await?;
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Snell UDP stream closed"));
                }
                if g.2.len().saturating_add(n) > 512 * 1024 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "Snell UDP stream buffer overflow"));
                }
                g.2.extend_from_slice(&tmp[..n]);
            }
        })
    }
}

pub struct SnellStream {
    inner: BoxedByteStream,
    version: u8,
    compat: SnellCompatFlavor,
    v6_mode: SnellV6Mode,
    is_v2_reuse: bool,
    psk: String,
    encoder: SnellEncoder,
    decoder: Option<SnellDecoder>,
    tunnel_reply_verified: bool,
    rx_raw: Vec<u8>,
    rx_plain: Vec<u8>,
    rx_pos: usize,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    tx_replay_buf: Vec<u8>,
    tx_dead_before_reply: bool,
    active_mode: Option<(SocketAddr, LearnedSnellMode)>,
    fallback: Option<SnellFallbackState>,
    eof_chunk_queued: bool,
    shutdown_requested: bool,
    rx_eof: bool,
}

impl SnellStream {
    fn can_fallback(&self) -> bool {
        !self.tunnel_reply_verified
            && self
                .fallback
                .as_ref()
                .map(|fb| fb.connecting_fut.is_some() || !fb.remaining.is_empty())
                .unwrap_or(false)
    }

    fn begin_next_fallback(&mut self) -> bool {
        if self.tunnel_reply_verified {
            return false;
        }
        if let Some((sa, _)) = self.active_mode {
            clear_learned_snell_mode(sa, &self.psk);
        }
        let Some(ref mut fb) = self.fallback else {
            return false;
        };
        let Some(next_cand) = fb.remaining.pop_front() else {
            return false;
        };
        let dial_fn = fb.dial_fn.clone();
        let psk = self.psk.clone();
        let user_key = fb.user_key.clone();
        let obfs_host = fb.obfs_host.clone();
        let obfs_uri = fb.obfs_uri.clone();
        let server_port = fb.server_port;
        let target = fb.target.clone();
        let replay = self.tx_replay_buf.clone();
        let replay_shutdown = self.shutdown_requested;

        fb.connecting_fut = Some(Box::pin(async move {
            let attempt_fut = async move {
                let raw = (dial_fn)().await?;
                let (mut new_inner, mut new_enc, _, _) = send_snell_connect_init(
                    raw,
                    &psk,
                    user_key.as_deref(),
                    next_cand.version,
                    next_cand.compat,
                    next_cand.v6_mode,
                    next_cand.allow_reuse_v2,
                    next_cand.obfs.as_str(),
                    obfs_host.as_deref(),
                    obfs_uri.as_deref(),
                    server_port,
                    &target,
                )
                .await?;
                let mut off = 0usize;
                while off < replay.len() {
                    let lim = new_enc.next_payload_limit();
                    let end = (off + lim).min(replay.len());
                    let frame = new_enc.encode_frame(&replay[off..end])?;
                    new_inner.write_all(&frame).await?;
                    off = end;
                }
                if replay_shutdown {
                    if new_enc.supports_zero_chunk_half_close() {
                        let _ = new_enc.next_payload_limit();
                        let eof_frame = new_enc.encode_frame(&[])?;
                        new_inner.write_all(&eof_frame).await?;
                        new_inner.flush().await?;
                    } else {
                        new_inner.flush().await?;
                        new_inner.shutdown().await?;
                    }
                } else {
                    new_inner.flush().await?;
                }
                Ok::<_, io::Error>((new_inner, new_enc, next_cand))
            };
            tokio::time::timeout(Duration::from_millis(3200), attempt_fut)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Snell fallback dial timed out"))?
        }));
        true
    }
}

impl Drop for SnellStream {
    fn drop(&mut self) {
        self.psk.zeroize();
        self.tx_replay_buf.zeroize();
    }
}

impl AsyncRead for SnellStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.rx_pos < self.rx_plain.len() {
                let avail = &self.rx_plain[self.rx_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                self.rx_pos += n;
                if self.rx_pos == self.rx_plain.len() {
                    self.rx_plain.clear();
                    self.rx_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.rx_eof {
                return Poll::Ready(Ok(()));
            }

            if let Some(fut_res) = self
                .fallback
                .as_mut()
                .and_then(|fb| fb.connecting_fut.as_mut())
                .map(|f| f.as_mut().poll(cx))
            {
                match fut_res {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok((new_inner, new_enc, new_cand))) => {
                        let server_sa = self.fallback.as_ref().unwrap().server_sa;
                        if let Some(ref mut fb) = self.fallback {
                            fb.connecting_fut = None;
                        }
                        self.inner = new_inner;
                        self.encoder = new_enc;
                        self.version = if new_cand.version == 5 { 4 } else { new_cand.version.clamp(1, 6) };
                        self.compat = new_cand.compat;
                        self.v6_mode = new_cand.v6_mode;
                        self.is_v2_reuse = self.version == 2;
                        self.active_mode = Some((server_sa, new_cand));
                        self.decoder = None;
                        self.rx_raw.clear();
                        self.tx_buf.clear();
                        self.tx_pos = 0;
                        self.tx_dead_before_reply = false;
                        self.rx_eof = false;
                        continue;
                    }
                    Poll::Ready(Err(e)) => {
                        if let Some(ref mut fb) = self.fallback {
                            fb.connecting_fut = None;
                        }
                        if self.begin_next_fallback() {
                            continue;
                        }
                        return Poll::Ready(Err(e));
                    }
                }
            }

            if self.tx_dead_before_reply && !self.tunnel_reply_verified && self.begin_next_fallback() {
                continue;
            }

            if self.decoder.is_none() {
                let ver = self.version;
                let compat = self.compat;
                let v6m = self.v6_mode;
                let psk_s = self.psk.clone();
                match SnellDecoder::init_from_rx_buffer_with_compat(&psk_s, &mut self.rx_raw, ver, compat, v6m) {
                    Ok(Some(dec)) => self.decoder = Some(dec),
                    Ok(None) => {}
                    Err(e) => {
                        if !self.tunnel_reply_verified && self.begin_next_fallback() {
                            continue;
                        }
                        return Poll::Ready(Err(e));
                    }
                }
            }

            if self.decoder.is_some() {
                let s = &mut *self;
                match s.decoder.as_mut().unwrap().try_decode(&mut s.rx_raw) {
                    Ok(Some(chunk)) => {
                        if !s.tunnel_reply_verified {
                            if chunk.is_empty() || chunk[0] != 0x00 {
                                let detail = if chunk.len() >= 3 && chunk[0] == 0x02 {
                                    let code = chunk[1];
                                    let mlen = (chunk[2] as usize).min(chunk.len().saturating_sub(3));
                                    let msg = String::from_utf8_lossy(&chunk[3..3 + mlen]);
                                    format!("code {code}: {msg}")
                                } else {
                                    "tunnel rejected".to_string()
                                };
                                if chunk.first().copied() != Some(0x02) && s.begin_next_fallback() {
                                    continue;
                                }
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::ConnectionRefused,
                                    format!("Snell server error: {detail}"),
                                )));
                            }
                            s.tunnel_reply_verified = true;
                            if let Some((sa, mode)) = s.active_mode {
                                set_learned_snell_mode(sa, &s.psk, mode);
                            }
                            s.tx_replay_buf.zeroize();
                            s.tx_replay_buf.clear();
                            s.tx_replay_buf.shrink_to_fit();
                            s.fallback = None;
                            if chunk.len() > 1 {
                                s.rx_plain.extend_from_slice(&chunk[1..]);
                            }
                        } else if chunk.is_empty() {
                            s.rx_eof = true;
                            return Poll::Ready(Ok(()));
                        } else {
                            s.rx_plain.extend_from_slice(&chunk);
                        }
                        continue;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        if !s.tunnel_reply_verified && s.begin_next_fallback() {
                            continue;
                        }
                        return Poll::Ready(Err(e));
                    }
                }
            }

            let mut tmp = [0u8; 32768];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        if !self.tunnel_reply_verified {
                            if self.begin_next_fallback() {
                                continue;
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "Snell server closed connection before tunnel reply (check PSK, version, or obfs)",
                            )));
                        }
                        return Poll::Ready(Ok(()));
                    }
                    if self.rx_raw.len().saturating_add(filled.len()) > 512 * 1024 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Snell stream frame buffer overflow",
                        )));
                    }
                    self.rx_raw.extend_from_slice(filled);
                }
                Poll::Ready(Err(e)) => {
                    if !self.tunnel_reply_verified && self.begin_next_fallback() {
                        continue;
                    }
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for SnellStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        if self.tx_dead_before_reply && self.can_fallback() {
            let take = src.len().min(SNELL_MAX_LENGTH);
            if self.tx_replay_buf.len() + take <= 65536 {
                self.tx_replay_buf.extend_from_slice(&src[..take]);
            }
            return Poll::Ready(Ok(take));
        }
        while self.tx_pos < self.tx_buf.len() {
            let can_fb = self.can_fallback();
            let s = &mut *self;
            match Pin::new(&mut s.inner).poll_write(cx, &s.tx_buf[s.tx_pos..]) {
                Poll::Ready(Ok(0)) => {
                    if can_fb {
                        s.tx_dead_before_reply = true;
                        s.tx_buf.clear();
                        s.tx_pos = 0;
                        break;
                    }
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(n)) => s.tx_pos += n,
                Poll::Ready(Err(e)) => {
                    if can_fb {
                        s.tx_dead_before_reply = true;
                        s.tx_buf.clear();
                        s.tx_pos = 0;
                        break;
                    }
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_buf.clear();
        self.tx_pos = 0;
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let max_chunk = self.encoder.next_payload_limit();
        let take = src.len().min(max_chunk);
        if !self.tunnel_reply_verified && self.tx_replay_buf.len() + take <= 65536 {
            self.tx_replay_buf.extend_from_slice(&src[..take]);
        }
        if self.tx_dead_before_reply && self.can_fallback() {
            return Poll::Ready(Ok(take));
        }
        self.tx_buf = self.encoder.encode_frame(&src[..take])?;
        while self.tx_pos < self.tx_buf.len() {
            let can_fb = self.can_fallback();
            let s = &mut *self;
            match Pin::new(&mut s.inner).poll_write(cx, &s.tx_buf[s.tx_pos..]) {
                Poll::Ready(Ok(0)) => {
                    if can_fb {
                        s.tx_dead_before_reply = true;
                        s.tx_buf.clear();
                        s.tx_pos = 0;
                    }
                    break;
                }
                Poll::Ready(Ok(n)) => s.tx_pos += n,
                Poll::Ready(Err(e)) => {
                    if can_fb {
                        s.tx_dead_before_reply = true;
                        s.tx_buf.clear();
                        s.tx_pos = 0;
                        break;
                    }
                    return Poll::Ready(Err(e));
                }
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
        if self.tx_dead_before_reply && self.can_fallback() {
            return Poll::Ready(Ok(()));
        }
        while self.tx_pos < self.tx_buf.len() {
            let can_fb = self.can_fallback();
            let s = &mut *self;
            match Pin::new(&mut s.inner).poll_write(cx, &s.tx_buf[s.tx_pos..]) {
                Poll::Ready(Ok(0)) => {
                    if can_fb {
                        s.tx_dead_before_reply = true;
                        s.tx_buf.clear();
                        s.tx_pos = 0;
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(n)) => s.tx_pos += n,
                Poll::Ready(Err(e)) => {
                    if can_fb {
                        s.tx_dead_before_reply = true;
                        s.tx_buf.clear();
                        s.tx_pos = 0;
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        self.tx_buf.clear();
        self.tx_pos = 0;
        let can_fb = self.can_fallback();
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(Err(_)) if can_fb => {
                self.tx_dead_before_reply = true;
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shutdown_requested = true;
        if self.tx_dead_before_reply && self.can_fallback() {
            return Poll::Ready(Ok(()));
        }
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

        if !self.eof_chunk_queued {
            self.eof_chunk_queued = true;
            if self.encoder.supports_zero_chunk_half_close() {
                let _ = self.encoder.next_payload_limit();
                if let Ok(eof_frame) = self.encoder.encode_frame(&[]) {
                    self.tx_buf = eof_frame;
                }
            }
        }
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
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if !self.encoder.supports_zero_chunk_half_close() {
            return Pin::new(&mut self.inner).poll_shutdown(cx);
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_snell_v4_padding_shaping_outside_uniform_band() {
        let uniform_ct: Vec<u8> = (0..64).map(|i| if i % 2 == 0 { 0x55 } else { 0xaa }).collect();
        for _ in 0..16 {
            let pad_len = sample_v4_initial_padding();
            assert!((256..512).contains(&pad_len));
            let pad = make_v4_padding(&uniform_ct, pad_len);
            assert_eq!(pad.len(), pad_len);
            let ones: usize = uniform_ct.iter().chain(pad.iter()).map(|b| b.count_ones() as usize).sum();
            let total_bits = 8 * (uniform_ct.len() + pad.len());
            let zeros = total_bits - ones;
            let ratio = (ones as f64) / (zeros as f64);
            assert!(
                ratio <= 0.52 || ratio >= 1.58,
                "shaped ratio {ratio} must sit outside uniform random band"
            );
        }
    }

    #[tokio::test]
    async fn test_snell_all_versions_v1_v2_v3_v4_v5_roundtrip() {
        for ver in 1u8..=5u8 {
            let (client_io, mut server_io) = tokio::io::duplex(32768);
            let target = ProxyTargetAddr::Domain("snell.hajimi.dev".to_string(), 8443);

            let srv = tokio::spawn(async move {
                let mut c_salt = [0u8; 16];
                server_io.read_exact(&mut c_salt).await.unwrap();
                let mut dec = SnellDecoder::from_salt_versioned("snell-psk-secret", &c_salt, ver).unwrap();
                let mut raw = Vec::new();
                let mut buf = [0u8; 2048];

                let mut msgs = Vec::new();
                while msgs.len() < 2 {
                    let n = server_io.read(&mut buf).await.unwrap();
                    raw.extend_from_slice(&buf[..n]);
                    while let Some(m) = dec.try_decode(&mut raw).unwrap() {
                        msgs.push(m);
                    }
                }
                let expected_cmd = if ver == 2 { SNELL_CMD_CONNECT_V2 } else { SNELL_CMD_CONNECT };
                assert_eq!(&msgs[0][..3], &[1, expected_cmd, 0]);
                assert_eq!(msgs[1], b"SNELL_PING");

                let mut enc = SnellEncoder::new_versioned("snell-psk-secret", ver, 280).unwrap();
                let f_ready = enc.encode_frame(&[0x00]).unwrap();
                let f_pong = enc.encode_frame(b"SNELL_PONG").unwrap();
                server_io.write_all(&f_ready).await.unwrap();
                server_io.write_all(&f_pong).await.unwrap();
                if ver >= 4 {
                    let f_eof = enc.encode_frame(&[]).unwrap();
                    server_io.write_all(&f_eof).await.unwrap();
                } else {
                    server_io.shutdown().await.unwrap();
                }
            });

            let mut s = establish_snell_stream_versioned(
                Box::new(client_io),
                "snell-psk-secret",
                ver,
                false,
                None,
                None,
                8443,
                &target,
            )
            .await
            .unwrap();
            s.write_all(b"SNELL_PING").await.unwrap();
            s.flush().await.unwrap();
            let mut resp = [0u8; 10];
            s.read_exact(&mut resp).await.unwrap();
            assert_eq!(&resp, b"SNELL_PONG", "Snell v{ver} roundtrip failed");
            srv.await.unwrap();
        }
    }

    #[tokio::test]
    async fn test_snell_v4_16384_and_65535_large_frames_and_reuse_eof() {
        let (client_io, mut server_io) = tokio::io::duplex(256 * 1024);
        let target = ProxyTargetAddr::Domain("github.com".to_string(), 443);

        // Simulate `deploy_hajimi_test_nodes.sh` (`rem_r.read(16384)` -> 0x4000 chunks + 32768B + 65535B + keep-alive zero-chunk)
        let mut expected = Vec::with_capacity(260_000);
        for i in 0..260_000usize {
            expected.push(((i.wrapping_mul(131) ^ (i >> 7)) & 0xff) as u8);
        }
        let expected_srv = expected.clone();

        let srv = tokio::spawn(async move {
            let mut c_salt = [0u8; 16];
            server_io.read_exact(&mut c_salt).await.unwrap();
            let mut dec = SnellDecoder::from_salt_versioned("ExampleSnellPskPlaceholder00", &c_salt, 4).unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = server_io.read(&mut buf).await.unwrap();
                raw.extend_from_slice(&buf[..n]);
                if let Some(req) = dec.try_decode(&mut raw).unwrap() {
                    assert_eq!(&req[..3], &[1, SNELL_CMD_CONNECT, 0]);
                    break;
                }
            }

            let mut enc = SnellEncoder::new_versioned("ExampleSnellPskPlaceholder00", 4, 0).unwrap();
            server_io.write_all(&enc.encode_frame(&[0x00]).unwrap()).await.unwrap();
            // Send exact 16384-byte (`0x4000`) frames, a 32768-byte frame, and a 65535-byte frame!
            let sizes = [16384usize, 16384, 16384, 32768, 65535];
            let mut off = 0usize;
            for &sz in &sizes {
                let end = (off + sz).min(expected_srv.len());
                let f = enc.encode_frame(&expected_srv[off..end]).unwrap();
                server_io.write_all(&f).await.unwrap();
                off = end;
            }
            while off < expected_srv.len() {
                let end = (off + 16384).min(expected_srv.len());
                let f = enc.encode_frame(&expected_srv[off..end]).unwrap();
                server_io.write_all(&f).await.unwrap();
                off = end;
            }
            // Send in-band zero-chunk EOF while keeping `server_io` open (`reuse=true` pool behavior)
            server_io.write_all(&enc.encode_frame(&[]).unwrap()).await.unwrap();
            server_io.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let mut s = establish_snell_stream_versioned(
            Box::new(client_io),
            "ExampleSnellPskPlaceholder00",
            4,
            true,
            None,
            None,
            20003,
            &target,
        )
        .await
        .unwrap();

        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        assert_eq!(got.len(), expected.len());
        assert_eq!(got, expected);
        // Second read after zero-chunk EOF must also return 0 immediately without hanging!
        let mut extra = [0u8; 16];
        assert_eq!(s.read(&mut extra).await.unwrap(), 0);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn test_simple_obfs_http_incremental_scan_and_16kib_cap() {
        // 1. Split `\r\n\r\n` boundary + >16 KiB trailing body in a single chunk must succeed.
        let (c1, mut s1) = tokio::io::duplex(65536);
        let mut obfs1 = SimpleObfsStream::new(Box::new(c1), false, "www.bing.com", 80);
        tokio::spawn(async move {
            s1.write_all(b"HTTP/1.1 200 OK\r\nServer: nginx\r").await.unwrap();
            s1.flush().await.unwrap();
            let mut rest = b"\n\r\n".to_vec();
            rest.extend_from_slice(&vec![0x5Au8; 20_000]);
            s1.write_all(&rest).await.unwrap();
        });
        let mut out = vec![0u8; 20_000];
        obfs1.read_exact(&mut out).await.unwrap();
        assert_eq!(out, vec![0x5Au8; 20_000]);

        // 2. Unbounded HTTP header (>16384 bytes without `\r\n\r\n`) must reject with InvalidData.
        let (c2, mut s2) = tokio::io::duplex(65536);
        let mut obfs2 = SimpleObfsStream::new(Box::new(c2), false, "www.bing.com", 80);
        tokio::spawn(async move {
            let huge_hdr = vec![b'A'; 17_000];
            let _ = s2.write_all(&huge_hdr).await;
        });
        let mut buf = [0u8; 64];
        let err = obfs2.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
