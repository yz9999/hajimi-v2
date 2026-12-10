//! Pure-Rust Sudoku v0.5.2 Outbound Protocol (`SUDOKU-ASCII/sudoku` Wire-Exact Implementation).
//!
//! Reference implementation: `https://github.com/SUDOKU-ASCII/sudoku` (`v0.5.2-1`):
//! - Ed25519 master scalar (32B) & split private key (`r || k`, 64B) public-point recovery (`keypair.go`)
//! - Exact Go 1.x `math/rand` 607-tap additive lagged Fibonacci 288-grid shuffle (`grid.go` + `go_rand.rs`)
//! - Directional `table-type` (`prefer_ascii`, `prefer_entropy`, `up_ascii_down_entropy`, `up_entropy_down_ascii`)
//! - Custom 8-bit `x/p/v` entropy layout (`layout.go`, both `x` bits set on hints, `OnesCount8 >= 5` padding, `padMarker`)
//! - `wyrand` (`sudokuRand`) + `PackedConn` (`packedProtectedPrefixBytes = 14`, `padMarker` bit-reset)
//! - AEAD `RecordConn` (`HMAC-SHA256(base, "sudoku-record:" || method || epoch_be4)`, 32 MiB epoch rotation)
//! - Legacy HTTP/1.1 camouflage request prelude + KIP X25519 ECDH handshake + native `KIPTypeStartUoT (0x12)` UDP

use crate::carriers::{BoxedByteStream, SwarWebSocketStream};
use base64::Engine;
use crate::connector::ProxyTargetAddr;
use crate::go_rand::GoRand;
use crate::udp_relay::{decode_socks_addr, AsyncUdpSession};
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaNonce};
use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::scalar::Scalar;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use parking_lot::Mutex as SyncMutex;
use rand::Rng;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex as AsyncMutex;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

pub const KIP_CLIENT_HELLO: u8 = 0x01;
pub const KIP_SERVER_HELLO: u8 = 0x02;
pub const KIP_OPEN_TCP: u8 = 0x10;
pub const KIP_START_MUX: u8 = 0x11;
pub const KIP_START_UOT: u8 = 0x12;
pub const KIP_START_REV: u8 = 0x13;
pub const KIP_KEEP_ALIVE: u8 = 0x14;

pub const KIP_FEAT_OPEN_TCP: u32 = 1 << 0;
pub const KIP_FEAT_MUX: u32 = 1 << 1;
pub const KIP_FEAT_UOT: u32 = 1 << 2;
pub const KIP_FEAT_REVERSE: u32 = 1 << 3;
pub const KIP_FEAT_KEEP_ALIVE: u32 = 1 << 4;
pub const KIP_FEAT_ALL: u32 =
    KIP_FEAT_OPEN_TCP | KIP_FEAT_MUX | KIP_FEAT_UOT | KIP_FEAT_REVERSE | KIP_FEAT_KEEP_ALIVE;

const POISON_HINT: u8 = 64;
const NOT_HINT: u8 = 0x80;
const PROB_ONE: u64 = 1u64 << 32;
const MAX_PADDED_EXPANSION: usize = 9;
const ENCODE_SLACK: usize = 16;
const MAX_ENCODED_WRITE_SIZE: usize = 32 * 1024;
const PACKED_PROTECTED_PREFIX_BYTES: usize = 14;
const RECORD_HEADER_SIZE: usize = 12;
const MAX_FRAME_BODY_SIZE: usize = 65535;
const KEY_UPDATE_AFTER_BYTES: u64 = 32 << 20;

type Grid16 = [u8; 16];

/// Recovers the compressed Ed25519 public key hex (`psk`) and 8-byte `KIP` `userHash` from
/// either a 32-byte master scalar hex, a 64-byte split private key hex (`r || k`), or a plain PSK/public-key string.
/// Matches `pkg/crypto/keypair.go:RecoverPublicKey` + `internal/app/client.go:normalizeClientKey`.
pub fn normalize_sudoku_client_key(raw_key: &str) -> (String, [u8; 8]) {
    let trimmed = raw_key.trim();
    if let Ok(key_bytes) = hex::decode(trimmed) {
        if key_bytes.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&key_bytes);
            // Match `mihomo/transport/sudoku/init.go:ClientAEADSeed`: if 32-byte hex already decodes as a
            // valid compressed Ed25519 public point, preserve its canonical point hex verbatim!
            if let Some(pt) = curve25519_dalek::edwards::CompressedEdwardsY(arr).decompress() {
                let psk = hex::encode(pt.compress().as_bytes());
                let h = Sha256::digest(&key_bytes);
                let mut user_hash = [0u8; 8];
                user_hash.copy_from_slice(&h[..8]);
                return (psk, user_hash);
            }
        }
        let maybe_scalar: Option<Scalar> = match key_bytes.len() {
            32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&key_bytes);
                Scalar::from_canonical_bytes(arr).into()
            }
            64 => {
                let mut r_arr = [0u8; 32];
                let mut k_arr = [0u8; 32];
                r_arr.copy_from_slice(&key_bytes[..32]);
                k_arr.copy_from_slice(&key_bytes[32..]);
                let r_opt: Option<Scalar> = Scalar::from_canonical_bytes(r_arr).into();
                let k_opt: Option<Scalar> = Scalar::from_canonical_bytes(k_arr).into();
                match (r_opt, k_opt) {
                    (Some(r), Some(k)) => Some(r + k),
                    _ => None,
                }
            }
            _ => None,
        };
        if let Some(x) = maybe_scalar {
            let point = (&x * ED25519_BASEPOINT_TABLE).compress();
            let psk = hex::encode(point.as_bytes());
            let h = Sha256::digest(&key_bytes);
            let mut user_hash = [0u8; 8];
            user_hash.copy_from_slice(&h[..8]);
            return (psk, user_hash);
        }
    }
    let h = Sha256::digest(trimmed.as_bytes());
    let mut user_hash = [0u8; 8];
    user_hash.copy_from_slice(&h[..8]);
    (trimmed.to_string(), user_hash)
}

fn all_288_sudoku_grids() -> &'static Vec<Grid16> {
    static GRIDS: OnceLock<Vec<Grid16>> = OnceLock::new();
    GRIDS.get_or_init(|| {
        let mut res = Vec::with_capacity(288);
        let mut g = [0u8; 16];
        fn dfs(idx: usize, g: &mut Grid16, out: &mut Vec<Grid16>) {
            if idx == 16 {
                out.push(*g);
                return;
            }
            let r = idx / 4;
            let c = idx % 4;
            let br = (r / 2) * 2;
            let bc = (c / 2) * 2;
            for num in 1u8..=4 {
                let mut ok = true;
                for i in 0..4 {
                    if g[r * 4 + i] == num || g[i * 4 + c] == num {
                        ok = false;
                        break;
                    }
                }
                if ok {
                    for i in 0..2 {
                        for j in 0..2 {
                            if g[(br + i) * 4 + (bc + j)] == num {
                                ok = false;
                                break;
                            }
                        }
                    }
                }
                if ok {
                    g[idx] = num;
                    dfs(idx + 1, g, out);
                    g[idx] = 0;
                }
            }
        }
        dfs(0, &mut g, &mut res);
        res
    })
}

fn shuffled_grids(key: &str) -> Vec<Grid16> {
    let mut grids = all_288_sudoku_grids().clone();
    let digest = Sha256::digest(key.as_bytes());
    let seed = i64::from_be_bytes(digest[..8].try_into().unwrap());
    let mut rng = GoRand::new(seed);
    rng.shuffle(&mut grids);
    grids
}

fn all_1820_hint_positions() -> &'static Vec<[u8; 4]> {
    static POS: OnceLock<Vec<[u8; 4]>> = OnceLock::new();
    POS.get_or_init(|| {
        let mut out = Vec::with_capacity(1820);
        for a in 0u8..13 {
            for b in (a + 1)..14 {
                for c in (b + 1)..15 {
                    for d in (c + 1)..16 {
                        out.push([a, b, c, d]);
                    }
                }
            }
        }
        out
    })
}

fn perm_shifts_table() -> &'static [[u8; 4]; 24] {
    static PERMS: OnceLock<[[u8; 4]; 24]> = OnceLock::new();
    PERMS.get_or_init(|| {
        let mut shifts = [[0u8; 4]; 24];
        let mut n = 0usize;
        for a in 0u8..4 {
            for b in 0u8..4 {
                for c in 0u8..4 {
                    for d in 0u8..4 {
                        if a == b || a == c || a == d || b == c || b == d || c == d {
                            continue;
                        }
                        shifts[n] = [8 * a, 8 * b, 8 * c, 8 * d];
                        n += 1;
                    }
                }
            }
        }
        shifts
    })
}

#[derive(Clone)]
pub struct ByteLayout {
    pub name: String,
    pub pad_marker: u8,
    pub padding_pool: Vec<u8>,
    pub hint_idx: [u8; 256],
    pub encode_hint: [[u8; 16]; 4],
    pub encode_group: [u8; 64],
    pub decode_group: [u8; 256],
}

impl ByteLayout {
    fn index_hints(&mut self, aliases: &[u8]) {
        self.hint_idx = [NOT_HINT; 256];
        for &b in aliases {
            self.hint_idx[b as usize] = POISON_HINT;
        }
        for val in 0..4 {
            for pos in 0..16 {
                let b = self.encode_hint[val][pos];
                self.hint_idx[b as usize] = ((pos as u8) << 2) | (val as u8);
            }
        }
    }

    #[inline]
    fn hint_byte(&self, val: u8, pos: u8) -> u8 {
        self.encode_hint[(val & 0x03) as usize][(pos & 0x0f) as usize]
    }

    pub fn new_ascii() -> Self {
        let padding_pool: Vec<u8> = (0u8..32).map(|i| 0x20 + i).collect();
        let mut layout = Self {
            name: "ascii".to_string(),
            pad_marker: 0x3f,
            padding_pool,
            hint_idx: [NOT_HINT; 256],
            encode_hint: [[0u8; 16]; 4],
            encode_group: [0u8; 64],
            decode_group: [0xff; 256],
        };
        for val in 0..4usize {
            for pos in 0..16usize {
                let mut b = 0x40 | ((val as u8) << 4) | (pos as u8);
                if b == 0x7f {
                    b = b'\n';
                }
                layout.encode_hint[val][pos] = b;
            }
        }
        for group in 0..64usize {
            let mut b = 0x40 | (group as u8);
            if b == 0x7f {
                b = b'\n';
            }
            layout.encode_group[group] = b;
        }
        let mut aliases = Vec::with_capacity(128);
        for b in 0..=255u8 {
            if (b & 0x40) == 0x40 {
                layout.decode_group[b as usize] = b & 0x3f;
                aliases.push(b);
            }
        }
        layout.decode_group[b'\n' as usize] = 0x3f;
        layout.index_hints(&aliases);
        layout
    }

    pub fn new_entropy() -> Self {
        let mut padding_pool = Vec::with_capacity(16);
        for i in 0u8..8 {
            padding_pool.push(0x80 + i);
            padding_pool.push(0x10 + i);
        }
        let mut layout = Self {
            name: "entropy".to_string(),
            pad_marker: 0x80,
            padding_pool,
            hint_idx: [NOT_HINT; 256],
            encode_hint: [[0u8; 16]; 4],
            encode_group: [0u8; 64],
            decode_group: [0xff; 256],
        };
        for val in 0..4usize {
            for pos in 0..16usize {
                layout.encode_hint[val][pos] = ((val as u8) << 5) | (pos as u8);
            }
        }
        for group in 0..64usize {
            let v = group as u8;
            layout.encode_group[group] = ((v & 0x30) << 1) | (v & 0x0f);
        }
        for b in 0..=255u8 {
            if (b & 0x90) == 0 {
                layout.decode_group[b as usize] = ((b >> 1) & 0x30) | (b & 0x0f);
            }
        }
        layout.index_hints(&[]);
        layout
    }

    pub fn new_custom(pattern: &str) -> Option<Self> {
        let cleaned: String = pattern
            .trim()
            .chars()
            .filter(|c| !c.is_whitespace())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if cleaned.len() != 8 {
            return None;
        }
        let mut x_bits = Vec::with_capacity(2);
        let mut p_bits = Vec::with_capacity(2);
        let mut v_bits = Vec::with_capacity(4);
        for (i, c) in cleaned.chars().enumerate() {
            let bit = (7 - i) as u8;
            match c {
                'x' => x_bits.push(bit),
                'p' => p_bits.push(bit),
                'v' => v_bits.push(bit),
                _ => return None,
            }
        }
        if x_bits.len() != 2 || p_bits.len() != 2 || v_bits.len() != 4 {
            return None;
        }
        let x_mask: u8 = (1u8 << x_bits[0]) | (1u8 << x_bits[1]);
        let encode_bits = |val: u8, pos: u8, drop_x: Option<usize>| -> u8 {
            let mut out = x_mask;
            if let Some(dx) = drop_x {
                out &= !(1u8 << x_bits[dx]);
            }
            if (val & 0x02) != 0 {
                out |= 1u8 << p_bits[0];
            }
            if (val & 0x01) != 0 {
                out |= 1u8 << p_bits[1];
            }
            for (i, &bit) in v_bits.iter().enumerate() {
                if ((pos >> (3 - i)) & 0x01) == 1 {
                    out |= 1u8 << bit;
                }
            }
            out
        };

        let mut padding = Vec::new();
        for drop_idx in 0..2 {
            for val in 0..4u8 {
                for pos in 0..16u8 {
                    let b = encode_bits(val, pos, Some(drop_idx));
                    if b.count_ones() >= 5 && !padding.contains(&b) {
                        padding.push(b);
                    }
                }
            }
        }
        padding.sort_unstable();
        if padding.is_empty() {
            return None;
        }
        let mut layout = Self {
            name: format!("custom({cleaned})"),
            pad_marker: padding[0],
            padding_pool: padding,
            hint_idx: [NOT_HINT; 256],
            encode_hint: [[0u8; 16]; 4],
            encode_group: [0u8; 64],
            decode_group: [0xff; 256],
        };
        for val in 0..4u8 {
            for pos in 0..16u8 {
                let b = encode_bits(val, pos, None);
                let group = (val << 4) | pos;
                layout.encode_hint[val as usize][pos as usize] = b;
                layout.encode_group[group as usize] = b;
                layout.decode_group[b as usize] = group;
            }
        }
        layout.index_hints(&[]);
        Some(layout)
    }

    pub fn resolve(prefer_ascii: bool, custom_pattern: Option<&str>) -> Self {
        if prefer_ascii {
            return Self::new_ascii();
        }
        if let Some(pat) = custom_pattern.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(custom) = Self::new_custom(pat) {
                return custom;
            }
        }
        Self::new_entropy()
    }
}

/// Fast `wyrand` stream obfuscation PRNG (`pkg/obfs/sudoku/rand.go`).
#[derive(Clone, Copy)]
pub struct SudokuRand {
    pub state: u64,
}

impl SudokuRand {
    pub fn new_seeded() -> Self {
        let mut b = [0u8; 8];
        rand::thread_rng().fill(&mut b);
        Self {
            state: u64::from_be_bytes(b),
        }
    }

    pub fn from_seed(seed: i64) -> Self {
        Self { state: seed as u64 }
    }

    #[inline]
    pub fn wy_next(mut state: u64) -> (u64, u64) {
        state = state.wrapping_add(0xa076_1d64_78bd_642f);
        let prod = (state as u128).wrapping_mul((state ^ 0xe703_7ed1_a0b4_28db) as u128);
        let hi = (prod >> 64) as u64;
        let lo = prod as u64;
        (state, hi ^ lo)
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        let (st, out) = Self::wy_next(self.state);
        self.state = st;
        out
    }

    #[inline]
    pub fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    #[inline]
    pub fn intn(&mut self, n: usize) -> usize {
        if n <= 1 {
            return 0;
        }
        fast_intn_from_u32(self.next_u32(), n)
    }
}

#[inline]
fn fast_intn_from_u32(u: u32, n: usize) -> usize {
    (((u as u64) * (n as u64)) >> 32) as usize
}

pub fn pick_padding_threshold(rng: &mut SudokuRand, p_min: u8, p_max: u8) -> u64 {
    let min_pct = p_min.min(100) as u64;
    let max_pct = p_max.min(100).max(p_min.min(100)) as u64;
    let min_thr = (min_pct * PROB_ONE) / 100;
    let max_thr = (max_pct * PROB_ONE) / 100;
    if max_thr <= min_thr {
        return min_thr;
    }
    let u = rng.next_u32() as u64;
    min_thr + ((u * (max_thr - min_thr)) >> 32)
}

#[inline]
fn permute_puzzle(puzzle: u32, s: &[u8; 4]) -> u32 {
    ((puzzle >> (s[0] & 31)) & 0xff)
        | (((puzzle >> (s[1] & 31)) & 0xff) << 8)
        | (((puzzle >> (s[2] & 31)) & 0xff) << 16)
        | ((puzzle >> (s[3] & 31)) << 24)
}

#[inline]
fn pad_slot(state: u64, threshold: u64, pool: &[u8], w: &mut [u8; 16], k: usize) -> (u64, usize) {
    let (next_state, draw) = SudokuRand::wy_next(state);
    w[k & 15] = pool[(((draw >> 32) * (pool.len() as u64)) >> 32) as usize];
    let step = ((draw & 0xffff_ffff).wrapping_sub(threshold) >> 63) as usize;
    (next_state, k + step)
}

pub struct SudokuTable {
    pub is_ascii: bool,
    pub layout: ByteLayout,
    pub puzzle_start: [u32; 257],
    pub puzzles: Vec<u32>,
    pub hint_sets: [[u64; 5]; 128],
}

static SUDOKU_TABLE_CACHE: OnceLock<SyncMutex<HashMap<(String, bool, String), Arc<SudokuTable>>>> =
    OnceLock::new();

impl SudokuTable {
    pub fn build(key: &str, prefer_ascii: bool) -> Arc<Self> {
        Self::build_with_custom(key, prefer_ascii, None)
    }

    pub fn build_with_custom(key: &str, prefer_ascii: bool, custom_table: Option<&str>) -> Arc<Self> {
        let norm_custom = if prefer_ascii {
            String::new()
        } else {
            custom_table
                .map(|s| {
                    s.trim()
                        .chars()
                        .filter(|c| !c.is_whitespace())
                        .map(|c| c.to_ascii_lowercase())
                        .collect::<String>()
                })
                .unwrap_or_default()
        };
        let cache_key = (key.to_string(), prefer_ascii, norm_custom.clone());
        let cache = SUDOKU_TABLE_CACHE.get_or_init(|| SyncMutex::new(HashMap::with_capacity(16)));
        if let Some(hit) = cache.lock().get(&cache_key) {
            return hit.clone();
        }

        let layout = ByteLayout::resolve(
            prefer_ascii,
            if norm_custom.is_empty() {
                None
            } else {
                Some(norm_custom.as_str())
            },
        );
        let grids = shuffled_grids(key);
        let mut hint_sets = [[0u64; 5]; 128];
        for (k, g) in grids.iter().enumerate() {
            for (pos, &val) in g.iter().enumerate() {
                let h = (pos << 2) | ((val - 1) as usize);
                hint_sets[h][k >> 6] |= 1u64 << (k & 63);
            }
        }

        let mut table = Self {
            is_ascii: layout.name == "ascii",
            layout,
            puzzle_start: [0u32; 257],
            puzzles: Vec::with_capacity(24 * 1024),
            hint_sets,
        };

        let positions_list = all_1820_hint_positions();
        for byte_val in 0..256usize {
            table.puzzle_start[byte_val] = table.puzzles.len() as u32;
            let g = &grids[byte_val];
            for positions in positions_list {
                let h0 = (positions[0] << 2) | (g[positions[0] as usize] - 1);
                let h1 = (positions[1] << 2) | (g[positions[1] as usize] - 1);
                let h2 = (positions[2] << 2) | (g[positions[2] as usize] - 1);
                let h3 = (positions[3] << 2) | (g[positions[3] as usize] - 1);
                if table.decode_hints(h0, h1, h2, h3) != Some(byte_val as u8) {
                    continue;
                }
                let mut puzzle = 0u32;
                for (i, &pos) in positions.iter().enumerate() {
                    let hb = table.layout.hint_byte(g[pos as usize] - 1, pos);
                    puzzle |= (hb as u32) << (8 * i);
                }
                table.puzzles.push(puzzle);
            }
        }
        table.puzzle_start[256] = table.puzzles.len() as u32;

        let built = Arc::new(table);
        let mut guard = cache.lock();
        if guard.len() >= 64 {
            guard.clear();
        }
        guard.insert(cache_key, built.clone());
        built
    }

    #[inline]
    pub fn decode_hints(&self, a: u8, b: u8, c: u8, d: u8) -> Option<u8> {
        let sa = &self.hint_sets[(a & 127) as usize];
        let sb = &self.hint_sets[(b & 127) as usize];
        let sc = &self.hint_sets[(c & 127) as usize];
        let sd = &self.hint_sets[(d & 127) as usize];

        let r0 = sa[0] & sb[0] & sc[0] & sd[0];
        let r1 = sa[1] & sb[1] & sc[1] & sd[1];
        let r2 = sa[2] & sb[2] & sc[2] & sd[2];
        let r3 = sa[3] & sb[3] & sc[3] & sd[3];
        let r4 = sa[4] & sb[4] & sc[4] & sd[4];

        let multi = (r0 & r0.wrapping_sub(1))
            | (r1 & r1.wrapping_sub(1))
            | (r2 & r2.wrapping_sub(1))
            | (r3 & r3.wrapping_sub(1))
            | r4;
        let mut non_empty = 0u64;
        let mut word = 0usize;
        if r1 != 0 {
            non_empty += 1;
            word = 64;
        }
        if r2 != 0 {
            non_empty += 1;
            word = 128;
        }
        if r3 != 0 {
            non_empty += 1;
            word = 192;
        }
        if r0 != 0 {
            non_empty += 1;
        }
        if (multi | (non_empty ^ 1)) != 0 {
            return None;
        }
        let rank = word + ((r0 | r1 | r2 | r3).trailing_zeros() as usize);
        Some(rank as u8)
    }

    #[inline]
    pub fn pick_puzzle(&self, b: u8, draw: u64) -> u32 {
        let first = self.puzzle_start[b as usize];
        let count = (self.puzzle_start[(b as usize) + 1] - first) as u64;
        let idx = first + ((((draw >> 32) * count) >> 32) as u32);
        let puzzle = self.puzzles[idx as usize];
        let perms = perm_shifts_table();
        let perm_idx = (((draw & 0xffff_ffff) * (perms.len() as u64)) >> 32) as usize;
        permute_puzzle(puzzle, &perms[perm_idx])
    }

    pub fn solve_4_hints(&self, wire_hints: &[u8; 4]) -> Option<u8> {
        let h0 = self.layout.hint_idx[wire_hints[0] as usize];
        let h1 = self.layout.hint_idx[wire_hints[1] as usize];
        let h2 = self.layout.hint_idx[wire_hints[2] as usize];
        let h3 = self.layout.hint_idx[wire_hints[3] as usize];
        if (h0 | h1 | h2 | h3) & NOT_HINT != 0 {
            return None;
        }
        self.decode_hints(h0, h1, h2, h3)
    }

    pub fn encode_bytes_range(&self, input: &[u8], pad_min_pct: u8, pad_max_pct: u8) -> Vec<u8> {
        let mut enc = ClassicSudokuEncoder::new(Arc::new(self.clone_shallow()), pad_min_pct, pad_max_pct);
        let mut out = Vec::new();
        enc.encode_write(input, &mut out);
        out
    }

    pub fn encode_bytes(&self, input: &[u8], pad_rate_pct: u8) -> Vec<u8> {
        self.encode_bytes_range(input, pad_rate_pct, pad_rate_pct)
    }

    pub fn encode_packed_bytes(&self, input: &[u8], pad_min_pct: u8, pad_max_pct: u8) -> Vec<u8> {
        let mut enc = PackedSudokuEncoder::new(Arc::new(self.clone_shallow()), pad_min_pct, pad_max_pct);
        let mut out = Vec::new();
        enc.encode_write(input, &mut out);
        out
    }

    fn clone_shallow(&self) -> Self {
        Self {
            is_ascii: self.is_ascii,
            layout: self.layout.clone(),
            puzzle_start: self.puzzle_start,
            puzzles: self.puzzles.clone(),
            hint_sets: self.hint_sets,
        }
    }
}

pub struct ClassicSudokuEncoder {
    pub table: Arc<SudokuTable>,
    pub rng: SudokuRand,
    pub padding_threshold: u64,
}

impl ClassicSudokuEncoder {
    pub fn new(table: Arc<SudokuTable>, p_min: u8, p_max: u8) -> Self {
        let mut rng = SudokuRand::new_seeded();
        let padding_threshold = pick_padding_threshold(&mut rng, p_min, p_max);
        Self {
            table,
            rng,
            padding_threshold,
        }
    }

    fn append_payload_slice(&mut self, dst: &mut Vec<u8>, p: &[u8]) {
        if p.is_empty() {
            return;
        }
        let mut state = self.rng.state;
        if self.padding_threshold == 0 {
            dst.reserve(p.len() * 4);
            for &b in p {
                let (ns, draw) = SudokuRand::wy_next(state);
                state = ns;
                let hints = self.table.pick_puzzle(b, draw);
                dst.extend_from_slice(&hints.to_le_bytes());
            }
            self.rng.state = state;
            return;
        }

        dst.reserve(p.len() * MAX_PADDED_EXPANSION + ENCODE_SLACK);
        let pool = &self.table.layout.padding_pool;
        let thr = self.padding_threshold;
        for &b in p {
            let (ns, draw) = SudokuRand::wy_next(state);
            state = ns;
            let hints = self.table.pick_puzzle(b, draw);
            let mut w = [0u8; 16];
            let (s1, k1) = pad_slot(state, thr, pool, &mut w, 0);
            let (s2, k2) = pad_slot(s1, thr, pool, &mut w, k1);
            w[k2 & 15] = hints as u8;
            let (s3, k3) = pad_slot(s2, thr, pool, &mut w, k2 + 1);
            w[k3 & 15] = (hints >> 8) as u8;
            let (s4, k4) = pad_slot(s3, thr, pool, &mut w, k3 + 1);
            w[k4 & 15] = (hints >> 16) as u8;
            let (s5, k5) = pad_slot(s4, thr, pool, &mut w, k4 + 1);
            w[k5 & 15] = (hints >> 24) as u8;
            state = s5;
            dst.extend_from_slice(&w[..k5 + 1]);
        }
        self.rng.state = state;
    }

    /// Exact port of `writeSudokuPayload` (`pkg/obfs/sudoku/write_buffer.go`).
    pub fn encode_write(&mut self, mut p: &[u8], out: &mut Vec<u8>) {
        if p.is_empty() {
            return;
        }
        let max_exp = if self.padding_threshold == 0 {
            4
        } else {
            MAX_PADDED_EXPANSION
        };
        let needed = (p.len().min(MAX_ENCODED_WRITE_SIZE) * max_exp + ENCODE_SLACK).min(MAX_ENCODED_WRITE_SIZE);
        let batch_cap = if needed <= 2048 { needed } else { MAX_ENCODED_WRITE_SIZE };
        let mut batch = Vec::with_capacity(batch_cap);

        while !p.is_empty() {
            let avail_slots = batch_cap.saturating_sub(batch.len() + ENCODE_SLACK) / max_exp;
            let n = p.len().min(avail_slots);
            if n == 0 {
                out.extend_from_slice(&batch);
                batch.clear();
                continue;
            }
            self.append_payload_slice(&mut batch, &p[..n]);
            p = &p[n..];
        }
        if self.padding_threshold != 0 {
            let draw = self.rng.next_u64();
            if (draw & 0xffff_ffff) < self.padding_threshold {
                let pool = &self.table.layout.padding_pool;
                let idx = (((draw >> 32) * (pool.len() as u64)) >> 32) as usize;
                batch.push(pool[idx]);
            }
        }
        out.extend_from_slice(&batch);
    }
}

pub struct PackedSudokuEncoder {
    pub table: Arc<SudokuTable>,
    pub rng: SudokuRand,
    pub padding_threshold: u64,
    pub pad_marker: u8,
    pub pad_pool: Vec<u8>,
    bit_buf: u64,
    bit_count: usize,
}

impl PackedSudokuEncoder {
    pub fn new(table: Arc<SudokuTable>, p_min: u8, p_max: u8) -> Self {
        let mut rng = SudokuRand::new_seeded();
        let padding_threshold = pick_padding_threshold(&mut rng, p_min, p_max);
        let pad_marker = table.layout.pad_marker;
        let mut pad_pool: Vec<u8> = table
            .layout
            .padding_pool
            .iter()
            .copied()
            .filter(|&b| b != pad_marker)
            .collect();
        if pad_pool.is_empty() {
            pad_pool.push(pad_marker);
        }
        Self {
            table,
            rng,
            padding_threshold,
            pad_marker,
            pad_pool,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    #[inline]
    fn maybe_append_padding(&mut self, out: &mut Vec<u8>) {
        if self.padding_threshold != 0 {
            let u = self.rng.next_u32() as u64;
            if u < self.padding_threshold {
                let idx = fast_intn_from_u32(self.rng.next_u32(), self.pad_pool.len());
                out.push(self.pad_pool[idx]);
            }
        }
    }

    #[inline]
    fn append_packed_group(&mut self, out: &mut Vec<u8>, group: u8) {
        self.maybe_append_padding(out);
        out.push(self.table.layout.encode_group[(group & 0x3f) as usize]);
    }

    #[inline]
    fn append_byte(&mut self, out: &mut Vec<u8>, b: u8) {
        self.bit_buf = (self.bit_buf << 8) | (b as u64);
        self.bit_count += 8;
        while self.bit_count >= 6 {
            self.bit_count -= 6;
            let group = (self.bit_buf >> self.bit_count) as u8;
            self.bit_buf &= (1u64 << self.bit_count) - 1;
            self.append_packed_group(out, group);
        }
    }

    #[inline]
    fn append_forced_padding(&mut self, out: &mut Vec<u8>) {
        let idx = self.rng.intn(self.pad_pool.len());
        out.push(self.pad_pool[idx]);
    }

    fn write_protected_prefix(&mut self, out: &mut Vec<u8>, p: &[u8]) -> usize {
        if p.is_empty() {
            return 0;
        }
        let limit = p.len().min(PACKED_PROTECTED_PREFIX_BYTES);
        let mut pad_count = 0usize;
        while pad_count < 1 + self.rng.intn(2) {
            self.append_forced_padding(out);
            pad_count += 1;
        }
        let mut gap = 1 + self.rng.intn(2);
        let mut effective = 0usize;
        for &b in &p[..limit] {
            self.append_byte(out, b);
            effective += 1;
            if effective >= gap {
                self.append_forced_padding(out);
                effective = 0;
                gap = 1 + self.rng.intn(2);
            }
        }
        limit
    }

    fn append_packed_blocks(&mut self, out: &mut Vec<u8>, mut p: &[u8]) {
        let encode = &self.table.layout.encode_group;
        if self.padding_threshold == 0 {
            while p.len() >= 3 {
                let (b0, b1, b2) = (p[0], p[1], p[2]);
                out.extend_from_slice(&[
                    encode[(b0 >> 2) as usize],
                    encode[(((b0 & 3) << 4) | (b1 >> 4)) as usize],
                    encode[(((b1 & 15) << 2) | (b2 >> 6)) as usize],
                    encode[(b2 & 63) as usize],
                ]);
                p = &p[3..];
            }
            return;
        }
        while p.len() >= 3 {
            let (b0, b1, b2) = (p[0], p[1], p[2]);
            let groups = [
                b0 >> 2,
                ((b0 & 3) << 4) | (b1 >> 4),
                ((b1 & 15) << 2) | (b2 >> 6),
                b2 & 63,
            ];
            for g in groups {
                if (self.rng.next_u32() as u64) < self.padding_threshold {
                    let idx = fast_intn_from_u32(self.rng.next_u32(), self.pad_pool.len());
                    out.push(self.pad_pool[idx]);
                }
                out.push(encode[g as usize]);
            }
            p = &p[3..];
        }
    }

    /// Exact port of `PackedConn.Write` (`pkg/obfs/sudoku/packed.go`).
    pub fn encode_write(&mut self, p: &[u8], dst: &mut Vec<u8>) {
        if p.is_empty() {
            return;
        }
        let needed = (p.len().min(MAX_ENCODED_WRITE_SIZE) * 3 + 64).min(MAX_ENCODED_WRITE_SIZE);
        let batch_cap = if needed <= 2048 { needed } else { MAX_ENCODED_WRITE_SIZE };
        let mut out = Vec::with_capacity(batch_cap);

        let mut i = self.write_protected_prefix(&mut out, p);
        let n = p.len();

        while self.bit_count > 0 && i < n {
            self.maybe_append_padding(&mut out);
            self.append_byte(&mut out, p[i]);
            i += 1;
        }

        let end = i + ((n - i) / 3) * 3;
        let block_size = if self.padding_threshold != 0 { 8usize } else { 4usize };
        while i < end {
            let room = batch_cap.saturating_sub(out.len() + 8);
            let count = ((room / block_size) * 3).min(end - i);
            if count == 0 {
                dst.extend_from_slice(&out);
                out.clear();
                continue;
            }
            self.append_packed_blocks(&mut out, &p[i..i + count]);
            i += count;
        }

        while i < n {
            self.append_byte(&mut out, p[i]);
            i += 1;
        }

        if self.bit_count > 0 {
            let group = (self.bit_buf << (6 - self.bit_count)) as u8;
            self.bit_buf = 0;
            self.bit_count = 0;
            self.append_packed_group(&mut out, group);
            out.push(self.pad_marker);
        }

        self.maybe_append_padding(&mut out);
        dst.extend_from_slice(&out);
    }
}

#[derive(Clone, Default)]
pub struct DownlinkDecoderState {
    pure_mode: bool,
    framed_records: bool,
    any_non_hint_resets: bool,
    hint_buf: [u8; 4],
    hint_cnt: usize,
    bit_acc: u64,
    bit_cnt: u8,
    rec_hdr: [u8; 2],
    rec_hdr_len: u8,
    rec_body_rem: usize,
}

impl DownlinkDecoderState {
    pub fn new(pure_mode: bool) -> Self {
        Self::new_framed(pure_mode, false)
    }

    pub fn new_framed(pure_mode: bool, framed_records: bool) -> Self {
        Self {
            pure_mode,
            framed_records,
            any_non_hint_resets: false,
            hint_buf: [0u8; 4],
            hint_cnt: 0,
            bit_acc: 0,
            bit_cnt: 0,
            rec_hdr: [0u8; 2],
            rec_hdr_len: 0,
            rec_body_rem: 0,
        }
    }

    #[inline]
    fn on_framed_byte(&mut self, decoded_b: u8) {
        if !self.framed_records {
            return;
        }
        if self.rec_hdr_len == 0 {
            self.rec_hdr[0] = decoded_b;
            self.rec_hdr_len = 1;
        } else if self.rec_hdr_len == 1 {
            self.rec_hdr[1] = decoded_b;
            let rlen = u16::from_be_bytes(self.rec_hdr) as usize;
            if rlen == 0 {
                self.rec_hdr_len = 0;
                self.bit_acc = 0;
                self.bit_cnt = 0;
            } else {
                self.rec_hdr_len = 2;
                self.rec_body_rem = rlen;
            }
        } else if self.rec_body_rem > 0 {
            self.rec_body_rem -= 1;
            if self.rec_body_rem == 0 {
                self.rec_hdr_len = 0;
                // RecordConn.Write calls PackedConn.Write once per frame, which flushes
                // residual 2/4 zero-fill bits at the end of every encrypted record!
                self.bit_acc = 0;
                self.bit_cnt = 0;
            }
        }
    }

    pub fn feed_wire_bytes(&mut self, table: &SudokuTable, chunk: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        if self.pure_mode {
            let hint_idx = &table.layout.hint_idx;
            for &b in chunk {
                let idx = hint_idx[b as usize];
                if (idx & NOT_HINT) != 0 {
                    continue;
                }
                self.hint_buf[self.hint_cnt] = idx;
                self.hint_cnt += 1;
                if self.hint_cnt == 4 {
                    let solved = table
                        .decode_hints(
                            self.hint_buf[0],
                            self.hint_buf[1],
                            self.hint_buf[2],
                            self.hint_buf[3],
                        )
                        .ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidData, "Sudoku INVALID_SUDOKU_MAP_MISS")
                        })?;
                    out.push(solved);
                    self.hint_cnt = 0;
                }
            }
        } else {
            let decode_grp = &table.layout.decode_group;
            let pad_marker = table.layout.pad_marker;
            let mut i = 0usize;
            while i < chunk.len() {
                if self.bit_cnt == 0
                    && i + 3 < chunk.len()
                    && (!self.framed_records || (self.rec_hdr_len == 2 && self.rec_body_rem >= 3))
                {
                    let g1 = decode_grp[chunk[i] as usize];
                    let g2 = decode_grp[chunk[i + 1] as usize];
                    let g3 = decode_grp[chunk[i + 2] as usize];
                    let g4 = decode_grp[chunk[i + 3] as usize];
                    if (g1 | g2 | g3 | g4) < 64 {
                        out.push((g1 << 2) | (g2 >> 4));
                        out.push((g2 << 4) | (g3 >> 2));
                        out.push((g3 << 6) | g4);
                        if self.framed_records {
                            self.rec_body_rem -= 3;
                            if self.rec_body_rem == 0 {
                                self.rec_hdr_len = 0;
                            }
                        }
                        i += 4;
                        continue;
                    }
                }
                let b = chunk[i];
                i += 1;
                let grp = decode_grp[b as usize];
                if grp >= 64 {
                    if !self.framed_records && (b == pad_marker || self.any_non_hint_resets) {
                        self.bit_acc = 0;
                        self.bit_cnt = 0;
                    }
                    continue;
                }
                self.bit_acc = (self.bit_acc << 6) | (grp as u64);
                self.bit_cnt += 6;
                if self.bit_cnt >= 8 {
                    self.bit_cnt -= 8;
                    let decoded_b = (self.bit_acc >> self.bit_cnt) as u8;
                    if self.bit_cnt == 0 {
                        self.bit_acc = 0;
                    } else {
                        self.bit_acc &= (1u64 << self.bit_cnt) - 1;
                    }
                    out.push(decoded_b);
                    self.on_framed_byte(decoded_b);
                }
            }
        }
        Ok(())
    }
}

/// Parses directional `table-type` into `(uplink_is_ascii, downlink_is_ascii, canonical_mode)`.
/// Matches `pkg/obfs/sudoku/ascii_mode.go:ParseASCIIMode`.
pub fn resolve_sudoku_directional_modes(table_type: Option<&str>) -> (bool, bool) {
    let (up, down, _) = parse_sudoku_ascii_mode(table_type);
    (up, down)
}

pub fn parse_sudoku_ascii_mode(table_type: Option<&str>) -> (bool, bool, &'static str) {
    let raw = table_type.unwrap_or("").trim().to_ascii_lowercase();
    match raw.as_str() {
        "ascii" | "prefer_ascii" => (true, true, "prefer_ascii"),
        "" | "entropy" | "prefer_entropy" => (false, false, "prefer_entropy"),
        "up_ascii_down_entropy" | "up_prefer_ascii_down_entropy" | "up_ascii_down_prefer_entropy" => {
            (true, false, "up_ascii_down_entropy")
        }
        "up_entropy_down_ascii" | "up_prefer_entropy_down_ascii" | "up_entropy_down_prefer_ascii" => {
            (false, true, "up_entropy_down_ascii")
        }
        "up_ascii_down_ascii" => (true, true, "prefer_ascii"),
        "up_entropy_down_entropy" => (false, false, "prefer_entropy"),
        _ => (true, true, "prefer_ascii"),
    }
}

pub fn sudoku_table_hint_fingerprint(
    psk: &str,
    canonical_mode: &str,
    up_is_ascii: bool,
    down_is_ascii: bool,
    custom_pattern: Option<&str>,
) -> u32 {
    let clean_pat = custom_pattern
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let up_pat = if up_is_ascii { "" } else { clean_pat.as_str() };
    let down_pat = if down_is_ascii { "" } else { clean_pat.as_str() };
    let joined = format!("sudoku-table-hint\x00{psk}\x00{canonical_mode}\x00{up_pat}\x00{down_pat}");
    let sum = Sha256::digest(joined.as_bytes());
    u32::from_be_bytes([sum[0], sum[1], sum[2], sum[3]])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SudokuHttpMaskMode {
    Auto,
    Legacy,
    Ws,
    Stream,
    Poll,
    Disabled,
}

impl SudokuHttpMaskMode {
    pub fn parse(disable_http_mask: bool, mode_opt: Option<&str>) -> Self {
        if disable_http_mask {
            return Self::Disabled;
        }
        match mode_opt.unwrap_or("legacy").trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "disable" | "disabled" | "false" => Self::Disabled,
            "ws" | "websocket" => Self::Ws,
            "stream" => Self::Stream,
            "poll" => Self::Poll,
            "auto" => Self::Auto,
            _ => Self::Legacy,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SudokuProtoVersion {
    /// Sudoku `v0.3.0` – `v0.5.2+` (`RecordConn` epoch/seq AEAD + KIP X25519 ECDH handshake).
    KipV3ToV5,
    /// Historical Sudoku `v0.1.0` – `v0.2.6` / `Mihomo <= v1.19.21` (`AEADConn` 12B-random-nonce + `[ts8|hash8]` + `[mode1]`).
    LegacyAeadV1ToV2,
}

impl SudokuProtoVersion {
    pub fn parse_opt(ver_opt: Option<&str>) -> Option<Self> {
        let v = ver_opt?.trim().to_ascii_lowercase();
        match v.as_str() {
            "1" | "2" | "v1" | "v2" | "0.1" | "0.2" | "v0.1" | "v0.2" | "legacy" => {
                Some(Self::LegacyAeadV1ToV2)
            }
            "3" | "4" | "5" | "v3" | "v4" | "v5" | "0.3" | "0.4" | "0.5" | "v0.3" | "v0.4" | "v0.5" | "kip" => {
                Some(Self::KipV3ToV5)
            }
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SudokuDialOptions<'a> {
    pub key: &'a str,
    pub aead_method: &'a str,
    pub table_type: Option<&'a str>,
    pub custom_table: Option<&'a str>,
    pub padding_min: u8,
    pub padding_max: u8,
    pub enable_pure_downlink: bool,
    pub disable_http_mask: bool,
    pub mask_host: &'a str,
    pub send_table_hint: bool,
    pub http_mask_mode: SudokuHttpMaskMode,
    pub mask_path_root: Option<&'a str>,
    pub proto_version: SudokuProtoVersion,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LearnedSudokuMode {
    pub proto_version: SudokuProtoVersion,
    pub mask_mode: SudokuHttpMaskMode,
    pub force_entropy_uplink: bool,
    pub send_table_hint: bool,
}

#[derive(Clone, Copy, Debug)]
struct LearnedSudokuEntry {
    mode: LearnedSudokuMode,
    fail_strikes: u8,
}

const SUDOKU_LEARNED_MAX_STRIKES: u8 = 3;
const SUDOKU_KIP_IDLE_MAX_PER_KEY: usize = 3;
const SUDOKU_KIP_IDLE_TTL: std::time::Duration = std::time::Duration::from_millis(3200);

type SudokuEndpointKey = (std::net::SocketAddr, [u8; 8]);
type SudokuIdleKey = (std::net::SocketAddr, [u8; 32]);

struct IdleSudokuKipTunnel {
    stream: SudokuStream,
    created: std::time::Instant,
}

static SUDOKU_LEARNED_MODES: OnceLock<SyncMutex<HashMap<SudokuEndpointKey, LearnedSudokuEntry>>> = OnceLock::new();
static SUDOKU_PROBE_LOCKS: OnceLock<SyncMutex<HashMap<SudokuEndpointKey, std::sync::Arc<AsyncMutex<()>>>>> =
    OnceLock::new();
static SUDOKU_KIP_IDLE_POOL: OnceLock<SyncMutex<HashMap<SudokuIdleKey, Vec<IdleSudokuKipTunnel>>>> = OnceLock::new();

pub fn shutdown_sudoku_pools() {
    if let Some(m) = SUDOKU_KIP_IDLE_POOL.get() {
        m.lock().clear();
    }
    if let Some(m) = SUDOKU_LEARNED_MODES.get() {
        m.lock().clear();
    }
}

fn acquire_sudoku_probe_lock(sa: std::net::SocketAddr, raw_key: &str) -> std::sync::Arc<AsyncMutex<()>> {
    let (_, uh) = normalize_sudoku_client_key(raw_key);
    let key = (sa, uh);
    let mut g = SUDOKU_PROBE_LOCKS
        .get_or_init(|| SyncMutex::new(HashMap::new()))
        .lock();
    if g.len() >= 128 {
        g.retain(|_, arc| std::sync::Arc::strong_count(arc) > 1);
        if g.len() >= 128 {
            g.clear();
        }
    }
    g.entry(key)
        .or_insert_with(|| std::sync::Arc::new(AsyncMutex::new(())))
        .clone()
}

pub fn get_learned_sudoku_mode(sa: std::net::SocketAddr, raw_key: &str) -> Option<LearnedSudokuMode> {
    let (_, uh) = normalize_sudoku_client_key(raw_key);
    SUDOKU_LEARNED_MODES
        .get_or_init(|| SyncMutex::new(HashMap::new()))
        .lock()
        .get(&(sa, uh))
        .map(|e| e.mode)
}

pub fn set_learned_sudoku_mode(sa: std::net::SocketAddr, raw_key: &str, mode: LearnedSudokuMode) {
    let (_, uh) = normalize_sudoku_client_key(raw_key);
    let mut g = SUDOKU_LEARNED_MODES
        .get_or_init(|| SyncMutex::new(HashMap::new()))
        .lock();
    if g.len() >= 256 {
        g.clear();
    }
    g.insert((sa, uh), LearnedSudokuEntry { mode, fail_strikes: 0 });
}

fn record_learned_sudoku_failure(sa: std::net::SocketAddr, raw_key: &str) {
    let (_, uh) = normalize_sudoku_client_key(raw_key);
    let Some(m) = SUDOKU_LEARNED_MODES.get() else {
        return;
    };
    let mut g = m.lock();
    let key = (sa, uh);
    let evict = if let Some(entry) = g.get_mut(&key) {
        entry.fail_strikes = entry.fail_strikes.saturating_add(1);
        entry.fail_strikes >= SUDOKU_LEARNED_MAX_STRIKES
    } else {
        false
    };
    if evict {
        g.remove(&key);
    }
}

pub fn clear_learned_sudoku_mode(sa: std::net::SocketAddr, raw_key: &str) {
    let (_, uh) = normalize_sudoku_client_key(raw_key);
    if let Some(m) = SUDOKU_LEARNED_MODES.get() {
        m.lock().remove(&(sa, uh));
    }
}

fn compute_sudoku_idle_key(
    sa: std::net::SocketAddr,
    opts: &SudokuDialOptions<'_>,
    mode: LearnedSudokuMode,
) -> SudokuIdleKey {
    let mut h = Sha256::new();
    h.update(opts.key.as_bytes());
    h.update([0]);
    h.update(opts.aead_method.as_bytes());
    h.update([0]);
    h.update(opts.table_type.unwrap_or("").as_bytes());
    h.update([0]);
    h.update(opts.custom_table.unwrap_or("").as_bytes());
    h.update([
        opts.padding_min,
        opts.padding_max,
        u8::from(opts.enable_pure_downlink),
        u8::from(opts.disable_http_mask),
        mode.mask_mode as u8,
        mode.proto_version as u8,
        u8::from(mode.force_entropy_uplink),
        u8::from(mode.send_table_hint),
    ]);
    h.update(opts.mask_host.as_bytes());
    h.update([0]);
    h.update(opts.mask_path_root.unwrap_or("").as_bytes());
    h.update(crate::carriers::get_windows_outbound_ifindex().to_le_bytes());
    (sa, h.finalize().into())
}

fn is_sudoku_idle_stream_open(stream: &mut SudokuStream) -> bool {
    unsafe fn noop_clone(_: *const ()) -> std::task::RawWaker {
        std::task::RawWaker::new(std::ptr::null(), &VTABLE)
    }
    unsafe fn noop(_: *const ()) {}
    static VTABLE: std::task::RawWakerVTable = std::task::RawWakerVTable::new(noop_clone, noop, noop, noop);

    let waker = unsafe { std::task::Waker::from_raw(std::task::RawWaker::new(std::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&waker);
    let mut probe = [0u8; 1];
    let mut rbuf = ReadBuf::new(&mut probe);
    matches!(Pin::new(&mut stream.inner).poll_read(&mut cx, &mut rbuf), Poll::Pending)
}

fn pop_idle_sudoku_kip_tunnel(key: &SudokuIdleKey) -> Option<SudokuStream> {
    let pool = SUDOKU_KIP_IDLE_POOL.get()?;
    let mut g = pool.lock();
    let list = g.get_mut(key)?;
    while let Some(mut item) = list.pop() {
        if item.created.elapsed() < SUDOKU_KIP_IDLE_TTL && is_sudoku_idle_stream_open(&mut item.stream) {
            return Some(item.stream);
        }
    }
    None
}

fn push_idle_sudoku_kip_tunnel(key: SudokuIdleKey, stream: SudokuStream) {
    let mut g = SUDOKU_KIP_IDLE_POOL
        .get_or_init(|| SyncMutex::new(HashMap::new()))
        .lock();
    if g.len() >= 128 && !g.contains_key(&key) {
        g.clear();
    }
    let list = g.entry(key).or_default();
    list.retain(|c| c.created.elapsed() < SUDOKU_KIP_IDLE_TTL);
    if list.len() < SUDOKU_KIP_IDLE_MAX_PER_KEY {
        list.push(IdleSudokuKipTunnel {
            stream,
            created: std::time::Instant::now(),
        });
    }
}

/// Computes the official `SUDOKU-ASCII/sudoku/pkg/obfs/httpmask/ws_auth.go` WebSocket anti-probing token:
/// `auth_key = SHA256("sudoku-httpmask-auth-v1:" || psk)`,
/// `sig16 = HMAC-SHA256(auth_key, mode || 0x00 || METHOD || 0x00 || path || 0x00 || ts_be8)[..16]`,
/// `token = BASE64_URL_SAFE_NO_PAD(ts_be8 || sig16)`.
pub fn build_sudoku_ws_auth_token(psk: &str, mode: &str, method: &str, path: &str, unix_secs: u64) -> String {
    let trimmed_psk = psk.trim();
    if trimmed_psk.is_empty() {
        return String::new();
    }
    let mut h = Sha256::new();
    h.update(b"sudoku-httpmask-auth-v1:");
    h.update(trimmed_psk.as_bytes());
    let auth_key: [u8; 32] = h.finalize().into();

    type HmacSha256 = Hmac<Sha256>;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&auth_key).unwrap();
    mac.update(mode.trim().as_bytes());
    mac.update(&[0u8]);
    let norm_method = method.trim().to_ascii_uppercase();
    mac.update(if norm_method.is_empty() { b"GET" } else { norm_method.as_bytes() });
    mac.update(&[0u8]);
    mac.update(path.trim().as_bytes());
    mac.update(&[0u8]);
    mac.update(&unix_secs.to_be_bytes());
    let full = mac.finalize().into_bytes();

    let mut raw = [0u8; 24];
    raw[..8].copy_from_slice(&unix_secs.to_be_bytes());
    raw[8..24].copy_from_slice(&full[..16]);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
}

pub fn join_sudoku_path_root(path_root: Option<&str>, suffix: &str) -> String {
    let clean_suffix: String = if suffix.starts_with('/') {
        suffix.to_string()
    } else {
        format!("/{suffix}")
    }
    .chars()
    .filter(|c| !c.is_control() && !c.is_whitespace())
    .collect();
    let Some(root_raw) = path_root else {
        return clean_suffix;
    };
    let root: String = root_raw
        .trim()
        .trim_matches('/')
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .collect();
    if root.is_empty() {
        clean_suffix
    } else {
        format!("/{root}{clean_suffix}")
    }
}

fn format_http_host_header(host_raw: &str) -> String {
    let sanitized: String = host_raw
        .trim()
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .collect();
    let clean = sanitized
        .trim_start_matches("ws://")
        .trim_start_matches("wss://")
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/');
    let colon_cnt = clean.chars().filter(|&c| c == ':').count();
    if clean.is_empty() {
        "www.microsoft.com".to_string()
    } else if colon_cnt >= 2 && !clean.starts_with('[') {
        format!("[{clean}]")
    } else {
        clean.to_string()
    }
}

/// Upgrades a carrier stream via Sudoku's `httpmask` WebSocket tunnel (`X-Sudoku-Tunnel: ws`),
/// accepted by BOTH `mode: "ws"` AND `mode: "auto"` on official `sudoku` and `mihomo`!
pub async fn upgrade_sudoku_ws_mask(
    mut inner: BoxedByteStream,
    psk: &str,
    host_raw: &str,
    path_root: Option<&str>,
) -> io::Result<BoxedByteStream> {
    let host = format_http_host_header(host_raw);
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    // Note: `client_ws.go:105` signs canonical `"/ws"` (without `pathRoot`), while URL path uses `joinPathRoot`.
    let token = build_sudoku_ws_auth_token(psk, "ws", "GET", "/ws", now_secs);
    let ws_path = join_sudoku_path_root(path_root, "/ws");
    let req_target = if token.is_empty() {
        ws_path
    } else {
        format!("{ws_path}?auth={token}")
    };

    let mut ws_nonce = [0u8; 16];
    rand::thread_rng().fill(&mut ws_nonce);
    let ws_key = base64::engine::general_purpose::STANDARD.encode(ws_nonce);

    let mut req = format!(
        "GET {req_target} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36\r\nAccept: */*\r\nAccept-Language: en-US,en;q=0.9\r\nCache-Control: no-cache\r\nPragma: no-cache\r\nX-Sudoku-Tunnel: ws\r\n"
    );
    if !token.is_empty() {
        req.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    req.push_str("\r\n");

    inner.write_all(req.as_bytes()).await?;
    inner.flush().await?;

    let mut hdr_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    let hdr_end = loop {
        let n = inner.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Sudoku WS httpmask EOF before response headers",
            ));
        }
        hdr_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = hdr_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if hdr_buf.len() > 16384 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Sudoku WS httpmask response header overflow",
            ));
        }
    };

    let hdr_str = String::from_utf8_lossy(&hdr_buf[..hdr_end]);
    let status_line = hdr_str.lines().next().unwrap_or("HTTP/1.x");
    if !status_line.starts_with("HTTP/1.1 101") && !status_line.starts_with("HTTP/1.0 101") {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("Sudoku WS httpmask rejected ({status_line})"),
        ));
    }

    Ok(Box::new(SwarWebSocketStream::with_initial_rx(
        inner,
        &hdr_buf[hdr_end..],
    )))
}

/// Full-duplex HTTP/1.1 Chunked Tunnel Stream (`startStreamOne` in `session_handler.go` / `tunnel_server.go`).
/// Accepted by BOTH `mode: "stream"` AND `mode: "auto"` over a single TCP/TLS connection!
pub struct SudokuHttpChunkedStream {
    inner: BoxedByteStream,
    rx_raw: Vec<u8>,
    rx_plain: Vec<u8>,
    rx_pos: usize,
    chunk_rem: Option<usize>,
    need_chunk_crlf: bool,
    eof: bool,
    tx_buf: Vec<u8>,
    tx_pos: usize,
}

impl SudokuHttpChunkedStream {
    fn new(inner: BoxedByteStream, initial_rx: &[u8]) -> Self {
        let mut rx_raw = Vec::with_capacity(16384);
        if !initial_rx.is_empty() {
            rx_raw.extend_from_slice(initial_rx);
        }
        Self {
            inner,
            rx_raw,
            rx_plain: Vec::with_capacity(16384),
            rx_pos: 0,
            chunk_rem: None,
            need_chunk_crlf: false,
            eof: false,
            tx_buf: Vec::with_capacity(16420),
            tx_pos: 0,
        }
    }

    fn drain_chunked_rx(&mut self) -> io::Result<()> {
        loop {
            if self.eof {
                break;
            }
            if self.need_chunk_crlf {
                if self.rx_raw.len() < 2 {
                    break;
                }
                if &self.rx_raw[..2] != b"\r\n" {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Sudoku HTTP chunked stream missing trailing CRLF",
                    ));
                }
                self.rx_raw.drain(..2);
                self.need_chunk_crlf = false;
            }
            if let Some(rem) = self.chunk_rem {
                if self.rx_raw.is_empty() {
                    break;
                }
                let take = rem.min(self.rx_raw.len());
                if self.rx_plain.len().saturating_add(take) > 32 * 1024 * 1024 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Sudoku HTTP chunked stream rx_plain overflow",
                    ));
                }
                self.rx_plain.extend_from_slice(&self.rx_raw[..take]);
                self.rx_raw.drain(..take);
                if take == rem {
                    self.chunk_rem = None;
                    self.need_chunk_crlf = true;
                } else {
                    self.chunk_rem = Some(rem - take);
                    break;
                }
                continue;
            }
            let Some(lf_pos) = self.rx_raw.windows(2).position(|w| w == b"\r\n") else {
                if self.rx_raw.len() > 256 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Sudoku HTTP chunked size line overflow",
                    ));
                }
                break;
            };
            let line_str = std::str::from_utf8(&self.rx_raw[..lf_pos])
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in chunk size"))?;
            let hex_part = line_str.split(';').next().unwrap_or("").trim();
            let sz = usize::from_str_radix(hex_part, 16)
                .ok()
                .filter(|&n| n <= 16 * 1024 * 1024)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid or oversized hex chunk size"))?;
            self.rx_raw.drain(..lf_pos + 2);
            if sz == 0 {
                // Drain optional HTTP chunked trailers (e.g. `X-Sudoku-Stream-EOF: 1\r\n\r\n`)
                if let Some(end_tr) = self.rx_raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    self.rx_raw.drain(..end_tr + 4);
                } else if self.rx_raw.starts_with(b"\r\n") {
                    self.rx_raw.drain(..2);
                }
                self.eof = true;
                break;
            }
            self.chunk_rem = Some(sz);
        }
        Ok(())
    }
}

impl AsyncRead for SudokuHttpChunkedStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            self.drain_chunked_rx()?;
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
            if self.eof {
                return Poll::Ready(Ok(()));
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
                    self.rx_raw.extend_from_slice(filled);
                }
                other => return other,
            }
        }
    }
}

impl AsyncWrite for SudokuHttpChunkedStream {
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
        let prefix = format!("{take:x}\r\n");
        self.tx_buf.extend_from_slice(prefix.as_bytes());
        self.tx_buf.extend_from_slice(&src[..take]);
        self.tx_buf.extend_from_slice(b"\r\n");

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
        let _ = Pin::new(&mut self.inner).poll_write(cx, b"0\r\n\r\n");
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub async fn upgrade_sudoku_stream_one_mask(
    mut inner: BoxedByteStream,
    host_raw: &str,
    path_root: Option<&str>,
) -> io::Result<BoxedByteStream> {
    let host = format_http_host_header(host_raw);
    let upload_path = join_sudoku_path_root(path_root, "/api/v1/upload");
    let req = format!(
        "POST {upload_path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36\r\nAccept: */*\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nCache-Control: no-store\r\nPragma: no-cache\r\nConnection: keep-alive\r\nX-Sudoku-Tunnel: stream\r\n\r\n"
    );
    inner.write_all(req.as_bytes()).await?;
    inner.flush().await?;

    let mut hdr_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];
    let hdr_end = loop {
        let n = inner.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Sudoku stream httpmask EOF before response headers",
            ));
        }
        hdr_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = hdr_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if hdr_buf.len() > 16384 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Sudoku stream httpmask response header overflow",
            ));
        }
    };

    let hdr_str = String::from_utf8_lossy(&hdr_buf[..hdr_end]);
    let status_line = hdr_str.lines().next().unwrap_or("HTTP/1.x");
    let lower_hdr = hdr_str.to_ascii_lowercase();
    // Verify authentic `writeTunnelResponseHeader` (`200 OK` + `transfer-encoding: chunked` + `x-accel-buffering: no`)
    // so a decoy HTTP fallback (`HTTP/1.1 200 OK` HTML page) is immediately rejected!
    if !status_line.starts_with("HTTP/1.1 200")
        || !lower_hdr.contains("transfer-encoding: chunked")
        || !lower_hdr.contains("x-accel-buffering: no")
    {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("Sudoku stream httpmask rejected ({status_line})"),
        ));
    }

    Ok(Box::new(SudokuHttpChunkedStream::new(inner, &hdr_buf[hdr_end..])))
}

/// Split HTTP Session (`GET /session` -> `GET /stream?token=...` + `POST /api/v1/upload?token=...&seq=...`)
/// for `http-mask-mode: poll` (`splitPollCodec`, Base64 line framing).
struct SudokuPollSplitStream {
    rx_ch: tokio::sync::mpsc::Receiver<io::Result<Vec<u8>>>,
    tx_ch: tokio::sync::mpsc::Sender<Vec<u8>>,
    rx_buf: Vec<u8>,
    rx_pos: usize,
    eof: bool,
}

impl AsyncRead for SudokuPollSplitStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.rx_pos < self.rx_buf.len() {
                let avail = &self.rx_buf[self.rx_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                self.rx_pos += n;
                if self.rx_pos == self.rx_buf.len() {
                    self.rx_buf.clear();
                    self.rx_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            match self.rx_ch.poll_recv(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    self.rx_buf = chunk;
                    self.rx_pos = 0;
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e)),
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for SudokuPollSplitStream {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, src: &[u8]) -> Poll<io::Result<usize>> {
        if src.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = src.len().min(16384);
        match self.tx_ch.try_send(src[..take].to_vec()) {
            Ok(()) => Poll::Ready(Ok(take)),
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                // Bounded channel full; yield once so uploader drains
                _cx.waker().wake_by_ref();
                Poll::Pending
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "Sudoku poll tunnel closed")))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

async fn read_http_response_head_and_body(mut stream: BoxedByteStream) -> io::Result<(u16, String, Vec<u8>)> {
    let mut raw = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let hdr_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "HTTP response EOF"));
        }
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() > 16384 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP header too large"));
        }
    };
    let head = String::from_utf8_lossy(&raw[..hdr_end]).into_owned();
    let code: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let lower = head.to_ascii_lowercase();
    let mut body = raw[hdr_end..].to_vec();
    if lower.contains("transfer-encoding: chunked") {
        let mut cs = SudokuHttpChunkedStream::new(stream, &body);
        let mut out = Vec::new();
        cs.read_to_end(&mut out).await?;
        return Ok((code, head, out));
    }
    let content_len: Option<usize> = lower.lines().find_map(|l| {
        let rest = l.strip_prefix("content-length:")?;
        rest.trim().parse::<usize>().ok()
    });
    if let Some(cl) = content_len {
        while body.len() < cl {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(cl);
    } else {
        stream.read_to_end(&mut body).await?;
    }
    Ok((code, head, body))
}

async fn dial_sudoku_poll_mask<F, Fut>(
    dial_carrier: F,
    host_raw: &str,
    path_root: Option<&str>,
) -> io::Result<BoxedByteStream>
where
    F: Fn() -> Fut + Send + Sync + Clone + 'static,
    Fut: Future<Output = io::Result<BoxedByteStream>> + Send,
{
    let host = format_http_host_header(host_raw);
    let sess_path = join_sudoku_path_root(path_root, "/session");
    let mut s0 = dial_carrier().await?;
    let auth_req = format!(
        "GET {sess_path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nCache-Control: no-store\r\nConnection: close\r\nX-Sudoku-Tunnel: poll\r\n\r\n"
    );
    s0.write_all(auth_req.as_bytes()).await?;
    s0.flush().await?;
    let (code, _head, body) = read_http_response_head_and_body(s0).await?;
    if code != 200 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("Sudoku poll /session rejected (HTTP {code})"),
        ));
    }
    let body_str = String::from_utf8_lossy(&body);
    let Some(tok_idx) = body_str.find("token=") else {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Sudoku poll /session missing token="));
    };
    let token: String = body_str[tok_idx + 6..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if token.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Sudoku poll /session empty token"));
    }
    if !body_str.contains("cap=upload-seq") {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "Sudoku poll /session missing cap=upload-seq (decoy fallback rejected)",
        ));
    }

    let pull_base = join_sudoku_path_root(path_root, "/stream");
    let push_base = join_sudoku_path_root(path_root, "/api/v1/upload");

    let (rx_tx, rx_rx) = tokio::sync::mpsc::channel::<io::Result<Vec<u8>>>(128);
    let (tx_tx, mut tx_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(128);

    // Downlink pull worker
    let dial_pull = dial_carrier.clone();
    let host_pull = host.clone();
    let tok_pull = token.clone();
    tokio::spawn(async move {
        loop {
            if rx_tx.is_closed() {
                break;
            }
            let Ok(mut conn) = dial_pull().await else {
                let _ = rx_tx
                    .send(Err(io::Error::new(io::ErrorKind::ConnectionReset, "Sudoku poll pull dial failed")))
                    .await;
                break;
            };
            let req = format!(
                "GET {pull_base}?token={tok_pull} HTTP/1.1\r\nHost: {host_pull}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nCache-Control: no-store\r\nConnection: close\r\nX-Sudoku-Tunnel: poll\r\n\r\n"
            );
            if conn.write_all(req.as_bytes()).await.is_err() || conn.flush().await.is_err() {
                break;
            }
            let Ok((st, head, resp_body)) = read_http_response_head_and_body(conn).await else {
                break;
            };
            if st != 200 {
                break;
            }
            let mut got_any = false;
            for line in resp_body.split(|&b| b == b'\n' || b == b'\r') {
                if line.is_empty() {
                    continue;
                }
                if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(line) {
                    if !decoded.is_empty() {
                        got_any = true;
                        if rx_tx.send(Ok(decoded)).await.is_err() {
                            return;
                        }
                    }
                }
            }
            if head.to_ascii_lowercase().contains("x-sudoku-stream-eof: 1") {
                break;
            }
            if !got_any {
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
        }
    });

    // Uplink push worker
    let dial_push = dial_carrier;
    let host_push = host;
    let tok_push = token;
    tokio::spawn(async move {
        let mut seq: u64 = 0;
        while let Some(first) = tx_rx.recv().await {
            let mut lines = Vec::with_capacity(first.len() * 2 + 16);
            lines.extend_from_slice(base64::engine::general_purpose::STANDARD.encode(&first).as_bytes());
            lines.push(b'\n');
            while lines.len() < 48 * 1024 {
                match tx_rx.try_recv() {
                    Ok(more) => {
                        lines.extend_from_slice(base64::engine::general_purpose::STANDARD.encode(&more).as_bytes());
                        lines.push(b'\n');
                    }
                    Err(_) => break,
                }
            }
            seq += 1;
            let url = format!("{push_base}?seq={seq}&token={tok_push}");
            let Ok(mut conn) = dial_push().await else {
                break;
            };
            let req_head = format!(
                "POST {url} HTTP/1.1\r\nHost: {host_push}\r\nUser-Agent: Mozilla/5.0\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\nX-Sudoku-Tunnel: poll\r\n\r\n",
                lines.len()
            );
            if conn.write_all(req_head.as_bytes()).await.is_err()
                || conn.write_all(&lines).await.is_err()
                || conn.flush().await.is_err()
            {
                break;
            }
            let _ = read_http_response_head_and_body(conn).await;
        }
    });

    Ok(Box::new(SudokuPollSplitStream {
        rx_ch: rx_rx,
        tx_ch: tx_tx,
        rx_buf: Vec::new(),
        rx_pos: 0,
        eof: false,
    }))
}

pub fn build_kip_message(msg_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + payload.len());
    out.extend_from_slice(b"kip");
    out.push(msg_type);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn derive_psk_directional_bases(psk: &str) -> ([u8; 32], [u8; 32]) {
    let sum: [u8; 32] = Sha256::digest(psk.as_bytes()).into();
    let hk = Hkdf::<Sha256>::from_prk(&sum).expect("SHA256 PRK is 32B");
    let mut c2s = [0u8; 32];
    let mut s2c = [0u8; 32];
    hk.expand(b"sudoku-psk-c2s", &mut c2s).unwrap();
    hk.expand(b"sudoku-psk-s2c", &mut s2c).unwrap();
    (c2s, s2c)
}

pub fn derive_session_directional_bases(
    psk: &str,
    shared: &[u8; 32],
    nonce: &[u8; 16],
) -> ([u8; 32], [u8; 32]) {
    let sum: [u8; 32] = Sha256::digest(psk.as_bytes()).into();
    let mut ikm = [0u8; 48];
    ikm[..32].copy_from_slice(shared);
    ikm[32..48].copy_from_slice(nonce);
    let hk = Hkdf::<Sha256>::new(Some(&sum), &ikm);
    let mut c2s = [0u8; 32];
    let mut s2c = [0u8; 32];
    hk.expand(b"sudoku-session-c2s", &mut c2s).unwrap();
    hk.expand(b"sudoku-session-s2c", &mut s2c).unwrap();
    (c2s, s2c)
}

fn normalize_aead_method(aead: &str) -> &str {
    let m = aead.trim();
    if m.is_empty() {
        "chacha20-poly1305"
    } else {
        m
    }
}

/// Exact port of `deriveEpochKey` (`pkg/crypto/record_conn.go:270`):
/// `HMAC-SHA256(base, "sudoku-record:" || method || epoch_be4)`.
pub fn derive_epoch_key(base_key: &[u8; 32], epoch: u32, method: &str) -> [u8; 32] {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(base_key).unwrap();
    mac.update(b"sudoku-record:");
    mac.update(method.as_bytes());
    mac.update(&epoch.to_be_bytes());
    mac.finalize().into_bytes().into()
}

fn random_nonzero_u32() -> u32 {
    let mut rng = rand::thread_rng();
    loop {
        let v: u32 = rng.gen();
        if v != 0 && v != u32::MAX {
            return v;
        }
    }
}

fn random_nonzero_u64() -> u64 {
    let mut rng = rand::thread_rng();
    loop {
        let v: u64 = rng.gen();
        if v != 0 && v != u64::MAX {
            return v;
        }
    }
}

enum SudokuPreKeyedCipher {
    None,
    Aes128(Box<Aes128Gcm>),
    ChaCha20(Box<ChaCha20Poly1305>),
}

impl SudokuPreKeyedCipher {
    fn from_key32(method_raw: &str, key32: &[u8; 32]) -> io::Result<Self> {
        match normalize_aead_method(method_raw) {
            "none" => Ok(Self::None),
            "aes-128-gcm" => Ok(Self::Aes128(Box::new(Aes128Gcm::new_from_slice(&key32[..16]).unwrap()))),
            "chacha20-poly1305" => Ok(Self::ChaCha20(Box::new(ChaCha20Poly1305::new_from_slice(key32).unwrap()))),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported Sudoku cipher: {other}"),
            )),
        }
    }

    fn from_epoch(base_key: &[u8; 32], epoch: u32, method_raw: &str) -> io::Result<Self> {
        let method = normalize_aead_method(method_raw);
        if method == "none" {
            return Ok(Self::None);
        }
        let key = derive_epoch_key(base_key, epoch, method);
        Self::from_key32(method, &key)
    }

    fn seal_record(&self, epoch: u32, seq: u64, plain: &[u8]) -> io::Result<Vec<u8>> {
        if matches!(self, Self::None) {
            return Ok(plain.to_vec());
        }
        let mut hdr = [0u8; RECORD_HEADER_SIZE];
        hdr[0..4].copy_from_slice(&epoch.to_be_bytes());
        hdr[4..12].copy_from_slice(&seq.to_be_bytes());
        let mut body = plain.to_vec();
        match self {
            Self::Aes128(c) => c
                .encrypt_in_place(AesNonce::from_slice(&hdr), &hdr, &mut body)
                .map_err(|_| io::Error::new(io::ErrorKind::Other, "Sudoku AES-128-GCM seal failed"))?,
            Self::ChaCha20(c) => c
                .encrypt_in_place(ChaNonce::from_slice(&hdr), &hdr, &mut body)
                .map_err(|_| io::Error::new(io::ErrorKind::Other, "Sudoku ChaCha20-Poly1305 seal failed"))?,
            Self::None => {}
        }
        let rec_len = RECORD_HEADER_SIZE + body.len();
        if rec_len > MAX_FRAME_BODY_SIZE {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Sudoku frame too large"));
        }
        let mut frame = Vec::with_capacity(2 + rec_len);
        frame.extend_from_slice(&(rec_len as u16).to_be_bytes());
        frame.extend_from_slice(&hdr);
        frame.extend_from_slice(&body);
        Ok(frame)
    }

    fn open_record_body(&self, hdr12: &[u8], ct_slice: &[u8]) -> io::Result<Vec<u8>> {
        let mut ct = ct_slice.to_vec();
        match self {
            Self::Aes128(c) => c
                .decrypt_in_place(AesNonce::from_slice(hdr12), hdr12, &mut ct)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Sudoku AES-128-GCM open failed"))?,
            Self::ChaCha20(c) => c
                .decrypt_in_place(ChaNonce::from_slice(hdr12), hdr12, &mut ct)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Sudoku ChaCha20-Poly1305 open failed"))?,
            Self::None => {}
        }
        Ok(ct)
    }
}

pub fn seal_sudoku_record(
    base_key: &[u8; 32],
    aead: &str,
    epoch: u32,
    seq: u64,
    plain: &[u8],
) -> io::Result<Vec<u8>> {
    let cipher = SudokuPreKeyedCipher::from_epoch(base_key, epoch, aead)?;
    cipher.seal_record(epoch, seq, plain)
}

pub fn open_sudoku_record(base_key: &[u8; 32], aead: &str, rec_body: &[u8]) -> io::Result<(u32, u64, Vec<u8>)> {
    let method = normalize_aead_method(aead);
    if method == "none" {
        return Ok((0, 0, rec_body.to_vec()));
    }
    if rec_body.len() < RECORD_HEADER_SIZE + 16 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Sudoku record truncated"));
    }
    let epoch = u32::from_be_bytes(rec_body[0..4].try_into().unwrap());
    let seq = u64::from_be_bytes(rec_body[4..12].try_into().unwrap());
    let hdr = &rec_body[0..12];
    let mut ct = rec_body[12..].to_vec();
    let key = derive_epoch_key(base_key, epoch, method);

    match method {
        "aes-128-gcm" => {
            let c = Aes128Gcm::new_from_slice(&key[..16]).unwrap();
            c.decrypt_in_place(AesNonce::from_slice(hdr), hdr, &mut ct)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Sudoku AES-128-GCM open failed"))?;
        }
        "chacha20-poly1305" => {
            let c = ChaCha20Poly1305::new_from_slice(&key).unwrap();
            c.decrypt_in_place(ChaNonce::from_slice(hdr), hdr, &mut ct)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Sudoku ChaCha20-Poly1305 open failed"))?;
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported Sudoku cipher: {other}"),
            ));
        }
    }
    Ok((epoch, seq, ct))
}

// ============================================================================
// Historical Sudoku `v0.1.0` – `v0.2.6` / `Mihomo <= v1.19.21` (`AEADConn`)
// ============================================================================

/// Seals a pre-KIP `v0.1`–`v0.2` Sudoku `AEADConn` frame:
/// `[frame_len_be2][random_nonce_12B][AEAD(SHA256(psk), nonce12, aad="", plain)]`.
pub fn seal_legacy_sudoku_aead_frame(psk_sha256: &[u8; 32], aead: &str, plain: &[u8]) -> io::Result<Vec<u8>> {
    let method = normalize_aead_method(aead);
    if method == "none" {
        return Ok(plain.to_vec());
    }
    let mut nonce12 = [0u8; 12];
    rand::thread_rng().fill(&mut nonce12);
    let mut body = plain.to_vec();
    match method {
        "aes-128-gcm" => {
            let c = Aes128Gcm::new_from_slice(&psk_sha256[..16]).unwrap();
            c.encrypt_in_place(AesNonce::from_slice(&nonce12), b"", &mut body)
                .map_err(|_| io::Error::new(io::ErrorKind::Other, "Sudoku v0.2 AES-128-GCM seal failed"))?;
        }
        "chacha20-poly1305" => {
            let c = ChaCha20Poly1305::new_from_slice(psk_sha256).unwrap();
            c.encrypt_in_place(ChaNonce::from_slice(&nonce12), b"", &mut body)
                .map_err(|_| io::Error::new(io::ErrorKind::Other, "Sudoku v0.2 ChaCha20-Poly1305 seal failed"))?;
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported Sudoku v0.2 cipher: {other}"),
            ));
        }
    }
    let flen = 12 + body.len();
    if flen > MAX_FRAME_BODY_SIZE {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "Sudoku v0.2 frame too large"));
    }
    let mut out = Vec::with_capacity(2 + flen);
    out.extend_from_slice(&(flen as u16).to_be_bytes());
    out.extend_from_slice(&nonce12);
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn open_legacy_sudoku_aead_frame(psk_sha256: &[u8; 32], aead: &str, frame_body: &[u8]) -> io::Result<Vec<u8>> {
    let method = normalize_aead_method(aead);
    if method == "none" {
        return Ok(frame_body.to_vec());
    }
    if frame_body.len() < 12 + 16 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Sudoku v0.2 frame truncated"));
    }
    let nonce12 = &frame_body[..12];
    let mut ct = frame_body[12..].to_vec();
    match method {
        "aes-128-gcm" => {
            let c = Aes128Gcm::new_from_slice(&psk_sha256[..16]).unwrap();
            c.decrypt_in_place(AesNonce::from_slice(nonce12), b"", &mut ct)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Sudoku v0.2 AES-128-GCM open failed"))?;
        }
        "chacha20-poly1305" => {
            let c = ChaCha20Poly1305::new_from_slice(psk_sha256).unwrap();
            c.decrypt_in_place(ChaNonce::from_slice(nonce12), b"", &mut ct)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Sudoku v0.2 ChaCha20-Poly1305 open failed"))?;
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported Sudoku v0.2 cipher: {other}"),
            ));
        }
    }
    Ok(ct)
}

pub struct LegacySudokuStream {
    inner: BoxedByteStream,
    tx_enc: ClassicSudokuEncoder,
    rx_table: Arc<SudokuTable>,
    aead_method: String,
    key32: [u8; 32],
    rx_dec: DownlinkDecoderState,
    rx_decoded: Vec<u8>,
    rx_plain: Vec<u8>,
    rx_pos: usize,
    tx_buf: Vec<u8>,
    tx_pos: usize,
}

impl AsyncRead for LegacySudokuStream {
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
            if self.aead_method == "none" {
                if !self.rx_decoded.is_empty() {
                    let n = self.rx_decoded.len().min(buf.remaining());
                    buf.put_slice(&self.rx_decoded[..n]);
                    self.rx_decoded.drain(..n);
                    return Poll::Ready(Ok(()));
                }
            } else if self.rx_decoded.len() >= 2 {
                let flen = u16::from_be_bytes([self.rx_decoded[0], self.rx_decoded[1]]) as usize;
                if flen < 28 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Sudoku v0.2 frame too short",
                    )));
                }
                if self.rx_decoded.len() >= 2 + flen {
                    let body: Vec<u8> = self.rx_decoded.drain(..2 + flen).skip(2).collect();
                    let plain = open_legacy_sudoku_aead_frame(&self.key32, &self.aead_method, &body)?;
                    self.rx_plain.extend_from_slice(&plain);
                    continue;
                }
            }
            let mut tmp = [0u8; 16384];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    let tbl = self.rx_table.clone();
                    let s = &mut *self;
                    s.rx_dec.feed_wire_bytes(&tbl, filled, &mut s.rx_decoded)?;
                }
                other => return other,
            }
        }
    }
}

impl AsyncWrite for LegacySudokuStream {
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
        let take = src.len().min(16384);
        let frame = seal_legacy_sudoku_aead_frame(&self.key32, &self.aead_method, &src[..take])?;
        let s = &mut *self;
        s.tx_enc.encode_write(&frame, &mut s.tx_buf);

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

async fn establish_legacy_v2_base_tunnel(
    mut inner: BoxedByteStream,
    opts: &SudokuDialOptions<'_>,
    send_legacy_http_prelude: bool,
) -> io::Result<LegacySudokuStream> {
    let (psk, user_hash) = normalize_sudoku_client_key(opts.key);
    let key32: [u8; 32] = Sha256::digest(psk.as_bytes()).into();
    let method = normalize_aead_method(opts.aead_method);
    let (up_ascii, down_ascii, _) = parse_sudoku_ascii_mode(opts.table_type);

    let tx_table = SudokuTable::build_with_custom(&psk, up_ascii, opts.custom_table);
    let rx_table = if up_ascii == down_ascii {
        tx_table.clone()
    } else {
        SudokuTable::build_with_custom(&psk, down_ascii, opts.custom_table)
    };
    let pure_downlink = opts.enable_pure_downlink || method == "none";
    let mut tx_enc = ClassicSudokuEncoder::new(tx_table, opts.padding_min, opts.padding_max);
    let mut rx_dec = DownlinkDecoderState::new_framed(pure_downlink, method != "none");

    // Frame 1: 16B `[unix_ts_be8 | user_hash8]` (compatible with both v0.1 `[ts8|rand8]` and v0.2 `[ts8|userHash8]`)
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut hs16 = [0u8; 16];
    hs16[..8].copy_from_slice(&ts.to_be_bytes());
    hs16[8..16].copy_from_slice(&user_hash);
    let f1 = seal_legacy_sudoku_aead_frame(&key32, method, &hs16)?;

    // Frame 2: 1B downlink mode (`0x01` = pure Sudoku, `0x02` = 6-bit packed)
    let mode_byte = if pure_downlink { 0x01u8 } else { 0x02u8 };
    let f2 = seal_legacy_sudoku_aead_frame(&key32, method, &[mode_byte])?;

    let mut wire_init = if send_legacy_http_prelude {
        build_legacy_http_mask_prelude(opts.mask_host)
    } else {
        Vec::new()
    };
    tx_enc.encode_write(&f1, &mut wire_init);
    tx_enc.encode_write(&f2, &mut wire_init);
    inner.write_all(&wire_init).await?;
    inner.flush().await?;

    // Probe 150ms for immediate server rejection (`HTTP/1.x` decoy fallback or EOF)
    let mut rx_decoded = Vec::new();
    let mut probe_buf = [0u8; 512];
    match tokio::time::timeout(std::time::Duration::from_millis(150), inner.read(&mut probe_buf)).await {
        Ok(Ok(0)) => {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Sudoku v0.2 server closed connection on handshake",
            ));
        }
        Ok(Ok(n)) => {
            if n >= 5 && probe_buf[..n].starts_with(b"HTTP/") {
                let status_line = probe_buf[..n]
                    .split(|&b| b == b'\r' || b == b'\n')
                    .next()
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .unwrap_or_else(|| "HTTP/1.x".to_string());
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("Sudoku server returned HTTP fallback ({status_line})"),
                ));
            }
            rx_dec.feed_wire_bytes(&rx_table, &probe_buf[..n], &mut rx_decoded)?;
            if method != "none" && rx_decoded.len() >= 2 {
                let flen = u16::from_be_bytes([rx_decoded[0], rx_decoded[1]]) as usize;
                if flen < 28 || flen > 16384 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Sudoku v0.2 handshake probe rejected non-v0.2 downlink frame",
                    ));
                }
                if rx_decoded.len() >= 2 + flen {
                    open_legacy_sudoku_aead_frame(&key32, method, &rx_decoded[2..2 + flen])?;
                }
            }
        }
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            // Timeout means server accepted Frame 1 & Frame 2 and awaits target address!
        }
    }

    Ok(LegacySudokuStream {
        inner,
        tx_enc,
        rx_table,
        aead_method: method.to_string(),
        key32,
        rx_dec,
        rx_decoded,
        rx_plain: Vec::new(),
        rx_pos: 0,
        tx_buf: Vec::new(),
        tx_pos: 0,
    })
}

fn build_legacy_http_mask_prelude(host_raw: &str) -> Vec<u8> {
    let host = format_http_host_header(host_raw);
    let cl: u64 = rand::thread_rng().gen_range(65_536..=4_194_304);
    format!(
        "POST /api/v1/upload HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36\r\nAccept: */*\r\nAccept-Language: en-US,en;q=0.9\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\nCache-Control: no-cache\r\nPragma: no-cache\r\nContent-Type: application/octet-stream\r\nContent-Length: {cl}\r\n\r\n"
    )
    .into_bytes()
}

pub async fn establish_sudoku_stream(
    inner: BoxedByteStream,
    key: &str,
    aead_method: &str,
    prefer_ascii: bool,
    disable_http_mask: bool,
    mask_host: &str,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let opts = SudokuDialOptions {
        key,
        aead_method,
        table_type: Some(if prefer_ascii { "prefer_ascii" } else { "prefer_entropy" }),
        custom_table: None,
        padding_min: 2,
        padding_max: 7,
        enable_pure_downlink: true,
        disable_http_mask,
        mask_host,
        send_table_hint: false,
        http_mask_mode: if disable_http_mask {
            SudokuHttpMaskMode::Disabled
        } else {
            SudokuHttpMaskMode::Legacy
        },
        mask_path_root: None,
        proto_version: SudokuProtoVersion::KipV3ToV5,
    };
    establish_sudoku_stream_ext(inner, &opts, target).await
}

async fn wrap_carrier_with_http_mask(
    inner: BoxedByteStream,
    psk: &str,
    opts: &SudokuDialOptions<'_>,
    mode: SudokuHttpMaskMode,
) -> io::Result<(BoxedByteStream, bool)> {
    match mode {
        SudokuHttpMaskMode::Disabled => Ok((inner, false)),
        SudokuHttpMaskMode::Legacy => Ok((inner, true)),
        SudokuHttpMaskMode::Ws => {
            let ws = tokio::time::timeout(
                std::time::Duration::from_millis(950),
                upgrade_sudoku_ws_mask(inner, psk, opts.mask_host, opts.mask_path_root),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Sudoku WS mask header timeout"))??;
            Ok((ws, false))
        }
        SudokuHttpMaskMode::Stream | SudokuHttpMaskMode::Auto => {
            let st = tokio::time::timeout(
                std::time::Duration::from_millis(950),
                upgrade_sudoku_stream_one_mask(inner, opts.mask_host, opts.mask_path_root),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Sudoku stream mask header timeout"))??;
            Ok((st, false))
        }
        SudokuHttpMaskMode::Poll => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Sudoku poll httpmask requires multi-connection dialer",
        )),
    }
}

async fn establish_sudoku_kip_base_tunnel(
    inner: BoxedByteStream,
    opts: &SudokuDialOptions<'_>,
    send_legacy_http_prelude: bool,
) -> io::Result<SudokuStream> {
    let mut inner = inner;
    let (psk, user_hash) = normalize_sudoku_client_key(opts.key);
    let method = normalize_aead_method(opts.aead_method);
    let (up_ascii, down_ascii, canonical_mode) = parse_sudoku_ascii_mode(opts.table_type);

    let tx_table = SudokuTable::build_with_custom(&psk, up_ascii, opts.custom_table);
    let rx_table = if up_ascii == down_ascii {
        tx_table.clone()
    } else {
        SudokuTable::build_with_custom(&psk, down_ascii, opts.custom_table)
    };
    let pure_downlink = opts.enable_pure_downlink || method == "none";

    let mut tx_enc = ClassicSudokuEncoder::new(tx_table, opts.padding_min, opts.padding_max);
    let mut rx_dec = DownlinkDecoderState::new_framed(pure_downlink, method != "none");

    let (tx_psk_base, rx_psk_base) = derive_psk_directional_bases(&psk);

    let mut priv_bytes = [0u8; 32];
    rand::thread_rng().fill(&mut priv_bytes);
    let c_secret = X25519Secret::from(priv_bytes);
    let c_pub = X25519Public::from(&c_secret);
    let mut c_nonce16 = [0u8; 16];
    rand::thread_rng().fill(&mut c_nonce16);

    let mut ch_payload = Vec::with_capacity(68);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    ch_payload.extend_from_slice(&ts.to_be_bytes());
    ch_payload.extend_from_slice(&user_hash);
    ch_payload.extend_from_slice(&c_nonce16);
    ch_payload.extend_from_slice(c_pub.as_bytes());
    ch_payload.extend_from_slice(&KIP_FEAT_ALL.to_be_bytes());
    if opts.send_table_hint {
        let hint = sudoku_table_hint_fingerprint(
            &psk,
            canonical_mode,
            up_ascii,
            down_ascii,
            opts.custom_table,
        );
        ch_payload.extend_from_slice(&hint.to_be_bytes());
    }

    let kip_hello = build_kip_message(KIP_CLIENT_HELLO, &ch_payload);
    let hs_epoch = random_nonzero_u32();
    let hs_seq = random_nonzero_u64();
    let rec_hello = seal_sudoku_record(&tx_psk_base, method, hs_epoch, hs_seq, &kip_hello)?;

    let mut wire_init = if send_legacy_http_prelude {
        build_legacy_http_mask_prelude(opts.mask_host)
    } else {
        Vec::new()
    };
    tx_enc.encode_write(&rec_hello, &mut wire_init);
    inner.write_all(&wire_init).await?;
    inner.flush().await?;

    let mut rx_table = rx_table;
    let mut decoded_bytes = Vec::with_capacity(256);
    let mut hs_plain_buf: Vec<u8> = Vec::with_capacity(64);
    let mut hs_wire_buf = Vec::with_capacity(1024);
    let mut primary_failed = false;
    let mut wire_tmp = [0u8; 1024];

    let sh_plain = loop {
        if hs_wire_buf.len() >= 12 && hs_wire_buf.starts_with(b"HTTP/1.") {
            let status_line = hs_wire_buf
                .split(|&b| b == b'\r' || b == b'\n')
                .next()
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .unwrap_or_else(|| "HTTP/1.x".to_string());
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("Sudoku server returned HTTP fallback ({status_line})"),
            ));
        }

        if !primary_failed {
            if method == "none" {
                if decoded_bytes.len() >= 6 {
                    if &decoded_bytes[0..3] != b"kip" || decoded_bytes[3] != KIP_SERVER_HELLO {
                        primary_failed = true;
                    } else {
                        let klen = u16::from_be_bytes([decoded_bytes[4], decoded_bytes[5]]) as usize;
                        if decoded_bytes.len() >= 6 + klen {
                            let msg: Vec<u8> = decoded_bytes.drain(..6 + klen).collect();
                            break msg;
                        }
                    }
                }
            } else {
                // Support both 1-record `WriteKIPMessage` (Sudoku v0.5.2+ / Mihomo v1.19.33+) AND
                // 2-record `WriteKIPMessage` (`6B hdr` + `52B payload`, Sudoku v0.3.0..v0.5.1 / Mihomo <= v1.19.32)!
                while decoded_bytes.len() >= 2 && hs_plain_buf.len() < 58 {
                    let rlen = u16::from_be_bytes([decoded_bytes[0], decoded_bytes[1]]) as usize;
                    if !(RECORD_HEADER_SIZE + 16..=4096).contains(&rlen) {
                        primary_failed = true;
                        break;
                    }
                    if decoded_bytes.len() < 2 + rlen {
                        break;
                    }
                    let body = &decoded_bytes[2..2 + rlen];
                    match open_sudoku_record(&rx_psk_base, method, body) {
                        Ok((_, _, plain)) => {
                            decoded_bytes.drain(..2 + rlen);
                            hs_plain_buf.extend_from_slice(&plain);
                            if hs_plain_buf.len() >= 4
                                && (&hs_plain_buf[0..3] != b"kip" || hs_plain_buf[3] != KIP_SERVER_HELLO)
                            {
                                primary_failed = true;
                                break;
                            }
                        }
                        Err(_) => {
                            primary_failed = true;
                            break;
                        }
                    }
                }
                if !primary_failed && hs_plain_buf.len() >= 58 {
                    if &hs_plain_buf[6..22] == c_nonce16.as_slice() {
                        let out_sh: Vec<u8> = hs_plain_buf.drain(..58).collect();
                        break out_sh;
                    }
                    primary_failed = true;
                }
            }
        }

        if primary_failed && method != "none" && !hs_wire_buf.is_empty() {
            // 0-RTT In-Memory Cryptographic Downlink Auto-Adaptation:
            // Verifies candidate `(table, pure_mode)` decoders (and 1- or 2-record ServerHello) against 128-bit AEAD tag + `c_nonce16`!
            let alt_dir_tbl = SudokuTable::build_with_custom(&psk, !down_ascii, opts.custom_table);
            let std_ent_tbl = SudokuTable::build_with_custom(&psk, false, None);
            let std_asc_tbl = SudokuTable::build_with_custom(&psk, true, None);
            let candidates: [(Arc<SudokuTable>, bool); 6] = [
                (rx_table.clone(), !pure_downlink),
                (alt_dir_tbl.clone(), false),
                (alt_dir_tbl, true),
                (std_ent_tbl.clone(), false),
                (std_ent_tbl, true),
                (std_asc_tbl, false),
            ];
            let mut matched_sh: Option<(Arc<SudokuTable>, DownlinkDecoderState, Vec<u8>, Vec<u8>)> = None;
            let mut any_viable_partial = false;

            for (cand_tbl, cand_pure) in candidates {
                let mut cand_dec = DownlinkDecoderState::new_framed(cand_pure, true);
                let mut cand_out = Vec::with_capacity(256);
                if cand_dec.feed_wire_bytes(&cand_tbl, &hs_wire_buf, &mut cand_out).is_err() {
                    continue;
                }
                let mut pos = 0usize;
                let mut acc_plain = Vec::with_capacity(64);
                let mut bad = false;
                while acc_plain.len() < 58 {
                    if cand_out.len() < pos + 2 {
                        any_viable_partial = true;
                        bad = true;
                        break;
                    }
                    let crlen = u16::from_be_bytes([cand_out[pos], cand_out[pos + 1]]) as usize;
                    if !(RECORD_HEADER_SIZE + 16..=1024).contains(&crlen) {
                        bad = true;
                        break;
                    }
                    if cand_out.len() < pos + 2 + crlen {
                        any_viable_partial = true;
                        bad = true;
                        break;
                    }
                    match open_sudoku_record(&rx_psk_base, method, &cand_out[pos + 2..pos + 2 + crlen]) {
                        Ok((_, _, plain)) => {
                            pos += 2 + crlen;
                            acc_plain.extend_from_slice(&plain);
                        }
                        Err(_) => {
                            bad = true;
                            break;
                        }
                    }
                }
                if !bad
                    && acc_plain.len() >= 58
                    && &acc_plain[0..3] == b"kip"
                    && acc_plain[3] == KIP_SERVER_HELLO
                    && &acc_plain[6..22] == c_nonce16.as_slice()
                {
                    let leftover = cand_out[pos..].to_vec();
                    acc_plain.truncate(58);
                    matched_sh = Some((cand_tbl, cand_dec, leftover, acc_plain));
                    break;
                }
            }

            if let Some((good_tbl, good_dec, leftover, plain)) = matched_sh {
                rx_table = good_tbl;
                rx_dec = good_dec;
                decoded_bytes = leftover;
                break plain;
            }
            if !any_viable_partial || hs_wire_buf.len() >= 16384 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Sudoku KIP handshake downlink mismatch (all pure/packed & ascii/entropy candidates rejected)",
                ));
            }
        } else if primary_failed {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Sudoku none-cipher KIP ServerHello",
            ));
        }

        let n = inner.read(&mut wire_tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Sudoku server closed connection during KIP handshake",
            ));
        }
        hs_wire_buf.extend_from_slice(&wire_tmp[..n]);
        if !primary_failed && rx_dec.feed_wire_bytes(&rx_table, &wire_tmp[..n], &mut decoded_bytes).is_err() {
            primary_failed = true;
        }
    };

    if sh_plain.len() < 6 + 52 || &sh_plain[0..3] != b"kip" || sh_plain[3] != KIP_SERVER_HELLO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Sudoku KIP ServerHello",
        ));
    }
    let sh_len = u16::from_be_bytes([sh_plain[4], sh_plain[5]]) as usize;
    if sh_len != 52 || sh_plain.len() < 6 + sh_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Sudoku KIP ServerHello unexpected payload length",
        ));
    }
    if &sh_plain[6..22] != c_nonce16.as_slice() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Sudoku ServerHello nonce mismatch",
        ));
    }
    let mut srv_pub_bytes = [0u8; 32];
    srv_pub_bytes.copy_from_slice(&sh_plain[22..54]);
    let shared = c_secret.diffie_hellman(&X25519Public::from(srv_pub_bytes));
    let (sess_c2s, sess_s2c) = derive_session_directional_bases(&psk, shared.as_bytes(), &c_nonce16);

    let sess_epoch = random_nonzero_u32();
    let sess_seq = random_nonzero_u64();
    let tx_cipher_cache = SudokuPreKeyedCipher::from_epoch(&sess_c2s, sess_epoch, method)?;

    Ok(SudokuStream {
        inner,
        tx_enc,
        rx_table,
        psk_seed: psk,
        custom_pattern: opts.custom_table.map(|s| s.to_string()),
        aead_method: method.to_string(),
        tx_base: sess_c2s,
        rx_base: sess_s2c,
        tx_epoch: sess_epoch,
        tx_cipher_cache,
        tx_seq: sess_seq,
        tx_bytes: 0,
        tx_epoch_updates: 0,
        rx_epoch: 0,
        rx_cipher_cache: None,
        rx_seq: 0,
        rx_initialized: false,
        rx_dec,
        rx_decoded: decoded_bytes,
        post_hs_wire: Vec::new(),
        rx_plain: Vec::new(),
        rx_pos: 0,
        tx_buf: Vec::new(),
        tx_pos: 0,
    })
}

#[derive(Clone)]
struct OwnedSudokuOpts {
    key: String,
    aead_method: String,
    table_type: Option<String>,
    custom_table: Option<String>,
    padding_min: u8,
    padding_max: u8,
    enable_pure_downlink: bool,
    disable_http_mask: bool,
    mask_host: String,
    send_table_hint: bool,
    http_mask_mode: SudokuHttpMaskMode,
    mask_path_root: Option<String>,
    proto_version: SudokuProtoVersion,
}

impl OwnedSudokuOpts {
    fn from_ref(o: &SudokuDialOptions<'_>) -> Self {
        Self {
            key: o.key.to_string(),
            aead_method: o.aead_method.to_string(),
            table_type: o.table_type.map(str::to_string),
            custom_table: o.custom_table.map(str::to_string),
            padding_min: o.padding_min,
            padding_max: o.padding_max,
            enable_pure_downlink: o.enable_pure_downlink,
            disable_http_mask: o.disable_http_mask,
            mask_host: o.mask_host.to_string(),
            send_table_hint: o.send_table_hint,
            http_mask_mode: o.http_mask_mode,
            mask_path_root: o.mask_path_root.map(str::to_string),
            proto_version: o.proto_version,
        }
    }

    fn as_dial_opts(&self) -> SudokuDialOptions<'_> {
        SudokuDialOptions {
            key: &self.key,
            aead_method: &self.aead_method,
            table_type: self.table_type.as_deref(),
            custom_table: self.custom_table.as_deref(),
            padding_min: self.padding_min,
            padding_max: self.padding_max,
            enable_pure_downlink: self.enable_pure_downlink,
            disable_http_mask: self.disable_http_mask,
            mask_host: &self.mask_host,
            send_table_hint: self.send_table_hint,
            http_mask_mode: self.http_mask_mode,
            mask_path_root: self.mask_path_root.as_deref(),
            proto_version: self.proto_version,
        }
    }
}

impl SudokuStream {
    fn enqueue_sealed_record(&mut self, plain: &[u8]) -> io::Result<()> {
        let max_plain = (MAX_FRAME_BODY_SIZE - RECORD_HEADER_SIZE - 16).min(16384);
        for chunk in plain.chunks(max_plain) {
            let seq = self.tx_seq;
            self.tx_seq = self.tx_seq.wrapping_add(1);
            let rec = self.tx_cipher_cache.seal_record(self.tx_epoch, seq, chunk)?;
            self.maybe_bump_send_epoch(chunk.len())?;
            self.tx_enc.encode_write(&rec, &mut self.tx_buf);
        }
        Ok(())
    }

    async fn send_kip_open_tcp_with_init(&mut self, target: &ProxyTargetAddr, initial_payload: &[u8]) -> io::Result<()> {
        let mut addr = Vec::with_capacity(64);
        target.encode_socks_addr(&mut addr);
        let open_tcp = build_kip_message(KIP_OPEN_TCP, &addr);
        self.enqueue_sealed_record(&open_tcp)?;
        if !initial_payload.is_empty() {
            self.enqueue_sealed_record(initial_payload)?;
        }
        self.flush().await
    }
}

async fn dial_sudoku_kip_base_for_mode<F, Fut>(
    dial_carrier: F,
    opts: &SudokuDialOptions<'_>,
    mode: LearnedSudokuMode,
) -> io::Result<SudokuStream>
where
    F: Fn() -> Fut + Send + Sync + Clone + 'static,
    Fut: Future<Output = io::Result<BoxedByteStream>> + Send,
{
    let mut eff = opts.clone();
    if mode.force_entropy_uplink {
        eff.table_type = Some("prefer_entropy");
    }
    eff.send_table_hint = mode.send_table_hint;
    eff.http_mask_mode = mode.mask_mode;
    eff.proto_version = SudokuProtoVersion::KipV3ToV5;

    let (psk, _) = normalize_sudoku_client_key(eff.key);
    let (masked_carrier, send_legacy_prelude) = if mode.mask_mode == SudokuHttpMaskMode::Poll {
        let s = tokio::time::timeout(
            std::time::Duration::from_millis(950),
            dial_sudoku_poll_mask(dial_carrier, eff.mask_host, eff.mask_path_root),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Sudoku poll /session timeout"))??;
        (s, false)
    } else {
        let raw = dial_carrier().await?;
        wrap_carrier_with_http_mask(raw, &psk, &eff, mode.mask_mode).await?
    };
    establish_sudoku_kip_base_tunnel(masked_carrier, &eff, send_legacy_prelude).await
}

fn spawn_replenish_sudoku_kip_idle<F, Fut>(
    idle_key: SudokuIdleKey,
    owned_opts: OwnedSudokuOpts,
    mode: LearnedSudokuMode,
    dial_carrier: F,
) where
    F: Fn() -> Fut + Send + Sync + Clone + 'static,
    Fut: Future<Output = io::Result<BoxedByteStream>> + Send + 'static,
{
    if mode.proto_version != SudokuProtoVersion::KipV3ToV5 || mode.mask_mode == SudokuHttpMaskMode::Poll {
        return;
    }
    let fresh_count = SUDOKU_KIP_IDLE_POOL
        .get()
        .map(|p| {
            let mut g = p.lock();
            if let Some(list) = g.get_mut(&idle_key) {
                list.retain(|c| c.created.elapsed() < SUDOKU_KIP_IDLE_TTL);
                list.len()
            } else {
                0
            }
        })
        .unwrap_or(0);
    if fresh_count >= 2 {
        return;
    }
    tokio::spawn(async move {
        let ref_opts = owned_opts.as_dial_opts();
        if let Ok(Ok(base)) = tokio::time::timeout(
            std::time::Duration::from_millis(2200),
            dial_sudoku_kip_base_for_mode(dial_carrier, &ref_opts, mode),
        )
        .await
        {
            push_idle_sudoku_kip_tunnel(idle_key, base);
        }
    });
}

async fn open_sudoku_tunnel_for_mode<F, Fut>(
    dial_carrier: F,
    opts: &SudokuDialOptions<'_>,
    mode: LearnedSudokuMode,
    uot: bool,
    target: Option<&ProxyTargetAddr>,
    initial_payload: &[u8],
) -> io::Result<BoxedByteStream>
where
    F: Fn() -> Fut + Send + Sync + Clone + 'static,
    Fut: Future<Output = io::Result<BoxedByteStream>> + Send,
{
    let mut eff = opts.clone();
    if mode.force_entropy_uplink {
        eff.table_type = Some("prefer_entropy");
    }
    eff.send_table_hint = mode.send_table_hint;
    eff.http_mask_mode = mode.mask_mode;
    eff.proto_version = mode.proto_version;

    let (psk, _) = normalize_sudoku_client_key(eff.key);
    let (masked_carrier, send_legacy_prelude) = if mode.mask_mode == SudokuHttpMaskMode::Poll {
        let s = tokio::time::timeout(
            std::time::Duration::from_millis(950),
            dial_sudoku_poll_mask(dial_carrier, eff.mask_host, eff.mask_path_root),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Sudoku poll /session timeout"))??;
        (s, false)
    } else {
        let raw = dial_carrier().await?;
        wrap_carrier_with_http_mask(raw, &psk, &eff, mode.mask_mode).await?
    };

    match mode.proto_version {
        SudokuProtoVersion::KipV3ToV5 => {
            let mut stream = establish_sudoku_kip_base_tunnel(masked_carrier, &eff, send_legacy_prelude).await?;
            if uot {
                let start_uot = build_kip_message(KIP_START_UOT, &[]);
                stream.write_all(&start_uot).await?;
                stream.flush().await?;
            } else if let Some(tgt) = target {
                stream.send_kip_open_tcp_with_init(tgt, initial_payload).await?;
            }
            Ok(Box::new(stream))
        }
        SudokuProtoVersion::LegacyAeadV1ToV2 => {
            let mut stream = establish_legacy_v2_base_tunnel(masked_carrier, &eff, send_legacy_prelude).await?;
            if uot {
                // Historical Sudoku v0.1/v0.2 UoT preface: `[uotMagicByte = 0xEE, uotVersion = 0x01]`
                stream.write_all(&[0xEE, 0x01]).await?;
                stream.flush().await?;
            } else if let Some(tgt) = target {
                let mut addr = Vec::with_capacity(64 + initial_payload.len());
                tgt.encode_socks_addr(&mut addr);
                if !initial_payload.is_empty() {
                    addr.extend_from_slice(initial_payload);
                }
                stream.write_all(&addr).await?;
                stream.flush().await?;
            }
            Ok(Box::new(stream))
        }
    }
}

pub fn sudoku_prefers_table_hint(table_type: Option<&str>, custom_table: Option<&str>) -> bool {
    let has_custom = custom_table.map(|s| !s.trim().is_empty()).unwrap_or(false);
    let is_directional = table_type
        .map(|t| {
            let low = t.trim().to_ascii_lowercase();
            low.contains("up_") || low.contains("_down_")
        })
        .unwrap_or(false);
    has_custom || is_directional
}

fn build_sudoku_candidate_modes(opts: &SudokuDialOptions<'_>) -> Vec<LearnedSudokuMode> {
    let mut out = Vec::with_capacity(14);
    let mut push_unique = |m: LearnedSudokuMode| {
        if !out.contains(&m) {
            out.push(m);
        }
    };

    // Asymmetric fast-probe invariant: in `Auto` mode, ALWAYS try `Legacy` BEFORE `Stream`!
    // `Legacy` coalesces `[HTTP POST prelude || KIP_CLIENT_HELLO]` in 1 RTT (supported by BOTH `legacy` and `auto`
    // servers in `SUDOKU-ASCII/sudoku` & `Mihomo`), and fails fast in 1 RTT with an explicit `"HTTP/1.x"` response
    // on `Stream`/`Ws`-only servers — whereas `Stream` against a `Legacy` server deadlocks for 950ms waiting for
    // HTTP response headers that never arrive!
    let primary_mask = match opts.http_mask_mode {
        SudokuHttpMaskMode::Auto => SudokuHttpMaskMode::Legacy,
        other => other,
    };
    let prefer_hint = opts.send_table_hint || sudoku_prefers_table_hint(opts.table_type, opts.custom_table);

    // 1. Exhaust `primary_mask` table-hint & directional variants FIRST (before any cross-mask probes!)
    //    so multi-table `up_ascii_down_entropy` + `custom-table=xvxvppvv` on `legacy` servers connects on Attempt #1!
    push_unique(LearnedSudokuMode {
        proto_version: opts.proto_version,
        mask_mode: primary_mask,
        force_entropy_uplink: false,
        send_table_hint: prefer_hint,
    });
    push_unique(LearnedSudokuMode {
        proto_version: SudokuProtoVersion::KipV3ToV5,
        mask_mode: primary_mask,
        force_entropy_uplink: false,
        send_table_hint: !prefer_hint,
    });
    if opts.table_type != Some("prefer_entropy") {
        push_unique(LearnedSudokuMode {
            proto_version: SudokuProtoVersion::KipV3ToV5,
            mask_mode: primary_mask,
            force_entropy_uplink: true,
            send_table_hint: prefer_hint,
        });
    }

    // 2. Cross-mask auto-recovery (`Stream` works on `auto` in both Mihomo & Sudoku; `Ws` works on `ws`/`auto` in Sudoku v0.5+)
    for fb_mask in [
        SudokuHttpMaskMode::Stream,
        SudokuHttpMaskMode::Ws,
        SudokuHttpMaskMode::Legacy,
        SudokuHttpMaskMode::Disabled,
        SudokuHttpMaskMode::Poll,
    ] {
        push_unique(LearnedSudokuMode {
            proto_version: SudokuProtoVersion::KipV3ToV5,
            mask_mode: fb_mask,
            force_entropy_uplink: false,
            send_table_hint: prefer_hint,
        });
        if prefer_hint {
            push_unique(LearnedSudokuMode {
                proto_version: SudokuProtoVersion::KipV3ToV5,
                mask_mode: fb_mask,
                force_entropy_uplink: false,
                send_table_hint: false,
            });
        }
    }

    // 3. Historical Sudoku `v0.1.0` – `v0.2.6` / `Mihomo <= v1.19.21` (`AEADConn`) auto-fallback
    for legacy_mask in [primary_mask, SudokuHttpMaskMode::Legacy, SudokuHttpMaskMode::Disabled] {
        if legacy_mask != SudokuHttpMaskMode::Poll {
            push_unique(LearnedSudokuMode {
                proto_version: SudokuProtoVersion::LegacyAeadV1ToV2,
                mask_mode: legacy_mask,
                force_entropy_uplink: false,
                send_table_hint: false,
            });
        }
    }

    out
}

/// Smart Sudoku TCP dialer with automatic HTTP-mask (`legacy`/`ws`/`stream`/`poll`/`disabled`),
/// table-hint, directional layout, historical `v0.1–v0.5` protocol negotiation, singleflight cold probe,
/// 3-strike learned-mode debounce, and optional pre-handshaked KIP base tunnel pooling.
pub async fn dial_sudoku_smart_tcp<F, Fut>(
    server_sa: std::net::SocketAddr,
    opts: &SudokuDialOptions<'_>,
    target: &ProxyTargetAddr,
    dial_carrier: F,
) -> io::Result<BoxedByteStream>
where
    F: Fn() -> Fut + Send + Sync + Clone + 'static,
    Fut: Future<Output = io::Result<BoxedByteStream>> + Send + 'static,
{
    dial_sudoku_smart_tcp_ext(server_sa, opts, target, &[], false, dial_carrier).await
}

pub async fn dial_sudoku_smart_tcp_pooled<F, Fut>(
    server_sa: std::net::SocketAddr,
    opts: &SudokuDialOptions<'_>,
    target: &ProxyTargetAddr,
    initial_payload: &[u8],
    dial_carrier: F,
) -> io::Result<BoxedByteStream>
where
    F: Fn() -> Fut + Send + Sync + Clone + 'static,
    Fut: Future<Output = io::Result<BoxedByteStream>> + Send + 'static,
{
    dial_sudoku_smart_tcp_ext(server_sa, opts, target, initial_payload, true, dial_carrier).await
}

async fn dial_sudoku_smart_tcp_ext<F, Fut>(
    server_sa: std::net::SocketAddr,
    opts: &SudokuDialOptions<'_>,
    target: &ProxyTargetAddr,
    initial_payload: &[u8],
    enable_idle_pool: bool,
    dial_carrier: F,
) -> io::Result<BoxedByteStream>
where
    F: Fn() -> Fut + Send + Sync + Clone + 'static,
    Fut: Future<Output = io::Result<BoxedByteStream>> + Send + 'static,
{
    let try_learned = |learned: LearnedSudokuMode, dc: F| async move {
        if enable_idle_pool
            && learned.proto_version == SudokuProtoVersion::KipV3ToV5
            && learned.mask_mode != SudokuHttpMaskMode::Poll
        {
            let idle_key = compute_sudoku_idle_key(server_sa, opts, learned);
            let warm = pop_idle_sudoku_kip_tunnel(&idle_key);
            spawn_replenish_sudoku_kip_idle(idle_key, OwnedSudokuOpts::from_ref(opts), learned, dc.clone());
            if let Some(mut kip_stream) = warm {
                if kip_stream.send_kip_open_tcp_with_init(target, initial_payload).await.is_ok() {
                    set_learned_sudoku_mode(server_sa, opts.key, learned);
                    return Ok(Box::new(kip_stream) as BoxedByteStream);
                }
            }
        }
        let res = tokio::time::timeout(
            std::time::Duration::from_millis(2600),
            open_sudoku_tunnel_for_mode(dc.clone(), opts, learned, false, Some(target), initial_payload),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Sudoku learned mode dial timed out"))?;
        if res.is_ok() {
            set_learned_sudoku_mode(server_sa, opts.key, learned);
            if enable_idle_pool {
                let idle_key = compute_sudoku_idle_key(server_sa, opts, learned);
                spawn_replenish_sudoku_kip_idle(idle_key, OwnedSudokuOpts::from_ref(opts), learned, dc);
            }
        }
        res
    };

    if let Some(learned) = get_learned_sudoku_mode(server_sa, opts.key) {
        match try_learned(learned, dial_carrier.clone()).await {
            Ok(s) => return Ok(s),
            Err(e) => {
                record_learned_sudoku_failure(server_sa, opts.key);
                // If strike counter hasn't evicted the mode yet, return the transient error fast
                // instead of falling into a multi-second candidate re-probe storm!
                if get_learned_sudoku_mode(server_sa, opts.key).is_some() {
                    return Err(e);
                }
            }
        }
    }

    // Cold start / evicted mode: singleflight probe lock prevents 8 concurrent streams from stampeding!
    let probe_lock = acquire_sudoku_probe_lock(server_sa, opts.key);
    let mut probe_guard = Some(probe_lock.lock().await);

    if let Some(learned_after_lock) = get_learned_sudoku_mode(server_sa, opts.key) {
        drop(probe_guard.take());
        match try_learned(learned_after_lock, dial_carrier.clone()).await {
            Ok(s) => return Ok(s),
            Err(_) => record_learned_sudoku_failure(server_sa, opts.key),
        }
    }

    let candidates = build_sudoku_candidate_modes(opts);
    let mut first_err: Option<io::Error> = None;

    for cand in candidates {
        match tokio::time::timeout(
            std::time::Duration::from_millis(1900),
            open_sudoku_tunnel_for_mode(dial_carrier.clone(), opts, cand, false, Some(target), initial_payload),
        )
        .await
        {
            Ok(Ok(stream)) => {
                set_learned_sudoku_mode(server_sa, opts.key, cand);
                drop(probe_guard.take());
                if enable_idle_pool {
                    let idle_key = compute_sudoku_idle_key(server_sa, opts, cand);
                    spawn_replenish_sudoku_kip_idle(idle_key, OwnedSudokuOpts::from_ref(opts), cand, dial_carrier);
                }
                return Ok(stream);
            }
            Ok(Err(e)) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
            Err(_) => {
                if first_err.is_none() {
                    first_err = Some(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Sudoku handshake candidate timed out",
                    ));
                }
            }
        }
    }

    Err(first_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::ConnectionRefused, "Sudoku dial failed")))
}

/// Smart Sudoku UoT (`KIPTypeStartUoT 0x12` & `v0.1/v0.2 0xEE 0x01`) UDP session dialer.
pub async fn dial_sudoku_smart_uot<F, Fut>(
    server_sa: std::net::SocketAddr,
    opts: &SudokuDialOptions<'_>,
    dial_carrier: F,
) -> io::Result<SudokuUotUdpSession>
where
    F: Fn() -> Fut + Send + Sync + Clone + 'static,
    Fut: Future<Output = io::Result<BoxedByteStream>> + Send,
{
    if let Some(learned) = get_learned_sudoku_mode(server_sa, opts.key) {
        if let Ok(Ok(boxed)) = tokio::time::timeout(
            std::time::Duration::from_millis(2600),
            open_sudoku_tunnel_for_mode(dial_carrier.clone(), opts, learned, true, None, &[]),
        )
        .await
        {
            set_learned_sudoku_mode(server_sa, opts.key, learned);
            let (rh, wh) = tokio::io::split(boxed);
            return Ok(SudokuUotUdpSession {
                reader: AsyncMutex::new((rh, Vec::with_capacity(8192))),
                writer: AsyncMutex::new(wh),
            });
        }
        record_learned_sudoku_failure(server_sa, opts.key);
    }

    let probe_lock = acquire_sudoku_probe_lock(server_sa, opts.key);
    let mut probe_guard = Some(probe_lock.lock().await);
    if let Some(learned_after_lock) = get_learned_sudoku_mode(server_sa, opts.key) {
        drop(probe_guard.take());
        if let Ok(Ok(boxed)) = tokio::time::timeout(
            std::time::Duration::from_millis(2600),
            open_sudoku_tunnel_for_mode(dial_carrier.clone(), opts, learned_after_lock, true, None, &[]),
        )
        .await
        {
            set_learned_sudoku_mode(server_sa, opts.key, learned_after_lock);
            let (rh, wh) = tokio::io::split(boxed);
            return Ok(SudokuUotUdpSession {
                reader: AsyncMutex::new((rh, Vec::with_capacity(8192))),
                writer: AsyncMutex::new(wh),
            });
        }
        record_learned_sudoku_failure(server_sa, opts.key);
    }

    let candidates = build_sudoku_candidate_modes(opts);
    let mut first_err: Option<io::Error> = None;

    for cand in candidates {
        match tokio::time::timeout(
            std::time::Duration::from_millis(1900),
            open_sudoku_tunnel_for_mode(dial_carrier.clone(), opts, cand, true, None, &[]),
        )
        .await
        {
            Ok(Ok(boxed)) => {
                set_learned_sudoku_mode(server_sa, opts.key, cand);
                let (rh, wh) = tokio::io::split(boxed);
                return Ok(SudokuUotUdpSession {
                    reader: AsyncMutex::new((rh, Vec::with_capacity(8192))),
                    writer: AsyncMutex::new(wh),
                });
            }
            Ok(Err(e)) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
            Err(_) => {
                if first_err.is_none() {
                    first_err = Some(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "Sudoku UoT handshake candidate timed out",
                    ));
                }
            }
        }
    }

    Err(first_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::ConnectionRefused, "Sudoku UoT dial failed")))
}

pub async fn establish_sudoku_stream_ext(
    inner: BoxedByteStream,
    opts: &SudokuDialOptions<'_>,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let (psk, _) = normalize_sudoku_client_key(opts.key);
    let eff_mask = if opts.disable_http_mask {
        SudokuHttpMaskMode::Disabled
    } else {
        opts.http_mask_mode
    };
    let (masked, send_legacy_prelude) = wrap_carrier_with_http_mask(inner, &psk, opts, eff_mask).await?;

    match opts.proto_version {
        SudokuProtoVersion::KipV3ToV5 => {
            let mut stream = establish_sudoku_kip_base_tunnel(masked, opts, send_legacy_prelude).await?;
            let mut addr = Vec::with_capacity(64);
            target.encode_socks_addr(&mut addr);
            let open_tcp = build_kip_message(KIP_OPEN_TCP, &addr);
            stream.write_all(&open_tcp).await?;
            stream.flush().await?;
            Ok(Box::new(stream))
        }
        SudokuProtoVersion::LegacyAeadV1ToV2 => {
            let mut stream = establish_legacy_v2_base_tunnel(masked, opts, send_legacy_prelude).await?;
            let mut addr = Vec::with_capacity(64);
            target.encode_socks_addr(&mut addr);
            stream.write_all(&addr).await?;
            stream.flush().await?;
            Ok(Box::new(stream))
        }
    }
}

/// Establishes a native Sudoku `KIPTypeStartUoT (0x12)` (or `v0.1/v0.2 0xEE 0x01`) UDP-over-TCP session.
pub async fn establish_sudoku_uot_session(
    inner: BoxedByteStream,
    opts: &SudokuDialOptions<'_>,
) -> io::Result<SudokuUotUdpSession> {
    let (psk, _) = normalize_sudoku_client_key(opts.key);
    let eff_mask = if opts.disable_http_mask {
        SudokuHttpMaskMode::Disabled
    } else {
        opts.http_mask_mode
    };
    let (masked, send_legacy_prelude) = wrap_carrier_with_http_mask(inner, &psk, opts, eff_mask).await?;

    let boxed: BoxedByteStream = match opts.proto_version {
        SudokuProtoVersion::KipV3ToV5 => {
            let mut stream = establish_sudoku_kip_base_tunnel(masked, opts, send_legacy_prelude).await?;
            let start_uot = build_kip_message(KIP_START_UOT, &[]);
            stream.write_all(&start_uot).await?;
            stream.flush().await?;
            Box::new(stream)
        }
        SudokuProtoVersion::LegacyAeadV1ToV2 => {
            let mut stream = establish_legacy_v2_base_tunnel(masked, opts, send_legacy_prelude).await?;
            stream.write_all(&[0xEE, 0x01]).await?;
            stream.flush().await?;
            Box::new(stream)
        }
    };
    let (rh, wh) = tokio::io::split(boxed);
    Ok(SudokuUotUdpSession {
        reader: AsyncMutex::new((rh, Vec::with_capacity(8192))),
        writer: AsyncMutex::new(wh),
    })
}

/// Native Sudoku `UoT` (`[addrLen(2B BE) | payloadLen(2B BE) | socksAddr | payload]`) UDP session.
pub struct SudokuUotUdpSession {
    reader: AsyncMutex<(tokio::io::ReadHalf<BoxedByteStream>, Vec<u8>)>,
    writer: AsyncMutex<tokio::io::WriteHalf<BoxedByteStream>>,
}

impl AsyncUdpSession for SudokuUotUdpSession {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a ProxyTargetAddr,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            if payload.len() > u16::MAX as usize {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "Sudoku UoT datagram > 65535B"));
            }
            let mut addr_buf = Vec::with_capacity(64);
            target.encode_socks_addr(&mut addr_buf);
            let mut frame = Vec::with_capacity(4 + addr_buf.len() + payload.len());
            frame.extend_from_slice(&(addr_buf.len() as u16).to_be_bytes());
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            frame.extend_from_slice(&addr_buf);
            frame.extend_from_slice(payload);

            let mut w = self.writer.lock().await;
            w.write_all(&frame).await?;
            w.flush().await
        })
    }

    fn recv_from<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = io::Result<(Vec<u8>, ProxyTargetAddr)>> + Send + 'a>> {
        Box::pin(async move {
            let mut g = self.reader.lock().await;
            loop {
                if g.1.len() >= 4 {
                    let addr_len = u16::from_be_bytes([g.1[0], g.1[1]]) as usize;
                    let payload_len = u16::from_be_bytes([g.1[2], g.1[3]]) as usize;
                    if addr_len == 0 || addr_len > 512 {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "Sudoku UoT bad addrLen"));
                    }
                    let total = 4 + addr_len + payload_len;
                    if g.1.len() >= total {
                        let addr_slice = g.1[4..4 + addr_len].to_vec();
                        let data = g.1[4 + addr_len..total].to_vec();
                        g.1.drain(..total);
                        if let Some((peer, _)) = decode_socks_addr(&addr_slice) {
                            return Ok((data, peer));
                        }
                        continue;
                    }
                }
                let mut tmp = [0u8; 8192];
                let n = g.0.read(&mut tmp).await?;
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Sudoku UoT stream closed"));
                }
                if g.1.len().saturating_add(n) > 262_144 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "Sudoku UoT stream buffer overflow"));
                }
                g.1.extend_from_slice(&tmp[..n]);
            }
        })
    }
}

pub struct SudokuStream {
    inner: BoxedByteStream,
    tx_enc: ClassicSudokuEncoder,
    rx_table: Arc<SudokuTable>,
    psk_seed: String,
    custom_pattern: Option<String>,
    aead_method: String,
    tx_base: [u8; 32],
    rx_base: [u8; 32],
    tx_epoch: u32,
    tx_cipher_cache: SudokuPreKeyedCipher,
    tx_seq: u64,
    tx_bytes: u64,
    tx_epoch_updates: u32,
    rx_epoch: u32,
    rx_cipher_cache: Option<(u32, SudokuPreKeyedCipher)>,
    rx_seq: u64,
    rx_initialized: bool,
    rx_dec: DownlinkDecoderState,
    rx_decoded: Vec<u8>,
    post_hs_wire: Vec<u8>,
    rx_plain: Vec<u8>,
    rx_pos: usize,
    tx_buf: Vec<u8>,
    tx_pos: usize,
}

impl SudokuStream {
    fn maybe_bump_send_epoch(&mut self, added_plain: usize) -> io::Result<()> {
        if self.aead_method == "none" {
            return Ok(());
        }
        self.tx_bytes += added_plain as u64;
        let threshold = KEY_UPDATE_AFTER_BYTES * ((self.tx_epoch_updates as u64) + 1);
        if self.tx_bytes >= threshold {
            self.tx_epoch = self.tx_epoch.wrapping_add(1);
            self.tx_epoch_updates = self.tx_epoch_updates.saturating_add(1);
            self.tx_seq = random_nonzero_u64();
            self.tx_cipher_cache = SudokuPreKeyedCipher::from_epoch(&self.tx_base, self.tx_epoch, &self.aead_method)?;
        }
        Ok(())
    }

    fn decrypt_next_record(&mut self, rec_body: &[u8]) -> io::Result<Vec<u8>> {
        if self.aead_method == "none" {
            return Ok(rec_body.to_vec());
        }
        if rec_body.len() < RECORD_HEADER_SIZE + 16 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Sudoku record truncated"));
        }
        let epoch = u32::from_be_bytes(rec_body[0..4].try_into().unwrap());
        let seq = u64::from_be_bytes(rec_body[4..12].try_into().unwrap());
        if self.rx_initialized {
            if epoch < self.rx_epoch {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "Sudoku replayed epoch"));
            }
            if epoch == self.rx_epoch && seq != self.rx_seq {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "Sudoku out-of-order record seq"));
            }
            if epoch > self.rx_epoch && epoch - self.rx_epoch > 8 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "Sudoku epoch jump > 8"));
            }
        }
        let plain = if let Some((cached_ep, ref cipher)) = self.rx_cipher_cache {
            if cached_ep == epoch {
                cipher.open_record_body(&rec_body[0..12], &rec_body[12..])?
            } else {
                let fresh = SudokuPreKeyedCipher::from_epoch(&self.rx_base, epoch, &self.aead_method)?;
                let out = fresh.open_record_body(&rec_body[0..12], &rec_body[12..])?;
                self.rx_cipher_cache = Some((epoch, fresh));
                out
            }
        } else {
            let fresh = SudokuPreKeyedCipher::from_epoch(&self.rx_base, epoch, &self.aead_method)?;
            let out = fresh.open_record_body(&rec_body[0..12], &rec_body[12..])?;
            self.rx_cipher_cache = Some((epoch, fresh));
            out
        };
        self.rx_epoch = epoch;
        self.rx_seq = seq.wrapping_add(1);
        self.rx_initialized = true;
        self.post_hs_wire.clear();
        self.post_hs_wire.shrink_to_fit();
        Ok(plain)
    }

    /// Cryptographic recovery for the first post-handshake session record if the server switched
    /// downlink table (`ResolveClientHelloTable`) or emitted trailing ServerHello padding bytes:
    /// tests candidate decoders & start offsets against 128-bit AEAD tag authentication.
    fn try_recover_first_session_record(&mut self) -> Option<Vec<u8>> {
        if self.rx_initialized || self.post_hs_wire.is_empty() || self.aead_method == "none" {
            return None;
        }
        let custom_ref = self.custom_pattern.as_deref();
        let cust_ent = SudokuTable::build_with_custom(&self.psk_seed, false, custom_ref);
        let std_ent = SudokuTable::build_with_custom(&self.psk_seed, false, None);
        let std_asc = SudokuTable::build_with_custom(&self.psk_seed, true, None);
        let tables = [self.rx_table.clone(), cust_ent, std_ent, std_asc];
        let max_skip = self.post_hs_wire.len().min(6);

        for tbl in &tables {
            for pure in [false, true] {
                for any_reset in [false, true] {
                    if pure && any_reset {
                        continue;
                    }
                    for skip in 0..max_skip {
                        let mut dec = DownlinkDecoderState::new_framed(pure, !any_reset);
                        dec.any_non_hint_resets = any_reset;
                        let mut out = Vec::with_capacity(512);
                        if dec.feed_wire_bytes(tbl, &self.post_hs_wire[skip..], &mut out).is_err() {
                            continue;
                        }
                        if out.len() < 2 {
                            continue;
                        }
                        let rlen = u16::from_be_bytes([out[0], out[1]]) as usize;
                        if !(RECORD_HEADER_SIZE + 16..=MAX_FRAME_BODY_SIZE).contains(&rlen) || out.len() < 2 + rlen {
                            continue;
                        }
                        if let Ok((epoch, seq, plain)) =
                            open_sudoku_record(&self.rx_base, &self.aead_method, &out[2..2 + rlen])
                        {
                            self.rx_table = tbl.clone();
                            self.rx_dec = dec;
                            self.rx_decoded = out[2 + rlen..].to_vec();
                            self.rx_epoch = epoch;
                            self.rx_seq = seq.wrapping_add(1);
                            self.rx_initialized = true;
                            self.post_hs_wire.clear();
                            self.post_hs_wire.shrink_to_fit();
                            return Some(plain);
                        }
                    }
                }
            }
        }
        None
    }
}

impl AsyncRead for SudokuStream {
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
            if self.aead_method == "none" {
                if !self.rx_decoded.is_empty() {
                    let n = self.rx_decoded.len().min(buf.remaining());
                    buf.put_slice(&self.rx_decoded[..n]);
                    self.rx_decoded.drain(..n);
                    return Poll::Ready(Ok(()));
                }
            } else if self.rx_decoded.len() >= 2 {
                let rlen = u16::from_be_bytes([self.rx_decoded[0], self.rx_decoded[1]]) as usize;
                if rlen < RECORD_HEADER_SIZE + 16 {
                    if !self.rx_initialized {
                        if let Some(plain) = self.try_recover_first_session_record() {
                            self.rx_plain.extend_from_slice(&plain);
                            continue;
                        }
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Sudoku frame too short",
                    )));
                }
                if self.rx_decoded.len() >= 2 + rlen {
                    let body: Vec<u8> = self.rx_decoded.drain(..2 + rlen).skip(2).collect();
                    match self.decrypt_next_record(&body) {
                        Ok(plain) => {
                            self.rx_plain.extend_from_slice(&plain);
                            continue;
                        }
                        Err(e) => {
                            if !self.rx_initialized {
                                if let Some(plain) = self.try_recover_first_session_record() {
                                    self.rx_plain.extend_from_slice(&plain);
                                    continue;
                                }
                            }
                            return Poll::Ready(Err(e));
                        }
                    }
                }
            }
            let mut tmp = [0u8; 16384];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    if !self.rx_initialized && self.post_hs_wire.len() < 32768 {
                        let room = 32768 - self.post_hs_wire.len();
                        self.post_hs_wire.extend_from_slice(&filled[..filled.len().min(room)]);
                    }
                    let tbl = self.rx_table.clone();
                    let s = &mut *self;
                    if let Err(e) = s.rx_dec.feed_wire_bytes(&tbl, filled, &mut s.rx_decoded) {
                        if !s.rx_initialized {
                            if let Some(plain) = s.try_recover_first_session_record() {
                                s.rx_plain.extend_from_slice(&plain);
                                continue;
                            }
                        }
                        return Poll::Ready(Err(e));
                    }
                }
                other => return other,
            }
        }
    }
}

impl AsyncWrite for SudokuStream {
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

        let max_plain = MAX_FRAME_BODY_SIZE - RECORD_HEADER_SIZE - 16;
        let take = src.len().min(max_plain).min(16384);
        let seq = self.tx_seq;
        self.tx_seq = self.tx_seq.wrapping_add(1);
        let rec = self.tx_cipher_cache.seal_record(self.tx_epoch, seq, &src[..take])?;
        self.maybe_bump_send_epoch(take)?;
        let s = &mut *self;
        s.tx_enc.encode_write(&rec, &mut s.tx_buf);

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_official_sudoku_wire_compatibility_all_18_goldens() {
        // Exact 18 SHA-256 wire digests from `SUDOKU-ASCII/sudoku/pkg/obfs/sudoku/wire_compat_test.go`!
        let goldens = [
            ("prefer_ascii", false, 0u8, "729f13e04bc3c0bfd9415f0f5b098abab77d2e11ffafe975f1d59bc589435067"),
            ("prefer_ascii", false, 10u8, "a6c2c4a46ce49e2c52a4d639f1ed75b58cda363b0c15592fc7b800ac1e227a54"),
            ("prefer_ascii", false, 100u8, "43321f86ed4237649593971b2065845f60394e36bc6a9fa26af1629896b98d0f"),
            ("prefer_ascii", true, 0u8, "9eda3a7a9ebf9a6349ae17a87ae22f2bc604108eeb303ea270018c739e104974"),
            ("prefer_ascii", true, 10u8, "714c1ce842e37da14ef4581eb97e207e31ddd437204a31db40128c6410bf5d71"),
            ("prefer_ascii", true, 100u8, "55b6c22153e6be412197fcb6a149a7f24662cadb7259a4149e4593c6b07ecbcc"),
            ("prefer_entropy", false, 0u8, "70c1ae4785c2cf315f6ed1176d1e0d50c31e0ec116b086e8266574570af329d1"),
            ("prefer_entropy", false, 10u8, "4117df64a2ce299ac5e2117b272341fb8a638afae11b920925d57fea24ec0bbd"),
            ("prefer_entropy", false, 100u8, "27c6cbca243ff429159b4aaed138a2a6f4efc0cd181e63a068369133473f69b4"),
            ("prefer_entropy", true, 0u8, "c52de046d46f2dbaa5a53df56c7c1c3567ec4a1b501e656f36513c00fc37e0ae"),
            ("prefer_entropy", true, 10u8, "763c16c1110716306b25b38b0cf13ed3c38eea2b67d944fc76504594fea124d9"),
            ("prefer_entropy", true, 100u8, "51c8863c722ed38b27040d95c4114ea399339c7cb16376421b187c04de789ce8"),
            ("custom", false, 0u8, "b5991e05b444611d2152c8a812d56facb27c7852ab8dd49bb5b6fda419e1bf14"),
            ("custom", false, 10u8, "5af853d23f1fa58c6d0c4d070ebfff2885874e04ffa49524561ecf5af85d0e7e"),
            ("custom", false, 100u8, "dd307a3ba6239a0c16ffaf37832237741d6ecae1a0e8e584bf74ea8310258f39"),
            ("custom", true, 0u8, "4ecc515b7cdefee2f551d62306e874eedf6e715df86daf014a365e6fcaf9db39"),
            ("custom", true, 10u8, "540418a5ae9a6471f10bc86954c7ed809624a5c2226c768d58acd5f5b9c33396"),
            ("custom", true, 100u8, "9260da0e190871e3c081a5c35c376bcf5c839f2cd44d3e455ceb7fdf137ba43e"),
        ];

        for (mode, packed, padding, expected_sha256) in goldens {
            let (is_ascii, pat) = match mode {
                "prefer_ascii" => (true, None),
                "prefer_entropy" => (false, None),
                _ => (false, Some("xvpvvpxv")),
            };
            let table = SudokuTable::build_with_custom("wire-compatibility", is_ascii, pat);
            let mut wire = Vec::new();
            let mut want = Vec::new();

            if packed {
                let mut enc = PackedSudokuEncoder::new(table.clone(), padding, padding);
                enc.rng = SudokuRand::from_seed(123456);
                for size in [0usize, 1, 2, 3, 13, 14, 15, 16, 4097, 65537] {
                    let p: Vec<u8> = (0..size).map(|i| ((i.wrapping_mul(31)) + (i >> 8)) as u8).collect();
                    enc.encode_write(&p, &mut wire);
                    want.extend_from_slice(&p);
                }
            } else {
                let mut enc = ClassicSudokuEncoder::new(table.clone(), padding, padding);
                enc.rng = SudokuRand::from_seed(123456);
                for size in [0usize, 1, 2, 3, 13, 14, 15, 16, 4097, 65537] {
                    let p: Vec<u8> = (0..size).map(|i| ((i.wrapping_mul(31)) + (i >> 8)) as u8).collect();
                    enc.encode_write(&p, &mut wire);
                    want.extend_from_slice(&p);
                }
            }

            let digest = hex::encode(Sha256::digest(&wire));
            assert_eq!(
                digest, expected_sha256,
                "wire digest mismatch for {mode}/packed={packed}/padding={padding}"
            );

            let mut dec = DownlinkDecoderState::new(!packed);
            let mut got = Vec::new();
            for chunk in wire.chunks(127) {
                dec.feed_wire_bytes(&table, chunk, &mut got).unwrap();
            }
            assert_eq!(got, want, "roundtrip decode mismatch for {mode}/packed={packed}/padding={padding}");
        }
    }

    #[test]
    fn test_sudoku_ws_auth_token_and_split_key_recovery() {
        let yaml_key = "01000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000";
        let (psk, user_hash) = normalize_sudoku_client_key(yaml_key);
        assert_eq!(psk.len(), 64);
        assert_ne!(psk, yaml_key);
        let raw_bytes = hex::decode(yaml_key).unwrap();
        assert_eq!(&user_hash[..], &Sha256::digest(&raw_bytes)[..8]);

        let tok = build_sudoku_ws_auth_token(&psk, "ws", "GET", "/ws", 1_700_000_000);
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&tok).unwrap();
        assert_eq!(decoded.len(), 24);
        assert_eq!(u64::from_be_bytes(decoded[..8].try_into().unwrap()), 1_700_000_000);
    }

    #[tokio::test]
    async fn test_sudoku_legacy_v2_aead_roundtrip_and_auto_fallback() {
        let yaml_key = "01000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000";
        let (psk, want_uh) = normalize_sudoku_client_key(yaml_key);
        let key32: [u8; 32] = Sha256::digest(psk.as_bytes()).into();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_sa = listener.local_addr().unwrap();

        // Simulate a server that returns `HTTP/1.1 200 OK` defensive fallback to KIP v0.5 `legacy`
        // AND accepts historical `Sudoku v0.2 AEADConn`!
        let psk_srv = psk.clone();
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                let psk_c = psk_srv.clone();
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    let n0 = sock.read(&mut buf).await.unwrap_or(0);
                    if n0 == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n0]);
                    let mut body_start = 0usize;
                    if raw.starts_with(b"GET ") || raw.starts_with(b"POST ") {
                        while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                            let n = sock.read(&mut buf).await.unwrap_or(0);
                            if n == 0 {
                                return;
                            }
                            raw.extend_from_slice(&buf[..n]);
                        }
                        let hdr_end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                        let hdr_s = String::from_utf8_lossy(&raw[..hdr_end]);
                        if hdr_s.contains("X-Sudoku-Tunnel:") {
                            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK").await;
                            return;
                        }
                        body_start = hdr_end;
                    }

                    let up_tbl = SudokuTable::build(&psk_c, true);
                    let mut up_dec = DownlinkDecoderState::new(true);
                    let mut dec = Vec::new();
                    if up_dec.feed_wire_bytes(&up_tbl, &raw[body_start..], &mut dec).is_err() {
                        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK").await;
                        return;
                    }
                    while dec.len() < 2 || dec.len() < 2 + (u16::from_be_bytes([dec[0], dec[1]]) as usize) {
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        if up_dec.feed_wire_bytes(&up_tbl, &buf[..n], &mut dec).is_err() {
                            return;
                        }
                    }
                    let f1_len = u16::from_be_bytes([dec[0], dec[1]]) as usize;
                    let Ok(hs16) = open_legacy_sudoku_aead_frame(&key32, "chacha20-poly1305", &dec[2..2 + f1_len]) else {
                        // KIP v0.5 ClientHello triggers defensive HTTP fallback!
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nOK")
                            .await;
                        return;
                    };
                    assert_eq!(hs16.len(), 16);
                    assert_eq!(&hs16[8..16], &want_uh);
                    dec.drain(..2 + f1_len);

                    // Read Frame 2 (mode byte) & Frame 3 (SOCKS target) + payload
                    for _ in 0..3 {
                        while dec.len() < 2 || dec.len() < 2 + (u16::from_be_bytes([dec[0], dec[1]]) as usize) {
                            let n = sock.read(&mut buf).await.unwrap();
                            up_dec.feed_wire_bytes(&up_tbl, &buf[..n], &mut dec).unwrap();
                        }
                        let fl = u16::from_be_bytes([dec[0], dec[1]]) as usize;
                        let plain = open_legacy_sudoku_aead_frame(&key32, "chacha20-poly1305", &dec[2..2 + fl]).unwrap();
                        dec.drain(..2 + fl);
                        if plain == b"PING_V02" {
                            let reply = seal_legacy_sudoku_aead_frame(&key32, "chacha20-poly1305", b"PONG_V02").unwrap();
                            let down_tbl = SudokuTable::build(&psk_c, true);
                            let mut enc = ClassicSudokuEncoder::new(down_tbl, 2, 7);
                            let mut out = Vec::new();
                            enc.encode_write(&reply, &mut out);
                            sock.write_all(&out).await.unwrap();
                            sock.flush().await.unwrap();
                            break;
                        }
                    }
                });
            }
        });

        let opts = SudokuDialOptions {
            key: yaml_key,
            aead_method: "chacha20-poly1305",
            table_type: Some("prefer_ascii"),
            custom_table: None,
            padding_min: 2,
            padding_max: 7,
            enable_pure_downlink: true,
            disable_http_mask: false,
            mask_host: "example.com",
            send_table_hint: false,
            http_mask_mode: SudokuHttpMaskMode::Legacy,
            mask_path_root: None,
            proto_version: SudokuProtoVersion::KipV3ToV5,
        };
        let target = ProxyTargetAddr::Domain("target.example".to_string(), 80);
        let mut s = dial_sudoku_smart_tcp(srv_sa, &opts, &target, move || async move {
            let tcp = tokio::net::TcpStream::connect(srv_sa).await?;
            Ok(Box::new(tcp) as BoxedByteStream)
        })
        .await
        .expect("smart dialer must auto-recover from HTTP 200 fallback onto v0.2 AEADConn");

        s.write_all(b"PING_V02").await.unwrap();
        s.flush().await.unwrap();
        let mut got = [0u8; 8];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"PONG_V02");
        srv_task.abort();
    }

    #[tokio::test]
    async fn test_sudoku_zero_rtt_auto_adapts_server_packed_or_entropy_downlink() {
        let yaml_key = "01000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000";
        let (psk, _) = normalize_sudoku_client_key(yaml_key);

        for (srv_down_ascii, srv_pure) in [(true, false), (false, false), (false, true)] {
            let (c_io, mut s_io) = tokio::io::duplex(65536);
            let psk_srv = psk.clone();
            let srv_task = tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let hdr_end = loop {
                    let n = s_io.read(&mut buf).await.unwrap();
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let up_tbl = SudokuTable::build(&psk_srv, true);
                let mut up_dec = DownlinkDecoderState::new(true);
                let mut dec = Vec::new();
                up_dec.feed_wire_bytes(&up_tbl, &raw[hdr_end..], &mut dec).unwrap();
                while dec.len() < 2 || dec.len() < 2 + (u16::from_be_bytes([dec[0], dec[1]]) as usize) {
                    let n = s_io.read(&mut buf).await.unwrap();
                    up_dec.feed_wire_bytes(&up_tbl, &buf[..n], &mut dec).unwrap();
                }
                let rlen = u16::from_be_bytes([dec[0], dec[1]]) as usize;
                let (c2s_psk, s2c_psk) = derive_psk_directional_bases(&psk_srv);
                let (_, _, ch_msg) = open_sudoku_record(&c2s_psk, "chacha20-poly1305", &dec[2..2 + rlen]).unwrap();
                assert_eq!(&ch_msg[0..4], &[b'k', b'i', b'p', KIP_CLIENT_HELLO]);
                let mut c_nonce = [0u8; 16];
                c_nonce.copy_from_slice(&ch_msg[22..38]);
                let mut c_pub = [0u8; 32];
                c_pub.copy_from_slice(&ch_msg[38..70]);

                let s_sec = X25519Secret::from([0x42; 32]);
                let s_pub = X25519Public::from(&s_sec);
                let shared = s_sec.diffie_hellman(&X25519Public::from(c_pub));
                let (_sess_c2s, sess_s2c) = derive_session_directional_bases(&psk_srv, shared.as_bytes(), &c_nonce);

                let mut sh_payload = Vec::with_capacity(52);
                sh_payload.extend_from_slice(&c_nonce);
                sh_payload.extend_from_slice(s_pub.as_bytes());
                sh_payload.extend_from_slice(&KIP_FEAT_ALL.to_be_bytes());
                let sh_kip = build_kip_message(KIP_SERVER_HELLO, &sh_payload);
                let sh_rec = seal_sudoku_record(&s2c_psk, "chacha20-poly1305", 1, 1, &sh_kip).unwrap();
                let app_rec = seal_sudoku_record(&sess_s2c, "chacha20-poly1305", 1, 1, b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();

                let down_tbl = SudokuTable::build(&psk_srv, srv_down_ascii);
                let mut wire_out = Vec::new();
                if srv_pure {
                    let mut enc = ClassicSudokuEncoder::new(down_tbl, 2, 7);
                    enc.encode_write(&sh_rec, &mut wire_out);
                    enc.encode_write(&app_rec, &mut wire_out);
                } else {
                    let mut enc = PackedSudokuEncoder::new(down_tbl, 2, 7);
                    enc.encode_write(&sh_rec, &mut wire_out);
                    enc.encode_write(&app_rec, &mut wire_out);
                }
                s_io.write_all(&wire_out).await.unwrap();
                s_io.flush().await.unwrap();
                let mut drain_buf = [0u8; 512];
                let _ = s_io.read(&mut drain_buf).await;
            });

            let opts = SudokuDialOptions {
                key: yaml_key,
                aead_method: "chacha20-poly1305",
                table_type: Some("prefer_ascii"),
                custom_table: None,
                padding_min: 2,
                padding_max: 7,
                enable_pure_downlink: true,
                disable_http_mask: false,
                mask_host: "192.0.2.20:20012",
                send_table_hint: false,
                http_mask_mode: SudokuHttpMaskMode::Legacy,
                mask_path_root: None,
                proto_version: SudokuProtoVersion::KipV3ToV5,
            };
            let target = ProxyTargetAddr::Domain("www.youtube.com".to_string(), 443);
            let mut cli = establish_sudoku_stream_ext(Box::new(c_io), &opts, &target)
                .await
                .expect("0-RTT auto-adaptation must succeed without INVALID_SUDOKU_MAP_MISS");
            let mut got = [0u8; 27];
            cli.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"HTTP/1.1 204 No Content\r\n\r\n");
            srv_task.await.unwrap();
        }
    }

    #[test]
    fn test_sudoku_auto_candidate_prefers_legacy_and_strike_debounce() {
        let opts = SudokuDialOptions {
            key: "hajimi-sudoku-test",
            aead_method: "chacha20-poly1305",
            table_type: Some("prefer_ascii"),
            custom_table: None,
            padding_min: 2,
            padding_max: 7,
            enable_pure_downlink: true,
            disable_http_mask: false,
            mask_host: "example.com",
            send_table_hint: false,
            http_mask_mode: SudokuHttpMaskMode::Auto,
            mask_path_root: None,
            proto_version: SudokuProtoVersion::KipV3ToV5,
        };
        let cands = build_sudoku_candidate_modes(&opts);
        assert_eq!(cands[0].mask_mode, SudokuHttpMaskMode::Legacy);

        let sa: std::net::SocketAddr = "198.51.100.20:20012".parse().unwrap();
        set_learned_sudoku_mode(sa, opts.key, cands[0]);
        assert_eq!(get_learned_sudoku_mode(sa, opts.key), Some(cands[0]));

        // Two transient failures must NOT evict learned mode; third consecutive strike evicts cleanly!
        record_learned_sudoku_failure(sa, opts.key);
        assert_eq!(get_learned_sudoku_mode(sa, opts.key), Some(cands[0]));
        record_learned_sudoku_failure(sa, opts.key);
        assert_eq!(get_learned_sudoku_mode(sa, opts.key), Some(cands[0]));
        record_learned_sudoku_failure(sa, opts.key);
        assert_eq!(get_learned_sudoku_mode(sa, opts.key), None);
    }
}
