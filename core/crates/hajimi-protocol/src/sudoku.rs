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

use crate::carriers::BoxedByteStream;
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

#[derive(Default)]
pub struct DownlinkDecoderState {
    pure_mode: bool,
    hint_buf: [u8; 4],
    hint_cnt: usize,
    bit_acc: u64,
    bit_cnt: u8,
}

impl DownlinkDecoderState {
    pub fn new(pure_mode: bool) -> Self {
        Self {
            pure_mode,
            hint_buf: [0u8; 4],
            hint_cnt: 0,
            bit_acc: 0,
            bit_cnt: 0,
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
                if self.bit_cnt == 0 && i + 3 < chunk.len() {
                    let g1 = decode_grp[chunk[i] as usize];
                    let g2 = decode_grp[chunk[i + 1] as usize];
                    let g3 = decode_grp[chunk[i + 2] as usize];
                    let g4 = decode_grp[chunk[i + 3] as usize];
                    if (g1 | g2 | g3 | g4) < 64 {
                        out.push((g1 << 2) | (g2 >> 4));
                        out.push((g2 << 4) | (g3 >> 2));
                        out.push((g3 << 6) | g4);
                        i += 4;
                        continue;
                    }
                }
                let b = chunk[i];
                i += 1;
                let grp = decode_grp[b as usize];
                if grp >= 64 {
                    if b == pad_marker {
                        self.bit_acc = 0;
                        self.bit_cnt = 0;
                    }
                    continue;
                }
                self.bit_acc = (self.bit_acc << 6) | (grp as u64);
                self.bit_cnt += 6;
                if self.bit_cnt >= 8 {
                    self.bit_cnt -= 8;
                    out.push((self.bit_acc >> self.bit_cnt) as u8);
                    if self.bit_cnt == 0 {
                        self.bit_acc = 0;
                    } else {
                        self.bit_acc &= (1u64 << self.bit_cnt) - 1;
                    }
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

pub fn seal_sudoku_record(
    base_key: &[u8; 32],
    aead: &str,
    epoch: u32,
    seq: u64,
    plain: &[u8],
) -> io::Result<Vec<u8>> {
    let method = normalize_aead_method(aead);
    if method == "none" {
        return Ok(plain.to_vec());
    }
    let key = derive_epoch_key(base_key, epoch, method);
    let mut hdr = [0u8; RECORD_HEADER_SIZE];
    hdr[0..4].copy_from_slice(&epoch.to_be_bytes());
    hdr[4..12].copy_from_slice(&seq.to_be_bytes());

    let mut body = plain.to_vec();
    match method {
        "aes-128-gcm" => {
            let c = Aes128Gcm::new_from_slice(&key[..16]).unwrap();
            c.encrypt_in_place(AesNonce::from_slice(&hdr), &hdr, &mut body)
                .map_err(|_| io::Error::new(io::ErrorKind::Other, "Sudoku AES-128-GCM seal failed"))?;
        }
        "chacha20-poly1305" => {
            let c = ChaCha20Poly1305::new_from_slice(&key).unwrap();
            c.encrypt_in_place(ChaNonce::from_slice(&hdr), &hdr, &mut body)
                .map_err(|_| io::Error::new(io::ErrorKind::Other, "Sudoku ChaCha20-Poly1305 seal failed"))?;
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported Sudoku cipher: {other}"),
            ));
        }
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

fn build_legacy_http_mask_prelude(host_raw: &str) -> Vec<u8> {
    let clean = host_raw.trim();
    let host = if clean.is_empty() {
        "www.microsoft.com".to_string()
    } else if clean.contains(':') && !clean.starts_with('[') {
        format!("[{clean}]")
    } else {
        clean.to_string()
    };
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
    };
    establish_sudoku_stream_ext(inner, &opts, target).await
}

async fn establish_sudoku_base_tunnel(
    mut inner: BoxedByteStream,
    opts: &SudokuDialOptions<'_>,
) -> io::Result<SudokuStream> {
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
    let mut rx_dec = DownlinkDecoderState::new(pure_downlink);

    let (tx_psk_base, rx_psk_base) = derive_psk_directional_bases(&psk);

    let mut priv_bytes = [0u8; 32];
    rand::thread_rng().fill(&mut priv_bytes);
    let c_secret = X25519Secret::from(priv_bytes);
    let c_pub = X25519Public::from(&c_secret);
    let mut c_nonce16 = [0u8; 16];
    rand::thread_rng().fill(&mut c_nonce16);

    let table_hint = sudoku_table_hint_fingerprint(
        &psk,
        canonical_mode,
        up_ascii,
        down_ascii,
        opts.custom_table,
    );

    let mut ch_payload = Vec::with_capacity(72);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    ch_payload.extend_from_slice(&ts.to_be_bytes());
    ch_payload.extend_from_slice(&user_hash);
    ch_payload.extend_from_slice(&c_nonce16);
    ch_payload.extend_from_slice(c_pub.as_bytes());
    ch_payload.extend_from_slice(&KIP_FEAT_ALL.to_be_bytes());
    if up_ascii {
        ch_payload.extend_from_slice(&table_hint.to_be_bytes());
    }

    let kip_hello = build_kip_message(KIP_CLIENT_HELLO, &ch_payload);
    let hs_epoch = random_nonzero_u32();
    let hs_seq = random_nonzero_u64();
    let rec_hello = seal_sudoku_record(&tx_psk_base, method, hs_epoch, hs_seq, &kip_hello)?;

    let mut wire_init = if !opts.disable_http_mask {
        build_legacy_http_mask_prelude(opts.mask_host)
    } else {
        Vec::new()
    };
    tx_enc.encode_write(&rec_hello, &mut wire_init);
    inner.write_all(&wire_init).await?;
    inner.flush().await?;

    let mut decoded_bytes = Vec::with_capacity(256);
    let mut wire_tmp = [0u8; 1024];
    let sh_plain = loop {
        if method == "none" {
            if decoded_bytes.len() >= 6 {
                let klen = u16::from_be_bytes([decoded_bytes[4], decoded_bytes[5]]) as usize;
                if decoded_bytes.len() >= 6 + klen {
                    let msg: Vec<u8> = decoded_bytes.drain(..6 + klen).collect();
                    break msg;
                }
            }
        } else if decoded_bytes.len() >= 2 {
            let rlen = u16::from_be_bytes([decoded_bytes[0], decoded_bytes[1]]) as usize;
            if rlen < RECORD_HEADER_SIZE + 16 || rlen > MAX_FRAME_BODY_SIZE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid Sudoku handshake record length {rlen}"),
                ));
            }
            if decoded_bytes.len() >= 2 + rlen {
                let body: Vec<u8> = decoded_bytes.drain(..2 + rlen).skip(2).collect();
                let (_, _, plain) = open_sudoku_record(&rx_psk_base, method, &body)?;
                break plain;
            }
        }
        let n = inner.read(&mut wire_tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Sudoku server closed connection during KIP handshake",
            ));
        }
        rx_dec.feed_wire_bytes(&rx_table, &wire_tmp[..n], &mut decoded_bytes)?;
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

    Ok(SudokuStream {
        inner,
        tx_enc,
        rx_table,
        aead_method: method.to_string(),
        tx_base: sess_c2s,
        rx_base: sess_s2c,
        tx_epoch: sess_epoch,
        tx_seq: sess_seq,
        tx_bytes: 0,
        tx_epoch_updates: 0,
        rx_epoch: 0,
        rx_seq: 0,
        rx_initialized: false,
        rx_dec,
        rx_decoded: decoded_bytes,
        rx_plain: Vec::new(),
        rx_pos: 0,
        tx_buf: Vec::new(),
        tx_pos: 0,
    })
}

pub async fn establish_sudoku_stream_ext(
    inner: BoxedByteStream,
    opts: &SudokuDialOptions<'_>,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let mut stream = establish_sudoku_base_tunnel(inner, opts).await?;
    let mut addr = Vec::with_capacity(64);
    target.encode_socks_addr(&mut addr);
    let open_tcp = build_kip_message(KIP_OPEN_TCP, &addr);
    stream.write_all(&open_tcp).await?;
    stream.flush().await?;
    Ok(Box::new(stream))
}

/// Establishes a native Sudoku `KIPTypeStartUoT (0x12)` UDP-over-TCP session (`internal/tunnel/uot.go`).
pub async fn establish_sudoku_uot_session(
    inner: BoxedByteStream,
    opts: &SudokuDialOptions<'_>,
) -> io::Result<SudokuUotUdpSession> {
    let mut stream = establish_sudoku_base_tunnel(inner, opts).await?;
    let start_uot = build_kip_message(KIP_START_UOT, &[]);
    stream.write_all(&start_uot).await?;
    stream.flush().await?;
    let boxed: BoxedByteStream = Box::new(stream);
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
                g.1.extend_from_slice(&tmp[..n]);
            }
        })
    }
}

pub struct SudokuStream {
    inner: BoxedByteStream,
    tx_enc: ClassicSudokuEncoder,
    rx_table: Arc<SudokuTable>,
    aead_method: String,
    tx_base: [u8; 32],
    rx_base: [u8; 32],
    tx_epoch: u32,
    tx_seq: u64,
    tx_bytes: u64,
    tx_epoch_updates: u32,
    rx_epoch: u32,
    rx_seq: u64,
    rx_initialized: bool,
    rx_dec: DownlinkDecoderState,
    rx_decoded: Vec<u8>,
    rx_plain: Vec<u8>,
    rx_pos: usize,
    tx_buf: Vec<u8>,
    tx_pos: usize,
}

impl SudokuStream {
    fn maybe_bump_send_epoch(&mut self, added_plain: usize) {
        if self.aead_method == "none" {
            return;
        }
        self.tx_bytes += added_plain as u64;
        let threshold = KEY_UPDATE_AFTER_BYTES * ((self.tx_epoch_updates as u64) + 1);
        if self.tx_bytes >= threshold {
            self.tx_epoch = self.tx_epoch.wrapping_add(1);
            self.tx_epoch_updates = self.tx_epoch_updates.saturating_add(1);
            self.tx_seq = random_nonzero_u64();
        }
    }

    fn decrypt_next_record(&mut self, rec_body: &[u8]) -> io::Result<Vec<u8>> {
        let (epoch, seq, plain) = open_sudoku_record(&self.rx_base, &self.aead_method, rec_body)?;
        if self.aead_method != "none" {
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
            self.rx_epoch = epoch;
            self.rx_seq = seq.wrapping_add(1);
            self.rx_initialized = true;
        }
        Ok(plain)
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
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Sudoku frame too short",
                    )));
                }
                if self.rx_decoded.len() >= 2 + rlen {
                    let body: Vec<u8> = self.rx_decoded.drain(..2 + rlen).skip(2).collect();
                    let plain = self.decrypt_next_record(&body)?;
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
        let rec = seal_sudoku_record(&self.tx_base, &self.aead_method, self.tx_epoch, seq, &src[..take])?;
        self.maybe_bump_send_epoch(take);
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
    fn test_sudoku_split_private_key_recovery() {
        let yaml_key = "e71dc96228fd0db8edbcf5a34a3627566edc567ded4a2a5a10ca93e5260a580335e04bd31a8cd881f864960f3c8f147d430e3468531d0191530ac60c6f2feb08";
        let (psk, user_hash) = normalize_sudoku_client_key(yaml_key);
        assert_eq!(psk.len(), 64);
        assert_ne!(psk, yaml_key);
        let raw_bytes = hex::decode(yaml_key).unwrap();
        assert_eq!(&user_hash[..], &Sha256::digest(&raw_bytes)[..8]);
    }
}
