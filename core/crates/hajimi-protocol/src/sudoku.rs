//! Pure-Rust Sudoku v0.5.2 Outbound Protocol (`SudokuCodec` + `PackedConn` + `KIP`).
//! Implements:
//! - Cached 288 4x4 Sudoku grid enumerator & O(1) 4-hint unique puzzle table (`SudokuTable`)
//! - Directional `table-type` (`prefer_ascii`, `prefer_entropy`, `up_ascii_down_entropy`, `up_entropy_down_ascii`)
//! - Custom 8-bit `x/p/v` entropy layout (`custom-table`, e.g. `xvxvppvv` / `xpxvvpvv`)
//! - Configurable `padding-min`..`padding-max` probability & `enable-pure-downlink=false` 6-bit packed downlink
//! - AEAD `RecordConn` (`epoch(4B) | seq(8B)` AAD + `ChaCha20-Poly1305` / `AES-128-GCM`)

use crate::carriers::BoxedByteStream;
use crate::connector::ProxyTargetAddr;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use parking_lot::Mutex as SyncMutex;
use rand::Rng;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

pub const KIP_CLIENT_HELLO: u8 = 0x01;
pub const KIP_SERVER_HELLO: u8 = 0x02;
pub const KIP_OPEN_TCP: u8 = 0x10;

type Grid16 = [u8; 16];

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

#[derive(Clone, Copy, Default)]
struct Bitset288 {
    w: [u64; 5],
}

impl Bitset288 {
    fn set(&mut self, b: usize) {
        self.w[b >> 6] |= 1u64 << (b & 63);
    }

    fn intersect4_unique(a: &Self, b: &Self, c: &Self, d: &Self) -> Option<usize> {
        let mut found: Option<usize> = None;
        for wi in 0..5 {
            let mut m = a.w[wi] & b.w[wi] & c.w[wi] & d.w[wi];
            while m != 0 {
                let tz = m.trailing_zeros() as usize;
                let idx = (wi << 6) | tz;
                if idx < 288 {
                    if found.is_some() {
                        return None;
                    }
                    found = Some(idx);
                }
                m &= m - 1;
            }
        }
        found
    }
}

/// Parses an 8-character custom entropy bit layout (`2 x`, `2 p`, `4 v`, MSB bit 7 -> LSB bit 0).
/// Returns `(x_bit_shifts[2], p_bit_shifts[2], v_bit_shifts[4])`.
fn parse_custom_xvp_layout(pattern: Option<&str>) -> ([u8; 2], [u8; 2], [u8; 4]) {
    let default_layout = ([7u8, 4u8], [6u8, 5u8], [3u8, 2u8, 1u8, 0u8]);
    let Some(raw) = pattern.map(str::trim).filter(|s| s.len() == 8) else {
        return default_layout;
    };
    let mut xs = Vec::with_capacity(2);
    let mut ps = Vec::with_capacity(2);
    let mut vs = Vec::with_capacity(4);
    for (idx, ch) in raw.chars().enumerate() {
        let shift = (7 - idx) as u8;
        match ch.to_ascii_lowercase() {
            'x' => xs.push(shift),
            'p' => ps.push(shift),
            'v' => vs.push(shift),
            _ => return default_layout,
        }
    }
    if xs.len() == 2 && ps.len() == 2 && vs.len() == 4 {
        ([xs[0], xs[1]], [ps[0], ps[1]], [vs[0], vs[1], vs[2], vs[3]])
    } else {
        default_layout
    }
}

#[inline]
fn encode_entropy_group_with_layout(g: u8, p_shifts: &[u8; 2], v_shifts: &[u8; 4]) -> u8 {
    let val = (g >> 4) & 0x03;
    let pos = g & 0x0f;
    let mut out = 0u8;
    if (val & 0x02) != 0 {
        out |= 1u8 << p_shifts[0];
    }
    if (val & 0x01) != 0 {
        out |= 1u8 << p_shifts[1];
    }
    for i in 0..4 {
        if ((pos >> (3 - i)) & 0x01) != 0 {
            out |= 1u8 << v_shifts[i];
        }
    }
    out
}

pub struct SudokuTable {
    pub group_to_byte: [u8; 64],
    pub byte_to_group: [u8; 256],
    pub padding_pool: Vec<u8>,
    pub encode_clues: Vec<Vec<[u8; 4]>>,
    hint_sets: [Bitset288; 64],
    grid_to_byte: [u16; 288],
}

static SUDOKU_TABLE_CACHE: OnceLock<SyncMutex<HashMap<(String, bool, String), Arc<SudokuTable>>>> = OnceLock::new();

impl SudokuTable {
    pub fn build(key: &str, prefer_ascii: bool) -> Arc<Self> {
        Self::build_with_custom(key, prefer_ascii, None)
    }

    pub fn build_with_custom(key: &str, prefer_ascii: bool, custom_table: Option<&str>) -> Arc<Self> {
        let norm_custom = if prefer_ascii {
            String::new()
        } else {
            custom_table.unwrap_or("").trim().to_ascii_lowercase()
        };
        let cache = SUDOKU_TABLE_CACHE.get_or_init(|| SyncMutex::new(HashMap::new()));
        let cache_key = (key.to_string(), prefer_ascii, norm_custom.clone());
        if let Some(existing) = cache.lock().get(&cache_key) {
            return existing.clone();
        }

        let (x_shifts, p_shifts, v_shifts) = parse_custom_xvp_layout(if norm_custom.is_empty() {
            None
        } else {
            Some(norm_custom.as_str())
        });

        let mut group_to_byte = [0u8; 64];
        let mut byte_to_group = [0xffu8; 256];
        for g in 0u8..64 {
            let val = (g >> 4) & 0x03;
            let pos = g & 0x0f;
            let b = if prefer_ascii {
                let raw = 0x40 | (val << 4) | pos;
                if raw == 0x7f { b'\n' } else { raw }
            } else {
                encode_entropy_group_with_layout(g, &p_shifts, &v_shifts)
            };
            group_to_byte[g as usize] = b;
            byte_to_group[b as usize] = g;
        }
        let mut padding_pool = Vec::new();
        if prefer_ascii {
            for i in 0u8..32 {
                padding_pool.push(0x20 + i);
            }
        } else {
            for g in 0u8..8 {
                let base = encode_entropy_group_with_layout(g, &p_shifts, &v_shifts);
                padding_pool.push(base | (1u8 << x_shifts[0]));
                padding_pool.push(base | (1u8 << x_shifts[1]));
            }
        }

        // Deterministic permutation of the 288 grids keyed by SHA256(key)
        let seed_hash = Sha256::digest(key.as_bytes());
        let mut state = u64::from_le_bytes(seed_hash[..8].try_into().unwrap()) | 1;
        let mut perm: Vec<usize> = (0..288).collect();
        for i in (1..288).rev() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let j = (state as usize) % (i + 1);
            perm.swap(i, j);
        }

        let grids = all_288_sudoku_grids();
        let mut hint_sets = [Bitset288::default(); 64];
        for (g_idx, grid) in grids.iter().enumerate() {
            for pos in 0..16 {
                let val = grid[pos] - 1;
                let grp = ((val << 4) | (pos as u8)) as usize;
                hint_sets[grp].set(g_idx);
            }
        }

        let mut grid_to_byte = [0xffffu16; 288];
        let mut encode_clues = vec![Vec::new(); 256];
        for byte_val in 0usize..256 {
            let g_idx = perm[byte_val];
            grid_to_byte[g_idx] = byte_val as u16;
            let g = &grids[g_idx];
            'outer: for p0 in 0..13 {
                let grp0 = (((g[p0] - 1) << 4) | (p0 as u8)) as usize;
                for p1 in (p0 + 1)..14 {
                    let grp1 = (((g[p1] - 1) << 4) | (p1 as u8)) as usize;
                    for p2 in (p1 + 1)..15 {
                        let grp2 = (((g[p2] - 1) << 4) | (p2 as u8)) as usize;
                        for p3 in (p2 + 1)..16 {
                            let grp3 = (((g[p3] - 1) << 4) | (p3 as u8)) as usize;
                            if Bitset288::intersect4_unique(
                                &hint_sets[grp0],
                                &hint_sets[grp1],
                                &hint_sets[grp2],
                                &hint_sets[grp3],
                            ) == Some(g_idx)
                            {
                                encode_clues[byte_val].push([
                                    group_to_byte[grp0],
                                    group_to_byte[grp1],
                                    group_to_byte[grp2],
                                    group_to_byte[grp3],
                                ]);
                                if encode_clues[byte_val].len() >= 8 {
                                    break 'outer;
                                }
                            }
                        }
                    }
                }
            }
        }

        let built = Arc::new(Self {
            group_to_byte,
            byte_to_group,
            padding_pool,
            encode_clues,
            hint_sets,
            grid_to_byte,
        });
        let mut guard = cache.lock();
        if guard.len() >= 64 {
            guard.clear();
        }
        guard.insert(cache_key, built.clone());
        built
    }

    pub fn encode_bytes_range(&self, input: &[u8], pad_min_pct: u8, pad_max_pct: u8) -> Vec<u8> {
        let lo = pad_min_pct.min(100);
        let hi = pad_max_pct.min(100).max(lo);
        let mut out = Vec::with_capacity(input.len() * 5);
        let mut rng = rand::thread_rng();
        for &b in input {
            let rate = if hi > lo { rng.gen_range(lo..=hi) } else { lo };
            let clues_list = &self.encode_clues[b as usize];
            let mut clues = clues_list[(rng.gen::<usize>()) % clues_list.len()];
            for i in (1..4).rev() {
                clues.swap(i, rng.gen::<usize>() % (i + 1));
            }
            for &c in &clues {
                if rate > 0 && !self.padding_pool.is_empty() && (rng.gen::<u8>() % 100) < rate {
                    out.push(self.padding_pool[(rng.gen::<usize>()) % self.padding_pool.len()]);
                }
                out.push(c);
            }
        }
        out
    }

    pub fn encode_bytes(&self, input: &[u8], pad_rate_pct: u8) -> Vec<u8> {
        self.encode_bytes_range(input, pad_rate_pct, pad_rate_pct)
    }

    /// Encodes bytes using 6-bit `PackedConn` downlink framing (`group_to_byte[6-bit]`, 4 wire bytes per 3 payload bytes).
    pub fn encode_packed_bytes(&self, input: &[u8], pad_min_pct: u8, pad_max_pct: u8) -> Vec<u8> {
        let lo = pad_min_pct.min(100);
        let hi = pad_max_pct.min(100).max(lo);
        let mut out = Vec::with_capacity((input.len() * 4) / 3 + 8);
        let mut rng = rand::thread_rng();
        let mut acc: u32 = 0;
        let mut bits: u8 = 0;
        for &b in input {
            acc = (acc << 8) | (b as u32);
            bits += 8;
            while bits >= 6 {
                bits -= 6;
                let grp = ((acc >> bits) & 0x3f) as usize;
                let rate = if hi > lo { rng.gen_range(lo..=hi) } else { lo };
                if rate > 0 && !self.padding_pool.is_empty() && (rng.gen::<u8>() % 100) < rate {
                    out.push(self.padding_pool[(rng.gen::<usize>()) % self.padding_pool.len()]);
                }
                out.push(self.group_to_byte[grp]);
            }
        }
        if bits > 0 {
            let grp = ((acc << (6 - bits)) & 0x3f) as usize;
            out.push(self.group_to_byte[grp]);
        }
        out
    }

    pub fn solve_4_hints(&self, wire_hints: &[u8; 4]) -> Option<u8> {
        let g0 = self.byte_to_group[wire_hints[0] as usize];
        let g1 = self.byte_to_group[wire_hints[1] as usize];
        let g2 = self.byte_to_group[wire_hints[2] as usize];
        let g3 = self.byte_to_group[wire_hints[3] as usize];
        if g0 >= 64 || g1 >= 64 || g2 >= 64 || g3 >= 64 {
            return None;
        }
        let g_idx = Bitset288::intersect4_unique(
            &self.hint_sets[g0 as usize],
            &self.hint_sets[g1 as usize],
            &self.hint_sets[g2 as usize],
            &self.hint_sets[g3 as usize],
        )?;
        let bv = self.grid_to_byte[g_idx];
        if bv <= 255 {
            Some(bv as u8)
        } else {
            None
        }
    }
}

/// Parses directional `table-type` into `(uplink_is_ascii, downlink_is_ascii)`.
pub fn resolve_sudoku_directional_modes(table_type: Option<&str>) -> (bool, bool) {
    match table_type.unwrap_or("prefer_ascii").trim().to_ascii_lowercase().as_str() {
        "prefer_entropy" | "entropy" => (false, false),
        "up_ascii_down_entropy" => (true, false),
        "up_entropy_down_ascii" => (false, true),
        _ => (true, true),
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
}

pub fn build_kip_message(msg_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + payload.len());
    out.extend_from_slice(b"kip");
    out.push(msg_type);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn hkdf_expand_prk(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(prk).unwrap();
    mac.update(info);
    mac.update(&[1u8]);
    mac.finalize().into_bytes().into()
}

fn derive_epoch_key(base_key: &[u8; 32], epoch: u32) -> [u8; 32] {
    let mut info = Vec::with_capacity(17);
    info.extend_from_slice(b"sudoku-rec-key:");
    info.extend_from_slice(&epoch.to_be_bytes());
    hkdf_expand_prk(base_key, &info)
}

pub fn seal_sudoku_record(base_key: &[u8; 32], aead: &str, epoch: u32, seq: u64, plain: &[u8]) -> io::Result<Vec<u8>> {
    if aead == "none" {
        let mut out = Vec::with_capacity(2 + plain.len());
        out.extend_from_slice(&(plain.len() as u16).to_be_bytes());
        out.extend_from_slice(plain);
        return Ok(out);
    }
    let key = derive_epoch_key(base_key, epoch);
    let mut hdr = [0u8; 12];
    hdr[0..4].copy_from_slice(&epoch.to_be_bytes());
    hdr[4..12].copy_from_slice(&seq.to_be_bytes());

    let mut body = plain.to_vec();
    if aead == "aes-128-gcm" {
        let c = Aes128Gcm::new_from_slice(&key[..16]).unwrap();
        c.encrypt_in_place(AesNonce::from_slice(&hdr), &hdr, &mut body)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "Sudoku AES-GCM seal failed"))?;
    } else {
        let c = ChaCha20Poly1305::new_from_slice(&key).unwrap();
        c.encrypt_in_place(ChaNonce::from_slice(&hdr), &hdr, &mut body)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "Sudoku ChaCha seal failed"))?;
    }

    let rec_len = (12 + body.len()) as u16;
    let mut frame = Vec::with_capacity(2 + (rec_len as usize));
    frame.extend_from_slice(&rec_len.to_be_bytes());
    frame.extend_from_slice(&hdr);
    frame.extend_from_slice(&body);
    Ok(frame)
}

pub fn open_sudoku_record(base_key: &[u8; 32], aead: &str, rec_body: &[u8]) -> io::Result<Vec<u8>> {
    if aead == "none" {
        return Ok(rec_body.to_vec());
    }
    if rec_body.len() < 28 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Sudoku record truncated"));
    }
    let epoch = u32::from_be_bytes(rec_body[0..4].try_into().unwrap());
    let hdr = &rec_body[0..12];
    let mut ct = rec_body[12..].to_vec();
    let key = derive_epoch_key(base_key, epoch);

    if aead == "aes-128-gcm" {
        let c = Aes128Gcm::new_from_slice(&key[..16]).unwrap();
        c.decrypt_in_place(AesNonce::from_slice(hdr), hdr, &mut ct)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Sudoku AES-GCM open failed"))?;
    } else {
        let c = ChaCha20Poly1305::new_from_slice(&key).unwrap();
        c.decrypt_in_place(ChaNonce::from_slice(hdr), hdr, &mut ct)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Sudoku ChaCha open failed"))?;
    }
    Ok(ct)
}

#[derive(Default)]
struct DownlinkDecoderState {
    pure_mode: bool,
    hint_buf: [u8; 4],
    hint_cnt: usize,
    bit_acc: u32,
    bit_cnt: u8,
}

impl DownlinkDecoderState {
    fn new(pure_mode: bool) -> Self {
        Self {
            pure_mode,
            hint_buf: [0u8; 4],
            hint_cnt: 0,
            bit_acc: 0,
            bit_cnt: 0,
        }
    }

    fn feed_wire_byte(&mut self, table: &SudokuTable, b: u8, out: &mut Vec<u8>) -> io::Result<()> {
        let grp = table.byte_to_group[b as usize];
        if grp >= 64 {
            // Padding byte outside the 64 valid group codepoints
            return Ok(());
        }
        if self.pure_mode {
            self.hint_buf[self.hint_cnt] = b;
            self.hint_cnt += 1;
            if self.hint_cnt == 4 {
                let solved = table
                    .solve_4_hints(&self.hint_buf)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Sudoku hint solve failed"))?;
                out.push(solved);
                self.hint_cnt = 0;
            }
        } else {
            self.bit_acc = (self.bit_acc << 6) | ((grp & 0x3f) as u32);
            self.bit_cnt += 6;
            while self.bit_cnt >= 8 {
                self.bit_cnt -= 8;
                out.push(((self.bit_acc >> self.bit_cnt) & 0xff) as u8);
            }
        }
        Ok(())
    }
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

pub async fn establish_sudoku_stream_ext(
    mut inner: BoxedByteStream,
    opts: &SudokuDialOptions<'_>,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    let (up_ascii, down_ascii) = resolve_sudoku_directional_modes(opts.table_type);
    let tx_table = SudokuTable::build_with_custom(opts.key, up_ascii, opts.custom_table);
    let rx_table = if up_ascii == down_ascii {
        tx_table.clone()
    } else {
        SudokuTable::build_with_custom(opts.key, down_ascii, opts.custom_table)
    };
    let pure_downlink = opts.enable_pure_downlink || opts.aead_method == "none";

    let key_sum: [u8; 32] = Sha256::digest(opts.key.as_bytes()).into();
    let tx_psk_base = hkdf_expand_prk(&key_sum, b"sudoku-psk-c2s");
    let rx_psk_base = hkdf_expand_prk(&key_sum, b"sudoku-psk-s2c");

    let mut priv_bytes = [0u8; 32];
    rand::thread_rng().fill(&mut priv_bytes);
    let c_secret = X25519Secret::from(priv_bytes);
    let c_pub = X25519Public::from(&c_secret);
    let mut c_nonce16 = [0u8; 16];
    rand::thread_rng().fill(&mut c_nonce16);

    let mut ch_payload = Vec::with_capacity(68);
    let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    ch_payload.extend_from_slice(&ts.to_be_bytes());
    ch_payload.extend_from_slice(&key_sum[..8]);
    ch_payload.extend_from_slice(&c_nonce16);
    ch_payload.extend_from_slice(c_pub.as_bytes());
    let caps: u32 = if pure_downlink { 0x0000_0003 } else { 0x0000_0007 };
    ch_payload.extend_from_slice(&caps.to_be_bytes());

    let kip_hello = build_kip_message(KIP_CLIENT_HELLO, &ch_payload);
    let epoch: u32 = rand::thread_rng().gen::<u32>().max(1);
    let rec_hello = seal_sudoku_record(&tx_psk_base, opts.aead_method, epoch, 1, &kip_hello)?;
    let obfs_hello = tx_table.encode_bytes_range(&rec_hello, opts.padding_min, opts.padding_max);

    let mut preface = Vec::new();
    if !opts.disable_http_mask {
        let h = if opts.mask_host.is_empty() { "example.com" } else { opts.mask_host };
        preface.extend_from_slice(
            format!(
                "POST /stream HTTP/1.1\r\nHost: {h}\r\nUser-Agent: Mozilla/5.0\r\nContent-Type: application/octet-stream\r\nConnection: close\r\nX-Sudoku-Tunnel: legacy\r\n\r\n"
            )
            .as_bytes(),
        );
    }
    preface.extend_from_slice(&obfs_hello);
    inner.write_all(&preface).await?;
    inner.flush().await?;

    let mut rx_dec = DownlinkDecoderState::new(pure_downlink);
    let mut decoded_bytes = Vec::new();
    let mut raw_byte = [0u8; 1];
    let mut http_hdr_done = opts.disable_http_mask;
    let mut http_hdr = Vec::new();

    let sh_plain = loop {
        inner.read_exact(&mut raw_byte).await?;
        if !http_hdr_done {
            http_hdr.push(raw_byte[0]);
            if http_hdr.ends_with(b"\r\n\r\n") {
                http_hdr_done = true;
            }
            continue;
        }
        rx_dec.feed_wire_byte(&rx_table, raw_byte[0], &mut decoded_bytes)?;
        if decoded_bytes.len() >= 2 {
            let rlen = u16::from_be_bytes([decoded_bytes[0], decoded_bytes[1]]) as usize;
            if decoded_bytes.len() >= 2 + rlen {
                let body: Vec<u8> = decoded_bytes.drain(..2 + rlen).skip(2).collect();
                break open_sudoku_record(&rx_psk_base, opts.aead_method, &body)?;
            }
        }
    };

    if sh_plain.len() < 6 + 48 || &sh_plain[0..3] != b"kip" || sh_plain[3] != KIP_SERVER_HELLO {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid Sudoku KIP ServerHello"));
    }
    let mut srv_pub_bytes = [0u8; 32];
    srv_pub_bytes.copy_from_slice(&sh_plain[6 + 16..6 + 48]);
    let shared = c_secret.diffie_hellman(&X25519Public::from(srv_pub_bytes));

    let mut ikm = Vec::with_capacity(48);
    ikm.extend_from_slice(shared.as_bytes());
    ikm.extend_from_slice(&c_nonce16);
    let hk = Hkdf::<Sha256>::new(Some(&key_sum), &ikm);
    let mut sess_c2s = [0u8; 32];
    let mut sess_s2c = [0u8; 32];
    hk.expand(b"sudoku-session-c2s", &mut sess_c2s).unwrap();
    hk.expand(b"sudoku-session-s2c", &mut sess_s2c).unwrap();

    let mut addr = Vec::with_capacity(64);
    target.encode_socks_addr(&mut addr);
    let open_tcp = build_kip_message(KIP_OPEN_TCP, &addr);
    let sess_epoch: u32 = rand::thread_rng().gen::<u32>().max(1);
    let rec_cmd = seal_sudoku_record(&sess_c2s, opts.aead_method, sess_epoch, 1, &open_tcp)?;
    let obfs_cmd = tx_table.encode_bytes_range(&rec_cmd, opts.padding_min, opts.padding_max);
    inner.write_all(&obfs_cmd).await?;
    inner.flush().await?;

    Ok(Box::new(SudokuStream {
        inner,
        tx_table,
        rx_table,
        pad_min: opts.padding_min,
        pad_max: opts.padding_max,
        aead_method: opts.aead_method.to_string(),
        tx_base: sess_c2s,
        rx_base: sess_s2c,
        tx_epoch: sess_epoch,
        tx_seq: 2,
        rx_dec,
        rx_decoded: decoded_bytes,
        rx_plain: Vec::new(),
        rx_pos: 0,
        tx_buf: Vec::new(),
        tx_pos: 0,
    }))
}

pub struct SudokuStream {
    inner: BoxedByteStream,
    tx_table: Arc<SudokuTable>,
    rx_table: Arc<SudokuTable>,
    pad_min: u8,
    pad_max: u8,
    aead_method: String,
    tx_base: [u8; 32],
    rx_base: [u8; 32],
    tx_epoch: u32,
    tx_seq: u64,
    rx_dec: DownlinkDecoderState,
    rx_decoded: Vec<u8>,
    rx_plain: Vec<u8>,
    rx_pos: usize,
    tx_buf: Vec<u8>,
    tx_pos: usize,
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
            if self.rx_decoded.len() >= 2 {
                let rlen = u16::from_be_bytes([self.rx_decoded[0], self.rx_decoded[1]]) as usize;
                if self.rx_decoded.len() >= 2 + rlen {
                    let body: Vec<u8> = self.rx_decoded.drain(..2 + rlen).skip(2).collect();
                    let plain = open_sudoku_record(&self.rx_base, &self.aead_method, &body)?;
                    self.rx_plain.extend_from_slice(&plain);
                    continue;
                }
            }
            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    let tbl = self.rx_table.clone();
                    let s = &mut *self;
                    for &b in filled {
                        s.rx_dec.feed_wire_byte(&tbl, b, &mut s.rx_decoded)?;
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
        let take = src.len().min(8192);
        let seq = self.tx_seq;
        self.tx_seq += 1;
        let rec = seal_sudoku_record(&self.tx_base, &self.aead_method, self.tx_epoch, seq, &src[..take])?;
        self.tx_buf = self.tx_table.encode_bytes_range(&rec, self.pad_min, self.pad_max);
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
    fn test_sudoku_custom_table_and_packed_downlink_roundtrip() {
        assert_eq!(all_288_sudoku_grids().len(), 288);
        let tbl = SudokuTable::build_with_custom("hajimi-sudoku-key", false, Some("xvxvppvv"));
        let original: Vec<u8> = (0u8..=255).collect();

        // 1. Pure 4-hint Sudoku roundtrip with custom `xvxvppvv` bit layout
        let obfs = tbl.encode_bytes_range(&original, 5, 15);
        let mut dec_pure = DownlinkDecoderState::new(true);
        let mut out_pure = Vec::new();
        for &b in &obfs {
            dec_pure.feed_wire_byte(&tbl, b, &mut out_pure).unwrap();
        }
        assert_eq!(out_pure, original);

        // 2. 6-bit PackedConn (`enable-pure-downlink=false`) roundtrip
        let packed = tbl.encode_packed_bytes(&original, 4, 12);
        let mut dec_packed = DownlinkDecoderState::new(false);
        let mut out_packed = Vec::new();
        for &b in &packed {
            dec_packed.feed_wire_byte(&tbl, b, &mut out_packed).unwrap();
        }
        assert_eq!(&out_packed[..original.len()], &original[..]);
    }
}
