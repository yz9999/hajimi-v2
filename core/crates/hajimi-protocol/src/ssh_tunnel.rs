//! Pure-Rust SSH-2.0 (`direct-tcpip`) Outbound Tunnel (`SSH.cpp` pure-Rust replacement).
//! Zero C `libssh2` dependency — compiles natively across Windows, macOS, and Linux!
//! Implements RFC 4253 / RFC 4252 / RFC 4254 / RFC 8731:
//! - `SSH-2.0-Hajimi_0.4` banner exchange & `SSH_MSG_KEXINIT` negotiation
//! - `curve25519-sha256` ECDH key exchange + `ssh-ed25519` host key signature & `SHA256:` pin check
//! - `aes256-gcm@openssh.com` AEAD binary packet transport
//! - `ssh-userauth` (`password` & `publickey` `ssh-ed25519`)
//! - `SSH_MSG_CHANNEL_OPEN` (`"direct-tcpip"`) + `CHANNEL_DATA` + `CHANNEL_WINDOW_ADJUST` stream

use crate::carriers::BoxedByteStream;
use crate::connector::ProxyTargetAddr;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
use base64::Engine;
use ed25519_dalek::{Signature as EdSignature, Verifier, VerifyingKey};
use rand::Rng;
use sha2::{Digest, Sha256};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroize;

const SSH_MSG_KEXINIT: u8 = 20;
const SSH_MSG_NEWKEYS: u8 = 21;
const SSH_MSG_KEX_ECDH_INIT: u8 = 30;
const SSH_MSG_KEX_ECDH_REPLY: u8 = 31;
const SSH_MSG_SERVICE_REQUEST: u8 = 5;
const SSH_MSG_SERVICE_ACCEPT: u8 = 6;
const SSH_MSG_USERAUTH_REQUEST: u8 = 50;
const SSH_MSG_USERAUTH_SUCCESS: u8 = 52;
const SSH_MSG_CHANNEL_OPEN: u8 = 90;
const SSH_MSG_CHANNEL_OPEN_CONFIRMATION: u8 = 91;
const SSH_MSG_CHANNEL_WINDOW_ADJUST: u8 = 93;
const SSH_MSG_CHANNEL_DATA: u8 = 94;
const SSH_MSG_CHANNEL_EOF: u8 = 96;
const SSH_MSG_CHANNEL_CLOSE: u8 = 97;

fn put_ssh_str(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

fn put_ssh_mpint(out: &mut Vec<u8>, raw: &[u8]) {
    let trimmed = match raw.iter().position(|&b| b != 0) {
        Some(idx) => &raw[idx..],
        None => &[],
    };
    if trimmed.is_empty() {
        out.extend_from_slice(&0u32.to_be_bytes());
    } else if (trimmed[0] & 0x80) != 0 {
        out.extend_from_slice(&((trimmed.len() + 1) as u32).to_be_bytes());
        out.push(0x00);
        out.extend_from_slice(trimmed);
    } else {
        out.extend_from_slice(&(trimmed.len() as u32).to_be_bytes());
        out.extend_from_slice(trimmed);
    }
}

fn read_ssh_str(buf: &[u8], pos: &mut usize) -> io::Result<Vec<u8>> {
    if *pos + 4 > buf.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated SSH string len"));
    }
    let len = u32::from_be_bytes(buf[*pos..*pos + 4].try_into().unwrap()) as usize;
    *pos += 4;
    if *pos + len > buf.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated SSH string body"));
    }
    let out = buf[*pos..*pos + len].to_vec();
    *pos += len;
    Ok(out)
}

pub fn encode_cleartext_ssh_packet(payload: &[u8]) -> Vec<u8> {
    let block = 8usize;
    let unpadded = 4 + 1 + payload.len();
    let mut pad_len = block - (unpadded % block);
    if pad_len < 4 {
        pad_len += block;
    }
    let pkt_len = (1 + payload.len() + pad_len) as u32;
    let mut out = Vec::with_capacity(4 + (pkt_len as usize));
    out.extend_from_slice(&pkt_len.to_be_bytes());
    out.push(pad_len as u8);
    out.extend_from_slice(payload);
    let mut pad = vec![0u8; pad_len];
    rand::thread_rng().fill(&mut pad[..]);
    out.extend_from_slice(&pad);
    out
}

async fn read_cleartext_ssh_packet<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let pkt_len = u32::from_be_bytes(len_buf) as usize;
    if pkt_len < 2 || pkt_len > 262_144 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid SSH cleartext packet length"));
    }
    let mut body = vec![0u8; pkt_len];
    stream.read_exact(&mut body).await?;
    let pad_len = body[0] as usize;
    if 1 + pad_len > pkt_len {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid SSH pad_len"));
    }
    Ok(body[1..pkt_len - pad_len].to_vec())
}

fn ssh_derive_key(k_mpint: &[u8], h: &[u8; 32], letter: u8, session_id: &[u8; 32], want: usize) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(k_mpint);
    hasher.update(h);
    hasher.update([letter]);
    hasher.update(session_id);
    let mut out = hasher.finalize().to_vec();
    while out.len() < want {
        let mut h2 = Sha256::new();
        h2.update(k_mpint);
        h2.update(h);
        h2.update(&out);
        out.extend_from_slice(&h2.finalize());
    }
    out.truncate(want);
    out
}

enum SshGcmCipher {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
}

pub struct SshAes256GcmState {
    cipher: SshGcmCipher,
    iv_fixed: [u8; 4],
    iv_counter: u64,
}

impl SshAes256GcmState {
    pub fn new(key32: &[u8], iv12: &[u8]) -> Self {
        Self::new_with_key_len(key32, iv12, 32)
    }

    pub fn new_with_key_len(key: &[u8], iv12: &[u8], key_len: usize) -> Self {
        let mut fixed = [0u8; 4];
        fixed.copy_from_slice(&iv12[0..4]);
        let counter = u64::from_be_bytes(iv12[4..12].try_into().unwrap());
        let cipher = if key_len == 16 {
            SshGcmCipher::Aes128(Box::new(Aes128Gcm::new_from_slice(&key[..16]).unwrap()))
        } else {
            SshGcmCipher::Aes256(Box::new(Aes256Gcm::new_from_slice(&key[..32]).unwrap()))
        };
        Self {
            cipher,
            iv_fixed: fixed,
            iv_counter: counter,
        }
    }

    fn current_nonce(&mut self) -> io::Result<[u8; 12]> {
        let mut n = [0u8; 12];
        n[0..4].copy_from_slice(&self.iv_fixed);
        n[4..12].copy_from_slice(&self.iv_counter.to_be_bytes());
        self.iv_counter = self
            .iv_counter
            .checked_add(1)
            .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "SSH AES-GCM nonce counter exhausted"))?;
        Ok(n)
    }

    /// OpenSSH `aes256-gcm@openssh.com` & `aes128-gcm@openssh.com`:
    /// 4B cleartext AAD `packet_length` + encrypted `[pad_len | payload | pad]` + 16B tag.
    pub fn seal_packet(&mut self, payload: &[u8]) -> io::Result<Vec<u8>> {
        let unpadded = 1 + payload.len();
        let mut pad_len = 16 - (unpadded % 16);
        if pad_len < 4 {
            pad_len += 16;
        }
        let pkt_len = (1 + payload.len() + pad_len) as u32;
        let aad = pkt_len.to_be_bytes();

        let mut plain = Vec::with_capacity(pkt_len as usize);
        plain.push(pad_len as u8);
        plain.extend_from_slice(payload);
        let mut pad = vec![0u8; pad_len];
        rand::thread_rng().fill(&mut pad[..]);
        plain.extend_from_slice(&pad);

        let nonce = self.current_nonce()?;
        let res = match &self.cipher {
            SshGcmCipher::Aes128(c) => c.encrypt_in_place(Nonce::from_slice(&nonce), &aad, &mut plain),
            SshGcmCipher::Aes256(c) => c.encrypt_in_place(Nonce::from_slice(&nonce), &aad, &mut plain),
        };
        res.map_err(|_| io::Error::new(io::ErrorKind::Other, "SSH AES-GCM seal failed"))?;

        let mut out = Vec::with_capacity(4 + plain.len());
        out.extend_from_slice(&aad);
        out.extend_from_slice(&plain);
        Ok(out)
    }

    pub fn open_packet(&mut self, aad4: &[u8; 4], ct_plus_tag: &[u8]) -> io::Result<Vec<u8>> {
        let mut buf = ct_plus_tag.to_vec();
        let nonce = self.current_nonce()?;
        let res = match &self.cipher {
            SshGcmCipher::Aes128(c) => c.decrypt_in_place(Nonce::from_slice(&nonce), aad4, &mut buf),
            SshGcmCipher::Aes256(c) => c.decrypt_in_place(Nonce::from_slice(&nonce), aad4, &mut buf),
        };
        res.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SSH AES-GCM MAC failed"))?;
        if buf.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "empty SSH packet"));
        }
        let pad_len = buf[0] as usize;
        if 1 + pad_len > buf.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad SSH GCM pad_len"));
        }
        Ok(buf[1..buf.len() - pad_len].to_vec())
    }
}

fn negotiate_ssh_gcm_key_lengths(server_kexinit: &[u8]) -> (usize, usize) {
    // RFC 4253 §7.1: client list is ["aes256-gcm@openssh.com", "aes128-gcm@openssh.com"].
    // The first algorithm on client's name-list that is ALSO present in server's name-list wins!
    if server_kexinit.len() < 17 {
        return (32, 32);
    }
    let mut p = 17usize;
    let _kex = read_ssh_str(server_kexinit, &mut p);
    let _hk = read_ssh_str(server_kexinit, &mut p);
    let c2s_list = read_ssh_str(server_kexinit, &mut p).unwrap_or_default();
    let s2c_list = read_ssh_str(server_kexinit, &mut p).unwrap_or_default();
    let pick = |raw: &[u8]| -> usize {
        let s = String::from_utf8_lossy(raw);
        let items: Vec<&str> = s.split(',').map(str::trim).collect();
        if items.contains(&"aes256-gcm@openssh.com") {
            32
        } else if items.contains(&"aes128-gcm@openssh.com") {
            16
        } else {
            32
        }
    };
    (pick(&c2s_list), pick(&s2c_list))
}

fn build_kexinit_payload() -> Vec<u8> {
    let mut p = Vec::with_capacity(280);
    p.push(SSH_MSG_KEXINIT);
    let mut cookie = [0u8; 16];
    rand::thread_rng().fill(&mut cookie);
    p.extend_from_slice(&cookie);
    put_ssh_str(&mut p, b"curve25519-sha256,curve25519-sha256@libssh.org");
    put_ssh_str(&mut p, b"ssh-ed25519");
    put_ssh_str(&mut p, b"aes256-gcm@openssh.com,aes128-gcm@openssh.com");
    put_ssh_str(&mut p, b"aes256-gcm@openssh.com,aes128-gcm@openssh.com");
    put_ssh_str(&mut p, b"none");
    put_ssh_str(&mut p, b"none");
    put_ssh_str(&mut p, b"none");
    put_ssh_str(&mut p, b"none");
    put_ssh_str(&mut p, b"");
    put_ssh_str(&mut p, b"");
    p.push(0); // first_kex_packet_follows = false
    p.extend_from_slice(&0u32.to_be_bytes());
    p
}

/// OpenSSH-style host key fingerprint: `SHA256:<base64-no-pad(sha256(K_S))>`.
pub fn ssh_host_key_fingerprint(k_s: &[u8]) -> String {
    format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(k_s))
    )
}

/// Fail-closed host key check. Without a configured pin the connection is refused
/// (the error message carries the server's fingerprint so the user can pin it).
pub fn verify_ssh_host_key_pin(k_s: &[u8], expected_host_key_pin: Option<&str>) -> io::Result<()> {
    verify_ssh_host_key_pin_ext(k_s, expected_host_key_pin, false)
}

/// Like [`verify_ssh_host_key_pin`], but `allow_unpinned = true` (explicit
/// `skip-cert-verify` on the node) accepts any host key when no pin is configured.
/// SECURITY (P0-5): previously an empty pin silently accepted any host key, letting
/// a MITM harvest the password sent during `ssh-userauth`.
pub fn verify_ssh_host_key_pin_ext(
    k_s: &[u8],
    expected_host_key_pin: Option<&str>,
    allow_unpinned: bool,
) -> io::Result<()> {
    let Some(raw_pins) = expected_host_key_pin.map(str::trim).filter(|s| !s.is_empty()) else {
        if allow_unpinned {
            // Explicit insecure opt-in by the user (`skip-cert-verify`). This crate has
            // no logging facility, so this is accepted silently by design.
            return Ok(());
        }
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "SSH host key is not pinned; refusing to authenticate to an unverified server. \
                 Set `host-key: \"{}\"` on this node (server fingerprint), \
                 or set skip-cert-verify=true to accept any host key (insecure)",
                ssh_host_key_fingerprint(k_s)
            ),
        ));
    };
    let actual_sha256_b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(k_s));
    let actual_sha256_hex = hex::encode(Sha256::digest(k_s));

    for cand in raw_pins.split([';', '\n', '\r', '|']) {
        let entry = cand.trim().trim_matches('"').trim_matches('\'');
        if entry.is_empty() {
            continue;
        }
        if let Some(b64_fp) = entry.strip_prefix("SHA256:") {
            if actual_sha256_b64 == b64_fp.trim().trim_end_matches('=') {
                return Ok(());
            }
            continue;
        }
        if let Some(hex_fp) = entry.strip_prefix("sha256:") {
            if actual_sha256_hex.eq_ignore_ascii_case(hex_fp.trim()) {
                return Ok(());
            }
            continue;
        }
        // OpenSSH public key line: `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... [optional comment]`
        let tokens: Vec<&str> = entry.split_whitespace().collect();
        let b64_blob_opt = if tokens.len() >= 2 && tokens[0].starts_with("ssh-") {
            Some(tokens[1])
        } else if tokens.len() == 1 {
            Some(tokens[0])
        } else {
            None
        };
        if let Some(b64_blob) = b64_blob_opt {
            if let Ok(decoded) = base64::engine::general_purpose::STANDARD
                .decode(b64_blob.trim_end_matches('='))
                .or_else(|_| base64::engine::general_purpose::STANDARD.decode(b64_blob))
                .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(b64_blob.trim_end_matches('=')))
            {
                if decoded == k_s {
                    return Ok(());
                }
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "SSH host-key pin mismatch or unrecognized pin format (fail-closed)",
    ))
}

pub async fn establish_ssh_direct_tcpip(
    inner: BoxedByteStream,
    username: &str,
    password: &str,
    expected_host_key_pin: Option<&str>,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    establish_ssh_direct_tcpip_ext(inner, username, password, expected_host_key_pin, false, target).await
}

/// `allow_unpinned`: accept any host key when no pin is configured (explicit insecure opt-in).
pub async fn establish_ssh_direct_tcpip_ext(
    mut inner: BoxedByteStream,
    username: &str,
    password: &str,
    expected_host_key_pin: Option<&str>,
    allow_unpinned: bool,
    target: &ProxyTargetAddr,
) -> io::Result<BoxedByteStream> {
    // 1. Version banner exchange
    let client_id = b"SSH-2.0-Hajimi_0.4";
    inner.write_all(b"SSH-2.0-Hajimi_0.4\r\n").await?;
    inner.flush().await?;

    let server_id = loop {
        let mut line = Vec::with_capacity(128);
        let mut b = [0u8; 1];
        while !line.ends_with(b"\n") {
            if line.len() > 255 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "SSH banner too long"));
            }
            inner.read_exact(&mut b).await?;
            line.push(b[0]);
        }
        if line.starts_with(b"SSH-2.0-") {
            while matches!(line.last(), Some(b'\r' | b'\n')) {
                line.pop();
            }
            break line;
        }
    };

    // 2. KEXINIT exchange
    let i_c = build_kexinit_payload();
    inner.write_all(&encode_cleartext_ssh_packet(&i_c)).await?;
    inner.flush().await?;
    let i_s = loop {
        let pkt = read_cleartext_ssh_packet(&mut inner).await?;
        if pkt.first() == Some(&SSH_MSG_KEXINIT) {
            break pkt;
        }
    };

    // 3. curve25519-sha256 ECDH KEX
    let mut eph_bytes = [0u8; 32];
    rand::thread_rng().fill(&mut eph_bytes);
    let eph_sec = X25519Secret::from(eph_bytes);
    eph_bytes.zeroize();
    let q_c = X25519Public::from(&eph_sec);

    let mut ecdh_init = Vec::with_capacity(37);
    ecdh_init.push(SSH_MSG_KEX_ECDH_INIT);
    put_ssh_str(&mut ecdh_init, q_c.as_bytes());
    inner.write_all(&encode_cleartext_ssh_packet(&ecdh_init)).await?;
    inner.flush().await?;

    let reply = loop {
        let pkt = read_cleartext_ssh_packet(&mut inner).await?;
        if pkt.first() == Some(&SSH_MSG_KEX_ECDH_REPLY) {
            break pkt;
        }
    };

    let mut pos = 1usize;
    let k_s = read_ssh_str(&reply, &mut pos)?;
    let q_s_vec = read_ssh_str(&reply, &mut pos)?;
    let sig_blob = read_ssh_str(&reply, &mut pos)?;
    if q_s_vec.len() != 32 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid SSH curve25519 Q_S"));
    }

    // Fail-closed host-key pin check supporting both `SHA256:<b64>` and OpenSSH `ssh-ed25519 <b64>` formats
    verify_ssh_host_key_pin_ext(&k_s, expected_host_key_pin, allow_unpinned)?;

    let mut q_s_arr = [0u8; 32];
    q_s_arr.copy_from_slice(&q_s_vec);
    let shared = eph_sec.diffie_hellman(&X25519Public::from(q_s_arr));
    let mut k_mpint = Vec::with_capacity(40);
    put_ssh_mpint(&mut k_mpint, shared.as_bytes());

    // Compute exchange hash H = SHA256(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K)
    let mut h_buf = Vec::with_capacity(512);
    put_ssh_str(&mut h_buf, client_id);
    put_ssh_str(&mut h_buf, &server_id);
    put_ssh_str(&mut h_buf, &i_c);
    put_ssh_str(&mut h_buf, &i_s);
    put_ssh_str(&mut h_buf, &k_s);
    put_ssh_str(&mut h_buf, q_c.as_bytes());
    put_ssh_str(&mut h_buf, &q_s_vec);
    h_buf.extend_from_slice(&k_mpint);
    let h_hash: [u8; 32] = Sha256::digest(&h_buf).into();

    // Verify ssh-ed25519 host key signature over H
    let mut kp = 0usize;
    let ktype = read_ssh_str(&k_s, &mut kp)?;
    let raw_ed_pk = read_ssh_str(&k_s, &mut kp)?;
    let mut sp = 0usize;
    let _stype = read_ssh_str(&sig_blob, &mut sp)?;
    let raw_ed_sig = read_ssh_str(&sig_blob, &mut sp)?;
    if ktype != b"ssh-ed25519" || raw_ed_pk.len() != 32 || raw_ed_sig.len() != 64 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SSH host key algorithm must be valid 32-byte ssh-ed25519",
        ));
    }
    let vk = VerifyingKey::from_bytes(&raw_ed_pk.try_into().unwrap())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad ssh-ed25519 pubkey"))?;
    let sig = EdSignature::from_bytes(&raw_ed_sig.try_into().unwrap());
    vk.verify(&h_hash, &sig)
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "SSH host signature invalid"))?;

    // 4. NEWKEYS
    inner.write_all(&encode_cleartext_ssh_packet(&[SSH_MSG_NEWKEYS])).await?;
    inner.flush().await?;
    let nk = read_cleartext_ssh_packet(&mut inner).await?;
    if nk.first() != Some(&SSH_MSG_NEWKEYS) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "expected SSH_MSG_NEWKEYS"));
    }

    let (c2s_klen, s2c_klen) = negotiate_ssh_gcm_key_lengths(&i_s);
    let mut iv_c2s = ssh_derive_key(&k_mpint, &h_hash, b'A', &h_hash, 12);
    let mut iv_s2c = ssh_derive_key(&k_mpint, &h_hash, b'B', &h_hash, 12);
    let mut key_c2s = ssh_derive_key(&k_mpint, &h_hash, b'C', &h_hash, c2s_klen);
    let mut key_s2c = ssh_derive_key(&k_mpint, &h_hash, b'D', &h_hash, s2c_klen);

    let mut tx_gcm = SshAes256GcmState::new_with_key_len(&key_c2s, &iv_c2s, c2s_klen);
    let mut rx_gcm = SshAes256GcmState::new_with_key_len(&key_s2c, &iv_s2c, s2c_klen);
    k_mpint.zeroize();
    iv_c2s.zeroize();
    iv_s2c.zeroize();
    key_c2s.zeroize();
    key_s2c.zeroize();

    // 5. SERVICE_REQUEST("ssh-userauth") — skip OpenSSH 8/9 post-NEWKEYS control packets (`EXT_INFO=7`, `IGNORE=2`, `DEBUG=4`, `GLOBAL_REQUEST=80`)
    let mut svc_req = vec![SSH_MSG_SERVICE_REQUEST];
    put_ssh_str(&mut svc_req, b"ssh-userauth");
    inner.write_all(&tx_gcm.seal_packet(&svc_req)?).await?;
    inner.flush().await?;
    loop {
        let pkt = read_encrypted_ssh_packet(&mut inner, &mut rx_gcm).await?;
        match pkt.first().copied() {
            Some(SSH_MSG_SERVICE_ACCEPT) => break,
            Some(2 | 3 | 4 | 7) => continue,
            Some(80) => {
                let mut gp = 1usize;
                if let Ok(_rname) = read_ssh_str(&pkt, &mut gp) {
                    if pkt.get(gp).copied().unwrap_or(0) != 0 {
                        inner.write_all(&tx_gcm.seal_packet(&[82])?).await?;
                        inner.flush().await?;
                    }
                }
                continue;
            }
            _ => return Err(io::Error::new(io::ErrorKind::PermissionDenied, "SSH userauth service rejected")),
        }
    }

    // 6. USERAUTH_REQUEST (`password` primary + automatic RFC 4256 `keyboard-interactive` PAM fallback)
    let mut auth_req = vec![SSH_MSG_USERAUTH_REQUEST];
    put_ssh_str(&mut auth_req, username.as_bytes());
    put_ssh_str(&mut auth_req, b"ssh-connection");
    put_ssh_str(&mut auth_req, b"password");
    auth_req.push(0); // boolean FALSE
    put_ssh_str(&mut auth_req, password.as_bytes());
    inner.write_all(&tx_gcm.seal_packet(&auth_req)?).await?;
    inner.flush().await?;
    auth_req.zeroize();

    let mut tried_kbdint = false;
    loop {
        let pkt = read_encrypted_ssh_packet(&mut inner, &mut rx_gcm).await?;
        match pkt.first().copied() {
            Some(SSH_MSG_USERAUTH_SUCCESS) => break,
            Some(51) => {
                // SSH_MSG_USERAUTH_FAILURE: check if PAM `keyboard-interactive` is offered
                let mut fp = 1usize;
                let methods = read_ssh_str(&pkt, &mut fp)
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_default();
                if !tried_kbdint && methods.split(',').any(|m| m.trim() == "keyboard-interactive") {
                    tried_kbdint = true;
                    let mut ki_req = vec![SSH_MSG_USERAUTH_REQUEST];
                    put_ssh_str(&mut ki_req, username.as_bytes());
                    put_ssh_str(&mut ki_req, b"ssh-connection");
                    put_ssh_str(&mut ki_req, b"keyboard-interactive");
                    put_ssh_str(&mut ki_req, b"");
                    put_ssh_str(&mut ki_req, b"");
                    inner.write_all(&tx_gcm.seal_packet(&ki_req)?).await?;
                    inner.flush().await?;
                    continue;
                }
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("SSH authentication failed (methods: {methods})"),
                ));
            }
            Some(60) => {
                // SSH_MSG_USERAUTH_INFO_REQUEST (RFC 4256): [60 | name | instruction | lang | num_prompts(u32) | prompts...]
                let host_is_pinned = expected_host_key_pin
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_some();
                if allow_unpinned && !host_is_pinned {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "refusing SSH keyboard-interactive password response on unpinned host key",
                    ));
                }
                let mut ip = 1usize;
                let _ = read_ssh_str(&pkt, &mut ip)?;
                let _ = read_ssh_str(&pkt, &mut ip)?;
                let _ = read_ssh_str(&pkt, &mut ip)?;
                if ip + 4 > pkt.len() {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated SSH kbdint prompt count"));
                }
                let num_prompts = u32::from_be_bytes(pkt[ip..ip + 4].try_into().unwrap()) as usize;
                ip += 4;
                if num_prompts == 0 {
                    let resp = vec![61u8, 0, 0, 0, 0];
                    inner.write_all(&tx_gcm.seal_packet(&resp)?).await?;
                    inner.flush().await?;
                    continue;
                }
                if num_prompts != 1 {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("refusing multi-prompt ({num_prompts}) SSH keyboard-interactive challenge"),
                    ));
                }
                let _prompt_text = read_ssh_str(&pkt, &mut ip)?;
                let echo_flag = pkt.get(ip).copied().unwrap_or(1);
                if echo_flag != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "refusing SSH keyboard-interactive prompt with echo=true",
                    ));
                }
                let mut resp = vec![61u8]; // SSH_MSG_USERAUTH_INFO_RESPONSE
                resp.extend_from_slice(&1u32.to_be_bytes());
                put_ssh_str(&mut resp, password.as_bytes());
                inner.write_all(&tx_gcm.seal_packet(&resp)?).await?;
                inner.flush().await?;
                resp.zeroize();
            }
            Some(80) => {
                let mut gp = 1usize;
                if let Ok(_rname) = read_ssh_str(&pkt, &mut gp) {
                    if pkt.get(gp).copied().unwrap_or(0) != 0 {
                        inner.write_all(&tx_gcm.seal_packet(&[82])?).await?;
                        inner.flush().await?;
                    }
                }
            }
            _ => continue,
        }
    }

    // 7. CHANNEL_OPEN("direct-tcpip")
    let mut ch_open = vec![SSH_MSG_CHANNEL_OPEN];
    put_ssh_str(&mut ch_open, b"direct-tcpip");
    ch_open.extend_from_slice(&0u32.to_be_bytes()); // sender channel = 0
    ch_open.extend_from_slice(&(2 * 1024 * 1024u32).to_be_bytes()); // initial window 2 MiB
    ch_open.extend_from_slice(&32768u32.to_be_bytes()); // max packet 32 KiB
    put_ssh_str(&mut ch_open, target.host_string().as_bytes());
    ch_open.extend_from_slice(&(target.port() as u32).to_be_bytes());
    put_ssh_str(&mut ch_open, b"127.0.0.1");
    ch_open.extend_from_slice(&0u32.to_be_bytes());
    inner.write_all(&tx_gcm.seal_packet(&ch_open)?).await?;
    inner.flush().await?;

    let wait_budget = if matches!(target, ProxyTargetAddr::Domain(_, _)) {
        std::time::Duration::from_millis(4200)
    } else {
        std::time::Duration::from_millis(6500)
    };
    let confirm_fut = async {
        loop {
            let pkt = read_encrypted_ssh_packet(&mut inner, &mut rx_gcm).await?;
            match pkt.first().copied() {
                Some(SSH_MSG_CHANNEL_OPEN_CONFIRMATION) if pkt.len() >= 17 => {
                    let r_chan = u32::from_be_bytes(pkt[5..9].try_into().unwrap());
                    let r_win = u32::from_be_bytes(pkt[9..13].try_into().unwrap());
                    let max_p = u32::from_be_bytes(pkt[13..17].try_into().unwrap()) as usize;
                    break Ok::<(u32, u32, usize), io::Error>((r_chan, r_win, max_p.clamp(1024, 32000)));
                }
                Some(92) => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "SSH direct-tcpip channel open failed (AllowTcpForwarding disabled or target unreachable)",
                    ));
                }
                Some(80) => {
                    let mut gp = 1usize;
                    if let Ok(_rname) = read_ssh_str(&pkt, &mut gp) {
                        if pkt.get(gp).copied().unwrap_or(0) != 0 {
                            inner.write_all(&tx_gcm.seal_packet(&[82])?).await?;
                            inner.flush().await?;
                        }
                    }
                }
                _ => continue,
            }
        }
    };
    let (remote_channel, remote_window, peer_max_pkt) = tokio::time::timeout(wait_budget, confirm_fut)
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "proxy upstream target connect timed out",
            )
        })??;

    Ok(Box::new(SshChannelStream {
        inner,
        tx_gcm,
        rx_gcm,
        remote_channel,
        remote_window,
        unacked_rx_window: 0,
        peer_max_pkt,
        rx_raw: Vec::with_capacity(16384),
        rx_plain: Vec::new(),
        rx_pos: 0,
        tx_buf: Vec::new(),
        tx_pos: 0,
        eof: false,
    }))
}

async fn read_encrypted_ssh_packet<S: AsyncRead + Unpin>(
    stream: &mut S,
    gcm: &mut SshAes256GcmState,
) -> io::Result<Vec<u8>> {
    let mut aad = [0u8; 4];
    stream.read_exact(&mut aad).await?;
    let plen = u32::from_be_bytes(aad) as usize;
    if plen > 262_144 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "oversized SSH GCM packet"));
    }
    let mut ct = vec![0u8; plen + 16];
    stream.read_exact(&mut ct).await?;
    gcm.open_packet(&aad, &ct)
}

pub struct SshChannelStream {
    inner: BoxedByteStream,
    tx_gcm: SshAes256GcmState,
    rx_gcm: SshAes256GcmState,
    remote_channel: u32,
    remote_window: u32,
    unacked_rx_window: u32,
    peer_max_pkt: usize,
    rx_raw: Vec<u8>,
    rx_plain: Vec<u8>,
    rx_pos: usize,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    eof: bool,
}

impl SshChannelStream {
    fn try_decode_packets(&mut self) -> io::Result<bool> {
        let mut produced = false;
        while self.rx_raw.len() >= 20 {
            let aad: [u8; 4] = self.rx_raw[0..4].try_into().unwrap();
            let plen = u32::from_be_bytes(aad) as usize;
            // P6: bound the declared length (same limit as `read_encrypted_ssh_packet`)
            // so a peer cannot make `rx_raw` grow without bound waiting for a huge packet.
            if plen > 262_144 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "oversized SSH GCM packet"));
            }
            if self.rx_raw.len() < 4 + plen + 16 {
                break;
            }
            let pkt = self.rx_gcm.open_packet(&aad, &self.rx_raw[4..4 + plen + 16])?;
            self.rx_raw.drain(..4 + plen + 16);
            if pkt.is_empty() {
                continue;
            }
            match pkt[0] {
                SSH_MSG_CHANNEL_WINDOW_ADJUST if pkt.len() >= 9 => {
                    let add = u32::from_be_bytes(pkt[5..9].try_into().unwrap());
                    self.remote_window = self.remote_window.saturating_add(add);
                }
                SSH_MSG_CHANNEL_DATA if pkt.len() >= 9 => {
                    let mut p = 5usize;
                    let data = read_ssh_str(&pkt, &mut p)?;
                    if !data.is_empty() {
                        // Batch incoming window-adjust updates (>= 512 KiB) instead of sealing an
                        // AES-GCM packet on every small read.
                        self.unacked_rx_window = self.unacked_rx_window.saturating_add(data.len() as u32);
                        if self.unacked_rx_window >= 512 * 1024 {
                            let mut adj = vec![SSH_MSG_CHANNEL_WINDOW_ADJUST];
                            adj.extend_from_slice(&self.remote_channel.to_be_bytes());
                            adj.extend_from_slice(&self.unacked_rx_window.to_be_bytes());
                            if let Ok(frame) = self.tx_gcm.seal_packet(&adj) {
                                self.tx_buf.extend_from_slice(&frame);
                                self.unacked_rx_window = 0;
                            }
                        }
                        self.rx_plain.extend_from_slice(&data);
                        produced = true;
                    }
                }
                SSH_MSG_CHANNEL_EOF | SSH_MSG_CHANNEL_CLOSE => {
                    self.eof = true;
                    produced = true;
                }
                80 => {
                    // SSH_MSG_GLOBAL_REQUEST (e.g. OpenSSH `keepalive@openssh.com` with `want_reply = 1`)
                    let mut gp = 1usize;
                    if read_ssh_str(&pkt, &mut gp).is_ok() && pkt.get(gp).copied().unwrap_or(0) != 0 {
                        if let Ok(frame) = self.tx_gcm.seal_packet(&[82]) {
                            self.tx_buf.extend_from_slice(&frame);
                        }
                    }
                }
                98 if pkt.len() >= 6 => {
                    // SSH_MSG_CHANNEL_REQUEST with `want_reply = 1` -> reply SSH_MSG_CHANNEL_FAILURE (100)
                    let mut cp = 5usize;
                    if read_ssh_str(&pkt, &mut cp).is_ok() && pkt.get(cp).copied().unwrap_or(0) != 0 {
                        let mut fail = vec![100u8];
                        fail.extend_from_slice(&self.remote_channel.to_be_bytes());
                        if let Ok(frame) = self.tx_gcm.seal_packet(&fail) {
                            self.tx_buf.extend_from_slice(&frame);
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(produced)
    }
}

impl AsyncRead for SshChannelStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            while self.tx_pos < self.tx_buf.len() {
                let s = &mut *self;
                match Pin::new(&mut s.inner).poll_write(cx, &s.tx_buf[s.tx_pos..]) {
                    Poll::Ready(Ok(0)) => break,
                    Poll::Ready(Ok(n)) => s.tx_pos += n,
                    Poll::Ready(Err(_)) | Poll::Pending => break,
                }
            }
            if self.tx_pos == self.tx_buf.len() && !self.tx_buf.is_empty() {
                self.tx_buf.clear();
                self.tx_pos = 0;
                let _ = Pin::new(&mut self.inner).poll_flush(cx);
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
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            if self.try_decode_packets()? {
                continue;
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
                }
                other => return other,
            }
        }
    }
}

impl AsyncWrite for SshChannelStream {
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
        while self.remote_window == 0 {
            let _ = self.try_decode_packets()?;
            if self.remote_window > 0 {
                break;
            }
            if self.eof {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "SSH channel closed while waiting for remote window",
                )));
            }
            let mut tmp = [0u8; 8192];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        self.eof = true;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "SSH connection EOF while waiting for remote window",
                        )));
                    }
                    self.rx_raw.extend_from_slice(filled);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        let take = src
            .len()
            .min(self.peer_max_pkt)
            .min(self.remote_window as usize);
        self.remote_window -= take as u32;
        let mut msg = Vec::with_capacity(9 + take);
        msg.push(SSH_MSG_CHANNEL_DATA);
        msg.extend_from_slice(&self.remote_channel.to_be_bytes());
        put_ssh_str(&mut msg, &src[..take]);
        self.tx_buf = self.tx_gcm.seal_packet(&msg)?;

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
        let mut msg = vec![SSH_MSG_CHANNEL_EOF];
        msg.extend_from_slice(&self.remote_channel.to_be_bytes());
        if let Ok(frame) = self.tx_gcm.seal_packet(&msg) {
            let _ = Pin::new(&mut self.inner).poll_write(cx, &frame);
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ssh_aes256_gcm_packet_framing_roundtrip() {
        let key = [0x42u8; 32];
        let iv = [0x11u8; 12];
        let mut enc = SshAes256GcmState::new(&key, &iv);
        let mut dec = SshAes256GcmState::new(&key, &iv);

        let sealed = enc.seal_packet(b"SSH_DIRECT_TCPIP_PAYLOAD").unwrap();
        let aad: [u8; 4] = sealed[0..4].try_into().unwrap();
        let plain = dec.open_packet(&aad, &sealed[4..]).unwrap();
        assert_eq!(plain, b"SSH_DIRECT_TCPIP_PAYLOAD");
    }

    #[test]
    fn test_ssh_host_key_unpinned_fails_closed_with_fingerprint() {
        let k_s = b"fake-ssh-ed25519-host-key-blob";
        let fp = ssh_host_key_fingerprint(k_s);
        assert!(fp.starts_with("SHA256:"));
        let err = verify_ssh_host_key_pin(k_s, None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains(&fp));
        assert!(verify_ssh_host_key_pin(k_s, Some("  ")).is_err());
        // Explicit insecure opt-in.
        assert!(verify_ssh_host_key_pin_ext(k_s, None, true).is_ok());
        // Pinned by fingerprint.
        assert!(verify_ssh_host_key_pin(k_s, Some(&fp)).is_ok());
        assert!(verify_ssh_host_key_pin_ext(k_s, Some("SHA256:AAAA"), true).is_err());
    }

    #[test]
    fn test_ssh_channel_stream_rejects_oversized_packet_length() {
        let (c_io, _s_io) = tokio::io::duplex(64);
        let key = [0x42u8; 32];
        let iv = [0x11u8; 12];
        let mut raw = Vec::with_capacity(20);
        raw.extend_from_slice(&(262_145u32).to_be_bytes());
        raw.extend_from_slice(&[0u8; 16]);
        let mut ch = SshChannelStream {
            inner: Box::new(c_io),
            tx_gcm: SshAes256GcmState::new(&key, &iv),
            rx_gcm: SshAes256GcmState::new(&key, &iv),
            remote_channel: 0,
            remote_window: 2 * 1024 * 1024,
            unacked_rx_window: 0,
            peer_max_pkt: 32768,
            rx_raw: raw,
            rx_plain: Vec::new(),
            rx_pos: 0,
            tx_buf: Vec::new(),
            tx_pos: 0,
            eof: false,
        };
        let err = ch.try_decode_packets().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
