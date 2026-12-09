use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaNonce};
use hajimi_core::hajimi_protocol::connector::ProxyTargetAddr;
use hajimi_core::hajimi_protocol::sudoku::{
    build_kip_message, derive_psk_directional_bases, derive_session_directional_bases, open_sudoku_record,
    seal_sudoku_record, DownlinkDecoderState, SudokuTable,
};
use hajimi_core::{RuntimeEngine, LATENCY_TIMEOUT_MS};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

#[test]
fn test_sudoku_entropy_snell_v1_to_v6_and_wireguard_ipv4_blackhole_roaming() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();

    // 1. Origin HTTP 204 response (~420 bytes -> `rlen = 0x01C0`, where `0x01C0 >> 4 == 0x001C == 28`!)
    let origin_sa: SocketAddr = rt.block_on(async {
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sa = lis.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = lis.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 2048];
                    loop {
                        let n = s.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let resp = concat!(
                        "HTTP/1.1 204 No Content\r\n",
                        "Server: cloudflare\r\n",
                        "Date: Sun, 06 Dec 2026 10:00:00 GMT\r\n",
                        "Connection: close\r\n",
                        "CF-Ray: 8ee1234567890abc-SIN\r\n",
                        "X-Hajimi-Padding: ",
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                        "dddddddddddddddddddddddddddddddddddddddddddddddddd\r\n\r\n"
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        sa
    });

    // 2. Quirky Sudoku-Entropy Server: 2-record KIP ServerHello + non-standard padMarker (0x37) + mid-record 0x2f padPool!
    let server_pub_hex = "d4b4f5784868c3020403246717ec169ff79e26608ea126a1ab69ee77d1b16712";
    let client_split_key = "01000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000";

    let su_quirky_sa: SocketAddr = rt.block_on(async {
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sa = lis.local_addr().unwrap();
        let origin_c = origin_sa;
        tokio::spawn(async move {
            let up_tbl = SudokuTable::build_with_custom(server_pub_hex, true, None);
            let down_tbl = SudokuTable::build_with_custom(server_pub_hex, false, Some("xvxvppvv"));
            while let Ok((mut s, _)) = lis.accept().await {
                let up_t = up_tbl.clone();
                let down_t = down_tbl.clone();
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut tmp = [0u8; 2048];
                    let body_off = loop {
                        let n = s.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let mut up_dec = DownlinkDecoderState::new(true);
                    let mut up_bytes = Vec::new();
                    let _ = up_dec.feed_wire_bytes(&up_t, &raw[body_off..], &mut up_bytes);
                    let (psk_c2s, psk_s2c) = derive_psk_directional_bases(server_pub_hex);
                    while up_bytes.len() < 2
                        || up_bytes.len() < 2 + u16::from_be_bytes([up_bytes[0], up_bytes[1]]) as usize
                    {
                        let n = s.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        let _ = up_dec.feed_wire_bytes(&up_t, &tmp[..n], &mut up_bytes);
                    }
                    let rlen = u16::from_be_bytes([up_bytes[0], up_bytes[1]]) as usize;
                    let (_, _, ch_msg) =
                        open_sudoku_record(&psk_c2s, "aes-128-gcm", &up_bytes[2..2 + rlen]).unwrap();
                    up_bytes.drain(..2 + rlen);
                    assert_eq!(&ch_msg[0..4], &[b'k', b'i', b'p', 0x01]);
                    let ch_pay = &ch_msg[6..];
                    let mut nonce16 = [0u8; 16];
                    nonce16.copy_from_slice(&ch_pay[16..32]);
                    let mut c_pub = [0u8; 32];
                    c_pub.copy_from_slice(&ch_pay[32..64]);

                    let s_sec = X25519Secret::from([0x5a; 32]);
                    let s_pub = X25519Public::from(&s_sec);
                    let shared = s_sec.diffie_hellman(&X25519Public::from(c_pub));
                    let (sess_c2s, sess_s2c) =
                        derive_session_directional_bases(server_pub_hex, shared.as_bytes(), &nonce16);

                    let encode_quirky_packed = |frame: &[u8]| -> Vec<u8> {
                        let mut out = Vec::new();
                        let mut bit_buf = 0u64;
                        let mut bit_cnt = 0usize;
                        for (idx, &b) in frame.iter().enumerate() {
                            bit_buf = (bit_buf << 8) | (b as u64);
                            bit_cnt += 8;
                            while bit_cnt >= 6 {
                                bit_cnt -= 6;
                                let g = ((bit_buf >> bit_cnt) & 0x3f) as usize;
                                out.push(down_t.layout.encode_group[g]);
                            }
                            if idx % 5 == 1 && bit_cnt > 0 {
                                out.push(0x2f);
                            }
                        }
                        if bit_cnt > 0 {
                            let g = ((bit_buf << (6 - bit_cnt)) & 0x3f) as usize;
                            out.push(down_t.layout.encode_group[g]);
                            out.push(0x37);
                        }
                        out
                    };

                    let sh_msg = {
                        let mut p = Vec::with_capacity(52);
                        p.extend_from_slice(&nonce16);
                        p.extend_from_slice(s_pub.as_bytes());
                        p.extend_from_slice(&0x1fu32.to_be_bytes());
                        build_kip_message(0x02, &p)
                    };
                    let f1 = seal_sudoku_record(&psk_s2c, "aes-128-gcm", 10, 100, &sh_msg[..6]).unwrap();
                    let f2 = seal_sudoku_record(&psk_s2c, "aes-128-gcm", 10, 101, &sh_msg[6..]).unwrap();
                    let _ = s.write_all(&encode_quirky_packed(&f1)).await;
                    let _ = s.write_all(&encode_quirky_packed(&f2)).await;

                    let mut sess_plain = Vec::new();
                    loop {
                        while up_bytes.len() >= 2 {
                            let rl = u16::from_be_bytes([up_bytes[0], up_bytes[1]]) as usize;
                            if up_bytes.len() < 2 + rl {
                                break;
                            }
                            let (_, _, pl) =
                                open_sudoku_record(&sess_c2s, "aes-128-gcm", &up_bytes[2..2 + rl]).unwrap();
                            up_bytes.drain(..2 + rl);
                            sess_plain.extend_from_slice(&pl);
                        }
                        if sess_plain.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                        let n = s.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        let _ = up_dec.feed_wire_bytes(&up_t, &tmp[..n], &mut up_bytes);
                    }
                    assert_eq!(&sess_plain[0..4], &[b'k', b'i', b'p', 0x10]);
                    let klen = u16::from_be_bytes([sess_plain[4], sess_plain[5]]) as usize;
                    let app_req = &sess_plain[6 + klen..];

                    let mut up_conn = TcpStream::connect(origin_c).await.unwrap();
                    up_conn.write_all(app_req).await.unwrap();
                    let mut http_resp = Vec::new();
                    up_conn.read_to_end(&mut http_resp).await.unwrap();

                    let resp_rec = seal_sudoku_record(&sess_s2c, "aes-128-gcm", 20, 500, &http_resp).unwrap();
                    let _ = s.write_all(&encode_quirky_packed(&resp_rec)).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        sa
    });

    // 3. WireGuard Dual-Stack Roaming: IPv4 blackhole UDP + live IPv6 UDP sharing exact peer keypair!
    let c_sec = X25519Secret::from([0x31; 32]);
    let c_pub = X25519Public::from(&c_sec);
    let s_sec = X25519Secret::from([0x52; 32]);
    let s_pub = X25519Public::from(&s_sec);
    let wg_psk = [0x66u8; 32];
    let std_b64 = &base64::engine::general_purpose::STANDARD;
    let c_priv_b64 = base64::Engine::encode(std_b64, c_sec.to_bytes());
    let s_pub_b64 = base64::Engine::encode(std_b64, s_pub.as_bytes());
    let wg_psk_b64 = base64::Engine::encode(std_b64, wg_psk);

    let (wg_dead_v4_sa, wg_live_sa) = rt.block_on(async {
        let dead_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_sa = dead_udp.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 512];
            while dead_udp.recv_from(&mut b).await.is_ok() {}
        });

        let live_udp = Arc::new(match UdpSocket::bind("[::1]:0").await {
            Ok(u) => u,
            Err(_) => UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        });
        let live_sa = live_udp.local_addr().unwrap();
        let live_task = live_udp.clone();

        tokio::spawn(async move {
            struct MiniPhy {
                rx: VecDeque<Vec<u8>>,
                tx: VecDeque<Vec<u8>>,
            }
            struct RxTok(Vec<u8>);
            impl smoltcp::phy::RxToken for RxTok {
                fn consume<R, F: FnOnce(&mut [u8]) -> R>(mut self, f: F) -> R {
                    f(&mut self.0)
                }
            }
            struct TxTok<'a>(&'a mut VecDeque<Vec<u8>>);
            impl<'a> smoltcp::phy::TxToken for TxTok<'a> {
                fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
                    let mut b = vec![0u8; len];
                    let r = f(&mut b);
                    self.0.push_back(b);
                    r
                }
            }
            impl smoltcp::phy::Device for MiniPhy {
                type RxToken<'a> = RxTok;
                type TxToken<'a> = TxTok<'a>;
                fn receive(&mut self, _: SmolInstant) -> Option<(RxTok, TxTok<'_>)> {
                    self.rx.pop_front().map(|p| (RxTok(p), TxTok(&mut self.tx)))
                }
                fn transmit(&mut self, _: SmolInstant) -> Option<TxTok<'_>> {
                    Some(TxTok(&mut self.tx))
                }
                fn capabilities(&self) -> smoltcp::phy::DeviceCapabilities {
                    let mut c = smoltcp::phy::DeviceCapabilities::default();
                    c.medium = smoltcp::phy::Medium::Ip;
                    c.max_transmission_unit = 1340;
                    c
                }
            }

            use blake2::digest::{FixedOutput, KeyInit as MacKeyInit, Update};
            use blake2::{Blake2s256, Blake2sMac, Digest};
            type B2sMac16 = Blake2sMac<blake2::digest::consts::U16>;
            let b2s = |parts: &[&[u8]]| -> [u8; 32] {
                let mut h = Blake2s256::new();
                for p in parts {
                    Digest::update(&mut h, p);
                }
                h.finalize().into()
            };
            let wg_hmac = |key: &[u8], data: &[u8]| -> [u8; 32] {
                let mut ipad = [0x36u8; 64];
                let mut opad = [0x5cu8; 64];
                for (i, &b) in key.iter().enumerate() {
                    ipad[i] ^= b;
                    opad[i] ^= b;
                }
                let inner = b2s(&[&ipad, data]);
                b2s(&[&opad, &inner])
            };
            let wg_hkdf = |ck: &[u8; 32], ikm: &[u8]| -> ([u8; 32], [u8; 32], [u8; 32]) {
                let prk = wg_hmac(ck, ikm);
                let t1 = wg_hmac(&prk, &[1]);
                let mut in2 = Vec::from(&t1[..]);
                in2.push(2);
                let t2 = wg_hmac(&prk, &in2);
                let mut in3 = Vec::from(&t2[..]);
                in3.push(3);
                let t3 = wg_hmac(&prk, &in3);
                (t1, t2, t3)
            };
            let wg_nonce = |ctr: u64| -> [u8; 12] {
                let mut n = [0u8; 12];
                n[4..12].copy_from_slice(&ctr.to_le_bytes());
                n
            };

            let mut phy = MiniPhy {
                rx: VecDeque::new(),
                tx: VecDeque::new(),
            };
            let mut iface =
                Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut phy, SmolInstant::from_millis(0));
            iface.update_ip_addrs(|a| {
                let _ = a.push(IpCidr::new(IpAddress::v4(127, 0, 0, 1), 0));
            });
            let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(127, 0, 0, 1));
            let mut sockets = SocketSet::new(vec![]);
            let mut ts = TcpSocket::new(
                TcpSocketBuffer::new(vec![0u8; 65536]),
                TcpSocketBuffer::new(vec![0u8; 65536]),
            );
            ts.listen(origin_sa.port()).unwrap();
            let tcp_h = sockets.add(ts);

            let boot = Instant::now();
            let mut rx_c: Option<ChaCha20Poly1305> = None;
            let mut tx_c: Option<ChaCha20Poly1305> = None;
            let mut cli_idx = 0u32;
            let mut srv_ctr = 0u64;
            let mut buf = [0u8; 4096];

            while let Ok((n, peer)) = live_task.recv_from(&mut buf).await {
                if n == 148 && buf[0] == 1 {
                    cli_idx = u32::from_le_bytes(buf[4..8].try_into().unwrap());
                    let mut ce = [0u8; 32];
                    ce.copy_from_slice(&buf[8..40]);
                    let c_eph = X25519Public::from(ce);
                    let mut ck = b2s(&[b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"]);
                    let idh = b2s(&[&ck, b"WireGuard v1 zx2c4 Jason@zx2c4.com"]);
                    let mut h = b2s(&[&idh, s_pub.as_bytes()]);
                    ck = wg_hkdf(&ck, c_eph.as_bytes()).0;
                    h = b2s(&[&h, c_eph.as_bytes()]);
                    let (ck2, k1, _) = wg_hkdf(&ck, s_sec.diffie_hellman(&c_eph).as_bytes());
                    ck = ck2;
                    let mut ds = buf[40..88].to_vec();
                    ChaCha20Poly1305::new_from_slice(&k1)
                        .unwrap()
                        .decrypt_in_place(ChaNonce::from_slice(&wg_nonce(0)), &h, &mut ds)
                        .unwrap();
                    h = b2s(&[&h, &buf[40..88]]);
                    let (ck3, k2, _) = wg_hkdf(&ck, s_sec.diffie_hellman(&c_pub).as_bytes());
                    ck = ck3;
                    let mut dt = buf[88..116].to_vec();
                    ChaCha20Poly1305::new_from_slice(&k2)
                        .unwrap()
                        .decrypt_in_place(ChaNonce::from_slice(&wg_nonce(0)), &h, &mut dt)
                        .unwrap();
                    h = b2s(&[&h, &buf[88..116]]);
                    let se_sec = X25519Secret::from([0x77; 32]);
                    let se_pub = X25519Public::from(&se_sec);
                    ck = wg_hkdf(&ck, se_pub.as_bytes()).0;
                    h = b2s(&[&h, se_pub.as_bytes()]);
                    ck = wg_hkdf(&ck, se_sec.diffie_hellman(&c_eph).as_bytes()).0;
                    ck = wg_hkdf(&ck, se_sec.diffie_hellman(&c_pub).as_bytes()).0;
                    let (ck_p, tau, ke) = wg_hkdf(&ck, &wg_psk);
                    ck = ck_p;
                    h = b2s(&[&h, &tau]);
                    let mut empty_ct = Vec::new();
                    ChaCha20Poly1305::new_from_slice(&ke)
                        .unwrap()
                        .encrypt_in_place(ChaNonce::from_slice(&wg_nonce(0)), &h, &mut empty_ct)
                        .unwrap();
                    let (kc2s, ks2c, _) = wg_hkdf(&ck, &[]);
                    rx_c = Some(ChaCha20Poly1305::new_from_slice(&kc2s).unwrap());
                    tx_c = Some(ChaCha20Poly1305::new_from_slice(&ks2c).unwrap());
                    srv_ctr = 0;

                    let mut resp = [0u8; 92];
                    resp[0] = 2;
                    resp[4..8].copy_from_slice(&0x11223344u32.to_le_bytes());
                    resp[8..12].copy_from_slice(&cli_idx.to_le_bytes());
                    resp[12..44].copy_from_slice(se_pub.as_bytes());
                    resp[44..60].copy_from_slice(&empty_ct);
                    let m1k = b2s(&[b"mac1----", c_pub.as_bytes()]);
                    let mut mac = <B2sMac16 as MacKeyInit>::new_from_slice(&m1k).unwrap();
                    Update::update(&mut mac, &resp[..60]);
                    let m1: [u8; 16] = mac.finalize_fixed().into();
                    resp[60..76].copy_from_slice(&m1);
                    let _ = live_task.send_to(&resp, peer).await;
                } else if n >= 32 && buf[0] == 4 {
                    if let Some(ref rc) = rx_c {
                        let ctr = u64::from_le_bytes(buf[8..16].try_into().unwrap());
                        let mut ct = buf[16..n].to_vec();
                        if rc
                            .decrypt_in_place(ChaNonce::from_slice(&wg_nonce(ctr)), b"", &mut ct)
                            .is_ok()
                            && ct.len() >= 20
                        {
                            let tot = u16::from_be_bytes([ct[2], ct[3]]) as usize;
                            if tot <= ct.len() {
                                phy.rx.push_back(ct[..tot].to_vec());
                            }
                        }
                    }
                }
                let now_s = SmolInstant::from_millis(boot.elapsed().as_millis() as i64);
                let _ = iface.poll(now_s, &mut phy, &mut sockets);
                {
                    let s = sockets.get_mut::<TcpSocket>(tcp_h);
                    if s.can_recv() {
                        let mut r = [0u8; 512];
                        if s.recv_slice(&mut r).unwrap_or(0) > 0 && s.can_send() {
                            let _ = s.send_slice(b"HTTP/1.1 204 No Content\r\n\r\n");
                            s.close();
                        }
                    }
                    if !s.is_open() {
                        let _ = s.listen(origin_sa.port());
                    }
                }
                let _ = iface.poll(now_s, &mut phy, &mut sockets);
                if let Some(ref tc) = tx_c {
                    while let Some(mut pl) = phy.tx.pop_front() {
                        let pad = (16 - (pl.len() % 16)) % 16;
                        pl.resize(pl.len() + pad, 0);
                        tc.encrypt_in_place(ChaNonce::from_slice(&wg_nonce(srv_ctr)), b"", &mut pl)
                            .unwrap();
                        let mut p = Vec::with_capacity(16 + pl.len());
                        p.extend_from_slice(&[4, 0, 0, 0]);
                        p.extend_from_slice(&cli_idx.to_le_bytes());
                        p.extend_from_slice(&srv_ctr.to_le_bytes());
                        p.extend_from_slice(&pl);
                        srv_ctr += 1;
                        let _ = live_task.send_to(&p, peer).await;
                    }
                }
            }
        });
        (dead_sa, live_sa)
    });

    // 3b. In-process Rust Snell v6 (`SnellV6Mode::Default` BLAKE2b shaped profile) server
    //     so `cargo test` verifies Snell v6 auto-negotiation on any OS without external binaries!
    let snell_v6_rust_sa: SocketAddr = rt.block_on(async {
        use hajimi_core::hajimi_protocol::snell::{SnellDecoder, SnellEncoder, SnellV6Mode, SNELL_CMD_PING, SNELL_REP_PONG};
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sa = lis.local_addr().unwrap();
        let origin_c = origin_sa;
        tokio::spawn(async move {
            while let Ok((mut s, _)) = lis.accept().await {
                tokio::spawn(async move {
                    let psk = "ExampleSnellPskPlaceholder00";
                    let mut rx = Vec::new();
                    let mut dec_opt: Option<SnellDecoder> = None;
                    let mut tmp = [0u8; 4096];
                    let cmd_frame = loop {
                        if dec_opt.is_none() {
                            if let Ok(Some(d)) = SnellDecoder::init_from_rx_buffer(psk, &mut rx, 6, SnellV6Mode::Default) {
                                dec_opt = Some(d);
                            }
                        }
                        if let Some(ref mut dec) = dec_opt {
                            match dec.try_decode(&mut rx) {
                                Ok(Some(chunk)) => break chunk,
                                Ok(None) => {}
                                Err(_) => return,
                            }
                        }
                        let n = s.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        rx.extend_from_slice(&tmp[..n]);
                    };
                    let mut enc = SnellEncoder::new_full(psk, 6, SnellV6Mode::Default, 0).unwrap();
                    if cmd_frame.len() >= 2 && cmd_frame[1] == SNELL_CMD_PING {
                        let _ = enc.next_payload_limit();
                        let pong = enc.encode_frame(&[SNELL_REP_PONG]).unwrap();
                        let _ = s.write_all(&pong).await;
                        return;
                    }
                    // Connect command: [0x01, cmd, cid_len, ...cid, host_len, ...host, port_be2]
                    let mut req_pay = Vec::new();
                    loop {
                        if let Some(ref mut dec) = dec_opt {
                            while let Ok(Some(c)) = dec.try_decode(&mut rx) {
                                if !c.is_empty() {
                                    req_pay.extend_from_slice(&c);
                                }
                            }
                        }
                        if req_pay.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                        let n = s.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        rx.extend_from_slice(&tmp[..n]);
                    }
                    let mut up = TcpStream::connect(origin_c).await.unwrap();
                    up.write_all(&req_pay).await.unwrap();
                    let mut resp = Vec::new();
                    up.read_to_end(&mut resp).await.unwrap();
                    let _ = enc.next_payload_limit();
                    let f_ready = enc.encode_frame(&[0x00]).unwrap();
                    let _ = enc.next_payload_limit();
                    let f_body = enc.encode_frame(&resp).unwrap();
                    let _ = enc.next_payload_limit();
                    let f_eof = enc.encode_frame(&[]).unwrap();
                    let _ = s.write_all(&f_ready).await;
                    let _ = s.write_all(&f_body).await;
                    let _ = s.write_all(&f_eof).await;
                });
            }
        });
        sa
    });

    // 4. Always run in-process multi-protocol regression (Sudoku-Entropy quirky + Snell v6 shaped + WireGuard roaming),
    //    plus real `mihomo` & `sudoku` binaries whenever `HAJIMI_TEST_REF_BINS` is provided!
    let base_conf = format!(
        r#"[General]
http-port = 0
socks-port = 0

[Proxy]
Sudoku-Entropy-QuirkyV051 = sudoku, 127.0.0.1, {}, key={client_split_key}, aead-method=aes-128-gcm, table-type=up_ascii_down_entropy, custom-table=xvxvppvv, padding-min=2, padding-max=7, enable-pure-downlink=false, http-mask=true, http-mask-mode=legacy, udp-relay=true
Snell-v4-To-RustV6Shaped = snell, 127.0.0.1, {}, psk=ExampleSnellPskPlaceholder00, version=4, reuse=true, udp-relay=true
WireGuard-Node = wireguard, 127.0.0.1, {}, section-name=WG4
WireGuard-Node-IPv6 = wireguard, {}, {}, section-name=WG6

[WireGuard WG4]
private-key = {c_priv_b64}
public-key = {s_pub_b64}
pre-shared-key = {wg_psk_b64}
self-ip = 10.66.66.2
self-ip-v6 = fd00:6861:6a69:66::2
mtu = 1420

[WireGuard WG6]
private-key = {c_priv_b64}
public-key = {s_pub_b64}
pre-shared-key = {wg_psk_b64}
self-ip = 10.66.66.2
self-ip-v6 = fd00:6861:6a69:66::2
mtu = 1420
"#,
        su_quirky_sa.port(),
        snell_v6_rust_sa.port(),
        wg_dead_v4_sa.port(),
        wg_live_sa.ip(),
        wg_live_sa.port(),
    );
    let base_eng = RuntimeEngine::new();
    base_eng.load_config(&base_conf).unwrap();
    let base_res = rt.block_on(base_eng.probe_all_nodes_latency_with_target(Some(&origin_sa.to_string())));
    println!("=== IN-PROCESS REGRESSION NODES ===");
    for (k, v) in &base_res {
        println!("  {k}: {v}ms (ok={})", *v < LATENCY_TIMEOUT_MS);
        assert!(*v < LATENCY_TIMEOUT_MS, "In-process node {k} failed: {:?}", base_eng.recent_logs());
    }
    assert_eq!(base_res.len(), 4);

    let Ok(ref_dir) = std::env::var("HAJIMI_TEST_REF_BINS") else {
        return;
    };
    let mihomo_bin = format!("{ref_dir}/mihomo");
    let sudoku_bin = format!("{ref_dir}/sudoku");
    if !std::path::Path::new(&mihomo_bin).exists() || !std::path::Path::new(&sudoku_bin).exists() {
        return;
    }

    let p_m_su_leg = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let p_m_su_auto = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let p_m_sn1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let p_m_sn3 = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let p_m_sn4 = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let p_m_sn6 = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let p_m_sn6_un = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let p_s_auto = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();

    let mdir = std::env::temp_dir()
        .join(format!("repro_mihomo_v6_{p_m_su_leg}"))
        .to_string_lossy()
        .into_owned();
    let _ = std::fs::create_dir_all(&mdir);
    let mcfg = format!(
        r#"allow-lan: true
mode: direct
log-level: info
listeners:
  - name: su-legacy
    type: sudoku
    port: {p_m_su_leg}
    listen: 127.0.0.1
    key: "{server_pub_hex}"
    aead-method: aes-128-gcm
    table-type: up_ascii_down_entropy
    custom-table: xvxvppvv
    padding-min: 2
    padding-max: 7
    enable-pure-downlink: false
    disable-http-mask: false
    http-mask-mode: legacy
    fallback: {origin_sa}
  - name: su-auto
    type: sudoku
    port: {p_m_su_auto}
    listen: 127.0.0.1
    key: "{server_pub_hex}"
    aead-method: aes-128-gcm
    table-type: up_ascii_down_entropy
    custom-table: xvxvppvv
    padding-min: 2
    padding-max: 7
    enable-pure-downlink: false
    disable-http-mask: false
    http-mask-mode: auto
    fallback: {origin_sa}
  - name: sn-v1
    type: snell
    port: {p_m_sn1}
    listen: 127.0.0.1
    psk: "ExampleSnellPskPlaceholder00"
    version: 1
    udp: false
  - name: sn-v3
    type: snell
    port: {p_m_sn3}
    listen: 127.0.0.1
    psk: "ExampleSnellPskPlaceholder00"
    version: 3
    udp: false
  - name: sn-v4
    type: snell
    port: {p_m_sn4}
    listen: 127.0.0.1
    psk: "ExampleSnellPskPlaceholder00"
    version: 4
    udp: false
  - name: sn-v6-shaped
    type: snell
    port: {p_m_sn6}
    listen: 127.0.0.1
    psk: "ExampleSnellPskPlaceholder00"
    version: 6
    udp: true
  - name: sn-v6-unshaped
    type: snell
    port: {p_m_sn6_un}
    listen: 127.0.0.1
    psk: "ExampleSnellPskPlaceholder00"
    version: 6
    mode: unshaped
    udp: false
"#
    );
    let mcfg_p = format!("{mdir}/config.yaml");
    std::fs::write(&mcfg_p, mcfg).unwrap();

    let scfg = serde_json::json!({
        "mode": "server",
        "local_port": p_s_auto,
        "fallback_address": origin_sa.to_string(),
        "suspicious_action": "fallback",
        "key": server_pub_hex,
        "aead": "aes-128-gcm",
        "padding_min": 2,
        "padding_max": 7,
        "ascii": "up_ascii_down_entropy",
        "custom_table": "xvxvppvv",
        "enable_pure_downlink": false,
        "multiplex": "off",
        "httpmask": { "disable": false, "mode": "auto" }
    });
    let scfg_p = format!("{mdir}/sudoku.json");
    std::fs::write(&scfg_p, serde_json::to_string_pretty(&scfg).unwrap()).unwrap();

    let mut m_child = std::process::Command::new(&mihomo_bin)
        .args(["-d", &mdir, "-f", &mcfg_p])
        .stdout(std::fs::File::create(format!("{mdir}/m.log")).unwrap())
        .stderr(std::fs::File::create(format!("{mdir}/m_err.log")).unwrap())
        .spawn()
        .unwrap();
    let mut s_child = std::process::Command::new(&sudoku_bin)
        .args(["-c", &scfg_p])
        .stdout(std::fs::File::create(format!("{mdir}/s.log")).unwrap())
        .stderr(std::fs::File::create(format!("{mdir}/s_err.log")).unwrap())
        .spawn()
        .unwrap();

    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", p_m_sn6_un)).is_ok()
            && std::net::TcpStream::connect(("127.0.0.1", p_s_auto)).is_ok()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let live_host_str = wg_live_sa.ip().to_string();
    let conf = format!(
        r#"[General]
http-port = 0
socks-port = 0

[Proxy]
Sudoku-Entropy-Mihomo = sudoku, 127.0.0.1, {p_m_su_leg}, key={client_split_key}, aead-method=aes-128-gcm, table-type=up_ascii_down_entropy, custom-table=xvxvppvv, padding-min=2, padding-max=7, enable-pure-downlink=false, http-mask=true, http-mask-mode=legacy, udp-relay=true
Sudoku-Entropy-Auto = sudoku, 127.0.0.1, {p_m_su_auto}, key={client_split_key}, aead-method=aes-128-gcm, table-type=up_ascii_down_entropy, custom-table=xvxvppvv, padding-min=2, padding-max=7, enable-pure-downlink=false, http-mask=true, http-mask-mode=legacy, udp-relay=true
Sudoku-Entropy-Official = sudoku, 127.0.0.1, {p_s_auto}, key={client_split_key}, aead-method=aes-128-gcm, table-type=up_ascii_down_entropy, custom-table=xvxvppvv, padding-min=2, padding-max=7, enable-pure-downlink=false, http-mask=true, http-mask-mode=legacy, udp-relay=true
Sudoku-Entropy-QuirkyV051 = sudoku, 127.0.0.1, {}, key={client_split_key}, aead-method=aes-128-gcm, table-type=up_ascii_down_entropy, custom-table=xvxvppvv, padding-min=2, padding-max=7, enable-pure-downlink=false, http-mask=true, http-mask-mode=legacy, udp-relay=true
Snell-v4-To-V1 = snell, 127.0.0.1, {p_m_sn1}, psk=ExampleSnellPskPlaceholder00, version=4, reuse=true, udp-relay=true
Snell-v4-To-V3 = snell, 127.0.0.1, {p_m_sn3}, psk=ExampleSnellPskPlaceholder00, version=4, reuse=true, udp-relay=true
Snell-v4-To-V4 = snell, 127.0.0.1, {p_m_sn4}, psk=ExampleSnellPskPlaceholder00, version=4, reuse=true, udp-relay=true
Snell-v4-To-V6Shaped = snell, 127.0.0.1, {p_m_sn6}, psk=ExampleSnellPskPlaceholder00, version=4, reuse=true, udp-relay=true
Snell-v4-To-V6Unshaped = snell, 127.0.0.1, {p_m_sn6_un}, psk=ExampleSnellPskPlaceholder00, version=4, reuse=true, udp-relay=true
WireGuard-Node = wireguard, 127.0.0.1, {}, section-name=WG4
WireGuard-Node-IPv6 = wireguard, {live_host_str}, {}, section-name=WG6

[WireGuard WG4]
private-key = {c_priv_b64}
public-key = {s_pub_b64}
pre-shared-key = {wg_psk_b64}
self-ip = 10.66.66.2
self-ip-v6 = fd00:6861:6a69:66::2
mtu = 1420

[WireGuard WG6]
private-key = {c_priv_b64}
public-key = {s_pub_b64}
pre-shared-key = {wg_psk_b64}
self-ip = 10.66.66.2
self-ip-v6 = fd00:6861:6a69:66::2
mtu = 1420
"#,
        su_quirky_sa.port(),
        wg_dead_v4_sa.port(),
        wg_live_sa.port(),
    );

    let engine = RuntimeEngine::new();
    engine.load_config(&conf).unwrap();
    let res = rt.block_on(engine.probe_all_nodes_latency_with_target(Some(&origin_sa.to_string())));

    // Verify UDP negative-cache on `Snell-v4-To-V4` (`udp: false` on Mihomo) returns `Unsupported` cleanly!
    let udp_err = rt
        .block_on(engine.open_outbound_udp("Snell-v4-To-V4", &ProxyTargetAddr::Ip(origin_sa)))
        .err()
        .expect("Snell server with udp=false must return Unsupported");
    assert_eq!(udp_err.kind(), std::io::ErrorKind::Unsupported);
    let t0 = Instant::now();
    let udp_err2 = rt
        .block_on(engine.open_outbound_udp("Snell-v4-To-V4", &ProxyTargetAddr::Ip(origin_sa)))
        .err()
        .unwrap();
    assert_eq!(udp_err2.kind(), std::io::ErrorKind::Unsupported);
    assert!(t0.elapsed() < Duration::from_millis(10));

    let _ = m_child.kill();
    let _ = m_child.wait();
    let _ = s_child.kill();
    let _ = s_child.wait();

    println!("=== ALL 11 REGRESSION NODES ===");
    for (k, v) in &res {
        println!("  {k}: {v}ms (ok={})", *v < LATENCY_TIMEOUT_MS);
    }
    for (k, v) in &res {
        assert!(
            *v < LATENCY_TIMEOUT_MS,
            "Node {k} FAILED latency probe ({v}ms); logs: {:?}",
            engine.recent_logs()
        );
    }
    assert_eq!(res.len(), 11);
}
