use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use hajimi_protocol::carriers::BoxedByteStream;
use hajimi_protocol::connector::ProxyTargetAddr;
use hajimi_protocol::snell::{
    dial_snell_smart_tcp_ext, dial_snell_smart_udp_ext, snell_derive_key16_for_flavor,
    SnellCompatFlavor, SNELL_CMD_CONNECT, SNELL_CMD_UDP,
};
use hajimi_protocol::udp_relay::AsyncUdpSession;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

fn inc_le_nonce(nonce: &mut [u8; 12]) {
    for b in nonce.iter_mut() {
        let (n, c) = b.overflowing_add(1);
        *b = n;
        if !c {
            break;
        }
    }
}

/// Spawns a real TCP+UoT mock Snell server speaking any of the 5 `Snell.cpp` `CompatMode`s
/// (`Standard`, `StandardZeroPad`, `Compat16Std32`, `Compat16Rfc16`, `Compat16Pool7`) to verify
/// zero-config auto-fallback & concurrent TCP+UDP learning!
async fn spawn_mock_compat_snell_server(
    psk: &'static str,
    flavor: SnellCompatFlavor,
    echo_tcp_sa: SocketAddr,
    echo_udp_sa: SocketAddr,
) -> SocketAddr {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sa = ln.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = ln.accept().await {
            tokio::spawn(async move {
                let mut salt = [0u8; 16];
                if s.read_exact(&mut salt).await.is_err() {
                    return;
                }
                let rx_key = snell_derive_key16_for_flavor(psk, &salt, flavor).unwrap();
                let rx_cipher = Aes128Gcm::new_from_slice(&rx_key).unwrap();
                let mut rx_nonce = [0u8; 12];

                let extended = matches!(
                    flavor,
                    SnellCompatFlavor::Standard | SnellCompatFlavor::StandardZeroPad
                );

                async fn read_one_frame(
                    s: &mut TcpStream,
                    cipher: &Aes128Gcm,
                    nonce: &mut [u8; 12],
                    extended: bool,
                ) -> Result<Vec<u8>, ()> {
                    if !extended {
                        let mut hdr = vec![0u8; 18];
                        s.read_exact(&mut hdr).await.map_err(|_| ())?;
                        cipher.decrypt_in_place(Nonce::from_slice(nonce), b"", &mut hdr).map_err(|_| ())?;
                        inc_le_nonce(nonce);
                        let plen = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
                        if plen == 0 {
                            return Ok(Vec::new());
                        }
                        let mut body = vec![0u8; plen + 16];
                        s.read_exact(&mut body).await.map_err(|_| ())?;
                        cipher.decrypt_in_place(Nonce::from_slice(nonce), b"", &mut body).map_err(|_| ())?;
                        inc_le_nonce(nonce);
                        Ok(body)
                    } else {
                        let mut hdr = vec![0u8; 23];
                        s.read_exact(&mut hdr).await.map_err(|_| ())?;
                        cipher.decrypt_in_place(Nonce::from_slice(nonce), b"", &mut hdr).map_err(|_| ())?;
                        inc_le_nonce(nonce);
                        if hdr[0] != 4 {
                            return Err(());
                        }
                        let pad = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                        let plen = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                        let body_ct_len = if plen > 0 { plen + 16 } else { 0 };
                        let mut raw = vec![0u8; pad + body_ct_len];
                        s.read_exact(&mut raw).await.map_err(|_| ())?;
                        let mut i = 0usize;
                        while i < pad.min(body_ct_len) {
                            raw.swap(i, pad + i);
                            i += 2;
                        }
                        if plen == 0 {
                            return Ok(Vec::new());
                        }
                        let mut ct = raw[pad..].to_vec();
                        cipher.decrypt_in_place(Nonce::from_slice(nonce), b"", &mut ct).map_err(|_| ())?;
                        inc_le_nonce(nonce);
                        Ok(ct)
                    }
                }

                async fn write_one_frame(
                    s: &mut TcpStream,
                    cipher: &Aes128Gcm,
                    nonce: &mut [u8; 12],
                    tx_salt: Option<&[u8; 16]>,
                    extended: bool,
                    plain: &[u8],
                ) -> Result<(), ()> {
                    let mut out = Vec::new();
                    if let Some(st) = tx_salt {
                        out.extend_from_slice(st);
                    }
                    if !extended {
                        let mut hdr = (plain.len() as u16).to_be_bytes().to_vec();
                        cipher.encrypt_in_place(Nonce::from_slice(nonce), b"", &mut hdr).map_err(|_| ())?;
                        inc_le_nonce(nonce);
                        out.extend_from_slice(&hdr);
                    } else {
                        let mut hdr = vec![4, 0, 0, 0, 0, (plain.len() >> 8) as u8, plain.len() as u8];
                        cipher.encrypt_in_place(Nonce::from_slice(nonce), b"", &mut hdr).map_err(|_| ())?;
                        inc_le_nonce(nonce);
                        out.extend_from_slice(&hdr);
                    }
                    if !plain.is_empty() {
                        let mut body = plain.to_vec();
                        cipher.encrypt_in_place(Nonce::from_slice(nonce), b"", &mut body).map_err(|_| ())?;
                        inc_le_nonce(nonce);
                        out.extend_from_slice(&body);
                    }
                    s.write_all(&out).await.map_err(|_| ())
                }

                let Ok(first) = read_one_frame(&mut s, &rx_cipher, &mut rx_nonce, extended).await else {
                    // Crucial: matches real Snell servers immediately closing TCP on AEAD failure!
                    let _ = s.shutdown().await;
                    return;
                };
                if first.len() < 3 || first[0] != 1 {
                    return;
                }
                let cmd = first[1];
                let tx_salt = [0xA5u8; 16];
                let tx_key = snell_derive_key16_for_flavor(psk, &tx_salt, flavor).unwrap();
                let tx_cipher = Aes128Gcm::new_from_slice(&tx_key).unwrap();
                let mut tx_nonce = [0u8; 12];

                if cmd == SNELL_CMD_CONNECT {
                    let cid_len = first[2] as usize;
                    let hlen = first[3 + cid_len] as usize;
                    let init_extra = &first[3 + cid_len + 1 + hlen + 2..];
                    let mut up = TcpStream::connect(echo_tcp_sa).await.unwrap();
                    if write_one_frame(&mut s, &tx_cipher, &mut tx_nonce, Some(&tx_salt), extended, &[0x00])
                        .await
                        .is_err()
                    {
                        return;
                    }
                    if !init_extra.is_empty() {
                        let _ = up.write_all(init_extra).await;
                    }
                    loop {
                        match read_one_frame(&mut s, &rx_cipher, &mut rx_nonce, extended).await {
                            Ok(pkt) if !pkt.is_empty() => {
                                let _ = up.write_all(&pkt).await;
                            }
                            _ => {
                                let _ = up.shutdown().await;
                                break;
                            }
                        }
                    }
                    let mut resp = Vec::new();
                    let _ = up.read_to_end(&mut resp).await;
                    for ch in resp.chunks(8192) {
                        let _ = write_one_frame(&mut s, &tx_cipher, &mut tx_nonce, None, extended, ch).await;
                    }
                    if extended {
                        let _ = write_one_frame(&mut s, &tx_cipher, &mut tx_nonce, None, true, &[]).await;
                    }
                    let _ = s.shutdown().await;
                } else if cmd == SNELL_CMD_UDP {
                    if write_one_frame(&mut s, &tx_cipher, &mut tx_nonce, Some(&tx_salt), extended, &[0x00])
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let usock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    while let Ok(pkt) = read_one_frame(&mut s, &rx_cipher, &mut rx_nonce, extended).await {
                        if pkt.len() < 9 || pkt[0] != 1 {
                            break;
                        }
                        let payload = if pkt[1] == 0 && pkt[2] == 4 {
                            &pkt[9..]
                        } else {
                            let hl = pkt[1] as usize;
                            &pkt[4 + hl..]
                        };
                        usock.send_to(payload, echo_udp_sa).await.unwrap();
                        let mut rbuf = [0u8; 2048];
                        let (rn, rpeer) = usock.recv_from(&mut rbuf).await.unwrap();
                        let IpAddr::V4(v4) = rpeer.ip() else { unreachable!() };
                        let mut uresp = vec![0x04];
                        uresp.extend_from_slice(&v4.octets());
                        uresp.extend_from_slice(&rpeer.port().to_be_bytes());
                        uresp.extend_from_slice(&rbuf[..rn]);
                        let _ = write_one_frame(&mut s, &tx_cipher, &mut tx_nonce, None, extended, &uresp).await;
                    }
                }
            });
        }
    });
    sa
}

#[tokio::test]
async fn test_official_snell_servers_and_all_5_compat_modes_e2e() {
    // Upstream TCP server that ONLY replies AFTER receiving full 32KB payload + client half-close (EOF)
    // OR replies immediately to HTTP GET! This strictly tests BOTH streaming AND `poll_shutdown` half-close!
    let tcp_up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_tcp_sa = tcp_up.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_up.accept().await {
            tokio::spawn(async move {
                let mut acc = Vec::new();
                let mut buf = [0u8; 8192];
                loop {
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    acc.extend_from_slice(&buf[..n]);
                    if acc.starts_with(b"HALF_CLOSE_TEST:") {
                        // Wait until client half-closes (`n == 0`)!
                        continue;
                    }
                    if acc.ends_with(b"\r\n\r\n") {
                        let body = vec![b'X'; 36_000];
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = s.write_all(head.as_bytes()).await;
                        let _ = s.write_all(&body).await;
                        let _ = s.shutdown().await;
                        return;
                    }
                }
                if acc.starts_with(b"HALF_CLOSE_TEST:") {
                    let mut reply = b"HALF_CLOSED_OK:".to_vec();
                    reply.extend_from_slice(&(acc.len() as u32).to_be_bytes());
                    let _ = s.write_all(&reply).await;
                    let _ = s.shutdown().await;
                }
            });
        }
    });

    let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_udp_sa = udp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
            let mut reply = b"UDP_ECHO:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = udp_echo.send_to(&reply, peer).await;
        }
    });

    // Part A: Test ALL 5 `Snell.cpp` `CompatMode`s with BOTH concurrent TCP (36KB + half-close) AND UDP!
    for flavor in [
        SnellCompatFlavor::Standard,
        SnellCompatFlavor::StandardZeroPad,
        SnellCompatFlavor::Compat16Std32,
        SnellCompatFlavor::Compat16Rfc16,
        SnellCompatFlavor::Compat16Pool7,
    ] {
        let srv_sa = spawn_mock_compat_snell_server(
            "SnellPSK-Hajimi-2026-TestKey",
            flavor,
            echo_tcp_sa,
            echo_udp_sa,
        )
        .await;

        // Fire TCP and UDP *concurrently* at t=0ms (before `SNELL_LEARNED_MODES` has cached anything!)
        let tcp_task = tokio::spawn(async move {
            let target = ProxyTargetAddr::Ip(echo_tcp_sa);
            let mut s = dial_snell_smart_tcp_ext(
                srv_sa,
                "SnellPSK-Hajimi-2026-TestKey",
                None,
                4,
                false,
                None,
                true,
                None,
                None,
                None,
                srv_sa.port(),
                &target,
                move || async move {
                    let t = TcpStream::connect(srv_sa).await?;
                    Ok(Box::new(t) as BoxedByteStream)
                },
            )
            .await
            .unwrap();
            let mut big_req = b"HALF_CLOSE_TEST:".to_vec();
            big_req.extend(vec![b'A'; 20_000]);
            s.write_all(&big_req).await.unwrap();
            s.shutdown().await.unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.unwrap();
            assert_eq!(&resp[..15], b"HALF_CLOSED_OK:");
            let echoed_len = u32::from_be_bytes(resp[15..19].try_into().unwrap());
            assert_eq!(echoed_len as usize, big_req.len());
        });

        let udp_task = tokio::spawn(async move {
            let sess = dial_snell_smart_udp_ext(
                srv_sa,
                "SnellPSK-Hajimi-2026-TestKey",
                None,
                4,
                false,
                None,
                None,
                None,
                None,
                srv_sa.port(),
                move || async move {
                    let t = TcpStream::connect(srv_sa).await?;
                    Ok(Box::new(t) as BoxedByteStream)
                },
            )
            .await
            .unwrap();
            let utarget = ProxyTargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), echo_udp_sa.port()));
            sess.send_to(b"COMPAT_UDP_PAYLOAD", &utarget).await.unwrap();
            let (rx, _) = sess.recv_from().await.unwrap();
            assert_eq!(rx, b"UDP_ECHO:COMPAT_UDP_PAYLOAD");
        });

        let (rt, ru) = tokio::time::timeout(Duration::from_secs(6), async { tokio::join!(tcp_task, udp_task) }).await.expect("compat tcp+udp timed out");
        rt.unwrap();
        ru.unwrap();
    }

    // Part B: Test real official Surge `snell-server` binaries (`v4.0.1`, `v4.1.1`, `v5.0.0`, `v5.0.1`, `v6.0.0`)
    let Some(base_dir) = std::env::var("SNELL_OFFICIAL_BINS_DIR").ok() else {
        return;
    };
    if !std::path::Path::new(&format!("{base_dir}/v6.0.0/snell-server")).exists() {
        return;
    }

    let official_cases = [
        ("v4.0.1", 4u8, None, None, None, 39211u16),
        ("v4.1.1", 4u8, None, None, None, 39212u16),
        ("v4.1.1-http-uri", 4u8, None, Some("http"), Some("/custom-obfs"), 39213u16),
        ("v5.0.0", 5u8, None, None, None, 39214u16),
        ("v5.0.1", 5u8, None, None, None, 39215u16),
        ("v5.0.1-http", 5u8, None, Some("http"), Some("/v5-path"), 39216u16),
        ("v6.0.0-default", 6u8, Some("default"), None, None, 39217u16),
        ("v6.0.0-unshaped", 6u8, Some("unshaped"), None, None, 39218u16),
        ("v6.0.0-raw", 6u8, Some("unsafe-raw"), None, None, 39219u16),
    ];

    for (label, ver, v6_mode, obfs_opt, obfs_uri, port) in official_cases {
        let bin_ver = label.split('-').next().unwrap();
        let bin_path = format!("{base_dir}/{bin_ver}/snell-server");
        let cfg_path = format!("{base_dir}/e2e_{label}.conf");
        let mut cfg = format!(
            "[snell-server]\nlisten = 127.0.0.1:{port}\npsk = SnellPSK-Hajimi-2026-TestKey\nipv6 = false\n"
        );
        if let Some(ob) = obfs_opt {
            cfg.push_str(&format!("obfs = {ob}\n"));
        }
        if let Some(m) = v6_mode {
            cfg.push_str(&format!("mode = {m}\n"));
        }
        std::fs::write(&cfg_path, &cfg).unwrap();

        let mut child = Command::new(&bin_path)
            .args(["-c", &cfg_path])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(220)).await;

        let srv_sa: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let target = ProxyTargetAddr::Ip(echo_tcp_sa);

        // 1. Multi-frame 36 KB HTTP response over Snell
        let mut s1 = dial_snell_smart_tcp_ext(
            srv_sa,
            "SnellPSK-Hajimi-2026-TestKey",
            None,
            ver,
            false,
            v6_mode,
            true,
            obfs_opt,
            Some("www.bing.com"),
            obfs_uri,
            port,
            &target,
            move || async move {
                let t = TcpStream::connect(srv_sa).await?;
                Ok(Box::new(t) as BoxedByteStream)
            },
        )
        .await
        .unwrap();
        s1.write_all(b"GET /large HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        s1.flush().await.unwrap();
        let mut resp1 = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s1.read_to_end(&mut resp1))
            .await
            .unwrap_or_else(|_| panic!("{label}: 36KB read timed out"))
            .unwrap();
        assert!(resp1.len() > 36_000, "{label}: expected >36KB, got {}", resp1.len());

        // 2. Client write + `shutdown()` half-close test (`HALF_CLOSE_TEST:`)
        let mut s2 = dial_snell_smart_tcp_ext(
            srv_sa,
            "SnellPSK-Hajimi-2026-TestKey",
            None,
            ver,
            false,
            v6_mode,
            true,
            obfs_opt,
            Some("www.bing.com"),
            obfs_uri,
            port,
            &target,
            move || async move {
                let t = TcpStream::connect(srv_sa).await?;
                Ok(Box::new(t) as BoxedByteStream)
            },
        )
        .await
        .unwrap();
        s2.write_all(b"HALF_CLOSE_TEST:1234567890").await.unwrap();
        s2.shutdown().await.unwrap();
        let mut resp2 = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s2.read_to_end(&mut resp2))
            .await
            .unwrap_or_else(|_| panic!("{label}: half-close read timed out"))
            .unwrap();
        assert_eq!(&resp2[..15], b"HALF_CLOSED_OK:", "{label}: half-close failed");

        // 3. UDP datagram roundtrip over Snell
        let usess = dial_snell_smart_udp_ext(
            srv_sa,
            "SnellPSK-Hajimi-2026-TestKey",
            None,
            ver,
            false,
            v6_mode,
            obfs_opt,
            Some("www.bing.com"),
            obfs_uri,
            port,
            move || async move {
                let t = TcpStream::connect(srv_sa).await?;
                Ok(Box::new(t) as BoxedByteStream)
            },
        )
        .await
        .unwrap();
        let utarget = ProxyTargetAddr::Ip(echo_udp_sa);
        usess.send_to(b"OFFICIAL_UDP_PING", &utarget).await.unwrap();
        let (urx, _) = tokio::time::timeout(Duration::from_secs(2), usess.recv_from())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(urx, b"UDP_ECHO:OFFICIAL_UDP_PING", "{label}: UDP mismatch");

        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&cfg_path);
    }
}
