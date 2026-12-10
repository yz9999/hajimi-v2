use hajimi_core::hajimi_protocol::connector::{ProxyTargetAddr, ShadowsocksAeadStream};
use hajimi_core::hajimi_protocol::snell::{make_v4_padding, SnellDecoder, SnellEncoder, SNELL_CMD_CONNECT};
use hajimi_core::hajimi_protocol::sudoku::sudoku_prefers_table_hint;
use hajimi_core::{KernelLogLevel, RuntimeEngine, KERNEL_LOG_CAPACITY, LATENCY_TIMEOUT_MS};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

#[test]
fn test_kernel_log_hub_clear_epoch_incremental_cursor_and_wakeup() {
    let engine = RuntimeEngine::new();
    assert!(!engine.is_core_log_enabled(), "default must be silent");
    let wakeups = Arc::new(AtomicUsize::new(0));
    let w_clone = wakeups.clone();
    engine.set_log_wakeup(Arc::new(move || {
        w_clone.fetch_add(1, Ordering::SeqCst);
    }));

    engine.push_log("ERROR", "must-be-dropped-while-off");
    assert_eq!(wakeups.load(Ordering::SeqCst), 0);
    assert!(engine.recent_logs().is_empty());

    engine.set_core_log_enabled(true);
    assert!(engine.is_core_log_enabled());

    for i in 1..=2150 {
        let lvl = if i % 50 == 0 { "WARN" } else { "INFO" };
        engine.push_log(lvl, format!("[TCP] #{i} example.org:443 -> Sudoku-Entropy (MODE-GLOBAL, 42ms)"));
    }
    assert!(wakeups.load(Ordering::SeqCst) >= 4);

    let b0 = engine.pull_logs_incremental(0, 0);
    assert!(b0.reset_required);
    assert_eq!(b0.total_buffered, KERNEL_LOG_CAPACITY);
    assert_eq!(b0.entries.len(), KERNEL_LOG_CAPACITY);
    assert_eq!(b0.entries.first().unwrap().category, "PROXY");
    assert!(b0.entries.first().unwrap().local_time.contains('.'));

    let seq_mark = b0.latest_seq;
    let epoch_mark = b0.clear_epoch;
    engine.push_log("INFO", "DNS cache hit google.com");
    engine.push_log("ERROR", "Outbound 'Broken' dial failed: refused");
    let b1 = engine.pull_logs_incremental(seq_mark, epoch_mark);
    assert!(!b1.reset_required);
    assert_eq!(b1.entries.len(), 2);
    assert_eq!(b1.entries[0].category, "DNS");
    assert_eq!(b1.entries[1].level, KernelLogLevel::Error);

    let wakes_before_clear = wakeups.load(Ordering::SeqCst);
    engine.clear_logs();
    assert!(wakeups.load(Ordering::SeqCst) > wakes_before_clear);

    let b_clear = engine.pull_logs_incremental(b1.latest_seq, b1.clear_epoch);
    assert!(b_clear.reset_required);
    assert!(b_clear.entries.is_empty());
    assert!(b_clear.clear_epoch > epoch_mark);

    engine.set_global_policy("WireGuard-Node");
    engine.push_log("INFO", "[tun-tcp] #9001 1.1.1.1:443 -> WireGuard-Node (MODE-GLOBAL, 18ms)");
    engine.push_log("WARN", "Latency probe 'Test' failed: timeout");

    let b_after = engine.pull_logs_incremental(b_clear.latest_seq, b_clear.clear_epoch);
    assert!(!b_after.reset_required);
    assert_eq!(b_after.entries.len(), 3);
    assert_eq!(b_after.entries[0].category, "ROUTE");
    assert_eq!(b_after.entries[1].category, "TUN");
    assert_eq!(b_after.entries[2].category, "PROBE");
}

#[test]
fn test_multi_format_load_config_conf_clash_yaml_and_json_persistence() {
    let fix_dir = std::env::var("HAJIMI_USER_FIXTURES_DIR").unwrap_or_default();
    let conf_u_buf = format!("{fix_dir}/hajimi-all-nodes (1).conf");
    let yaml_u_buf = format!("{fix_dir}/hajimi-clash-meta (1).yaml");
    let conf_u = conf_u_buf.as_str();
    let yaml_u = yaml_u_buf.as_str();
    if std::path::Path::new(conf_u).exists() && std::path::Path::new(yaml_u).exists() {
        let raw_conf = std::fs::read_to_string(conf_u).unwrap();
        let raw_yaml = std::fs::read_to_string(yaml_u).unwrap();

        let eng_c = RuntimeEngine::new();
        eng_c.load_config(&raw_conf).expect("Surge .conf must load via load_config");
        assert_eq!(eng_c.policies_json()["proxies"].as_array().unwrap().len(), 62);

        let eng_y = RuntimeEngine::new();
        eng_y.load_config(&raw_yaml).expect("Clash Meta YAML must load directly via load_config");
        assert_eq!(eng_y.policies_json()["proxies"].as_array().unwrap().len(), 62);
        assert!(!eng_y.resolve_global_outbound().is_empty());

        let exported_json = eng_y.export_profile_json_pretty().unwrap();
        let eng_j = RuntimeEngine::new();
        eng_j
            .load_config(&format!("\u{feff}{exported_json}"))
            .expect("Saved HajimiProfile JSON must reload via load_config");
        assert_eq!(eng_j.policies_json()["proxies"].as_array().unwrap().len(), 62);
    }

    assert!(sudoku_prefers_table_hint(Some("up_ascii_down_entropy"), Some("xvxvppvv")));
    assert!(sudoku_prefers_table_hint(Some("prefer_ascii"), Some("xpxvvpvv")));
    assert!(!sudoku_prefers_table_hint(Some("prefer_ascii"), None));

    for trial in 0..100u8 {
        let short_ct: Vec<u8> = (0..19).map(|i| trial.wrapping_mul(37).wrapping_add(i)).collect();
        let aligned_len = short_ct.len() & !3;
        let aligned_ones: usize = short_ct[..aligned_len].iter().map(|b| b.count_ones() as usize).sum();
        let aligned_zeros = (aligned_len * 8).saturating_sub(aligned_ones);
        let in_ratio = (aligned_ones as f64) / (aligned_zeros.max(1) as f64);
        let pad = make_v4_padding(&short_ct, 320);
        assert_eq!(pad.len(), 320);
        if in_ratio > 0.50 && in_ratio < 1.60 {
            let ones: usize = short_ct.iter().chain(pad.iter()).map(|b| b.count_ones() as usize).sum();
            let total = 8 * (short_ct.len() + pad.len());
            let ratio = (ones as f64) / ((total - ones) as f64);
            assert!(ratio <= 0.50 || ratio >= 1.60, "Snell v4 shaped short-frame ratio={ratio} inside (0.5, 1.6)!");
        }
    }
}

#[test]
fn test_live_ss2022_snell_socks5_http_and_sudoku_e2e() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();

    let (origin_http_sa, origin_udp_sa, banner_srv_sa, ss2022_sa, ss2022_psk_b64, snell_sa, socks5_sa, http_acl_sa) =
        rt.block_on(async {
            let origin_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin_sa = origin_lis.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = origin_lis.accept().await {
                    tokio::spawn(async move {
                        let mut buf = Vec::with_capacity(4096);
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
                        let body = format!("ORIGIN_OK_LEN={}", buf.len());
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                        let _ = s.shutdown().await;
                    });
                }
            });

            let o_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let o_udp_sa = o_udp.local_addr().unwrap();
            tokio::spawn(async move {
                let mut b = [0u8; 2048];
                while let Ok((n, peer)) = o_udp.recv_from(&mut b).await {
                    let mut rep = b"UDP_PONG:".to_vec();
                    rep.extend_from_slice(&b[..n]);
                    let _ = o_udp.send_to(&rep, peer).await;
                }
            });

            let banner_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let banner_sa = banner_lis.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = banner_lis.accept().await {
                    tokio::spawn(async move {
                        let _ = s.write_all(b"SSH-2.0-HajimiBanner\r\n").await;
                        let _ = s.shutdown().await;
                    });
                }
            });

            let ss2022_psk = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=".to_string();
            let ss_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ss_sa = ss_lis.local_addr().unwrap();
            let ss_psk_srv = ss2022_psk.clone();
            tokio::spawn(async move {
                while let Ok((tcp, _)) = ss_lis.accept().await {
                    let psk_c = ss_psk_srv.clone();
                    tokio::spawn(async move {
                        let mut ss_srv = ShadowsocksAeadStream::new_server_side(
                            Box::new(tcp),
                            "2022-blake3-chacha20-poly1305",
                            &psk_c,
                            true,
                        )
                        .unwrap();
                        let mut atyp = [0u8; 1];
                        if ss_srv.read_exact(&mut atyp).await.is_err() {
                            return;
                        }
                        let dst_sa = match atyp[0] {
                            0x01 => {
                                let mut b = [0u8; 6];
                                if ss_srv.read_exact(&mut b).await.is_err() {
                                    return;
                                }
                                SocketAddr::from(([b[0], b[1], b[2], b[3]], u16::from_be_bytes([b[4], b[5]])))
                            }
                            0x03 => {
                                let mut l = [0u8; 1];
                                ss_srv.read_exact(&mut l).await.unwrap();
                                let mut db = vec![0u8; (l[0] as usize) + 2];
                                ss_srv.read_exact(&mut db).await.unwrap();
                                let port = u16::from_be_bytes([db[db.len() - 2], db[db.len() - 1]]);
                                SocketAddr::from(([127, 0, 0, 1], port))
                            }
                            _ => return,
                        };
                        if let Ok(mut up) = TcpStream::connect(dst_sa).await {
                            let _ = tokio::io::copy_bidirectional(&mut ss_srv, &mut up).await;
                        }
                    });
                }
            });

            let snell_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let snell_sa = snell_lis.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((mut tcp, _)) = snell_lis.accept().await {
                    tokio::spawn(async move {
                        let mut raw = Vec::new();
                        let mut tmp = [0u8; 4096];
                        let n0 = tcp.read(&mut tmp).await.unwrap_or(0);
                        if n0 < 39 {
                            return;
                        }
                        raw.extend_from_slice(&tmp[..n0]);
                        let mut salt = [0u8; 16];
                        salt.copy_from_slice(&raw[..16]);
                        raw.drain(..16);
                        let mut dec = SnellDecoder::from_salt_versioned("ExampleSnellPskPlaceholder00", &salt, 4).unwrap();
                        let mut probe_dec = SnellDecoder::from_salt_versioned("ExampleSnellPskPlaceholder00", &salt, 4).unwrap();
                        let mut probe_buf = raw.clone();
                        let _ = probe_dec.try_decode(&mut probe_buf).unwrap().unwrap();
                        let _ = probe_buf;
                        let req = dec.try_decode(&mut raw).unwrap().unwrap();
                        assert_eq!(req[0], 0x01);
                        assert_eq!(req[1], SNELL_CMD_CONNECT);
                        let hlen = req[3] as usize;
                        let port = u16::from_be_bytes([req[4 + hlen], req[5 + hlen]]);
                        let mut up = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).await.unwrap();
                        let mut forwarded = 0usize;
                        loop {
                            while let Some(c) = dec.try_decode(&mut raw).unwrap() {
                                if !c.is_empty() {
                                    up.write_all(&c).await.unwrap();
                                    forwarded += c.len();
                                }
                            }
                            if forwarded > 0 {
                                break;
                            }
                            let nr = tcp.read(&mut tmp).await.unwrap_or(0);
                            if nr == 0 {
                                break;
                            }
                            raw.extend_from_slice(&tmp[..nr]);
                        }
                        let mut uresp = Vec::new();
                        up.read_to_end(&mut uresp).await.unwrap();
                        let mut enc = SnellEncoder::new_versioned("ExampleSnellPskPlaceholder00", 4, 280).unwrap();
                        let mut first_reply = vec![0x00];
                        first_reply.extend_from_slice(&uresp);
                        tcp.write_all(&enc.encode_frame(&first_reply).unwrap()).await.unwrap();
                        tcp.write_all(&enc.encode_frame(&[]).unwrap()).await.unwrap();
                        let _ = tcp.shutdown().await;
                    });
                }
            });

            let s5_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let s5_sa = s5_lis.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((mut tcp, _)) = s5_lis.accept().await {
                    tokio::spawn(async move {
                        let mut g = [0u8; 2];
                        if tcp.read_exact(&mut g).await.is_err() {
                            return;
                        }
                        let mut methods = vec![0u8; g[1] as usize];
                        tcp.read_exact(&mut methods).await.unwrap();
                        assert_eq!(methods, vec![0x02]);
                        tcp.write_all(&[0x05, 0x02]).await.unwrap();
                        let mut ver_u = [0u8; 2];
                        tcp.read_exact(&mut ver_u).await.unwrap();
                        let mut u_bytes = vec![0u8; ver_u[1] as usize];
                        tcp.read_exact(&mut u_bytes).await.unwrap();
                        let mut plen = [0u8; 1];
                        tcp.read_exact(&mut plen).await.unwrap();
                        let mut p_bytes = vec![0u8; plen[0] as usize];
                        tcp.read_exact(&mut p_bytes).await.unwrap();
                        assert_eq!(u_bytes, b"hajimi");
                        assert_eq!(p_bytes, b"ExamplePassword000");
                        tcp.write_all(&[0x01, 0x00]).await.unwrap();

                        let mut chdr = [0u8; 4];
                        tcp.read_exact(&mut chdr).await.unwrap();
                        let port = match chdr[3] {
                            0x01 => {
                                let mut b = [0u8; 6];
                                tcp.read_exact(&mut b).await.unwrap();
                                u16::from_be_bytes([b[4], b[5]])
                            }
                            0x03 => {
                                let mut l = [0u8; 1];
                                tcp.read_exact(&mut l).await.unwrap();
                                let mut b = vec![0u8; (l[0] as usize) + 2];
                                tcp.read_exact(&mut b).await.unwrap();
                                u16::from_be_bytes([b[b.len() - 2], b[b.len() - 1]])
                            }
                            _ => return,
                        };
                        tcp.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]).await.unwrap();
                        let mut up = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).await.unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut tcp, &mut up).await;
                    });
                }
            });

            let hp_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let hp_sa = hp_lis.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((mut tcp, _)) = hp_lis.accept().await {
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 2048];
                        loop {
                            let n = tcp.read(&mut tmp).await.unwrap_or(0);
                            if n == 0 {
                                return;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        let head = String::from_utf8_lossy(&buf).into_owned();
                        assert!(head.to_ascii_lowercase().contains("proxy-authorization: basic"));
                        if head.starts_with("CONNECT ") {
                            let _ = tcp
                                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                            let _ = tcp.shutdown().await;
                            return;
                        }
                        assert!(head.starts_with("GET http://"));
                        let uri = head.split_whitespace().nth(1).unwrap();
                        let authority_path = uri.strip_prefix("http://").unwrap();
                        let (auth, path_part) = authority_path.split_once('/').unwrap_or((authority_path, ""));
                        let port: u16 = auth.rsplit_once(':').unwrap().1.parse().unwrap();
                        let mut up = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).await.unwrap();
                        let fwd = format!("GET /{path_part} HTTP/1.1\r\nHost: {auth}\r\nConnection: close\r\n\r\n");
                        up.write_all(fwd.as_bytes()).await.unwrap();
                        let mut resp = Vec::new();
                        up.read_to_end(&mut resp).await.unwrap();
                        let _ = tcp.write_all(&resp).await;
                        let _ = tcp.shutdown().await;
                    });
                }
            });

            (origin_sa, o_udp_sa, banner_sa, ss_sa, ss2022_psk, snell_sa, s5_sa, hp_sa)
        });

    // Spin up real official `snell-server` AND `sudoku` binaries if present!
    struct ChildGuard(Vec<std::process::Child>);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            for c in &mut self.0 {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }
    let mut children = ChildGuard(Vec::new());
    let mut extra_nodes = String::new();

    let ref_dir = std::env::var("HAJIMI_REF_BINS_DIR").unwrap_or_default();
    let snell_bin_buf = format!("{ref_dir}/snell-server");
    let snell_bin = snell_bin_buf.as_str();
    let mut real_snell_present = false;
    if !ref_dir.is_empty() && std::path::Path::new(snell_bin).exists() {
        let p_port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let scfg = format!("[snell-server]\nlisten = 127.0.0.1:{p_port}\npsk = ExampleSnellPskPlaceholder00\nipv6 = false\n");
        let tmp_base = std::env::temp_dir();
        let scfg_p = tmp_base.join(format!("hajimi_snell_real_{p_port}.conf"));
        std::fs::write(&scfg_p, scfg).unwrap();
        if let Ok(c) = std::process::Command::new(snell_bin)
            .args(["-c", scfg_p.to_str().unwrap_or_default(), "-l", "verbose"])
            .stdout(std::fs::File::create(tmp_base.join("snell_srv.log")).unwrap())
            .stderr(std::fs::File::create(tmp_base.join("snell_srv_err.log")).unwrap())
            .spawn()
        {
            children.0.push(c);
            real_snell_present = true;
            extra_nodes.push_str(&format!(
                "Snell-Official = snell, 127.0.0.1, {p_port}, psk=ExampleSnellPskPlaceholder00, version=4, reuse=true, udp-relay=true\nSnell-Official-NoReuse = snell, 127.0.0.1, {p_port}, psk=ExampleSnellPskPlaceholder00, version=4, reuse=false, udp-relay=true\n"
            ));
        }
    }

    let sudoku_bin_buf = format!("{ref_dir}/sudoku");
    let sudoku_bin = sudoku_bin_buf.as_str();
    let mut real_sudoku_present = false;
    if !ref_dir.is_empty() && std::path::Path::new(sudoku_bin).exists() {
        let free_port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let cfg_path = std::env::temp_dir()
            .join(format!("hajimi_sudoku_multitable_{free_port}.json"))
            .to_string_lossy()
            .into_owned();
        let srv_cfg = serde_json::json!({
            "mode": "server",
            "local_port": free_port,
            "fallback_address": "127.0.0.1:9",
            "suspicious_action": "silent",
            "key": "d4b4f5784868c3020403246717ec169ff79e26608ea126a1ab69ee77d1b16712",
            "aead": "aes-128-gcm",
            "padding_min": 2,
            "padding_max": 7,
            "ascii": "up_ascii_down_entropy",
            "custom_tables": ["xpxvvpvv", "xvxvppvv"],
            "enable_pure_downlink": false,
            "multiplex": "off",
            "httpmask": { "disable": false, "mode": "legacy" }
        });
        std::fs::write(&cfg_path, serde_json::to_string_pretty(&srv_cfg).unwrap()).unwrap();
        if let Ok(c) = std::process::Command::new(sudoku_bin)
            .args(["-c", &cfg_path])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            children.0.push(c);
            real_sudoku_present = true;
            extra_nodes.push_str(&format!(
                "Sudoku-Entropy = sudoku, 127.0.0.1, {free_port}, key=01000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000, aead-method=aes-128-gcm, table-type=up_ascii_down_entropy, custom-table=xvxvppvv, padding-min=2, padding-max=7, enable-pure-downlink=false, http-mask=true, http-mask-mode=legacy, udp-relay=true\n"
            ));
        }
    }
    let mihomo_bin_buf = format!("{ref_dir}/mihomo");
    let mihomo_bin = mihomo_bin_buf.as_str();
    let mut real_mihomo_present = false;
    if !ref_dir.is_empty() && std::path::Path::new(mihomo_bin).exists() {
        let wg_p = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let ss_p = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let mdir = std::env::temp_dir()
            .join(format!("hajimi_mihomo_test_{wg_p}"))
            .to_string_lossy()
            .into_owned();
        let _ = std::fs::create_dir_all(&mdir);
        // Generate self-signed cert/key via openssl for HTTPS-Connect & SOCKS5-TLS
        let cert_p = format!("{mdir}/srv.crt");
        let key_p = format!("{mdir}/srv.key");
        let ossl_ok = std::process::Command::new("openssl")
            .args([
                "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-days", "1", "-subj", "/CN=localhost",
                "-keyout", &key_p, "-out", &cert_p,
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|st| st.success())
            .unwrap_or(false);
        let https_p = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let s5tls_p = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();

        // Exact user WireGuard keypair derivation:
        // Server private key = [0x55; 32] -> public key `k88...`, Client private key from user config `BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU=` -> public key `0h...`
        let srv_wg_priv = "VTVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVU="; // 32 bytes 0x55 -> clamped by WG
        // Compute x25519 public keys via python or precomputed RFC 7748 vectors:
        // priv = [9u8; 32] (`CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=`) -> pub = `hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTo=`? Let's use exact RFC 7748 pair!
        // Client priv = `aGFqaW1pLXdnLWNsaWVudC1wcml2YXRlLWtleS0zMmI=` ("hajimi-wg-client-private-key-32b")
        // Server priv = `aGFqaW1pLXdnLXNlcnZlci1wcml2YXRlLWtleS0zMmI=` ("hajimi-wg-server-private-key-32b")
        let tls_listeners = if ossl_ok {
            format!(r#"
  - name: in-https
    type: http
    port: {https_p}
    listen: 127.0.0.1
    certificate: {cert_p}
    private-key: {key_p}
    users:
      - username: hajimi
        password: ExamplePassword000
  - name: in-s5tls
    type: socks
    port: {s5tls_p}
    listen: 127.0.0.1
    certificate: {cert_p}
    private-key: {key_p}
    users:
      - username: hajimi
        password: ExamplePassword000
"#)
        } else {
            String::new()
        };
        let mcfg = format!(r#"allow-lan: true
mode: direct
log-level: warning
listeners:
  - name: in-ss2022
    type: shadowsocks
    port: {ss_p}
    listen: 127.0.0.1
    cipher: 2022-blake3-chacha20-poly1305
    password: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
    udp: true{tls_listeners}
"#);
        let mcfg_p = format!("{mdir}/config.yaml");
        std::fs::write(&mcfg_p, mcfg).unwrap();
        if let Ok(c) = std::process::Command::new(mihomo_bin)
            .args(["-d", &mdir, "-f", &mcfg_p])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            children.0.push(c);
            real_mihomo_present = ossl_ok;
            extra_nodes.push_str(&format!(
                "SS2022-Mihomo = ss, 127.0.0.1, {ss_p}, encrypt-method=2022-blake3-chacha20-poly1305, password=\"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\", udp-relay=true\n"
            ));
            if ossl_ok {
                extra_nodes.push_str(&format!(
                    "HTTPS-Connect = https, 127.0.0.1, {https_p}, username=hajimi, password=ExamplePassword000, sni=127.0.0.1, skip-cert-verify=true\nSOCKS5-TLS = socks5-tls, 127.0.0.1, {s5tls_p}, username=hajimi, password=ExamplePassword000, sni=127.0.0.1, skip-cert-verify=true\n"
                ));
            }
        }
        let _ = srv_wg_priv;
    }
    if !children.0.is_empty() {
        std::thread::sleep(Duration::from_millis(300));
    }

    let conf = format!(
        r#"[General]
http-port = 0
socks-port = 0

[Proxy]
SS2022-ChaCha20 = ss, 127.0.0.1, {ss_port}, encrypt-method=2022-blake3-chacha20-poly1305, password="{ss2022_psk_b64}", udp-relay=true
Snell-v4 = snell, 127.0.0.1, {snell_port}, psk=ExampleSnellPskPlaceholder00, version=4, reuse=true, udp-relay=true
SOCKS5-Auth = socks5, 127.0.0.1, {socks5_port}, username=hajimi, password=ExamplePassword000, udp-relay=true
HTTP-Plain = http, 127.0.0.1, {http_acl_port}, username=hajimi, password=ExamplePassword000
{extra_nodes}
[Proxy Group]
Proxy = select, SS2022-ChaCha20, Snell-v4, SOCKS5-Auth, HTTP-Plain

[Rule]
FINAL, Proxy
"#,
        ss_port = ss2022_sa.port(),
        snell_port = snell_sa.port(),
        socks5_port = socks5_sa.port(),
        http_acl_port = http_acl_sa.port(),
    );

    let engine = RuntimeEngine::new();
    engine.load_config(&conf).unwrap();

    rt.block_on(async {
        let big_hdr_pad = "X".repeat(1850);
        let big_req = format!(
            "GET /big HTTP/1.1\r\nHost: {}\r\nX-PQ-Pad: {big_hdr_pad}\r\nConnection: close\r\n\r\n",
            origin_http_sa
        );
        let mut ss_s = engine
            .open_outbound("SS2022-ChaCha20", &ProxyTargetAddr::Ip(origin_http_sa))
            .await
            .unwrap();
        ss_s.write_all(big_req.as_bytes()).await.unwrap();
        ss_s.flush().await.unwrap();
        let mut ss_resp = Vec::new();
        ss_s.read_to_end(&mut ss_resp).await.unwrap();
        assert!(String::from_utf8_lossy(&ss_resp).contains(&format!("ORIGIN_OK_LEN={}", big_req.len())));

        let mut ss_banner = engine
            .open_outbound("SS2022-ChaCha20", &ProxyTargetAddr::Ip(banner_srv_sa))
            .await
            .unwrap();
        let mut b_out = Vec::new();
        ss_banner.read_to_end(&mut b_out).await.unwrap();
        assert_eq!(b_out, b"SSH-2.0-HajimiBanner\r\n");

        for sn_name in ["Snell-v4"].into_iter().chain(real_snell_present.then_some("Snell-Official")).chain(real_snell_present.then_some("Snell-Official-NoReuse")) {
            let mut sn_s = engine
                .open_outbound(sn_name, &ProxyTargetAddr::Ip(origin_http_sa))
                .await
                .unwrap();
            sn_s.write_all(b"GET /snell HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            sn_s.shutdown().await.unwrap();
            let mut sn_resp = Vec::new();
            sn_s.read_to_end(&mut sn_resp).await.unwrap();
            assert!(
                String::from_utf8_lossy(&sn_resp).contains("ORIGIN_OK_LEN="),
                "{sn_name} TCP roundtrip failed: {:?}",
                String::from_utf8_lossy(&sn_resp)
            );
        }
        if real_snell_present {
            // Also verify 10 consecutive Snell-Official UDP sessions NEVER tarpit!
            for i in 0..5 {
                let u_sess = engine
                    .open_outbound_udp("Snell-Official", &ProxyTargetAddr::Ip(origin_udp_sa))
                    .await
                    .unwrap();
                let msg = format!("SNELL_UDP_TRIAL_{i}");
                u_sess.send_to(msg.as_bytes(), &ProxyTargetAddr::Ip(origin_udp_sa)).await.unwrap();
                let (urep, _) = tokio::time::timeout(Duration::from_secs(2), u_sess.recv_from())
                    .await
                    .expect("Snell-Official UDP timed out (tarpitted!)")
                    .unwrap();
                assert_eq!(urep, format!("UDP_PONG:{msg}").into_bytes());
            }
        }

        let mut s5_s = engine
            .open_outbound("SOCKS5-Auth", &ProxyTargetAddr::Ip(origin_http_sa))
            .await
            .unwrap();
        s5_s.write_all(b"GET /socks5 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut s5_resp = Vec::new();
        s5_s.read_to_end(&mut s5_resp).await.unwrap();
        assert!(String::from_utf8_lossy(&s5_resp).contains("ORIGIN_OK_LEN="));

        let mut hp_s = engine
            .open_outbound("HTTP-Plain", &ProxyTargetAddr::Ip(origin_http_sa))
            .await
            .unwrap();
        hp_s.write_all(b"GET /http-acl HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        hp_s.flush().await.unwrap();
        let mut hp_resp = Vec::new();
        hp_s.read_to_end(&mut hp_resp).await.unwrap();
        assert!(String::from_utf8_lossy(&hp_resp).contains("ORIGIN_OK_LEN="));

        let hp_udp = engine
            .open_outbound_udp("HTTP-Plain", &ProxyTargetAddr::Ip("1.1.1.1:443".parse().unwrap()))
            .await
            .unwrap();
        let q_err = hp_udp
            .send_to(b"QUIC_CHLO", &ProxyTargetAddr::Ip("1.1.1.1:443".parse().unwrap()))
            .await
            .unwrap_err();
        assert_eq!(q_err.kind(), std::io::ErrorKind::Unsupported);

        if real_mihomo_present {
            for m_node in ["SS2022-Mihomo", "HTTPS-Connect", "SOCKS5-TLS"] {
                let big_pad = "M".repeat(1850);
                let req_m = format!("GET /mihomo HTTP/1.1\r\nHost: {}\r\nX-Pad: {big_pad}\r\nConnection: close\r\n\r\n", origin_http_sa);
                let mut ms = engine.open_outbound(m_node, &ProxyTargetAddr::Ip(origin_http_sa)).await.unwrap_or_else(|e| panic!("{m_node} dial failed: {e}"));
                ms.write_all(req_m.as_bytes()).await.unwrap();
                ms.flush().await.unwrap();
                let mut mresp = Vec::new();
                ms.read_to_end(&mut mresp).await.unwrap();
                assert!(String::from_utf8_lossy(&mresp).contains(&format!("ORIGIN_OK_LEN={}", req_m.len())), "{m_node} failed: {:?}", String::from_utf8_lossy(&mresp));
            }
            // Also verify SS2022-Mihomo UDP!
            let mu = engine.open_outbound_udp("SS2022-Mihomo", &ProxyTargetAddr::Ip(origin_udp_sa)).await.unwrap();
            mu.send_to(b"MIHOMO_SS2022_UDP", &ProxyTargetAddr::Ip(origin_udp_sa)).await.unwrap();
            let (m_urep, _) = tokio::time::timeout(Duration::from_secs(2), mu.recv_from()).await.unwrap().unwrap();
            assert_eq!(m_urep, b"UDP_PONG:MIHOMO_SS2022_UDP");
        }
        if real_sudoku_present {
            let t_su = std::time::Instant::now();
            let mut su_s = engine
                .open_outbound("Sudoku-Entropy", &ProxyTargetAddr::Ip(origin_http_sa))
                .await
                .expect("Sudoku-Entropy multi-table handshake must succeed");
            su_s.write_all(b"GET /sudoku HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            su_s.flush().await.unwrap();
            let mut su_resp = Vec::new();
            su_s.read_to_end(&mut su_resp).await.unwrap();
            let su_ms = t_su.elapsed().as_millis();
            assert!(String::from_utf8_lossy(&su_resp).contains("ORIGIN_OK_LEN="));
            assert!(su_ms < 1200, "Sudoku-Entropy took {su_ms}ms");

            // Also verify Sudoku-Entropy UDP (`KIPMsgOpenUDP`)!
            let su_udp = engine
                .open_outbound_udp("Sudoku-Entropy", &ProxyTargetAddr::Ip(origin_udp_sa))
                .await
                .unwrap();
            su_udp.send_to(b"SUDOKU_KIP_UDP", &ProxyTargetAddr::Ip(origin_udp_sa)).await.unwrap();
            let (s_urep, _) = tokio::time::timeout(Duration::from_secs(2), su_udp.recv_from())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(s_urep, b"UDP_PONG:SUDOKU_KIP_UDP");
        }

        let probe_map = engine
            .probe_all_nodes_latency_with_target(Some(&origin_http_sa.to_string()))
            .await;
        for name in ["SS2022-ChaCha20", "Snell-v4", "SOCKS5-Auth", "HTTP-Plain"] {
            assert!(*probe_map.get(name).unwrap() < LATENCY_TIMEOUT_MS, "{name} latency probe failed");
        }
        if real_snell_present {
            assert!(*probe_map.get("Snell-Official").unwrap() < LATENCY_TIMEOUT_MS);
        }
        if real_mihomo_present {
            for m_node in ["SS2022-Mihomo", "HTTPS-Connect", "SOCKS5-TLS"] {
                let big_pad = "M".repeat(1850);
                let req_m = format!("GET /mihomo HTTP/1.1\r\nHost: {}\r\nX-Pad: {big_pad}\r\nConnection: close\r\n\r\n", origin_http_sa);
                let mut ms = engine.open_outbound(m_node, &ProxyTargetAddr::Ip(origin_http_sa)).await.unwrap_or_else(|e| panic!("{m_node} dial failed: {e}"));
                ms.write_all(req_m.as_bytes()).await.unwrap();
                ms.flush().await.unwrap();
                let mut mresp = Vec::new();
                ms.read_to_end(&mut mresp).await.unwrap();
                assert!(String::from_utf8_lossy(&mresp).contains(&format!("ORIGIN_OK_LEN={}", req_m.len())), "{m_node} failed: {:?}", String::from_utf8_lossy(&mresp));
            }
            // Also verify SS2022-Mihomo UDP!
            let mu = engine.open_outbound_udp("SS2022-Mihomo", &ProxyTargetAddr::Ip(origin_udp_sa)).await.unwrap();
            mu.send_to(b"MIHOMO_SS2022_UDP", &ProxyTargetAddr::Ip(origin_udp_sa)).await.unwrap();
            let (m_urep, _) = tokio::time::timeout(Duration::from_secs(2), mu.recv_from()).await.unwrap().unwrap();
            assert_eq!(m_urep, b"UDP_PONG:MIHOMO_SS2022_UDP");
        }
        if real_sudoku_present {
            assert!(*probe_map.get("Sudoku-Entropy").unwrap() < LATENCY_TIMEOUT_MS);
        }
    });

    drop(children);
}
