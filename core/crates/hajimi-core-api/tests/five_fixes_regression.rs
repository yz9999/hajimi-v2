//! End-to-end regression suite verifying all 5 root-cause fixes in v0.9.4.

use bytes::Bytes;
use flate2::write::GzEncoder;
use flate2::Compression;
use hajimi_core::hajimi_dns::resolver::set_dns_tun_active;
use hajimi_core::hajimi_protocol::connector::ProxyTargetAddr;
use hajimi_core::hajimi_protocol::snell::{
    clear_learned_snell_mode, dial_snell_smart_tcp, dial_snell_smart_udp, make_v4_padding,
    SnellDecoder, SnellEncoder, SnellV6Mode, SNELL_CMD_CONNECT, SNELL_CMD_CONNECT_V2,
    SNELL_CMD_PING, SNELL_CMD_UDP, SNELL_REP_TUNNEL,
};
use hajimi_core::RuntimeEngine;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::io::Write;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

const TEST_CERT_DER: &[u8] = &[48, 130, 1, 168, 48, 130, 1, 78, 160, 3, 2, 1, 2, 2, 20, 47, 64, 152, 199, 157, 72, 208, 49, 20, 91, 62, 22, 192, 1, 235, 55, 228, 235, 150, 182, 48, 10, 6, 8, 42, 134, 72, 206, 61, 4, 3, 2, 48, 20, 49, 18, 48, 16, 6, 3, 85, 4, 3, 12, 9, 108, 111, 99, 97, 108, 104, 111, 115, 116, 48, 30, 23, 13, 50, 54, 49, 50, 48, 54, 50, 49, 50, 49, 49, 51, 90, 23, 13, 51, 54, 49, 50, 48, 51, 50, 49, 50, 49, 49, 51, 90, 48, 20, 49, 18, 48, 16, 6, 3, 85, 4, 3, 12, 9, 108, 111, 99, 97, 108, 104, 111, 115, 116, 48, 89, 48, 19, 6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 8, 42, 134, 72, 206, 61, 3, 1, 7, 3, 66, 0, 4, 151, 197, 56, 128, 110, 223, 28, 74, 96, 106, 2, 72, 161, 131, 27, 201, 188, 62, 83, 186, 241, 77, 95, 19, 147, 51, 75, 82, 58, 217, 109, 174, 248, 191, 237, 64, 102, 177, 109, 92, 76, 225, 225, 61, 209, 178, 233, 88, 234, 92, 90, 30, 73, 180, 220, 148, 225, 25, 200, 135, 124, 119, 219, 165, 163, 126, 48, 124, 48, 29, 6, 3, 85, 29, 14, 4, 22, 4, 20, 129, 169, 148, 234, 221, 103, 102, 131, 233, 101, 237, 73, 198, 60, 94, 47, 171, 172, 51, 46, 48, 31, 6, 3, 85, 29, 35, 4, 24, 48, 22, 128, 20, 129, 169, 148, 234, 221, 103, 102, 131, 233, 101, 237, 73, 198, 60, 94, 47, 171, 172, 51, 46, 48, 15, 6, 3, 85, 29, 19, 1, 1, 255, 4, 5, 48, 3, 1, 1, 255, 48, 41, 6, 3, 85, 29, 17, 4, 34, 48, 32, 130, 9, 108, 111, 99, 97, 108, 104, 111, 115, 116, 130, 13, 108, 105, 97, 110, 103, 120, 105, 110, 46, 116, 101, 115, 116, 135, 4, 127, 0, 0, 1, 48, 10, 6, 8, 42, 134, 72, 206, 61, 4, 3, 2, 3, 72, 0, 48, 69, 2, 33, 0, 203, 22, 143, 72, 213, 209, 238, 213, 255, 70, 149, 27, 23, 57, 234, 54, 3, 145, 86, 231, 103, 151, 37, 226, 33, 31, 243, 177, 41, 60, 70, 157, 2, 32, 106, 202, 191, 19, 60, 46, 170, 50, 38, 39, 10, 200, 13, 2, 107, 103, 127, 211, 87, 79, 152, 197, 118, 32, 42, 245, 244, 116, 237, 186, 198, 17];
const TEST_KEY_PKCS8_DER: &[u8] = &[48, 129, 135, 2, 1, 0, 48, 19, 6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 8, 42, 134, 72, 206, 61, 3, 1, 7, 4, 109, 48, 107, 2, 1, 1, 4, 32, 1, 246, 181, 38, 100, 4, 202, 57, 217, 252, 165, 224, 48, 110, 86, 251, 87, 177, 221, 143, 142, 49, 163, 108, 47, 182, 119, 230, 109, 216, 209, 152, 161, 68, 3, 66, 0, 4, 151, 197, 56, 128, 110, 223, 28, 74, 96, 106, 2, 72, 161, 131, 27, 201, 188, 62, 83, 186, 241, 77, 95, 19, 147, 51, 75, 82, 58, 217, 109, 174, 248, 191, 237, 64, 102, 177, 109, 92, 76, 225, 225, 61, 209, 178, 233, 88, 234, 92, 90, 30, 73, 180, 220, 148, 225, 25, 200, 135, 124, 119, 219, 165];


fn build_h2_tls_acceptor() -> TlsAcceptor {
    let cert = CertificateDer::from(TEST_CERT_DER.to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TEST_KEY_PKCS8_DER.to_vec()));
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    TlsAcceptor::from(Arc::new(cfg))
}

#[test]
fn test_fix1_snell_v4_reuse_cmd01_0rtt_and_obfs_tls_surge_layout() {
    // 1a. Surge 6.7.0 make_v4_padding check
    let balanced_cipher = vec![0b0101_0101u8; 64]; // ratio = 1.0 (in (0.5, 1.6)) -> shaped
    let pad = make_v4_padding(&balanced_cipher, 128);
    assert_eq!(pad.len(), 128);
    let total_ones: usize = balanced_cipher
        .iter()
        .chain(pad.iter())
        .map(|b| b.count_ones() as usize)
        .sum();
    let total_bits = (balanced_cipher.len() + pad.len()) * 8;
    let total_zeros = total_bits - total_ones;
    let shaped_ratio = (total_ones as f64) / (total_zeros as f64);
    assert!(
        shaped_ratio <= 0.45 || shaped_ratio >= 1.55,
        "make_v4_padding must shape balanced payload outside (0.5, 1.6), got ratio={shaped_ratio}"
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let psk = "SnellV4StrictServerKey2026";
        let tcp_accept_count = Arc::new(AtomicUsize::new(0));
        let count_c = tcp_accept_count.clone();

        // Strict Snell v4 server: ONLY accepts CommandConnect (0x01); immediately closes with EOF on 0x00 / 0x05 / 0x06!
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let strict_sa = lis.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = lis.accept().await {
                count_c.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut rx = Vec::new();
                    let mut dec_opt: Option<SnellDecoder> = None;
                    let mut tmp = [0u8; 4096];
                    let first_chunk = loop {
                        if dec_opt.is_none() {
                            if let Ok(Some(d)) =
                                SnellDecoder::init_from_rx_buffer(psk, &mut rx, 4, SnellV6Mode::Default)
                            {
                                dec_opt = Some(d);
                            }
                        }
                        if let Some(ref mut dec) = dec_opt {
                            match dec.try_decode(&mut rx) {
                                Ok(Some(c)) => break c,
                                Ok(None) => {}
                                Err(_) => return,
                            }
                        }
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        rx.extend_from_slice(&tmp[..n]);
                    };
                    if first_chunk.len() < 4 {
                        return;
                    }
                    let cmd = first_chunk[1];
                    if cmd == SNELL_CMD_CONNECT_V2 || cmd == SNELL_CMD_PING || cmd == SNELL_CMD_UDP {
                        // Simulate target Snell-v4 server returning immediate EOF!
                        return;
                    }
                    assert_eq!(cmd, SNELL_CMD_CONNECT, "Snell v4 with reuse=true must send 0x01");

                    let mut app_req = Vec::new();
                    loop {
                        if let Some(ref mut dec) = dec_opt {
                            while let Ok(Some(c)) = dec.try_decode(&mut rx) {
                                app_req.extend_from_slice(&c);
                            }
                        }
                        if app_req.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        rx.extend_from_slice(&tmp[..n]);
                    }

                    let mut enc = SnellEncoder::new_full(psk, 4, SnellV6Mode::Default, 0).unwrap();
                    let _ = enc.next_payload_limit();
                    let f0 = enc.encode_frame(&[SNELL_REP_TUNNEL]).unwrap();
                    let _ = enc.next_payload_limit();
                    let f1 = enc
                        .encode_frame(b"HTTP/1.1 204 No Content\r\nServer: snell-v4\r\n\r\n")
                        .unwrap();
                    let _ = sock.write_all(&f0).await;
                    let _ = sock.write_all(&f1).await;
                });
            }
        });

        clear_learned_snell_mode(strict_sa, psk);
        let target = ProxyTargetAddr::Domain("cp.cloudflare.com".to_string(), 80);
        // Pass reuse_v2 = true (matching `reuse=true` in hajimi-all-nodes.conf)!
        let mut stream = dial_snell_smart_tcp(
            strict_sa,
            psk,
            None,
            4,
            None,
            true,
            None,
            None,
            strict_sa.port(),
            &target,
            move || async move {
                let s = TcpStream::connect(strict_sa).await?;
                Ok(Box::new(s) as hajimi_core::hajimi_protocol::carriers::BoxedByteStream)
            },
        )
        .await
        .expect("0-RTT Snell v4 dial must succeed");

        stream
            .write_all(b"GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\n\r\n")
            .await
            .unwrap();
        stream.flush().await.unwrap();
        let mut resp_buf = [0u8; 64];
        let n = stream.read(&mut resp_buf).await.unwrap();
        assert!(std::str::from_utf8(&resp_buf[..n]).unwrap().starts_with("HTTP/1.1 204"));
        assert_eq!(
            tcp_accept_count.load(Ordering::SeqCst),
            1,
            "0-RTT optimistic connect must NOT issue pre-dial serial Ping connections!"
        );

        // Verify UDP returns ErrorKind::Unsupported immediately upon EOF and negative-caches!
        let udp_err1 = dial_snell_smart_udp(
            strict_sa,
            psk,
            None,
            4,
            None,
            None,
            None,
            strict_sa.port(),
            move || async move {
                let s = TcpStream::connect(strict_sa).await?;
                Ok(Box::new(s) as hajimi_core::hajimi_protocol::carriers::BoxedByteStream)
            },
        )
        .await
        .err()
        .expect("UDP to non-UDP Snell v4 server must fail cleanly");
        assert_eq!(udp_err1.kind(), std::io::ErrorKind::Unsupported);
        let accepts_after_first_udp = tcp_accept_count.load(Ordering::SeqCst);

        // Second UDP dial hits SNELL_UDP_UNSUPPORTED negative cache without even opening a TCP socket!
        let udp_err2 = dial_snell_smart_udp(
            strict_sa,
            psk,
            None,
            4,
            None,
            None,
            None,
            strict_sa.port(),
            move || async move {
                let s = TcpStream::connect(strict_sa).await?;
                Ok(Box::new(s) as hajimi_core::hajimi_protocol::carriers::BoxedByteStream)
            },
        )
        .await
        .err()
        .unwrap();
        assert_eq!(udp_err2.kind(), std::io::ErrorKind::Unsupported);
        assert_eq!(tcp_accept_count.load(Ordering::SeqCst), accepts_after_first_udp);

        // 1b. Verify SimpleObfsStream TLS ClientHello Surge 6.4.4 layout (0x0038 cipher suites, 0x8e SessionTicket payload, 0x42 trailing exts)
        // AND SnellStream tx_replay_buf fallback from v4-plain -> v3-tls!
        let obfs_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let obfs_sa = obfs_lis.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = obfs_lis.accept().await {
                tokio::spawn(async move {
                    let mut raw = vec![0u8; 4096];
                    let n = sock.read(&mut raw).await.unwrap_or(0);
                    if n < 0x8e + 20 || raw[0..3] != [0x16, 0x03, 0x01] || raw[5] != 0x01 || raw[9..11] != [0x03, 0x03] {
                        // Reject non-TLS-obfs candidate with immediate EOF so SnellStream replays tx_replay_buf!
                        return;
                    }
                    let suites_len = u16::from_be_bytes([raw[0x4c], raw[0x4d]]);
                    assert_eq!(suites_len, 0x0038, "Surge 6.4.4 obfs-tls cipher_suites length must be 0x0038");
                    let st_ext_type = u16::from_be_bytes([raw[0x8a], raw[0x8b]]);
                    let st_ext_len = u16::from_be_bytes([raw[0x8c], raw[0x8d]]) as usize;
                    assert_eq!(st_ext_type, 0x0023, "SessionTicket extension must immediately precede 0x8e");
                    assert!(n >= 0x8e + st_ext_len + 0x42);

                    let mut snell_rx = raw[0x8e..0x8e + st_ext_len].to_vec();
                    // Check if any second appdata record arrived in same read
                    let rec_end = 5 + u16::from_be_bytes([raw[3], raw[4]]) as usize;
                    assert_eq!(
                        rec_end - (0x8e + st_ext_len),
                        9 + "www.bing.com".len() + 0x42,
                        "SNI + 0x42 trailing extensions must match Surge 6.4.4 exact layout"
                    );
                    let mut rest = raw[rec_end..n].to_vec();
                    let mut dec = match SnellDecoder::init_from_rx_buffer(psk, &mut snell_rx, 3, SnellV6Mode::Default) {
                        Ok(Some(d)) => d,
                        _ => return,
                    };
                    let Ok(Some(cmd_chunk)) = dec.try_decode(&mut snell_rx) else {
                        return;
                    };
                    assert_eq!(cmd_chunk[1], SNELL_CMD_CONNECT);

                    // Drain replayed payload from TLS AppData (0x17)
                    let mut app_pay = Vec::new();
                    loop {
                        while let Ok(Some(c)) = dec.try_decode(&mut snell_rx) {
                            app_pay.extend_from_slice(&c);
                        }
                        if app_pay.starts_with(b"PING_REPLAY") {
                            break;
                        }
                        while rest.len() >= 5 {
                            let rl = u16::from_be_bytes([rest[3], rest[4]]) as usize;
                            if rest.len() < 5 + rl {
                                break;
                            }
                            if rest[0] == 0x17 {
                                snell_rx.extend_from_slice(&rest[5..5 + rl]);
                            }
                            rest.drain(..5 + rl);
                        }
                        if !snell_rx.is_empty() {
                            continue;
                        }
                        let mut tmp = [0u8; 1024];
                        let rn = sock.read(&mut tmp).await.unwrap_or(0);
                        if rn == 0 {
                            return;
                        }
                        rest.extend_from_slice(&tmp[..rn]);
                    }

                    let mut enc = SnellEncoder::new_full(psk, 3, SnellV6Mode::Default, 0).unwrap();
                    let mut plain_out = enc.encode_frame(&[SNELL_REP_TUNNEL]).unwrap();
                    plain_out.extend_from_slice(&enc.encode_frame(b"PONG_OBFS_OK").unwrap());
                    // Send simple-obfs ServerHello (0x16) + CCS (0x14) + AppData (0x17)
                    let mut wire_resp = vec![
                        0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00,
                        0x14, 0x03, 0x03, 0x00, 0x01, 0x01,
                        0x17, 0x03, 0x03,
                    ];
                    wire_resp.extend_from_slice(&(plain_out.len() as u16).to_be_bytes());
                    wire_resp.extend_from_slice(&plain_out);
                    let _ = sock.write_all(&wire_resp).await;
                });
            }
        });

        clear_learned_snell_mode(obfs_sa, psk);
        // Deliberately configure as v4 without obfs so SnellStream exercises automatic fallback + tx_replay_buf to v3 + obfs=tls!
        let mut fb_stream = dial_snell_smart_tcp(
            obfs_sa,
            psk,
            None,
            4,
            None,
            false,
            None,
            Some("www.bing.com"),
            obfs_sa.port(),
            &target,
            move || async move {
                let s = TcpStream::connect(obfs_sa).await?;
                Ok(Box::new(s) as hajimi_core::hajimi_protocol::carriers::BoxedByteStream)
            },
        )
        .await
        .unwrap();
        fb_stream.write_all(b"PING_REPLAY").await.unwrap();
        fb_stream.flush().await.unwrap();
        let mut got = [0u8; 32];
        let gn = fb_stream.read(&mut got).await.unwrap();
        assert_eq!(&got[..gn], b"PONG_OBFS_OK");
    });
}

#[test]
fn test_fix3_policy_group_original_order_preserved_in_conf_and_yaml() {
    let conf_sample = r#"
[General]
http-port = 7890
socks-port = 7891

[Proxy]
Node-HK = ss, 1.2.3.4, 8388, encrypt-method=aes-128-gcm, password=pass
Node-SG = ss, 1.2.3.5, 8388, encrypt-method=aes-128-gcm, password=pass

[Proxy Group]
Zeta-First = select, Node-HK, Node-SG
AI-Claude = select, Node-SG, DIRECT
Proxy = select, Zeta-First, Node-HK
Alpha-Last = url-test, Node-HK, Node-SG

[Rule]
FINAL, Zeta-First
"#;
    let eng_conf = RuntimeEngine::new();
    eng_conf.import_any_local_profile(conf_sample, true).unwrap();
    let names_conf: Vec<String> = eng_conf
        .ordered_policy_groups()
        .into_iter()
        .map(|g| g.name)
        .collect();
    assert_eq!(
        names_conf,
        vec!["Zeta-First", "AI-Claude", "Proxy", "Alpha-Last"],
        "Surge .conf [Proxy Group] declaration order must be strictly preserved"
    );
    let pjson = eng_conf.policies_json();
    assert_eq!(
        pjson["group_order"],
        serde_json::json!(["Zeta-First", "AI-Claude", "Proxy", "Alpha-Last"])
    );

    let yaml_sample = r#"
mixed-port: 7890
proxies:
  - { name: "HK-01", type: ss, server: 1.2.3.4, port: 8388, cipher: aes-128-gcm, password: "p" }
  - { name: "JP-01", type: ss, server: 1.2.3.5, port: 8388, cipher: aes-128-gcm, password: "p" }
proxy-groups:
  - name: "🎯 良心主选"
    type: select
    proxies: ["HK-01", "JP-01"]
  - name: "📺 流媒体组"
    type: select
    proxies: ["JP-01", "HK-01"]
  - name: "⚡ 自动测速"
    type: url-test
    proxies: ["HK-01", "JP-01"]
  - name: "Proxy"
    type: select
    proxies: ["🎯 良心主选", "DIRECT"]
rules:
  - MATCH,🎯 良心主选
"#;
    let eng_yaml = RuntimeEngine::new();
    eng_yaml.import_any_local_profile(yaml_sample, true).unwrap();
    let names_yaml: Vec<String> = eng_yaml
        .ordered_policy_groups()
        .into_iter()
        .map(|g| g.name)
        .collect();
    assert_eq!(
        names_yaml,
        vec!["🎯 良心主选", "📺 流媒体组", "⚡ 自动测速", "Proxy"],
        "Clash YAML proxy-groups declaration order must be strictly preserved"
    );
}

#[test]
fn test_fix5_h2_cloudflare_v2board_subscription_ua_rotation_fakeip_and_proxy_fallback() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let yaml_payload = r#"
mixed-port: 7890
proxies:
  - { name: "LiangXin-HK-01", type: trojan, server: hk.liangxin-edge.net, port: 443, password: "secret", sni: hk.liangxin-edge.net }
  - { name: "LiangXin-SG-02", type: vless, server: sg.liangxin-edge.net, port: 443, uuid: "868621c5-71d5-4c0c-a5f4-d7f3e26b49d5", tls: true }
proxy-groups:
  - name: "🌸 良心节点"
    type: select
    proxies: ["LiangXin-HK-01", "LiangXin-SG-02"]
  - name: "🐟 漏网之鱼"
    type: select
    proxies: ["🌸 良心节点", "DIRECT"]
rules:
  - DOMAIN-SUFFIX,google.com,🌸 良心节点
  - MATCH,🐟 漏网之鱼
"#;
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(yaml_payload.as_bytes()).unwrap();
        let gz_bytes = Arc::new(gz.finish().unwrap());

        let acceptor = build_h2_tls_acceptor();
        let h2_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h2_sa = h2_lis.local_addr().unwrap();
        let gz_c = gz_bytes.clone();

        // Mock Cloudflare HTTP/2 + V2Board server:
        // - Requires HTTP/2 ALPN (`h2`)
        // - Returns 403 HTML block page to `clash.meta/v1.19.10` (simulating strict WAF rule)
        // - Returns 302 redirect on `/api/v1/liangxin?OwO=...` -> `/api/v1/liangxin?OwO=...&ok=1` for `ClashVerge/v2.2.3`
        // - Serves gzip-compressed Clash YAML on the redirected URI!
        tokio::spawn(async move {
            while let Ok((tcp, _)) = h2_lis.accept().await {
                let acc = acceptor.clone();
                let gz_body = gz_c.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acc.accept(tcp).await else { return };
                    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
                    let Ok(mut h2_srv) = h2::server::handshake(tls).await else { return };
                    while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                        let ua = req
                            .headers()
                            .get(http::header::USER_AGENT)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let pq = req
                            .uri()
                            .path_and_query()
                            .map(|x| x.as_str())
                            .unwrap_or("/");

                        if ua == "clash.meta/v1.19.10" {
                            let resp = http::Response::builder()
                                .status(403)
                                .header("content-type", "text/html; charset=UTF-8")
                                .body(())
                                .unwrap();
                            if let Ok(mut s) = respond.send_response(resp, false) {
                                let _ = s.send_data(
                                    Bytes::from_static(b"<!DOCTYPE html><html><body>403 Forbidden</body></html>"),
                                    true,
                                );
                            }
                        } else if !pq.contains("ok=1") {
                            let resp = http::Response::builder()
                                .status(302)
                                .header("location", "/api/v1/liangxin?OwO=fffd9c3997ec207415808ccdb9dcc832&ok=1")
                                .body(())
                                .unwrap();
                            let _ = respond.send_response(resp, true);
                        } else {
                            let resp = http::Response::builder()
                                .status(200)
                                .header("content-type", "text/yaml; charset=utf-8")
                                .header("content-encoding", "gzip")
                                .header("content-disposition", "attachment; filename*=UTF-8''liangxin.yaml")
                                .body(())
                                .unwrap();
                            if let Ok(mut s) = respond.send_response(resp, false) {
                                let _ = s.send_data(Bytes::from((*gz_body).clone()), true);
                            }
                        }
                    }
                });
            }
        });

        // Case A: Direct HTTP/2 fetch while TUN Fake-IP guard is active (`is_dns_tun_active() == true`)
        set_dns_tun_active(true);
        let eng_direct = RuntimeEngine::new();
        let url_direct = format!(
            "https://localhost:{}/api/v1/liangxin?OwO=fffd9c3997ec207415808ccdb9dcc832",
            h2_sa.port()
        );
        let res_direct = eng_direct
            .fetch_and_import_subscription_ext(&url_direct, true)
            .await
            .expect("Direct HTTP/2 subscription fetch with UA rotation & redirect must succeed");
        set_dns_tun_active(false);

        assert_eq!(res_direct.proxy_count, 2);
        assert_eq!(res_direct.rule_count, 2);
        assert_eq!(res_direct.user_agent, "ClashVerge/v2.2.3");
        assert_eq!(res_direct.via_proxy, None);
        assert_eq!(res_direct.suggested_filename, "liangxin.yaml");
        let grp_names: Vec<String> = eng_direct
            .ordered_policy_groups()
            .into_iter()
            .map(|g| g.name)
            .collect();
        assert_eq!(grp_names, vec!["🌸 良心节点", "🐟 漏网之鱼"]);

        // Case B: Direct connection fails (closed port), automatically falls back via active SOCKS5 proxy tunnel!
        let closed_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_lis.local_addr().unwrap().port();
        drop(closed_lis);

        // Minimal in-process SOCKS5 server forwarding any target to `h2_sa`!
        let socks_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_sa = socks_lis.local_addr().unwrap();
        let target_h2_sa: SocketAddr = h2_sa;
        tokio::spawn(async move {
            while let Ok((mut c, _)) = socks_lis.accept().await {
                tokio::spawn(async move {
                    let mut g = [0u8; 16];
                    let n = c.read(&mut g).await.unwrap_or(0);
                    if n < 3 || g[0] != 0x05 {
                        return;
                    }
                    let _ = c.write_all(&[0x05, 0x00]).await;
                    let mut req = [0u8; 256];
                    let rn = c.read(&mut req).await.unwrap_or(0);
                    if rn < 7 || req[1] != 0x01 {
                        return;
                    }
                    let Ok(mut up) = TcpStream::connect(target_h2_sa).await else { return };
                    let _ = c.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]).await;
                    let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
                });
            }
        });

        let eng_fb = RuntimeEngine::new();
        eng_fb
            .load_config(&format!(
                "[Proxy]\nFallback-SOCKS5 = socks5, 127.0.0.1, {}\n[Proxy Group]\nProxy = select, Fallback-SOCKS5\n[Rule]\nFINAL, Proxy\n",
                socks_sa.port()
            ))
            .unwrap();
        let url_blocked_direct = format!(
            "https://localhost:{}/api/v1/liangxin?OwO=fffd9c3997ec207415808ccdb9dcc832",
            closed_port
        );
        let res_fb = eng_fb
            .fetch_and_import_subscription_ext(&url_blocked_direct, true)
            .await
            .expect("Proxy tunnel fallback subscription fetch must succeed when Direct fails");
        assert_eq!(res_fb.via_proxy.as_deref(), Some("Fallback-SOCKS5"));
        assert_eq!(res_fb.proxy_count, 2);
        assert_eq!(res_fb.user_agent, "ClashVerge/v2.2.3");
    });
}
