use hajimi_core::RuntimeEngine;
use hajimi_protocol::ProxyTargetAddr;
use hajimi_protocol::snell::{SnellDecoder, SnellEncoder};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test]
async fn test_three_real_profiles_routing_accuracy_and_policy_defaults() {
    // 1. Minimal Surge `.conf` (`GEOIP,CN,DIRECT` + `FINAL,Proxy,dns-failed`, matching `hajimi-all-nodes.conf`)
    let sample_all_nodes_conf = r#"
[General]
loglevel = info
dns-server = 223.5.5.5, 1.1.1.1
encrypted-dns-server = https://dns.alidns.com/dns-query

[Proxy]
Snell-v4 = snell, 198.51.100.10, 20003, psk=HajimiSnellPSK2026TestKey32Bytes, version=4, reuse=true
Trojan-TLS = trojan, 198.51.100.11, 20004, password=HajimiTrojan2026, skip-cert-verify=true

[Proxy Group]
Proxy = select, Snell-v4, Trojan-TLS, DIRECT

[Rule]
GEOIP,CN,DIRECT
FINAL,Proxy,dns-failed
"#;
    let eng_conf = RuntimeEngine::new();
    eng_conf.import_any_local_profile(sample_all_nodes_conf, true).unwrap();
    eng_conf.set_outbound_mode("rule");

    for cn_dom in [
        "baidu.com",
        "www.baidu.com",
        "pss.bdstatic.com",
        "psstatic.cdn.bcebos.com",
        "www.qq.com",
        "www.taobao.com",
        "www.bilibili.com",
        "www.zhihu.com",
        "tsinghua.edu.cn",
    ] {
        let (out_tcp, rule_tcp) = eng_conf
            .evaluate_rule_mode_outbound(&ProxyTargetAddr::Domain(cn_dom.to_string(), 443), None, false, None)
            .await;
        assert_eq!(out_tcp, "DIRECT", "[all-nodes.conf] {cn_dom} TCP must route DIRECT (got {out_tcp} via {rule_tcp})");
        let (out_udp, _) = eng_conf
            .evaluate_rule_mode_outbound(&ProxyTargetAddr::Domain(cn_dom.to_string(), 443), None, true, None)
            .await;
        assert_eq!(out_udp, "DIRECT", "[all-nodes.conf] {cn_dom} QUIC/UDP must route DIRECT");
    }

    // Raw CN IPv4 & IPv6 literals
    for cn_ip_sa in [
        "110.242.68.66:443",
        "220.181.38.148:443",
        "180.101.50.188:443", "106.11.248.151:443",
        "[2400:3200::1]:443",
        "[240e:ff:e020:98c:0:ff:b061:c306]:443",
    ] {
        let (out, _) = eng_conf
            .evaluate_rule_mode_outbound(&ProxyTargetAddr::Ip(cn_ip_sa.parse().unwrap()), None, false, None)
            .await;
        assert_eq!(out, "DIRECT", "[all-nodes.conf] CN IP {cn_ip_sa} must route DIRECT");
    }

    // Overseas sites must route to Snell-v4 (`Proxy` group's first member)
    for overseas in [
        "github.com",
        "github.githubassets.com",
        "education.github.com",
        "www.youtube.com",
        "i.ytimg.com",
        "yt3.ggpht.com",
        "www.google.com",
        "ippure.com",
    ] {
        let (out, _) = eng_conf
            .evaluate_rule_mode_outbound(&ProxyTargetAddr::Domain(overseas.to_string(), 443), None, false, None)
            .await;
        assert_eq!(out, "Snell-v4", "[all-nodes.conf] overseas {overseas} must route via Snell-v4");
    }

    // 2. Qurge Pro ACL4SSR `.conf` structure (select groups starting with DIRECT / REJECT, 55 ACL4SSR RULE-SETs,
    // inline `// K12认证` comment, `[General]` `skip-proxy` & `exclude-simple-hostnames`, `underlying-proxy`)
    let sample_qurge_conf = r#"
[General]
loglevel = notify
dns-server = 119.29.29.29, 223.5.5.5
encrypted-dns-server = https://doh.pub/dns-query, https://dns.alidns.com/dns-query
skip-proxy = 192.168.0.0/16, 10.0.0.0/8, localhost, *.local, e.crashlytics.com, captive.apple.com, ::ffff:0:0:0:0/1, ::ffff:128:0:0:0/1
exclude-simple-hostnames = true

[Proxy]
新加坡 AWS = snell, 198.51.100.20, 46072, psk = QurgeSnellKey2026, version = 5, reuse = true, tfo = true
AWS 日本2 = snell, 198.51.100.21, 51320, psk = QurgeSnellKeyJP2026, version = 5, reuse = true
🇯🇵 日本 软银原生 = ss, 198.51.100.22, 40001, encrypt-method=2022-blake3-aes-128-gcm, password=dGVzdHBhc3N3b3JkMTIzNA==, underlying-proxy=AWS 日本2

[Proxy Group]
🎯 总模式 = select, 🇸🇬 狮城节点, 🇯🇵 日本节点, DIRECT
🇺🇳 国外网站 = select, 🎯 总模式, 🇸🇬 狮城节点, 🇯🇵 日本节点, DIRECT
🤖 OpenAi = select, 🇯🇵 日本节点, 🇸🇬 狮城节点
📹 YouTube = select, 🎯 总模式, 🇸🇬 狮城节点
🔍 谷歌服务 = select, 🎯 总模式, 🇸🇬 狮城节点
📲 电报消息 = select, 🎯 总模式, 🇸🇬 狮城节点
🍎 苹果服务 = select, DIRECT, 🎯 总模式
🧩 微软服务 = select, DIRECT, 🎯 总模式
🇨🇳 国内网站 = select, DIRECT, 🎯 总模式
🛑 广告拦截 = select, REJECT, DIRECT
🐟 漏网之鱼 = select, DIRECT, 🎯 总模式
🇸🇬 狮城节点 = select, 新加坡 AWS
🇯🇵 日本节点 = select, AWS 日本2, 🇯🇵 日本 软银原生

[Rule]
DOMAIN-SUFFIX,sheerid.com,🇺🇳 国外网站,extended-matching // K12认证
RULE-SET,https://raw.githubusercontent.com/flyhigherpi/merlinclash_clash_related/master/Rules/ACL4SSR/Clash/LocalAreaNetwork.list,🇨🇳 国内网站
RULE-SET,https://raw.githubusercontent.com/flyhigherpi/merlinclash_clash_related/master/Rules/ACL4SSR/Clash/BanAD.list,🛑 广告拦截
RULE-SET,https://raw.githubusercontent.com/flyhigherpi/merlinclash_clash_related/master/Rules/ACL4SSR/Clash/BanProgramAD.list,🛑 广告拦截
RULE-SET,https://raw.githubusercontent.com/flyhigherpi/merlinclash_clash_related/master/Rules/ACL4SSR/Clash/Ruleset/OpenAi.list,🤖 OpenAi
RULE-SET,https://raw.githubusercontent.com/flyhigherpi/merlinclash_clash_related/master/Rules/ACL4SSR/Clash/Ruleset/YouTube.list,📹 YouTube
RULE-SET,https://raw.githubusercontent.com/flyhigherpi/merlinclash_clash_related/master/Rules/ACL4SSR/Clash/Ruleset/Google.list,🔍 谷歌服务
RULE-SET,https://raw.githubusercontent.com/flyhigherpi/merlinclash_clash_related/master/Rules/ACL4SSR/Clash/Telegram.list,📲 电报消息
RULE-SET,https://raw.githubusercontent.com/flyhigherpi/merlinclash_clash_related/master/Rules/ACL4SSR/Clash/Microsoft.list,🧩 微软服务
RULE-SET,https://raw.githubusercontent.com/flyhigherpi/merlinclash_clash_related/master/Rules/ACL4SSR/Clash/Apple.list,🍎 苹果服务
RULE-SET,https://raw.githubusercontent.com/flyhigherpi/merlinclash_clash_related/master/Rules/ACL4SSR/Clash/ProxyGFWlist.list,🇺🇳 国外网站
RULE-SET,https://raw.githubusercontent.com/flyhigherpi/merlinclash_clash_related/master/Rules/ACL4SSR/Clash/ChinaMedia.list,🇨🇳 国内网站
RULE-SET,https://raw.githubusercontent.com/flyhigherpi/merlinclash_clash_related/master/Rules/ACL4SSR/Clash/ChinaDomain.list,🇨🇳 国内网站
RULE-SET,https://raw.githubusercontent.com/flyhigherpi/merlinclash_clash_related/master/Rules/ACL4SSR/Clash/ChinaCompanyIp.list,🇨🇳 国内网站
RULE-SET,https://raw.githubusercontent.com/flyhigherpi/merlinclash_clash_related/master/Rules/ACL4SSR/Clash/ChinaIp.list,🇨🇳 国内网站
GEOIP,CN,🇨🇳 国内网站
FINAL,🐟 漏网之鱼,dns-failed
"#;

    let eng_qurge = RuntimeEngine::new();
    eng_qurge.import_any_local_profile(sample_qurge_conf, true).unwrap();
    eng_qurge.set_outbound_mode("rule");

    for direct_host in [
        "baidu.com",
        "www.baidu.com",
        "pss.bdstatic.com",
        "www.qq.com",
        "www.bilibili.com",
        "www.apple.com",
        "www.microsoft.com",
        "captive.apple.com",
        "e.crashlytics.com",
        "nas-server", // exclude-simple-hostnames = true
    ] {
        let (out, rule) = eng_qurge
            .evaluate_rule_mode_outbound(&ProxyTargetAddr::Domain(direct_host.to_string(), 443), None, false, None)
            .await;
        assert_eq!(out, "DIRECT", "[Qurge] {direct_host} must route DIRECT (got {out} via {rule})");
    }

    // Inline `// K12认证` comment rule `sheerid.com` -> `🇺🇳 国外网站` -> `🎯 总模式` -> `🇸🇬 狮城节点` -> `新加坡 AWS`
    let (sheerid_out, _) = eng_qurge
        .evaluate_rule_mode_outbound(&ProxyTargetAddr::Domain("verify.sheerid.com".to_string(), 443), None, false, None)
        .await;
    assert_eq!(sheerid_out, "新加坡 AWS");

    // OpenAI -> `🤖 OpenAi` -> `🇯🇵 日本节点` -> `AWS 日本2`
    let (oai_out, _) = eng_qurge
        .evaluate_rule_mode_outbound(&ProxyTargetAddr::Domain("api.openai.com".to_string(), 443), None, false, None)
        .await;
    assert_eq!(oai_out, "AWS 日本2");

    // GitHub / YouTube / Google / Telegram IP -> `新加坡 AWS`
    for sg_host in ["github.com", "github.githubassets.com", "www.youtube.com", "i.ytimg.com", "www.google.com"] {
        let (out, _) = eng_qurge
            .evaluate_rule_mode_outbound(&ProxyTargetAddr::Domain(sg_host.to_string(), 443), None, false, None)
            .await;
        assert_eq!(out, "新加坡 AWS", "[Qurge] {sg_host} must route to 新加坡 AWS");
    }
    let (tg_ip_out, _) = eng_qurge
        .evaluate_rule_mode_outbound(&ProxyTargetAddr::Ip("91.108.56.100:443".parse().unwrap()), None, false, None)
        .await;
    assert_eq!(tg_ip_out, "新加坡 AWS");

    // Optional external verification against exact user-uploaded files if env vars are supplied
    for (env_key, expected_proxy_for_gh) in [
        ("HAJIMI_USER_CONF_1", Some("SS-AES128GCM")),
        ("HAJIMI_USER_YAML_1", Some("SS-AES128GCM")),
        ("HAJIMI_USER_QURGE_1", Some("🇯🇵 AZ-JP")),
    ] {
        if let Ok(path) = std::env::var(env_key) {
            if std::path::Path::new(&path).is_file() {
                let raw = std::fs::read_to_string(&path).unwrap();
                let eng = RuntimeEngine::new();
                let (p_cnt, r_cnt, _) = eng.import_any_local_profile(&raw, true).unwrap();
                assert!(p_cnt > 0 && r_cnt > 0, "{env_key} must parse proxies and rules");
                eng.set_outbound_mode("rule");

                for cn in ["baidu.com", "www.baidu.com", "pss.bdstatic.com", "psstatic.cdn.bcebos.com", "www.qq.com"] {
                    let (out, matched) = eng
                        .evaluate_rule_mode_outbound(&ProxyTargetAddr::Domain(cn.to_string(), 443), None, false, None)
                        .await;
                    assert_eq!(out, "DIRECT", "[{env_key}] {cn} MUST route DIRECT (got {out} via {matched})");
                }
                if let Some(exp_gh) = expected_proxy_for_gh {
                    let (gh_out, _) = eng
                        .evaluate_rule_mode_outbound(&ProxyTargetAddr::Domain("github.com".to_string(), 443), None, false, None)
                        .await;
                    assert_eq!(gh_out, exp_gh, "[{env_key}] github.com must route to {exp_gh}");
                    let (yt_out, _) = eng
                        .evaluate_rule_mode_outbound(&ProxyTargetAddr::Domain("i.ytimg.com".to_string(), 443), None, false, None)
                        .await;
                    assert_eq!(yt_out, exp_gh, "[{env_key}] i.ytimg.com must route to {exp_gh}");
                }
            }
        }
    }
}

#[tokio::test]
async fn test_snell_v4_16384_byte_chunks_full_256kb_page_and_concurrent_images_plus_chained_proxy() {
    let psk = "HajimiSnellPSK2026TestKey32Bytes";

    // 1. Spawn a mock origin HTTP server serving a 256 KiB GitHub HTML page & 96 KiB YouTube image
    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let html_body: Arc<Vec<u8>> = Arc::new((0..262_144usize).map(|i| ((i * 73 + 19) & 0xff) as u8).collect());
    let img_body: Arc<Vec<u8>> = Arc::new((0..98_304usize).map(|i| ((i * 41 + 7) & 0xff) as u8).collect());

    let html_srv = html_body.clone();
    let img_srv = img_body.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = origin_listener.accept().await {
            let h = html_srv.clone();
            let im = img_srv.clone();
            tokio::spawn(async move {
                let mut req = Vec::with_capacity(1024);
                let mut tmp = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&tmp[..n]),
                    }
                }
                let req_str = String::from_utf8_lossy(&req);
                let payload = if req_str.contains("/ytimg") { &*im } else { &*h };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.write_all(payload).await;
                let _ = s.shutdown().await;
            });
        }
    });

    // 2. Spawn Snell v4 server replicating `deploy_hajimi_test_nodes.sh`: emits exact `16,384`-byte (`0x4000`) frames!
    let snell_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let snell_addr = snell_listener.local_addr().unwrap();
    let psk_srv = psk.to_string();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = snell_listener.accept().await {
            let psk_c = psk_srv.clone();
            tokio::spawn(async move {
                let mut raw = Vec::with_capacity(4096);
                let mut dec_opt: Option<SnellDecoder> = None;
                let mut init_plain = Vec::new();
                let mut buf = [0u8; 4096];
                while init_plain.len() < 7 {
                    let n = match conn.read(&mut buf).await {
                        Ok(n) if n > 0 => n,
                        _ => return,
                    };
                    raw.extend_from_slice(&buf[..n]);
                    if dec_opt.is_none() && raw.len() >= 16 {
                        let mut salt = [0u8; 16];
                        salt.copy_from_slice(&raw[..16]);
                        raw.drain(..16);
                        dec_opt = Some(SnellDecoder::from_salt_versioned(&psk_c, &salt, 4).unwrap());
                    }
                    if let Some(dec) = dec_opt.as_mut() {
                        while let Some(chunk) = dec.try_decode(&mut raw).unwrap() {
                            if !chunk.is_empty() {
                                init_plain.extend_from_slice(&chunk);
                            }
                        }
                    }
                }
                assert_eq!(init_plain[0], 0x01);
                assert_eq!(init_plain[1], 0x01); // CommandConnect (0x01) even with reuse=true!
                let cid_len = init_plain[2] as usize;
                let h_len = init_plain[3 + cid_len] as usize;
                let host = std::str::from_utf8(&init_plain[4 + cid_len..4 + cid_len + h_len]).unwrap().to_string();
                let port = u16::from_be_bytes([
                    init_plain[4 + cid_len + h_len],
                    init_plain[5 + cid_len + h_len],
                ]);
                let rem_req = init_plain[6 + cid_len + h_len..].to_vec();

                let mut upstream = tokio::net::TcpStream::connect((host.as_str(), port)).await.unwrap();
                if !rem_req.is_empty() {
                    upstream.write_all(&rem_req).await.unwrap();
                }

                // Reply Tunnel Ready `[0x00]` then stream exact `16,384` (`0x4000`) byte frames!
                let mut enc = SnellEncoder::new_versioned(&psk_c, 4, 0).unwrap();
                let ready = enc.encode_frame(&[0x00]).unwrap();
                conn.write_all(&ready).await.unwrap();

                let (mut up_r, mut up_w) = upstream.into_split();
                let (mut c_r, mut c_w) = conn.into_split();

                let mut dec = dec_opt.unwrap();
                let c2u = tokio::spawn(async move {
                    let mut tmp = [0u8; 8192];
                    loop {
                        while let Ok(Some(ch)) = dec.try_decode(&mut raw) {
                            if ch.is_empty() {
                                let _ = up_w.shutdown().await;
                                return;
                            }
                            if up_w.write_all(&ch).await.is_err() {
                                return;
                            }
                        }
                        match c_r.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => raw.extend_from_slice(&tmp[..n]),
                        }
                    }
                });

                let mut big_chunk = vec![0u8; 16384];
                loop {
                    // Read full 16384 bytes when available so frame payload length == 0x4000!
                    let mut filled = 0usize;
                    while filled < 16384 {
                        match up_r.read(&mut big_chunk[filled..]).await {
                            Ok(0) => break,
                            Ok(n) => filled += n,
                            Err(_) => break,
                        }
                    }
                    if filled == 0 {
                        let eof_f = enc.encode_frame(&[]).unwrap();
                        let _ = c_w.write_all(&eof_f).await;
                        let _ = c_w.shutdown().await;
                        break;
                    }
                    let frame = enc.encode_frame(&big_chunk[..filled]).unwrap();
                    if c_w.write_all(&frame).await.is_err() {
                        break;
                    }
                }
                let _ = c2u.await;
            });
        }
    });

    // 3. Also spawn a SOCKS5 upstream relay to verify `underlying-proxy` chaining!
    let relay_hits = Arc::new(AtomicUsize::new(0));
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    let hits_c = relay_hits.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = relay_listener.accept().await {
            let hc = hits_c.clone();
            tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                if s.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; hdr[1] as usize];
                let _ = s.read_exact(&mut methods).await;
                let _ = s.write_all(&[0x05, 0x00]).await;
                let mut req_h = [0u8; 4];
                if s.read_exact(&mut req_h).await.is_err() || req_h[1] != 0x01 {
                    return;
                }
                let target_sa: SocketAddr = match req_h[3] {
                    0x01 => {
                        let mut b = [0u8; 6];
                        s.read_exact(&mut b).await.unwrap();
                        SocketAddr::from(([b[0], b[1], b[2], b[3]], u16::from_be_bytes([b[4], b[5]])))
                    }
                    0x03 => {
                        let mut lb = [0u8; 1];
                        s.read_exact(&mut lb).await.unwrap();
                        let mut hb = vec![0u8; lb[0] as usize + 2];
                        s.read_exact(&mut hb).await.unwrap();
                        let host = std::str::from_utf8(&hb[..lb[0] as usize]).unwrap();
                        let port = u16::from_be_bytes([hb[lb[0] as usize], hb[lb[0] as usize + 1]]);
                        format!("{host}:{port}").parse().unwrap()
                    }
                    _ => return,
                };
                hc.fetch_add(1, Ordering::SeqCst);
                let mut out = tokio::net::TcpStream::connect(target_sa).await.unwrap();
                let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]).await;
                let _ = tokio::io::copy_bidirectional(&mut s, &mut out).await;
            });
        }
    });

    let profile_conf = format!(
        r#"
[General]
loglevel = info

[Proxy]
Relay-SOCKS = socks5, 127.0.0.1, {relay_port}
Snell-Direct = snell, 127.0.0.1, {snell_port}, psk={psk}, version=4, reuse=true
Snell-Chained = snell, 127.0.0.1, {snell_port}, psk={psk}, version=4, reuse=true, underlying-proxy=Relay-SOCKS

[Proxy Group]
Proxy = select, Snell-Direct, Snell-Chained

[Rule]
FINAL,Proxy
"#,
        relay_port = relay_addr.port(),
        snell_port = snell_addr.port(),
    );

    let engine = RuntimeEngine::new();
    engine.load_config(&profile_conf).unwrap();

    // A) Fetch full 256 KiB GitHub page over Snell v4 emitting 16,384-byte frames
    let target = ProxyTargetAddr::Ip(origin_addr);
    let mut s = engine.open_outbound("Snell-Direct", &target).await.unwrap();
    s.write_all(b"GET /github HTTP/1.1\r\nHost: github.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    s.flush().await.unwrap();
    let mut full_resp = Vec::new();
    s.read_to_end(&mut full_resp).await.unwrap();
    let hdr_end = full_resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert_eq!(&full_resp[hdr_end..], &html_body[..], "256 KiB GitHub HTML over 16384B Snell v4 frames must match 100%");

    // B) Fetch 8 concurrent 96 KiB YouTube images in parallel over Snell-Chained (`underlying-proxy=Relay-SOCKS`)
    let mut joins = Vec::new();
    for _ in 0..8 {
        let eng_c = engine.clone();
        let tgt_c = target.clone();
        let exp_img = img_body.clone();
        joins.push(tokio::spawn(async move {
            let mut st = eng_c.open_outbound("Snell-Chained", &tgt_c).await.unwrap();
            st.write_all(b"GET /ytimg HTTP/1.1\r\nHost: i.ytimg.com\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            st.flush().await.unwrap();
            let mut resp = Vec::new();
            st.read_to_end(&mut resp).await.unwrap();
            let pos = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            assert_eq!(&resp[pos..], &exp_img[..]);
        }));
    }
    for j in joins {
        j.await.unwrap();
    }
    assert_eq!(relay_hits.load(Ordering::SeqCst), 8, "All 8 Snell-Chained requests must traverse Relay-SOCKS");
}


/// Builds a minimal spec-compliant MaxMind DB v2 (`record_size=24`, `ip_version=4`)
/// where `0.0.0.0/1` (including `1.1.1.1`) -> `"US"` and `128.0.0.0/1` (including `223.5.5.5` & `198.51.100.88`) -> `"CN"`.
fn build_synthetic_mmdb_v2() -> Vec<u8> {
    // 1 search-tree node (`node_count = 1`, `record_size = 24` -> 6 bytes per node):
    // bit 0 (`0.0.0.0/1`): data offset `node_count + 16 + 0` = `1 + 16 + 0 = 17` (`0x000011`)
    // bit 1 (`128.0.0.0/1`): data offset `node_count + 16 + 21` = `1 + 16 + 21 = 38` (`0x000026`)
    let mut buf = Vec::new();
    // Node 0: left = 17, right = 38
    buf.extend_from_slice(&[0x00, 0x00, 17, 0x00, 0x00, 39]);
    // 16-byte null separator between search tree and data section
    buf.extend_from_slice(&[0u8; 16]);

    // Data record 0 at offset 0 (21 bytes): Map(1) { "country": Map(1) { "iso_code": "US" } }
    let mut rec_us = Vec::new();
    rec_us.push((7u8 << 5) | 1); // Map of 1 entry
    rec_us.push((2u8 << 5) | 7); // UTF-8 string len 7: "country"
    rec_us.extend_from_slice(b"country");
    rec_us.push((7u8 << 5) | 1); // Map of 1 entry
    rec_us.push((2u8 << 5) | 8); // UTF-8 string len 8: "iso_code"
    rec_us.extend_from_slice(b"iso_code");
    rec_us.push((2u8 << 5) | 2); // UTF-8 string len 2: "US"
    rec_us.extend_from_slice(b"US");
    assert_eq!(rec_us.len(), 22);
    buf.extend_from_slice(&rec_us);

    // Data record 1 at offset 21: Map(1) { "country": Map(1) { "iso_code": "CN" } }
    let mut rec_cn = Vec::new();
    rec_cn.push((7u8 << 5) | 1);
    rec_cn.push((2u8 << 5) | 7);
    rec_cn.extend_from_slice(b"country");
    rec_cn.push((7u8 << 5) | 1);
    rec_cn.push((2u8 << 5) | 8);
    rec_cn.extend_from_slice(b"iso_code");
    rec_cn.push((2u8 << 5) | 2);
    rec_cn.extend_from_slice(b"CN");
    buf.extend_from_slice(&rec_cn);

    // Pad so total file >= 2048 bytes (size sanity check in `update_geoip_mmdb_from_urls`)
    while buf.len() < 2200 {
        buf.push(0);
    }

    // Metadata marker + Map(3) { "node_count": 1, "record_size": 24, "ip_version": 4 }
    buf.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    buf.push((7u8 << 5) | 3); // Map(3)
    buf.push((2u8 << 5) | 10);
    buf.extend_from_slice(b"node_count");
    buf.push((6u8 << 5) | 1); // Uint32 (type 6), 1 byte: 1
    buf.push(1);
    buf.push((2u8 << 5) | 11);
    buf.extend_from_slice(b"record_size");
    buf.push((6u8 << 5) | 1); // Uint32, 1 byte: 24
    buf.push(24);
    buf.push((2u8 << 5) | 10);
    buf.extend_from_slice(b"ip_version");
    buf.push((5u8 << 5) | 1); // Uint16 (type 5), 1 byte: 4
    buf.push(4);
    buf
}

#[tokio::test]
async fn test_online_geoip_mmdb_proxy_fallback_hot_reload_and_non_disruptive_sub_refresh() {
    let mmdb_bytes = Arc::new(build_synthetic_mmdb_v2());
    let parsed_db = hajimi_core::hajimi_routing::geoip::MmdbDatabase::from_bytes((*mmdb_bytes).clone())
        .expect("synthetic MMDB v2 must parse");
    assert_eq!(parsed_db.lookup_iso_code("223.5.5.5".parse().unwrap()).as_deref(), Some("CN"));
    assert_eq!(parsed_db.lookup_iso_code("198.51.100.88".parse().unwrap()).as_deref(), Some("CN"));
    assert_eq!(parsed_db.lookup_iso_code("1.1.1.1".parse().unwrap()).as_deref(), Some("US"));

    // 1. Spawn HTTP server serving `/Country.mmdb` and `/sub.yaml`
    let http_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_sa = http_ln.local_addr().unwrap();
    let mmdb_srv = mmdb_bytes.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = http_ln.accept().await {
            let mb = mmdb_srv.clone();
            tokio::spawn(async move {
                let mut req = Vec::new();
                let mut tmp = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&tmp[..n]),
                    }
                }
                let req_str = String::from_utf8_lossy(&req);
                if req_str.contains("/sub.yaml") {
                    let yml = b"proxies:\n  - { name: SubNode-A, type: socks5, server: 198.51.100.9, port: 1080 }\n  - { name: SubNode-B, type: socks5, server: 198.51.100.10, port: 1080 }\nrules:\n  - MATCH,DIRECT\n";
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/yaml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        yml.len()
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                    let _ = s.write_all(yml).await;
                } else {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        mb.len()
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                    let _ = s.write_all(&mb).await;
                }
                let _ = s.shutdown().await;
            });
        }
    });

    // 2. Spawn SOCKS5 proxy that redirects any destination port `19999` to `http_sa` (while direct `127.0.0.1:19999` refuses!)
    let dead_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = dead_ln.local_addr().unwrap().port();
    drop(dead_ln);

    let socks_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_sa = socks_ln.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = socks_ln.accept().await {
            tokio::spawn(async move {
                let mut h = [0u8; 2];
                if s.read_exact(&mut h).await.is_err() {
                    return;
                }
                let mut m = vec![0u8; h[1] as usize];
                let _ = s.read_exact(&mut m).await;
                let _ = s.write_all(&[0x05, 0x00]).await;
                let mut r = [0u8; 4];
                if s.read_exact(&mut r).await.is_err() {
                    return;
                }
                match r[3] {
                    0x01 => {
                        let mut b = [0u8; 6];
                        let _ = s.read_exact(&mut b).await;
                    }
                    0x03 => {
                        let mut lb = [0u8; 1];
                        let _ = s.read_exact(&mut lb).await;
                        let mut hb = vec![0u8; lb[0] as usize + 2];
                        let _ = s.read_exact(&mut hb).await;
                    }
                    _ => return,
                }
                let mut out = tokio::net::TcpStream::connect(http_sa).await.unwrap();
                let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]).await;
                let _ = tokio::io::copy_bidirectional(&mut s, &mut out).await;
            });
        }
    });

    let conf = format!(
        r#"
[Proxy]
Proxy-SOCKS = socks5, 127.0.0.1, {sp}

[Proxy Group]
Proxy = select, Proxy-SOCKS, DIRECT

[Rule]
GEOIP,CN,DIRECT
FINAL,Proxy
"#,
        sp = socks_sa.port()
    );
    let eng = RuntimeEngine::new();
    eng.load_config(&conf).unwrap();
    eng.set_outbound_mode("rule");

    // Before GeoIP update: `198.51.100.88` is NOT in built-in CN ranges -> routes to `Proxy-SOCKS`
    let (before_out, _) = eng
        .evaluate_rule_mode_outbound(&ProxyTargetAddr::Ip("198.51.100.88:443".parse().unwrap()), None, false, None)
        .await;
    assert_eq!(before_out, "Proxy-SOCKS");

    // Trigger online GeoIP update: direct `127.0.0.1:{closed_port}` fails -> falls back to `Proxy-SOCKS` -> hot-reloads!
    let tmp_dir = std::env::temp_dir().join(format!("hajimi_geoip_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let test_url = format!("http://127.0.0.1:{closed_port}/Country.mmdb");
    let (dl_len, via_proxy) = eng
        .update_geoip_mmdb_from_urls(&tmp_dir, &[test_url.as_str()], true)
        .await
        .expect("GeoIP online update via proxy fallback must succeed");
    assert_eq!(dl_len, mmdb_bytes.len());
    assert_eq!(via_proxy.as_deref(), Some("Proxy-SOCKS"));
    assert!(tmp_dir.join("Country.mmdb").is_file());

    // Immediately after hot-reload: `198.51.100.88` matches `GEOIP,CN` -> `DIRECT`!
    let (after_out, _) = eng
        .evaluate_rule_mode_outbound(&ProxyTargetAddr::Ip("198.51.100.88:443".parse().unwrap()), None, false, None)
        .await;
    assert_eq!(after_out, "DIRECT");

    // Verify background non-active subscription refresh (`apply_to_engine = false`) does NOT clobber active profile!
    let sub_url = format!("http://127.0.0.1:{closed_port}/sub.yaml");
    // Note: `fetch_subscription_full` enforces https on non-loopback, and allows plain http on `127.0.0.1` loopback!
    let bg_res = eng
        .fetch_subscription_with_apply(&sub_url, false)
        .await
        .expect("background subscription fetch via proxy must succeed");
    assert_eq!(bg_res.proxy_count, 2);
    assert_eq!(eng.policies_json()["proxies"].as_array().unwrap().len(), 1, "active profile must remain untouched when apply_to_engine=false");

    // And when `apply_to_engine = true`, active profile updates immediately to 2 nodes!
    let fg_res = eng.fetch_subscription_with_apply(&sub_url, true).await.unwrap();
    assert_eq!(fg_res.proxy_count, 2);
    assert_eq!(eng.policies_json()["proxies"].as_array().unwrap().len(), 2);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
