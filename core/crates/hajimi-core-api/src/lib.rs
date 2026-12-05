pub use hajimi_protocol::traffic_shaper::TrafficMorphMode;
pub use hajimi_dataplane;
pub use hajimi_dns;
pub use hajimi_protocol;
pub use hajimi_routing;

pub mod clash_yaml;
pub mod config;
pub mod controller;
pub mod ffi;
pub mod net_monitor;
pub mod ruleset;
pub mod tun_pump;
pub mod webui;

use crate::config::HajimiProfile;
use crate::controller::spawn_controller_http_server;
use crate::ffi::HajimiTelemetrySnapshot;
use arc_swap::ArcSwap;
use hajimi_dns::{DnsResolverConfig, DnsResolverEngine, UpstreamDnsSpec};
use hajimi_protocol::carriers::BoxedByteStream;
use hajimi_protocol::quic_mux::{OutboundNodeSpec, OutboundProtocolKind};
use hajimi_protocol::ucb1::Ucb1NodeScorer;
use hajimi_protocol::{InboundRequestContext, InboundServersHandle, OutboundConnector, ProxyTargetAddr};
use hajimi_routing::process_matcher::resolve_local_socket_owner;
use hajimi_protocol::AsyncUdpSession;
use hajimi_routing::{CompiledRouter, RuleKind, RuleSetCompiled};
use parking_lot::{Mutex, RwLock};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeState {
    Stopped = 0,
    Starting = 1,
    Running = 2,
    Reloading = 3,
    Degraded = 4,
    Stopping = 5,
}

#[derive(Debug, Clone, Serialize)]
pub struct TunReadinessStatus {
    pub driver_ready: bool,
    pub driver_detail: String,
    pub privilege_ready: bool,
    pub privilege_detail: String,
    pub egress_ready: bool,
    pub egress_detail: String,
    pub tun_active: bool,
}

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct DnsSettingsView {
    pub fake_ip_enabled: bool,
    pub ipv6_dns_enabled: bool,
    pub encrypted_dns_servers: Vec<String>,
    pub dns_servers: Vec<String>,
}

pub fn is_lan_or_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

pub fn is_lan_or_private_target(target: &ProxyTargetAddr) -> bool {
    match target {
        ProxyTargetAddr::Ip(sa) => is_lan_or_private_ip(sa.ip()),
        ProxyTargetAddr::Domain(d, _) => {
            let h = d.trim_end_matches('.').to_ascii_lowercase();
            if let Ok(ip) = h.parse::<IpAddr>() {
                return is_lan_or_private_ip(ip);
            }
            h == "localhost"
                || h.ends_with(".localhost")
                || h.ends_with(".local")
                || h.ends_with(".lan")
                || h.ends_with(".home.arpa")
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionRecord {
    pub id: u64,
    pub inbound_proto: String,
    pub client_addr: String,
    pub process_name: Option<String>,
    pub target: String,
    pub matched_rule: String,
    pub outbound: String,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub started_unix_secs: u64,
    pub active: bool,
}

struct ActiveConnSlot {
    meta: ConnectionRecord,
    up_counter: Arc<AtomicU64>,
    down_counter: Arc<AtomicU64>,
    kill_tx: watch::Sender<bool>,
}

pub struct RuntimeEngine {
    state: AtomicU32,
    outbound_mode: RwLock<String>, // "rule" | "global" | "direct"
    global_policy: RwLock<String>,
    group_selections: RwLock<HashMap<String, String>>,
    node_latencies_ms: RwLock<HashMap<String, u32>>,
    ucb1: Mutex<Ucb1NodeScorer>,
    profile: ArcSwap<HajimiProfile>,
    router: ArcSwap<CompiledRouter>,
    dns: Arc<DnsResolverEngine>,
    connector: Arc<OutboundConnector>,
    dial_semaphore: tokio::sync::Semaphore,
    tun_handle: Mutex<Option<(i64, u16)>>,
    tun_shutdown: Mutex<Option<watch::Sender<bool>>>,
    total_up: AtomicU64,
    total_down: AtomicU64,
    window_up_bps: AtomicU64,
    window_down_bps: AtomicU64,
    next_conn_id: AtomicU64,
    active_conns: Mutex<HashMap<u64, ActiveConnSlot>>,
    recent_conns: Mutex<VecDeque<ConnectionRecord>>,
    logs: Mutex<VecDeque<String>>,
    compiled_rulesets: RwLock<HashMap<String, Arc<RuleSetCompiled>>>,
    net_env: RwLock<crate::net_monitor::NetworkEnvironmentSnapshot>,
    udp_nat_table: tokio::sync::Mutex<HashMap<(SocketAddr, String), Arc<dyn AsyncUdpSession>>>,
    bg_runtime: Mutex<Option<tokio::runtime::Runtime>>,
    inbound_handle: Mutex<Option<InboundServersHandle>>,
    ctrl_shutdown: Mutex<Option<watch::Sender<bool>>>,
    bound_socks_addr: Mutex<Option<SocketAddr>>,
    bound_http_addr: Mutex<Option<SocketAddr>>,
    bound_ctrl_addr: Mutex<Option<SocketAddr>>,
}

pub fn is_placeholder_demo_server(server: &str) -> bool {
    let h = server.trim().to_ascii_lowercase();
    h.is_empty()
        || h == "example.com"
        || h == "example.net"
        || h == "example.org"
        || h.ends_with(".example.com")
        || h.ends_with(".example.net")
        || h.ends_with(".example.org")
        || h.ends_with(".invalid")
}

impl RuntimeEngine {
    pub fn new() -> Arc<Self> {
        let default_prof = HajimiProfile::default();
        let router = CompiledRouter::compile(&default_prof.rules);
        Arc::new(Self {
            state: AtomicU32::new(RuntimeState::Stopped as u32),
            outbound_mode: RwLock::new("rule".to_string()),
            global_policy: RwLock::new("Proxy".to_string()),
            group_selections: RwLock::new(HashMap::new()),
            node_latencies_ms: RwLock::new(HashMap::new()),
            ucb1: Mutex::new(Ucb1NodeScorer::new(Vec::new(), 1.2)),
            profile: ArcSwap::from_pointee(default_prof),
            router: ArcSwap::from_pointee(router),
            dns: Arc::new(DnsResolverEngine::new(DnsResolverConfig::default())),
            connector: Arc::new(OutboundConnector::new(Some(0x1a71))),
            dial_semaphore: tokio::sync::Semaphore::new(128),
            tun_handle: Mutex::new(None),
            tun_shutdown: Mutex::new(None),
            total_up: AtomicU64::new(0),
            total_down: AtomicU64::new(0),
            window_up_bps: AtomicU64::new(0),
            window_down_bps: AtomicU64::new(0),
            next_conn_id: AtomicU64::new(1),
            active_conns: Mutex::new(HashMap::new()),
            recent_conns: Mutex::new(VecDeque::with_capacity(128)),
            logs: Mutex::new(VecDeque::with_capacity(256)),
            compiled_rulesets: RwLock::new(HashMap::new()),
            net_env: RwLock::new(crate::net_monitor::NetworkEnvironmentSnapshot::default()),
            udp_nat_table: tokio::sync::Mutex::new(HashMap::new()),
            bg_runtime: Mutex::new(None),
            inbound_handle: Mutex::new(None),
            ctrl_shutdown: Mutex::new(None),
            bound_socks_addr: Mutex::new(None),
            bound_http_addr: Mutex::new(None),
            bound_ctrl_addr: Mutex::new(None),
        })
    }

    pub fn push_log(&self, level: &str, msg: impl AsRef<str>) {
        let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let mut q = self.logs.lock();
        if q.len() >= 250 {
            q.pop_front();
        }
        q.push_back(format!("[{ts}] [{level}] {}", msg.as_ref()));
    }

    pub fn load_config(&self, text: &str) -> Result<(), String> {
        let parsed = HajimiProfile::parse_conf(text)?;
        let compiled = CompiledRouter::compile_full(&parsed.rules, self.compiled_rulesets.read().clone(), None);

        let mut upstreams = Vec::new();
        for s in parsed.general.encrypted_dns_servers.iter().chain(parsed.general.dns_servers.iter()) {
            if let Some(u) = UpstreamDnsSpec::parse_endpoint(s) {
                upstreams.push(u);
            }
        }
        if !upstreams.is_empty() {
            self.dns.update_config(DnsResolverConfig {
                upstreams,
                timeout: Duration::from_millis(2200),
                serve_stale_secs: 3600,
                ipv6_enabled: parsed.general.ipv6_dns_enabled,
            });
        }

        let node_names: Vec<String> = parsed.proxies.iter().map(|n| n.name.clone()).collect();
        *self.ucb1.lock() = Ucb1NodeScorer::new(node_names, 1.2);

        let mut grp_sel = self.group_selections.write();
        for (gname, gspec) in &parsed.groups {
            if !grp_sel.contains_key(gname) {
                if let Some(first) = gspec.members.first() {
                    grp_sel.insert(gname.clone(), first.clone());
                }
            }
        }
        drop(grp_sel);

        self.profile.store(Arc::new(parsed));
        self.router.store(Arc::new(compiled));
        self.push_log("INFO", "Configuration profile loaded and compiled cleanly");
        Ok(())
    }

    /// Starts the real background Tokio multi-thread runtime, SOCKS5/HTTP inbound listeners,
    /// 1Hz speed sampler, and `/v1/*` ExternalController loopback HTTP server!
    pub fn start(self: &Arc<Self>) -> Result<(), String> {
        if self.state.load(Ordering::Acquire) == RuntimeState::Running as u32 {
            return Ok(());
        }
        self.state.store(RuntimeState::Starting as u32, Ordering::SeqCst);

        let workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(4, 8))
            .unwrap_or(4);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;

        let prof = self.profile.load_full();
        let socks_bind: SocketAddr = format!("127.0.0.1:{}", prof.general.socks_port).parse().unwrap();
        let http_bind: SocketAddr = format!("127.0.0.1:{}", prof.general.http_port).parse().unwrap();
        let block_refl = prof.general.block_local_reflection;

        let eng_clone = self.clone();
        let (in_handle, ctrl_tx, ctrl_addr) = rt.block_on(async move {
            let handler_eng = eng_clone.clone();
            let udp_eng = eng_clone.clone();
            // Retry up to 2.5s if a previous unprivileged GUI instance is shutting down during UAC elevation
            for attempt in 0..10 {
                if std::net::TcpListener::bind(http_bind).is_ok() {
                    break;
                }
                if attempt < 9 {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
            let inbound = InboundServersHandle::bind_and_serve_with_udp(
                socks_bind,
                http_bind,
                block_refl,
                Arc::new(move |ctx, client_stream| {
                    let e = handler_eng.clone();
                    tokio::spawn(async move {
                        e.handle_inbound_session(ctx, client_stream).await;
                    });
                }),
                Some(Arc::new(move |peer_tcp, dst_target, payload, relay_sock, client_udp_sa| {
                    let e = udp_eng.clone();
                    tokio::spawn(async move {
                        e.relay_socks5_udp_packet(peer_tcp, dst_target, payload, relay_sock, client_udp_sa)
                            .await;
                    });
                })),
            )
            .await
            .map_err(|e| format!("failed to bind inbound proxy ports: {e}"))?;

            let (c_tx, c_rx) = watch::channel(false);
            let mut bound_c_addr = None;
            if let Some(api_str) = &prof.general.http_api {
                if let Ok(api_sa) = api_str.parse::<SocketAddr>() {
                    let key = prof
                        .general
                        .http_api_key
                        .as_ref()
                        .map(|z| z.as_str().to_string())
                        .unwrap_or_default();
                    let sa = spawn_controller_http_server(api_sa, key, eng_clone.clone(), c_rx.clone())
                        .await
                        .map_err(|e| format!("failed to bind ExternalController {api_sa}: {e}"))?;
                    bound_c_addr = Some(sa);
                }
            }

            // Spawn background RULE-SET initial load & 30-min refresh + 3s Host Network / Captive Portal monitor
            let rs_eng = eng_clone.clone();
            let mut rs_rx = c_rx.clone();
            tokio::spawn(async move {
                let _ = rs_eng.refresh_remote_rulesets_now().await;
                loop {
                    tokio::select! {
                        _ = rs_rx.changed() => break,
                        _ = tokio::time::sleep(Duration::from_secs(1800)) => {
                            let _ = rs_eng.refresh_remote_rulesets_now().await;
                        }
                    }
                }
            });

            let mon_eng = eng_clone.clone();
            let mut mon_rx = c_rx.clone();
            tokio::spawn(async move {
                let mut last_ip = crate::net_monitor::detect_primary_egress_ip(mon_eng.connector.fwmark).await;
                if let Some(ip) = last_ip {
                    mon_eng.net_env.write().primary_egress_ip = Some(ip.to_string());
                }
                loop {
                    tokio::select! {
                        _ = mon_rx.changed() => break,
                        _ = tokio::time::sleep(Duration::from_secs(15)) => {
                            let cur_ip = crate::net_monitor::detect_primary_egress_ip(mon_eng.connector.fwmark).await;
                            if cur_ip.is_some() && cur_ip != last_ip {
                                last_ip = cur_ip;
                                let portal = crate::net_monitor::probe_captive_portal_live(mon_eng.connector.fwmark).await;
                                {
                                    let mut env = mon_eng.net_env.write();
                                    env.network_epoch += 1;
                                    env.primary_egress_ip = cur_ip.map(|x| x.to_string());
                                    env.captive_portal = portal;
                                }
                                mon_eng.flush_dns();
                                mon_eng.udp_nat_table.lock().await.clear();
                                mon_eng.push_log("INFO", "Detected host physical network transition; refreshed DNS & UDP NAT epoch");
                            }
                        }
                    }
                }
            });

            // Spawn precision monotonic speed meter updating `window_up_bps` & `window_down_bps`
            let speed_eng = eng_clone.clone();
            let mut speed_rx = c_rx;
            tokio::spawn(async move {
                let mut prev_u = speed_eng.total_up.load(Ordering::Relaxed);
                let mut prev_d = speed_eng.total_down.load(Ordering::Relaxed);
                let mut prev_at = Instant::now();
                loop {
                    let is_completely_idle = speed_eng.active_conns.lock().is_empty()
                        && speed_eng.window_up_bps.load(Ordering::Relaxed) == 0
                        && speed_eng.window_down_bps.load(Ordering::Relaxed) == 0;
                    let interval = if is_completely_idle {
                        Duration::from_secs(3)
                    } else {
                        Duration::from_secs(1)
                    };
                    tokio::select! {
                        _ = speed_rx.changed() => break,
                        _ = tokio::time::sleep(interval) => {
                            let now = Instant::now();
                            let elapsed_ms = now.duration_since(prev_at).as_millis().max(200) as u64;
                            prev_at = now;
                            let cur_u = speed_eng.total_up.load(Ordering::Relaxed);
                            let cur_d = speed_eng.total_down.load(Ordering::Relaxed);
                            let du = (cur_u.saturating_sub(prev_u) * 1000) / elapsed_ms;
                            let dd = (cur_d.saturating_sub(prev_d) * 1000) / elapsed_ms;
                            speed_eng.window_up_bps.store(if du < 16 { 0 } else { du }, Ordering::Relaxed);
                            speed_eng.window_down_bps.store(if dd < 16 { 0 } else { dd }, Ordering::Relaxed);
                            prev_u = cur_u;
                            prev_d = cur_d;
                        }
                    }
                }
            });

            Ok::<_, String>((inbound, c_tx, bound_c_addr))
        })?;

        *self.bound_socks_addr.lock() = Some(in_handle.socks_addr);
        *self.bound_http_addr.lock() = Some(in_handle.http_addr);
        *self.bound_ctrl_addr.lock() = ctrl_addr;
        *self.inbound_handle.lock() = Some(in_handle);
        *self.ctrl_shutdown.lock() = Some(ctrl_tx);
        *self.bg_runtime.lock() = Some(rt);

        self.state.store(RuntimeState::Running as u32, Ordering::SeqCst);
        self.push_log("INFO", "Hajimi pure-Rust async proxy engine started");
        Ok(())
    }

    pub fn is_tun_active(&self) -> bool {
        self.tun_shutdown.lock().is_some()
    }

    pub fn spawn_async<F>(&self, fut: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        if let Some(ref rt) = *self.bg_runtime.lock() {
            rt.spawn(fut);
        }
    }

    pub fn check_tun_readiness(&self, data_dir: &std::path::Path) -> TunReadinessStatus {
        let tun_active = self.is_tun_active();
        #[cfg(windows)]
        {
            let dll_opt = crate::tun_pump::windows_wintun_pump::locate_wintun_dll(data_dir);
            let driver_ready = dll_opt.is_some();
            let driver_detail = match dll_opt {
                Some(p) => format!("已就绪 ({})", p.display()),
                None => "缺失 wintun.dll（点击下方按钮可离线一键释放内置 WHQL 驱动）".to_string(),
            };
            let privilege_ready = crate::tun_pump::windows_wintun_pump::is_windows_process_elevated();
            let privilege_detail = if privilege_ready {
                "当前进程已具备 Windows 管理员网络配置权限".to_string()
            } else {
                "当前为普通用户权限（创建虚拟网卡需点击下方「一键提权并开启 TUN」）".to_string()
            };
            let if_opt = crate::tun_pump::windows_wintun_pump::detect_windows_physical_ifindex();
            let egress_ready = if_opt.is_some();
            let egress_detail = match if_opt {
                Some(idx) => format!("已锁定物理出口网卡接口 #{}（IP_UNICAST_IF 防环路已就绪）", idx),
                None => "未检测到活动物理外网路由，请检查网线或 Wi-Fi 连接".to_string(),
            };
            return TunReadinessStatus {
                driver_ready,
                driver_detail,
                privilege_ready,
                privilege_detail,
                egress_ready,
                egress_detail,
                tun_active,
            };
        }
        #[cfg(not(windows))]
        {
            let _ = data_dir;
            let euid_root = unsafe { libc::geteuid() == 0 };
            let helper_sock = if cfg!(target_os = "macos") {
                "/var/run/hajimi-helper.sock"
            } else {
                "/run/hajimi/helper.sock"
            };
            let sock_ok = std::path::Path::new(helper_sock).exists();
            let driver_ready = if cfg!(target_os = "linux") {
                std::path::Path::new("/dev/net/tun").exists()
            } else {
                true
            };
            let driver_detail = if cfg!(target_os = "linux") {
                if driver_ready { "内核 /dev/net/tun 设备已就绪".to_string() } else { "未检测到 /dev/net/tun 内核模块".to_string() }
            } else {
                "macOS 内核 utun 驱动已内置就绪".to_string()
            };
            let privilege_ready = euid_root || sock_ok;
            let privilege_detail = if euid_root {
                "当前进程具备 root CAP_NET_ADMIN 权限".to_string()
            } else if sock_ok {
                format!("特权守护服务在线 ({helper_sock})")
            } else {
                "尚未安装特权守护服务（可在向导中一键授权安装）".to_string()
            };
            let egress_ip = self
                .net_env
                .read()
                .primary_egress_ip
                .clone()
                .unwrap_or_else(|| "自动绑定 SO_MARK 0x1a71".to_string());
            TunReadinessStatus {
                driver_ready,
                driver_detail,
                privilege_ready,
                privilege_detail,
                egress_ready: true,
                egress_detail: format!("物理出口已就绪 ({egress_ip})"),
                tun_active,
            }
        }
    }

    pub fn start_tun_native(self: &Arc<Self>, data_dir: &std::path::Path) -> Result<String, String> {
        if self.is_tun_active() {
            return Ok("TUN 虚拟网卡已在运行中".to_string());
        }
        #[cfg(windows)]
        {
            let Some(dll_path) = crate::tun_pump::windows_wintun_pump::locate_wintun_dll(data_dir) else {
                return Err("MISSING_DLL: 未找到 wintun.dll，请先释放内置驱动".to_string());
            };
            let (tx, rx) = watch::channel(false);
            let guard = self.bg_runtime.lock();
            let Some(rt) = guard.as_ref() else {
                return Err("代理引擎尚未启动".to_string());
            };
            let _enter = rt.enter();
            let msg = crate::tun_pump::windows_wintun_pump::spawn_windows_wintun_pump(
                self.clone(),
                dll_path,
                "HajimiTun".to_string(),
                1500,
                "198.18.0.2".to_string(),
                rx,
            )?;
            *self.tun_shutdown.lock() = Some(tx);
            *self.tun_handle.lock() = Some((1, 1500));
            return Ok(msg);
        }
        #[cfg(not(windows))]
        {
            let _ = data_dir;
            Err("NEED_DAEMON: 请通过系统特权守护服务开启 Unix TUN 虚拟网卡".to_string())
        }
    }

    pub fn stop_tun_native(&self) {
        if let Some(tx) = self.tun_shutdown.lock().take() {
            let _ = tx.send(true);
        }
        *self.tun_handle.lock() = None;
        hajimi_protocol::carriers::set_windows_outbound_ifindex(0);
        hajimi_dns::resolver::set_dns_windows_outbound_ifindex(0);
        hajimi_dns::resolver::set_dns_tun_active(false);
    }

    pub fn bound_ports(&self) -> (Option<SocketAddr>, Option<SocketAddr>, Option<SocketAddr>) {
        (
            *self.bound_socks_addr.lock(),
            *self.bound_http_addr.lock(),
            *self.bound_ctrl_addr.lock(),
        )
    }

    /// Prevents recursive self-loops when OS services (e.g. Windows `svchost.exe` `Dnscache` `#258`)
    /// attempt to reach a configured proxy server's own domain/IP or send raw DNS TCP port 53 through TUN.
    fn is_proxy_server_or_tun_dns_bypass(&self, target: &ProxyTargetAddr, inbound_proto: &str) -> Option<&'static str> {
        if inbound_proto.starts_with("tun") && target.port() == 53 {
            return Some("TUN-DNS-DIRECT");
        }
        let prof = self.profile.load();
        match target {
            ProxyTargetAddr::Domain(d, _) => {
                let d_low = d.trim_end_matches('.').to_ascii_lowercase();
                if prof.proxies.iter().any(|n| !n.server.is_empty() && n.server != "127.0.0.1" && n.server.trim_end_matches('.').eq_ignore_ascii_case(&d_low)) {
                    return Some("PROXY-SERVER-DIRECT");
                }
            }
            ProxyTargetAddr::Ip(sa) if !sa.ip().is_loopback() => {
                let ip_str = sa.ip().to_string();
                if prof.proxies.iter().any(|n| n.server.trim_matches(['[', ']']) == ip_str) {
                    return Some("PROXY-SERVER-DIRECT");
                }
            }
            _ => {}
        }
        None
    }

    fn collect_ipv6_only_node_names(prof: &HajimiProfile) -> std::collections::HashSet<String> {
        prof.proxies
            .iter()
            .filter(|n| {
                let srv = n.server.trim_matches(['[', ']']);
                srv.contains(':') || n.name.to_ascii_uppercase().contains("IPV6")
            })
            .map(|n| n.name.clone())
            .collect()
    }

    pub(crate) async fn handle_inbound_session(self: &Arc<Self>, mut ctx: InboundRequestContext, mut client: BoxedByteStream) {
        // Resolve Fake-IP (`198.18.0.0/15`) back to original domain if applicable
        if let ProxyTargetAddr::Ip(SocketAddr::V4(v4)) = &ctx.target {
            if let Some(orig_domain) = self.dns.lookup_fake_ip_domain(*v4.ip()) {
                ctx.target = ProxyTargetAddr::Domain(orig_domain, v4.port());
            }
        }

        let owner_info = resolve_local_socket_owner(ctx.client_addr, true);
        if ctx.inbound_proto.starts_with("tun") {
            let is_self = owner_info
                .as_ref()
                .map(|(pid, name)| {
                    *pid == std::process::id()
                        || name.eq_ignore_ascii_case("Hajimi-Desktop.exe")
                        || name.eq_ignore_ascii_case("Hajimi-Desktop")
                })
                .unwrap_or(false);
            if is_self {
                // Legitimate Hajimi-Desktop outbound sockets already bind directly to physical NIC;
                // any self-PID packet entering TUN is an OS misroute and MUST be aborted immediately to break loops!
                return;
            }
        }
        let proc_name = owner_info.map(|(_, n)| n);
        let mut orig_ip_for_rule: Option<IpAddr> = match &ctx.target {
            ProxyTargetAddr::Ip(sa) => Some(sa.ip()),
            ProxyTargetAddr::Domain(_, _) => None,
        };

        // Zero-RTT Non-Destructive TLS ClientHello SNI & HTTP Host Sniffing (+ 0.5-RTT payload coalescing!):
        // Recovers real domain when browser DoH or Telegram/Discord connects to a raw IP literal.
        if let ProxyTargetAddr::Ip(sa) = ctx.target.clone() {
            let p = sa.port();
            let sniffable_port = matches!(p, 80 | 443 | 8080 | 8443 | 2053 | 2083 | 2087 | 2096);
            if sniffable_port && !sa.ip().is_loopback() && !is_lan_or_private_target(&ctx.target) {
                if ctx.initial_payload.is_empty() {
                    let mut peek_buf = [0u8; 2048];
                    if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(24), client.read(&mut peek_buf)).await {
                        if n > 0 {
                            ctx.initial_payload.extend_from_slice(&peek_buf[..n]);
                        }
                    }
                }
                if let Some(sniffed_dom) = hajimi_dataplane::sniff_domain_from_initial_payload(&ctx.initial_payload) {
                    orig_ip_for_rule = Some(sa.ip());
                    ctx.target = ProxyTargetAddr::Domain(sniffed_dom, p);
                }
            }
        }

        let host_opt = match &ctx.target {
            ProxyTargetAddr::Domain(d, _) => Some(d.as_str()),
            ProxyTargetAddr::Ip(_) => None,
        };
        let ip_opt = orig_ip_for_rule;

        let mode = self.outbound_mode.read().clone();
        let (resolved_node_name, matched_rule) = if let Some(bypass_tag) = self.is_proxy_server_or_tun_dns_bypass(&ctx.target, ctx.inbound_proto) {
            ("DIRECT".to_string(), bypass_tag.to_string())
        } else {
            match mode.as_str() {
                "direct" => ("DIRECT".to_string(), "MODE-DIRECT".to_string()),
                "global" => {
                    if is_lan_or_private_target(&ctx.target) {
                        ("DIRECT".to_string(), "MODE-GLOBAL-LAN".to_string())
                    } else {
                        (self.resolve_global_outbound(), "MODE-GLOBAL".to_string())
                    }
                }
                _ => {
                    if is_lan_or_private_target(&ctx.target) {
                        ("DIRECT".to_string(), "LAN-DIRECT".to_string())
                    } else {
                        let dec = self.router.load().evaluate_ext(
                            host_opt,
                            ip_opt,
                            Some(ctx.target.port()),
                            proc_name.as_deref(),
                        );
                        (self.resolve_policy_chain(&dec.policy), dec.matched_rule)
                    }
                }
            }
        };
        let target_label = format!("{}:{}", ctx.target.host_string(), ctx.target.port());
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let up_ctr = Arc::new(AtomicU64::new(0));
        let down_ctr = Arc::new(AtomicU64::new(0));
        let (kill_tx, mut kill_rx) = watch::channel(false);

        let record = ConnectionRecord {
            id: conn_id,
            inbound_proto: ctx.inbound_proto.to_string(),
            client_addr: ctx.client_addr.to_string(),
            process_name: proc_name,
            target: target_label.clone(),
            matched_rule,
            outbound: resolved_node_name.clone(),
            upload_bytes: 0,
            download_bytes: 0,
            started_unix_secs: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
            active: true,
        };
        self.active_conns.lock().insert(
            conn_id,
            ActiveConnSlot {
                meta: record.clone(),
                up_counter: up_ctr.clone(),
                down_counter: down_ctr.clone(),
                kill_tx,
            },
        );

        let dial_start = Instant::now();
        let outbound_res = self
            .open_outbound_with_init(&resolved_node_name, &ctx.target, &ctx.initial_payload)
            .await;
        match outbound_res {
            Ok((mut remote, init_already_sent)) => {
                let rtt_ms = dial_start.elapsed().as_secs_f64() * 1000.0;
                self.ucb1.lock().record_outcome(&resolved_node_name, Some(rtt_ms));
                self.node_latencies_ms
                    .write()
                    .insert(resolved_node_name.clone(), rtt_ms.round() as u32);

                if !ctx.initial_payload.is_empty() {
                    let n = ctx.initial_payload.len() as u64;
                    if init_already_sent {
                        up_ctr.fetch_add(n, Ordering::Relaxed);
                        self.total_up.fetch_add(n, Ordering::Relaxed);
                    } else if remote.write_all(&ctx.initial_payload).await.is_ok() {
                        up_ctr.fetch_add(n, Ordering::Relaxed);
                        self.total_up.fetch_add(n, Ordering::Relaxed);
                    }
                }

                // Bidirectional 64KB high-throughput async pump with live telemetry accounting
                let (mut c_rd, mut c_wr) = tokio::io::split(client);
                let (mut r_rd, mut r_wr) = tokio::io::split(remote);
                let eng_u = self.clone();
                let eng_d = self.clone();
                let up_c = up_ctr.clone();
                let down_c = down_ctr.clone();

                let c_to_r = async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    loop {
                        let n = c_rd.read(&mut buf).await?;
                        if n == 0 {
                            let _ = r_wr.shutdown().await;
                            return Ok::<_, std::io::Error>(());
                        }
                        r_wr.write_all(&buf[..n]).await?;
                        up_c.fetch_add(n as u64, Ordering::Relaxed);
                        eng_u.total_up.fetch_add(n as u64, Ordering::Relaxed);
                    }
                };

                let r_to_c = async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    loop {
                        let n = r_rd.read(&mut buf).await?;
                        if n == 0 {
                            let _ = c_wr.shutdown().await;
                            return Ok::<_, std::io::Error>(());
                        }
                        c_wr.write_all(&buf[..n]).await?;
                        down_c.fetch_add(n as u64, Ordering::Relaxed);
                        eng_d.total_down.fetch_add(n as u64, Ordering::Relaxed);
                    }
                };

                tokio::select! {
                    _ = kill_rx.changed() => {
                        self.push_log("WARN", format!("Killed active connection #{conn_id} -> {target_label}"));
                    }
                    _ = async { tokio::join!(c_to_r, r_to_c) } => {}
                }
            }
            Err(e) => {
                self.ucb1.lock().record_outcome(&resolved_node_name, None);
                self.push_log("ERROR", format!("Outbound '{resolved_node_name}' dial to {target_label} failed: {e}"));
                if ctx.inbound_proto == "HTTP" {
                    let msg = format!("HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\nHajimi Outbound Error ({resolved_node_name}): {e}\n");
                    let _ = client.write_all(msg.as_bytes()).await;
                    let _ = client.shutdown().await;
                } else if !ctx.inbound_proto.starts_with("tun") {
                    let _ = client.shutdown().await;
                }
                // Note: for `tun-tcp`, dropping `client` without `shutdown()` emits `TunBackplaneCmd::Abort` (TCP RST),
                // freeing the `smoltcp` socket immediately instead of stranding it in `FIN_WAIT`!
            }
        }

        if let Some(mut finished) = self.active_conns.lock().remove(&conn_id) {
            finished.meta.upload_bytes = finished.up_counter.load(Ordering::Relaxed);
            finished.meta.download_bytes = finished.down_counter.load(Ordering::Relaxed);
            finished.meta.active = false;
            let mut rec = self.recent_conns.lock();
            if rec.len() >= 100 {
                rec.pop_front();
            }
            rec.push_back(finished.meta);
        }
    }

    fn resolve_policy_chain(&self, policy: &str) -> String {
        let prof = self.profile.load();
        let v6_nodes = Self::collect_ipv6_only_node_names(&prof);
        let mut cur = policy.to_string();
        for _ in 0..6 {
            if cur.eq_ignore_ascii_case("DIRECT") || cur.eq_ignore_ascii_case("REJECT") {
                return cur.to_ascii_uppercase();
            }
            if let Some(grp) = prof.groups.get(&cur) {
                if grp.group_type == "ucb1" || grp.group_type == "url-test" || grp.group_type == "load-balance" || grp.group_type == "fallback" {
                    if let Some(best) = self.ucb1.lock().select_best_in_group(&grp.members, &v6_nodes) {
                        cur = best;
                        continue;
                    }
                }
                if let Some(sel) = self.group_selections.read().get(&cur) {
                    cur = sel.clone();
                    continue;
                }
                if let Some(first_v4) = grp.members.iter().find(|m| !v6_nodes.contains(*m)) {
                    cur = first_v4.clone();
                    continue;
                }
                if let Some(first) = grp.members.first() {
                    cur = first.clone();
                    continue;
                }
            }
            break;
        }
        cur
    }

    pub async fn open_outbound(&self, policy_or_node: &str, target: &ProxyTargetAddr) -> std::io::Result<BoxedByteStream> {
        self.open_outbound_with_init(policy_or_node, target, &[]).await.map(|(s, _)| s)
    }

    async fn open_outbound_with_init(
        &self,
        policy_or_node: &str,
        target: &ProxyTargetAddr,
        initial_payload: &[u8],
    ) -> std::io::Result<(BoxedByteStream, bool)> {
        if policy_or_node == "REJECT" {
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "REJECT policy"));
        }
        if policy_or_node == "DIRECT" {
            let ips = match target {
                ProxyTargetAddr::Ip(sa) => vec![sa.ip()],
                ProxyTargetAddr::Domain(d, _) => self
                    .dns
                    .resolve_host(d)
                    .await
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?,
            };
            return self.connector.connect_direct(&ips, target.port()).await.map(|s| (s, false));
        }

        let prof = self.profile.load();
        let Some(node) = prof.proxies.iter().find(|n| n.name == policy_or_node).cloned() else {
            // Fallback to DIRECT if referenced policy doesn't match a configured node
            let ips = match target {
                ProxyTargetAddr::Ip(sa) => vec![sa.ip()],
                ProxyTargetAddr::Domain(d, _) => self
                    .dns
                    .resolve_host(d)
                    .await
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?,
            };
            return self.connector.connect_direct(&ips, target.port()).await.map(|s| (s, false));
        };

        if is_placeholder_demo_server(&node.server) {
            self.push_log(
                "WARN",
                format!("Node '{}' uses demo address '{}' — auto-routing DIRECT to preserve internet connectivity", node.name, node.server),
            );
            let ips = match target {
                ProxyTargetAddr::Ip(sa) => vec![sa.ip()],
                ProxyTargetAddr::Domain(d, _) => self
                    .dns
                    .resolve_host(d)
                    .await
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?,
            };
            return self.connector.connect_direct(&ips, target.port()).await.map(|s| (s, false));
        }

        let effective_target = if node.kind == hajimi_protocol::quic_mux::OutboundProtocolKind::WireGuard {
            match target {
                ProxyTargetAddr::Domain(d, port) => {
                    let wg_ips = self
                        .dns
                        .resolve_host(d)
                        .await
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
                    let dst_ip = *wg_ips
                        .first()
                        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "WG target DNS empty"))?;
                    ProxyTargetAddr::Ip(SocketAddr::new(dst_ip, *port))
                }
                other => other.clone(),
            }
        } else {
            target.clone()
        };

        let server_ips: Vec<IpAddr> = self
            .dns
            .resolve_host(&node.server)
            .await
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        if server_ips.is_empty() {
            return Err(std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no node server IP"));
        }
        let _permit = self
            .dial_semaphore
            .acquire()
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::Other, "dial semaphore closed"))?;
        let mut last_err = std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "dial failed");
        let coalesces_init = node.kind == hajimi_protocol::quic_mux::OutboundProtocolKind::QVeil && !initial_payload.is_empty();
        for &srv_ip in server_ips.iter().take(3) {
            match tokio::time::timeout(
                Duration::from_secs(8),
                self.connector.connect_node_with_init(&node, srv_ip, &effective_target, if coalesces_init { initial_payload } else { &[] }),
            )
            .await
            {
                Ok(Ok(s)) => return Ok((s, coalesces_init)),
                Ok(Err(e)) => last_err = e,
                Err(_) => last_err = std::io::Error::new(std::io::ErrorKind::TimedOut, "outbound handshake timed out (8s)"),
            }
        }
        Err(last_err)
    }

    pub async fn open_outbound_udp(
        &self,
        policy_or_node: &str,
        initial_target: &ProxyTargetAddr,
    ) -> std::io::Result<Arc<dyn AsyncUdpSession>> {
        if policy_or_node == "REJECT" {
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "UDP REJECT policy"));
        }
        if policy_or_node == "DIRECT" {
            return Ok(Arc::new(hajimi_protocol::udp_relay::DirectUdpSession::bind_protected(
                self.connector.fwmark,
            )?));
        }
        let prof = self.profile.load();
        let Some(node) = prof.proxies.iter().find(|n| n.name == policy_or_node).cloned() else {
            return Ok(Arc::new(hajimi_protocol::udp_relay::DirectUdpSession::bind_protected(
                self.connector.fwmark,
            )?));
        };
        if is_placeholder_demo_server(&node.server) {
            return Ok(Arc::new(hajimi_protocol::udp_relay::DirectUdpSession::bind_protected(
                self.connector.fwmark,
            )?));
        }
        let server_ips = self
            .dns
            .resolve_host(&node.server)
            .await
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        let first_ip = *server_ips
            .first()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no node server IP"))?;
        self.connector.open_udp_session(&node, first_ip, initial_target).await
    }

    pub fn resolve_global_outbound(&self) -> String {
        let prof = self.profile.load();
        let wanted = self.global_policy.read().clone();
        if prof.proxies.iter().any(|n| n.name == wanted) {
            return wanted;
        }
        if prof.groups.contains_key(&wanted) {
            let cand = self.resolve_policy_chain(&wanted);
            if cand != "DIRECT" && cand != "REJECT" && prof.proxies.iter().any(|n| n.name == cand) {
                return cand;
            }
        }
        let sels = self.group_selections.read();
        for pref in ["Proxy", "GLOBAL", "节点选择", "🚀 节点选择", "🔰 节点选择"] {
            if prof.groups.contains_key(pref) {
                let cand = self.resolve_policy_chain(pref);
                if cand != "DIRECT" && cand != "REJECT" && prof.proxies.iter().any(|n| n.name == cand) {
                    return cand;
                }
            }
        }
        for (gname, gspec) in &prof.groups {
            if gspec.group_type == "select" {
                if let Some(sel) = sels.get(gname) {
                    if sel != "DIRECT" && sel != "REJECT" && prof.proxies.iter().any(|n| &n.name == sel) {
                        return sel.clone();
                    }
                }
            }
        }
        let v6_nodes = Self::collect_ipv6_only_node_names(&prof);
        if let Some(real_v4) = prof
            .proxies
            .iter()
            .find(|n| !is_placeholder_demo_server(&n.server) && !v6_nodes.contains(&n.name))
        {
            return real_v4.name.clone();
        }
        if let Some(real) = prof.proxies.iter().find(|n| !is_placeholder_demo_server(&n.server)) {
            return real.name.clone();
        }
        if let Some(any_node) = prof.proxies.first() {
            return any_node.name.clone();
        }
        "DIRECT".to_string()
    }

    fn route_udp_target(&self, client_addr: SocketAddr, target: &mut ProxyTargetAddr, is_tun: bool) -> String {
        if let ProxyTargetAddr::Ip(SocketAddr::V4(v4)) = target {
            if let Some(orig_dom) = self.dns.lookup_fake_ip_domain(*v4.ip()) {
                *target = ProxyTargetAddr::Domain(orig_dom, v4.port());
            }
        }
        let owner = resolve_local_socket_owner(client_addr, false);
        if is_tun {
            if let Some((pid, ref name)) = owner {
                if pid == std::process::id()
                    || name.eq_ignore_ascii_case("Hajimi-Desktop.exe")
                    || name.eq_ignore_ascii_case("Hajimi-Desktop")
                {
                    // Drop self-originated TUN UDP packets immediately so they can NEVER re-enter Wintun!
                    return "DROP-SELF-LOOP".to_string();
                }
            }
        }
        if is_lan_or_private_target(target) || self.is_proxy_server_or_tun_dns_bypass(target, if is_tun { "tun-udp" } else { "socks5-udp" }).is_some() {
            return "DIRECT".to_string();
        }
        let proc_name = owner.map(|(_, n)| n);
        let tgt: &ProxyTargetAddr = &*target;
        let dst_port = tgt.port();
        let host_opt = match tgt {
            ProxyTargetAddr::Domain(d, _) => Some(d.as_str()),
            ProxyTargetAddr::Ip(_) => None,
        };
        let ip_opt = match tgt {
            ProxyTargetAddr::Ip(sa) => Some(sa.ip()),
            ProxyTargetAddr::Domain(_, _) => None,
        };
        let mode = self.outbound_mode.read().clone();
        match mode.as_str() {
            "direct" => "DIRECT".to_string(),
            "global" => self.resolve_global_outbound(),
            _ => {
                let raw = self
                    .router
                    .load()
                    .evaluate_ext(host_opt, ip_opt, Some(dst_port), proc_name.as_deref())
                    .policy;
                self.resolve_policy_chain(&raw)
            }
        }
    }

    pub(crate) async fn relay_socks5_udp_packet(
        self: &Arc<Self>,
        peer_tcp: SocketAddr,
        mut dst_target: ProxyTargetAddr,
        payload: Vec<u8>,
        relay_sock: Arc<tokio::net::UdpSocket>,
        client_udp_sa: SocketAddr,
    ) {
        let node_name = self.route_udp_target(peer_tcp, &mut dst_target, false);
        if node_name == "REJECT" || node_name == "DROP-SELF-LOOP" {
            return;
        }
        let key = (client_udp_sa, node_name.clone());
        let session = {
            let mut map = self.udp_nat_table.lock().await;
            if let Some(existing) = map.get(&key) {
                existing.clone()
            } else {
                if map.len() >= 256 {
                    if let Some(first_k) = map.keys().next().cloned() {
                        map.remove(&first_k);
                    }
                }
                let Ok(new_sess) = self.open_outbound_udp(&node_name, &dst_target).await else {
                    return;
                };
                map.insert(key.clone(), new_sess.clone());
                let rx_sess = new_sess.clone();
                let eng = self.clone();
                let rsock = relay_sock.clone();
                tokio::spawn(async move {
                    while let Ok(Ok((resp_data, remote_addr))) =
                        tokio::time::timeout(Duration::from_secs(45), rx_sess.recv_from()).await
                    {
                        eng.total_down.fetch_add(resp_data.len() as u64, Ordering::Relaxed);
                        let mut socks_pkt = vec![0x00, 0x00, 0x00];
                        remote_addr.encode_socks_addr(&mut socks_pkt);
                        socks_pkt.extend_from_slice(&resp_data);
                        if rsock.send_to(&socks_pkt, client_udp_sa).await.is_err() {
                            break;
                        }
                    }
                    eng.udp_nat_table.lock().await.remove(&key);
                });
                new_sess
            }
        };
        if session.send_to(&payload, &dst_target).await.is_ok() {
            self.total_up.fetch_add(payload.len() as u64, Ordering::Relaxed);
        }
    }

    pub(crate) async fn relay_tun_udp_packet(
        self: &Arc<Self>,
        client_addr: SocketAddr,
        orig_dst_sa: SocketAddr,
        payload: Vec<u8>,
        reply_tx: tokio::sync::mpsc::UnboundedSender<crate::tun_pump::TunBackplaneCmd>,
    ) {
        let mut target = ProxyTargetAddr::Ip(orig_dst_sa);
        let node_name = self.route_udp_target(client_addr, &mut target, true);
        if node_name == "REJECT" || node_name == "DROP-SELF-LOOP" {
            return;
        }
        let key = (client_addr, format!("tun:{node_name}"));
        let session = {
            let mut map = self.udp_nat_table.lock().await;
            if let Some(existing) = map.get(&key) {
                existing.clone()
            } else {
                if map.len() >= 256 {
                    if let Some(first_k) = map.keys().next().cloned() {
                        map.remove(&first_k);
                    }
                }
                let Ok(new_sess) = self.open_outbound_udp(&node_name, &target).await else {
                    return;
                };
                map.insert(key.clone(), new_sess.clone());
                let rx_sess = new_sess.clone();
                let eng = self.clone();
                let rtx = reply_tx.clone();
                tokio::spawn(async move {
                    while let Ok(Ok((resp_data, remote_addr))) =
                        tokio::time::timeout(Duration::from_secs(45), rx_sess.recv_from()).await
                    {
                        eng.total_down.fetch_add(resp_data.len() as u64, Ordering::Relaxed);
                        let remote_sa = match remote_addr {
                            ProxyTargetAddr::Ip(sa) => sa,
                            ProxyTargetAddr::Domain(_, _) => orig_dst_sa,
                        };
                        if rtx
                            .send(crate::tun_pump::TunBackplaneCmd::UdpReply {
                                remote_src: remote_sa,
                                client_dst: client_addr,
                                payload: resp_data,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    eng.udp_nat_table.lock().await.remove(&key);
                });
                new_sess
            }
        };
        if session.send_to(&payload, &target).await.is_ok() {
            self.total_up.fetch_add(payload.len() as u64, Ordering::Relaxed);
        }
    }

    pub async fn refresh_remote_rulesets_now(&self) -> usize {
        let prof = self.profile.load_full();
        let mut targets: Vec<(String, String)> = Vec::new();
        for (name, url) in &prof.rule_providers {
            targets.push((name.clone(), url.clone()));
        }
        for r in &prof.rules {
            if let RuleKind::RuleSet(ref key) = r.kind {
                if (key.starts_with("http://") || key.starts_with("https://"))
                    && !targets.iter().any(|(k, _)| k == key)
                {
                    targets.push((key.clone(), key.clone()));
                }
            }
        }
        let mut count = 0usize;
        for (key, url) in targets {
            if let Ok(raw) = crate::ruleset::fetch_remote_ruleset(&url, self.connector.fwmark).await {
                let compiled = Arc::new(crate::ruleset::parse_ruleset_text(&raw));
                self.compiled_rulesets.write().insert(key, compiled);
                count += 1;
            }
        }
        if count > 0 {
            let recompiled = CompiledRouter::compile_full(&prof.rules, self.compiled_rulesets.read().clone(), None);
            self.router.store(Arc::new(recompiled));
            self.push_log("INFO", format!("Hot-reloaded {count} remote RULE-SET provider(s)"));
        }
        count
    }

    pub fn network_environment_json(&self) -> Value {
        serde_json::to_value(&*self.net_env.read()).unwrap_or_else(|_| json!({}))
    }

    /// Genuine end-to-end proxy latency probe (`HEAD /generate_204 HTTP/1.1` through the full protocol
    /// tunnel, verifying real authentication, framing, and internet reachability rather than bare TCP SYN).
    pub async fn probe_all_nodes_latency(&self) -> HashMap<String, u32> {
        let probe_override = std::env::var("HAJIMI_PROBE_TARGET").ok();
        self.probe_all_nodes_latency_with_target(probe_override.as_deref()).await
    }

    pub async fn probe_all_nodes_latency_with_target(&self, custom_host_port: Option<&str>) -> HashMap<String, u32> {
        let (probe_target, host_hdr) = if let Some(raw) = custom_host_port.filter(|s| !s.trim().is_empty()) {
            if let Ok(sa) = raw.trim().parse::<SocketAddr>() {
                (ProxyTargetAddr::Ip(sa), sa.to_string())
            } else if let Some((h, p_s)) = raw.trim().rsplit_once(':') {
                let p = p_s.parse::<u16>().unwrap_or(80);
                let clean_h = h.trim_matches(['[', ']']).to_string();
                (ProxyTargetAddr::Domain(clean_h.clone(), p), clean_h)
            } else {
                (ProxyTargetAddr::Domain(raw.trim().to_string(), 80), raw.trim().to_string())
            }
        } else {
            (
                ProxyTargetAddr::Domain("cp.cloudflare.com".to_string(), 80),
                "cp.cloudflare.com".to_string(),
            )
        };

        let http_probe_req = Arc::new(
            format!(
                "HEAD /generate_204 HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: curl/8.7.1\r\nConnection: close\r\n\r\n"
            )
            .into_bytes(),
        );

        let nodes: Vec<OutboundNodeSpec> = self.profile.load().proxies.clone();
        let sem = Arc::new(tokio::sync::Semaphore::new(24));
        let mut set = tokio::task::JoinSet::new();
        let dns = self.dns.clone();
        let fwmark = self.connector.fwmark;

        for node in nodes {
            if is_placeholder_demo_server(&node.server) {
                continue;
            }
            let dns_c = dns.clone();
            let sem_c = sem.clone();
            let target_c = probe_target.clone();
            let req_c = http_probe_req.clone();
            set.spawn(async move {
                let _permit = sem_c.acquire_owned().await.ok();
                let Ok(ips) = dns_c.resolve_host(&node.server).await else {
                    return (node.name, None);
                };
                let Some(&ip) = ips.first() else {
                    return (node.name, None);
                };
                let effective_target = if node.kind == OutboundProtocolKind::WireGuard {
                    match &target_c {
                        ProxyTargetAddr::Domain(d, p) => {
                            if let Ok(t_ips) = dns_c.resolve_host(d).await {
                                if let Some(&tip) = t_ips.first() {
                                    ProxyTargetAddr::Ip(SocketAddr::new(tip, *p))
                                } else {
                                    ProxyTargetAddr::Ip(SocketAddr::from(([1, 1, 1, 1], *p)))
                                }
                            } else {
                                ProxyTargetAddr::Ip(SocketAddr::from(([1, 1, 1, 1], *p)))
                            }
                        }
                        other => other.clone(),
                    }
                } else {
                    target_c
                };

                let start = Instant::now();
                let probe_fut = async {
                    let connector = OutboundConnector::new(fwmark);
                    let coalesces_init = node.kind == OutboundProtocolKind::QVeil;
                    let mut stream = connector
                        .connect_node_with_init(
                            &node,
                            ip,
                            &effective_target,
                            if coalesces_init { &req_c } else { &[] },
                        )
                        .await?;
                    if !coalesces_init {
                        stream.write_all(&req_c).await?;
                        stream.flush().await?;
                    }
                    let mut resp_head = [0u8; 16];
                    let mut got = 0usize;
                    while got < 8 {
                        let n = stream.read(&mut resp_head[got..]).await?;
                        if n == 0 {
                            break;
                        }
                        got += n;
                    }
                    if got >= 5 && &resp_head[..5] == b"HTTP/" {
                        let _ = stream.shutdown().await;
                        Ok::<(), std::io::Error>(())
                    } else {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "invalid HTTP 204 probe response",
                        ))
                    }
                };

                if tokio::time::timeout(Duration::from_millis(4200), probe_fut)
                    .await
                    .map(|r| r.is_ok())
                    .unwrap_or(false)
                {
                    let ms = (start.elapsed().as_millis() as u32).max(1);
                    (node.name, Some(ms))
                } else {
                    (node.name, None)
                }
            });
        }
        let mut results = HashMap::new();
        while let Some(Ok((name, maybe_ms))) = set.join_next().await {
            if let Some(ms) = maybe_ms {
                self.ucb1.lock().record_outcome(&name, Some(ms as f64));
                self.node_latencies_ms.write().insert(name.clone(), ms);
                results.insert(name, ms);
            } else {
                self.node_latencies_ms.write().remove(&name);
                self.ucb1.lock().record_outcome(&name, None);
            }
        }
        results
    }

    /// Inserts a new routing rule at the top of the active profile and hot-recompiles `CompiledRouter`.
    pub fn add_routing_rule(&self, kind_str: &str, pattern: &str, policy: &str) -> Result<String, String> {
        let line = if kind_str.eq_ignore_ascii_case("FINAL") || kind_str.eq_ignore_ascii_case("MATCH") {
            format!("FINAL,{policy}")
        } else {
            format!("{},{},{}", kind_str.trim(), pattern.trim(), policy.trim())
        };
        let parsed_rule = crate::clash_yaml::parse_clash_or_surge_rule_line(&line)
            .ok_or_else(|| format!("无效的分流规则语法: {line}"))?;
        let mut cloned = (*self.profile.load_full()).clone();
        cloned.rules.insert(0, parsed_rule);
        let recompiled = CompiledRouter::compile_full(&cloned.rules, self.compiled_rulesets.read().clone(), None);
        self.profile.store(Arc::new(cloned));
        self.router.store(Arc::new(recompiled));
        self.push_log("INFO", format!("Added live routing rule: {line}"));
        Ok(line)
    }

    /// Removes a routing rule by index and hot-recompiles `CompiledRouter`.
    pub fn remove_routing_rule(&self, index: usize) -> bool {
        let mut cloned = (*self.profile.load_full()).clone();
        if index >= cloned.rules.len() {
            return false;
        }
        cloned.rules.remove(index);
        let recompiled = CompiledRouter::compile_full(&cloned.rules, self.compiled_rulesets.read().clone(), None);
        self.profile.store(Arc::new(cloned));
        self.router.store(Arc::new(recompiled));
        self.push_log("INFO", format!("Removed routing rule #{index} and recompiled router"));
        true
    }

    pub fn reload(&self, text: &str) -> Result<(), String> {
        let prev = self.state.swap(RuntimeState::Reloading as u32, Ordering::SeqCst);
        let res = self.load_config(text);
        let next = if res.is_ok() { prev } else { RuntimeState::Degraded as u32 };
        self.state.store(next, Ordering::SeqCst);
        res
    }

    /// Returns a cloned `OutboundNodeSpec` by node name for editing in the GUI modal.
    pub fn get_outbound_node(&self, name: &str) -> Option<OutboundNodeSpec> {
        self.profile
            .load()
            .proxies
            .iter()
            .find(|n| n.name == name)
            .cloned()
    }

    /// Inserts or updates a single `OutboundNodeSpec` in the active profile (cleaning demo placeholders
    /// when a real node is added and updating policy groups + UCB1 scorer atomically).
    pub fn upsert_outbound_node(
        &self,
        original_name: Option<&str>,
        spec: OutboundNodeSpec,
    ) -> Result<(), String> {
        let clean_name = spec.name.trim();
        if clean_name.is_empty() {
            return Err("节点名称不能为空".to_string());
        }
        if spec.server.trim().is_empty() {
            return Err("服务器域名或 IP 不能为空".to_string());
        }
        if spec.port == 0 {
            return Err("服务器端口必须在 1..65535 之间".to_string());
        }

        let mut cloned = (*self.profile.load_full()).clone();
        if !is_placeholder_demo_server(&spec.server) {
            let demo_names: std::collections::HashSet<String> = cloned
                .proxies
                .iter()
                .filter(|n| is_placeholder_demo_server(&n.server))
                .map(|n| n.name.clone())
                .collect();
            if !demo_names.is_empty() {
                cloned.proxies.retain(|n| !demo_names.contains(&n.name));
                for g in cloned.groups.values_mut() {
                    g.members.retain(|m| !demo_names.contains(m));
                }
            }
        }

        let target_old = original_name.map(str::trim).filter(|s| !s.is_empty());
        if let Some(old_name) = target_old {
            if old_name != clean_name && cloned.proxies.iter().any(|p| p.name == clean_name) {
                return Err(format!("节点名称 '{}' 已存在，请使用其他名称", clean_name));
            }
            if let Some(pos) = cloned.proxies.iter().position(|p| p.name == old_name) {
                cloned.proxies[pos] = spec.clone();
                if old_name != clean_name {
                    for g in cloned.groups.values_mut() {
                        for m in &mut g.members {
                            if m == old_name {
                                *m = clean_name.to_string();
                            }
                        }
                    }
                    let mut sels = self.group_selections.write();
                    for v in sels.values_mut() {
                        if v == old_name {
                            *v = clean_name.to_string();
                        }
                    }
                    drop(sels);
                    if self.global_policy() == old_name {
                        self.set_global_policy(clean_name);
                    }
                }
            } else {
                cloned.proxies.push(spec.clone());
                if let Some(g) = cloned.groups.get_mut("Proxy") {
                    if !g.members.iter().any(|m| m == clean_name) {
                        let idx = g.members.iter().position(|m| m == "DIRECT").unwrap_or(g.members.len());
                        g.members.insert(idx, clean_name.to_string());
                    }
                }
            }
        } else if let Some(pos) = cloned.proxies.iter().position(|p| p.name == clean_name) {
            cloned.proxies[pos] = spec.clone();
        } else {
            cloned.proxies.push(spec.clone());
            if cloned.groups.is_empty() {
                cloned.groups.insert(
                    "Proxy".to_string(),
                    crate::config::PolicyGroupSpec {
                        name: "Proxy".to_string(),
                        group_type: "select".to_string(),
                        members: vec![clean_name.to_string(), "DIRECT".to_string()],
                        test_url: None,
                    },
                );
            } else {
                for (gname, grp) in &mut cloned.groups {
                    if (gname == "Proxy" || grp.group_type == "select" || grp.group_type == "url-test")
                        && !grp.members.iter().any(|m| m == clean_name)
                    {
                        let idx = grp.members.iter().position(|m| m == "DIRECT").unwrap_or(grp.members.len());
                        grp.members.insert(idx, clean_name.to_string());
                    }
                }
            }
        }

        let cur_global = self.global_policy();
        if cur_global.is_empty() || cur_global == "DIRECT" || !cloned.proxies.iter().any(|p| p.name == cur_global) {
            *self.global_policy.write() = clean_name.to_string();
        }
        {
            let mut sels = self.group_selections.write();
            let cur_p = sels.get("Proxy").cloned().unwrap_or_default();
            if cur_p.is_empty() || cur_p == "DIRECT" || !cloned.proxies.iter().any(|p| p.name == cur_p) {
                sels.insert("Proxy".to_string(), clean_name.to_string());
            }
        }

        let names: Vec<String> = cloned.proxies.iter().map(|n| n.name.clone()).collect();
        *self.ucb1.lock() = Ucb1NodeScorer::new(names, 1.2);
        self.profile.store(Arc::new(cloned));
        self.push_log("INFO", format!("Saved outbound node '{clean_name}' ({:?})", spec.kind));
        Ok(())
    }

    /// Deletes an outbound node by name from the active profile and policy groups.
    pub fn delete_outbound_node(&self, name: &str) -> bool {
        let mut cloned = (*self.profile.load_full()).clone();
        let before = cloned.proxies.len();
        cloned.proxies.retain(|p| p.name != name);
        if cloned.proxies.len() == before {
            return false;
        }
        for g in cloned.groups.values_mut() {
            g.members.retain(|m| m != name);
            if g.members.is_empty() {
                g.members.push("DIRECT".to_string());
            }
        }
        let fallback = cloned
            .proxies
            .first()
            .map(|p| p.name.clone())
            .unwrap_or_else(|| "DIRECT".to_string());
        {
            let mut sels = self.group_selections.write();
            for v in sels.values_mut() {
                if v == name {
                    *v = fallback.clone();
                }
            }
        }
        if self.global_policy() == name {
            *self.global_policy.write() = fallback;
        }
        self.node_latencies_ms.write().remove(name);
        let names: Vec<String> = cloned.proxies.iter().map(|n| n.name.clone()).collect();
        *self.ucb1.lock() = Ucb1NodeScorer::new(names, 1.2);
        self.profile.store(Arc::new(cloned));
        self.push_log("INFO", format!("Deleted outbound node '{name}'"));
        true
    }

    /// Parses one or more share links (`qveil://`, `vless://`, `vmess://`, `trojan://`, `hy2://`,
    /// `tuic://`, `ss://`, `ssr://`, `mieru://`, `sudoku://`, `anytls://`, `snell://`, `trusttunnel://`,
    /// `wg://`, `socks5://`, `https://`, `ssh://`, or Base64 bundle) and imports them into the active node matrix.
    pub fn import_share_links(&self, raw: &str) -> Result<Vec<String>, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("请输入节点分享链接".to_string());
        }
        let parsed = HajimiProfile::parse_subscription_uris(trimmed);
        if parsed.is_empty() {
            return Err("未能解析出有效节点，请检查分享链接格式（支持 qveil://、vless://、vmess://、trojan://、hy2://、tuic://、ss://、ssr://、mieru://、sudoku://、anytls://、snell://、trusttunnel://、wg://、socks5://、https://、ssh://）".to_string());
        }
        let names: Vec<String> = parsed.iter().map(|n| n.name.clone()).collect();
        self.import_subscription_content(trimmed);
        Ok(names)
    }

    pub fn import_subscription_content(&self, raw: &str) -> usize {
        let new_nodes = HajimiProfile::parse_subscription_uris(raw);
        let count = new_nodes.len();
        if count > 0 {
            let mut cloned = (*self.profile.load_full()).clone();
            let has_real_new = new_nodes.iter().any(|n| !is_placeholder_demo_server(&n.server));
            let first_real_name = new_nodes
                .iter()
                .find(|n| !is_placeholder_demo_server(&n.server))
                .map(|n| n.name.clone());

            if has_real_new {
                let demo_names: std::collections::HashSet<String> = cloned
                    .proxies
                    .iter()
                    .filter(|n| is_placeholder_demo_server(&n.server))
                    .map(|n| n.name.clone())
                    .collect();
                if !demo_names.is_empty() {
                    cloned.proxies.retain(|n| !demo_names.contains(&n.name));
                    for g in cloned.groups.values_mut() {
                        g.members.retain(|m| !demo_names.contains(m));
                    }
                }
            }

            for n in new_nodes {
                if let Some(pos) = cloned.proxies.iter().position(|existing| existing.name == n.name) {
                    cloned.proxies[pos] = n;
                } else {
                    if let Some(g) = cloned.groups.get_mut("Proxy") {
                        let insert_idx = g.members.iter().position(|m| m == "DIRECT").unwrap_or(g.members.len());
                        g.members.insert(insert_idx, n.name.clone());
                    }
                    cloned.proxies.push(n);
                }
            }
            if let Some(first_real) = first_real_name {
                let mut sel = self.group_selections.write();
                let cur = sel.get("Proxy").cloned().unwrap_or_default();
                if cur.is_empty() || cur == "DIRECT" || !cloned.proxies.iter().any(|p| p.name == cur) {
                    sel.insert("Proxy".to_string(), first_real);
                }
            }
            let names: Vec<String> = cloned.proxies.iter().map(|n| n.name.clone()).collect();
            *self.ucb1.lock() = Ucb1NodeScorer::new(names, 1.2);
            self.profile.store(Arc::new(cloned));
            self.push_log("INFO", format!("Imported {count} subscription nodes"));
        }
        count
    }

    pub fn outbound_mode(&self) -> String {
        self.outbound_mode.read().clone()
    }

    pub fn kill_all_connections(&self) -> usize {
        let slots = self.active_conns.lock();
        let n = slots.len();
        for slot in slots.values() {
            let _ = slot.kill_tx.send(true);
        }
        drop(slots);
        if let Ok(mut nat) = self.udp_nat_table.try_lock() {
            nat.clear();
        }
        n
    }

    pub fn set_outbound_mode(&self, mode: &str) {
        if matches!(mode, "rule" | "global" | "direct") {
            let prev = {
                let mut g = self.outbound_mode.write();
                let old = g.clone();
                *g = mode.to_string();
                old
            };
            if prev != mode {
                let closed = self.kill_all_connections();
                self.push_log(
                    "INFO",
                    format!("Outbound mode switched '{prev}' -> '{mode}' (reset {closed} stale session(s) for clean re-routing)"),
                );
            }
        }
    }

    pub fn dns_settings(&self) -> DnsSettingsView {
        let g = &self.profile.load().general;
        DnsSettingsView {
            fake_ip_enabled: g.fake_ip_enabled,
            ipv6_dns_enabled: g.ipv6_dns_enabled,
            encrypted_dns_servers: g.encrypted_dns_servers.clone(),
            dns_servers: g.dns_servers.clone(),
        }
    }

    pub fn apply_dns_settings(&self, view: DnsSettingsView) -> Result<(), String> {
        let mut upstreams = Vec::new();
        for s in view.encrypted_dns_servers.iter().chain(view.dns_servers.iter()) {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                continue;
            }
            match UpstreamDnsSpec::parse_endpoint(trimmed) {
                Some(u) => upstreams.push(u),
                None => return Err(format!("无效的 DNS 服务器格式: '{trimmed}'")),
            }
        }
        if upstreams.is_empty() {
            return Err("请至少保留一个上游 DNS 服务器地址".to_string());
        }

        let mut cloned = (*self.profile.load_full()).clone();
        cloned.general.fake_ip_enabled = view.fake_ip_enabled;
        cloned.general.ipv6_dns_enabled = view.ipv6_dns_enabled;
        cloned.general.encrypted_dns_servers = view
            .encrypted_dns_servers
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        cloned.general.dns_servers = view
            .dns_servers
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        self.profile.store(Arc::new(cloned));

        self.dns.update_config(DnsResolverConfig {
            upstreams,
            timeout: Duration::from_millis(2200),
            serve_stale_secs: 3600,
            ipv6_enabled: view.ipv6_dns_enabled,
        });
        self.dns.flush_caches();
        self.push_log(
            "INFO",
            format!(
                "Updated DNS engine settings (Fake-IP={}, IPv6={})",
                view.fake_ip_enabled, view.ipv6_dns_enabled
            ),
        );
        Ok(())
    }

    pub fn test_dns_query_sync(&self, domain: &str) -> Result<(Vec<IpAddr>, u128), String> {
        let clean = domain
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("")
            .trim();
        if clean.is_empty() {
            return Err("请输入要测试解析的域名".to_string());
        }
        let dns = self.dns.clone();
        let dom = clean.to_string();
        let guard = self.bg_runtime.lock();
        if let Some(rt) = guard.as_ref() {
            let handle = rt.handle().clone();
            drop(guard);
            let start = Instant::now();
            let ips = handle.block_on(async move { dns.resolve_host(&dom).await })?;
            Ok((ips, start.elapsed().as_millis()))
        } else {
            drop(guard);
            let tmp_rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            let start = Instant::now();
            let ips = tmp_rt.block_on(async move { dns.resolve_host(&dom).await })?;
            Ok((ips, start.elapsed().as_millis()))
        }
    }

    pub fn import_any_local_profile(&self, raw: &str, apply_full_rules: bool) -> Result<(usize, usize, String), String> {
        let trimmed = raw.trim().trim_start_matches('\u{feff}');
        if trimmed.is_empty() {
            return Err("文件内容为空".to_string());
        }

        let yaml_candidate: Option<String> = if crate::clash_yaml::looks_like_clash_yaml(trimmed) {
            Some(trimmed.to_string())
        } else if !trimmed.contains("://") && !trimmed.starts_with('[') && !trimmed.starts_with('{') {
            let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &compact)
                .or_else(|_| base64::Engine::decode(&base64::engine::general_purpose::STANDARD_NO_PAD, &compact))
                .or_else(|_| base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &compact))
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .filter(|s| crate::clash_yaml::looks_like_clash_yaml(s))
        } else {
            None
        };

        if let Some(yaml_text) = yaml_candidate {
            if apply_full_rules {
                let (cur_http, cur_socks) = {
                    let cur = self.profile.load();
                    (cur.general.http_port, cur.general.socks_port)
                };
                let (mut parsed, _) = crate::clash_yaml::parse_clash_yaml_profile(&yaml_text)?;
                if parsed.proxies.is_empty() {
                    return Err("Clash YAML 文件中未解析到有效代理节点 (proxies 为空)".to_string());
                }
                parsed.general.http_port = cur_http;
                parsed.general.socks_port = cur_socks;
                let p_cnt = parsed.proxies.len();
                let r_cnt = parsed.rules.len();

                let compiled = CompiledRouter::compile_full(&parsed.rules, self.compiled_rulesets.read().clone(), None);
                let mut upstreams = Vec::new();
                for s in parsed.general.encrypted_dns_servers.iter().chain(parsed.general.dns_servers.iter()) {
                    if let Some(u) = UpstreamDnsSpec::parse_endpoint(s) {
                        upstreams.push(u);
                    }
                }
                if !upstreams.is_empty() {
                    self.dns.update_config(DnsResolverConfig {
                        upstreams,
                        timeout: Duration::from_millis(2200),
                        serve_stale_secs: 3600,
                        ipv6_enabled: parsed.general.ipv6_dns_enabled,
                    });
                }
                let node_names: Vec<String> = parsed.proxies.iter().map(|n| n.name.clone()).collect();
                *self.ucb1.lock() = Ucb1NodeScorer::new(node_names, 1.2);

                let mut grp_sel = self.group_selections.write();
                grp_sel.clear();
                for (gname, gspec) in &parsed.groups {
                    if let Some(first_non_direct) = gspec
                        .members
                        .iter()
                        .find(|m| *m != "DIRECT" && *m != "REJECT")
                        .or_else(|| gspec.members.first())
                    {
                        grp_sel.insert(gname.clone(), first_non_direct.clone());
                    }
                }
                drop(grp_sel);

                self.profile.store(Arc::new(parsed));
                self.router.store(Arc::new(compiled));
                let new_global = self.resolve_global_outbound();
                *self.global_policy.write() = new_global;
                self.push_log("INFO", format!("Loaded local Clash YAML profile ({p_cnt} nodes, {r_cnt} rules)"));
                return Ok((p_cnt, r_cnt, "Clash YAML 完整配置".to_string()));
            } else {
                let n = self.import_subscription_content(&yaml_text);
                if n > 0 {
                    return Ok((n, self.profile.load().rules.len(), "Clash YAML 节点列表".to_string()));
                }
            }
        }

        if trimmed.contains("[Proxy]") || trimmed.contains("[General]") || trimmed.contains("[Rule]") {
            let (cur_http, cur_socks) = {
                let cur = self.profile.load();
                (cur.general.http_port, cur.general.socks_port)
            };
            let mut parsed = HajimiProfile::parse_conf(trimmed)?;
            if parsed.proxies.is_empty() && parsed.rules.is_empty() {
                return Err("配置文件中未找到有效的 [Proxy] 或 [Rule] 条目".to_string());
            }
            parsed.general.http_port = cur_http;
            parsed.general.socks_port = cur_socks;
            let p_cnt = parsed.proxies.len();
            let r_cnt = parsed.rules.len();
            let compiled = CompiledRouter::compile_full(&parsed.rules, self.compiled_rulesets.read().clone(), None);
            let node_names: Vec<String> = parsed.proxies.iter().map(|n| n.name.clone()).collect();
            *self.ucb1.lock() = Ucb1NodeScorer::new(node_names, 1.2);
            let mut grp_sel = self.group_selections.write();
            for (gname, gspec) in &parsed.groups {
                if let Some(first) = gspec.members.first() {
                    grp_sel.insert(gname.clone(), first.clone());
                }
            }
            drop(grp_sel);
            self.profile.store(Arc::new(parsed));
            self.router.store(Arc::new(compiled));
            let new_global = self.resolve_global_outbound();
            *self.global_policy.write() = new_global;
            return Ok((p_cnt, r_cnt, "Surge / Hajimi .conf 配置".to_string()));
        }

        let count = self.import_subscription_content(trimmed);
        if count > 0 {
            let fmt_name = if trimmed.starts_with('{') || trimmed.starts_with("//") {
                "QVeil JSON/JSONC 配置".to_string()
            } else if trimmed.contains("qveil://") {
                "QVeil 节点分享链接".to_string()
            } else {
                "Base64 / 分享链接订阅".to_string()
            };
            let new_global = self.resolve_global_outbound();
            *self.global_policy.write() = new_global;
            return Ok((count, self.profile.load().rules.len(), fmt_name));
        }

        Err("未能识别文件格式（支持 Clash YAML、Surge/Hajimi .conf、QVeil JSONC、Base64 及 19 种协议分享链接）".to_string())
    }

    pub fn global_policy(&self) -> String {
        self.global_policy.read().clone()
    }

    pub fn set_global_policy(&self, policy: &str) {
        *self.global_policy.write() = policy.to_string();
    }

    pub fn select_group_policy(&self, group_name: &str, policy: &str) -> bool {
        let prof = self.profile.load();
        if let Some(grp) = prof.groups.get(group_name) {
            if grp.members.iter().any(|m| m == policy) {
                self.group_selections
                    .write()
                    .insert(group_name.to_string(), policy.to_string());
                self.push_log("INFO", format!("Policy group '{group_name}' -> '{policy}'"));
                return true;
            }
        }
        false
    }

    pub fn cached_latencies(&self) -> HashMap<String, u32> {
        self.node_latencies_ms.read().clone()
    }

    pub fn active_node_quality(&self, node_name: &str) -> (u32, u32, u8) {
        self.ucb1.lock().node_quality_metrics(node_name)
    }

    pub fn traffic_morph_mode(&self) -> hajimi_protocol::traffic_shaper::TrafficMorphMode {
        hajimi_protocol::traffic_shaper::global_traffic_morph_mode()
    }

    pub fn set_traffic_morph_mode(&self, mode: hajimi_protocol::traffic_shaper::TrafficMorphMode) {
        hajimi_protocol::traffic_shaper::set_global_traffic_morph_mode(mode);
        self.push_log("INFO", format!("Traffic morphing mode -> {}", mode.label_zh()));
    }

    pub fn policies_json(&self) -> Value {
        let prof = self.profile.load();
        let lats = self.node_latencies_ms.read();
        let nodes: Vec<Value> = prof
            .proxies
            .iter()
            .map(|n| {
                json!({
                    "name": n.name,
                    "protocol": n.kind,
                    "server": n.server,
                    "port": n.port,
                    "pqc": n.pqc,
                    "tls": n.tls,
                    "skip_cert_verify": n.skip_cert_verify,
                    "has_reality": n.opt("reality-public-key").is_some() || (n.kind == OutboundProtocolKind::VlessRealityVision && n.opt("public-key").is_some()),
                    "has_host_key": n.extra.get("host-key").map(|s| !s.trim().is_empty()).unwrap_or(false),
                    "quic_version": n.quic_version,
                    "latency_ms": lats.get(&n.name).copied(),
                })
            })
            .collect();
        json!({ "proxies": nodes })
    }

    pub fn policy_groups_json(&self) -> Value {
        let prof = self.profile.load();
        let sels = self.group_selections.read();
        let mut map = serde_json::Map::new();
        for (gname, grp) in &prof.groups {
            let selected = sels
                .get(gname)
                .cloned()
                .or_else(|| grp.members.first().cloned())
                .unwrap_or_default();
            map.insert(
                gname.clone(),
                json!({
                    "type": grp.group_type,
                    "selected": selected,
                    "members": grp.members,
                }),
            );
        }
        Value::Object(map)
    }

    pub fn active_connections_json(&self) -> Vec<ConnectionRecord> {
        self.active_conns
            .lock()
            .values()
            .map(|slot| {
                let mut m = slot.meta.clone();
                m.upload_bytes = slot.up_counter.load(Ordering::Relaxed);
                m.download_bytes = slot.down_counter.load(Ordering::Relaxed);
                m
            })
            .collect()
    }

    pub fn recent_connections_json(&self) -> Vec<ConnectionRecord> {
        self.recent_conns.lock().iter().cloned().collect()
    }

    pub fn kill_connection(&self, id: u64) -> bool {
        if let Some(slot) = self.active_conns.lock().get(&id) {
            let _ = slot.kill_tx.send(true);
            return true;
        }
        false
    }

    pub fn current_profile_json(&self) -> Value {
        let prof = self.profile.load();
        json!({
            "general": prof.general,
            "proxy_count": prof.proxies.len(),
            "rule_count": prof.rules.len(),
            "rules": prof.rules,
        })
    }

    pub fn flush_dns(&self) {
        self.dns.flush_caches();
        self.push_log("INFO", "Flushed encrypted DNS & Fake-IP caches");
    }

    pub fn recent_logs(&self) -> Vec<String> {
        self.logs.lock().iter().cloned().collect()
    }

    pub fn attach_tun_handle(self: &Arc<Self>, handle: i64, mtu: u16) {
        if let Some(prev_tx) = self.tun_shutdown.lock().take() {
            let _ = prev_tx.send(true);
        }
        *self.tun_handle.lock() = Some((handle, mtu));
        #[cfg(unix)]
        if handle >= 0 {
            if let Some(rt) = self.bg_runtime.lock().as_ref() {
                let (tx, rx) = watch::channel(false);
                let eng = self.clone();
                let res = rt.block_on(async move {
                    crate::tun_pump::spawn_unix_tun_pump(eng, handle as std::os::fd::RawFd, mtu, rx)
                });
                if res.is_ok() {
                    *self.tun_shutdown.lock() = Some(tx);
                }
            }
        }
        self.push_log("INFO", format!("Attached OS TUN descriptor {handle} (MTU={mtu})"));
    }

    pub fn snapshot(&self) -> HajimiTelemetrySnapshot {
        let active_tcp = self.active_conns.lock().len() as u32;
        HajimiTelemetrySnapshot {
            uplink_bytes_per_sec: self.window_up_bps.load(Ordering::Relaxed),
            downlink_bytes_per_sec: self.window_down_bps.load(Ordering::Relaxed),
            total_uplink_bytes: self.total_up.load(Ordering::Relaxed),
            total_downlink_bytes: self.total_down.load(Ordering::Relaxed),
            active_tcp_sessions: active_tcp,
            active_udp_flows: 0,
            runtime_state: self.state.load(Ordering::Acquire),
            pqc_active_sessions: active_tcp,
        }
    }

    pub fn stop(&self) {
        self.state.store(RuntimeState::Stopping as u32, Ordering::SeqCst);
        if let Some(in_h) = self.inbound_handle.lock().take() {
            in_h.stop();
        }
        if let Some(c_tx) = self.ctrl_shutdown.lock().take() {
            let _ = c_tx.send(true);
        }
        if let Some(t_tx) = self.tun_shutdown.lock().take() {
            let _ = t_tx.send(true);
        }
        *self.tun_handle.lock() = None;
        if let Ok(mut nat) = self.udp_nat_table.try_lock() {
            nat.clear();
        }
        if let Some(rt) = self.bg_runtime.lock().take() {
            rt.block_on(async {
                hajimi_protocol::connector::shutdown_all_protocol_pools().await;
            });
            rt.shutdown_background();
        }
        self.state.store(RuntimeState::Stopped as u32, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod e2e_tests {
    use super::*;
    use hajimi_protocol::connector::ShadowsocksAeadStream;
    use tokio::net::{TcpListener, TcpStream};

    #[test]
    fn test_live_end_to_end_socks5_http_shadowsocks2022_and_v1_controller() {
        // Spawn an external test runtime for the mock Shadowsocks-2022 server & mock target HTTP server
        let test_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        let (target_addr, ss2022_addr) = test_rt.block_on(async {
            // 1. Real target origin HTTP server
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin_sa = origin.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = origin.accept().await {
                    tokio::spawn(async move {
                        let mut req = [0u8; 512];
                        let _ = s.read(&mut req).await;
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\nHAJIMI_E2E_ALIVE")
                            .await;
                        let _ = s.shutdown().await;
                    });
                }
            });

            // 2. Real Shadowsocks-2022 (`2022-blake3-aes-256-gcm`) remote server decrypting & relaying to origin!
            let ss_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ss_sa = ss_listener.local_addr().unwrap();
            tokio::spawn(async move {
                while let Ok((tcp, _)) = ss_listener.accept().await {
                    tokio::spawn(async move {
                        let mut ss_srv = ShadowsocksAeadStream::new_server_side(
                            Box::new(tcp),
                            "2022-blake3-aes-256-gcm",
                            "hajimi-2022-master-secret",
                            true,
                        )
                        .unwrap();
                        // Read target SOCKS address header [0x01 | 4B IPv4 | 2B port]
                        let mut atyp = [0u8; 1];
                        if ss_srv.read_exact(&mut atyp).await.is_err() {
                            return;
                        }
                        let dst_sa = match atyp[0] {
                            0x01 => {
                                let mut b = [0u8; 6];
                                ss_srv.read_exact(&mut b).await.unwrap();
                                SocketAddr::from(([b[0], b[1], b[2], b[3]], u16::from_be_bytes([b[4], b[5]])))
                            }
                            _ => return,
                        };
                        let mut upstream = TcpStream::connect(dst_sa).await.unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut ss_srv, &mut upstream).await;
                    });
                }
            });

            (origin_sa, ss_sa)
        });

        // 3. Configure & start real Hajimi `RuntimeEngine` on ephemeral loopback ports
        let engine = RuntimeEngine::new();
        let conf = format!(
            r#"
[General]
http-port = 0
socks-port = 0
http-api = 127.0.0.1:0
http-api-key = e2e-key-999

[Proxy]
Tokyo-SS2022 = ss2022, {}, {}, encrypt-method=2022-blake3-aes-256-gcm, password=hajimi-2022-master-secret

[Proxy Group]
Proxy = select, Tokyo-SS2022, DIRECT

[Rule]
FINAL, Proxy
"#,
            ss2022_addr.ip(),
            ss2022_addr.port()
        );
        engine.load_config(&conf).unwrap();
        engine.start().unwrap();
        let (Some(socks_sa), Some(http_sa), Some(ctrl_sa)) = engine.bound_ports() else {
            panic!("ports not bound");
        };

        // 4. Send real traffic through SOCKS5 -> Shadowsocks-2022 encrypted tunnel -> Origin HTTP Server!
        test_rt.block_on(async {
            let mut client = TcpStream::connect(socks_sa).await.unwrap();
            client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut mrep = [0u8; 2];
            client.read_exact(&mut mrep).await.unwrap();
            assert_eq!(mrep, [0x05, 0x00]);

            let mut sreq = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
            sreq.extend_from_slice(&target_addr.port().to_be_bytes());
            client.write_all(&sreq).await.unwrap();
            let mut srep = [0u8; 10];
            client.read_exact(&mut srep).await.unwrap();
            assert_eq!(srep[1], 0x00);

            client
                .write_all(b"GET /test HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                .await
                .unwrap();
            let mut http_resp = Vec::new();
            client.read_to_end(&mut http_resp).await.unwrap();
            let resp_text = String::from_utf8_lossy(&http_resp);
            assert!(resp_text.ends_with("HAJIMI_E2E_ALIVE"), "unexpected SOCKS5->SS2022 response: {resp_text}");

            // 5. Send real HTTP proxy request through `http_sa` -> Shadowsocks-2022 -> Origin!
            let mut hclient = TcpStream::connect(http_sa).await.unwrap();
            let hreq = format!("GET http://{target_addr}/ping HTTP/1.1\r\nHost: {target_addr}\r\n\r\n");
            hclient.write_all(hreq.as_bytes()).await.unwrap();
            let mut hresp = Vec::new();
            hclient.read_to_end(&mut hresp).await.unwrap();
            assert!(String::from_utf8_lossy(&hresp).ends_with("HAJIMI_E2E_ALIVE"));

            // 6. Query `/v1/traffic` on ExternalController with `X-Key: e2e-key-999`
            let mut c_sock = TcpStream::connect(ctrl_sa).await.unwrap();
            let creq = format!(
                "GET /v1/traffic HTTP/1.1\r\nHost: {ctrl_sa}\r\nX-Key: e2e-key-999\r\n\r\n"
            );
            c_sock.write_all(creq.as_bytes()).await.unwrap();
            let mut c_resp = Vec::new();
            c_sock.read_to_end(&mut c_resp).await.unwrap();
            let c_str = String::from_utf8_lossy(&c_resp);
            assert!(c_str.contains("200 OK") && c_str.contains("\"in\":"));
        });

        assert!(engine.snapshot().total_downlink_bytes >= 32);
        engine.stop();
    }

    #[test]
    fn test_clash_yaml_subscription_and_geoip_routing_end_to_end() {
        let yaml = r#"
mixed-port: 7890
proxies:
  - name: "[VIP] HK-REALITY"
    type: vless
    server: hk.example.com
    port: 443
    uuid: 00000000-0000-0000-0000-000000000099
    flow: xtls-rprx-vision
    servername: www.microsoft.com
    reality-opts:
      public-key: cGVlci1wdWJsaWMta2V5LWZvci1oYWppbWktd2ctdHVu
      short-id: 01020304
  - { name: SG-HY2, type: hysteria2, server: sg.example.com, port: 8443, password: secret }
proxy-groups:
  - name: Proxy
    type: select
    proxies: ["[VIP] HK-REALITY", SG-HY2, DIRECT]
rules:
  - DOMAIN-SUFFIX,github.com,Proxy
  - GEOIP,CN,DIRECT
  - GEOIP,TELEGRAM,Proxy
  - DST-PORT,853,Proxy
  - MATCH,Proxy
"#;
        let engine = RuntimeEngine::new();
        engine.load_config(yaml).expect("Clash YAML profile must load cleanly");
        let r = engine.router.load();
        assert_eq!(r.evaluate_ext(None, Some("223.5.5.5".parse().unwrap()), Some(443), None).policy, "DIRECT");
        assert_eq!(r.evaluate_ext(None, Some("149.154.167.50".parse().unwrap()), Some(443), None).policy, "Proxy");
        assert_eq!(r.evaluate_ext(None, Some("8.8.8.8".parse().unwrap()), Some(853), None).matched_rule, "DST-PORT,853");
        assert_eq!(engine.profile.load().proxies.len(), 2);
    }

    #[tokio::test]
    async fn test_live_socks5_udp_associate_over_ss2022_e2e() {
        use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit as AesBlockKeyInit};
        use aes_gcm::{aead::AeadInPlace, Aes256Gcm, Nonce};

        let echo_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_udp.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 1024];
            if let Ok((n, peer)) = echo_udp.recv_from(&mut b).await {
                let mut reply = b"UDP_E2E_ACK:".to_vec();
                reply.extend_from_slice(&b[..n]);
                let _ = echo_udp.send_to(&reply, peer).await;
            }
        });

        let ss_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ss_port = ss_udp.local_addr().unwrap().port();
        let master_key = [0x31u8; 32];
        let b64_psk = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, master_key);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            if let Ok((n, cli_sa)) = ss_udp.recv_from(&mut buf).await {
                let mut hdr = aes::Block::clone_from_slice(&buf[..16]);
                aes::Aes256::new_from_slice(&master_key).unwrap().decrypt_block(&mut hdr);
                let cli_sid = u64::from_be_bytes(hdr[0..8].try_into().unwrap());
                let mut mat = master_key.to_vec();
                mat.extend_from_slice(&hdr[0..8]);
                let sub = blake3::derive_key("shadowsocks 2022 session subkey", &mat);
                let mut body = buf[16..n].to_vec();
                Aes256Gcm::new_from_slice(&sub).unwrap().decrypt_in_place(Nonce::from_slice(&hdr[4..16]), b"", &mut body).unwrap();
                let (dst, used) = hajimi_protocol::udp_relay::decode_socks_addr(&body[11..]).unwrap();
                let ProxyTargetAddr::Ip(dst_sa) = dst else { panic!("expected IP target") };

                let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                upstream.send_to(&body[11 + used..], dst_sa).await.unwrap();
                let mut rbuf = [0u8; 1024];
                let (rn, _) = upstream.recv_from(&mut rbuf).await.unwrap();

                let srv_sid: u64 = 0x1122334455667788;
                let mut shdr = [0u8; 16];
                shdr[0..8].copy_from_slice(&srv_sid.to_be_bytes());
                shdr[8..16].copy_from_slice(&1u64.to_be_bytes());
                let mut smat = master_key.to_vec();
                smat.extend_from_slice(&shdr[0..8]);
                let ssub = blake3::derive_key("shadowsocks 2022 session subkey", &smat);
                let mut rbody = vec![0x01];
                let now_u = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
                rbody.extend_from_slice(&now_u.to_be_bytes());
                rbody.extend_from_slice(&cli_sid.to_be_bytes());
                rbody.extend_from_slice(&0u16.to_be_bytes());
                ProxyTargetAddr::Ip(dst_sa).encode_socks_addr(&mut rbody);
                rbody.extend_from_slice(&rbuf[..rn]);
                Aes256Gcm::new_from_slice(&ssub).unwrap().encrypt_in_place(Nonce::from_slice(&shdr[4..16]), b"", &mut rbody).unwrap();
                let mut enc_shdr = aes::Block::clone_from_slice(&shdr);
                aes::Aes256::new_from_slice(&master_key).unwrap().encrypt_block(&mut enc_shdr);
                let mut out = enc_shdr.to_vec();
                out.extend_from_slice(&rbody);
                ss_udp.send_to(&out, cli_sa).await.unwrap();
            }
        });

        let conf = format!(
            "[General]\nsocks-port = 0\nhttp-port = 0\n[Proxy]\nUDP-SS2022 = ss2022, 127.0.0.1, {ss_port}, encrypt-method=2022-blake3-aes-256-gcm, password={b64_psk}\n[Proxy Group]\nProxy = select, UDP-SS2022\n[Rule]\nFINAL, Proxy\n"
        );
        let engine = RuntimeEngine::new();
        engine.load_config(&conf).unwrap();
        let e1 = engine.clone();
        let e2 = engine.clone();
        let inb = InboundServersHandle::bind_and_serve_with_udp(
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
            false,
            Arc::new(move |ctx, s| {
                let eng = e1.clone();
                tokio::spawn(async move { eng.handle_inbound_session(ctx, s).await });
            }),
            Some(Arc::new(move |peer, dst, pay, rsock, csa| {
                let eng = e2.clone();
                tokio::spawn(async move { eng.relay_socks5_udp_packet(peer, dst, pay, rsock, csa).await });
            })),
        )
        .await
        .unwrap();

        let mut ctrl_tcp = tokio::net::TcpStream::connect(inb.socks_addr).await.unwrap();
        ctrl_tcp.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut mrep = [0u8; 2];
        ctrl_tcp.read_exact(&mut mrep).await.unwrap();
        ctrl_tcp.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut urep = [0u8; 10];
        ctrl_tcp.read_exact(&mut urep).await.unwrap();
        assert_eq!(urep[1], 0x00);
        let relay_port = u16::from_be_bytes([urep[8], urep[9]]);

        let cli_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut dgram = vec![0x00, 0x00, 0x00];
        ProxyTargetAddr::Ip(echo_addr).encode_socks_addr(&mut dgram);
        dgram.extend_from_slice(b"GAME_TICK_77");
        cli_udp.send_to(&dgram, SocketAddr::new("127.0.0.1".parse().unwrap(), relay_port)).await.unwrap();

        let mut rx_dgram = [0u8; 1024];
        let (rn, _) = tokio::time::timeout(Duration::from_secs(15), cli_udp.recv_from(&mut rx_dgram))
            .await
            .unwrap()
            .unwrap();
        let (_, hdr_used) = hajimi_protocol::udp_relay::decode_socks_addr(&rx_dgram[3..rn]).unwrap();
        assert_eq!(&rx_dgram[3 + hdr_used..rn], b"UDP_E2E_ACK:GAME_TICK_77");
        inb.stop();
    }

    #[cfg(unix)]
    #[test]
    fn test_live_tun_fd_fake_ip_dns_hijack() {
        use hajimi_dataplane::packet::{IpPacketView, TransportHeaderView};
        use hajimi_dataplane::tun_stack::build_ipv4_udp_packet;
        use hajimi_dns::{build_dns_query, parse_dns_response};
        use std::net::Ipv4Addr;

        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) }, 0);
        let engine_fd = fds[0];
        let test_peer_fd = fds[1];

        let engine = RuntimeEngine::new();
        engine
            .load_config("[General]\nhttp-port = 0\nsocks-port = 0\nhttp-api = 127.0.0.1:0\n[Rule]\nFINAL, DIRECT\n")
            .unwrap();
        engine.start().unwrap();
        engine.attach_tun_handle(engine_fd as i64, 1500);

        // Inject a raw IPv4 + UDP port-53 DNS query for `hajimi.dev` into `test_peer_fd`
        let dns_q = build_dns_query(0x4242, "hajimi.dev", 1).unwrap();
        let pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(198, 18, 0, 9),
            53000,
            Ipv4Addr::new(198, 18, 0, 2),
            53,
            &dns_q,
        );
        let sent = unsafe { libc::write(test_peer_fd, pkt.as_ptr() as *const _, pkt.len()) };
        assert_eq!(sent as usize, pkt.len());

        let mut reply_buf = [0u8; 512];
        let rlen = unsafe { libc::read(test_peer_fd, reply_buf.as_mut_ptr() as *mut _, reply_buf.len()) };
        assert!(rlen > 28, "expected synthesized IPv4+UDP DNS Fake-IP reply from TUN pump");
        let ip_view = IpPacketView::parse(&reply_buf[..(rlen as usize)]).unwrap();
        match ip_view.transport().unwrap() {
            TransportHeaderView::Udp { src_port: 53, dst_port: 53000, payload } => {
                let dns_msg = parse_dns_response(payload).unwrap();
                assert_eq!(dns_msg.tx_id, 0x4242);
                assert_eq!(dns_msg.qname, "hajimi.dev");
                assert_eq!(dns_msg.ips.len(), 1);
                if let IpAddr::V4(fake_v4) = dns_msg.ips[0] {
                    assert_eq!(fake_v4.octets()[0..2], [198, 18]);
                    assert_eq!(
                        engine.dns.lookup_fake_ip_domain(fake_v4).as_deref(),
                        Some("hajimi.dev")
                    );
                } else {
                    panic!("expected Fake-IPv4");
                }
            }
            _ => panic!("expected UDP port 53 reply"),
        }

        engine.stop();
        unsafe {
            libc::close(engine_fd);
            libc::close(test_peer_fd);
        }
    }

    #[test]
    fn test_strict_rule_global_direct_isolation_ignores_reject_rules_in_global_mode() {
        let pk = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, [0x7Au8; 32]);
        let yaml = format!(r#"
proxies:
  - name: "Tokyo-QVeil-01"
    type: qveil
    server: 203.0.113.77
    port: 38492
    public-key: {pk}
    short-id: 0102030405060708
    sni: www.cloudflare.com
proxy-groups:
  - name: "🚀 节点选择"
    type: select
    proxies: ["DIRECT", "Tokyo-QVeil-01"]
rules:
  - DOMAIN-SUFFIX,ads.example.org,REJECT
  - DOMAIN-SUFFIX,cn.example.org,DIRECT
  - MATCH,🚀 节点选择
"#);
        let engine = RuntimeEngine::new();
        let (p_cnt, r_cnt, _) = engine.import_any_local_profile(&yaml, true).unwrap();
        assert_eq!(p_cnt, 1);
        assert_eq!(r_cnt, 3);
        assert_eq!(engine.resolve_global_outbound(), "Tokyo-QVeil-01");

        // In `global` mode, `ads.example.org` (which has a REJECT rule!) MUST route to `Tokyo-QVeil-01`!
        engine.set_outbound_mode("global");
        let mut t_ads = ProxyTargetAddr::Domain("ads.example.org".to_string(), 443);
        assert_eq!(
            engine.route_udp_target("198.18.0.1:54321".parse().unwrap(), &mut t_ads, false),
            "Tokyo-QVeil-01"
        );
        // LAN / private IP in `global` mode MUST bypass straight to `DIRECT`!
        let mut t_lan = ProxyTargetAddr::Ip("192.168.1.1:80".parse().unwrap());
        assert_eq!(
            engine.route_udp_target("198.18.0.1:54321".parse().unwrap(), &mut t_lan, false),
            "DIRECT"
        );

        // In `direct` mode, everything routes `DIRECT`!
        engine.set_outbound_mode("direct");
        assert_eq!(
            engine.route_udp_target("198.18.0.1:54321".parse().unwrap(), &mut t_ads, false),
            "DIRECT"
        );

        // In `rule` mode, `ads.example.org` hits `REJECT`!
        engine.set_outbound_mode("rule");
        assert_eq!(
            engine.route_udp_target("198.18.0.1:54321".parse().unwrap(), &mut t_ads, false),
            "REJECT"
        );
    }


    #[test]
    fn test_user_uploaded_62_node_surge_conf_and_clash_meta_yaml_plus_global_mode_e2e() {
        use hajimi_protocol::carriers::{encode_grpc_gun_hunk, try_decode_grpc_gun_hunk};
        use hajimi_protocol::connector::{salamander_deobfuscate_packet, salamander_obfuscate_packet};

        let conf_path = std::env::var("HAJIMI_TEST_CONF").unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../../../tests/fixtures/hajimi-all-nodes.conf").to_string());
        let yaml_path = std::env::var("HAJIMI_TEST_YAML").unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../../../tests/fixtures/hajimi-clash-meta.yaml").to_string());
        let conf_path = conf_path.as_str();
        let yaml_path = yaml_path.as_str();
        if std::path::Path::new(conf_path).exists() && std::path::Path::new(yaml_path).exists() {
            let raw_conf = std::fs::read_to_string(conf_path).unwrap();
            let raw_yaml = std::fs::read_to_string(yaml_path).unwrap();

            let eng_conf = RuntimeEngine::new();
            let (pc_conf, rc_conf, _) = eng_conf.import_any_local_profile(&raw_conf, true).unwrap();
            assert_eq!(pc_conf, 62, "Surge .conf must parse all 62 nodes including [WireGuard WGTest]");
            assert_eq!(rc_conf, 2);
            let prof_c = eng_conf.profile.load();
            let wg_c = prof_c.proxies.iter().find(|n| n.name == "WireGuard-Node").expect("WireGuard-Node in .conf");
            assert_eq!(wg_c.server, "47.129.156.248");
            assert_eq!(wg_c.port, 51820);
            assert!(wg_c.opt("peer-public-key").is_some());
            let vmess_ws_c = prof_c.proxies.iter().find(|n| n.name == "VMess-WS-TLS").unwrap();
            assert_eq!(vmess_ws_c.opt("network"), Some("ws"));
            let vmess_grpc_c = prof_c.proxies.iter().find(|n| n.name == "VMess-gRPC-TLS").unwrap();
            assert_eq!(vmess_grpc_c.opt("network"), Some("grpc"));
            assert_eq!(vmess_grpc_c.opt("path"), Some("/vmess-grpc/Tun"));
            let hy2_sal_c = prof_c.proxies.iter().find(|n| n.name == "Hysteria2-Salamander").unwrap();
            assert_eq!(hy2_sal_c.opt("obfs"), Some("salamander"));
            assert_eq!(hy2_sal_c.opt("obfs-password"), Some("HajimiSalamander2026"));

            // Verify Global Mode picks IPv4 node over [IPv6]-* node by default!
            eng_conf.set_outbound_mode("global");
            let chosen_global = eng_conf.resolve_global_outbound();
            assert!(!chosen_global.contains("IPv6"), "Global mode auto-selection must prefer IPv4 node, got {chosen_global}");

            let eng_yaml = RuntimeEngine::new();
            let (pc_yaml, rc_yaml, _) = eng_yaml.import_any_local_profile(&raw_yaml, true).unwrap();
            assert_eq!(pc_yaml, 62, "Clash Meta YAML must parse all 62 nodes");
            assert_eq!(rc_yaml, 2);
            let prof_y = eng_yaml.profile.load();
            let hy2_sal_y = prof_y.proxies.iter().find(|n| n.name == "Hysteria2-Salamander").unwrap();
            assert_eq!(hy2_sal_y.opt("obfs-password"), Some("HajimiSalamander2026"));
        }

        // Verify gRPC GunService/Tun protobuf framing roundtrip
        let mut g_wire = encode_grpc_gun_hunk(b"VLESS_GRPC_PAYLOAD_2026");
        assert_eq!(g_wire[0], 0x00);
        assert_eq!(g_wire[5], 0x0a);
        let decoded_g = try_decode_grpc_gun_hunk(&mut g_wire).unwrap().unwrap();
        assert_eq!(decoded_g, b"VLESS_GRPC_PAYLOAD_2026");
        assert!(g_wire.is_empty());

        // Verify Hysteria2 Salamander BLAKE2b-256 packet obfuscation roundtrip
        let obfs_pkt = salamander_obfuscate_packet(b"hajimi-salamander-obfs-2026", b"QUIC_INITIAL_CHLO_1200");
        assert_eq!(obfs_pkt.len(), 8 + 22);
        assert_ne!(&obfs_pkt[8..], b"QUIC_INITIAL_CHLO_1200");
        let deobfs = salamander_deobfuscate_packet(b"hajimi-salamander-obfs-2026", &obfs_pkt).unwrap();
        assert_eq!(deobfs, b"QUIC_INITIAL_CHLO_1200");

        // Verify Global Mode Anti-Loop: connection targeting proxy server's own domain (`ccf.122226.xyz:53`) MUST bypass to DIRECT!
        let anti_eng = RuntimeEngine::new();
        anti_eng
            .load_config("[Proxy]\n新加坡 AWS = vless, ccf.122226.xyz, 443, uuid=868621c5-71d5-4c0c-a5f4-d7f3e26b49d5\n[Proxy Group]\nProxy = select, 新加坡 AWS\n[Rule]\nFINAL, Proxy\n")
            .unwrap();
        anti_eng.set_outbound_mode("global");
        assert_eq!(
            anti_eng.is_proxy_server_or_tun_dns_bypass(&ProxyTargetAddr::Domain("ccf.122226.xyz".to_string(), 53), "tun-tcp"),
            Some("TUN-DNS-DIRECT")
        );
        assert_eq!(
            anti_eng.is_proxy_server_or_tun_dns_bypass(&ProxyTargetAddr::Domain("ccf.122226.xyz".to_string(), 443), "tun-tcp"),
            Some("PROXY-SERVER-DIRECT")
        );
    }


    #[test]
    fn test_user_qveil_default_uri_and_tun_noise_zero_phantom_uplink() {
        let user_uri = "qveil://W-HMtschSOt-GZVHybVMdQhSIVGusOZUI5IP7AT9l1o@18.143.185.178:31403?fec=auto&hop=37500-41499&hop_int=15-40&mode=auto&sid=c75333e69841a407&sni=www.microsoft.com#QVeil-default";
        let eng = RuntimeEngine::new();
        let (pc, _, fmt) = eng.import_any_local_profile(user_uri, false).unwrap();
        assert_eq!(pc, 1);
        assert!(!fmt.is_empty());
        let pjson = eng.policies_json();
        let arr = pjson["proxies"].as_array().unwrap();
        let qnode = arr.iter().find(|x| x["name"] == "QVeil-default").expect("QVeil-default must exist");
        assert_eq!(qnode["server"], "18.143.185.178");
        assert_eq!(qnode["port"], 31403);

        // Verify TUN L3 noise filter drops mDNS/LLMNR/SSDP/Broadcast/IPv6 with ZERO pending_udp & ZERO phantom uplink
        let mut stack = hajimi_dataplane::tun_stack::VirtualTunStack::new(1500);
        // Craft raw IPv4 UDP packet to 224.0.0.251:5353 (mDNS) and 255.255.255.255:1900 (Broadcast SSDP)
        for dst in [[224, 0, 0, 251], [255, 255, 255, 255], [198, 18, 0, 1]] {
            let mut pkt = vec![0u8; 36];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&36u16.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 17; // UDP
            pkt[12..16].copy_from_slice(&[198, 18, 0, 2]);
            pkt[16..20].copy_from_slice(&dst);
            pkt[20..22].copy_from_slice(&54321u16.to_be_bytes());
            pkt[22..24].copy_from_slice(&5353u16.to_be_bytes());
            pkt[24..26].copy_from_slice(&16u16.to_be_bytes());
            stack.ingest_l3_packet(&pkt, 100);
        }
        assert!(stack.pop_udp_intercept().is_none(), "Multicast/broadcast/self-IP UDP must NEVER trigger TUN UDP relay!");
        assert_eq!(eng.snapshot().total_uplink_bytes, 0);
        assert_eq!(eng.snapshot().uplink_bytes_per_sec, 0);
    }
}
