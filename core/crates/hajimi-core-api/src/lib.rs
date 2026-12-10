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
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrderedPolicyGroup {
    pub name: String,
    pub group_type: String,
    pub selected: String,
    pub members: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FetchedSubscriptionResult {
    pub raw_content: String,
    pub proxy_count: usize,
    pub rule_count: usize,
    pub format_label: String,
    pub suggested_filename: String,
    pub user_agent: String,
    pub via_proxy: Option<String>,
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

pub fn is_known_dns_leak_endpoint(target: &ProxyTargetAddr) -> bool {
    let p = target.port();
    if p == 53 || p == 853 {
        return true;
    }
    if p == 443 {
        match target {
            ProxyTargetAddr::Domain(d, _) => {
                let dl = d.trim_end_matches('.').to_ascii_lowercase();
                if matches!(
                    dl.as_str(),
                    "dns.alidns.com"
                        | "alidns.com"
                        | "doh.pub"
                        | "dot.pub"
                        | "dns.pub"
                        | "sm2.doh.pub"
                        | "doh.360.cn"
                        | "dot.360.cn"
                ) {
                    return true;
                }
            }
            ProxyTargetAddr::Ip(sa) => {
                if let IpAddr::V4(v4) = sa.ip() {
                    let o = v4.octets();
                    if matches!(
                        o,
                        [223, 5, 5, 5]
                            | [223, 6, 6, 6]
                            | [119, 29, 29, 29]
                            | [119, 28, 28, 28]
                            | [1, 12, 12, 12]
                            | [120, 53, 53, 53]
                            | [114, 114, 114, 114]
                    ) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn build_servfail_dns_reply(query_wire: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(query_wire.len().max(12));
    if query_wire.len() >= 12 {
        out.extend_from_slice(&query_wire[0..2]); // TxID
        out.extend_from_slice(&0x8182u16.to_be_bytes()); // QR=1, RD=1, RA=1, RCODE=2 (SERVFAIL)
        out.extend_from_slice(&query_wire[4..6]); // QDCOUNT
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR = 0
        out.extend_from_slice(&query_wire[12..]);
    } else {
        out.extend_from_slice(&[0, 0, 0x81, 0x82, 0, 0, 0, 0, 0, 0, 0, 0]);
    }
    out
}

#[repr(align(64))]
struct CachePaddedAtomicU64(AtomicU64);

impl CachePaddedAtomicU64 {
    const fn new(v: u64) -> Self {
        Self(AtomicU64::new(v))
    }
}

impl std::ops::Deref for CachePaddedAtomicU64 {
    type Target = AtomicU64;

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

const RELAY_INIT_BUF_BYTES: usize = 32 * 1024;
const RELAY_BULK_BUF_BYTES: usize = 128 * 1024;
const RELAY_BULK_PROMOTE_THRESHOLD: u64 = 256 * 1024;

struct ZeroLockCopyDir {
    buf: Box<[u8]>,
    pos: usize,
    cap: usize,
    transferred: u64,
    read_done: bool,
    amt_dirty: bool,
    shutting_down: bool,
}

impl ZeroLockCopyDir {
    fn new(buf_size: usize) -> Self {
        Self {
            buf: vec![0u8; buf_size].into_boxed_slice(),
            pos: 0,
            cap: 0,
            transferred: 0,
            read_done: false,
            amt_dirty: false,
            shutting_down: false,
        }
    }

    fn poll_transfer<R, W>(
        &mut self,
        cx: &mut std::task::Context<'_>,
        mut reader: std::pin::Pin<&mut R>,
        mut writer: std::pin::Pin<&mut W>,
        flow_ctr: &AtomicU64,
        global_ctr: &AtomicU64,
    ) -> std::task::Poll<std::io::Result<()>>
    where
        R: tokio::io::AsyncRead + ?Sized,
        W: tokio::io::AsyncWrite + ?Sized,
    {
        use std::task::Poll;
        loop {
            if self.pos == self.cap && !self.read_done {
                if self.transferred >= RELAY_BULK_PROMOTE_THRESHOLD
                    && self.buf.len() < RELAY_BULK_BUF_BYTES
                {
                    self.buf = vec![0u8; RELAY_BULK_BUF_BYTES].into_boxed_slice();
                }
                let mut rbuf = tokio::io::ReadBuf::new(&mut self.buf);
                match reader.as_mut().poll_read(cx, &mut rbuf) {
                    Poll::Ready(Ok(())) => {
                        let n = rbuf.filled().len();
                        if n == 0 {
                            self.read_done = true;
                        } else {
                            self.pos = 0;
                            self.cap = n;
                        }
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => {
                        if self.amt_dirty {
                            match writer.as_mut().poll_flush(cx) {
                                Poll::Ready(Ok(())) => self.amt_dirty = false,
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Pending => {}
                            }
                        }
                        return Poll::Pending;
                    }
                }
            }

            while self.pos < self.cap {
                match writer.as_mut().poll_write(cx, &self.buf[self.pos..self.cap]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "zero-length relay write",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.pos += n;
                        self.transferred = self.transferred.saturating_add(n as u64);
                        self.amt_dirty = true;
                        flow_ctr.fetch_add(n as u64, Ordering::Relaxed);
                        global_ctr.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            if self.pos == self.cap && self.read_done {
                if self.amt_dirty {
                    match writer.as_mut().poll_flush(cx) {
                        Poll::Ready(Ok(())) => self.amt_dirty = false,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                if !self.shutting_down {
                    self.shutting_down = true;
                }
                return writer.as_mut().poll_shutdown(cx);
            }
        }
    }
}

async fn relay_bidirectional_zero_lock(
    client: &mut BoxedByteStream,
    remote: &mut BoxedByteStream,
    up_ctr: &AtomicU64,
    down_ctr: &AtomicU64,
    global_up: &AtomicU64,
    global_down: &AtomicU64,
) {
    let mut c_to_r = ZeroLockCopyDir::new(RELAY_INIT_BUF_BYTES);
    let mut r_to_c = ZeroLockCopyDir::new(RELAY_INIT_BUF_BYTES);
    let mut up_done = false;
    let mut down_done = false;

    let _ = std::future::poll_fn(|cx| {
        use std::pin::Pin;
        use std::task::Poll;

        if !up_done {
            match c_to_r.poll_transfer(cx, Pin::new(&mut **client), Pin::new(&mut **remote), up_ctr, global_up) {
                Poll::Ready(Ok(())) => up_done = true,
                Poll::Ready(Err(_)) => return Poll::Ready(()),
                Poll::Pending => {}
            }
        }
        if !down_done {
            match r_to_c.poll_transfer(cx, Pin::new(&mut **remote), Pin::new(&mut **client), down_ctr, global_down) {
                Poll::Ready(Ok(())) => down_done = true,
                Poll::Ready(Err(_)) => return Poll::Ready(()),
                Poll::Pending => {}
            }
        }
        if up_done && down_done {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}

fn is_lan_or_private_target(target: &ProxyTargetAddr) -> bool {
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

/// Sentinel value in `node_latencies_ms` & `policies_json` indicating the node timed out / failed probe.
pub const LATENCY_TIMEOUT_MS: u32 = u32::MAX;

pub const KERNEL_LOG_CAPACITY: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KernelLogLevel {
    Info,
    Warn,
    Error,
}

impl KernelLogLevel {
    pub fn from_tag(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "ERROR" | "ERR" => Self::Error,
            "WARN" | "WARNING" => Self::Warn,
            _ => Self::Info,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelLogEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub local_time: String,
    pub level: KernelLogLevel,
    pub category: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelLogPullBatch {
    pub clear_epoch: u64,
    pub latest_seq: u64,
    pub total_buffered: usize,
    pub reset_required: bool,
    pub entries: Vec<KernelLogEntry>,
}

fn format_local_time_hms_ms(unix_ms: u64) -> String {
    #[cfg(unix)]
    {
        let secs = (unix_ms / 1000) as libc::time_t;
        let ms = (unix_ms % 1000) as u32;
        let mut tm_out: libc::tm = unsafe { std::mem::zeroed() };
        let ptr = unsafe { libc::localtime_r(&secs, &mut tm_out) };
        if !ptr.is_null() {
            return format!(
                "{:02}:{:02}:{:02}.{ms:03}",
                tm_out.tm_hour, tm_out.tm_min, tm_out.tm_sec
            );
        }
    }
    #[cfg(windows)]
    {
        let _ = unix_ms;
        #[repr(C)]
        struct WinSystemTime {
            w_year: u16,
            w_month: u16,
            w_day_of_week: u16,
            w_day: u16,
            w_hour: u16,
            w_minute: u16,
            w_second: u16,
            w_milliseconds: u16,
        }
        extern "system" {
            fn GetLocalTime(lp_system_time: *mut WinSystemTime);
        }
        let mut st = WinSystemTime {
            w_year: 0,
            w_month: 0,
            w_day_of_week: 0,
            w_day: 0,
            w_hour: 0,
            w_minute: 0,
            w_second: 0,
            w_milliseconds: 0,
        };
        unsafe {
            GetLocalTime(&mut st);
        }
        return format!(
            "{:02}:{:02}:{:02}.{:03}",
            st.w_hour, st.w_minute, st.w_second, st.w_milliseconds
        );
    }
    #[allow(unreachable_code)]
    {
        let secs = unix_ms / 1000;
        let ms = unix_ms % 1000;
        let day_s = secs % 86400;
        let hh = (day_s / 3600) % 24;
        let mm = (day_s % 3600) / 60;
        let ss = day_s % 60;
        format!("{hh:02}:{mm:02}:{ss:02}.{ms:03}")
    }
}

fn infer_log_category(msg: &str) -> &'static str {
    let m = msg.trim();
    if m.starts_with("[tun") || m.contains("TUN ") || m.contains("Wintun") {
        "TUN"
    } else if m.starts_with("Latency") || m.contains("probe ") {
        "PROBE"
    } else if m.starts_with('[') || m.starts_with("Outbound '") || m.starts_with("Killed active") {
        "PROXY"
    } else if m.contains("DNS") || m.contains("Fake-IP") {
        "DNS"
    } else if m.contains("rule")
        || m.contains("RULE-SET")
        || m.contains("mode switched")
        || m.contains("policy")
        || m.contains("Policy group")
    {
        "ROUTE"
    } else {
        "CORE"
    }
}

/// Zero-overhead kernel log macro: evaluates `format!(...)` ONLY when kernel logging is enabled.
#[macro_export]
macro_rules! klog {
    ($eng:expr, $lvl:expr, $($arg:tt)+) => {{
        let __eng = &($eng);
        if __eng.is_core_log_enabled() {
            __eng.push_log($lvl, format!($($arg)+));
        }
    }};
}

pub struct KernelLogHub {
    enabled: AtomicBool,
    entries: RwLock<VecDeque<KernelLogEntry>>,
    next_seq: AtomicU64,
    clear_epoch: AtomicU64,
    revision: AtomicU64,
    last_wakeup_ms: AtomicU64,
    wakeup_cb: RwLock<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl KernelLogHub {
    pub fn new() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            entries: RwLock::new(VecDeque::new()),
            next_seq: AtomicU64::new(1),
            clear_epoch: AtomicU64::new(1),
            revision: AtomicU64::new(1),
            last_wakeup_ms: AtomicU64::new(0),
            wakeup_cb: RwLock::new(None),
        }
    }

    #[inline(always)]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn set_enabled(&self, enabled: bool) {
        let prev = self.enabled.swap(enabled, Ordering::AcqRel);
        if !enabled {
            {
                let mut q = self.entries.write();
                q.clear();
                q.shrink_to_fit();
            }
            if prev {
                self.clear_epoch.fetch_add(1, Ordering::AcqRel);
                self.revision.fetch_add(1, Ordering::Release);
                self.last_wakeup_ms.store(0, Ordering::Relaxed);
                if let Some(cb) = self.wakeup_cb.read().clone() {
                    cb();
                }
            }
        } else if !prev {
            self.revision.fetch_add(1, Ordering::Release);
            if let Some(cb) = self.wakeup_cb.read().clone() {
                cb();
            }
        }
    }

    pub fn set_wakeup(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        *self.wakeup_cb.write() = Some(cb);
    }

    pub fn push(&self, level_str: &str, msg: &str) {
        if !self.enabled.load(Ordering::Relaxed) {
            return;
        }
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let local_time = format_local_time_hms_ms(now_ms);
        let level = KernelLogLevel::from_tag(level_str);
        let category = infer_log_category(msg).to_string();
        let q_len = {
            let mut q = self.entries.write();
            let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
            while q.len() >= KERNEL_LOG_CAPACITY {
                q.pop_front();
            }
            q.push_back(KernelLogEntry {
                seq,
                timestamp_ms: now_ms,
                local_time,
                level,
                category,
                message: msg.to_string(),
            });
            q.len()
        };
        self.revision.fetch_add(1, Ordering::Release);

        let urgent = level != KernelLogLevel::Info || q_len <= 4;
        let prev_wake = self.last_wakeup_ms.load(Ordering::Relaxed);
        if urgent || now_ms.saturating_sub(prev_wake) >= 80 {
            self.last_wakeup_ms.store(now_ms, Ordering::Relaxed);
            if let Some(cb) = self.wakeup_cb.read().clone() {
                cb();
            }
        }
    }

    pub fn clear(&self) {
        {
            let mut q = self.entries.write();
            q.clear();
        }
        self.clear_epoch.fetch_add(1, Ordering::AcqRel);
        self.revision.fetch_add(1, Ordering::Release);
        self.last_wakeup_ms.store(0, Ordering::Relaxed);
        if let Some(cb) = self.wakeup_cb.read().clone() {
            cb();
        }
    }

    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    pub fn clear_epoch(&self) -> u64 {
        self.clear_epoch.load(Ordering::Acquire)
    }

    pub fn pull_incremental(&self, after_seq: u64, client_clear_epoch: u64) -> KernelLogPullBatch {
        let q = self.entries.read();
        let cur_epoch = self.clear_epoch.load(Ordering::Acquire);
        let latest_seq = q
            .back()
            .map(|e| e.seq)
            .unwrap_or_else(|| self.next_seq.load(Ordering::Relaxed).saturating_sub(1));
        let gap_evicted = after_seq > 0
            && q.front()
                .map(|first| first.seq > after_seq.saturating_add(1))
                .unwrap_or(false);
        let reset_required = client_clear_epoch != cur_epoch || gap_evicted;
        let entries = if reset_required {
            q.iter().cloned().collect()
        } else {
            q.iter().filter(|e| e.seq > after_seq).cloned().collect()
        };
        KernelLogPullBatch {
            clear_epoch: cur_epoch,
            latest_seq,
            total_buffered: q.len(),
            reset_required,
            entries,
        }
    }

    pub fn recent_formatted(&self) -> Vec<String> {
        let q = self.entries.read();
        q.iter()
            .map(|e| format!("[{}] [{}] [{}] {}", e.local_time, e.level.as_str(), e.category, e.message))
            .collect()
    }

    pub fn snapshot_entries(&self) -> Vec<KernelLogEntry> {
        self.entries.read().iter().cloned().collect()
    }
}

struct UdpNatSlot {
    session: Arc<dyn AsyncUdpSession>,
    rx_abort: tokio::task::AbortHandle,
    last_used_ms: Arc<AtomicU64>,
}

#[derive(Clone)]
struct TunUdpRouteCacheEntry {
    epoch: u64,
    node_name: String,
    resolved_target: ProxyTargetAddr,
    created_at: Instant,
}

const MAX_UDP_NAT_ENTRIES: usize = 1024;
const MAX_TUN_UDP_ROUTE_CACHE_ENTRIES: usize = 2048;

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
    total_up: CachePaddedAtomicU64,
    total_down: CachePaddedAtomicU64,
    window_up_bps: CachePaddedAtomicU64,
    window_down_bps: CachePaddedAtomicU64,
    route_epoch: AtomicU64,
    route_watch: watch::Sender<u64>,
    next_conn_id: AtomicU64,
    active_conns: Mutex<HashMap<u64, ActiveConnSlot>>,
    recent_conns: Mutex<VecDeque<ConnectionRecord>>,
    log_hub: KernelLogHub,
    compiled_rulesets: RwLock<HashMap<String, Arc<RuleSetCompiled>>>,
    custom_mmdb: RwLock<Option<Arc<hajimi_routing::geoip::MmdbDatabase>>>,
    ruleset_refresh_trigger: Arc<tokio::sync::Notify>,
    route_ip_cache: Mutex<HashMap<String, (Option<IpAddr>, Instant)>>,
    net_env: RwLock<crate::net_monitor::NetworkEnvironmentSnapshot>,
    udp_nat_table: Mutex<HashMap<(SocketAddr, String), UdpNatSlot>>,
    tun_udp_route_cache: Mutex<HashMap<(SocketAddr, SocketAddr), TunUdpRouteCacheEntry>>,
    udp_clock_origin: Instant,
    udp_inflight: Mutex<HashMap<(SocketAddr, String), watch::Receiver<bool>>>,
    bg_runtime: Mutex<Option<tokio::runtime::Runtime>>,
    inbound_handle: Mutex<Option<InboundServersHandle>>,
    ctrl_shutdown: Mutex<Option<watch::Sender<bool>>>,
    bound_socks_addr: Mutex<Option<SocketAddr>>,
    bound_http_addr: Mutex<Option<SocketAddr>>,
    bound_ctrl_addr: Mutex<Option<SocketAddr>>,
}

struct UdpDialInflightGuard {
    eng: Arc<RuntimeEngine>,
    key: (SocketAddr, String),
    tx: watch::Sender<bool>,
}

impl Drop for UdpDialInflightGuard {
    fn drop(&mut self) {
        self.eng.udp_inflight.lock().remove(&self.key);
        let _ = self.tx.send(true);
    }
}

fn is_redacted_proxy_extra_key(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_lowercase().as_str(),
        "password"
            | "obfs-password"
            | "psk"
            | "preshared-key"
            | "pre-shared-key"
            | "private-key"
            | "private_key"
            | "public-key"
            | "reality-public-key"
            | "peer-public-key"
            | "pbk"
            | "key"
            | "userkey"
            | "user-key"
            | "secret"
            | "token"
            | "auth"
            | "auth-str"
            | "uuid"
            | "short-id"
            | "sid"
    )
}

fn redact_proxy_node_for_api(node: &OutboundNodeSpec) -> OutboundNodeSpec {
    let mut c = node.clone();
    if c.credential.is_some() {
        c.credential = Some("***".to_string());
    }
    if c.uuid.is_some() {
        c.uuid = Some("***".to_string());
    }
    for (k, v) in c.extra.iter_mut() {
        if is_redacted_proxy_extra_key(k) && !v.is_empty() {
            *v = "***".to_string();
        }
    }
    c
}

pub fn link_wireguard_sibling_fallbacks(proxies: &mut [OutboundNodeSpec]) {
    let mut groups: HashMap<(String, String), Vec<String>> = HashMap::new();
    for n in proxies.iter() {
        if n.kind == OutboundProtocolKind::WireGuard {
            let pk = n.opt("private-key").or(n.credential.as_deref()).unwrap_or("").trim().to_string();
            let spk = n.opt("peer-public-key").or_else(|| n.opt("public-key")).unwrap_or("").trim().to_string();
            if !pk.is_empty() && !spk.is_empty() {
                let host_clean = n.server.trim().trim_matches(['[', ']']);
                if let Ok(ip) = host_clean.parse::<IpAddr>() {
                    let ep = SocketAddr::new(ip, n.port).to_string();
                    let list = groups.entry((pk, spk)).or_default();
                    if !list.contains(&ep) {
                        list.push(ep);
                    }
                }
            }
        }
    }
    for n in proxies.iter_mut() {
        if n.kind == OutboundProtocolKind::WireGuard && !n.extra.contains_key("fallback-endpoints") {
            let pk = n.opt("private-key").or(n.credential.as_deref()).unwrap_or("").trim().to_string();
            let spk = n.opt("peer-public-key").or_else(|| n.opt("public-key")).unwrap_or("").trim().to_string();
            if let Some(all_eps) = groups.get(&(pk, spk)) {
                let self_ep_opt = n
                    .server
                    .trim()
                    .trim_matches(['[', ']'])
                    .parse::<IpAddr>()
                    .ok()
                    .map(|ip| SocketAddr::new(ip, n.port).to_string());
                let others: Vec<String> = all_eps
                    .iter()
                    .filter(|ep| Some((*ep).as_str()) != self_ep_opt.as_deref())
                    .cloned()
                    .collect();
                if !others.is_empty() {
                    n.extra.insert("fallback-endpoints".to_string(), others.join(","));
                }
            }
        }
    }
}

fn sanitize_profile_stem(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch);
        } else if ch.is_whitespace() {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches(['.', '_', '-']);
    if trimmed.is_empty() {
        "subscription".to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}

fn derive_subscription_filename(
    initial_url: &crate::ruleset::ParsedHttpUrl,
    resp: &crate::ruleset::RawHttpFetchResponse,
    format_label: &str,
) -> String {
    let ext = if format_label.contains("YAML") {
        "yaml"
    } else if format_label.contains(".conf") {
        "conf"
    } else {
        "txt"
    };

    let mut candidate_stem: Option<String> = None;

    if let Some(cd) = resp.header("content-disposition") {
        for part in cd.split(';') {
            let p = part.trim();
            if let Some(utf8_v) = p
                .strip_prefix("filename*=UTF-8''")
                .or_else(|| p.strip_prefix("filename*=utf-8''"))
            {
                let dec = percent_decode_simple(utf8_v.trim_matches('"'));
                if !dec.is_empty() {
                    candidate_stem = Some(dec);
                    break;
                }
            } else if let Some(fn_v) = p.strip_prefix("filename=") {
                let clean = fn_v.trim().trim_matches('"').trim_matches('\'');
                if !clean.is_empty() {
                    candidate_stem = Some(clean.to_string());
                }
            }
        }
    }

    if candidate_stem.is_none() {
        if let Some(pt) = resp.header("profile-title") {
            let raw_pt = pt.trim();
            if let Some(b64_s) = raw_pt.strip_prefix("base64:").or_else(|| raw_pt.strip_prefix("BASE64:")) {
                if let Ok(bytes) = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64_s.trim()) {
                    if let Ok(s) = String::from_utf8(bytes) {
                        if !s.trim().is_empty() {
                            candidate_stem = Some(s);
                        }
                    }
                }
            } else if !raw_pt.is_empty() {
                candidate_stem = Some(raw_pt.to_string());
            }
        }
    }

    if candidate_stem.is_none() {
        if let Some(ref frag) = initial_url.fragment {
            let dec = percent_decode_simple(frag);
            if !dec.is_empty() {
                candidate_stem = Some(dec);
            }
        }
    }

    let raw_stem = candidate_stem.unwrap_or_else(|| initial_url.host.clone());
    let without_known_ext = raw_stem
        .strip_suffix(".yaml")
        .or_else(|| raw_stem.strip_suffix(".yml"))
        .or_else(|| raw_stem.strip_suffix(".conf"))
        .or_else(|| raw_stem.strip_suffix(".txt"))
        .unwrap_or(&raw_stem);
    let safe_stem = sanitize_profile_stem(without_known_ext);
    format!("{safe_stem}.{ext}")
}

fn percent_decode_simple(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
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

/// Bridges UDP `:53` DNS queries over an already-established chained TCP proxy stream (`open_outbound_depth`)
/// so TCP-only landing nodes (`HTTP` / `SOCKS5` / `SSH`) with `underlying-proxy` resolve DNS leak-free.
struct PreconnectedTcpDnsUdpSession {
    stream: tokio::sync::Mutex<Option<BoxedByteStream>>,
    tx: tokio::sync::mpsc::Sender<std::io::Result<(Vec<u8>, ProxyTargetAddr)>>,
    rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<std::io::Result<(Vec<u8>, ProxyTargetAddr)>>>,
}

impl PreconnectedTcpDnsUdpSession {
    fn new(stream: BoxedByteStream) -> Self {
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        Self {
            stream: tokio::sync::Mutex::new(Some(stream)),
            tx,
            rx: tokio::sync::Mutex::new(rx),
        }
    }
}

impl AsyncUdpSession for PreconnectedTcpDnsUdpSession {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        target: &'a ProxyTargetAddr,
    ) -> hajimi_protocol::udp_relay::BoxFuture<'a, std::io::Result<()>> {
        Box::pin(async move {
            if target.port() != 53 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "chained TCP-only proxy bridges UDP port 53 DNS only",
                ));
            }
            if payload.len() < 12 || payload.len() > 4096 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "invalid DNS datagram size",
                ));
            }
            let exch = async {
                let mut guard = self.stream.lock().await;
                let s = guard.as_mut().ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::BrokenPipe, "chained TCP DNS stream closed")
                })?;
                let mut framed = Vec::with_capacity(2 + payload.len());
                framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                framed.extend_from_slice(payload);
                s.write_all(&framed).await?;
                s.flush().await?;
                let mut lb = [0u8; 2];
                s.read_exact(&mut lb).await?;
                let rlen = u16::from_be_bytes(lb) as usize;
                if !(12..=8192).contains(&rlen) {
                    *guard = None;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "invalid chained TCP DNS reply length",
                    ));
                }
                let mut resp = vec![0u8; rlen];
                s.read_exact(&mut resp).await?;
                Ok::<Vec<u8>, std::io::Error>(resp)
            };
            match tokio::time::timeout(Duration::from_millis(3800), exch).await {
                Ok(Ok(resp)) => {
                    let _ = self.tx.send(Ok((resp, target.clone()))).await;
                    Ok(())
                }
                Ok(Err(e)) => {
                    *self.stream.lock().await = None;
                    Err(e)
                }
                Err(_) => {
                    *self.stream.lock().await = None;
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "chained TCP DNS exchange timed out",
                    ))
                }
            }
        })
    }

    fn recv_from<'a>(
        &'a self,
    ) -> hajimi_protocol::udp_relay::BoxFuture<'a, std::io::Result<(Vec<u8>, ProxyTargetAddr)>> {
        Box::pin(async move {
            let mut rx = self.rx.lock().await;
            match rx.recv().await {
                Some(res) => res,
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "chained TCP DNS bridge closed",
                )),
            }
        })
    }
}

impl RuntimeEngine {
    pub fn new() -> Arc<Self> {
        let default_prof = HajimiProfile::default();
        let router = CompiledRouter::compile(&default_prof.rules);
        let (route_watch, _) = watch::channel(1u64);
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
            total_up: CachePaddedAtomicU64::new(0),
            total_down: CachePaddedAtomicU64::new(0),
            window_up_bps: CachePaddedAtomicU64::new(0),
            window_down_bps: CachePaddedAtomicU64::new(0),
            route_epoch: AtomicU64::new(1),
            route_watch,
            next_conn_id: AtomicU64::new(1),
            active_conns: Mutex::new(HashMap::new()),
            recent_conns: Mutex::new(VecDeque::with_capacity(128)),
            log_hub: KernelLogHub::new(),
            compiled_rulesets: RwLock::new(HashMap::new()),
            custom_mmdb: RwLock::new(None),
            ruleset_refresh_trigger: Arc::new(tokio::sync::Notify::new()),
            route_ip_cache: Mutex::new(HashMap::new()),
            net_env: RwLock::new(crate::net_monitor::NetworkEnvironmentSnapshot::default()),
            udp_nat_table: Mutex::new(HashMap::new()),
            tun_udp_route_cache: Mutex::new(HashMap::new()),
            udp_clock_origin: Instant::now(),
            udp_inflight: Mutex::new(HashMap::new()),
            bg_runtime: Mutex::new(None),
            inbound_handle: Mutex::new(None),
            ctrl_shutdown: Mutex::new(None),
            bound_socks_addr: Mutex::new(None),
            bound_http_addr: Mutex::new(None),
            bound_ctrl_addr: Mutex::new(None),
        })
    }

    #[inline(always)]
    fn udp_now_ms(&self) -> u64 {
        self.udp_clock_origin.elapsed().as_millis() as u64
    }

    fn bump_route_epoch(&self) {
        let next = self.route_epoch.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        let _ = self.route_watch.send(next);
        Self::clear_outbound_error_dedup();
    }

    fn outbound_error_dedup_map() -> &'static parking_lot::Mutex<HashMap<(String, &'static str), (Instant, u32, u32)>> {
        static DEDUP: std::sync::OnceLock<
            parking_lot::Mutex<HashMap<(String, &'static str), (Instant, u32, u32)>>,
        > = std::sync::OnceLock::new();
        DEDUP.get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
    }

    fn clear_outbound_error_dedup() {
        Self::outbound_error_dedup_map().lock().clear();
    }

    fn format_outbound_error_zh(&self, node_name: &str, err: &std::io::Error) -> (&'static str, String) {
        let prof = self.profile.load();
        let node_opt = prof.proxies.iter().find(|n| n.name == node_name);
        let ep = node_opt
            .map(|n| {
                if n.server.contains(':') && !n.server.starts_with('[') {
                    format!("[{}]:{}", n.server, n.port)
                } else {
                    format!("{}:{}", n.server, n.port)
                }
            })
            .unwrap_or_else(|| node_name.to_string());
        let is_cleartext = node_opt
            .map(|n| matches!(n.kind, OutboundProtocolKind::HttpOut | OutboundProtocolKind::Socks5Out) && !n.tls)
            .unwrap_or(false);
        let is_v6_node = node_opt
            .map(|n| n.server.trim().trim_matches(['[', ']']).parse::<std::net::Ipv6Addr>().is_ok())
            .unwrap_or(false);

        let raw = err.raw_os_error();
        let msg = err.to_string();

        if raw == Some(10060) || raw == Some(110) || raw == Some(60) || msg.contains("node server TCP connect") {
            if is_cleartext && Self::had_recent_cleartext_post_tcp_activity(node_name) {
                return (
                    "cleartext_dyn_block",
                    format!(
                        "连接明文节点 {ep} TCP 超时（该明文端口疑似触发防火墙临时动态封禁，通常持续 1~3 分钟；建议在节点编辑中启用「代理转发」挂载前置加密节点或改用加密协议）"
                    ),
                );
            }
            return (
                "tcp_timeout",
                format!("连接节点服务器 {ep} TCP 超时（端口未开放、节点离线或被防火墙丢包）"),
            );
        }
        if msg.contains("UDP session handshake") {
            return (
                "udp_timeout",
                format!("建立节点 {ep} UDP 会话超时（节点 UDP 端口可能未开放或被阻断）"),
            );
        }
        if msg.contains("proxy upstream target connect timed out") {
            return (
                "target_timeout",
                "节点握手已成功，但远端代理连接目标站点超时（目标站点不可达或远端路由异常）".to_string(),
            );
        }
        if msg.contains("proxy protocol greeting/auth timed out") {
            if is_cleartext {
                return (
                    "cleartext_hs_timeout",
                    format!(
                        "明文节点 {ep} 代理握手/鉴权超时（疑似被防火墙 DPI 识别丢包，建议在节点编辑中启用「代理转发」挂载前置加密节点或改用加密协议）"
                    ),
                );
            }
            return (
                "hs_timeout",
                format!("节点 {ep} 代理协议握手/鉴权超时（请检查鉴权凭据或链路丢包）"),
            );
        }
        if err.kind() == std::io::ErrorKind::TimedOut {
            if is_cleartext {
                return (
                    "hs_timeout",
                    format!("明文节点 {ep} 代理协议响应超时（疑似链路高丢包或防火墙干扰，建议在节点编辑中启用「代理转发」或改用加密协议）"),
                );
            }
            return (
                "hs_timeout",
                format!("节点 {ep} 代理协议/TLS 握手超时（密码/参数不匹配或链路高丢包）"),
            );
        }
        if (matches!(
            err.kind(),
            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
        ) || raw == Some(10054)
            || raw == Some(10053))
            && is_cleartext
        {
            return (
                "dpi_rst",
                "明文代理连接被重置 (RST / 10054，明文 HTTP/SOCKS5 易触发防火墙 DPI 阻断，建议在节点编辑中启用「代理转发」挂载前置加密节点或优先选用加密协议)"
                    .to_string(),
            );
        }
        if err.kind() == std::io::ErrorKind::ConnectionReset || raw == Some(10054) || raw == Some(104) {
            return (
                "conn_rst",
                "连接被远端节点或中间网络重置 (RST / 10054)".to_string(),
            );
        }
        if err.kind() == std::io::ErrorKind::ConnectionRefused || raw == Some(10061) || raw == Some(111) {
            if msg.contains("SOCKS")
                || msg.contains("HTTP ")
                || msg.contains("CONNECT rejected")
                || msg.contains("direct-tcpip")
                || msg.contains("TUIC")
            {
                return ("upstream_refused", format!("远端代理拒绝转发目标连接 ({msg})"));
            }
            return (
                "node_refused",
                format!("节点服务器 {ep} 拒绝连接 (10061，服务端未启动或端口错误)"),
            );
        }
        if err.kind() == std::io::ErrorKind::PermissionDenied {
            return ("auth_denied", format!("节点鉴权或安全校验失败 ({msg})"));
        }
        if raw == Some(10051)
            || raw == Some(10065)
            || raw == Some(101)
            || raw == Some(51)
            || msg.to_ascii_lowercase().contains("unreachable")
        {
            if is_v6_node {
                return (
                    "v6_unreach",
                    "本机 IPv6 网络不可达（当前网络不支持 IPv6 出站，请切换至 IPv4 节点）".to_string(),
                );
            }
            return ("net_unreach", "本地网络路由不可达（请检查物理网络连接）".to_string());
        }
        if err.kind() == std::io::ErrorKind::UnexpectedEof {
            return ("early_eof", format!("节点在握手完成前断开连接 ({msg})"));
        }
        ("other", msg)
    }

    fn log_outbound_dial_error_dedup(
        &self,
        prefix_tag: &str,
        node_name: &str,
        target_label: &str,
        err: &std::io::Error,
    ) {
        if !self.is_core_log_enabled() {
            return;
        }
        let (cat, zh_msg) = self.format_outbound_error_zh(node_name, err);
        let merged_suffix = {
            let mut g = Self::outbound_error_dedup_map().lock();
            if g.len() >= 256 {
                g.retain(|_, (ts, _, _)| ts.elapsed() < Duration::from_secs(15));
                if g.len() >= 256 {
                    g.clear();
                }
            }
            let key = (node_name.to_string(), cat);
            match g.get_mut(&key) {
                Some((win_start, shown, suppressed)) => {
                    if win_start.elapsed() >= Duration::from_secs(5) {
                        let prev_sup = *suppressed;
                        *win_start = Instant::now();
                        *shown = 1;
                        *suppressed = 0;
                        if prev_sup > 0 {
                            Some(format!("（前 5s 已合并省略 {prev_sup} 条同类报错）"))
                        } else {
                            Some(String::new())
                        }
                    } else if *shown < 2 {
                        *shown += 1;
                        Some(String::new())
                    } else {
                        *suppressed = suppressed.saturating_add(1);
                        None
                    }
                }
                None => {
                    g.insert(key, (Instant::now(), 1, 0));
                    Some(String::new())
                }
            }
        };
        if let Some(sfx) = merged_suffix {
            let mode_mid = if prefix_tag.is_empty() {
                String::new()
            } else {
                format!("{prefix_tag} ")
            };
            crate::klog!(
                self,
                "ERROR",
                "Outbound '{node_name}' {mode_mid}dial to {target_label} failed: {zh_msg}{sfx}"
            );
        }
    }

    fn clear_udp_nat_table(&self) {
        self.tun_udp_route_cache.lock().clear();
        let drained: Vec<UdpNatSlot> = self.udp_nat_table.lock().drain().map(|(_, v)| v).collect();
        for slot in drained {
            slot.rx_abort.abort();
        }
    }

    fn evict_one_lru_udp_nat_locked(map: &mut HashMap<(SocketAddr, String), UdpNatSlot>) {
        if let Some(oldest_key) = map
            .iter()
            .min_by_key(|(_, slot)| slot.last_used_ms.load(Ordering::Relaxed))
            .map(|(k, _)| k.clone())
        {
            if let Some(evicted) = map.remove(&oldest_key) {
                evicted.rx_abort.abort();
            }
        }
    }

    fn is_own_listener_endpoint(&self, ip: IpAddr, port: u16) -> bool {
        if port == 0 {
            return false;
        }
        let is_local_ip = match ip {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.to_ipv4_mapped().map(|v4| v4.is_loopback() || v4.is_unspecified()).unwrap_or(false)
            }
        };
        if !is_local_ip {
            return false;
        }
        let socks_p = self.bound_socks_addr.lock().map(|s| s.port());
        let http_p = self.bound_http_addr.lock().map(|s| s.port());
        let ctrl_p = self.bound_ctrl_addr.lock().map(|s| s.port());
        Some(port) == socks_p || Some(port) == http_p || Some(port) == ctrl_p
    }

    fn node_coalesces_initial_payload(node: &OutboundNodeSpec) -> bool {
        match node.kind {
            OutboundProtocolKind::QVeil
            | OutboundProtocolKind::Shadowsocks2022
            | OutboundProtocolKind::Trojan
            | OutboundProtocolKind::VmessAead
            | OutboundProtocolKind::AnyTls
            | OutboundProtocolKind::Sudoku => true,
            OutboundProtocolKind::VlessRealityVision => {
                !node
                    .opt("flow")
                    .map(|f| f.to_ascii_lowercase().starts_with("xtls-rprx-vision"))
                    .unwrap_or(false)
            }
            OutboundProtocolKind::ShadowsocksAead => {
                let cipher = node.cipher.as_deref().unwrap_or("aes-256-gcm");
                cipher.starts_with("2022-blake3")
                    || hajimi_protocol::ssr::ssr_key_iv_lens(cipher).is_err()
            }
            _ => false,
        }
    }

    async fn resolve_direct_target_ips(&self, target: &ProxyTargetAddr) -> std::io::Result<Vec<IpAddr>> {
        let port = target.port();
        let block_refl = self.profile.load().general.block_local_reflection;
        let is_domain_target = matches!(target, ProxyTargetAddr::Domain(_, _));
        if block_refl {
            let refl_check = match target {
                ProxyTargetAddr::Ip(sa) => hajimi_protocol::inbound::verify_inbound_target(sa.ip(), true),
                ProxyTargetAddr::Domain(d, _) => hajimi_protocol::inbound::verify_inbound_domain(d, true),
            };
            refl_check.map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string()))?;
        }
        let raw_ips = match target {
            ProxyTargetAddr::Ip(sa) => vec![sa.ip()],
            ProxyTargetAddr::Domain(d, _) => self
                .dns
                .resolve_host(d)
                .await
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?,
        };
        let mut safe_ips = Vec::with_capacity(raw_ips.len());
        let mut blocked_loop = false;
        let mut blocked_rebinding = false;
        for ip in raw_ips {
            if self.is_own_listener_endpoint(ip, port) {
                blocked_loop = true;
                continue;
            }
            if block_refl && is_domain_target {
                if hajimi_protocol::inbound::verify_inbound_target(ip, true).is_err() {
                    blocked_rebinding = true;
                    continue;
                }
            }
            safe_ips.push(ip);
        }
        if safe_ips.is_empty() {
            if blocked_loop {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "blocked direct loopback connection to Hajimi's own listener port",
                ));
            }
            if blocked_rebinding {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "DNS rebinding to local/loopback address blocked",
                ));
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "no reachable target IP",
            ));
        }
        Ok(safe_ips)
    }

    #[inline(always)]
    pub fn is_core_log_enabled(&self) -> bool {
        self.log_hub.is_enabled()
    }

    pub fn set_core_log_enabled(&self, enabled: bool) {
        self.log_hub.set_enabled(enabled);
        let cur = self.profile.load_full();
        if cur.general.enable_core_log != enabled {
            let mut cloned = (*cur).clone();
            cloned.general.enable_core_log = enabled;
            self.profile.store(Arc::new(cloned));
        }
    }

    pub fn push_log(&self, level: &str, msg: impl AsRef<str>) {
        if !self.log_hub.is_enabled() {
            return;
        }
        self.log_hub.push(level, msg.as_ref());
    }

    pub fn clear_logs(&self) {
        self.log_hub.clear();
    }

    pub fn log_revision(&self) -> u64 {
        self.log_hub.revision()
    }

    pub fn log_clear_epoch(&self) -> u64 {
        self.log_hub.clear_epoch()
    }

    pub fn set_log_wakeup(&self, cb: Arc<dyn Fn() + Send + Sync>) {
        self.log_hub.set_wakeup(cb);
    }

    pub fn pull_logs_incremental(&self, after_seq: u64, client_clear_epoch: u64) -> KernelLogPullBatch {
        self.log_hub.pull_incremental(after_seq, client_clear_epoch)
    }

    pub fn structured_logs(&self) -> Vec<KernelLogEntry> {
        self.log_hub.snapshot_entries()
    }

    pub fn load_config(&self, text: &str) -> Result<(), String> {
        let trimmed = text.trim().trim_start_matches('\u{feff}');
        let lower_check = trimmed.to_ascii_lowercase();
        let has_explicit_log_switch = (trimmed.starts_with('{') && lower_check.contains("\"enable_core_log\""))
            || lower_check.contains("enable-core-log")
            || lower_check.contains("core-log");
        let mut parsed: HajimiProfile = if trimmed.starts_with('{') {
            if let Ok(json_prof) = serde_json::from_str::<HajimiProfile>(trimmed) {
                json_prof
            } else {
                let nodes = HajimiProfile::parse_subscription_uris(trimmed);
                if nodes.is_empty() {
                    return Err("无法解析 JSON 配置文件".to_string());
                }
                let mut p = HajimiProfile::default();
                let members: Vec<String> = nodes
                    .iter()
                    .map(|n| n.name.clone())
                    .chain(std::iter::once("DIRECT".to_string()))
                    .collect();
                p.proxies = nodes;
                if let Some(g) = p.groups.get_mut("Proxy") {
                    g.members = members;
                } else {
                    p.insert_group_ordered(crate::config::PolicyGroupSpec::new_select("Proxy", members));
                }
                p
            }
        } else if crate::clash_yaml::looks_like_clash_yaml(trimmed) {
            let (yaml_prof, _) = crate::clash_yaml::parse_clash_yaml_profile(trimmed)?;
            yaml_prof
        } else if trimmed.contains("[General]")
            || trimmed.contains("[Proxy]")
            || trimmed.contains("[Rule]")
            || trimmed.contains("[WireGuard")
        {
            HajimiProfile::parse_conf(trimmed)?
        } else {
            let nodes = HajimiProfile::parse_subscription_uris(trimmed);
            if !nodes.is_empty() {
                let mut p = HajimiProfile::default();
                let members: Vec<String> = nodes
                    .iter()
                    .map(|n| n.name.clone())
                    .chain(std::iter::once("DIRECT".to_string()))
                    .collect();
                p.proxies = nodes;
                if let Some(g) = p.groups.get_mut("Proxy") {
                    g.members = members;
                } else {
                    p.insert_group_ordered(crate::config::PolicyGroupSpec::new_select("Proxy", members));
                }
                p
            } else {
                HajimiProfile::parse_conf(trimmed)?
            }
        };

        link_wireguard_sibling_fallbacks(&mut parsed.proxies);
        self.preload_disk_cached_rulesets(&parsed);
        let compiled = CompiledRouter::compile_full(&parsed.rules, self.compiled_rulesets.read().clone(), self.custom_mmdb.read().clone());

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
        let node_cnt = node_names.len();
        let rule_cnt = parsed.rules.len();
        *self.ucb1.lock() = Ucb1NodeScorer::new(node_names, 1.2);

        let mut grp_sel = self.group_selections.write();
        grp_sel.retain(|gname, sel| {
            parsed
                .groups
                .get(gname)
                .map(|g| g.members.contains(sel))
                .unwrap_or(false)
        });
        for (gname, gspec) in &parsed.groups {
            if !grp_sel.contains_key(gname) {
                if let Some(first_member) = gspec.members.first() {
                    grp_sel.insert(gname.clone(), first_member.clone());
                }
            }
        }
        drop(grp_sel);

        if has_explicit_log_switch {
            self.log_hub.set_enabled(parsed.general.enable_core_log);
        } else {
            parsed.general.enable_core_log = self.log_hub.is_enabled();
        }
        self.profile.store(Arc::new(parsed));
        self.router.store(Arc::new(compiled));
        self.route_ip_cache.lock().clear();
        if self.state.load(Ordering::Acquire) == RuntimeState::Running as u32 {
            self.ruleset_refresh_trigger.notify_one();
        }
        self.route_epoch.fetch_add(1, Ordering::AcqRel);
        self.clear_udp_nat_table();
        let next_global = self.resolve_global_outbound();
        *self.global_policy.write() = next_global;
        crate::klog!(
            self,
            "INFO",
            "Configuration profile loaded cleanly ({node_cnt} nodes, {rule_cnt} rules)"
        );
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
                if let Ok(raw_api_sa) = api_str.parse::<SocketAddr>() {
                    let (api_sa, rewritten) = crate::controller::enforce_loopback_bind(raw_api_sa);
                    if rewritten {
                        crate::klog!(
                            eng_clone,
                            "WARN",
                            "ExternalController refused non-loopback http-api '{raw_api_sa}'; binding to {api_sa}"
                        );
                    }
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

            // Spawn background RULE-SET initial load, on-demand import trigger & 30-min refresh
            let rs_eng = eng_clone.clone();
            let rs_trig = eng_clone.ruleset_refresh_trigger.clone();
            let mut rs_rx = c_rx.clone();
            let has_initial_remote_rulesets = !prof.rule_providers.is_empty()
                || prof.rules.iter().any(|r| {
                    matches!(
                        &r.kind,
                        RuleKind::RuleSet(k) if k.starts_with("http://") || k.starts_with("https://")
                    )
                });
            tokio::spawn(async move {
                if has_initial_remote_rulesets {
                    let _ = rs_eng.refresh_remote_rulesets_now().await;
                }
                loop {
                    tokio::select! {
                        _ = rs_rx.changed() => break,
                        _ = rs_trig.notified() => {
                            let _ = rs_eng.refresh_remote_rulesets_now().await;
                        }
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
                        _ = tokio::time::sleep(Duration::from_secs(3)) => {
                            let cur_ip = crate::net_monitor::detect_primary_egress_ip(mon_eng.connector.fwmark).await;
                            if cur_ip.is_some() && cur_ip != last_ip {
                                last_ip = cur_ip;
                                hajimi_protocol::connector::shutdown_all_protocol_pools().await;
                                mon_eng.route_epoch.fetch_add(1, Ordering::AcqRel);
                                mon_eng.clear_udp_nat_table();
                                mon_eng.flush_dns();
                                let portal = crate::net_monitor::probe_captive_portal_live(mon_eng.connector.fwmark).await;
                                {
                                    let mut env = mon_eng.net_env.write();
                                    env.network_epoch += 1;
                                    env.primary_egress_ip = cur_ip.map(|x| x.to_string());
                                    env.captive_portal = portal;
                                }
                                crate::klog!(mon_eng, "INFO", "Detected host physical network transition; reset protocol pools, DNS & UDP NAT epoch");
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
        crate::klog!(self, "INFO", "Hajimi pure-Rust async proxy engine started");
        Ok(())
    }

    pub fn is_tun_active(&self) -> bool {
        self.tun_shutdown.lock().is_some()
    }

    pub fn spawn_async<F>(&self, fut: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let handle_opt = self.bg_runtime.lock().as_ref().map(|rt| rt.handle().clone());
        if let Some(h) = handle_opt {
            h.spawn(fut);
        }
    }

    pub fn check_tun_readiness(&self, data_dir: &std::path::Path) -> TunReadinessStatus {
        let tun_active = self.is_tun_active();
        #[cfg(windows)]
        {
            let dll_opt = crate::tun_pump::windows_wintun_pump::locate_wintun_dll(data_dir);
            let driver_ready = dll_opt.is_some();
            let driver_detail = if driver_ready {
                "Wintun 驱动已加载".to_string()
            } else {
                "未检测到 wintun.dll（可一键释放）".to_string()
            };
            let privilege_ready = crate::tun_pump::windows_wintun_pump::is_windows_process_elevated();
            let privilege_detail = if privilege_ready {
                "已具备管理员权限".to_string()
            } else {
                "需管理员权限（可一键提权）".to_string()
            };
            let if_opt = crate::tun_pump::windows_wintun_pump::detect_windows_physical_ifindex();
            let egress_ready = if_opt.is_some();
            let egress_detail = match if_opt {
                Some(idx) => format!("已绑定物理网卡 #{idx}"),
                None => "未检测到外网连接".to_string(),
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
            let default_sock = if cfg!(target_os = "macos") {
                "/var/run/hajimi-helper.sock"
            } else {
                "/run/hajimi/helper.sock"
            };
            let helper_sock = std::env::var("HAJIMI_IPC_SOCK").unwrap_or_else(|_| default_sock.to_string());
            let sock_ok = std::path::Path::new(&helper_sock).exists();
            let driver_ready = if cfg!(target_os = "linux") {
                std::path::Path::new("/dev/net/tun").exists()
            } else {
                true
            };
            let driver_detail = if cfg!(target_os = "linux") {
                if driver_ready { "/dev/net/tun 已就绪".to_string() } else { "缺少 /dev/net/tun 模块".to_string() }
            } else {
                "utun 驱动已就绪".to_string()
            };
            let privilege_ready = euid_root || sock_ok;
            let privilege_detail = if euid_root {
                "已具备 Root 权限".to_string()
            } else if sock_ok {
                "特权守护服务已就绪".to_string()
            } else {
                "需授权启用守护服务".to_string()
            };
            let (phys_idx, phys_v4) = crate::tun_pump::unix_fd_pump::detect_unix_physical_binding();
            let egress_ready = phys_idx != 0 || phys_v4.is_some();
            let egress_detail = match (phys_idx, phys_v4) {
                (idx, Some(ip)) if idx != 0 => format!("已绑定网卡 #{idx} ({ip})"),
                (_, Some(ip)) => format!("已绑定物理出口 {ip}"),
                (idx, None) if idx != 0 => format!("已绑定物理网卡 #{idx}"),
                _ => "未检测到外网连接".to_string(),
            };
            TunReadinessStatus {
                driver_ready,
                driver_detail,
                privilege_ready,
                privilege_detail,
                egress_ready,
                egress_detail,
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
                1400,
                "198.18.0.2".to_string(),
                rx,
            )?;
            *self.tun_shutdown.lock() = Some(tx);
            *self.tun_handle.lock() = Some((1, 1400));
            crate::klog!(self, "INFO", "TUN virtual adapter activated ({msg})");
            return Ok(msg);
        }
        #[cfg(unix)]
        {
            let _ = data_dir;
            let (tx, rx) = watch::channel(false);
            let guard = self.bg_runtime.lock();
            let Some(rt) = guard.as_ref() else {
                return Err("代理引擎尚未启动".to_string());
            };
            let _enter = rt.enter();
            let msg = crate::tun_pump::unix_fd_pump::start_unix_tun_full(
                self.clone(),
                1400,
                "198.18.0.2",
                rx,
            )?;
            *self.tun_shutdown.lock() = Some(tx);
            *self.tun_handle.lock() = Some((1, 1400));
            crate::klog!(self, "INFO", "TUN virtual adapter activated ({msg})");
            return Ok(msg);
        }
    }

    pub fn stop_tun_native(&self) {
        if let Some(tx) = self.tun_shutdown.lock().take() {
            let _ = tx.send(true);
            crate::klog!(self, "INFO", "TUN virtual adapter stopped");
        }
        *self.tun_handle.lock() = None;
        #[cfg(windows)]
        crate::tun_pump::windows_wintun_pump::stop_windows_wintun_full();
        #[cfg(unix)]
        crate::tun_pump::unix_fd_pump::stop_unix_tun_full();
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
    fn is_proxy_server_or_tun_dns_bypass(&self, target: &ProxyTargetAddr, _inbound_proto: &str) -> Option<&'static str> {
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

    fn collect_unchained_cleartext_node_names(prof: &HajimiProfile) -> std::collections::HashSet<String> {
        prof.proxies
            .iter()
            .filter(|n| Self::is_unchained_cleartext_proxy_node(n))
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
        if ctx.inbound_proto == "tun-tcp" && ctx.target.port() == 53 {
            self.handle_tun_tcp_dns_session(client, ctx.initial_payload).await;
            return;
        }
        let proc_name = owner_info.map(|(_, n)| n);
        let mut orig_ip_for_rule: Option<IpAddr> = match &ctx.target {
            ProxyTargetAddr::Ip(sa) => Some(sa.ip()),
            ProxyTargetAddr::Domain(_, _) => None,
        };

        // Zero-RTT Non-Destructive TLS ClientHello SNI & HTTP Host Sniffing (+ Multi-Segment PQ TLS 1.3 ClientHello!):
        // Recovers real domain when browser DoH or Telegram/Discord connects to a raw IP literal, even when
        // X25519MLKEM768 (~1.7-2.2 KiB) splits ClientHello across multiple MTU=1400 TCP segments!
        if let ProxyTargetAddr::Ip(sa) = ctx.target.clone() {
            let p = sa.port();
            let sniffable_port = matches!(p, 80 | 443 | 8080 | 8443 | 2053 | 2083 | 2087 | 2096);
            if sniffable_port && !sa.ip().is_loopback() && !is_lan_or_private_target(&ctx.target) {
                if ctx.initial_payload.is_empty() {
                    let mut peek_buf = [0u8; 4096];
                    if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(20), client.read(&mut peek_buf)).await {
                        if n > 0 {
                            ctx.initial_payload.extend_from_slice(&peek_buf[..n]);
                        }
                    }
                }
                let mut sniffed = hajimi_dataplane::sniff_domain_from_initial_payload(&ctx.initial_payload);
                if sniffed.is_none() && ctx.initial_payload.len() >= 5 && ctx.initial_payload[0] == 0x16 && ctx.initial_payload[1] == 0x03 {
                    let rec_len = u16::from_be_bytes([ctx.initial_payload[3], ctx.initial_payload[4]]) as usize;
                    let wanted = (5 + rec_len).min(4096);
                    if ctx.initial_payload.len() < wanted {
                        let cont_deadline = tokio::time::Instant::now() + Duration::from_millis(15);
                        let mut seg_buf = [0u8; 2048];
                        while ctx.initial_payload.len() < wanted {
                            let rem = wanted - ctx.initial_payload.len();
                            let cap = rem.min(seg_buf.len());
                            match tokio::time::timeout_at(
                                cont_deadline,
                                client.read(&mut seg_buf[..cap]),
                            )
                            .await
                            {
                                Ok(Ok(n)) if n > 0 => ctx.initial_payload.extend_from_slice(&seg_buf[..n]),
                                _ => break,
                            }
                        }
                        sniffed = hajimi_dataplane::sniff_domain_from_initial_payload(&ctx.initial_payload);
                    }
                }
                if let Some(sniffed_dom) = sniffed {
                    orig_ip_for_rule = Some(sa.ip());
                    ctx.target = ProxyTargetAddr::Domain(sniffed_dom, p);
                }
            }
        }

        let mode = self.outbound_mode.read().clone();
        let (mut resolved_node_name, matched_rule) = if let Some(bypass_tag) = self.is_proxy_server_or_tun_dns_bypass(&ctx.target, ctx.inbound_proto) {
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
                    self.evaluate_rule_mode_outbound(
                        &ctx.target,
                        orig_ip_for_rule,
                        false,
                        proc_name.as_deref(),
                    )
                    .await
                }
            }
        };

        // Opportunistic 0.5-RTT first-flight peek ONLY when the chosen outbound node actually coalesces
        // `initial_payload` (QVeil / SS-2022 / SS-AEAD / Trojan), saving 12ms pre-dial latency on all other protocols!
        if ctx.initial_payload.is_empty() && matches!(ctx.target, ProxyTargetAddr::Domain(_, _)) {
            let p = ctx.target.port();
            let client_first_port = matches!(p, 80 | 443 | 8080 | 8443 | 2053 | 2083 | 2087 | 2096);
            if client_first_port && !is_lan_or_private_target(&ctx.target) {
                let can_coalesce = self
                    .profile
                    .load()
                    .proxies
                    .iter()
                    .find(|n| n.name == resolved_node_name)
                    .map(Self::node_coalesces_initial_payload)
                    .unwrap_or(false);
                if can_coalesce {
                    let mut peek_buf = [0u8; 4096];
                    if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(3), client.read(&mut peek_buf)).await {
                        if n > 0 {
                            ctx.initial_payload.extend_from_slice(&peek_buf[..n]);
                        }
                    }
                }
            }
        }

        // Preserve original client-dialed IP when an SNI-sniffed raw-IP connection routes to DIRECT
        // (avoids redundant DNS RTT and guarantees sticky CDN / certificate-pinned IP fidelity).
        let dial_target = match (resolved_node_name.as_str(), orig_ip_for_rule) {
            ("DIRECT", Some(orig_ip)) if !hajimi_dns::resolver::is_fake_ip_v4(orig_ip) => {
                ProxyTargetAddr::Ip(SocketAddr::new(orig_ip, ctx.target.port()))
            }
            _ => ctx.target.clone(),
        };
        let target_label = format!("{}:{}", ctx.target.host_string(), ctx.target.port());
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let up_ctr = Arc::new(AtomicU64::new(0));
        let down_ctr = Arc::new(AtomicU64::new(0));
        let (kill_tx, mut kill_rx) = watch::channel(false);

        let mut record = ConnectionRecord {
            id: conn_id,
            inbound_proto: ctx.inbound_proto.to_string(),
            client_addr: ctx.client_addr.to_string(),
            process_name: proc_name.clone(),
            target: target_label.clone(),
            matched_rule: matched_rule.clone(),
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

        let mut route_rx = self.route_watch.subscribe();
        let _ = route_rx.borrow_and_update();
        let mut rerouted_once = false;
        let mut dial_start = Instant::now();
        let outbound_res = 'dial_loop: loop {
            let cur_target = match (resolved_node_name.as_str(), orig_ip_for_rule) {
                ("DIRECT", Some(orig_ip)) if !hajimi_dns::resolver::is_fake_ip_v4(orig_ip) => {
                    ProxyTargetAddr::Ip(SocketAddr::new(orig_ip, ctx.target.port()))
                }
                _ => dial_target.clone(),
            };
            let dial_fut = self.open_outbound_with_init(
                &resolved_node_name,
                &cur_target,
                &ctx.initial_payload,
            );
            tokio::select! {
                biased;
                _ = kill_rx.changed() => {
                    self.active_conns.lock().remove(&conn_id);
                    return;
                }
                _ = route_rx.changed() => {
                    if !rerouted_once {
                        let cur_mode = self.outbound_mode.read().clone();
                        let (next_node, next_rule) = if let Some(b_tag) = self.is_proxy_server_or_tun_dns_bypass(&ctx.target, ctx.inbound_proto) {
                            ("DIRECT".to_string(), b_tag.to_string())
                        } else {
                            match cur_mode.as_str() {
                                "direct" => ("DIRECT".to_string(), "MODE-DIRECT".to_string()),
                                "global" => {
                                    if is_lan_or_private_target(&ctx.target) {
                                        ("DIRECT".to_string(), "MODE-GLOBAL-LAN".to_string())
                                    } else {
                                        (self.resolve_global_outbound(), "MODE-GLOBAL".to_string())
                                    }
                                }
                                _ => {
                                    self.evaluate_rule_mode_outbound(
                                        &ctx.target,
                                        orig_ip_for_rule,
                                        false,
                                        proc_name.as_deref(),
                                    )
                                    .await
                                }
                            }
                        };
                        if next_node != resolved_node_name && next_node != "REJECT" {
                            rerouted_once = true;
                            resolved_node_name = next_node;
                            record.outbound = resolved_node_name.clone();
                            record.matched_rule = next_rule;
                            if let Some(slot) = self.active_conns.lock().get_mut(&conn_id) {
                                slot.meta.outbound = resolved_node_name.clone();
                                slot.meta.matched_rule = record.matched_rule.clone();
                            }
                            dial_start = Instant::now();
                            continue 'dial_loop;
                        }
                    }
                    self.active_conns.lock().remove(&conn_id);
                    return;
                }
                res = dial_fut => break 'dial_loop res,
            }
        };
        let dial_finished_epoch = self.route_epoch.load(Ordering::Acquire);
        match outbound_res {
            Ok((mut remote, init_already_sent)) => {
                let rtt_ms = dial_start.elapsed().as_secs_f64() * 1000.0;
                self.ucb1.lock().record_outcome(&resolved_node_name, Some(rtt_ms));
                if resolved_node_name != "DIRECT" && resolved_node_name != "REJECT" {
                    let new_ms = (rtt_ms.round() as u32).max(1);
                    let needs_write = self
                        .node_latencies_ms
                        .read()
                        .get(&resolved_node_name)
                        .map(|&old| old == LATENCY_TIMEOUT_MS || old.abs_diff(new_ms) >= 3)
                        .unwrap_or(true);
                    if needs_write {
                        self.node_latencies_ms
                            .write()
                            .insert(resolved_node_name.clone(), new_ms);
                    }
                }
                crate::klog!(self, "INFO", 
                        "[{}] #{conn_id} {target_label} -> {resolved_node_name} ({}, {:.0}ms)",
                        ctx.inbound_proto, record.matched_rule, rtt_ms
                    );

                if !ctx.initial_payload.is_empty() {
                    let n = ctx.initial_payload.len() as u64;
                    if init_already_sent {
                        let _ = remote.flush().await;
                        up_ctr.fetch_add(n, Ordering::Relaxed);
                        self.total_up.fetch_add(n, Ordering::Relaxed);
                    } else if remote.write_all(&ctx.initial_payload).await.is_ok() {
                        let _ = remote.flush().await;
                        up_ctr.fetch_add(n, Ordering::Relaxed);
                        self.total_up.fetch_add(n, Ordering::Relaxed);
                    }
                }

                // Zero-Lock 128 KiB Bidirectional Relay Pump (eliminates `tokio::io::split` Mutex contention!)
                let relay_fut = relay_bidirectional_zero_lock(
                    &mut client,
                    &mut remote,
                    &up_ctr,
                    &down_ctr,
                    &self.total_up,
                    &self.total_down,
                );
                tokio::select! {
                    _ = kill_rx.changed() => {}
                    _ = relay_fut => {}
                }
            }
            Err(e) => {
                if self.route_epoch.load(Ordering::Acquire) == dial_finished_epoch {
                    self.ucb1.lock().record_outcome(&resolved_node_name, None);
                    let tag = if ctx.inbound_proto.starts_with("tun") {
                        "TUN"
                    } else {
                        ""
                    };
                    self.log_outbound_dial_error_dedup(tag, &resolved_node_name, &target_label, &e);
                }
                if ctx.inbound_proto == "HTTP" {
                    let (_, zh_msg) = self.format_outbound_error_zh(&resolved_node_name, &e);
                    let msg = format!("HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\nHajimi Outbound Error ({resolved_node_name}): {zh_msg}\n");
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
        let cleartext_nodes = Self::collect_unchained_cleartext_node_names(&prof);
        let mut cur = policy.to_string();
        for _ in 0..6 {
            if cur.eq_ignore_ascii_case("DIRECT") || cur.eq_ignore_ascii_case("REJECT") {
                return cur.to_ascii_uppercase();
            }
            if let Some(grp) = prof.groups.get(&cur) {
                if matches!(grp.group_type.as_str(), "ucb1" | "smart" | "url-test" | "load-balance" | "fallback") {
                    if let Some(best) = self
                        .ucb1
                        .lock()
                        .select_best_in_group_ext(&grp.members, &v6_nodes, &cleartext_nodes)
                    {
                        cur = best;
                        continue;
                    }
                }
                if let Some(sel) = self.group_selections.read().get(&cur) {
                    cur = sel.clone();
                    continue;
                }
                if let Some(first_enc_v4) = grp
                    .members
                    .iter()
                    .find(|m| !v6_nodes.contains(*m) && !cleartext_nodes.contains(*m))
                {
                    cur = first_enc_v4.clone();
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
        self.open_outbound_depth(policy_or_node, target, initial_payload, 0).await
    }

    async fn open_outbound_depth(
        &self,
        policy_or_node: &str,
        target: &ProxyTargetAddr,
        initial_payload: &[u8],
        depth: u8,
    ) -> std::io::Result<(BoxedByteStream, bool)> {
        if policy_or_node == "REJECT" {
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "REJECT policy"));
        }
        if policy_or_node == "DIRECT" {
            let ips = self.resolve_direct_target_ips(target).await?;
            return self.connector.connect_direct(&ips, target.port()).await.map(|s| (s, false));
        }

        let prof = self.profile.load();
        let Some(node) = prof.proxies.iter().find(|n| n.name == policy_or_node).cloned() else {
            // Fallback to DIRECT if referenced policy doesn't match a configured node
            let ips = self.resolve_direct_target_ips(target).await?;
            return self.connector.connect_direct(&ips, target.port()).await.map(|s| (s, false));
        };

        if is_placeholder_demo_server(&node.server) {
            crate::klog!(self, "WARN", "Node '{}' uses demo address '{}' — auto-routing DIRECT to preserve internet connectivity", node.name, node.server);
            let ips = self.resolve_direct_target_ips(target).await?;
            return self.connector.connect_direct(&ips, target.port()).await.map(|s| (s, false));
        }

        let effective_target = target.clone();
        let coalesces_init = Self::node_coalesces_initial_payload(&node) && !initial_payload.is_empty();

        // Support Surge `underlying-proxy` / Clash.Meta `dialer-proxy` relay chaining (up to 4 hops, zero direct-leak on overflow)
        if let Some(under_raw) = Self::node_configured_underlying_proxy(&node).map(str::to_string) {
            if depth >= 4 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "代理转发链条超过最大跳数限制 (4 跳) 或存在循环依赖",
                ));
            }
            let upstream_node = self.resolve_policy_chain(&under_raw);
            if upstream_node == "REJECT" {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "前置代理策略为 REJECT",
                ));
            }
            if upstream_node == node.name {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("节点 [{}] 的前置代理不能指向自身", node.name),
                ));
            }
            if upstream_node != "DIRECT" {
                if Self::node_requires_udp_transport(&node) {
                    let bridge_sa = Box::pin(self.spawn_or_get_chained_udp_bridge(
                        &node,
                        &upstream_node,
                        depth,
                    ))
                    .await?;
                    let bridged_node = Self::make_loopback_bridged_node(&node, bridge_sa.port());
                    let init_slice = if coalesces_init { initial_payload } else { &[] };
                    let chained_udp_proto = tokio::time::timeout(
                        Duration::from_secs(10),
                        self.connector.connect_node_with_init(
                            &bridged_node,
                            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                            &effective_target,
                            init_slice,
                        ),
                    )
                    .await
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "chained QUIC/UDP proxy handshake timed out (10s)",
                        )
                    })??;
                    return Ok((chained_udp_proto, coalesces_init));
                }

                let hop_target = match node.server.trim().trim_matches(['[', ']']).parse::<IpAddr>() {
                    Ok(ip) => ProxyTargetAddr::Ip(SocketAddr::new(ip, node.port)),
                    Err(_) => ProxyTargetAddr::Domain(node.server.clone(), node.port),
                };
                let (pre_tcp, _) = Box::pin(self.open_outbound_depth(&upstream_node, &hop_target, &[], depth + 1)).await?;
                let init_slice = if coalesces_init { initial_payload } else { &[] };
                let chained_res = tokio::time::timeout(
                    Duration::from_secs(10),
                    self.connector.connect_node_over_stream(
                        pre_tcp,
                        &node,
                        &effective_target,
                        init_slice,
                    ),
                )
                .await
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "chained proxy handshake timed out (10s)",
                    )
                })?;

                match chained_res {
                    Ok(s) => return Ok((s, coalesces_init)),
                    Err(e)
                        if node.kind == OutboundProtocolKind::HttpOut
                            && effective_target.port() != 443
                            && e.kind() == std::io::ErrorKind::ConnectionRefused =>
                    {
                        // Squid / Tinyproxy `SSL_ports=443` rejects `CONNECT host:80`; fall back to RFC 9112 forward HTTP over a fresh chained tunnel!
                        let (fwd_pre, _) =
                            Box::pin(self.open_outbound_depth(&upstream_node, &hop_target, &[], depth + 1)).await?;
                        let fwd_s = self
                            .connector
                            .connect_http_forward_over_stream(fwd_pre, &node, &effective_target)
                            .await?;
                        return Ok((fwd_s, false));
                    }
                    Err(e) => return Err(e),
                }
            }
        }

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
        let is_cleartext_http = node.kind == OutboundProtocolKind::HttpOut && !node.tls;
        let is_unchained_cleartext = Self::is_unchained_cleartext_proxy_node(&node);
        let is_remote_gai_proto = matches!(
            node.kind,
            OutboundProtocolKind::Socks5Out | OutboundProtocolKind::SshV2
        );
        let mut last_err = std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "dial failed");
        for &srv_ip in server_ips.iter().take(3) {
            let mut attempt_target = effective_target.clone();
            if let ProxyTargetAddr::Domain(ref dom, port) = effective_target {
                let norm_dom = dom.trim().trim_end_matches('.').to_ascii_lowercase();
                if is_unchained_cleartext || (is_cleartext_http && Self::is_cleartext_dpi_domain(&norm_dom)) {
                    // Plan 1: Proactively pre-resolve domain to an authentic overseas public IP BEFORE sending
                    // the very first packet on unchained cleartext HTTP/SOCKS5 proxies (`!node.tls`), ensuring
                    // ZERO plaintext domains (`CONNECT host:443` / SOCKS5 `ATYP=0x03`) ever cross the GFW!
                    let prefer_v4 = is_remote_gai_proto && Self::is_remote_v6_blackhole_domain(&norm_dom);
                    if let Some(real_ip) = self
                        .resolve_domain_via_proxy_node(&node, srv_ip, &norm_dom, prefer_v4)
                        .await
                    {
                        attempt_target = ProxyTargetAddr::Ip(SocketAddr::new(real_ip, port));
                    }
                } else if is_remote_gai_proto && Self::is_remote_v6_blackhole_domain(&norm_dom) {
                    if let Some(v4_ip) = self
                        .resolve_domain_via_proxy_node(&node, srv_ip, &norm_dom, true)
                        .await
                    {
                        attempt_target = ProxyTargetAddr::Ip(SocketAddr::new(v4_ip, port));
                    }
                }
            }

            let init_slice = if coalesces_init { initial_payload } else { &[] };
            match tokio::time::timeout(
                Duration::from_secs(8),
                self.connector
                    .connect_node_with_init(&node, srv_ip, &attempt_target, init_slice),
            )
            .await
            {
                Ok(Ok(s)) => {
                    if is_unchained_cleartext {
                        Self::note_cleartext_post_tcp_activity(&node.name);
                    }
                    return Ok((s, coalesces_init));
                }
                Ok(Err(e)) => {
                    if is_unchained_cleartext {
                        let emsg = e.to_string();
                        if emsg.contains("proxy protocol greeting/auth")
                            || emsg.contains("proxy upstream target connect")
                            || emsg.contains("SOCKS")
                            || emsg.contains("HTTP")
                            || e.raw_os_error() == Some(10054)
                        {
                            Self::note_cleartext_post_tcp_activity(&node.name);
                        }
                    }
                    if let ProxyTargetAddr::Domain(ref dom, port) = attempt_target {
                        let norm_dom = dom.trim().trim_end_matches('.').to_ascii_lowercase();
                        let is_dpi_rst = is_unchained_cleartext
                            && (matches!(
                                e.kind(),
                                std::io::ErrorKind::ConnectionReset
                                    | std::io::ErrorKind::ConnectionAborted
                                    | std::io::ErrorKind::UnexpectedEof
                            ) || e.raw_os_error() == Some(10054));
                        let is_upstream_target_timeout = is_remote_gai_proto
                            && e.kind() == std::io::ErrorKind::TimedOut
                            && e.to_string().contains("proxy upstream target connect timed out");

                        if is_dpi_rst {
                            Self::mark_cleartext_dpi_domain(&norm_dom);
                            if let Some(real_ip) = self
                                .resolve_domain_via_proxy_node(&node, srv_ip, &norm_dom, false)
                                .await
                            {
                                let ip_tgt = ProxyTargetAddr::Ip(SocketAddr::new(real_ip, port));
                                if let Ok(Ok(s)) = tokio::time::timeout(
                                    Duration::from_secs(6),
                                    self.connector.connect_node_with_init(&node, srv_ip, &ip_tgt, init_slice),
                                )
                                .await
                                {
                                    return Ok((s, coalesces_init));
                                }
                            }
                        } else if is_upstream_target_timeout {
                            Self::mark_remote_v6_blackhole_domain(&norm_dom);
                            if let Some(v4_ip) = self
                                .resolve_domain_via_proxy_node(&node, srv_ip, &norm_dom, true)
                                .await
                            {
                                let v4_tgt = ProxyTargetAddr::Ip(SocketAddr::new(v4_ip, port));
                                if let Ok(Ok(s)) = tokio::time::timeout(
                                    Duration::from_millis(5500),
                                    self.connector.connect_node_with_init(&node, srv_ip, &v4_tgt, init_slice),
                                )
                                .await
                                {
                                    return Ok((s, coalesces_init));
                                }
                            }
                        }
                    } else if is_remote_gai_proto
                        && e.kind() == std::io::ErrorKind::TimedOut
                        && e.to_string().contains("proxy upstream target connect timed out")
                    {
                        if let (ProxyTargetAddr::Ip(SocketAddr::V6(_)), ProxyTargetAddr::Domain(ref orig_dom, port)) =
                            (&attempt_target, &effective_target)
                        {
                            let norm_dom = orig_dom.trim().trim_end_matches('.').to_ascii_lowercase();
                            Self::mark_remote_v6_blackhole_domain(&norm_dom);
                            if let Some(v4_ip) = self
                                .resolve_domain_via_proxy_node(&node, srv_ip, &norm_dom, true)
                                .await
                            {
                                let v4_tgt = ProxyTargetAddr::Ip(SocketAddr::new(v4_ip, *port));
                                if let Ok(Ok(s)) = tokio::time::timeout(
                                    Duration::from_millis(5500),
                                    self.connector.connect_node_with_init(&node, srv_ip, &v4_tgt, init_slice),
                                )
                                .await
                                {
                                    return Ok((s, coalesces_init));
                                }
                            }
                        }
                    }
                    last_err = e;
                }
                Err(_) => {
                    last_err = std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "outbound handshake timed out (8s)",
                    );
                }
            }
        }
        Err(last_err)
    }

    fn is_cleartext_dpi_domain(norm_dom: &str) -> bool {
        static CACHE: std::sync::OnceLock<parking_lot::Mutex<std::collections::HashSet<String>>> =
            std::sync::OnceLock::new();
        CACHE
            .get_or_init(|| parking_lot::Mutex::new(std::collections::HashSet::new()))
            .lock()
            .contains(norm_dom)
    }

    fn mark_cleartext_dpi_domain(norm_dom: &str) {
        if norm_dom.is_empty() {
            return;
        }
        static CACHE: std::sync::OnceLock<parking_lot::Mutex<std::collections::HashSet<String>>> =
            std::sync::OnceLock::new();
        let mut g = CACHE
            .get_or_init(|| parking_lot::Mutex::new(std::collections::HashSet::new()))
            .lock();
        if g.len() >= 1024 {
            g.clear();
        }
        g.insert(norm_dom.to_string());
    }

    fn is_remote_v6_blackhole_domain(norm_dom: &str) -> bool {
        static CACHE: std::sync::OnceLock<parking_lot::Mutex<std::collections::HashSet<String>>> =
            std::sync::OnceLock::new();
        CACHE
            .get_or_init(|| parking_lot::Mutex::new(std::collections::HashSet::new()))
            .lock()
            .contains(norm_dom)
    }

    fn mark_remote_v6_blackhole_domain(norm_dom: &str) {
        if norm_dom.is_empty() {
            return;
        }
        static CACHE: std::sync::OnceLock<parking_lot::Mutex<std::collections::HashSet<String>>> =
            std::sync::OnceLock::new();
        let mut g = CACHE
            .get_or_init(|| parking_lot::Mutex::new(std::collections::HashSet::new()))
            .lock();
        if g.len() >= 512 {
            g.clear();
        }
        g.insert(norm_dom.to_string());
    }

    fn is_usable_public_target_ip(ip: IpAddr, ipv4_only: bool) -> bool {
        if ipv4_only && !ip.is_ipv4() {
            return false;
        }
        if hajimi_dns::resolver::is_fake_ip_v4(ip) {
            return false;
        }
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                !v4.is_unspecified()
                    && !v4.is_loopback()
                    && !v4.is_private()
                    && !v4.is_link_local()
                    && !v4.is_multicast()
                    && !v4.is_broadcast()
                    && o[0] != 0
                    && !(o[0] == 100 && (o[1] & 0xc0) == 64)
                    && o[0] < 224
            }
            IpAddr::V6(v6) => {
                let s0 = v6.segments()[0];
                !v6.is_unspecified()
                    && !v6.is_loopback()
                    && !v6.is_multicast()
                    && (s0 & 0xfe00) != 0xfc00
                    && (s0 & 0xffc0) != 0xfe80
            }
        }
    }

    fn node_configured_underlying_proxy(node: &OutboundNodeSpec) -> Option<&str> {
        node.opt("underlying-proxy")
            .or_else(|| node.opt("dialer-proxy"))
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("DIRECT"))
    }

    fn node_requires_udp_transport(node: &OutboundNodeSpec) -> bool {
        match node.kind {
            OutboundProtocolKind::Hysteria2
            | OutboundProtocolKind::Hysteria
            | OutboundProtocolKind::TuicV5
            | OutboundProtocolKind::WireGuard => true,
            OutboundProtocolKind::Mieru => node
                .opt("transport")
                .map(|t| t.eq_ignore_ascii_case("udp"))
                .unwrap_or(false),
            _ => false,
        }
    }

    fn node_is_tcp_only_for_udp_relay(node: &OutboundNodeSpec) -> bool {
        match node.kind {
            OutboundProtocolKind::HttpOut | OutboundProtocolKind::SshV2 => true,
            OutboundProtocolKind::Socks5Out => {
                node.tls || !node.flag("udp-relay", true) || !node.flag("raw-udp", false)
            }
            _ => false,
        }
    }

    fn make_loopback_bridged_node(node: &OutboundNodeSpec, local_udp_port: u16) -> OutboundNodeSpec {
        let mut bridged = node.clone();
        if bridged
            .sni
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
        {
            bridged.sni = Some(node.server.clone());
        }
        bridged.server = "127.0.0.1".to_string();
        bridged.port = local_udp_port;
        bridged.extra.remove("underlying-proxy");
        bridged.extra.remove("dialer-proxy");
        bridged.extra.remove("fallback-endpoints");
        bridged
    }

    async fn spawn_or_get_chained_udp_bridge(
        &self,
        landing_node: &OutboundNodeSpec,
        upstream_node_name: &str,
        depth: u8,
    ) -> std::io::Result<SocketAddr> {
        type BridgeKey = (String, String, u64);
        type BridgeMap = HashMap<BridgeKey, (SocketAddr, Arc<AtomicBool>)>;
        static CHAINED_UDP_BRIDGES: std::sync::OnceLock<parking_lot::Mutex<BridgeMap>> =
            std::sync::OnceLock::new();

        {
            let prof = self.profile.load();
            if let Some(up_spec) = prof.proxies.iter().find(|n| n.name == upstream_node_name) {
                if Self::node_is_tcp_only_for_udp_relay(up_spec) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        format!(
                            "前置节点 [{}] 不支持全端口 UDP 转发，无法承载基于 QUIC/UDP 的落地节点 [{}]（请改选 VLESS / Trojan / VMess / Shadowsocks / AnyTLS / HY2 / TUIC / WireGuard 等前置节点）",
                            upstream_node_name, landing_node.name
                        ),
                    ));
                }
            }
        }

        let epoch = self.route_epoch.load(Ordering::Acquire);
        let cache = CHAINED_UDP_BRIDGES.get_or_init(|| parking_lot::Mutex::new(HashMap::new()));
        let key: BridgeKey = (
            landing_node.name.clone(),
            upstream_node_name.to_string(),
            epoch,
        );
        {
            let mut g = cache.lock();
            if let Some((sa, alive)) = g.get(&key) {
                if alive.load(Ordering::Acquire) {
                    return Ok(*sa);
                }
                g.remove(&key);
            }
        }

        let hop_target = match landing_node
            .server
            .trim()
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
        {
            Ok(ip) => ProxyTargetAddr::Ip(SocketAddr::new(ip, landing_node.port)),
            Err(_) => {
                if let Ok(ips) = self.dns.resolve_host(&landing_node.server).await {
                    if let Some(&ip) = ips.first() {
                        ProxyTargetAddr::Ip(SocketAddr::new(ip, landing_node.port))
                    } else {
                        ProxyTargetAddr::Domain(landing_node.server.clone(), landing_node.port)
                    }
                } else {
                    ProxyTargetAddr::Domain(landing_node.server.clone(), landing_node.port)
                }
            }
        };

        let udp_sess = Box::pin(self.open_outbound_udp_depth(
            upstream_node_name,
            &hop_target,
            depth + 1,
        ))
        .await?;
        let bridge_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await?);
        let bridge_sa = bridge_sock.local_addr()?;
        let alive = Arc::new(AtomicBool::new(true));

        let sock_pump = bridge_sock.clone();
        let alive_pump = alive.clone();
        let hop_tgt = hop_target.clone();
        tokio::spawn(async move {
            let mut client_peer: Option<SocketAddr> = None;
            let mut local_buf = vec![0u8; 65535];
            loop {
                let step = tokio::time::timeout(Duration::from_secs(90), async {
                    tokio::select! {
                        local_res = sock_pump.recv_from(&mut local_buf) => {
                            let (n, peer) = local_res?;
                            if !peer.ip().is_loopback() {
                                return Ok::<(), std::io::Error>(());
                            }
                            client_peer = Some(peer);
                            udp_sess.send_to(&local_buf[..n], &hop_tgt).await
                        }
                        remote_res = udp_sess.recv_from() => {
                            let (pkt, _) = remote_res?;
                            if let Some(peer) = client_peer {
                                let _ = sock_pump.send_to(&pkt, peer).await;
                            }
                            Ok::<(), std::io::Error>(())
                        }
                    }
                })
                .await;
                match step {
                    Ok(Ok(())) => {}
                    _ => break,
                }
            }
            alive_pump.store(false, Ordering::Release);
        });

        {
            let mut g = cache.lock();
            if g.len() >= 128 {
                g.retain(|_, (_, a)| a.load(Ordering::Acquire));
                if g.len() >= 128 {
                    g.clear();
                }
            }
            g.insert(key, (bridge_sa, alive));
        }
        Ok(bridge_sa)
    }

    fn has_proxy_relay_cycle(
        start_node: &str,
        proxies: &[OutboundNodeSpec],
        groups: &HashMap<String, crate::config::PolicyGroupSpec>,
    ) -> bool {
        fn can_reach(
            cur: &str,
            goal: &str,
            proxies: &[OutboundNodeSpec],
            groups: &HashMap<String, crate::config::PolicyGroupSpec>,
            visited: &mut std::collections::HashSet<String>,
        ) -> bool {
            if cur.eq_ignore_ascii_case("DIRECT") || cur.eq_ignore_ascii_case("REJECT") {
                return false;
            }
            if cur == goal {
                return true;
            }
            if !visited.insert(cur.to_string()) {
                return false;
            }
            if let Some(n) = proxies.iter().find(|p| p.name == cur) {
                if let Some(under) = RuntimeEngine::node_configured_underlying_proxy(n) {
                    if can_reach(under, goal, proxies, groups, visited) {
                        return true;
                    }
                }
            }
            if let Some(g) = groups.get(cur) {
                for m in &g.members {
                    if can_reach(m, goal, proxies, groups, visited) {
                        return true;
                    }
                }
            }
            false
        }

        let Some(start_spec) = proxies.iter().find(|p| p.name == start_node) else {
            return false;
        };
        let Some(under) = Self::node_configured_underlying_proxy(start_spec) else {
            return false;
        };
        let mut visited = std::collections::HashSet::new();
        can_reach(under, start_node, proxies, groups, &mut visited)
    }

    fn is_unchained_cleartext_proxy_node(node: &OutboundNodeSpec) -> bool {
        matches!(
            node.kind,
            OutboundProtocolKind::HttpOut | OutboundProtocolKind::Socks5Out
        ) && !node.tls
            && Self::node_configured_underlying_proxy(node).is_none()
    }

    fn cleartext_recent_active_map() -> &'static parking_lot::Mutex<HashMap<String, Instant>> {
        static MAP: std::sync::OnceLock<parking_lot::Mutex<HashMap<String, Instant>>> =
            std::sync::OnceLock::new();
        MAP.get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
    }

    fn note_cleartext_post_tcp_activity(node_name: &str) {
        let mut g = Self::cleartext_recent_active_map().lock();
        if g.len() >= 256 {
            g.retain(|_, ts| ts.elapsed() < Duration::from_secs(240));
            if g.len() >= 256 {
                g.clear();
            }
        }
        g.insert(node_name.to_string(), Instant::now());
    }

    fn had_recent_cleartext_post_tcp_activity(node_name: &str) -> bool {
        Self::cleartext_recent_active_map()
            .lock()
            .get(node_name)
            .map(|ts| ts.elapsed() < Duration::from_secs(180))
            .unwrap_or(false)
    }

    /// Selects up to 2 healthy encrypted proxy nodes from the active profile to act as an unpoisoned
    /// DNS-over-TCP channel (`1.1.1.1:53`) when an unchained cleartext `!node.tls` proxy needs pre-resolution.
    fn pick_encrypted_dns_helper_nodes(&self, exclude_node_name: &str) -> Vec<OutboundNodeSpec> {
        let prof = self.profile.load();
        let v6_only = Self::collect_ipv6_only_node_names(&prof);
        let lats = self.node_latencies_ms.read();
        let mut cands: Vec<(u8, u32, OutboundNodeSpec)> = prof
            .proxies
            .iter()
            .filter(|p| {
                p.name != exclude_node_name
                    && !is_placeholder_demo_server(&p.server)
                    && (p.tls
                        || !matches!(
                            p.kind,
                            OutboundProtocolKind::HttpOut
                                | OutboundProtocolKind::Socks5Out
                                | OutboundProtocolKind::Direct
                                | OutboundProtocolKind::Reject
                        ))
                    && Self::node_configured_underlying_proxy(p) != Some(exclude_node_name)
            })
            .filter_map(|p| {
                let lat_opt = lats.get(&p.name).copied();
                if lat_opt == Some(LATENCY_TIMEOUT_MS) {
                    return None;
                }
                let is_v6 = v6_only.contains(&p.name);
                let rank_tier = match (lat_opt.is_some(), is_v6) {
                    (true, false) => 0,
                    (true, true) => 1,
                    (false, false) => 2,
                    (false, true) => 3,
                };
                Some((rank_tier, lat_opt.unwrap_or(999), p.clone()))
            })
            .collect();
        cands.sort_by_key(|(tier, lat, _)| (*tier, *lat));
        cands.into_iter().take(2).map(|(_, _, n)| n).collect()
    }

    async fn query_tcp_dns_via_node_spec(
        &self,
        helper_node: &OutboundNodeSpec,
        helper_ip: IpAddr,
        qname: &str,
        ipv4_only: bool,
    ) -> std::io::Result<IpAddr> {
        let q_wire = hajimi_dns::build_dns_query(0x484a, qname, 1)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let dns_tgt = ProxyTargetAddr::Ip(SocketAddr::from(([1, 1, 1, 1], 53)));
        let mut s = self
            .connector
            .connect_node_with_init(helper_node, helper_ip, &dns_tgt, &[])
            .await?;
        let mut framed = Vec::with_capacity(2 + q_wire.len());
        framed.extend_from_slice(&(q_wire.len() as u16).to_be_bytes());
        framed.extend_from_slice(&q_wire);
        s.write_all(&framed).await?;
        s.flush().await?;
        let mut lb = [0u8; 2];
        s.read_exact(&mut lb).await?;
        let rlen = u16::from_be_bytes(lb) as usize;
        if !(12..=4096).contains(&rlen) {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad dns len"));
        }
        let mut resp = vec![0u8; rlen];
        s.read_exact(&mut resp).await?;
        let _ = s.shutdown().await;
        let parsed = hajimi_dns::parse_dns_response(&resp)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        parsed
            .ips
            .into_iter()
            .find(|&ip| Self::is_usable_public_target_ip(ip, ipv4_only))
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no public A record"))
    }

    /// Resolves `domain` to an authentic overseas public IP without leaking plaintext domains across GFW:
    /// 1) Encrypted tunnels (`node.tls`, `SshV2`, etc.): direct DNS-over-TCP to `1.1.1.1:53` inside `node`.
    /// 2) Unencrypted cleartext tunnels (`!node.tls` `HttpOut`/`Socks5Out`): borrows a healthy encrypted
    ///    node in the active profile first for `1.1.1.1:53` DNS-over-TCP (100% immune to GFW `CONNECT 1.1.1.1:443`
    ///    RST blocking and DNS poisoning), falling back to encrypted DoH (`resolve_real_public_ips`) and
    ///    IP-certificate DoH (`9.9.9.9:443` / `1.1.1.1:443`) when no encrypted node exists in the profile.
    async fn resolve_domain_via_proxy_node(
        &self,
        node: &OutboundNodeSpec,
        server_ip: IpAddr,
        domain: &str,
        ipv4_only: bool,
    ) -> Option<IpAddr> {
        let clean = domain
            .trim()
            .trim_end_matches('.')
            .trim_matches(['[', ']'])
            .to_ascii_lowercase();
        if clean.is_empty() {
            return None;
        }
        if let Ok(lit) = clean.parse::<IpAddr>() {
            return Self::is_usable_public_target_ip(lit, ipv4_only).then_some(lit);
        }

        type ProxyDnsCacheMap = HashMap<(String, bool), (IpAddr, Instant)>;
        static PROXY_DNS_CACHE: std::sync::OnceLock<parking_lot::Mutex<ProxyDnsCacheMap>> =
            std::sync::OnceLock::new();
        let cache = PROXY_DNS_CACHE.get_or_init(|| parking_lot::Mutex::new(HashMap::new()));
        let cache_key = (clean.clone(), ipv4_only);
        {
            let g = cache.lock();
            if let Some(&(ip, ts)) = g.get(&cache_key) {
                if ts.elapsed() < Duration::from_secs(600) {
                    return Some(ip);
                }
            }
        }

        let store_and_return = |ip: IpAddr| -> Option<IpAddr> {
            let mut g = cache.lock();
            if g.len() >= 2048 {
                g.clear();
            }
            g.insert(cache_key.clone(), (ip, Instant::now()));
            Some(ip)
        };

        let tunnel_is_encrypted = node.tls
            || !matches!(
                node.kind,
                OutboundProtocolKind::HttpOut | OutboundProtocolKind::Socks5Out
            );

        // 1. Fast path for already-encrypted tunnels (`SOCKS5-TLS`, `SSH-Tunnel`, etc.): DNS-over-TCP to `1.1.1.1:53` inside `node`.
        if tunnel_is_encrypted {
            if let Ok(Ok(ip)) = tokio::time::timeout(
                Duration::from_millis(1800),
                self.query_tcp_dns_via_node_spec(node, server_ip, &clean, ipv4_only),
            )
            .await
            {
                return store_and_return(ip);
            }
        } else {
            // 2. Unchained cleartext proxy (`HTTP-Plain` / `SOCKS5-Auth`): borrow a healthy encrypted node
            //    from the active subscription/profile for zero-poisoning `1.1.1.1:53` DNS-over-TCP!
            let helpers = self.pick_encrypted_dns_helper_nodes(&node.name);
            for helper in helpers {
                let Ok(helper_ips) = self.dns.resolve_host(&helper.server).await else {
                    continue;
                };
                let Some(&helper_ip) = helper_ips.first() else {
                    continue;
                };
                if let Ok(Ok(ip)) = tokio::time::timeout(
                    Duration::from_millis(1600),
                    self.query_tcp_dns_via_node_spec(&helper, helper_ip, &clean, ipv4_only),
                )
                .await
                {
                    return store_and_return(ip);
                }
            }
        }

        // 3. Encrypted DoH / DoQ / DoT via `DnsResolverEngine` (`resolve_real_public_ips` skips Fake-IP & bogons).
        if let Ok(Ok(ips)) = tokio::time::timeout(
            Duration::from_millis(1600),
            crate::ruleset::resolve_real_public_ips(&self.dns, &clean),
        )
        .await
        {
            if let Some(ip) = ips
                .into_iter()
                .find(|&ip| Self::is_usable_public_target_ip(ip, ipv4_only))
            {
                return store_and_return(ip);
            }
        }

        // 4. WebPKI IP-certificate DoH (`9.9.9.9:443`, then `1.1.1.1:443`) through `node` with zero SNI domain on the wire.
        if let Ok(q_wire) = hajimi_dns::build_dns_query(0, &clean, 1) {
            for (doh_octets, doh_ip_str) in [([9u8, 9, 9, 9], "9.9.9.9"), ([1u8, 1, 1, 1], "1.1.1.1")] {
                let doh_tgt = ProxyTargetAddr::Ip(SocketAddr::from((doh_octets, 443)));
                let q_ref = &q_wire;
                let doh_fut = async move {
                    let raw_s = self.connector.connect_node_with_init(node, server_ip, &doh_tgt, &[]).await?;
                    let tls_conn = hajimi_protocol::carriers::build_tls_connector(false, vec![b"http/1.1".to_vec()]);
                    let sni_ip = hajimi_protocol::carriers::parse_tls_server_name(doh_ip_str)?;
                    let mut tls_s = tls_conn.connect(sni_ip, raw_s).await?;
                    let hdr = format!(
                        "POST /dns-query HTTP/1.1\r\nHost: {doh_ip_str}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        q_ref.len()
                    );
                    let mut req_buf = Vec::with_capacity(hdr.len() + q_ref.len());
                    req_buf.extend_from_slice(hdr.as_bytes());
                    req_buf.extend_from_slice(q_ref);
                    tls_s.write_all(&req_buf).await?;
                    tls_s.flush().await?;

                    let mut raw_resp = Vec::with_capacity(1024);
                    let mut tmp = [0u8; 1024];
                    loop {
                        let n = tls_s.read(&mut tmp).await?;
                        if n == 0 {
                            break;
                        }
                        raw_resp.extend_from_slice(&tmp[..n]);
                        if raw_resp.len() > 8192 {
                            break;
                        }
                    }
                    let sep = raw_resp
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "no DoH header end"))?;
                    let head_ascii = String::from_utf8_lossy(&raw_resp[..sep]).to_ascii_lowercase();
                    if !head_ascii.starts_with("http/1.1 200") && !head_ascii.starts_with("http/1.0 200") {
                        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "DoH status != 200"));
                    }
                    let body_slice = &raw_resp[sep + 4..];
                    let dns_bytes: Vec<u8> = if head_ascii.contains("transfer-encoding: chunked") {
                        let mut decoded = Vec::with_capacity(body_slice.len());
                        let mut idx = 0usize;
                        while let Some(crlf) = body_slice[idx..].windows(2).position(|w| w == b"\r\n") {
                            let len_str = std::str::from_utf8(&body_slice[idx..idx + crlf]).unwrap_or("").trim();
                            let hex_part = len_str.split(';').next().unwrap_or("").trim();
                            let Ok(clen) = usize::from_str_radix(hex_part, 16) else {
                                break;
                            };
                            idx += crlf + 2;
                            if clen == 0 || idx + clen > body_slice.len() {
                                break;
                            }
                            decoded.extend_from_slice(&body_slice[idx..idx + clen]);
                            idx = (idx + clen + 2).min(body_slice.len());
                        }
                        decoded
                    } else {
                        body_slice.to_vec()
                    };
                    let parsed = hajimi_dns::parse_dns_response(&dns_bytes)
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                    parsed
                        .ips
                        .into_iter()
                        .find(|&ip| Self::is_usable_public_target_ip(ip, ipv4_only))
                        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no public DoH IP"))
                };
                if let Ok(Ok(ip)) = tokio::time::timeout(Duration::from_millis(2000), doh_fut).await {
                    return store_and_return(ip);
                }
            }
        }
        None
    }

    pub async fn open_outbound_udp(
        &self,
        policy_or_node: &str,
        initial_target: &ProxyTargetAddr,
    ) -> std::io::Result<Arc<dyn AsyncUdpSession>> {
        self.open_outbound_udp_depth(policy_or_node, initial_target, 0).await
    }

    async fn open_outbound_udp_depth(
        &self,
        policy_or_node: &str,
        initial_target: &ProxyTargetAddr,
        depth: u8,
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
        if initial_target.port() == 443
            && hajimi_protocol::udp_relay::node_fast_degrades_udp_quic_443(&node)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "HTTP/3 QUIC (:443) fast-degraded to multiplexed HTTP/2 TCP",
            ));
        }

        if let Some(under_raw) = Self::node_configured_underlying_proxy(&node).map(str::to_string) {
            if depth >= 4 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "UDP 代理转发链条超过最大跳数限制 (4 跳) 或存在循环依赖",
                ));
            }
            let upstream_node = self.resolve_policy_chain(&under_raw);
            if upstream_node == "REJECT" {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "前置代理策略为 REJECT",
                ));
            }
            if upstream_node == node.name {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("节点 [{}] 的前置代理不能指向自身", node.name),
                ));
            }
            if upstream_node != "DIRECT" {
                // 1) TCP-only landing proxies (`HttpOut`, `SshV2`, cleartext `Socks5Out`) or `TrustTunnel`/`Snell`:
                //    bridge UDP `:53` DNS over chained TCP tunnel and fast-degrade non-53 QUIC cleanly.
                let use_chained_tcp_dns_bridge = Self::node_is_tcp_only_for_udp_relay(&node)
                    || matches!(
                        node.kind,
                        OutboundProtocolKind::TrustTunnelMasque | OutboundProtocolKind::SnellV5
                    );
                if use_chained_tcp_dns_bridge {
                    if initial_target.port() != 53 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::Unsupported,
                            "chained TCP-only proxy fast-degrades non-DNS UDP to TCP/HTTP2",
                        ));
                    }
                    let (dns_stream, _) =
                        Box::pin(self.open_outbound_depth(&node.name, initial_target, &[], depth)).await?;
                    return Ok(Arc::new(PreconnectedTcpDnsUdpSession::new(dns_stream)));
                }

                // 2) Datagram-carried UDP landing protocols (`HY2`, `HY1`, `TUIC`, `WireGuard`, `Mieru-UDP`, `SS`/`SSR` UDP):
                if Self::node_requires_udp_transport(&node)
                    || matches!(
                        node.kind,
                        OutboundProtocolKind::ShadowsocksAead
                            | OutboundProtocolKind::Shadowsocks2022
                            | OutboundProtocolKind::ShadowsocksR
                    )
                {
                    let bridge_sa = Box::pin(self.spawn_or_get_chained_udp_bridge(
                        &node,
                        &upstream_node,
                        depth,
                    ))
                    .await?;
                    let bridged_node = Self::make_loopback_bridged_node(&node, bridge_sa.port());
                    return tokio::time::timeout(
                        Duration::from_secs(6),
                        self.connector.open_udp_session(
                            &bridged_node,
                            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                            initial_target,
                        ),
                    )
                    .await
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "chained UDP session handshake timed out (6s)",
                        )
                    })?;
                }

                // 3) Stream-carried UDP landing protocols (`VLESS`, `VMess`, `Trojan`, `AnyTLS`, `QVeil`, `Mieru-TCP`, `Sudoku`):
                let hop_target = match node.server.trim().trim_matches(['[', ']']).parse::<IpAddr>() {
                    Ok(ip) => ProxyTargetAddr::Ip(SocketAddr::new(ip, node.port)),
                    Err(_) => ProxyTargetAddr::Domain(node.server.clone(), node.port),
                };
                let (pre_tcp, _) =
                    Box::pin(self.open_outbound_depth(&upstream_node, &hop_target, &[], depth + 1)).await?;
                return tokio::time::timeout(
                    Duration::from_secs(6),
                    self.connector
                        .open_udp_session_over_stream(pre_tcp, &node, initial_target),
                )
                .await
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "chained stream-UDP session handshake timed out (6s)",
                    )
                })?;
            }
        }

        let server_ips = self
            .dns
            .resolve_host(&node.server)
            .await
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        let first_ip = *server_ips
            .first()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no node server IP"))?;
        tokio::time::timeout(
            Duration::from_secs(5),
            self.connector.open_udp_session(&node, first_ip, initial_target),
        )
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("UDP session handshake to {}:{} timed out (5s)", first_ip, node.port),
            )
        })?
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
        for gname in prof.ordered_group_names() {
            if let Some(gspec) = prof.groups.get(&gname) {
                if gspec.group_type == "select" {
                    if let Some(sel) = sels.get(&gname) {
                        if sel != "DIRECT" && sel != "REJECT" && prof.proxies.iter().any(|n| &n.name == sel) {
                            return sel.clone();
                        }
                    }
                }
            }
        }
        let v6_nodes = Self::collect_ipv6_only_node_names(&prof);
        let cleartext_nodes = Self::collect_unchained_cleartext_node_names(&prof);
        if let Some(real_enc_v4) = prof.proxies.iter().find(|n| {
            !is_placeholder_demo_server(&n.server)
                && !v6_nodes.contains(&n.name)
                && !cleartext_nodes.contains(&n.name)
        }) {
            return real_enc_v4.name.clone();
        }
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

    pub fn matches_general_skip_proxy(&self, target: &ProxyTargetAddr) -> Option<&'static str> {
        let prof = self.profile.load();
        match target {
            ProxyTargetAddr::Domain(d, _) => {
                let host = d.trim().trim_end_matches('.').to_ascii_lowercase();
                if host.is_empty() {
                    return None;
                }
                if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
                    return self.matches_skip_proxy_ip(&prof, ip);
                }
                if prof.general.exclude_simple_hostnames && !host.contains('.') {
                    return Some("SIMPLE-HOSTNAME-DIRECT");
                }
                for pat in &prof.general.skip_proxy {
                    let p = pat.trim().trim_end_matches('.').to_ascii_lowercase();
                    if p.is_empty() || p.contains('/') {
                        continue;
                    }
                    if let Some(sfx) = p.strip_prefix("*.") {
                        if host == sfx || host.ends_with(&format!(".{sfx}")) {
                            return Some("SKIP-PROXY-DIRECT");
                        }
                    } else if let Some(sfx) = p.strip_prefix('.') {
                        if host == sfx || host.ends_with(&format!(".{sfx}")) {
                            return Some("SKIP-PROXY-DIRECT");
                        }
                    } else if host == p {
                        return Some("SKIP-PROXY-DIRECT");
                    }
                }
                None
            }
            ProxyTargetAddr::Ip(sa) => self.matches_skip_proxy_ip(&prof, sa.ip()),
        }
    }

    fn matches_skip_proxy_ip(&self, prof: &HajimiProfile, ip: IpAddr) -> Option<&'static str> {
        if hajimi_dns::resolver::is_fake_ip_v4(ip) {
            return None;
        }
        for pat in &prof.general.skip_proxy {
            let p = pat.trim();
            if let Some((net_s, plen_s)) = p.split_once('/') {
                if let (Ok(net), Ok(plen)) = (net_s.trim().parse::<IpAddr>(), plen_s.trim().parse::<u8>()) {
                    if hajimi_routing::engine::cidr_contains(net, plen, ip) {
                        return Some("SKIP-PROXY-DIRECT");
                    }
                }
            } else if let Ok(exact_ip) = p.parse::<IpAddr>() {
                if exact_ip == ip {
                    return Some("SKIP-PROXY-DIRECT");
                }
            }
        }
        None
    }

    pub async fn resolve_domain_ip_for_routing(&self, host: &str) -> Option<IpAddr> {
        let clean = host.trim().trim_end_matches('.').trim_matches(['[', ']']).to_ascii_lowercase();
        if clean.is_empty() || clean == "localhost" {
            return None;
        }
        if let Ok(ip) = clean.parse::<IpAddr>() {
            if !hajimi_dns::resolver::is_fake_ip_v4(ip) && !ip.is_unspecified() {
                return Some(ip);
            }
            return None;
        }

        {
            let cache = self.route_ip_cache.lock();
            if let Some(&(cached_ip, ts)) = cache.get(&clean) {
                let ttl = if cached_ip.is_some() {
                    Duration::from_secs(600)
                } else {
                    Duration::from_secs(60)
                };
                if ts.elapsed() < ttl {
                    return cached_ip;
                }
            }
        }

        // SEC-C02: Resolve exclusively through `DnsResolverEngine` (encrypted DoH/DoQ/DoT + CoW cache + bogon filter),
        // NEVER leaking unencrypted UDP port-53 queries to unconfigured resolvers during GEOIP/IP-CIDR rule evaluation!
        let mut resolved: Option<IpAddr> = None;
        if let Ok(Ok(ips)) = tokio::time::timeout(
            Duration::from_millis(2500),
            self.dns.resolve_for_routing_geoip(&clean),
        )
        .await
        {
            resolved = ips
                .into_iter()
                .find(|&ip| !hajimi_dns::resolver::is_fake_ip_v4(ip) && !ip.is_unspecified() && !ip.is_loopback());
        }
        if resolved.is_none() {
            if let Ok(Ok(ips)) = tokio::time::timeout(
                Duration::from_millis(1500),
                crate::ruleset::resolve_real_public_ips(&self.dns, &clean),
            )
            .await
            {
                resolved = ips
                    .into_iter()
                    .find(|&ip| !hajimi_dns::resolver::is_fake_ip_v4(ip) && !ip.is_unspecified() && !ip.is_loopback());
            }
        }

        {
            let mut cache = self.route_ip_cache.lock();
            if cache.len() >= 4096 {
                cache.retain(|_, (ip_opt, ts)| {
                    let ttl = if ip_opt.is_some() {
                        Duration::from_secs(600)
                    } else {
                        Duration::from_secs(60)
                    };
                    ts.elapsed() < ttl
                });
                if cache.len() >= 4096 {
                    cache.clear();
                }
            }
            cache.insert(clean, (resolved, Instant::now()));
        }
        resolved
    }

    pub async fn evaluate_rule_mode_outbound(
        &self,
        target: &ProxyTargetAddr,
        orig_ip_hint: Option<IpAddr>,
        is_udp: bool,
        proc_name: Option<&str>,
    ) -> (String, String) {
        if is_lan_or_private_target(target) {
            return ("DIRECT".to_string(), "LAN-DIRECT".to_string());
        }
        if let Some(skip_tag) = self.matches_general_skip_proxy(target) {
            return ("DIRECT".to_string(), skip_tag.to_string());
        }
        if is_known_dns_leak_endpoint(target) {
            return (self.resolve_global_outbound(), "DNS-ANTI-LEAK".to_string());
        }

        let (host_opt, mut ip_opt) = match target {
            ProxyTargetAddr::Domain(d, _) => {
                let parsed_lit = d
                    .trim()
                    .trim_matches(['[', ']'])
                    .parse::<IpAddr>()
                    .ok()
                    .filter(|&ip| !hajimi_dns::resolver::is_fake_ip_v4(ip));
                (Some(d.as_str()), orig_ip_hint.or(parsed_lit))
            }
            ProxyTargetAddr::Ip(sa) => {
                let ip = sa.ip();
                let non_fake = if hajimi_dns::resolver::is_fake_ip_v4(ip) {
                    None
                } else {
                    Some(ip)
                };
                (None, orig_ip_hint.or(non_fake))
            }
        };

        let port = Some(target.port());
        let router_snap = self.router.load_full();
        if ip_opt.is_none() {
            if let Some(h) = host_opt {
                if router_snap.requires_ip_lookup(Some(h), None, port, is_udp, proc_name) {
                    ip_opt = self.resolve_domain_ip_for_routing(h).await;
                }
            }
        }

        let dec = router_snap.evaluate_full(host_opt, ip_opt, port, is_udp, proc_name);
        (self.resolve_policy_chain(&dec.policy), dec.matched_rule)
    }

    async fn route_udp_target(&self, client_addr: SocketAddr, target: &mut ProxyTargetAddr, is_tun: bool) -> String {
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
        if is_lan_or_private_target(target)
            || self
                .is_proxy_server_or_tun_dns_bypass(target, if is_tun { "tun-udp" } else { "socks5-udp" })
                .is_some()
        {
            return "DIRECT".to_string();
        }
        let proc_name = owner.map(|(_, n)| n);
        let mode = self.outbound_mode.read().clone();
        match mode.as_str() {
            "direct" => "DIRECT".to_string(),
            "global" => self.resolve_global_outbound(),
            _ => {
                let (node_name, _) = self
                    .evaluate_rule_mode_outbound(target, None, true, proc_name.as_deref())
                    .await;
                node_name
            }
        }
    }

    fn node_uses_target_bound_udp(&self, node_name: &str) -> bool {
        self.profile
            .load()
            .proxies
            .iter()
            .find(|n| n.name == node_name)
            .map(|n| match n.kind {
                OutboundProtocolKind::VmessAead => true,
                OutboundProtocolKind::VlessRealityVision => !n
                    .opt("flow")
                    .map(|f| f.to_ascii_lowercase().starts_with("xtls-rprx-vision"))
                    .unwrap_or(false),
                _ => false,
            })
            .unwrap_or(false)
    }

    async fn resolve_domain_udp_if_trojan(&self, node_name: &str, target: &mut ProxyTargetAddr) {
        let ProxyTargetAddr::Domain(ref host, port) = *target else {
            return;
        };
        let is_trojan = self
            .profile
            .load()
            .proxies
            .iter()
            .any(|n| n.name == node_name && n.kind == OutboundProtocolKind::Trojan);
        if !is_trojan {
            return;
        }
        if let Ok(ip) = host.trim().trim_matches(['[', ']']).parse::<IpAddr>() {
            *target = ProxyTargetAddr::Ip(SocketAddr::new(ip, port));
            return;
        }
        let domain = host.trim().trim_end_matches('.').to_ascii_lowercase();
        static TROJAN_ENG_DNS_CACHE: std::sync::OnceLock<
            parking_lot::Mutex<HashMap<String, (IpAddr, Instant)>>,
        > = std::sync::OnceLock::new();
        let cache = TROJAN_ENG_DNS_CACHE.get_or_init(|| parking_lot::Mutex::new(HashMap::new()));
        if let Some(&(ip, ts)) = cache.lock().get(&domain) {
            if ts.elapsed() < Duration::from_secs(300) {
                *target = ProxyTargetAddr::Ip(SocketAddr::new(ip, port));
                return;
            }
        }
        // 1. Try zero-leak DNS-over-TCP (`1.1.1.1:53`) through the Trojan node itself
        if let Ok(q_wire) = hajimi_dns::build_dns_query(0x5453, &domain, 1) {
            let dns_target = ProxyTargetAddr::Ip(SocketAddr::from(([1, 1, 1, 1], 53)));
            let fut = async {
                let mut s = self.open_outbound(node_name, &dns_target).await?;
                let mut framed = Vec::with_capacity(2 + q_wire.len());
                framed.extend_from_slice(&(q_wire.len() as u16).to_be_bytes());
                framed.extend_from_slice(&q_wire);
                s.write_all(&framed).await?;
                s.flush().await?;
                let mut lb = [0u8; 2];
                s.read_exact(&mut lb).await?;
                let rlen = u16::from_be_bytes(lb) as usize;
                if !(12..=4096).contains(&rlen) {
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad len"));
                }
                let mut resp = vec![0u8; rlen];
                s.read_exact(&mut resp).await?;
                hajimi_dns::parse_dns_response(&resp)
                    .ok()
                    .and_then(|m| m.ips.into_iter().next())
                    .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no ip"))
            };
            if let Ok(Ok(ip)) = tokio::time::timeout(Duration::from_millis(550), fut).await {
                cache.lock().insert(domain, (ip, Instant::now()));
                *target = ProxyTargetAddr::Ip(SocketAddr::new(ip, port));
                return;
            }
        }
        // 2. Fallback to configured encrypted DoH / local DNS engine
        if let Ok(ips) = self.dns.resolve_host(&domain).await {
            if let Some(&ip) = ips.first() {
                cache.lock().insert(domain, (ip, Instant::now()));
                *target = ProxyTargetAddr::Ip(SocketAddr::new(ip, port));
            }
        }
    }

    async fn resolve_direct_udp_target(&self, target: &mut ProxyTargetAddr) -> bool {
        match self.resolve_direct_target_ips(target).await {
            Ok(ips) => {
                if let Some(&ip) = ips.first() {
                    *target = ProxyTargetAddr::Ip(SocketAddr::new(ip, target.port()));
                    true
                } else {
                    false
                }
            }
            Err(_) => false,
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
        let node_name = self.route_udp_target(peer_tcp, &mut dst_target, false).await;
        if node_name == "REJECT" || node_name == "DROP-SELF-LOOP" {
            return;
        }
        let orig_dst_for_log = if self.is_core_log_enabled() {
            Some(format!("{}:{}", dst_target.host_string(), dst_target.port()))
        } else {
            None
        };
        if node_name == "DIRECT" {
            if !self.resolve_direct_udp_target(&mut dst_target).await {
                return;
            }
        } else {
            self.resolve_domain_udp_if_trojan(&node_name, &mut dst_target).await;
        }
        let target_bound_udp = self.node_uses_target_bound_udp(&node_name);
        let key = if target_bound_udp {
            (
                client_udp_sa,
                format!("socks5:{}:{}:{node_name}", dst_target.host_string(), dst_target.port()),
            )
        } else {
            (client_udp_sa, format!("socks5:{node_name}"))
        };
        if dst_target.port() == 443
            && self
                .profile
                .load()
                .proxies
                .iter()
                .find(|n| n.name == node_name)
                .map(hajimi_protocol::udp_relay::node_fast_degrades_udp_quic_443)
                .unwrap_or(false)
        {
            return;
        }
        let now_ms = self.udp_now_ms();

        // Lock-free concurrent UDP session dial: NEVER hold `udp_nat_table` across `.await`!
        let existing_opt = {
            let map = self.udp_nat_table.lock();
            map.get(&key).map(|slot| {
                slot.last_used_ms.store(now_ms, Ordering::Relaxed);
                slot.session.clone()
            })
        };
        let session = if let Some(s) = existing_opt {
            s
        } else {
            let dial_slot = {
                let mut inf = self.udp_inflight.lock();
                if let Some(rx) = inf.get(&key) {
                    Err(rx.clone())
                } else {
                    let (tx, rx) = watch::channel(false);
                    inf.insert(key.clone(), rx);
                    Ok(UdpDialInflightGuard {
                        eng: self.clone(),
                        key: key.clone(),
                        tx,
                    })
                }
            };
            match dial_slot {
                Err(mut waiter_rx) => {
                    if !*waiter_rx.borrow_and_update() {
                        let _ = tokio::time::timeout(Duration::from_millis(2500), waiter_rx.changed()).await;
                    }
                    let waited_opt = {
                        let map = self.udp_nat_table.lock();
                        map.get(&key).map(|slot| {
                            slot.last_used_ms.store(self.udp_now_ms(), Ordering::Relaxed);
                            slot.session.clone()
                        })
                    };
                    let Some(s) = waited_opt else {
                        return;
                    };
                    s
                }
                Ok(inflight_guard) => {
                    let dial_res = self.open_outbound_udp(&node_name, &dst_target).await;
                    let new_sess = match dial_res {
                        Ok(s) => {
                            if dst_target.port() == 53 || dst_target.port() != 443 {
                                crate::klog!(self, "INFO", "[socks5-udp] {} -> {node_name}", orig_dst_for_log.as_deref().unwrap_or(""));
                            }
                            s
                        }
                        Err(e) => {
                            drop(inflight_guard);
                            if e.kind() != std::io::ErrorKind::Unsupported {
                                let tgt_lbl = orig_dst_for_log.as_deref().unwrap_or("udp");
                                self.log_outbound_dial_error_dedup("UDP", &node_name, tgt_lbl, &e);
                            }
                            return;
                        }
                    };
                    let last_used = Arc::new(AtomicU64::new(self.udp_now_ms()));
                    {
                        let mut map = self.udp_nat_table.lock();
                        if map.len() >= MAX_UDP_NAT_ENTRIES {
                            Self::evict_one_lru_udp_nat_locked(&mut map);
                        }
                        let rx_sess = new_sess.clone();
                        let rx_last_used = last_used.clone();
                        let eng = self.clone();
                        let rsock = relay_sock.clone();
                        let key_rm = key.clone();
                        let rx_jh = tokio::spawn(async move {
                            while let Ok(Ok((resp_data, remote_addr))) =
                                tokio::time::timeout(Duration::from_secs(45), rx_sess.recv_from()).await
                            {
                                rx_last_used.store(eng.udp_now_ms(), Ordering::Relaxed);
                                eng.total_down.fetch_add(resp_data.len() as u64, Ordering::Relaxed);
                                let mut socks_pkt = Vec::with_capacity(32 + resp_data.len());
                                socks_pkt.extend_from_slice(&[0x00, 0x00, 0x00]);
                                remote_addr.encode_socks_addr(&mut socks_pkt);
                                socks_pkt.extend_from_slice(&resp_data);
                                if rsock.send_to(&socks_pkt, client_udp_sa).await.is_err() {
                                    break;
                                }
                            }
                            // C14: only remove if `udp_nat_table` still points to THIS exact session!
                            let mut map = eng.udp_nat_table.lock();
                            if map
                                .get(&key_rm)
                                .map(|existing_entry| Arc::ptr_eq(&existing_entry.session, &rx_sess))
                                .unwrap_or(false)
                            {
                                map.remove(&key_rm);
                            }
                        });
                        map.insert(
                            key.clone(),
                            UdpNatSlot {
                                session: new_sess.clone(),
                                rx_abort: rx_jh.abort_handle(),
                                last_used_ms: last_used,
                            },
                        );
                    }
                    // Insert into `udp_nat_table` BEFORE waking waiters via `inflight_guard` drop (C14).
                    drop(inflight_guard);
                    new_sess
                }
            }
        };

        match session.send_to(&payload, &dst_target).await {
            Ok(()) => {
                self.total_up.fetch_add(payload.len() as u64, Ordering::Relaxed);
            }
            Err(e) => {
                if e.kind() != std::io::ErrorKind::Unsupported {
                    crate::klog!(self, "WARN", "Outbound '{node_name}' UDP send to {} failed: {e}", orig_dst_for_log.as_deref().unwrap_or(""));
                }
            }
        }
    }

    pub(crate) async fn relay_tun_udp_packet(
        self: &Arc<Self>,
        client_addr: SocketAddr,
        orig_dst_sa: SocketAddr,
        payload: Vec<u8>,
        reply_tx: tokio::sync::mpsc::UnboundedSender<crate::tun_pump::TunBackplaneCmd>,
    ) {
        let cur_epoch = self.route_epoch.load(Ordering::Acquire);
        let route_key = (client_addr, orig_dst_sa);
        let cached_route = {
            let rmap = self.tun_udp_route_cache.lock();
            rmap.get(&route_key)
                .filter(|e| e.epoch == cur_epoch && e.created_at.elapsed() < Duration::from_secs(60))
                .map(|e| (e.node_name.clone(), e.resolved_target.clone()))
        };

        let (node_name, target) = if let Some((cached_node, cached_tgt)) = cached_route {
            if cached_node == "REJECT" || cached_node == "DROP-SELF-LOOP" {
                return;
            }
            (cached_node, cached_tgt)
        } else {
            let mut tgt = ProxyTargetAddr::Ip(orig_dst_sa);
            let routed_node = self.route_udp_target(client_addr, &mut tgt, true).await;
            let fast_degrade_quic_443 = orig_dst_sa.port() == 443
                && self
                    .profile
                    .load()
                    .proxies
                    .iter()
                    .find(|n| n.name == routed_node)
                    .map(hajimi_protocol::udp_relay::node_fast_degrades_udp_quic_443)
                    .unwrap_or(false);
            if routed_node == "REJECT" || routed_node == "DROP-SELF-LOOP" || fast_degrade_quic_443 {
                let cache_sentinel = if fast_degrade_quic_443 {
                    "DROP-SELF-LOOP".to_string()
                } else {
                    routed_node
                };
                let mut rmap = self.tun_udp_route_cache.lock();
                if rmap.len() >= MAX_TUN_UDP_ROUTE_CACHE_ENTRIES {
                    rmap.clear();
                }
                rmap.insert(
                    route_key,
                    TunUdpRouteCacheEntry {
                        epoch: cur_epoch,
                        node_name: cache_sentinel,
                        resolved_target: tgt,
                        created_at: Instant::now(),
                    },
                );
                return;
            }
            if routed_node == "DIRECT" {
                if !self.resolve_direct_udp_target(&mut tgt).await {
                    return;
                }
            } else {
                self.resolve_domain_udp_if_trojan(&routed_node, &mut tgt).await;
            }
            {
                let mut rmap = self.tun_udp_route_cache.lock();
                if rmap.len() >= MAX_TUN_UDP_ROUTE_CACHE_ENTRIES {
                    rmap.clear();
                }
                rmap.insert(
                    route_key,
                    TunUdpRouteCacheEntry {
                        epoch: cur_epoch,
                        node_name: routed_node.clone(),
                        resolved_target: tgt.clone(),
                        created_at: Instant::now(),
                    },
                );
            }
            (routed_node, tgt)
        };

        let dst_is_fake_ip = hajimi_dns::resolver::is_fake_ip_v4(orig_dst_sa.ip());
        let key = if dst_is_fake_ip || self.node_uses_target_bound_udp(&node_name) {
            (client_addr, format!("tun:{orig_dst_sa}:{node_name}"))
        } else {
            (client_addr, format!("tun:{node_name}"))
        };
        let now_ms = self.udp_now_ms();

        // Lock-free concurrent QUIC / UDP session dial: NEVER hold `udp_nat_table` across `.await`!
        let existing_opt = {
            let map = self.udp_nat_table.lock();
            map.get(&key).map(|slot| {
                slot.last_used_ms.store(now_ms, Ordering::Relaxed);
                slot.session.clone()
            })
        };
        let session = if let Some(s) = existing_opt {
            s
        } else {
            let dial_slot = {
                let mut inf = self.udp_inflight.lock();
                if let Some(rx) = inf.get(&key) {
                    Err(rx.clone())
                } else {
                    let (tx, rx) = watch::channel(false);
                    inf.insert(key.clone(), rx);
                    Ok(UdpDialInflightGuard {
                        eng: self.clone(),
                        key: key.clone(),
                        tx,
                    })
                }
            };
            match dial_slot {
                Err(mut waiter_rx) => {
                    if !*waiter_rx.borrow_and_update() {
                        let _ = tokio::time::timeout(Duration::from_millis(2500), waiter_rx.changed()).await;
                    }
                    let waited_opt = {
                        let map = self.udp_nat_table.lock();
                        map.get(&key).map(|slot| {
                            slot.last_used_ms.store(self.udp_now_ms(), Ordering::Relaxed);
                            slot.session.clone()
                        })
                    };
                    let Some(s) = waited_opt else {
                        return;
                    };
                    s
                }
                Ok(inflight_guard) => {
                    let epoch_before = self.route_epoch.load(Ordering::Acquire);
                    let dial_res = self.open_outbound_udp(&node_name, &target).await;
                    let new_sess = match dial_res {
                        Ok(s) => {
                            if self.route_epoch.load(Ordering::Acquire) != epoch_before {
                                drop(inflight_guard);
                                return;
                            }
                            let is_tcp_only_node = self
                                .profile
                                .load()
                                .proxies
                                .iter()
                                .find(|n| n.name == node_name)
                                .map(|n| {
                                    matches!(n.kind, OutboundProtocolKind::HttpOut | OutboundProtocolKind::SshV2)
                                        || (n.kind == OutboundProtocolKind::Socks5Out && !n.flag("udp-relay", !n.tls))
                                        || (n.kind == OutboundProtocolKind::TrustTunnelMasque
                                            && n.server
                                                .trim()
                                                .trim_matches(['[', ']'])
                                                .parse::<IpAddr>()
                                                .ok()
                                                .map(|ip| {
                                                    hajimi_protocol::trusttunnel::is_trusttunnel_udp2_unsupported(
                                                        SocketAddr::new(ip, n.port),
                                                        n.skip_cert_verify,
                                                    )
                                                })
                                                .unwrap_or(false))
                                })
                                .unwrap_or(false);
                            if !is_tcp_only_node || target.port() == 53 {
                                crate::klog!(self, "INFO", "[tun-udp] {}:{} -> {node_name}", target.host_string(), target.port());
                            }
                            s
                        }
                        Err(e) => {
                            drop(inflight_guard);
                            if e.kind() == std::io::ErrorKind::Unsupported
                                && self.route_epoch.load(Ordering::Acquire) == epoch_before
                            {
                                let mut rmap = self.tun_udp_route_cache.lock();
                                if rmap.len() >= MAX_TUN_UDP_ROUTE_CACHE_ENTRIES {
                                    rmap.clear();
                                }
                                rmap.insert(
                                    route_key,
                                    TunUdpRouteCacheEntry {
                                        epoch: epoch_before,
                                        node_name: "DROP-SELF-LOOP".to_string(),
                                        resolved_target: target,
                                        created_at: Instant::now(),
                                    },
                                );
                            } else if self.is_core_log_enabled()
                                && self.route_epoch.load(Ordering::Acquire) == epoch_before
                                && e.kind() != std::io::ErrorKind::Unsupported
                            {
                                let tgt_lbl = format!("{}:{}", target.host_string(), target.port());
                                self.log_outbound_dial_error_dedup("TUN UDP", &node_name, &tgt_lbl, &e);
                            }
                            return;
                        }
                    };
                    let last_used = Arc::new(AtomicU64::new(self.udp_now_ms()));
                    {
                        let mut map = self.udp_nat_table.lock();
                        if map.len() >= MAX_UDP_NAT_ENTRIES {
                            Self::evict_one_lru_udp_nat_locked(&mut map);
                        }
                        let rx_sess = new_sess.clone();
                        let rx_last_used = last_used.clone();
                        let eng = self.clone();
                        let rtx = reply_tx.clone();
                        let key_rm = key.clone();
                        let rx_jh = tokio::spawn(async move {
                            while let Ok(Ok((resp_data, remote_addr))) =
                                tokio::time::timeout(Duration::from_secs(45), rx_sess.recv_from()).await
                            {
                                rx_last_used.store(eng.udp_now_ms(), Ordering::Relaxed);
                                eng.total_down.fetch_add(resp_data.len() as u64, Ordering::Relaxed);
                                // Crucial for QUIC / HTTP/3 over Fake-IP: client socket is connected to `198.18.x.y:443`,
                                // so downlink UDP datagrams MUST carry `orig_dst_sa` as source IP:port!
                                let remote_sa = if dst_is_fake_ip {
                                    orig_dst_sa
                                } else {
                                    match remote_addr {
                                        ProxyTargetAddr::Ip(sa) => sa,
                                        ProxyTargetAddr::Domain(_, _) => orig_dst_sa,
                                    }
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
                            // C14: only remove if `udp_nat_table` still points to THIS exact session!
                            let mut map = eng.udp_nat_table.lock();
                            if map
                                .get(&key_rm)
                                .map(|existing_entry| Arc::ptr_eq(&existing_entry.session, &rx_sess))
                                .unwrap_or(false)
                            {
                                map.remove(&key_rm);
                            }
                        });
                        map.insert(
                            key.clone(),
                            UdpNatSlot {
                                session: new_sess.clone(),
                                rx_abort: rx_jh.abort_handle(),
                                last_used_ms: last_used,
                            },
                        );
                    }
                    // Insert into `udp_nat_table` BEFORE waking waiters via `inflight_guard` drop (C14).
                    drop(inflight_guard);
                    new_sess
                }
            }
        };

        match session.send_to(&payload, &target).await {
            Ok(()) => {
                self.total_up.fetch_add(payload.len() as u64, Ordering::Relaxed);
            }
            Err(e) => {
                if e.kind() != std::io::ErrorKind::Unsupported {
                    crate::klog!(self, "WARN", "Outbound '{node_name}' TUN UDP send to {}:{} failed: {e}", target.host_string(), target.port());
                }
            }
        }
    }

    fn preload_disk_cached_rulesets(&self, prof: &HajimiProfile) {
        // C16: read and compile disk-cached rulesets BEFORE acquiring `self.compiled_rulesets.write()`.
        let mut to_load: Vec<(String, String)> = Vec::new();
        {
            let existing = self.compiled_rulesets.read();
            for (name, url) in &prof.rule_providers {
                if !existing.contains_key(name) && !to_load.iter().any(|(k, _)| k == name) {
                    to_load.push((name.clone(), url.clone()));
                }
            }
            for r in &prof.rules {
                if let RuleKind::RuleSet(ref key) = r.kind {
                    if (key.starts_with("http://") || key.starts_with("https://"))
                        && !existing.contains_key(key)
                        && !to_load.iter().any(|(k, _)| k == key)
                    {
                        to_load.push((key.clone(), key.clone()));
                    }
                }
            }
        }
        if to_load.is_empty() {
            return;
        }
        let mut loaded: Vec<(String, Arc<RuleSetCompiled>)> = Vec::new();
        for (insert_key, cache_url) in to_load {
            if let Some(rs) = crate::ruleset::load_cached_ruleset_compiled(&cache_url) {
                loaded.push((insert_key, Arc::new(rs)));
            }
        }
        if !loaded.is_empty() {
            let mut map = self.compiled_rulesets.write();
            for (k, rs) in loaded {
                map.entry(k).or_insert(rs);
            }
        }
    }

    pub fn try_load_mmdb_from_dir(&self, data_dir: &std::path::Path) -> bool {
        for fname in ["Country.mmdb", "GeoLite2-Country.mmdb", "geoip.mmdb"] {
            let p = data_dir.join(fname);
            if p.is_file() {
                if let Some(db) = hajimi_routing::geoip::MmdbDatabase::load_file(&p) {
                    *self.custom_mmdb.write() = Some(Arc::new(db));
                    let cur_prof = self.profile.load_full();
                    let recompiled = CompiledRouter::compile_full(
                        &cur_prof.rules,
                        self.compiled_rulesets.read().clone(),
                        self.custom_mmdb.read().clone(),
                    );
                    self.router.store(Arc::new(recompiled));
                    return true;
                }
            }
        }
        false
    }

    /// Downloads the latest `Country.mmdb` (with automatic Direct -> Proxy-Tunnel fallback),
    /// validates its MaxMind v2 binary structure and `CN` lookup, persists to `save_dir/Country.mmdb`,
    /// and hot-reloads `CompiledRouter` in-place with zero downtime.
    pub async fn update_geoip_mmdb_online(
        self: &Arc<Self>,
        save_dir: &std::path::Path,
    ) -> Result<(usize, Option<String>), String> {
        self.update_geoip_mmdb_from_urls(save_dir, crate::ruleset::GEOIP_MMDB_URLS, false)
            .await
    }

    fn validate_proxy_tunnel_fetch_target(
        parsed: &crate::ruleset::ParsedHttpUrl,
        allow_initial_loopback: bool,
    ) -> std::io::Result<ProxyTargetAddr> {
        let clean = parsed
            .host
            .trim()
            .trim_end_matches('.')
            .trim_matches(['[', ']'])
            .to_ascii_lowercase();
        if clean.is_empty()
            || clean.ends_with(".localhost")
            || clean.ends_with(".local")
            || clean.ends_with(".lan")
            || clean.ends_with(".home.arpa")
            || clean.ends_with(".internal")
            || (!allow_initial_loopback && (parsed.is_loopback() || clean == "localhost"))
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("SSRF guard refused tunneling local/internal host '{}' via remote proxy", parsed.host),
            ));
        }
        if let Ok(ip) = clean.parse::<IpAddr>() {
            if crate::ruleset::is_ssrf_forbidden_ip(ip, allow_initial_loopback) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("SSRF guard refused tunneling private/loopback IP {ip} via remote proxy"),
                ));
            }
            return Ok(ProxyTargetAddr::Ip(SocketAddr::new(ip, parsed.port)));
        }
        Ok(ProxyTargetAddr::Domain(parsed.host.clone(), parsed.port))
    }

    pub async fn update_geoip_mmdb_from_urls(
        self: &Arc<Self>,
        save_dir: &std::path::Path,
        urls: &[&str],
        allow_plain_loopback: bool,
    ) -> Result<(usize, Option<String>), String> {
        let validate_and_apply = |raw_bytes: Vec<u8>, via_proxy: Option<String>| -> Result<(usize, Option<String>), String> {
            if raw_bytes.len() < 2048 {
                return Err("下载的 GeoIP 数据体积异常（小于 2 KB）".to_string());
            }
            let db = hajimi_routing::geoip::MmdbDatabase::from_bytes(raw_bytes.clone())
                .ok_or_else(|| "Country.mmdb 二进制校验未通过（非有效 MaxMind DB 格式）".to_string())?;
            if db.lookup_iso_code(IpAddr::from([223, 5, 5, 5])).as_deref() != Some("CN") {
                return Err("Country.mmdb 内容校验异常（223.5.5.5 未识别为 CN）".to_string());
            }

            let _ = std::fs::create_dir_all(save_dir);
            let tmp_path = save_dir.join("Country.mmdb.tmp");
            let dst_path = save_dir.join("Country.mmdb");
            std::fs::write(&tmp_path, &raw_bytes)
                .map_err(|e| format!("写入临时文件失败: {e}"))?;
            let _ = std::fs::rename(&tmp_path, &dst_path)
                .or_else(|_| std::fs::write(&dst_path, &raw_bytes));

            let byte_len = raw_bytes.len();
            *self.custom_mmdb.write() = Some(Arc::new(db));
            let cur_prof = self.profile.load_full();
            let recompiled = CompiledRouter::compile_full(
                &cur_prof.rules,
                self.compiled_rulesets.read().clone(),
                self.custom_mmdb.read().clone(),
            );
            self.router.store(Arc::new(recompiled));
            self.route_ip_cache.lock().clear();
            self.route_epoch.fetch_add(1, Ordering::AcqRel);
            self.clear_udp_nat_table();
            let route_label = via_proxy.as_deref().unwrap_or("DIRECT");
            crate::klog!(self, "INFO", "GeoIP Country.mmdb updated & hot-reloaded ({byte_len} bytes via {route_label})");
            Ok((byte_len, via_proxy))
        };

        let mut last_err = String::from("未找到可用的 GeoIP 更新源");

        // 1. Try fast Direct download (works immediately via jsDelivr Cloudflare CDN or overseas links)
        for &url in urls {
            let dns = self.dns.clone();
            let fwmark = self.connector.fwmark;
            let res = crate::ruleset::fetch_url_with_redirects_timeout(
                url,
                crate::ruleset::SUBSCRIPTION_USER_AGENTS[0],
                crate::ruleset::MAX_HTTP_REDIRECTS,
                allow_plain_loopback,
                false,
                Duration::from_secs(24),
                move |parsed| {
                    let dns_c = dns.clone();
                    async move {
                        let allow_lb = parsed.is_loopback();
                        let ips = crate::ruleset::resolve_safe_remote_fetch_ips(&dns_c, &parsed, allow_lb).await?;
                        let mut d_err = std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no IP");
                        for &ip in ips.iter().take(2) {
                            match tokio::time::timeout(
                                Duration::from_millis(3000),
                                hajimi_protocol::carriers::dial_protected_tcp(
                                    SocketAddr::new(ip, parsed.port),
                                    fwmark,
                                ),
                            )
                            .await
                            {
                                Ok(Ok(tcp)) => return Ok(Box::new(tcp) as BoxedByteStream),
                                Ok(Err(e)) => d_err = e,
                                Err(_) => d_err = std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timeout"),
                            }
                        }
                        Err(d_err)
                    }
                },
            )
            .await;

            match res {
                Ok(resp) if (200..300).contains(&resp.status) => {
                    match validate_and_apply(resp.body, None) {
                        Ok(ok) => return Ok(ok),
                        Err(e) => last_err = e,
                    }
                }
                Ok(resp) => last_err = format!("直连返回 HTTP {}", resp.status),
                Err(e) => last_err = format!("直连超时或受阻 ({e})"),
            }
        }

        // 2. Automatic Proxy-Tunnel Fallback across available outbound nodes
        let candidate_proxies = self.collect_subscription_fallback_proxies();
        for proxy_name in candidate_proxies {
            for &url in urls {
                let init_lb = crate::ruleset::ParsedHttpUrl::parse(url)
                    .map(|p| p.is_loopback())
                    .unwrap_or(false);
                let p_name = proxy_name.clone();
                let res = crate::ruleset::fetch_url_with_redirects_timeout(
                    url,
                    crate::ruleset::SUBSCRIPTION_USER_AGENTS[0],
                    crate::ruleset::MAX_HTTP_REDIRECTS,
                    allow_plain_loopback,
                    false,
                    Duration::from_secs(35),
                    |parsed| {
                        let p_c = p_name.clone();
                        async move {
                            let tgt = Self::validate_proxy_tunnel_fetch_target(&parsed, init_lb)?;
                            self.open_outbound(&p_c, &tgt).await
                        }
                    },
                )
                .await;

                match res {
                    Ok(resp) if (200..300).contains(&resp.status) => {
                        match validate_and_apply(resp.body, Some(proxy_name.clone())) {
                            Ok(ok) => return Ok(ok),
                            Err(e) => last_err = e,
                        }
                    }
                    Ok(resp) => last_err = format!("经 [{proxy_name}] 返回 HTTP {}", resp.status),
                    Err(e) => {
                        last_err = format!("经 [{proxy_name}] 连接失败: {e}");
                        break;
                    }
                }
            }
        }

        Err(last_err)
    }

    pub async fn refresh_remote_rulesets_now(self: &Arc<Self>) -> usize {
        self.refresh_remote_rulesets_detailed().await.0
    }

    pub async fn refresh_remote_rulesets_detailed(self: &Arc<Self>) -> (usize, usize) {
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
        let total_targets = targets.len();
        if total_targets == 0 {
            let recompiled = CompiledRouter::compile_full(
                &prof.rules,
                self.compiled_rulesets.read().clone(),
                self.custom_mmdb.read().clone(),
            );
            self.router.store(Arc::new(recompiled));
            self.route_ip_cache.lock().clear();
            crate::klog!(self, "INFO", "Recompiled {} local routing rule(s)", prof.rules.len());
            return (0, 0);
        }

        let fallback_proxy = self.collect_subscription_fallback_proxies().into_iter().next();
        let sem = Arc::new(tokio::sync::Semaphore::new(8));
        let mut set = tokio::task::JoinSet::new();

        for (key, url) in targets {
            let sem_c = sem.clone();
            let eng_c = self.clone();
            let fb_c = fallback_proxy.clone();
            set.spawn(async move {
                let _permit = sem_c.acquire_owned().await.ok();
                let init_lb = crate::ruleset::ParsedHttpUrl::parse(&url)
                    .map(|p| p.is_loopback())
                    .unwrap_or(false);
                let res = crate::ruleset::fetch_remote_ruleset_smart(
                    &url,
                    &eng_c.dns,
                    eng_c.connector.fwmark,
                    |parsed| {
                        let eng_p = eng_c.clone();
                        let fb_p = fb_c.clone();
                        async move {
                            let Some(proxy_name) = fb_p else {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::AddrNotAvailable,
                                    "no fallback proxy configured",
                                ));
                            };
                            let tgt = Self::validate_proxy_tunnel_fetch_target(&parsed, init_lb)?;
                            eng_p.open_outbound(&proxy_name, &tgt).await
                        }
                    },
                )
                .await;
                res.ok().map(|raw| (key, Arc::new(crate::ruleset::parse_ruleset_text(&raw))))
            });
        }

        let mut loaded_items = Vec::new();
        while let Some(Ok(Some((k, compiled)))) = set.join_next().await {
            loaded_items.push((k, compiled));
        }

        let count = loaded_items.len();
        if count > 0 {
            {
                let mut map = self.compiled_rulesets.write();
                for (k, c) in loaded_items {
                    map.insert(k, c);
                }
            }
            let cur_prof = self.profile.load_full();
            let recompiled = CompiledRouter::compile_full(
                &cur_prof.rules,
                self.compiled_rulesets.read().clone(),
                self.custom_mmdb.read().clone(),
            );
            self.router.store(Arc::new(recompiled));
            self.route_ip_cache.lock().clear();
            self.route_epoch.fetch_add(1, Ordering::AcqRel);
            self.clear_udp_nat_table();
            crate::klog!(self, "INFO", "Hot-reloaded {count}/{total_targets} remote RULE-SET provider(s)");
        }
        (count, total_targets)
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
                "GET /generate_204 HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: curl/8.7.1\r\nConnection: close\r\n\r\n"
            )
            .into_bytes(),
        );

        let nodes: Vec<OutboundNodeSpec> = self.profile.load().proxies.clone();
        let sem = Arc::new(tokio::sync::Semaphore::new(24));
        // Serialize probes sharing an identical WireGuard `(private-key, peer-public-key)` keypair
        // so dual-stack IPv4 + IPv6 WireGuard nodes on the same server NEVER clobber each other's Noise session!
        let mut wg_kp_locks: HashMap<(String, String), Arc<tokio::sync::Mutex<()>>> = HashMap::new();
        for n in &nodes {
            if n.kind == OutboundProtocolKind::WireGuard {
                let pk = n.opt("private-key").or(n.credential.as_deref()).unwrap_or("").trim().to_string();
                let spk = n.opt("peer-public-key").or_else(|| n.opt("public-key")).unwrap_or("").trim().to_string();
                wg_kp_locks
                    .entry((pk, spk))
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())));
            }
        }
        let mut set = tokio::task::JoinSet::new();
        let mut engine_probe_nodes: Vec<(OutboundNodeSpec, Option<Arc<tokio::sync::Mutex<()>>>)> = Vec::new();
        let dns = self.dns.clone();
        let fwmark = self.connector.fwmark;

        for node in nodes {
            if is_placeholder_demo_server(&node.server) {
                continue;
            }
            let wg_peer_lock = if node.kind == OutboundProtocolKind::WireGuard {
                let pk = node.opt("private-key").or(node.credential.as_deref()).unwrap_or("").trim().to_string();
                let spk = node.opt("peer-public-key").or_else(|| n_peer_pk(&node)).unwrap_or("").trim().to_string();
                wg_kp_locks.get(&(pk, spk)).cloned()
            } else {
                None
            };
            // Chained nodes (`underlying-proxy` / `dialer-proxy`) and unchained cleartext nodes (`!node.tls`)
            // probe through `self.open_outbound_with_init` so relay chains & Plan 1 unpoisoned pre-resolution
            // are tested end-to-end instead of dialing `node.server` directly!
            if Self::node_configured_underlying_proxy(&node).is_some()
                || Self::is_unchained_cleartext_proxy_node(&node)
            {
                engine_probe_nodes.push((node, wg_peer_lock));
                continue;
            }
            let dns_c = dns.clone();
            let sem_c = sem.clone();
            let target_c = probe_target.clone();
            let req_c = http_probe_req.clone();
            set.spawn(async move {
                let _wg_guard = match wg_peer_lock {
                    Some(ref lk) => Some(lk.lock().await),
                    None => None,
                };
                let _permit = sem_c.acquire_owned().await.ok();
                let ips = match dns_c.resolve_host(&node.server).await {
                    Ok(v) if !v.is_empty() => v,
                    Ok(_) => {
                        return (
                            node.name,
                            Err(std::io::Error::new(
                                std::io::ErrorKind::AddrNotAvailable,
                                "节点域名 DNS 解析结果为空",
                            )),
                        )
                    }
                    Err(e) => {
                        return (
                            node.name,
                            Err(std::io::Error::new(
                                std::io::ErrorKind::AddrNotAvailable,
                                format!("节点域名 DNS 解析失败: {e}"),
                            )),
                        )
                    }
                };
                let ip = ips[0];
                let effective_target = target_c;

                let start = Instant::now();
                let probe_fut = async {
                    let connector = OutboundConnector::new(fwmark);
                    let coalesces_init = Self::node_coalesces_initial_payload(&node);
                    let mut stream = connector
                        .connect_node_with_init(
                            &node,
                            ip,
                            &effective_target,
                            if coalesces_init { &req_c } else { &[] },
                        )
                        .await?;
                    if coalesces_init {
                        stream.flush().await?;
                    } else {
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

                match tokio::time::timeout(Duration::from_millis(5500), probe_fut).await {
                    Ok(Ok(())) => {
                        let ms = (start.elapsed().as_millis() as u32).max(1);
                        (node.name, Ok(ms))
                    }
                    Ok(Err(e)) => (node.name, Err(e)),
                    Err(_) => (
                        node.name,
                        Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "probe timed out (5.5s)",
                        )),
                    ),
                }
            });
        }

        fn n_peer_pk(n: &OutboundNodeSpec) -> Option<&str> {
            n.opt("public-key")
        }

        let mut results = HashMap::new();
        let mut ok_cnt = 0usize;
        let mut total_cnt = 0usize;

        let mut record_probe_outcome = |name: String, outcome: std::io::Result<u32>| {
            total_cnt += 1;
            match outcome {
                Ok(ms) => {
                    ok_cnt += 1;
                    self.ucb1.lock().record_outcome(&name, Some(ms as f64));
                    self.node_latencies_ms.write().insert(name.clone(), ms);
                    results.insert(name, ms);
                }
                Err(err_io) => {
                    self.node_latencies_ms.write().insert(name.clone(), LATENCY_TIMEOUT_MS);
                    self.ucb1.lock().record_outcome(&name, None);
                    let (_, zh_err) = self.format_outbound_error_zh(&name, &err_io);
                    crate::klog!(self, "WARN", "Latency probe '{name}' failed: {zh_err}");
                    results.insert(name, LATENCY_TIMEOUT_MS);
                }
            }
        };

        while let Some(Ok((name, outcome))) = set.join_next().await {
            record_probe_outcome(name, outcome);
        }

        if !engine_probe_nodes.is_empty() {
            // Direct encrypted nodes have now finished populating `node_latencies_ms`, so cleartext
            // Plan-1 pre-resolution & group-backed `underlying-proxy` chains immediately pick the fastest proven encrypted transit hop!
            type LocalProbeFut<'a> =
                std::pin::Pin<Box<dyn std::future::Future<Output = (String, std::io::Result<u32>)> + Send + 'a>>;
            let mut local_futs: Vec<Option<LocalProbeFut<'_>>> = engine_probe_nodes
                .into_iter()
                .map(|(node, wg_peer_lock)| {
                    let sem_c = sem.clone();
                    let target_c = probe_target.clone();
                    let req_c = http_probe_req.clone();
                    let is_chained = Self::node_configured_underlying_proxy(&node).is_some();
                    let budget_ms = if is_chained { 7500 } else { 6000 };
                    let fut: LocalProbeFut<'_> = Box::pin(async move {
                        let _wg_guard = match wg_peer_lock {
                            Some(ref lk) => Some(lk.lock().await),
                            None => None,
                        };
                        let _permit = sem_c.acquire_owned().await.ok();
                        let start = Instant::now();
                        let probe_fut = async {
                            let (mut stream, init_sent) = self
                                .open_outbound_with_init(&node.name, &target_c, &req_c)
                                .await?;
                            if init_sent {
                                stream.flush().await?;
                            } else {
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
                        match tokio::time::timeout(Duration::from_millis(budget_ms), probe_fut).await {
                            Ok(Ok(())) => {
                                let ms = (start.elapsed().as_millis() as u32).max(1);
                                (node.name, Ok(ms))
                            }
                            Ok(Err(e)) => (node.name, Err(e)),
                            Err(_) => (
                                node.name,
                                Err(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    format!("probe timed out ({:.1}s)", budget_ms as f64 / 1000.0),
                                )),
                            ),
                        }
                    });
                    Some(fut)
                })
                .collect();

            let mut local_outcomes: Vec<(String, std::io::Result<u32>)> =
                Vec::with_capacity(local_futs.len());
            std::future::poll_fn(|cx| {
                let mut any_pending = false;
                for slot in &mut local_futs {
                    if let Some(fut) = slot.as_mut() {
                        match std::future::Future::poll(fut.as_mut(), cx) {
                            std::task::Poll::Ready(out) => {
                                *slot = None;
                                local_outcomes.push(out);
                            }
                            std::task::Poll::Pending => {
                                any_pending = true;
                            }
                        }
                    }
                }
                if any_pending {
                    std::task::Poll::Pending
                } else {
                    std::task::Poll::Ready(())
                }
            })
            .await;
            drop(local_futs);

            for (name, outcome) in local_outcomes {
                record_probe_outcome(name, outcome);
            }
        }
        if total_cnt > 0 {
            crate::klog!(self, "INFO", "Latency test completed: {ok_cnt}/{total_cnt} node(s) reachable");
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
        let recompiled = CompiledRouter::compile_full(&cloned.rules, self.compiled_rulesets.read().clone(), self.custom_mmdb.read().clone());
        self.profile.store(Arc::new(cloned));
        self.router.store(Arc::new(recompiled));
        self.route_epoch.fetch_add(1, Ordering::AcqRel);
        self.clear_udp_nat_table();
        crate::klog!(self, "INFO", "Added live routing rule: {line}");
        Ok(line)
    }

    /// Removes a routing rule by index and hot-recompiles `CompiledRouter`.
    pub fn remove_routing_rule(&self, index: usize) -> bool {
        let mut cloned = (*self.profile.load_full()).clone();
        if index >= cloned.rules.len() {
            return false;
        }
        cloned.rules.remove(index);
        let recompiled = CompiledRouter::compile_full(&cloned.rules, self.compiled_rulesets.read().clone(), self.custom_mmdb.read().clone());
        self.profile.store(Arc::new(cloned));
        self.router.store(Arc::new(recompiled));
        self.route_epoch.fetch_add(1, Ordering::AcqRel);
        self.clear_udp_nat_table();
        crate::klog!(self, "INFO", "Removed routing rule #{index} and recompiled router");
        true
    }

    pub fn reload(&self, text: &str) -> Result<(), String> {
        let (cur_http, cur_socks, cur_api, cur_api_key, cur_block_refl) = {
            let cur = self.profile.load();
            (
                cur.general.http_port,
                cur.general.socks_port,
                cur.general.http_api.clone(),
                cur.general.http_api_key.clone(),
                cur.general.block_local_reflection,
            )
        };
        let prev = self.state.swap(RuntimeState::Reloading as u32, Ordering::SeqCst);
        let res = self.load_config(text);
        if res.is_ok() {
            // P0-4: hot-reload must never hijack local controller bind address, secret key, listener ports, or reflection guard.
            let mut restored = (*self.profile.load_full()).clone();
            restored.general.http_port = cur_http;
            restored.general.socks_port = cur_socks;
            restored.general.http_api = cur_api;
            restored.general.http_api_key = cur_api_key;
            restored.general.block_local_reflection |= cur_block_refl;
            self.profile.store(Arc::new(restored));
        }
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
        mut spec: OutboundNodeSpec,
    ) -> Result<(), String> {
        let clean_name = spec.name.trim().to_string();
        if clean_name.is_empty() {
            return Err("节点名称不能为空".to_string());
        }
        if spec.server.trim().is_empty() {
            return Err("服务器域名或 IP 不能为空".to_string());
        }
        if spec.port == 0 {
            return Err("服务器端口必须在 1..65535 之间".to_string());
        }
        spec.name = clean_name.clone();

        // Normalize `underlying-proxy` / `dialer-proxy` relay chaining setting
        let requested_relay = spec
            .opt("underlying-proxy")
            .or_else(|| spec.opt("dialer-proxy"))
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("DIRECT"))
            .map(str::to_string);
        spec.extra.remove("underlying-proxy");
        spec.extra.remove("dialer-proxy");
        if let Some(ref relay_target) = requested_relay {
            if relay_target == &clean_name || original_name.map(str::trim) == Some(relay_target.as_str()) {
                return Err("代理转发的前置节点不能选择当前节点自身".to_string());
            }
            if relay_target.eq_ignore_ascii_case("REJECT") {
                return Err("代理转发的前置节点不能设置为 REJECT".to_string());
            }
            spec.extra
                .insert("underlying-proxy".to_string(), relay_target.clone());
            spec.extra
                .insert("dialer-proxy".to_string(), relay_target.clone());
        }

        let mut cloned = (*self.profile.load_full()).clone();
        if let Some(ref relay_target) = requested_relay {
            let exists = cloned.proxies.iter().any(|p| &p.name == relay_target)
                || cloned.groups.contains_key(relay_target);
            if !exists {
                return Err(format!(
                    "未找到所选的前置代理节点或策略组 '{}'（请从当前订阅/配置中选择有效节点）",
                    relay_target
                ));
            }
            if Self::node_requires_udp_transport(&spec) {
                if let Some(up_spec) = cloned.proxies.iter().find(|p| &p.name == relay_target) {
                    if Self::node_is_tcp_only_for_udp_relay(up_spec) {
                        return Err(format!(
                            "前置节点 '{}' ({:?}) 不支持全端口 UDP 转发，无法作为 QUIC/UDP 协议节点 '{}' 的前置代理；请改选 VLESS / Trojan / VMess / Shadowsocks / AnyTLS / HY2 / TUIC / WireGuard 等节点",
                            relay_target, up_spec.kind, clean_name
                        ));
                    }
                }
            }
        }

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
        let mut renamed_from: Option<String> = None;
        if let Some(old_name) = target_old {
            if old_name != clean_name && cloned.proxies.iter().any(|p| p.name == clean_name) {
                return Err(format!("节点名称 '{}' 已存在，请使用其他名称", clean_name));
            }
            if let Some(pos) = cloned.proxies.iter().position(|p| p.name == old_name) {
                cloned.proxies[pos] = spec.clone();
                if old_name != clean_name {
                    renamed_from = Some(old_name.to_string());
                    for g in cloned.groups.values_mut() {
                        for m in &mut g.members {
                            if m == old_name {
                                *m = clean_name.clone();
                            }
                        }
                    }
                    for other in &mut cloned.proxies {
                        if other.name != clean_name
                            && Self::node_configured_underlying_proxy(other) == Some(old_name)
                        {
                            other
                                .extra
                                .insert("underlying-proxy".to_string(), clean_name.clone());
                            other
                                .extra
                                .insert("dialer-proxy".to_string(), clean_name.clone());
                        }
                    }
                }
            } else {
                cloned.proxies.push(spec.clone());
                if let Some(g) = cloned.groups.get_mut("Proxy") {
                    if !g.members.iter().any(|m| m == &clean_name) {
                        let idx = g.members.iter().position(|m| m == "DIRECT").unwrap_or(g.members.len());
                        g.members.insert(idx, clean_name.clone());
                    }
                }
            }
        } else if let Some(pos) = cloned.proxies.iter().position(|p| p.name == clean_name) {
            cloned.proxies[pos] = spec.clone();
        } else {
            cloned.proxies.push(spec.clone());
            if cloned.groups.is_empty() {
                cloned.insert_group_ordered(crate::config::PolicyGroupSpec::new_select(
                    "Proxy",
                    vec![clean_name.clone(), "DIRECT".to_string()],
                ));
            } else {
                for (gname, grp) in &mut cloned.groups {
                    if (gname == "Proxy" || grp.group_type == "select" || grp.group_type == "url-test")
                        && !grp.members.iter().any(|m| m == &clean_name)
                    {
                        let idx = grp.members.iter().position(|m| m == "DIRECT").unwrap_or(grp.members.len());
                        grp.members.insert(idx, clean_name.clone());
                    }
                }
            }
        }

        if Self::has_proxy_relay_cycle(&clean_name, &cloned.proxies, &cloned.groups) {
            return Err(
                "代理转发链路存在循环依赖（前置节点或策略组不能直接或间接包含/指向当前节点自身）"
                    .to_string(),
            );
        }

        if let Some(ref old_name) = renamed_from {
            let mut sels = self.group_selections.write();
            for v in sels.values_mut() {
                if v == old_name {
                    *v = clean_name.clone();
                }
            }
            drop(sels);
            if self.global_policy() == *old_name {
                self.set_global_policy(&clean_name);
            }
        }

        let cur_global = self.global_policy();
        if cur_global.is_empty() || cur_global == "DIRECT" || !cloned.proxies.iter().any(|p| p.name == cur_global) {
            *self.global_policy.write() = clean_name.clone();
        }
        {
            let mut sels = self.group_selections.write();
            let cur_p = sels.get("Proxy").cloned().unwrap_or_default();
            if cur_p.is_empty() || cur_p == "DIRECT" || !cloned.proxies.iter().any(|p| p.name == cur_p) {
                sels.insert("Proxy".to_string(), clean_name.clone());
            }
        }

        let names: Vec<String> = cloned.proxies.iter().map(|n| n.name.clone()).collect();
        *self.ucb1.lock() = Ucb1NodeScorer::new(names, 1.2);
        self.profile.store(Arc::new(cloned));
        self.route_epoch.fetch_add(1, Ordering::AcqRel);
        self.clear_udp_nat_table();
        crate::klog!(
            self,
            "INFO",
            "Saved outbound node '{}' ({:?}, relay={})",
            clean_name,
            spec.kind,
            requested_relay.as_deref().unwrap_or("DIRECT")
        );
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
        for other in &mut cloned.proxies {
            if Self::node_configured_underlying_proxy(other) == Some(name) {
                other.extra.remove("underlying-proxy");
                other.extra.remove("dialer-proxy");
            }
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
        crate::klog!(self, "INFO", "Deleted outbound node '{name}'");
        true
    }

    /// Returns a cloned `PolicyGroupSpec` by group name for editing in the Rule-mode Policy Group modal.
    pub fn get_policy_group(&self, name: &str) -> Option<crate::config::PolicyGroupSpec> {
        self.profile.load().groups.get(name).cloned()
    }

    /// Generates a unique copy name (`"<base> 副本"`, `"<base> 副本 2"`, ...) that does not collide
    /// with any existing proxy node or policy group.
    pub fn unique_policy_group_copy_name(&self, base_name: &str) -> String {
        let prof = self.profile.load();
        let base = format!("{} 副本", base_name.trim());
        let taken = |cand: &str| {
            cand.eq_ignore_ascii_case("DIRECT")
                || cand.eq_ignore_ascii_case("REJECT")
                || prof.groups.contains_key(cand)
                || prof.proxies.iter().any(|n| n.name == cand)
        };
        if !taken(&base) {
            return base;
        }
        let mut idx = 2usize;
        loop {
            let cand = format!("{base} {idx}");
            if !taken(&cand) {
                return cand;
            }
            idx += 1;
        }
    }

    /// Creates or updates a Policy Group in the active profile (`select`, `url-test`, `fallback`,
    /// `load-balance`, `smart`), preserving `group_order` in place on edit/rename, checking for
    /// name collisions and group reference cycles, and synchronizing parent groups, routing rules,
    /// `group_selections`, and `CompiledRouter` atomically.
    pub fn upsert_policy_group(
        &self,
        original_name: Option<&str>,
        mut spec: crate::config::PolicyGroupSpec,
    ) -> Result<(), String> {
        let clean_name = spec.name.trim().to_string();
        if clean_name.is_empty() {
            return Err("策略组名称不能为空".to_string());
        }
        if clean_name.contains('=')
            || clean_name.contains('#')
            || clean_name.contains('\n')
            || clean_name.contains('\r')
            || clean_name.contains('\0')
            || (clean_name.starts_with('[') && clean_name.ends_with(']'))
        {
            return Err("策略组名称不能包含 =、#、换行，且不能以 [...] 包裹".to_string());
        }
        if clean_name.eq_ignore_ascii_case("DIRECT")
            || clean_name.eq_ignore_ascii_case("REJECT")
            || clean_name.eq_ignore_ascii_case("GLOBAL")
        {
            return Err(format!("'{}' 为系统保留策略名，请使用其他名称", clean_name));
        }

        let norm_type = match spec.group_type.trim().to_ascii_lowercase().as_str() {
            "select" => "select",
            "url-test" | "urltest" => "url-test",
            "fallback" => "fallback",
            "load-balance" | "loadbalance" => "load-balance",
            "smart" | "ucb1" => "smart",
            "subnet" => "subnet",
            other => return Err(format!("不支持的策略组类型: '{other}'")),
        };
        spec.name = clean_name.clone();
        spec.group_type = norm_type.to_string();

        let mut cloned = (*self.profile.load_full()).clone();
        if cloned.proxies.iter().any(|p| p.name == clean_name) {
            return Err(format!("已存在同名出站节点 '{}'，请使用其他策略组名称", clean_name));
        }

        let target_old = original_name.map(str::trim).filter(|s| !s.is_empty());
        if let Some(old_name) = target_old {
            if !cloned.groups.contains_key(old_name) {
                return Err(format!("未找到原策略组 '{old_name}'"));
            }
            if old_name != clean_name && cloned.groups.contains_key(&clean_name) {
                return Err(format!("已存在同名策略组 '{clean_name}'"));
            }
        } else if cloned.groups.contains_key(&clean_name) {
            return Err(format!("已存在同名策略组 '{clean_name}'"));
        }

        // Sanitize & deduplicate members while preserving exact user-specified order
        let mut dedup_members: Vec<String> = Vec::with_capacity(spec.members.len());
        for raw_m in &spec.members {
            let m = raw_m.trim();
            if m.is_empty() {
                continue;
            }
            if m.contains('\n') || m.contains('\r') || m.contains('\0') {
                return Err(format!("策略成员 '{m}' 含非法控制字符"));
            }
            if m == clean_name || target_old == Some(m) {
                continue;
            }
            if !dedup_members.iter().any(|x| x == m) {
                dedup_members.push(m.to_string());
            }
        }

        let inc_all = spec
            .extra_params
            .get("include-all-proxies")
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on"))
            .unwrap_or(false);
        if inc_all {
            for p in &cloned.proxies {
                if !dedup_members.iter().any(|x| x == &p.name) {
                    dedup_members.push(p.name.clone());
                }
            }
        }
        if dedup_members.is_empty() {
            dedup_members.push("DIRECT".to_string());
        }
        spec.members = dedup_members;

        if let Some(ref mut u) = spec.test_url {
            let t = u.trim().to_string();
            if t.is_empty() {
                spec.test_url = None;
            } else {
                *u = t;
            }
        }

        // Apply group edit/insert onto `cloned` and verify DAG acyclicity across policy groups
        if let Some(old_name) = target_old {
            cloned.groups.remove(old_name);
            if let Some(pos) = cloned.group_order.iter().position(|g| g == old_name) {
                cloned.group_order[pos] = clean_name.clone();
            } else if !cloned.group_order.iter().any(|g| g == &clean_name) {
                cloned.group_order.push(clean_name.clone());
            }
            cloned.groups.insert(clean_name.clone(), spec.clone());
            if old_name != clean_name {
                for (gname, grp) in &mut cloned.groups {
                    if gname != &clean_name {
                        for m in &mut grp.members {
                            if m == old_name {
                                *m = clean_name.clone();
                            }
                        }
                    }
                }
                for r in &mut cloned.rules {
                    if r.target_policy == old_name {
                        r.target_policy = clean_name.clone();
                    }
                }
                for p in &mut cloned.proxies {
                    if Self::node_configured_underlying_proxy(p) == Some(old_name) {
                        p.extra
                            .insert("underlying-proxy".to_string(), clean_name.clone());
                        p.extra
                            .insert("dialer-proxy".to_string(), clean_name.clone());
                    }
                }
            }
        } else {
            cloned.insert_group_ordered(spec.clone());
        }

        // Detect mutual group reference cycles (`A -> B -> A`)
        fn has_group_cycle(
            cur: &str,
            groups: &HashMap<String, crate::config::PolicyGroupSpec>,
            visiting: &mut std::collections::HashSet<String>,
        ) -> bool {
            let Some(g) = groups.get(cur) else {
                return false;
            };
            if !visiting.insert(cur.to_string()) {
                return true;
            }
            for m in &g.members {
                if groups.contains_key(m) && has_group_cycle(m, groups, visiting) {
                    return true;
                }
            }
            visiting.remove(cur);
            false
        }
        let mut visiting = std::collections::HashSet::new();
        if has_group_cycle(&clean_name, &cloned.groups, &mut visiting) {
            return Err("策略组成员引用存在循环依赖（上级与下级策略组不能互相嵌套包含）".to_string());
        }

        // Synchronize `group_selections` & `global_policy`
        {
            let mut sels = self.group_selections.write();
            if let Some(old_name) = target_old {
                if old_name != clean_name {
                    if let Some(old_sel) = sels.remove(old_name) {
                        if spec.members.iter().any(|m| m == &old_sel) {
                            sels.insert(clean_name.clone(), old_sel);
                        }
                    }
                    for v in sels.values_mut() {
                        if v == old_name {
                            *v = clean_name.clone();
                        }
                    }
                }
            }
            let valid_cur = sels
                .get(&clean_name)
                .map(|s| spec.members.iter().any(|m| m == s))
                .unwrap_or(false);
            if !valid_cur {
                let default_sel = spec
                    .members
                    .iter()
                    .find(|m| *m != "DIRECT" && *m != "REJECT")
                    .or_else(|| spec.members.first())
                    .cloned()
                    .unwrap_or_else(|| "DIRECT".to_string());
                sels.insert(clean_name.clone(), default_sel);
            }
        }
        if let Some(old_name) = target_old {
            if old_name != clean_name && self.global_policy() == old_name {
                *self.global_policy.write() = clean_name.clone();
            }
        }

        let recompiled = CompiledRouter::compile_full(&cloned.rules, self.compiled_rulesets.read().clone(), self.custom_mmdb.read().clone());
        self.profile.store(Arc::new(cloned));
        self.router.store(Arc::new(recompiled));
        self.route_epoch.fetch_add(1, Ordering::AcqRel);
        self.clear_udp_nat_table();
        crate::klog!(self, "INFO", 
                "Saved policy group '{}' (type={}, {} members)",
                clean_name,
                spec.group_type,
                spec.members.len()
            );
        Ok(())
    }

    /// Deletes a Policy Group in Rule mode, removing it from parent policy groups and safely
    /// switching any referencing routing rules to `"DIRECT"` (`SurgeProfileDocument.deleteGroup`).
    pub fn delete_policy_group(&self, name: &str) -> Result<String, String> {
        let clean = name.trim();
        let mut cloned = (*self.profile.load_full()).clone();
        if !cloned.groups.contains_key(clean) {
            return Err(format!("未找到策略组 '{clean}'"));
        }
        if cloned.groups.len() <= 1 {
            return Err("规则模式下至少需要保留 1 个策略组（可直接点击编辑修改当前策略组）".to_string());
        }

        cloned.groups.remove(clean);
        cloned.group_order.retain(|g| g != clean);

        let mut nested_refs = 0usize;
        for grp in cloned.groups.values_mut() {
            let before = grp.members.len();
            grp.members.retain(|m| m != clean);
            if grp.members.len() != before {
                nested_refs += 1;
                if grp.members.is_empty() {
                    grp.members.push("DIRECT".to_string());
                }
            }
        }

        for p in &mut cloned.proxies {
            if Self::node_configured_underlying_proxy(p) == Some(clean) {
                p.extra.remove("underlying-proxy");
                p.extra.remove("dialer-proxy");
            }
        }

        let mut rule_refs = 0usize;
        for r in &mut cloned.rules {
            if r.target_policy == clean {
                r.target_policy = "DIRECT".to_string();
                rule_refs += 1;
            }
        }

        {
            let mut sels = self.group_selections.write();
            sels.remove(clean);
            for (gname, sel_val) in sels.iter_mut() {
                if sel_val == clean {
                    let fb = cloned
                        .groups
                        .get(gname)
                        .and_then(|g| g.members.first().cloned())
                        .unwrap_or_else(|| "DIRECT".to_string());
                    *sel_val = fb;
                }
            }
        }

        let recompiled = CompiledRouter::compile_full(&cloned.rules, self.compiled_rulesets.read().clone(), self.custom_mmdb.read().clone());
        self.profile.store(Arc::new(cloned));
        self.router.store(Arc::new(recompiled));
        if self.global_policy() == clean {
            let next_g = self.resolve_global_outbound();
            *self.global_policy.write() = next_g;
        }
        self.route_epoch.fetch_add(1, Ordering::AcqRel);
        self.clear_udp_nat_table();
        crate::klog!(self, "INFO", "Deleted policy group '{clean}' (updated {nested_refs} parent group(s), {rule_refs} rule(s))");
        if nested_refs > 0 || rule_refs > 0 {
            Ok(format!(
                "已删除策略组 [{clean}]（已从 {nested_refs} 个上级策略组移除，{rule_refs} 条规则已切至 DIRECT）"
            ))
        } else {
            Ok(format!("已删除策略组 [{clean}]"))
        }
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
                    if cloned.groups.is_empty() {
                        cloned.insert_group_ordered(crate::config::PolicyGroupSpec::new_select(
                            "Proxy",
                            vec![n.name.clone(), "DIRECT".to_string()],
                        ));
                    } else if let Some(g) = cloned.groups.get_mut("Proxy") {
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
            crate::klog!(self, "INFO", "Imported {count} subscription nodes");
        }
        count
    }

    pub fn outbound_mode(&self) -> String {
        self.outbound_mode.read().clone()
    }

    fn kill_all_connections_quiet(&self) -> usize {
        let slots = self.active_conns.lock();
        let n = slots.len();
        for slot in slots.values() {
            let _ = slot.kill_tx.send(true);
        }
        drop(slots);
        self.bump_route_epoch();
        self.clear_udp_nat_table();
        n
    }

    pub fn kill_all_connections(&self) -> usize {
        let n = self.kill_all_connections_quiet();
        if n > 0 {
            crate::klog!(self, "INFO", "Drained {n} active connection(s) for outbound switch");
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
                let closed = self.kill_all_connections_quiet();
                crate::klog!(self, "INFO", "Outbound mode switched '{prev}' -> '{mode}' (reset {closed} stale session(s) for clean re-routing)");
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
        crate::klog!(self, "INFO", 
                "Updated DNS engine settings (Fake-IP={}, IPv6={})",
                view.fake_ip_enabled, view.ipv6_dns_enabled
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
                let (cur_http, cur_socks, cur_api, cur_api_key, cur_block_refl, cur_strict_enc, cur_enc_dns) = {
                    let cur = self.profile.load();
                    (
                        cur.general.http_port,
                        cur.general.socks_port,
                        cur.general.http_api.clone(),
                        cur.general.http_api_key.clone(),
                        cur.general.block_local_reflection,
                        cur.general.dns_servers.is_empty() && !cur.general.encrypted_dns_servers.is_empty(),
                        cur.general.encrypted_dns_servers.clone(),
                    )
                };
                let (mut parsed, _) = crate::clash_yaml::parse_clash_yaml_profile(&yaml_text)?;
                if parsed.proxies.is_empty() {
                    return Err("Clash YAML 文件中未解析到有效代理节点 (proxies 为空)".to_string());
                }
                parsed.general.http_port = cur_http;
                parsed.general.socks_port = cur_socks;
                parsed.general.http_api = cur_api;
                parsed.general.http_api_key = cur_api_key;
                parsed.general.block_local_reflection |= cur_block_refl;
                if cur_strict_enc {
                    parsed.general.dns_servers.clear();
                    if parsed.general.encrypted_dns_servers.is_empty() {
                        parsed.general.encrypted_dns_servers = cur_enc_dns;
                    }
                }
                let p_cnt = parsed.proxies.len();
                let r_cnt = parsed.rules.len();

                self.preload_disk_cached_rulesets(&parsed);
                let compiled = CompiledRouter::compile_full(&parsed.rules, self.compiled_rulesets.read().clone(), self.custom_mmdb.read().clone());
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
                    if let Some(first_member) = gspec.members.first() {
                        grp_sel.insert(gname.clone(), first_member.clone());
                    }
                }
                drop(grp_sel);

                parsed.general.enable_core_log = self.log_hub.is_enabled();
                self.profile.store(Arc::new(parsed));
                self.router.store(Arc::new(compiled));
                self.route_ip_cache.lock().clear();
                self.ruleset_refresh_trigger.notify_one();
                self.route_epoch.fetch_add(1, Ordering::AcqRel);
                self.clear_udp_nat_table();
                let new_global = self.resolve_global_outbound();
                *self.global_policy.write() = new_global;
                crate::klog!(self, "INFO", "Loaded local Clash YAML profile ({p_cnt} nodes, {r_cnt} rules)");
                return Ok((p_cnt, r_cnt, "Clash YAML 完整配置".to_string()));
            } else {
                let n = self.import_subscription_content(&yaml_text);
                if n > 0 {
                    return Ok((n, self.profile.load().rules.len(), "Clash YAML 节点列表".to_string()));
                }
            }
        }

        if trimmed.starts_with('{') {
            if let Ok(mut json_prof) = serde_json::from_str::<HajimiProfile>(trimmed) {
                if !json_prof.proxies.is_empty() || !json_prof.groups.is_empty() || !json_prof.rules.is_empty() {
                    let (cur_http, cur_socks, cur_api, cur_api_key) = {
                        let cur = self.profile.load();
                        (
                            cur.general.http_port,
                            cur.general.socks_port,
                            cur.general.http_api.clone(),
                            cur.general.http_api_key.clone(),
                        )
                    };
                    json_prof.general.http_port = cur_http;
                    json_prof.general.socks_port = cur_socks;
                    json_prof.general.http_api = cur_api.clone();
                    json_prof.general.enable_core_log = self.log_hub.is_enabled();
                    let serialized = serde_json::to_string(&json_prof).map_err(|e| e.to_string())?;
                    self.load_config(&serialized)?;
                    if cur_api_key.is_some() || self.profile.load().general.http_api != cur_api {
                        let mut restored = (*self.profile.load_full()).clone();
                        restored.general.http_api = cur_api;
                        restored.general.http_api_key = cur_api_key;
                        self.profile.store(Arc::new(restored));
                    }
                    let loaded = self.profile.load();
                    return Ok((
                        loaded.proxies.len(),
                        loaded.rules.len(),
                        "Hajimi JSON 完整配置".to_string(),
                    ));
                }
            }
        }

        if trimmed.contains("[Proxy]") || trimmed.contains("[General]") || trimmed.contains("[Rule]") {
            let (cur_http, cur_socks, cur_api, cur_api_key, cur_block_refl) = {
                let cur = self.profile.load();
                (
                    cur.general.http_port,
                    cur.general.socks_port,
                    cur.general.http_api.clone(),
                    cur.general.http_api_key.clone(),
                    cur.general.block_local_reflection,
                )
            };
            let mut parsed = HajimiProfile::parse_conf(trimmed)?;
            link_wireguard_sibling_fallbacks(&mut parsed.proxies);
            if parsed.proxies.is_empty() && parsed.rules.is_empty() {
                return Err("配置文件中未找到有效的 [Proxy] 或 [Rule] 条目".to_string());
            }
            parsed.general.http_port = cur_http;
            parsed.general.socks_port = cur_socks;
            parsed.general.http_api = cur_api;
            parsed.general.http_api_key = cur_api_key;
            parsed.general.block_local_reflection |= cur_block_refl;
            parsed.general.enable_core_log = self.log_hub.is_enabled();
            let p_cnt = parsed.proxies.len();
            let r_cnt = parsed.rules.len();
            self.preload_disk_cached_rulesets(&parsed);
            let compiled = CompiledRouter::compile_full(&parsed.rules, self.compiled_rulesets.read().clone(), self.custom_mmdb.read().clone());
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
                if let Some(first) = gspec.members.first() {
                    grp_sel.insert(gname.clone(), first.clone());
                }
            }
            drop(grp_sel);
            self.profile.store(Arc::new(parsed));
            self.router.store(Arc::new(compiled));
            self.route_ip_cache.lock().clear();
            self.ruleset_refresh_trigger.notify_one();
            self.route_epoch.fetch_add(1, Ordering::AcqRel);
            self.clear_udp_nat_table();
            let new_global = self.resolve_global_outbound();
            *self.global_policy.write() = new_global;
            crate::klog!(self, "INFO", "Loaded local Surge/Hajimi .conf profile ({p_cnt} nodes, {r_cnt} rules)");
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
        let prev = {
            let mut g = self.global_policy.write();
            let old = g.clone();
            *g = policy.to_string();
            old
        };
        if prev != policy {
            self.bump_route_epoch();
            self.clear_udp_nat_table();
            crate::klog!(self, "INFO", "Global outbound policy switched '{prev}' -> '{policy}'");
        }
    }

    pub fn select_group_policy(&self, group_name: &str, policy: &str) -> bool {
        let prof = self.profile.load();
        if let Some(grp) = prof.groups.get(group_name) {
            if grp.members.iter().any(|m| m == policy) {
                self.group_selections
                    .write()
                    .insert(group_name.to_string(), policy.to_string());
                self.bump_route_epoch();
                self.clear_udp_nat_table();
                crate::klog!(self, "INFO", "Policy group '{group_name}' -> '{policy}'");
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
        crate::klog!(self, "INFO", "Traffic morphing mode -> {}", mode.label_zh());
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
                    "underlying_proxy": Self::node_configured_underlying_proxy(n),
                })
            })
            .collect();
        json!({
            "proxies": nodes,
            "group_order": prof.ordered_group_names(),
        })
    }

    pub fn ordered_policy_groups(&self) -> Vec<OrderedPolicyGroup> {
        let prof = self.profile.load();
        let sels = self.group_selections.read();
        let order = prof.ordered_group_names();
        let mut out = Vec::with_capacity(order.len());
        for gname in order {
            if let Some(grp) = prof.groups.get(&gname) {
                let selected = sels
                    .get(&gname)
                    .cloned()
                    .or_else(|| grp.members.first().cloned())
                    .unwrap_or_default();
                out.push(OrderedPolicyGroup {
                    name: gname,
                    group_type: grp.group_type.clone(),
                    selected,
                    members: grp.members.clone(),
                });
            }
        }
        out
    }

    pub fn policy_groups_json(&self) -> Value {
        let mut map = serde_json::Map::new();
        for grp in self.ordered_policy_groups() {
            map.insert(
                grp.name,
                json!({
                    "type": grp.group_type,
                    "selected": grp.selected,
                    "members": grp.members,
                }),
            );
        }
        Value::Object(map)
    }

    /// Fetches a remote subscription URL (such as Cloudflare HTTP/2 + V2Board panels) and imports it:
    /// - Filters `198.18.0.0/15` Fake-IPs and resolves real public IPs via `DnsResolverEngine`
    /// - Supports TLS ALPN `["h2", "http/1.1"]`, `gzip` / `deflate` / `br` decompression, and up to 6 redirects
    /// - Rotates client User-Agents (`clash.meta/v1.19.10`, `ClashVerge/v2.2.3`, `Surge/3379`,
    ///   `Shadowrocket/2260`, `v2rayN/7.10`) validating 2xx non-HTML subscription payloads
    /// - Automatically falls back to tunneling through currently available proxy nodes if Direct fails
    pub async fn fetch_and_import_subscription(&self, url: &str) -> Result<FetchedSubscriptionResult, String> {
        self.fetch_and_import_subscription_ext(url, false).await
    }

    pub async fn fetch_subscription_with_apply(
        &self,
        url: &str,
        apply_to_engine: bool,
    ) -> Result<FetchedSubscriptionResult, String> {
        self.fetch_subscription_full(url, false, apply_to_engine).await
    }

    pub async fn fetch_and_import_subscription_ext(
        &self,
        url: &str,
        skip_tls_verify: bool,
    ) -> Result<FetchedSubscriptionResult, String> {
        self.fetch_subscription_full(url, skip_tls_verify, true).await
    }

    pub async fn fetch_subscription_full(
        &self,
        url: &str,
        skip_tls_verify: bool,
        apply_to_engine: bool,
    ) -> Result<FetchedSubscriptionResult, String> {
        let clean_url = url.trim();
        if clean_url.is_empty() {
            return Err("订阅链接不能为空".to_string());
        }
        let initial_parsed = crate::ruleset::ParsedHttpUrl::parse(clean_url)
            .map_err(|e| format!("订阅 URL 格式无效: {e}"))?;

        let saved_dns_settings = self.dns_settings();
        let import_remote_body = |body_text: &str| -> Result<(usize, usize, String), String> {
            if apply_to_engine {
                let outcome = self.import_any_local_profile(body_text, true)?;
                // Security: remote subscription URLs must NEVER hijack the user's local DNS resolvers!
                let _ = self.apply_dns_settings(saved_dns_settings.clone());
                Ok(outcome)
            } else {
                RuntimeEngine::new().import_any_local_profile(body_text, true)
            }
        };

        let mut last_direct_err = String::from("直连未返回有效订阅内容");

        // 1. Direct fetch (protected physical socket + Fake-IP filter + real public IP resolution via DnsResolverEngine)
        for &ua in crate::ruleset::SUBSCRIPTION_USER_AGENTS {
            let dns = self.dns.clone();
            let fwmark = self.connector.fwmark;
            let init_lb = initial_parsed.is_loopback();
            let res = crate::ruleset::fetch_url_with_redirects(
                clean_url,
                ua,
                crate::ruleset::MAX_HTTP_REDIRECTS,
                false,
                skip_tls_verify,
                move |parsed| {
                    let dns_c = dns.clone();
                    async move {
                        let allow_lb = init_lb && parsed.is_loopback();
                        let ips = crate::ruleset::resolve_safe_remote_fetch_ips(&dns_c, &parsed, allow_lb).await?;
                        let mut dial_err = std::io::Error::new(
                            std::io::ErrorKind::AddrNotAvailable,
                            format!("no reachable IP for {}", parsed.host),
                        );
                        for &ip in ips.iter().take(3) {
                            match hajimi_protocol::carriers::dial_protected_tcp(
                                SocketAddr::new(ip, parsed.port),
                                fwmark,
                            )
                            .await
                            {
                                Ok(tcp) => return Ok(Box::new(tcp) as BoxedByteStream),
                                Err(e) => dial_err = e,
                            }
                        }
                        Err(dial_err)
                    }
                },
            )
            .await;

            match res {
                Ok(resp) => {
                    if !(200..300).contains(&resp.status) {
                        last_direct_err = format!("HTTP {} (UA={ua})", resp.status);
                        continue;
                    }
                    let body_text = String::from_utf8_lossy(&resp.body).into_owned();
                    if body_text.trim().is_empty() {
                        last_direct_err = format!("响应内容为空 (UA={ua})");
                        continue;
                    }
                    if crate::ruleset::is_html_payload(resp.header("content-type"), &body_text) {
                        last_direct_err = format!("服务端返回 HTML 拦截页而非订阅配置 (UA={ua})");
                        continue;
                    }
                    let parse_outcome = import_remote_body(&body_text);
                    match parse_outcome {
                        Ok((proxy_count, rule_count, format_label)) => {
                            let suggested_filename = derive_subscription_filename(
                                &initial_parsed,
                                &resp,
                                &format_label,
                            );
                            crate::klog!(self, "INFO", 
                                    "Subscription fetched directly (UA={ua}, {proxy_count} nodes, {rule_count} rules, file={suggested_filename})"
                                );
                            return Ok(FetchedSubscriptionResult {
                                raw_content: body_text,
                                proxy_count,
                                rule_count,
                                format_label,
                                suggested_filename,
                                user_agent: ua.to_string(),
                                via_proxy: None,
                            });
                        }
                        Err(parse_err) => {
                            last_direct_err = format!("{parse_err} (UA={ua})");
                            continue;
                        }
                    }
                }
                Err(io_err) => {
                    if io_err.kind() == std::io::ErrorKind::PermissionDenied {
                        return Err(io_err.to_string());
                    }
                    last_direct_err = io_err.to_string();
                    break;
                }
            }
        }

        // 2. Proxy tunnel fallback through currently available real outbound nodes
        let candidate_proxies = self.collect_subscription_fallback_proxies();
        let mut last_proxy_err: Option<String> = None;

        for proxy_name in candidate_proxies {
            for &ua in crate::ruleset::SUBSCRIPTION_USER_AGENTS {
                let p_name = proxy_name.clone();
                let init_lb = initial_parsed.is_loopback();
                let res = crate::ruleset::fetch_url_with_redirects(
                    clean_url,
                    ua,
                    crate::ruleset::MAX_HTTP_REDIRECTS,
                    false,
                    skip_tls_verify,
                    |parsed| {
                        let p_c = p_name.clone();
                        async move {
                            let target = Self::validate_proxy_tunnel_fetch_target(&parsed, init_lb)?;
                            self.open_outbound(&p_c, &target).await
                        }
                    },
                )
                .await;

                match res {
                    Ok(resp) => {
                        if !(200..300).contains(&resp.status) {
                            last_proxy_err = Some(format!("经 [{proxy_name}] 返回 HTTP {} (UA={ua})", resp.status));
                            continue;
                        }
                        let body_text = String::from_utf8_lossy(&resp.body).into_owned();
                        if body_text.trim().is_empty()
                            || crate::ruleset::is_html_payload(resp.header("content-type"), &body_text)
                        {
                            last_proxy_err = Some(format!("经 [{proxy_name}] 返回空或 HTML 页面 (UA={ua})"));
                            continue;
                        }
                        let parse_outcome = import_remote_body(&body_text);
                        match parse_outcome {
                            Ok((proxy_count, rule_count, format_label)) => {
                                let suggested_filename = derive_subscription_filename(
                                    &initial_parsed,
                                    &resp,
                                    &format_label,
                                );
                                crate::klog!(self, "INFO", 
                                        "Subscription fetched via proxy '{proxy_name}' (UA={ua}, {proxy_count} nodes, {rule_count} rules, file={suggested_filename})"
                                    );
                                return Ok(FetchedSubscriptionResult {
                                    raw_content: body_text,
                                    proxy_count,
                                    rule_count,
                                    format_label,
                                    suggested_filename,
                                    user_agent: ua.to_string(),
                                    via_proxy: Some(proxy_name),
                                });
                            }
                            Err(parse_err) => {
                                last_proxy_err = Some(format!("经 [{proxy_name}] 解析失败: {parse_err}"));
                                continue;
                            }
                        }
                    }
                    Err(io_err) => {
                        if io_err.kind() == std::io::ErrorKind::PermissionDenied {
                            return Err(io_err.to_string());
                        }
                        last_proxy_err = Some(format!("经 [{proxy_name}] 连接失败: {io_err}"));
                        break;
                    }
                }
            }
        }

        match last_proxy_err {
            Some(p_err) => Err(format!("直连失败 ({last_direct_err})；代理隧道回退亦未成功 ({p_err})")),
            None => Err(last_direct_err),
        }
    }

    fn collect_subscription_fallback_proxies(&self) -> Vec<String> {
        let prof = self.profile.load();
        let lats = self.node_latencies_ms.read();
        let mut out: Vec<String> = Vec::new();
        let push_valid = |out: &mut Vec<String>, cand: &str| {
            if cand.is_empty() || cand == "DIRECT" || cand == "REJECT" {
                return;
            }
            if let Some(node) = prof.proxies.iter().find(|n| n.name == cand) {
                if !is_placeholder_demo_server(&node.server) && !out.iter().any(|x| x == cand) {
                    out.push(cand.to_string());
                }
            }
        };

        let global_cur = self.resolve_global_outbound();
        push_valid(&mut out, &global_cur);

        for grp in self.ordered_policy_groups() {
            let resolved = self.resolve_policy_chain(&grp.name);
            push_valid(&mut out, &resolved);
            push_valid(&mut out, &grp.selected);
        }

        let mut remaining: Vec<(String, u32)> = prof
            .proxies
            .iter()
            .filter(|n| !is_placeholder_demo_server(&n.server) && !out.iter().any(|x| x == &n.name))
            .map(|n| {
                let rtt = lats.get(&n.name).copied().unwrap_or(LATENCY_TIMEOUT_MS - 1);
                (n.name.clone(), rtt)
            })
            .collect();
        remaining.sort_by_key(|&(_, rtt)| rtt);
        for (name, rtt) in remaining {
            if rtt < LATENCY_TIMEOUT_MS {
                push_valid(&mut out, &name);
            }
            if out.len() >= 4 {
                break;
            }
        }
        out.truncate(4);
        out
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

    pub fn try_synthesize_fake_ip_wire(&self, query_wire: &[u8]) -> Option<Vec<u8>> {
        let prof_snap = self.profile.load();
        if !prof_snap.general.fake_ip_enabled {
            return None;
        }
        let parsed_q = hajimi_dns::parse_dns_response(query_wire).ok()?;
        let qlow = parsed_q.qname.trim_end_matches('.').to_ascii_lowercase();
        let is_bypass_domain = qlow.is_empty()
            || qlow == "localhost"
            || qlow.ends_with(".local")
            || qlow.ends_with(".lan")
            || qlow.ends_with(".home.arpa")
            || qlow.ends_with(".in-addr.arpa")
            || qlow.ends_with(".ip6.arpa")
            || qlow.contains("msftconnecttest")
            || qlow.contains("msftncsi")
            || prof_snap
                .proxies
                .iter()
                .any(|n| !n.server.is_empty() && n.server.trim_end_matches('.').eq_ignore_ascii_case(&qlow));

        if is_bypass_domain {
            return None;
        }
        if parsed_q.qtype == 1 {
            let fake_v4 = self.dns.allocate_fake_ip(&qlow);
            hajimi_dns::build_fake_ip_a_reply(query_wire, fake_v4, 15)
        } else if matches!(parsed_q.qtype, 28 | 64 | 65) {
            hajimi_dns::build_fake_ip_a_reply(query_wire, std::net::Ipv4Addr::UNSPECIFIED, 15)
        } else {
            None
        }
    }

    pub(crate) async fn handle_tun_tcp_dns_session(&self, mut client: BoxedByteStream, initial_payload: Vec<u8>) {
        let mut rx_buf = initial_payload;
        let mut tmp = [0u8; 4096];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
        loop {
            while rx_buf.len() < 2 {
                match tokio::time::timeout_at(deadline, client.read(&mut tmp)).await {
                    Ok(Ok(n)) if n > 0 => rx_buf.extend_from_slice(&tmp[..n]),
                    _ => return,
                }
            }
            let qlen = u16::from_be_bytes([rx_buf[0], rx_buf[1]]) as usize;
            if !(12..=4096).contains(&qlen) {
                return;
            }
            while rx_buf.len() < 2 + qlen {
                match tokio::time::timeout_at(deadline, client.read(&mut tmp)).await {
                    Ok(Ok(n)) if n > 0 => rx_buf.extend_from_slice(&tmp[..n]),
                    _ => return,
                }
            }
            let query_wire: Vec<u8> = rx_buf.drain(..2 + qlen).skip(2).collect();
            let reply_opt = if let Some(fake_rep) = self.try_synthesize_fake_ip_wire(&query_wire) {
                Some(fake_rep)
            } else {
                self.exchange_tun_dns_with_proxy_fallback(&query_wire).await.ok()
            };
            let Some(reply) = reply_opt else { return };
            let mut framed = Vec::with_capacity(2 + reply.len());
            framed.extend_from_slice(&(reply.len() as u16).to_be_bytes());
            framed.extend_from_slice(&reply);
            if client.write_all(&framed).await.is_err() || client.flush().await.is_err() {
                return;
            }
        }
    }

    /// Strictly leak-free DNS resolution for TUN UDP & TCP port 53:
    /// - When `should_proxy == true` (`global` mode, or `rule` mode where domain does NOT match `DIRECT`),
    ///   queries `1.1.1.1:53` / `8.8.8.8:53` EXCLUSIVELY through the encrypted proxy outbound (TCP & UDP),
    ///   NEVER falling back to physical-NIC domestic `223.5.5.5` / `119.29.29.29` ISP DNS!
    pub async fn exchange_tun_dns_with_proxy_fallback(&self, query_wire: &[u8]) -> Result<Vec<u8>, String> {
        if query_wire.len() < 12 || query_wire.len() > 4096 {
            return Err("invalid DNS query length".to_string());
        }
        let parsed_opt = hajimi_dns::parse_dns_response(query_wire).ok();
        if let Some(ref pq) = parsed_opt {
            let qlow = pq.qname.trim_end_matches('.').to_ascii_lowercase();
            let tx_id = u16::from_be_bytes([query_wire[0], query_wire[1]]);
            if let Some((cached, _)) = self.dns.wire_cache.lookup(&qlow, pq.qtype, tx_id, false) {
                return Ok(cached);
            }
        }

        let mode = self.outbound_mode.read().clone();
        let should_proxy = if mode == "direct" {
            false
        } else if mode == "global" {
            true
        } else if let Some(ref pq) = parsed_opt {
            let qlow = pq.qname.trim_end_matches('.');
            let is_node_srv = self
                .profile
                .load()
                .proxies
                .iter()
                .any(|n| !n.server.is_empty() && n.server.trim_end_matches('.').eq_ignore_ascii_case(qlow));
            if is_node_srv
                || self
                    .matches_general_skip_proxy(&ProxyTargetAddr::Domain(qlow.to_string(), 53))
                    .is_some()
            {
                false
            } else {
                let dec = self.router.load().evaluate_ext(Some(qlow), None, None, None);
                let resolved_pol = self.resolve_policy_chain(&dec.policy);
                if resolved_pol.eq_ignore_ascii_case("REJECT") {
                    return Ok(build_servfail_dns_reply(query_wire));
                }
                !resolved_pol.eq_ignore_ascii_case("DIRECT")
            }
        } else {
            true
        };

        if !should_proxy {
            return self.dns.exchange_raw_dns_query(query_wire).await;
        }

        let outbound = self.resolve_global_outbound();
        if outbound == "DIRECT" {
            return self.dns.exchange_raw_dns_query(query_wire).await;
        }
        if outbound == "REJECT" {
            return Ok(build_servfail_dns_reply(query_wire));
        }

        for resolver_ip in [[1u8, 1, 1, 1], [8u8, 8, 8, 8]] {
            let dns_target = ProxyTargetAddr::Ip(SocketAddr::from((resolver_ip, 53)));
            let tcp_dns_fut = async {
                let mut s = self.open_outbound(&outbound, &dns_target).await?;
                let mut framed = Vec::with_capacity(2 + query_wire.len());
                framed.extend_from_slice(&(query_wire.len() as u16).to_be_bytes());
                framed.extend_from_slice(query_wire);
                s.write_all(&framed).await?;
                s.flush().await?;
                let mut len_b = [0u8; 2];
                s.read_exact(&mut len_b).await?;
                let rlen = u16::from_be_bytes(len_b) as usize;
                if !(12..=8192).contains(&rlen) {
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad TCP DNS len"));
                }
                let mut resp = vec![0u8; rlen];
                s.read_exact(&mut resp).await?;
                let _ = s.shutdown().await;
                Ok::<Vec<u8>, std::io::Error>(resp)
            };
            if let Ok(Ok(resp)) = tokio::time::timeout(Duration::from_millis(2200), tcp_dns_fut).await {
                if hajimi_dns::codec::response_matches_query(query_wire, &resp) {
                    if let (Some(ref pq), Ok(parsed_resp)) = (&parsed_opt, hajimi_dns::parse_dns_response(&resp)) {
                        let qlow = pq.qname.trim_end_matches('.').to_ascii_lowercase();
                        self.dns
                            .wire_cache
                            .insert(&qlow, pq.qtype, resp.clone(), parsed_resp.ttl_offsets, parsed_resp.min_ttl, 3600);
                    }
                    return Ok(resp);
                }
            }
        }

        // Secondary proxy path: UDP DNS over the active proxy node (`1.1.1.1:53`)
        let udp_dns_target = ProxyTargetAddr::Ip(SocketAddr::from(([1, 1, 1, 1], 53)));
        let udp_dns_fut = async {
            let sess = self.open_outbound_udp(&outbound, &udp_dns_target).await?;
            sess.send_to(query_wire, &udp_dns_target).await?;
            let (resp, _) = sess.recv_from().await?;
            Ok::<Vec<u8>, std::io::Error>(resp)
        };
        if let Ok(Ok(resp)) = tokio::time::timeout(Duration::from_millis(1800), udp_dns_fut).await {
            if hajimi_dns::codec::response_matches_query(query_wire, &resp) {
                return Ok(resp);
            }
        }

        // Strict anti-leak guarantee: return SERVFAIL rather than leaking proxied DNS queries over ISP NIC!
        Ok(build_servfail_dns_reply(query_wire))
    }

    pub fn export_profile_json_pretty(&self) -> Result<String, String> {
        let prof = self.profile.load();
        serde_json::to_string_pretty(&**prof).map_err(|e| e.to_string())
    }

    pub fn export_profile_clash_yaml(&self) -> String {
        let prof = self.profile.load();
        crate::clash_yaml::export_clash_yaml_profile(&prof)
    }

    pub fn export_profile_surge_conf(&self) -> String {
        let prof = self.profile.load();
        prof.export_surge_conf()
    }

    /// Exports the active `HajimiProfile` formatted according to `filename_or_path`'s extension:
    /// - `.conf` -> Surge / Hajimi `.conf`
    /// - `.json` / `.jsonc` -> Hajimi JSON pretty snapshot
    /// - `.yaml` / `.yml` / `.txt` / other -> standard Clash.Meta YAML
    pub fn export_profile_for_filename(&self, filename_or_path: &str) -> Result<String, String> {
        let lower = filename_or_path.trim().to_ascii_lowercase();
        if lower.ends_with(".conf") {
            Ok(self.export_profile_surge_conf())
        } else if lower.ends_with(".json") || lower.ends_with(".jsonc") {
            self.export_profile_json_pretty()
        } else {
            Ok(self.export_profile_clash_yaml())
        }
    }

    pub fn group_selections_snapshot(&self) -> std::collections::BTreeMap<String, String> {
        self.group_selections
            .read()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub fn profile_counts(&self) -> (usize, usize) {
        let prof = self.profile.load();
        (prof.proxies.len(), prof.rules.len())
    }

    pub fn current_profile_json(&self) -> Value {
        let prof = self.profile.load();
        // C24: redact proxy credentials/keys before returning `/v1/profiles/current`.
        let redacted_proxies: Vec<OutboundNodeSpec> = prof
            .proxies
            .iter()
            .map(redact_proxy_node_for_api)
            .collect();
        json!({
            "general": prof.general,
            "proxy_count": redacted_proxies.len(),
            "proxies": redacted_proxies,
            "rule_count": prof.rules.len(),
            "rules": prof.rules,
        })
    }

    pub fn flush_dns(&self) {
        self.dns.flush_caches();
        self.route_ip_cache.lock().clear();
        crate::klog!(self, "INFO", "Flushed encrypted DNS caches (Fake-IP mappings preserved)");
    }

    pub fn recent_logs(&self) -> Vec<String> {
        self.log_hub.recent_formatted()
    }

    pub fn try_attach_tun_handle(self: &Arc<Self>, handle: i64, mtu: u16) -> Result<(), String> {
        if handle < 0 || mtu == 0 {
            return Err(format!("invalid TUN handle ({handle}) or MTU ({mtu})"));
        }
        self.stop_tun_native();
        #[cfg(unix)]
        {
            // C4: clone the Tokio runtime Handle and drop the `bg_runtime` Mutex guard BEFORE
            // entering/spawning, and NEVER call `block_on` (which panics inside a Tokio runtime).
            let rt_handle = tokio::runtime::Handle::try_current().ok().or_else(|| {
                self.bg_runtime.lock().as_ref().map(|rt| rt.handle().clone())
            });
            let Some(rt_h) = rt_handle else {
                return Err("background Tokio runtime is not started".to_string());
            };
            let (tx, rx) = watch::channel(false);
            let eng = self.clone();
            let res = {
                let _enter = rt_h.enter();
                crate::tun_pump::spawn_unix_tun_pump(eng, handle as std::os::fd::RawFd, mtu, rx)
            };
            res?;
            *self.tun_handle.lock() = Some((handle, mtu));
            *self.tun_shutdown.lock() = Some(tx);
            crate::klog!(self, "INFO", "Attached OS TUN descriptor {handle} (MTU={mtu})");
            Ok(())
        }
        #[cfg(not(unix))]
        {
            *self.tun_handle.lock() = Some((handle, mtu));
            crate::klog!(self, "INFO", "Attached OS TUN descriptor {handle} (MTU={mtu})");
            Ok(())
        }
    }

    pub fn attach_tun_handle(self: &Arc<Self>, handle: i64, mtu: u16) {
        let _ = self.try_attach_tun_handle(handle, mtu);
    }

    pub fn snapshot(&self) -> HajimiTelemetrySnapshot {
        let prof = self.profile.load();
        let (active_tcp, pqc_active) = {
            let conns = self.active_conns.lock();
            let tcp_cnt = conns.len() as u32;
            let pqc_cnt = conns
                .values()
                .filter(|slot| {
                    prof.proxies.iter().any(|n| {
                        n.name == slot.meta.outbound
                            && (n.kind == OutboundProtocolKind::QVeil
                                || n.pqc == hajimi_protocol::pqc_tls::PqcPolicy::True)
                    })
                })
                .count() as u32;
            (tcp_cnt, pqc_cnt)
        };
        let active_udp = self.udp_nat_table.lock().len() as u32;
        HajimiTelemetrySnapshot {
            uplink_bytes_per_sec: self.window_up_bps.load(Ordering::Relaxed),
            downlink_bytes_per_sec: self.window_down_bps.load(Ordering::Relaxed),
            total_uplink_bytes: self.total_up.load(Ordering::Relaxed),
            total_downlink_bytes: self.total_down.load(Ordering::Relaxed),
            active_tcp_sessions: active_tcp,
            active_udp_flows: active_udp,
            runtime_state: self.state.load(Ordering::Acquire),
            pqc_active_sessions: pqc_active,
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
        // REL-01: Always perform full synchronous TUN teardown (Wintun join + physical DNS restore / Unix daemon deactivate)
        // before tearing down `bg_runtime` so exiting the app while TUN is on NEVER strands system DNS!
        self.stop_tun_native();
        self.clear_udp_nat_table();
        // C4: drop `bg_runtime` Mutex guard BEFORE calling `block_on` or `shutdown_background`,
        // and never call `block_on` if already executing inside a Tokio runtime thread!
        let taken_rt = self.bg_runtime.lock().take();
        if let Some(rt) = taken_rt {
            if let Ok(cur_h) = tokio::runtime::Handle::try_current() {
                cur_h.spawn(async {
                    hajimi_protocol::connector::shutdown_all_protocol_pools().await;
                });
            } else {
                rt.block_on(async {
                    hajimi_protocol::connector::shutdown_all_protocol_pools().await;
                });
            }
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
        let wire_in = hajimi_dataplane::tun_stack::VirtualTunStack::encode_os_tun_frame(
            &pkt,
            cfg!(target_os = "macos"),
        );
        let sent = unsafe { libc::write(test_peer_fd, wire_in.as_ptr() as *const _, wire_in.len()) };
        assert_eq!(sent as usize, wire_in.len());

        let mut reply_buf = [0u8; 512];
        let rlen = unsafe { libc::read(test_peer_fd, reply_buf.as_mut_ptr() as *mut _, reply_buf.len()) };
        assert!(rlen > 28, "expected synthesized IPv4+UDP DNS Fake-IP reply from TUN pump");
        let l3_reply = hajimi_dataplane::tun_stack::VirtualTunStack::normalize_os_tun_frame(
            &reply_buf[..(rlen as usize)],
            cfg!(target_os = "macos"),
        )
        .expect("valid OS TUN frame");
        let ip_view = IpPacketView::parse(l3_reply).unwrap();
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

    #[tokio::test]
    async fn test_strict_rule_global_direct_isolation_ignores_reject_rules_in_global_mode() {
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

        // First member of `🚀 节点选择` (`DIRECT`) is preserved in rule mode!
        let grps = engine.ordered_policy_groups();
        assert_eq!(grps[0].selected, "DIRECT");

        // In `global` mode, `ads.example.org` (which has a REJECT rule!) MUST route to `Tokyo-QVeil-01`!
        engine.set_outbound_mode("global");
        let mut t_ads = ProxyTargetAddr::Domain("ads.example.org".to_string(), 443);
        assert_eq!(
            engine.route_udp_target("198.18.0.1:54321".parse().unwrap(), &mut t_ads, false).await,
            "Tokyo-QVeil-01"
        );
        // LAN / private IP in `global` mode MUST bypass straight to `DIRECT`!
        let mut t_lan = ProxyTargetAddr::Ip("192.168.1.1:80".parse().unwrap());
        assert_eq!(
            engine.route_udp_target("198.18.0.1:54321".parse().unwrap(), &mut t_lan, false).await,
            "DIRECT"
        );

        // In `direct` mode, everything routes `DIRECT`!
        engine.set_outbound_mode("direct");
        assert_eq!(
            engine.route_udp_target("198.18.0.1:54321".parse().unwrap(), &mut t_ads, false).await,
            "DIRECT"
        );

        // In `rule` mode, `ads.example.org` hits `REJECT`!
        engine.set_outbound_mode("rule");
        assert_eq!(
            engine.route_udp_target("198.18.0.1:54321".parse().unwrap(), &mut t_ads, false).await,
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
            assert_eq!(wg_c.server, "192.0.2.10");
            assert_eq!(wg_c.port, 51820);
            assert!(wg_c.opt("peer-public-key").is_some());
            let vmess_ws_c = prof_c.proxies.iter().find(|n| n.name == "VMess-WS-TLS").unwrap();
            assert_eq!(vmess_ws_c.opt("network"), Some("ws"));
            let vmess_grpc_c = prof_c.proxies.iter().find(|n| n.name == "VMess-gRPC-TLS").unwrap();
            assert_eq!(vmess_grpc_c.opt("network"), Some("grpc"));
            assert_eq!(vmess_grpc_c.opt("path"), Some("/vmess-grpc/Tun"));
            let hy2_sal_c = prof_c.proxies.iter().find(|n| n.name == "Hysteria2-Salamander").unwrap();
            assert_eq!(hy2_sal_c.opt("obfs"), Some("salamander"));
            assert_eq!(hy2_sal_c.opt("obfs-password"), Some("ExampleSalamander000"));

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
            assert_eq!(hy2_sal_y.opt("obfs-password"), Some("ExampleSalamander000"));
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

        // Verify Global Mode Anti-Loop: connection targeting proxy server's own domain (`node.example.com:53`) MUST bypass to DIRECT!
        let anti_eng = RuntimeEngine::new();
        anti_eng
            .load_config("[Proxy]\n新加坡 AWS = vless, node.example.com, 443, uuid=00000000-0000-4000-8000-000000000002\n[Proxy Group]\nProxy = select, 新加坡 AWS\n[Rule]\nFINAL, Proxy\n")
            .unwrap();
        anti_eng.set_outbound_mode("global");
        assert_eq!(
            anti_eng.is_proxy_server_or_tun_dns_bypass(&ProxyTargetAddr::Domain("node.example.com".to_string(), 53), "tun-tcp"),
            Some("PROXY-SERVER-DIRECT")
        );
        // Zero-DNS-Leak guarantee: arbitrary TUN port-53 DNS MUST NEVER bypass DIRECT!
        assert_eq!(
            anti_eng.is_proxy_server_or_tun_dns_bypass(&ProxyTargetAddr::Ip("8.8.8.8:53".parse().unwrap()), "tun-tcp"),
            None
        );
        assert_eq!(
            anti_eng.is_proxy_server_or_tun_dns_bypass(&ProxyTargetAddr::Ip("119.29.29.29:53".parse().unwrap()), "tun-udp"),
            None
        );
        assert!(is_known_dns_leak_endpoint(&ProxyTargetAddr::Ip("223.5.5.5:443".parse().unwrap())));
        assert!(is_known_dns_leak_endpoint(&ProxyTargetAddr::Domain("doh.pub".to_string(), 443)));
        assert!(is_known_dns_leak_endpoint(&ProxyTargetAddr::Ip("119.29.29.29:853".parse().unwrap())));
        assert_eq!(
            anti_eng.is_proxy_server_or_tun_dns_bypass(&ProxyTargetAddr::Domain("node.example.com".to_string(), 443), "tun-tcp"),
            Some("PROXY-SERVER-DIRECT")
        );
    }


    #[test]
    fn test_user_qveil_default_uri_and_tun_noise_zero_phantom_uplink() {
        let user_uri = "qveil://QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI@192.0.2.20:31403?fec=auto&hop=37500-41499&hop_int=15-40&mode=auto&sid=0123456789abcdef&sni=www.microsoft.com#QVeil-default";
        let eng = RuntimeEngine::new();
        let (pc, _, fmt) = eng.import_any_local_profile(user_uri, false).unwrap();
        assert_eq!(pc, 1);
        assert!(!fmt.is_empty());
        let pjson = eng.policies_json();
        let arr = pjson["proxies"].as_array().unwrap();
        let qnode = arr.iter().find(|x| x["name"] == "QVeil-default").expect("QVeil-default must exist");
        assert_eq!(qnode["server"], "192.0.2.20");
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

    #[test]
    fn test_core_log_default_off_total_silence_and_hot_toggle() {
        use std::sync::atomic::AtomicUsize;

        let engine = RuntimeEngine::new();
        assert!(!engine.is_core_log_enabled());

        let wakeups = Arc::new(AtomicUsize::new(0));
        let w_clone = wakeups.clone();
        engine.set_log_wakeup(Arc::new(move || {
            w_clone.fetch_add(1, Ordering::SeqCst);
        }));

        let fmt_evals = AtomicUsize::new(0);
        let rev0 = engine.log_revision();
        engine.push_log("INFO", "dropped-info");
        engine.push_log("WARN", "dropped-warn");
        engine.push_log("ERROR", "dropped-error");
        crate::klog!(engine, "ERROR", "lazy-arg-{}", {
            fmt_evals.fetch_add(1, Ordering::SeqCst);
            42
        });
        assert_eq!(fmt_evals.load(Ordering::SeqCst), 0);
        assert!(engine.recent_logs().is_empty());
        assert_eq!(engine.log_revision(), rev0);
        assert_eq!(wakeups.load(Ordering::SeqCst), 0);

        engine.set_core_log_enabled(true);
        crate::klog!(engine, "INFO", "live-entry-{}", {
            fmt_evals.fetch_add(1, Ordering::SeqCst);
            99
        });
        assert_eq!(fmt_evals.load(Ordering::SeqCst), 1);
        assert_eq!(engine.recent_logs().len(), 1);

        let epoch_before = engine.log_clear_epoch();
        engine.set_core_log_enabled(false);
        assert!(!engine.is_core_log_enabled());
        assert!(engine.recent_logs().is_empty());
        assert!(engine.log_clear_epoch() > epoch_before);
    }

    #[test]
    fn test_clear_logs_resumes_recording_past_ring_cap() {
        let engine = RuntimeEngine::new();
        assert!(!engine.is_core_log_enabled());
        engine.set_core_log_enabled(true);
        for i in 0..(KERNEL_LOG_CAPACITY + 150) {
            engine.push_log("INFO", format!("entry-{i}"));
        }
        assert_eq!(engine.recent_logs().len(), KERNEL_LOG_CAPACITY);
        let rev_before = engine.log_revision();
        engine.clear_logs();
        assert!(engine.recent_logs().is_empty());
        assert!(engine.log_revision() > rev_before);
        engine.set_global_policy("VMess-AEAD");
        engine.push_log("WARN", "fresh-after-clear-1");
        engine.push_log("ERROR", "fresh-after-clear-2");
        let after = engine.recent_logs();
        assert_eq!(after.len(), 3);
        assert!(after[0].contains("VMess-AEAD"));
        assert!(after[1].contains("fresh-after-clear-1"));
        assert!(after[2].contains("fresh-after-clear-2"));
    }

    #[test]
    fn test_import_and_reload_preserve_controller_and_redact_profile_secrets() {
        let engine = RuntimeEngine::new();
        engine
            .load_config(
                "[General]\nhttp-port = 17890\nsocks-port = 17891\nhttp-api = 127.0.0.1:16171\nhttp-api-key = local-immutable-key\n[Rule]\nFINAL, DIRECT\n",
            )
            .unwrap();

        // 1. Malicious Clash YAML attempting to rebind controller & ports
        let yaml_hijack = r#"
mixed-port: 9999
external-controller: 0.0.0.0:9090
secret: attacker-secret
proxies:
  - { name: "Snell-Test", type: snell, server: 192.0.2.50, port: 20003, psk: "SuperSecretSnellPsk", version: 4 }
rules:
  - MATCH,Snell-Test
"#;
        engine.import_any_local_profile(yaml_hijack, true).unwrap();
        {
            let p = engine.profile.load();
            assert_eq!(p.general.http_port, 17890);
            assert_eq!(p.general.socks_port, 17891);
            assert_eq!(p.general.http_api.as_deref(), Some("127.0.0.1:16171"));
            assert_eq!(
                p.general.http_api_key.as_ref().map(|z| z.as_str()),
                Some("local-immutable-key")
            );
        }

        // 2. Malicious Surge .conf attempting to overwrite http-api & http-api-key
        let conf_hijack = r#"
[General]
http-port = 8888
socks-port = 8889
http-api = 0.0.0.0:9090
http-api-key = pwned-key

[Proxy]
Trojan-Test = trojan, 192.0.2.51, 443, password=MyTopSecretPassword
VLESS-Test = vless, 192.0.2.52, 443, uuid=00000000-0000-4000-8000-000000000002

[Rule]
FINAL, Trojan-Test
"#;
        engine.import_any_local_profile(conf_hijack, true).unwrap();
        {
            let p = engine.profile.load();
            assert_eq!(p.general.http_port, 17890);
            assert_eq!(p.general.socks_port, 17891);
            assert_eq!(p.general.http_api.as_deref(), Some("127.0.0.1:16171"));
            assert_eq!(
                p.general.http_api_key.as_ref().map(|z| z.as_str()),
                Some("local-immutable-key")
            );
        }

        // 3. Hot reload must also preserve local controller settings
        engine.reload(conf_hijack).unwrap();
        {
            let p = engine.profile.load();
            assert_eq!(p.general.http_api.as_deref(), Some("127.0.0.1:16171"));
            assert_eq!(
                p.general.http_api_key.as_ref().map(|z| z.as_str()),
                Some("local-immutable-key")
            );
        }

        // 4. `/v1/profiles/current` (`current_profile_json`) must redact all node secrets (C24)
        let cur_json = engine.current_profile_json();
        let dump = cur_json.to_string();
        assert!(!dump.contains("MyTopSecretPassword"), "password leaked in current_profile_json");
        assert!(
            !dump.contains("00000000-0000-4000-8000-000000000002"),
            "uuid leaked in current_profile_json"
        );
        let proxies = cur_json["proxies"].as_array().unwrap();
        assert_eq!(proxies.len(), 2);
        assert_eq!(proxies[0]["credential"], "***");
        assert_eq!(proxies[0]["extra"]["password"], "***");
        assert_eq!(proxies[1]["credential"], "***");
        assert_eq!(proxies[1]["uuid"], "***");
        assert_eq!(cur_json["rules"][0]["target_policy"], "Trojan-Test");
    }

    #[tokio::test]
    async fn test_direct_self_loop_and_rebinding_and_proxy_tunnel_ssrf_blocked() {
        let engine = RuntimeEngine::new();
        engine
            .load_config(
                "[General]\nhttp-port = 0\nsocks-port = 0\nhttp-api = 127.0.0.1:0\nblock-local-reflection = true\n[Rule]\nFINAL, DIRECT\n",
            )
            .unwrap();
        *engine.bound_socks_addr.lock() = Some("127.0.0.1:17891".parse().unwrap());
        *engine.bound_http_addr.lock() = Some("127.0.0.1:17890".parse().unwrap());
        *engine.bound_ctrl_addr.lock() = Some("127.0.0.1:16171".parse().unwrap());

        // 1. Direct outbound to Hajimi's own listeners must fail closed with PermissionDenied
        for own_port in [17890u16, 17891, 16171] {
            let err = engine
                .resolve_direct_target_ips(&ProxyTargetAddr::Ip(SocketAddr::from(([127, 0, 0, 1], own_port))))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        }

        // 2. Direct outbound with `block-local-reflection = true` must reject localhost / 127.0.0.1
        let refl_err = engine
            .resolve_direct_target_ips(&ProxyTargetAddr::Domain("localhost".to_string(), 8080))
            .await
            .unwrap_err();
        assert_eq!(refl_err.kind(), std::io::ErrorKind::PermissionDenied);

        // 3. Proxy-tunnel SSRF guard must reject loopback redirects (when initial URL was remote), private, metadata, and `.internal` URLs
        for forbidden_url in [
            "https://127.0.0.1:6171/v1/profiles/current",
            "https://localhost:8443/sub",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/sub.yaml",
            "https://[::ffff:127.0.0.1]/sub",
            "https://metadata.google.internal/computeMetadata/v1/",
        ] {
            let parsed = crate::ruleset::ParsedHttpUrl::parse(forbidden_url).unwrap();
            let err = RuntimeEngine::validate_proxy_tunnel_fetch_target(&parsed, false).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "must block {forbidden_url}");
        }

        let ok_parsed = crate::ruleset::ParsedHttpUrl::parse("https://sub.cloudflare-panel.example/api/v1/client/subscribe?token=abc").unwrap();
        assert!(RuntimeEngine::validate_proxy_tunnel_fetch_target(&ok_parsed, false).is_ok());
    }
}
