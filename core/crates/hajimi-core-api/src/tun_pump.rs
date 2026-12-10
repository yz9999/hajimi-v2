//! Real User-Space Virtual TUN Packet Pump (`VirtualTunStack` <-> `RuntimeEngine`).
//! Handles intercepted port-53 DNS queries via `FakeIpPool` (`198.18.0.0/15`), ICMPv4 Echo,
//! and transparent `smoltcp` virtual TCP stream splicing into `RuntimeEngine::handle_inbound_session`.
//!
//! Performance & Leak Hardening (v0.7.0):
//! - Batched L3 packet ingestion (`queue_l3_packet` up to 128 packets + single `poll_stack` & `process_stack_events`)
//! - `TunBackplaneCmd::Abort` sends instant TCP `RST` and frees `SocketSet` memory on failed outbound dials
//! - Periodic 250ms housekeeping `poll_stack` guarantees closing/half-open sockets reap to 0 even when idle

use crate::RuntimeEngine;
use hajimi_dataplane::tun_stack::{TunDnsIntercept, VirtualTcpEvent, VirtualTunStack};
use hajimi_protocol::{InboundRequestContext, ProxyTargetAddr};
use parking_lot::Mutex as SyncMutex;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

/// Computes lowercase hex-encoded SHA-256 digest of `bytes`.
pub fn sha256_hex_lower(bytes: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Pinned official Wintun 0.14.1 `wintun.dll` SHA-256 hash for the target CPU architecture (P0-3).
pub fn expected_wintun_sha256_hex() -> Option<&'static str> {
    #[cfg(target_arch = "x86_64")]
    {
        Some("e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce")
    }
    #[cfg(target_arch = "aarch64")]
    {
        Some("f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80")
    }
    #[cfg(target_arch = "x86")]
    {
        Some("d694fa46ab4cfebcb2632d094c7aa97278eef2f8052438621766d863ae98a931")
    }
    #[cfg(target_arch = "arm")]
    {
        Some("daad267411ecdc70a0535e274d2c3e9da3d0084bdac7662cb8424dd4a031b4d9")
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "x86",
        target_arch = "arm"
    )))]
    {
        None
    }
}

const MAX_FLOW_DOWNLINK_INFLIGHT: usize = 1024 * 1024;
const MAX_FLOW_UPLINK_OVERFLOW_BYTES: usize = 2 * 1024 * 1024;

pub struct TunDownlinkFlowCtrl {
    queued_bytes: AtomicUsize,
    writer_waker: SyncMutex<Option<Waker>>,
}

impl TunDownlinkFlowCtrl {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            queued_bytes: AtomicUsize::new(0),
            writer_waker: SyncMutex::new(None),
        })
    }

    pub fn release(&self, drained: usize) {
        let mut cur = self.queued_bytes.load(AtomicOrdering::Relaxed);
        let next = loop {
            let candidate = cur.saturating_sub(drained);
            match self.queued_bytes.compare_exchange_weak(
                cur,
                candidate,
                AtomicOrdering::AcqRel,
                AtomicOrdering::Acquire,
            ) {
                Ok(_) => break candidate,
                Err(actual) => cur = actual,
            }
        };
        // PERF-03.1: Wake the parked writer once `queued_bytes` drops below the 75% low-watermark
        // (`< MAX_FLOW_DOWNLINK_INFLIGHT`) so `poll_write` always succeeds when woken and never deadlocks.
        if next <= (MAX_FLOW_DOWNLINK_INFLIGHT * 3) / 4 {
            if let Some(w) = self.writer_waker.lock().take() {
                w.wake();
            }
        }
    }
}

pub struct FlowPumpSlot {
    pub tx: mpsc::Sender<Option<Vec<u8>>>,
    pub overflow: VecDeque<Option<Vec<u8>>>,
    pub overflow_bytes: usize,
    pub fc: Arc<TunDownlinkFlowCtrl>,
}

pub enum TunBackplaneCmd {
    Write { flow_id: u64, data: Vec<u8> },
    Close { flow_id: u64 },
    Abort { flow_id: u64 },
    UdpReply {
        remote_src: std::net::SocketAddr,
        client_dst: std::net::SocketAddr,
        payload: Vec<u8>,
    },
    DnsReply {
        intercept: TunDnsIntercept,
        reply_wire: Vec<u8>,
    },
}

/// Adapts a `VirtualTunStack` virtual TCP flow into an `AsyncRead + AsyncWrite` stream
/// consumable by `RuntimeEngine::handle_inbound_session`.
pub struct VirtualTunTcpStream {
    flow_id: u64,
    rx: mpsc::Receiver<Option<Vec<u8>>>,
    tx_cmd: mpsc::UnboundedSender<TunBackplaneCmd>,
    fc: Arc<TunDownlinkFlowCtrl>,
    read_stash: Vec<u8>,
    read_pos: usize,
    eof: bool,
    graceful_closed: bool,
}

impl VirtualTunTcpStream {
    pub fn new(
        flow_id: u64,
        rx: mpsc::Receiver<Option<Vec<u8>>>,
        tx_cmd: mpsc::UnboundedSender<TunBackplaneCmd>,
        fc: Arc<TunDownlinkFlowCtrl>,
    ) -> Self {
        Self {
            flow_id,
            rx,
            tx_cmd,
            fc,
            read_stash: Vec::new(),
            read_pos: 0,
            eof: false,
            graceful_closed: false,
        }
    }
}

impl AsyncRead for VirtualTunTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        if self.read_pos < self.read_stash.len() {
            let avail = &self.read_stash[self.read_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.read_pos += n;
            if self.read_pos >= self.read_stash.len() {
                self.read_stash.clear();
                self.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }

        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(Some(chunk))) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.read_stash = chunk;
                    self.read_pos = n;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(None)) | Poll::Ready(None) => {
                self.eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for VirtualTunTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.fc.queued_bytes.load(AtomicOrdering::Acquire) >= MAX_FLOW_DOWNLINK_INFLIGHT {
            *self.fc.writer_waker.lock() = Some(cx.waker().clone());
            if self.fc.queued_bytes.load(AtomicOrdering::Acquire) >= MAX_FLOW_DOWNLINK_INFLIGHT {
                return Poll::Pending;
            }
        }
        let take = buf.len().min(64 * 1024);
        self.fc.queued_bytes.fetch_add(take, AtomicOrdering::AcqRel);
        if self
            .tx_cmd
            .send(TunBackplaneCmd::Write {
                flow_id: self.flow_id,
                data: buf[..take].to_vec(),
            })
            .is_err()
        {
            self.fc.release(take);
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "TUN stack closed")));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.graceful_closed = true;
        let _ = self.tx_cmd.send(TunBackplaneCmd::Close {
            flow_id: self.flow_id,
        });
        Poll::Ready(Ok(()))
    }
}

impl Drop for VirtualTunTcpStream {
    fn drop(&mut self) {
        if !self.graceful_closed {
            // Abrupt drop (e.g. outbound dial failed or connection killed): send instant TCP RST & free SocketSet!
            let _ = self.tx_cmd.send(TunBackplaneCmd::Abort {
                flow_id: self.flow_id,
            });
        }
    }
}

fn flush_uplink_overflows(
    stack: &mut VirtualTunStack,
    flow_senders: &mut HashMap<u64, FlowPumpSlot>,
) {
    let mut finished = Vec::new();
    for (&fid, slot) in flow_senders.iter_mut() {
        while let Some(front) = slot.overflow.pop_front() {
            let item_len = front.as_ref().map(|v| v.len()).unwrap_or(0);
            let is_eof = front.is_none();
            match slot.tx.try_send(front) {
                Ok(()) => {
                    slot.overflow_bytes = slot.overflow_bytes.saturating_sub(item_len);
                    if is_eof {
                        finished.push(fid);
                        break;
                    }
                }
                Err(mpsc::error::TrySendError::Full(returned)) => {
                    slot.overflow.push_front(returned);
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    slot.overflow_bytes = 0;
                    finished.push(fid);
                    break;
                }
            }
        }
        if slot.overflow.is_empty() {
            slot.overflow_bytes = 0;
            stack.set_flow_uplink_paused(fid, false);
        }
    }
    for fid in finished {
        flow_senders.remove(&fid);
    }
}

fn sync_downlink_credits(
    stack: &mut VirtualTunStack,
    flow_senders: &HashMap<u64, FlowPumpSlot>,
) {
    while let Some((fid, bytes)) = stack.pop_tx_drained() {
        if let Some(slot) = flow_senders.get(&fid) {
            slot.fc.release(bytes);
        }
    }
}

pub fn process_stack_events(
    engine: &Arc<RuntimeEngine>,
    stack: &mut VirtualTunStack,
    flow_senders: &mut HashMap<u64, FlowPumpSlot>,
    cmd_tx: &mpsc::UnboundedSender<TunBackplaneCmd>,
) {
    sync_downlink_credits(stack, flow_senders);
    flush_uplink_overflows(stack, flow_senders);

    while let Some(intercept) = stack.pop_dns_intercept() {
        if let Some(reply_wire) = engine.try_synthesize_fake_ip_wire(&intercept.dns_query_wire) {
            stack.inject_dns_udp_response(&intercept, &reply_wire);
            continue;
        }
        let eng = engine.clone();
        let d_tx = cmd_tx.clone();
        tokio::spawn(async move {
            if let Ok(reply_wire) = eng.exchange_tun_dns_with_proxy_fallback(&intercept.dns_query_wire).await {
                let _ = d_tx.send(TunBackplaneCmd::DnsReply { intercept, reply_wire });
            }
        });
    }

    while let Some(udp_int) = stack.pop_udp_intercept() {
        let eng = engine.clone();
        let reply_tx = cmd_tx.clone();
        tokio::spawn(async move {
            eng.relay_tun_udp_packet(udp_int.client_addr, udp_int.target_addr, udp_int.payload, reply_tx)
                .await;
        });
    }

    while let Some(ev) = stack.pop_tcp_event() {
        match ev {
            VirtualTcpEvent::Accepted {
                flow_id,
                client_addr,
                target_addr,
            } => {
                let (data_tx, data_rx) = mpsc::channel(512);
                let fc = TunDownlinkFlowCtrl::new();
                flow_senders.insert(
                    flow_id,
                    FlowPumpSlot {
                        tx: data_tx,
                        overflow: VecDeque::new(),
                        overflow_bytes: 0,
                        fc: fc.clone(),
                    },
                );
                let vstream = VirtualTunTcpStream::new(flow_id, data_rx, cmd_tx.clone(), fc);
                let ctx = InboundRequestContext {
                    inbound_proto: "tun-tcp",
                    client_addr,
                    target: ProxyTargetAddr::Ip(target_addr),
                    initial_payload: Vec::new(),
                };
                let eng = engine.clone();
                tokio::spawn(async move {
                    eng.handle_inbound_session(ctx, Box::new(vstream)).await;
                });
            }
            VirtualTcpEvent::InboundData { flow_id, payload } => {
                let mut abort_overflow = false;
                if let Some(slot) = flow_senders.get_mut(&flow_id) {
                    if !slot.overflow.is_empty() {
                        if slot.overflow_bytes + payload.len() <= MAX_FLOW_UPLINK_OVERFLOW_BYTES {
                            slot.overflow_bytes += payload.len();
                            slot.overflow.push_back(Some(payload));
                            stack.set_flow_uplink_paused(flow_id, true);
                        } else {
                            abort_overflow = true;
                        }
                    } else if let Err(mpsc::error::TrySendError::Full(item)) = slot.tx.try_send(Some(payload)) {
                        let ilen = item.as_ref().map(|v| v.len()).unwrap_or(0);
                        slot.overflow_bytes += ilen;
                        slot.overflow.push_back(item);
                        stack.set_flow_uplink_paused(flow_id, true);
                    }
                }
                if abort_overflow {
                    if let Some(slot) = flow_senders.remove(&flow_id) {
                        slot.fc.release(MAX_FLOW_DOWNLINK_INFLIGHT * 2);
                    }
                    let _ = cmd_tx.send(TunBackplaneCmd::Abort { flow_id });
                }
            }
            VirtualTcpEvent::PeerClosed { flow_id } => {
                if let Some(mut slot) = flow_senders.remove(&flow_id) {
                    slot.fc.release(MAX_FLOW_DOWNLINK_INFLIGHT);
                    if slot.overflow.is_empty() && slot.tx.try_send(None).is_ok() {
                        // delivered cleanly
                    } else {
                        slot.overflow.push_back(None);
                        flow_senders.insert(flow_id, slot);
                    }
                }
            }
        }
    }
}

/// Applies one `TunBackplaneCmd` WITHOUT running an O(N_flows) `poll_stack` per command!
/// Returns `true` when `stack.poll_stack(now_ms)` must be executed once after draining the command batch.
fn apply_backplane_cmd_batched(
    cmd: TunBackplaneCmd,
    stack: &mut VirtualTunStack,
    flow_senders: &mut HashMap<u64, FlowPumpSlot>,
    now_ms: i64,
) -> bool {
    match cmd {
        TunBackplaneCmd::Write { flow_id, data } => stack.queue_virtual_tcp_write(flow_id, &data, now_ms),
        TunBackplaneCmd::Close { flow_id } => {
            if let Some(slot) = flow_senders.remove(&flow_id) {
                slot.fc.release(MAX_FLOW_DOWNLINK_INFLIGHT * 2);
            }
            stack.queue_virtual_tcp_close(flow_id, now_ms)
        }
        TunBackplaneCmd::Abort { flow_id } => {
            if let Some(slot) = flow_senders.remove(&flow_id) {
                slot.fc.release(MAX_FLOW_DOWNLINK_INFLIGHT * 2);
            }
            stack.abort_virtual_tcp(flow_id, now_ms);
            false
        }
        TunBackplaneCmd::UdpReply {
            remote_src,
            client_dst,
            payload,
        } => {
            stack.inject_udp_response(remote_src, client_dst, &payload);
            false
        }
        TunBackplaneCmd::DnsReply {
            intercept,
            reply_wire,
        } => {
            stack.inject_dns_udp_response(&intercept, &reply_wire);
            false
        }
    }
}

#[cfg(unix)]
pub mod unix_fd_pump {
    use super::*;
    use parking_lot::Mutex;
    use std::ffi::CString;
    use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
    use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
    use std::process::Command;
    use std::time::{Duration, Instant};
    use tokio::io::unix::AsyncFd;
    use tokio::sync::watch;

    #[cfg(target_os = "macos")]
    const MACOS_SPLIT_ROUTES: &[&str] = &[
        "1.0.0.0/8",
        "2.0.0.0/7",
        "4.0.0.0/6",
        "8.0.0.0/5",
        "16.0.0.0/4",
        "32.0.0.0/3",
        "64.0.0.0/2",
        "128.0.0.0/1",
        "198.18.0.0/15",
    ];

    #[derive(Default)]
    struct UnixTunActiveState {
        used_daemon: bool,
        daemon_sock: String,
        ifname: String,
        #[cfg(target_os = "macos")]
        macos_dns_backup: Vec<(String, Vec<String>)>,
    }

    static UNIX_TUN_STATE: std::sync::OnceLock<Mutex<Option<UnixTunActiveState>>> = std::sync::OnceLock::new();

    fn state_slot() -> &'static Mutex<Option<UnixTunActiveState>> {
        UNIX_TUN_STATE.get_or_init(|| Mutex::new(None))
    }

    struct NonBlockingTunFd(OwnedFd);

    impl AsRawFd for NonBlockingTunFd {
        fn as_raw_fd(&self) -> RawFd {
            self.0.as_raw_fd()
        }
    }

    impl AsFd for NonBlockingTunFd {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.0.as_fd()
        }
    }

    pub fn detect_unix_physical_binding() -> (u32, Option<Ipv4Addr>) {
        let mut phys_v4: Option<Ipv4Addr> = None;
        for probe in ["223.5.5.5:53", "119.29.29.29:53", "1.1.1.1:53", "8.8.8.8:53"] {
            if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
                if sock.connect(probe).is_ok() {
                    if let Ok(SocketAddr::V4(local_v4)) = sock.local_addr() {
                        let ip = *local_v4.ip();
                        let o = ip.octets();
                        if !ip.is_unspecified()
                            && !ip.is_loopback()
                            && !ip.is_link_local()
                            && !(o[0] == 198 && (o[1] == 18 || o[1] == 19))
                        {
                            phys_v4 = Some(ip);
                            break;
                        }
                    }
                }
            }
        }

        let mut phys_idx: u32 = 0;
        #[cfg(target_os = "linux")]
        {
            if let Ok(rt_txt) = std::fs::read_to_string("/proc/net/route") {
                for line in rt_txt.lines().skip(1) {
                    let cols: Vec<&str> = line.split_whitespace().collect();
                    if cols.len() >= 2 && cols[1] == "00000000" && !cols[0].starts_with("hajimi") && !cols[0].starts_with("tun") {
                        if let Ok(cs) = CString::new(cols[0]) {
                            let idx = unsafe { libc::if_nametoindex(cs.as_ptr()) };
                            if idx != 0 {
                                phys_idx = idx;
                                break;
                            }
                        }
                    }
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            if let Ok(out) = Command::new("/sbin/route").args(["-n", "get", "default"]).output() {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    let trimmed = line.trim();
                    if let Some(rest) = trimmed.strip_prefix("interface:") {
                        let iface = rest.trim();
                        if !iface.is_empty() && !iface.starts_with("utun") {
                            if let Ok(cs) = CString::new(iface) {
                                let idx = unsafe { libc::if_nametoindex(cs.as_ptr()) };
                                if idx != 0 {
                                    phys_idx = idx;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }

        (phys_idx, phys_v4)
    }

    #[cfg(target_os = "linux")]
    fn try_open_linux_tun_direct(ifname: &str, mtu: u16, dns_ip: &str, phys_v4: Option<Ipv4Addr>) -> Result<(RawFd, String), String> {
        unsafe {
            const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
            const IFF_TUN: libc::c_short = 0x0001;
            const IFF_NO_PI: libc::c_short = 0x1000;

            #[repr(C)]
            struct IfReq {
                ifr_name: [u8; 16],
                ifr_flags: libc::c_short,
                _pad: [u8; 22],
            }

            let fd = libc::open(b"/dev/net/tun\0".as_ptr() as *const libc::c_char, libc::O_RDWR | libc::O_CLOEXEC);
            if fd < 0 {
                return Err(format!("open(/dev/net/tun) failed: {}", io::Error::last_os_error()));
            }
            let mut ifr = IfReq {
                ifr_name: [0u8; 16],
                ifr_flags: IFF_TUN | IFF_NO_PI,
                _pad: [0u8; 22],
            };
            let nb = ifname.as_bytes();
            let clen = nb.len().min(15);
            ifr.ifr_name[..clen].copy_from_slice(&nb[..clen]);
            if libc::ioctl(fd, TUNSETIFF as libc::Ioctl, &mut ifr as *mut IfReq) < 0 {
                let err = io::Error::last_os_error();
                libc::close(fd);
                return Err(format!("ioctl(TUNSETIFF) failed: {err}"));
            }
            let nul = ifr.ifr_name.iter().position(|&b| b == 0).unwrap_or(16);
            let actual_if = String::from_utf8_lossy(&ifr.ifr_name[..nul]).into_owned();

            let addr_ok = Command::new("ip")
                .args(["addr", "replace", "198.18.0.1/15", "dev", &actual_if])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !addr_ok {
                libc::close(fd);
                return Err("ip addr replace 失败（缺少 CAP_NET_ADMIN 路由权限）".to_string());
            }
            let _ = Command::new("ip")
                .args(["link", "set", "dev", &actual_if, "mtu", &mtu.to_string(), "up"])
                .status();

            for prio in ["9000", "8995", "8990", "8988"] {
                while Command::new("ip")
                    .args(["rule", "del", "priority", prio])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
                {}
            }
            let _ = Command::new("ip")
                .args(["rule", "add", "lookup", "main", "suppress_prefixlength", "0", "priority", "8988"])
                .status();
            let sport_ok = Command::new("ip")
                .args(["rule", "add", "sport", "28672-29695", "lookup", "main", "priority", "8990"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !sport_ok {
                if let Some(v4) = phys_v4 {
                    let src = format!("{v4}/32");
                    let _ = Command::new("ip")
                        .args(["rule", "add", "from", &src, "lookup", "main", "priority", "8990"])
                        .status();
                }
            }
            let _ = Command::new("ip")
                .args(["rule", "add", "fwmark", "0x1a71", "lookup", "main", "priority", "8995"])
                .status();
            let _ = Command::new("ip")
                .args(["-6", "addr", "replace", "fd00:1a71::1/126", "dev", &actual_if])
                .status();
            let _ = Command::new("ip")
                .args(["route", "replace", "default", "dev", &actual_if, "table", "2026"])
                .status();
            let _ = Command::new("ip")
                .args(["-6", "route", "replace", "default", "dev", &actual_if, "table", "2026"])
                .status();
            let _ = Command::new("ip")
                .args(["rule", "add", "not", "fwmark", "0x1a71", "lookup", "2026", "priority", "9000"])
                .status();
            for prio6 in ["9000", "8995", "8990", "8988"] {
                while Command::new("ip")
                    .args(["-6", "rule", "del", "priority", prio6])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
                {}
            }
            let _ = Command::new("ip")
                .args(["-6", "rule", "add", "lookup", "main", "suppress_prefixlength", "0", "priority", "8988"])
                .status();
            let _ = Command::new("ip")
                .args(["-6", "rule", "add", "sport", "28672-29695", "lookup", "main", "priority", "8990"])
                .status();
            let _ = Command::new("ip")
                .args(["-6", "rule", "add", "fwmark", "0x1a71", "lookup", "main", "priority", "8995"])
                .status();
            let _ = Command::new("ip")
                .args(["-6", "rule", "add", "not", "fwmark", "0x1a71", "lookup", "2026", "priority", "9000"])
                .status();
            let _ = Command::new("resolvectl")
                .args(["dns", &actual_if, dns_ip, "fd00:1a71::2"])
                .status();
            let _ = Command::new("resolvectl").args(["domain", &actual_if, "~."]).status();

            Ok((fd, actual_if))
        }
    }

    #[cfg(target_os = "macos")]
    fn try_open_macos_utun_direct(mtu: u16, dns_ip: &str) -> Result<(RawFd, String, Vec<(String, Vec<String>)>), String> {
        if unsafe { libc::geteuid() } != 0 {
            return Err("macOS utun direct creation requires root".to_string());
        }
        unsafe {
            const PF_SYSTEM: i32 = 32;
            const SYSPROTO_CONTROL: i32 = 2;
            const AF_SYS_CONTROL: u16 = 2;
            const UTUN_OPT_IFNAME: i32 = 2;
            const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03;

            #[repr(C)]
            struct CtlInfo {
                ctl_id: u32,
                ctl_name: [u8; 96],
            }

            #[repr(C)]
            struct SockaddrCtl {
                sc_len: u8,
                sc_family: u8,
                ss_sysaddr: u16,
                sc_id: u32,
                sc_unit: u32,
                sc_reserved: [u32; 5],
            }

            let fd = libc::socket(PF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL);
            if fd < 0 {
                return Err(format!("socket(PF_SYSTEM) failed: {}", io::Error::last_os_error()));
            }
            let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            let mut info = CtlInfo {
                ctl_id: 0,
                ctl_name: [0u8; 96],
            };
            let cname = b"com.apple.net.utun_control";
            info.ctl_name[..cname.len()].copy_from_slice(cname);
            if libc::ioctl(fd, CTLIOCGINFO, &mut info as *mut CtlInfo) < 0 {
                let err = io::Error::last_os_error();
                libc::close(fd);
                return Err(format!("ioctl(CTLIOCGINFO) failed: {err}"));
            }
            let addr = SockaddrCtl {
                sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
                sc_family: 32u8,
                ss_sysaddr: AF_SYS_CONTROL,
                sc_id: info.ctl_id,
                sc_unit: 0,
                sc_reserved: [0; 5],
            };
            if libc::connect(
                fd,
                &addr as *const SockaddrCtl as *const libc::sockaddr,
                std::mem::size_of::<SockaddrCtl>() as u32,
            ) < 0
            {
                let err = io::Error::last_os_error();
                libc::close(fd);
                return Err(format!("connect(utun_control) failed: {err}"));
            }
            let mut ifname_buf = [0u8; 32];
            let mut ifname_len: libc::socklen_t = ifname_buf.len() as u32;
            if libc::getsockopt(
                fd,
                SYSPROTO_CONTROL,
                UTUN_OPT_IFNAME,
                ifname_buf.as_mut_ptr() as *mut libc::c_void,
                &mut ifname_len,
            ) < 0
            {
                libc::close(fd);
                return Err("getsockopt(UTUN_OPT_IFNAME) failed".to_string());
            }
            let nul = ifname_buf.iter().position(|&b| b == 0).unwrap_or(ifname_len as usize);
            let utun_name = String::from_utf8_lossy(&ifname_buf[..nul]).into_owned();

            let _ = Command::new("/sbin/ifconfig")
                .args([
                    &utun_name,
                    "inet",
                    "198.18.0.1",
                    "198.18.0.1",
                    "netmask",
                    "255.254.0.0",
                    "mtu",
                    &mtu.to_string(),
                    "up",
                ])
                .status();
            let _ = Command::new("/sbin/ifconfig")
                .args([&utun_name, "inet6", "fd00:1a71::1", "prefixlen", "126", "up"])
                .status();
            for &net in MACOS_SPLIT_ROUTES {
                let _ = Command::new("/sbin/route")
                    .args(["-n", "add", "-net", net, "-interface", &utun_name])
                    .status();
            }
            for net6 in ["::/1", "8000::/1"] {
                let _ = Command::new("/sbin/route")
                    .args(["-n", "add", "-inet6", net6, "-interface", &utun_name])
                    .status();
            }
            let mut dns_backup: Vec<(String, Vec<String>)> = Vec::new();
            if let Ok(out) = Command::new("/usr/sbin/networksetup").arg("-listallnetworkservices").output() {
                for svc in String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .skip(1)
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('*'))
                {
                    let mut prev_servers = Vec::new();
                    if let Ok(cur_dns) = Command::new("/usr/sbin/networksetup")
                        .args(["-getdnsservers", svc])
                        .output()
                    {
                        for line in String::from_utf8_lossy(&cur_dns.stdout).lines() {
                            let s = line.trim();
                            if s.parse::< std::net::IpAddr >().is_ok() && s != dns_ip && s != "fd00:1a71::2" {
                                prev_servers.push(s.to_string());
                            }
                        }
                    }
                    dns_backup.push((svc.to_string(), prev_servers));
                    let _ = Command::new("/usr/sbin/networksetup")
                        .args(["-setdnsservers", svc, dns_ip, "fd00:1a71::2"])
                        .status();
                }
            }
            Ok((fd, utun_name, dns_backup))
        }
    }

    fn request_tun_fd_from_daemon(sock_path: &str, ifname: &str, mtu: u16, dns_ip: &str) -> Result<(RawFd, String), String> {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;

        let mut stream = UnixStream::connect(sock_path)
            .map_err(|e| format!("NEED_DAEMON: 连接特权守护服务 ({sock_path}) 失败: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

        let req_json = serde_json::json!({
            "method": "activate_tun",
            "params": {
                "interface_name": ifname,
                "mtu": mtu,
                "ipv4_cidr": "198.18.0.1/15",
                "dns_hijack_ip": dns_ip,
                "strict_route": false
            }
        });
        let body_bytes = serde_json::to_vec(&req_json).map_err(|e| e.to_string())?;
        let mut wire = Vec::with_capacity(4 + body_bytes.len());
        wire.extend_from_slice(&(body_bytes.len() as u32).to_be_bytes());
        wire.extend_from_slice(&body_bytes);
        stream.write_all(&wire).map_err(|e| format!("向守护进程发送请求失败: {e}"))?;

        let mut first_buf = vec![0u8; 8192];
        let mut received_fd: Option<RawFd> = None;
        let n_first = unsafe {
            let mut iov = libc::iovec {
                iov_base: first_buf.as_mut_ptr() as *mut libc::c_void,
                iov_len: first_buf.len(),
            };
            let cmsg_space = libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) as usize;
            let mut cmsg_buf = vec![0u8; cmsg_space];
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov as *mut libc::iovec;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = cmsg_space as _;

            let n = libc::recvmsg(stream.as_raw_fd(), &mut msg, 0);
            if n <= 0 {
                return Err(format!("读取守护进程响应失败: {}", io::Error::last_os_error()));
            }
            let ctrunc = (msg.msg_flags & libc::MSG_CTRUNC) != 0;
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if !cmsg.is_null()
                && (*cmsg).cmsg_level == libc::SOL_SOCKET
                && (*cmsg).cmsg_type == libc::SCM_RIGHTS
                && ((*cmsg).cmsg_len as usize)
                    >= (libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as usize)
            {
                let fd = std::ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const RawFd);
                if fd >= 0 {
                    if ctrunc {
                        libc::close(fd);
                    } else {
                        received_fd = Some(fd);
                    }
                }
            }
            if ctrunc {
                return Err("守护进程 SCM_RIGHTS 控制消息被截断 (MSG_CTRUNC)".to_string());
            }
            n as usize
        };

        let mut acc = first_buf[..n_first].to_vec();
        while acc.len() < 4 {
            let mut b = [0u8; 4];
            let k = stream.read(&mut b).map_err(|e| e.to_string())?;
            if k == 0 {
                break;
            }
            acc.extend_from_slice(&b[..k]);
        }
        if acc.len() < 4 {
            if let Some(fd) = received_fd {
                unsafe { libc::close(fd); }
            }
            return Err("守护进程响应帧头不完整".to_string());
        }
        let resp_len = u32::from_be_bytes([acc[0], acc[1], acc[2], acc[3]]) as usize;
        if resp_len > 65536 {
            if let Some(fd) = received_fd {
                unsafe { libc::close(fd); }
            }
            return Err("守护进程响应帧超出 64 KiB 安全上限".to_string());
        }
        while acc.len() < 4 + resp_len {
            let mut chunk = vec![0u8; (4 + resp_len - acc.len()).min(4096)];
            let k = stream.read(&mut chunk).map_err(|e| e.to_string())?;
            if k == 0 {
                break;
            }
            acc.extend_from_slice(&chunk[..k]);
        }
        let resp_val: serde_json::Value = serde_json::from_slice(&acc[4..4 + resp_len])
            .map_err(|e| format!("解析守护进程响应失败: {e}"))?;
        let ok = resp_val.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        let msg = resp_val
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown daemon error")
            .to_string();
        if !ok {
            if let Some(fd) = received_fd {
                unsafe { libc::close(fd); }
            }
            return Err(format!("守护进程拒绝激活 TUN: {msg}"));
        }
        let Some(tun_fd) = received_fd else {
            return Err("守护进程未返回 SCM_RIGHTS 虚拟网卡句柄".to_string());
        };
        let actual_if = resp_val
            .get("status")
            .and_then(|s| s.get("tun_interface"))
            .and_then(|v| v.as_str())
            .unwrap_or(ifname)
            .to_string();
        Ok((tun_fd, actual_if))
    }

    pub fn start_unix_tun_full(
        engine: Arc<RuntimeEngine>,
        mtu: u16,
        dns_ip: &str,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Result<String, String> {
        let (phys_idx, phys_v4) = detect_unix_physical_binding();
        if phys_idx == 0 && phys_v4.is_none() {
            return Err("未检测到可用物理外网出口网卡，请检查网络连接".to_string());
        }
        hajimi_protocol::carriers::set_windows_outbound_binding(phys_idx, phys_v4);
        hajimi_dns::resolver::set_dns_windows_outbound_binding(phys_idx, phys_v4);

        let default_sock = if cfg!(target_os = "macos") {
            "/var/run/hajimi-helper.sock"
        } else {
            "/run/hajimi/helper.sock"
        };
        let sock_path = std::env::var("HAJIMI_IPC_SOCK").unwrap_or_else(|_| default_sock.to_string());
        let req_if = if cfg!(target_os = "macos") { "utun" } else { "hajimi0" };

        // 1. Prefer direct kernel TUN/utun creation when process already runs as root or has CAP_NET_ADMIN
        #[cfg(target_os = "macos")]
        let mut macos_dns_backup: Vec<(String, Vec<String>)> = Vec::new();
        #[cfg(target_os = "linux")]
        let direct_res = try_open_linux_tun_direct(req_if, mtu, dns_ip, phys_v4);
        #[cfg(target_os = "macos")]
        let direct_res = try_open_macos_utun_direct(mtu, dns_ip).map(|(fd, name, bkp)| {
            macos_dns_backup = bkp;
            (fd, name)
        });
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let direct_res: Result<(RawFd, String), String> = Err("unsupported Unix OS".to_string());

        let (tun_fd, actual_if, used_daemon) = match direct_res {
            Ok((fd, name)) => (fd, name, false),
            Err(direct_err) => {
                if std::path::Path::new(&sock_path).exists() {
                    match request_tun_fd_from_daemon(&sock_path, req_if, mtu, dns_ip) {
                        Ok((fd, name)) => (fd, name, true),
                        Err(daemon_err) => {
                            hajimi_protocol::carriers::set_windows_outbound_binding(0, None);
                            hajimi_dns::resolver::set_dns_windows_outbound_binding(0, None);
                            return Err(daemon_err);
                        }
                    }
                } else {
                    hajimi_protocol::carriers::set_windows_outbound_binding(0, None);
                    hajimi_dns::resolver::set_dns_windows_outbound_binding(0, None);
                    return Err(format!(
                        "NEED_DAEMON: 当前非 root 权限 ({direct_err}) 且特权守护服务未启动 ({sock_path})，请在向导中点击一键授权开启"
                    ));
                }
            }
        };

        let pump_res = spawn_unix_tun_pump(engine.clone(), tun_fd, mtu, shutdown_rx);
        // `spawn_unix_tun_pump` duplicates `tun_fd` into its own `OwnedFd`; close our original fd so interface closes cleanly on stop!
        unsafe {
            libc::close(tun_fd);
        }
        if let Err(e) = pump_res {
            hajimi_protocol::carriers::set_windows_outbound_binding(0, None);
            hajimi_dns::resolver::set_dns_windows_outbound_binding(0, None);
            return Err(e);
        }

        *state_slot().lock() = Some(UnixTunActiveState {
            used_daemon,
            daemon_sock: sock_path,
            ifname: actual_if.clone(),
            #[cfg(target_os = "macos")]
            macos_dns_backup,
        });

        let ip_lbl = phys_v4.map(|v| v.to_string()).unwrap_or_else(|| "auto".to_string());
        let mode_lbl = if used_daemon { "守护服务 SCM_RIGHTS" } else { "内核直通" };
        crate::klog!(
            engine,
            "INFO",
            "Unix TUN '{actual_if}' active ({mode_lbl}, bound physical ifindex={phys_idx}, ip={ip_lbl})"
        );
        Ok(format!("已激活 {actual_if} 虚拟网卡 ({mode_lbl} · 物理出口 {ip_lbl})"))
    }

    pub fn stop_unix_tun_full() {
        let Some(st) = state_slot().lock().take() else {
            return;
        };
        if st.used_daemon {
            if let Ok(mut stream) = std::os::unix::net::UnixStream::connect(&st.daemon_sock) {
                let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let body = br#"{"method":"deactivate_tun"}"#;
                let mut wire = Vec::with_capacity(4 + body.len());
                wire.extend_from_slice(&(body.len() as u32).to_be_bytes());
                wire.extend_from_slice(body);
                let _ = std::io::Write::write_all(&mut stream, &wire);
                let mut resp = [0u8; 512];
                let _ = std::io::Read::read(&mut stream, &mut resp);
            }
            return;
        }

        #[cfg(target_os = "linux")]
        {
            for prio in ["9000", "8995", "8990", "8988"] {
                while Command::new("ip")
                    .args(["rule", "del", "priority", prio])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
                {}
                while Command::new("ip")
                    .args(["-6", "rule", "del", "priority", prio])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
                {}
            }
            let _ = Command::new("ip").args(["route", "flush", "table", "2026"]).status();
            let _ = Command::new("ip").args(["-6", "route", "flush", "table", "2026"]).status();
            let _ = Command::new("ip").args(["link", "del", "dev", &st.ifname]).status();
        }
        #[cfg(target_os = "macos")]
        {
            for &net in MACOS_SPLIT_ROUTES {
                let _ = Command::new("/sbin/route")
                    .args(["-n", "delete", "-net", net, "-interface", &st.ifname])
                    .status();
            }
            for net6 in ["::/1", "8000::/1"] {
                let _ = Command::new("/sbin/route")
                    .args(["-n", "delete", "-inet6", net6, "-interface", &st.ifname])
                    .status();
            }
            for (svc, prev) in &st.macos_dns_backup {
                if prev.is_empty() {
                    let _ = Command::new("/usr/sbin/networksetup")
                        .args(["-setdnsservers", svc, "Empty"])
                        .status();
                } else {
                    let mut cmd = Command::new("/usr/sbin/networksetup");
                    cmd.args(["-setdnsservers", svc]);
                    for ip in prev {
                        cmd.arg(ip);
                    }
                    let _ = cmd.status();
                }
            }
        }
    }

    pub fn spawn_unix_tun_pump(
        engine: Arc<RuntimeEngine>,
        raw_fd: RawFd,
        mtu: u16,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<(), String> {
        let dup_fd = unsafe { libc::dup(raw_fd) };
        if dup_fd < 0 {
            return Err(format!("dup(tun_fd={raw_fd}) failed: {}", io::Error::last_os_error()));
        }
        unsafe {
            let flags = libc::fcntl(dup_fd, libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(dup_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
        let owned = unsafe { OwnedFd::from_raw_fd(dup_fd) };
        let is_macos = cfg!(target_os = "macos");
        hajimi_dns::resolver::set_dns_tun_active(true);

        tokio::spawn(async move {
            let Ok(async_fd) = (unsafe { AsyncFd::register(NonBlockingTunFd(owned)) }) else {
                hajimi_dns::resolver::set_dns_tun_active(false);
                return;
            };
            let mut stack = VirtualTunStack::new(mtu);
            let mut flow_senders: HashMap<u64, FlowPumpSlot> = HashMap::new();
            let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<TunBackplaneCmd>();
            let boot = Instant::now();
            let mut read_buf = vec![0u8; (mtu as usize).max(2048) + 64];
            loop {
                while let Some(l3_out) = stack.pop_outbound_l3() {
                    let frame = VirtualTunStack::into_os_tun_frame(l3_out, is_macos);
                    loop {
                        let n = unsafe {
                            libc::write(
                                async_fd.get_ref().as_raw_fd(),
                                frame.as_ptr() as *const libc::c_void,
                                frame.len(),
                            )
                        };
                        if n >= 0 {
                            break;
                        }
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::WouldBlock {
                            if let Ok(mut guard) = async_fd.writable().await {
                                guard.clear_ready();
                                continue;
                            }
                        }
                        break;
                    }
                }

                let cur_ms = boot.elapsed().as_millis() as i64;
                let next_wait = if stack.active_flow_count() > 0 {
                    let ms = stack.poll_delay_ms(cur_ms).unwrap_or(200).clamp(1, 250);
                    Duration::from_millis(ms)
                } else {
                    Duration::from_millis(1000)
                };

                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = tokio::time::sleep(next_wait) => {
                        if stack.active_flow_count() > 0 {
                            let now_ms = boot.elapsed().as_millis() as i64;
                            stack.poll_stack(now_ms);
                            process_stack_events(&engine, &mut stack, &mut flow_senders, &cmd_tx);
                        }
                    }
                    Some(first_cmd) = cmd_rx.recv() => {
                        let now_ms = boot.elapsed().as_millis() as i64;
                        let mut need_poll = apply_backplane_cmd_batched(first_cmd, &mut stack, &mut flow_senders, now_ms);
                        for _ in 0..128 {
                            let Ok(more) = cmd_rx.try_recv() else { break };
                            if apply_backplane_cmd_batched(more, &mut stack, &mut flow_senders, now_ms) {
                                need_poll = true;
                            }
                        }
                        if need_poll {
                            stack.poll_stack(now_ms);
                        }
                        process_stack_events(&engine, &mut stack, &mut flow_senders, &cmd_tx);
                    }
                    Ok(mut guard) = async_fd.readable() => {
                        let now_ms = boot.elapsed().as_millis() as i64;
                        let mut queued = 0usize;
                        for _ in 0..128 {
                            let n = unsafe {
                                libc::read(
                                    async_fd.get_ref().as_raw_fd(),
                                    read_buf.as_mut_ptr() as *mut libc::c_void,
                                    read_buf.len(),
                                )
                            };
                            if n > 0 {
                                let raw_slice = &read_buf[..(n as usize)];
                                if let Some(l3) = VirtualTunStack::normalize_os_tun_frame(raw_slice, is_macos) {
                                    stack.queue_l3_packet(l3, now_ms);
                                    queued += 1;
                                }
                            } else {
                                let err = io::Error::last_os_error();
                                if err.kind() == io::ErrorKind::WouldBlock {
                                    guard.clear_ready();
                                }
                                break;
                            }
                        }
                        if queued > 0 {
                            stack.poll_stack(now_ms);
                            process_stack_events(&engine, &mut stack, &mut flow_senders, &cmd_tx);
                        }
                    }
                }
            }
            hajimi_dns::resolver::set_dns_tun_active(false);
        });
        Ok(())
    }
}

#[cfg(unix)]
pub use unix_fd_pump::spawn_unix_tun_pump;

#[cfg(windows)]
pub mod windows_wintun_pump {
    use super::*;
    use parking_lot::Mutex;
    use std::ffi::c_void;
    use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    use tokio::sync::watch;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION_CLASS: u32 = 20;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
    const MAX_WINTUN_DLL_BYTES: u64 = 8 * 1024 * 1024;
    const COINIT_MULTITHREADED: u32 = 0x0;
    const WINTUN_RING_CAPACITY: u32 = 0x0040_0000; // 4 MiB ring buffer

    struct WinTunActiveHandle {
        stop_flag: Arc<AtomicBool>,
        wake_ev_usize: usize,
        join_handle: std::thread::JoinHandle<()>,
    }

    static WIN_TUN_STATE: std::sync::OnceLock<Mutex<Option<WinTunActiveHandle>>> = std::sync::OnceLock::new();

    fn win_tun_state_slot() -> &'static Mutex<Option<WinTunActiveHandle>> {
        WIN_TUN_STATE.get_or_init(|| Mutex::new(None))
    }

    /// REL-01: Synchronously signals the Wintun pump thread and joins it so physical NIC DNS
    /// and split routes are guaranteed restored BEFORE `RuntimeEngine::stop` or GUI process exit!
    pub fn stop_windows_wintun_full() {
        let Some(active) = win_tun_state_slot().lock().take() else {
            return;
        };
        active.stop_flag.store(true, Ordering::SeqCst);
        if active.wake_ev_usize != 0 {
            unsafe {
                let _ = SetEvent(active.wake_ev_usize as *mut c_void);
            }
        }
        let _ = active.join_handle.join();
    }

    type FnCreateAdapter = unsafe extern "system" fn(*const u16, *const u16, *const [u8; 16]) -> *mut c_void;
    type FnOpenAdapter = unsafe extern "system" fn(*const u16) -> *mut c_void;
    type FnCloseAdapter = unsafe extern "system" fn(*mut c_void);
    type FnDeleteDriver = unsafe extern "system" fn() -> i32;
    type FnGetAdapterLuid = unsafe extern "system" fn(*mut c_void, *mut u64);
    type FnSetLogger = unsafe extern "system" fn(Option<unsafe extern "system" fn(u32, u64, *const u16)>);
    type FnStartSession = unsafe extern "system" fn(*mut c_void, u32) -> *mut c_void;
    type FnEndSession = unsafe extern "system" fn(*mut c_void);
    type FnGetReadWaitEvent = unsafe extern "system" fn(*mut c_void) -> *mut c_void;
    type FnReceivePacket = unsafe extern "system" fn(*mut c_void, *mut u32) -> *mut u8;
    type FnReleaseReceivePacket = unsafe extern "system" fn(*mut c_void, *const u8);
    type FnAllocateSendPacket = unsafe extern "system" fn(*mut c_void, u32) -> *mut u8;
    type FnSendPacket = unsafe extern "system" fn(*mut c_void, *const u8);

    #[repr(C)]
    struct SockAddrIn {
        sin_family: u16,
        sin_port: u16,
        sin_addr: [u8; 4],
        sin_zero: [u8; 8],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h: *mut c_void) -> i32;
        fn LoadLibraryExW(lp_lib_file_name: *const u16, h_file: *mut c_void, dw_flags: u32) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
        fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
        fn CreateEventW(lp_event_attributes: *const c_void, b_manual_reset: i32, b_initial_state: i32, lp_name: *const u16) -> *mut c_void;
        fn SetEvent(h_event: *mut c_void) -> i32;
        fn WaitForMultipleObjects(n_count: u32, lp_handles: *const *mut c_void, b_wait_all: i32, dw_milliseconds: u32) -> u32;
        fn GetLastError() -> u32;
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: u32) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(process_handle: *mut c_void, desired_access: u32, token_handle: *mut *mut c_void) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetBestInterfaceEx(p_dest_addr: *const SockAddrIn, pdw_best_if_index: *mut u32) -> u32;
        fn ConvertInterfaceLuidToIndex(interface_luid: *const u64, interface_index: *mut u32) -> u32;
    }

    static WINTUN_LAST_LOG: std::sync::OnceLock<Mutex<Vec<String>>> = std::sync::OnceLock::new();
    static WINTUN_PROBING_OLD_ADAPTER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    fn wintun_log_buf() -> &'static Mutex<Vec<String>> {
        WINTUN_LAST_LOG.get_or_init(|| Mutex::new(Vec::new()))
    }

    unsafe extern "system" fn wintun_logger_callback(level: u32, _timestamp: u64, message: *const u16) {
        if message.is_null() || WINTUN_PROBING_OLD_ADAPTER.load(Ordering::SeqCst) {
            return;
        }
        let mut len = 0usize;
        while len < 1024 && *message.add(len) != 0 {
            len += 1;
        }
        let msg = String::from_utf16_lossy(std::slice::from_raw_parts(message, len));
        let tag = match level {
            0 => "INFO",
            1 => "WARN",
            _ => "ERR",
        };
        let mut buf = wintun_log_buf().lock();
        if buf.len() >= 16 {
            buf.remove(0);
        }
        buf.push(format!("[Wintun/{tag}] {msg}"));
    }

    fn wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn is_windows_process_elevated() -> bool {
        unsafe {
            let mut h_tok: *mut c_void = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut h_tok) == 0 || h_tok.is_null() {
                return false;
            }
            let mut elevated: u32 = 0;
            let mut ret_len: u32 = 0;
            let ok = GetTokenInformation(
                h_tok,
                TOKEN_ELEVATION_CLASS,
                &mut elevated as *mut u32 as *mut c_void,
                4,
                &mut ret_len,
            );
            let _ = CloseHandle(h_tok);
            ok != 0 && elevated != 0
        }
    }

    fn is_valid_physical_ipv4(v4: Ipv4Addr) -> bool {
        let o = v4.octets();
        !v4.is_unspecified()
            && !v4.is_loopback()
            && !v4.is_link_local()
            && !v4.is_multicast()
            && !(o[0] == 198 && (o[1] == 18 || o[1] == 19))
    }

    /// Detects the physical Windows NIC's `ifIndex` AND local IPv4 address before Wintun routes are installed.
    pub fn detect_windows_physical_binding() -> (Option<u32>, Option<Ipv4Addr>) {
        let mut phys_v4: Option<Ipv4Addr> = None;
        for probe in ["223.5.5.5:53", "119.29.29.29:53", "1.1.1.1:53", "8.8.8.8:53"] {
            if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
                if sock.connect(probe).is_ok() {
                    if let Ok(SocketAddr::V4(local_v4)) = sock.local_addr() {
                        if is_valid_physical_ipv4(*local_v4.ip()) {
                            phys_v4 = Some(*local_v4.ip());
                            break;
                        }
                    }
                }
            }
        }
        let mut phys_idx: Option<u32> = None;
        unsafe {
            for probe in [[223, 5, 5, 5], [119, 29, 29, 29], [1, 1, 1, 1], [8, 8, 8, 8]] {
                let sa = SockAddrIn {
                    sin_family: 2,
                    sin_port: 53u16.to_be(),
                    sin_addr: probe,
                    sin_zero: [0u8; 8],
                };
                let mut best_idx: u32 = 0;
                if GetBestInterfaceEx(&sa, &mut best_idx) == 0 && best_idx != 0 {
                    phys_idx = Some(best_idx);
                    break;
                }
            }
        }
        (phys_idx, phys_v4)
    }

    pub fn detect_windows_physical_ifindex() -> Option<u32> {
        detect_windows_physical_binding().0
    }

    fn win32_system32_exe(exe_name: &str) -> PathBuf {
        let root = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("WINDIR"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        root.join("System32").join(exe_name)
    }

    fn run_netsh_silent(args: &[&str]) -> bool {
        Command::new(win32_system32_exe("netsh.exe"))
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    #[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
    struct WinPhysDnsBackup {
        if_index: u32,
        v4_dhcp: bool,
        v4_servers: Vec<String>,
        v6_dhcp: bool,
        v6_servers: Vec<String>,
    }

    fn windows_dns_backup_path() -> PathBuf {
        let base = std::env::var_os("ProgramData")
            .map(|p| PathBuf::from(p).join("Hajimi"))
            .or_else(|| std::env::var_os("LOCALAPPDATA").map(|p| PathBuf::from(p).join("hajimi")))
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\Hajimi"));
        let _ = std::fs::create_dir_all(&base);
        base.join("wintun_dns_backup.json")
    }

    fn query_netsh_dns_state(family: &str, if_idx: u32) -> (bool, Vec<String>) {
        let Ok(out) = Command::new(win32_system32_exe("netsh.exe"))
            .args(["interface", family, "show", "dnsservers", &format!("name={if_idx}")])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        else {
            return (true, Vec::new());
        };
        let txt = String::from_utf8_lossy(&out.stdout);
        let is_dhcp = txt.to_ascii_uppercase().contains("DHCP");
        let mut servers = Vec::new();
        if !is_dhcp {
            for tok in txt.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
                let clean = tok.trim();
                if let Ok(ip) = clean.parse::<std::net::IpAddr>() {
                    let ip_s = ip.to_string();
                    if ip_s != "198.18.0.2" && ip_s != "fd00:1a71::2" && !servers.contains(&ip_s) {
                        servers.push(ip_s);
                    }
                }
            }
        }
        (is_dhcp, servers)
    }

    fn restore_windows_phys_dns(b: &WinPhysDnsBackup) {
        let sel = format!("name={}", b.if_index);
        let valid_v4: Vec<String> = b
            .v4_servers
            .iter()
            .filter_map(|s| s.parse::<std::net::Ipv4Addr>().ok().map(|ip| ip.to_string()))
            .collect();
        let valid_v6: Vec<String> = b
            .v6_servers
            .iter()
            .filter_map(|s| s.parse::<std::net::Ipv6Addr>().ok().map(|ip| ip.to_string()))
            .collect();
        if b.v4_dhcp || valid_v4.is_empty() {
            let _ = run_netsh_silent(&["interface", "ipv4", "set", "dnsservers", &sel, "source=dhcp"]);
        } else {
            let _ = run_netsh_silent(&[
                "interface", "ipv4", "set", "dnsservers", &sel,
                "source=static", &format!("address={}", valid_v4[0]), "register=none", "validate=no",
            ]);
            for extra in valid_v4.iter().skip(1) {
                let _ = run_netsh_silent(&[
                    "interface", "ipv4", "add", "dnsservers", &sel,
                    &format!("address={extra}"), "validate=no",
                ]);
            }
        }
        if b.v6_dhcp || valid_v6.is_empty() {
            let _ = run_netsh_silent(&["interface", "ipv6", "set", "dnsservers", &sel, "source=dhcp"]);
        } else {
            let _ = run_netsh_silent(&[
                "interface", "ipv6", "set", "dnsservers", &sel,
                "source=static", &format!("address={}", valid_v6[0]), "register=none", "validate=no",
            ]);
            for extra in valid_v6.iter().skip(1) {
                let _ = run_netsh_silent(&[
                    "interface", "ipv6", "add", "dnsservers", &sel,
                    &format!("address={extra}"), "validate=no",
                ]);
            }
        }
    }

    fn recover_stale_windows_dns_if_any() {
        let p = windows_dns_backup_path();
        if let Ok(raw) = std::fs::read_to_string(&p) {
            if let Ok(b) = serde_json::from_str::<WinPhysDnsBackup>(&raw) {
                restore_windows_phys_dns(&b);
            }
            let _ = std::fs::remove_file(&p);
        }
    }

    fn ensure_windows_temp_dir() {
        let windir = std::env::var("SystemRoot")
            .or_else(|_| std::env::var("WINDIR"))
            .unwrap_or_else(|_| r"C:\Windows".to_string());
        let _ = std::fs::create_dir_all(PathBuf::from(windir).join("Temp"));
    }

    /// SEC-C05: Opens `wintun.dll` with `FILE_SHARE_READ` ONLY (denying concurrent write/delete/rename)
    /// and verifies its SHA-256 on that locked file handle so TOCTOU replacement before `LoadLibraryExW` is impossible.
    fn open_and_verify_locked_wintun_dll(path: &Path) -> Result<std::fs::File, String> {
        use std::io::Read;
        use std::os::windows::fs::OpenOptionsExt;

        let Some(expected) = super::expected_wintun_sha256_hex() else {
            return Err("当前 CPU 架构未配置受信任的 Wintun 0.14.1 SHA-256 指纹".to_string());
        };
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(path)
            .map_err(|e| format!("锁定打开 {} 失败: {e}", path.display()))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("读取 {} 元数据失败: {e}", path.display()))?;
        if !meta.is_file() || meta.len() < 100_000 || meta.len() > MAX_WINTUN_DLL_BYTES {
            return Err(format!("{} 文件大小异常 ({} bytes)", path.display(), meta.len()));
        }
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        file.read_to_end(&mut bytes)
            .map_err(|e| format!("读取 {} 进行 SHA-256 校验失败: {e}", path.display()))?;
        let actual = super::sha256_hex_lower(&bytes);
        if actual != expected {
            return Err(format!(
                "拒绝加载未通过 SHA-256 完整性校验的 wintun.dll ({}): 期望 {expected}，实际 {actual}",
                path.display()
            ));
        }
        Ok(file)
    }

    /// P0-3: verifies candidate `wintun.dll` size bounds and pinned official Wintun 0.14.1 SHA-256 hash.
    pub fn verify_wintun_dll_sha256(path: &Path) -> Result<(), String> {
        let _ = open_and_verify_locked_wintun_dll(path)?;
        Ok(())
    }

    /// P0-3: locates a hash-verified `wintun.dll` exclusively from `%ProgramW6432%\Hajimi`,
    /// `%ProgramFiles%\Hajimi`, or the executable directory — NEVER from user-writable `%LOCALAPPDATA%`.
    pub fn locate_wintun_dll(_data_dir: &Path) -> Option<PathBuf> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        for env_key in ["ProgramW6432", "ProgramFiles"] {
            if let Ok(pf) = std::env::var(env_key) {
                let trimmed = pf.trim();
                if !trimmed.is_empty() {
                    let cand = PathBuf::from(trimmed).join("Hajimi").join("wintun.dll");
                    if !candidates.iter().any(|existing| existing == &cand) {
                        candidates.push(cand);
                    }
                }
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let cand = dir.join("wintun.dll");
                if !candidates.iter().any(|existing| existing == &cand) {
                    candidates.push(cand);
                }
            }
        }
        candidates
            .into_iter()
            .find(|p| p.is_absolute() && p.is_file() && verify_wintun_dll_sha256(p).is_ok())
    }

    pub fn spawn_windows_wintun_pump(
        engine: Arc<RuntimeEngine>,
        wintun_dll_path: PathBuf,
        ifname: String,
        mtu: u16,
        dns_ip: String,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<String, String> {
        if !is_windows_process_elevated() {
            return Err("NEED_ADMIN: 创建 Windows Wintun 虚拟网卡与系统路由需要管理员权限，请点击向导中的「一键 UAC 提权并自动激活 TUN」".to_string());
        }
        if !wintun_dll_path.is_absolute() || !wintun_dll_path.is_file() {
            return Err(format!("MISSING_DLL: 未找到有效的绝对路径驱动文件 {}", wintun_dll_path.display()));
        }
        stop_windows_wintun_full();
        // SEC-C05: Hold the exclusive write-denying read lock across SHA-256 check AND `LoadLibraryExW`!
        let locked_dll_file = open_and_verify_locked_wintun_dll(&wintun_dll_path)?;

        ensure_windows_temp_dir();

        recover_stale_windows_dns_if_any();
        // Clear any leftover Wintun split-default routes from a previous abnormal exit BEFORE probing physical NIC!
        for candidate_if in [ifname.as_str(), "HajimiTun0"] {
            for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
                let _ = run_netsh_silent(&["interface", "ipv4", "delete", "route", prefix, candidate_if, "store=active"]);
            }
            for prefix6 in ["::/1", "8000::/1"] {
                let _ = run_netsh_silent(&["interface", "ipv6", "delete", "route", prefix6, candidate_if, "store=active"]);
            }
        }

        let (phys_idx_opt, phys_v4_opt) = detect_windows_physical_binding();
        let phys_idx = phys_idx_opt.unwrap_or(0);
        if phys_idx == 0 && phys_v4_opt.is_none() {
            return Err("未能识别本机物理上网网卡，请确认物理网络已连接后再开启 TUN".to_string());
        }
        hajimi_protocol::carriers::set_windows_outbound_binding(phys_idx, phys_v4_opt);
        hajimi_dns::resolver::set_dns_windows_outbound_binding(phys_idx, phys_v4_opt);
        hajimi_dns::resolver::set_dns_tun_active(true);

        unsafe {
            let _ = CoInitializeEx(null_mut(), COINIT_MULTITHREADED);
            wintun_log_buf().lock().clear();

            let dll_w = wide_nul(&wintun_dll_path.to_string_lossy());
            // SEC-C05: Use ONLY `LOAD_LIBRARY_SEARCH_SYSTEM32` (no `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR`) so
            // `wintun.dll`'s dependencies resolve strictly from `%SystemRoot%\System32`, while `locked_dll_file`
            // prevents any TOCTOU modification of `wintun.dll` itself!
            let h_mod = LoadLibraryExW(
                dll_w.as_ptr(),
                null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            );
            drop(locked_dll_file);
            if h_mod.is_null() {
                let err = GetLastError();
                hajimi_protocol::carriers::set_windows_outbound_binding(0, None);
                hajimi_dns::resolver::set_dns_windows_outbound_binding(0, None);
                hajimi_dns::resolver::set_dns_tun_active(false);
                return Err(format!(
                    "加载 wintun.dll 失败 (Win32 错误码 {err})，请确认 64 位 Windows 环境"
                ));
            }

            macro_rules! sym {
                ($name:literal, $ty:ty) => {{
                    let p = GetProcAddress(h_mod, concat!($name, "\0").as_ptr());
                    if p.is_null() {
                        let _ = FreeLibrary(h_mod);
                        hajimi_protocol::carriers::set_windows_outbound_binding(0, None);
                        hajimi_dns::resolver::set_dns_windows_outbound_binding(0, None);
                        hajimi_dns::resolver::set_dns_tun_active(false);
                        return Err(format!("wintun.dll 缺少导出符号 {}", $name));
                    }
                    std::mem::transmute::<*const c_void, $ty>(p)
                }};
            }

            let fn_create: FnCreateAdapter = sym!("WintunCreateAdapter", FnCreateAdapter);
            let fn_open: FnOpenAdapter = sym!("WintunOpenAdapter", FnOpenAdapter);
            let fn_close_adapter: FnCloseAdapter = sym!("WintunCloseAdapter", FnCloseAdapter);
            let fn_get_luid: FnGetAdapterLuid = sym!("WintunGetAdapterLUID", FnGetAdapterLuid);
            let fn_start_session: FnStartSession = sym!("WintunStartSession", FnStartSession);
            let fn_end_session: FnEndSession = sym!("WintunEndSession", FnEndSession);
            let fn_read_wait_event: FnGetReadWaitEvent = sym!("WintunGetReadWaitEvent", FnGetReadWaitEvent);
            let fn_recv_pkt: FnReceivePacket = sym!("WintunReceivePacket", FnReceivePacket);
            let fn_release_recv_pkt: FnReleaseReceivePacket = sym!("WintunReleaseReceivePacket", FnReleaseReceivePacket);
            let fn_alloc_send_pkt: FnAllocateSendPacket = sym!("WintunAllocateSendPacket", FnAllocateSendPacket);
            let fn_send_pkt: FnSendPacket = sym!("WintunSendPacket", FnSendPacket);

            let set_logger_ptr = GetProcAddress(h_mod, b"WintunSetLogger\0".as_ptr());
            if !set_logger_ptr.is_null() {
                let fn_set_logger: FnSetLogger = std::mem::transmute(set_logger_ptr);
                fn_set_logger(Some(wintun_logger_callback));
            }
            let del_drv_ptr = GetProcAddress(h_mod, b"WintunDeleteDriver\0".as_ptr());

            let name_w = wide_nul(&ifname);
            let tunnel_w = wide_nul("Wintun");

            // Remove any leftover orphaned adapter before fresh creation (suppress benign 0x00000490 probe noise)
            wintun_log_buf().lock().clear();
            WINTUN_PROBING_OLD_ADAPTER.store(true, Ordering::SeqCst);
            let old_adapter = fn_open(name_w.as_ptr());
            WINTUN_PROBING_OLD_ADAPTER.store(false, Ordering::SeqCst);
            if !old_adapter.is_null() {
                fn_close_adapter(old_adapter);
                std::thread::sleep(Duration::from_millis(120));
            }

            let mut effective_ifname = ifname.clone();
            // Pass `null()` for `RequestedGUID` so Windows allocates a fresh collision-free NetCfgInstanceId
            // instead of failing with `ERROR_FILE_NOT_FOUND (2)` on stale `SuggestedInstanceId` PnP entries!
            let mut adapter = fn_create(name_w.as_ptr(), tunnel_w.as_ptr(), null());
            if adapter.is_null() {
                if !del_drv_ptr.is_null() {
                    let fn_del_drv: FnDeleteDriver = std::mem::transmute(del_drv_ptr);
                    let _ = fn_del_drv();
                }
                std::thread::sleep(Duration::from_millis(350));
                effective_ifname = format!("{ifname}0");
                let alt_name_w = wide_nul(&effective_ifname);
                adapter = fn_create(alt_name_w.as_ptr(), tunnel_w.as_ptr(), null());
            }

            if engine.is_core_log_enabled() {
                for line in wintun_log_buf().lock().iter() {
                    engine.push_log("INFO", line);
                }
            }

            if adapter.is_null() {
                let err = GetLastError();
                let last_detail = wintun_log_buf()
                    .lock()
                    .last()
                    .cloned()
                    .unwrap_or_default();
                if !set_logger_ptr.is_null() {
                    let fn_set_logger: FnSetLogger = std::mem::transmute(set_logger_ptr);
                    fn_set_logger(None);
                }
                let _ = FreeLibrary(h_mod);
                hajimi_protocol::carriers::set_windows_outbound_binding(0, None);
                hajimi_dns::resolver::set_dns_windows_outbound_binding(0, None);
                hajimi_dns::resolver::set_dns_tun_active(false);
                return Err(if last_detail.is_empty() {
                    format!("创建 Wintun 虚拟网卡失败 (Win32 错误码 {err})")
                } else {
                    format!("创建 Wintun 虚拟网卡失败 (Win32 错误码 {err}) · {last_detail}")
                });
            }

            let session = fn_start_session(adapter, WINTUN_RING_CAPACITY);
            if session.is_null() {
                let err = GetLastError();
                fn_close_adapter(adapter);
                if !set_logger_ptr.is_null() {
                    let fn_set_logger: FnSetLogger = std::mem::transmute(set_logger_ptr);
                    fn_set_logger(None);
                }
                let _ = FreeLibrary(h_mod);
                hajimi_protocol::carriers::set_windows_outbound_binding(0, None);
                hajimi_dns::resolver::set_dns_windows_outbound_binding(0, None);
                hajimi_dns::resolver::set_dns_tun_active(false);
                return Err(format!("启动 Wintun 环形缓冲区会话失败 (Win32 错误码 {err})"));
            }

            // Detach static logger & release startup buffer once adapter & session are running
            if !set_logger_ptr.is_null() {
                let fn_set_logger: FnSetLogger = std::mem::transmute(set_logger_ptr);
                fn_set_logger(None);
            }
            {
                let mut wbuf = wintun_log_buf().lock();
                wbuf.clear();
                wbuf.shrink_to_fit();
            }

            // Resolve numeric `ifIndex` from Wintun's authoritative NET_LUID so localized Windows / NLA renames never fail!
            let mut luid_val: u64 = 0;
            fn_get_luid(adapter, &mut luid_val);
            let mut tun_if_idx: u32 = 0;
            for _ in 0..30 {
                if ConvertInterfaceLuidToIndex(&luid_val, &mut tun_if_idx) == 0 && tun_if_idx != 0 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let if_selector = if tun_if_idx != 0 {
                tun_if_idx.to_string()
            } else {
                effective_ifname.clone()
            };

            if !run_netsh_silent(&[
                "interface", "ipv4", "set", "address",
                &format!("name={if_selector}"), "source=static",
                "address=198.18.0.1", "mask=255.254.0.0", "gateway=none",
            ]) {
                let _ = run_netsh_silent(&[
                    "interface", "ip", "set", "address",
                    &format!("name={effective_ifname}"), "source=static",
                    "addr=198.18.0.1", "mask=255.254.0.0", "gateway=none",
                ]);
            }
            let _ = run_netsh_silent(&[
                "interface", "ipv4", "set", "subinterface",
                &if_selector, &format!("mtu={mtu}"), "store=active",
            ]);
            // Critical on Windows 10/11: set INTERFACE metric=1 (not just route metric=1!) so Smart Multi-Homed
            // Name Resolution (`Dnscache`) always sends DNS to `198.18.0.2` instead of LAN router `192.168.x.1:53`!
            if !run_netsh_silent(&[
                "interface", "ipv4", "set", "interface",
                &if_selector, "metric=1", "store=active",
            ]) {
                let _ = run_netsh_silent(&[
                    "interface", "ipv4", "set", "interface",
                    &effective_ifname, "metric=1", "store=active",
                ]);
            }
            if !run_netsh_silent(&[
                "interface", "ipv4", "set", "dnsservers",
                &format!("name={if_selector}"), "source=static",
                &format!("address={dns_ip}"), "register=none", "validate=no",
            ]) {
                let _ = run_netsh_silent(&[
                    "interface", "ip", "set", "dns",
                    &format!("name={effective_ifname}"), "static", &dns_ip, "validate=no",
                ]);
            }
            for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
                if !run_netsh_silent(&[
                    "interface", "ipv4", "add", "route",
                    prefix, &if_selector, "198.18.0.1", "metric=1", "store=active",
                ]) {
                    let _ = run_netsh_silent(&[
                        "interface", "ipv4", "add", "route",
                        prefix, &effective_ifname, "198.18.0.1", "metric=1", "store=active",
                    ]);
                }
            }

            // Configure full IPv6 Dual-Stack on Wintun (`fd00:1a71::1/126`, DNS `fd00:1a71::2`, metric=1, split `::/1` & `8000::/1`)
            // so Windows 10/11 IPv6 traffic & IPv6 DNS never bypass Wintun over physical ISP IPv6!
            let _ = run_netsh_silent(&[
                "interface", "ipv6", "set", "address",
                &format!("interface={if_selector}"), "address=fd00:1a71::1/126", "store=active",
            ]);
            let _ = run_netsh_silent(&[
                "interface", "ipv6", "set", "subinterface",
                &if_selector, &format!("mtu={mtu}"), "store=active",
            ]);
            let _ = run_netsh_silent(&[
                "interface", "ipv6", "set", "interface",
                &if_selector, "metric=1", "store=active",
            ]);
            let _ = run_netsh_silent(&[
                "interface", "ipv6", "set", "dnsservers",
                &format!("name={if_selector}"), "source=static",
                "address=fd00:1a71::2", "register=none", "validate=no",
            ]);
            for prefix6 in ["::/1", "8000::/1"] {
                if !run_netsh_silent(&[
                    "interface", "ipv6", "add", "route",
                    prefix6, &if_selector, "fd00:1a71::1", "metric=1", "store=active",
                ]) {
                    let _ = run_netsh_silent(&[
                        "interface", "ipv6", "add", "route",
                        prefix6, &effective_ifname, "fd00:1a71::1", "metric=1", "store=active",
                    ]);
                }
            }

            // Neutralize Windows 10/11 Smart Multi-Homed Name Resolution (SMHNR) & Chrome Async DNS LAN-router (`192.168.x.1:53`) leak:
            // Snapshot physical NIC's original DNS and point physical NIC OS DNS to `198.18.0.2` / `fd00:1a71::2` (restored on TUN stop).
            let phys_dns_backup: Option<WinPhysDnsBackup> = if phys_idx != 0 && phys_idx != tun_if_idx {
                let (v4_dhcp, v4_servers) = query_netsh_dns_state("ipv4", phys_idx);
                let (v6_dhcp, v6_servers) = query_netsh_dns_state("ipv6", phys_idx);
                let b = WinPhysDnsBackup {
                    if_index: phys_idx,
                    v4_dhcp,
                    v4_servers,
                    v6_dhcp,
                    v6_servers,
                };
                if let Ok(js) = serde_json::to_string(&b) {
                    let _ = std::fs::write(windows_dns_backup_path(), js);
                }
                let psel = format!("name={phys_idx}");
                let _ = run_netsh_silent(&[
                    "interface", "ipv4", "set", "dnsservers", &psel,
                    "source=static", &format!("address={dns_ip}"), "register=none", "validate=no",
                ]);
                let _ = run_netsh_silent(&[
                    "interface", "ipv6", "set", "dnsservers", &psel,
                    "source=static", "address=fd00:1a71::2", "register=none", "validate=no",
                ]);
                Some(b)
            } else {
                None
            };

            // Purge stale GFW-poisoned DNS cache entries immediately when Wintun activates
            {
                use std::os::windows::process::CommandExt;
                let _ = std::process::Command::new(win32_system32_exe("ipconfig.exe"))
                    .arg("/flushdns")
                    .creation_flags(0x0800_0000)
                    .status();
            }

            let cmd_wake_ev = CreateEventW(null(), 0, 0, null());
            let wake_ev_usize = cmd_wake_ev as usize;

            let stop_flag = Arc::new(AtomicBool::new(false));
            let stop_for_watcher = stop_flag.clone();
            let stop_for_handle = stop_flag.clone();
            tokio::spawn(async move {
                let _ = shutdown_rx.changed().await;
                stop_for_watcher.store(true, Ordering::SeqCst);
                if wake_ev_usize != 0 {
                    SetEvent(wake_ev_usize as *mut c_void);
                }
            });

            let h_mod_usize = h_mod as usize;
            let adapter_usize = adapter as usize;
            let session_usize = session as usize;
            let if_selector_cleanup = if_selector.clone();
            let ifname_cleanup = effective_ifname.clone();
            let eng_thread = engine.clone();

            let join_handle = std::thread::Builder::new()
                .name("hajimi-wintun-pump".to_string())
                .spawn(move || {
                    let rt_handle = {
                        let g = eng_thread.bg_runtime.lock();
                        tokio::runtime::Handle::try_current().ok().or_else(|| g.as_ref().map(|rt| rt.handle().clone()))
                    };
                    let Some(handle) = rt_handle else { return };
                    let _enter = handle.enter();

                    let h_mod_p = h_mod_usize as *mut c_void;
                    let adapter_p = adapter_usize as *mut c_void;
                    let session_p = session_usize as *mut c_void;
                    let wait_ev = fn_read_wait_event(session_p);
                    let wake_ev_p = wake_ev_usize as *mut c_void;

                    let mut stack = VirtualTunStack::new(mtu);
                    let mut flow_senders: HashMap<u64, FlowPumpSlot> = HashMap::new();
                    let (raw_cmd_tx, mut raw_cmd_rx) = mpsc::unbounded_channel::<TunBackplaneCmd>();
                    let pump_parked = Arc::new(AtomicBool::new(false));

                    let (cmd_tx, mut bridge_rx) = mpsc::unbounded_channel::<TunBackplaneCmd>();
                    if !wake_ev_p.is_null() {
                        let parked_notify = pump_parked.clone();
                        handle.spawn(async move {
                            while let Some(c) = bridge_rx.recv().await {
                                let _ = raw_cmd_tx.send(c);
                                while let Ok(more) = bridge_rx.try_recv() {
                                    let _ = raw_cmd_tx.send(more);
                                }
                                // PERF-03.3: Only issue Win32 `SetEvent` syscall when the Wintun thread is actually parked!
                                if parked_notify.swap(false, Ordering::AcqRel) {
                                    SetEvent(wake_ev_usize as *mut c_void);
                                }
                            }
                        });
                    } else {
                        handle.spawn(async move {
                            while let Some(c) = bridge_rx.recv().await {
                                let _ = raw_cmd_tx.send(c);
                            }
                        });
                    }

                    let boot = Instant::now();
                    let mut last_reap_ms: i64 = 0;

                    while !stop_flag.load(Ordering::Relaxed) {
                        let now_ms = boot.elapsed().as_millis() as i64;
                        let mut queued_l3 = 0usize;

                        for _ in 0..256 {
                            let mut pkt_size: u32 = 0;
                            let ptr = fn_recv_pkt(session_p, &mut pkt_size);
                            if ptr.is_null() || pkt_size == 0 {
                                break;
                            }
                            let l3_slice = std::slice::from_raw_parts(ptr, pkt_size as usize);
                            stack.queue_l3_packet(l3_slice, now_ms);
                            fn_release_recv_pkt(session_p, ptr);
                            queued_l3 += 1;
                        }

                        let mut handled_cmds = 0usize;
                        let mut cmd_needs_poll = false;
                        for _ in 0..256 {
                            let Ok(cmd) = raw_cmd_rx.try_recv() else { break };
                            if apply_backplane_cmd_batched(cmd, &mut stack, &mut flow_senders, now_ms) {
                                cmd_needs_poll = true;
                            }
                            handled_cmds += 1;
                        }

                        if queued_l3 > 0 || cmd_needs_poll {
                            stack.poll_stack(now_ms);
                            process_stack_events(&eng_thread, &mut stack, &mut flow_senders, &cmd_tx);
                        } else if handled_cmds > 0 {
                            process_stack_events(&eng_thread, &mut stack, &mut flow_senders, &cmd_tx);
                        }

                        let smol_due = stack
                            .poll_delay_ms(now_ms)
                            .map(|d| d == 0)
                            .unwrap_or(false);
                        if smol_due || now_ms - last_reap_ms >= 50 {
                            last_reap_ms = now_ms;
                            if stack.active_flow_count() > 0 {
                                stack.poll_stack(now_ms);
                                process_stack_events(&eng_thread, &mut stack, &mut flow_senders, &cmd_tx);
                            }
                        }

                        let mut sent_l3 = 0usize;
                        let mut ring_full = false;
                        while let Some(l3_out) = stack.pop_outbound_l3() {
                            if !l3_out.is_empty() {
                                let out_ptr = fn_alloc_send_pkt(session_p, l3_out.len() as u32);
                                if !out_ptr.is_null() {
                                    std::ptr::copy_nonoverlapping(l3_out.as_ptr(), out_ptr, l3_out.len());
                                    fn_send_pkt(session_p, out_ptr);
                                    sent_l3 += 1;
                                } else {
                                    // PERF-03.3: Ring buffer temporarily saturated — push frame back to head instead of dropping TCP segment!
                                    stack.phy.tx_queue.push_front(l3_out);
                                    ring_full = true;
                                    break;
                                }
                            }
                        }

                        if ring_full {
                            std::thread::yield_now();
                            continue;
                        }

                        if queued_l3 == 0 && handled_cmds == 0 && sent_l3 == 0 {
                            pump_parked.store(true, Ordering::SeqCst);
                            if !raw_cmd_rx.is_empty() || stop_flag.load(Ordering::Acquire) {
                                pump_parked.store(false, Ordering::Relaxed);
                                continue;
                            }
                            let sleep_ms = if stack.active_flow_count() > 0 {
                                stack.poll_delay_ms(now_ms).unwrap_or(100).clamp(1, 250) as u32
                            } else {
                                1000u32
                            };
                            if !wait_ev.is_null() && !wake_ev_p.is_null() {
                                let handles = [wait_ev, wake_ev_p];
                                let _ = WaitForMultipleObjects(2, handles.as_ptr(), 0, sleep_ms);
                            } else {
                                std::thread::sleep(Duration::from_millis(sleep_ms.min(25) as u64));
                            }
                            pump_parked.store(false, Ordering::Relaxed);
                        }
                    }

                    for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
                        let _ = run_netsh_silent(&[
                            "interface", "ipv4", "delete", "route",
                            prefix, &if_selector_cleanup, "store=active",
                        ]);
                        let _ = run_netsh_silent(&[
                            "interface", "ipv4", "delete", "route",
                            prefix, &ifname_cleanup, "store=active",
                        ]);
                    }
                    for prefix6 in ["::/1", "8000::/1"] {
                        let _ = run_netsh_silent(&[
                            "interface", "ipv6", "delete", "route",
                            prefix6, &if_selector_cleanup, "store=active",
                        ]);
                        let _ = run_netsh_silent(&[
                            "interface", "ipv6", "delete", "route",
                            prefix6, &ifname_cleanup, "store=active",
                        ]);
                    }
                    if let Some(ref b) = phys_dns_backup {
                        restore_windows_phys_dns(b);
                        let _ = std::fs::remove_file(windows_dns_backup_path());
                    }
                    let _ = std::process::Command::new(win32_system32_exe("ipconfig.exe"))
                        .arg("/flushdns")
                        .creation_flags(CREATE_NO_WINDOW)
                        .status();
                    fn_end_session(session_p);
                    fn_close_adapter(adapter_p);
                    if !wake_ev_p.is_null() {
                        let _ = CloseHandle(wake_ev_p);
                    }
                    let _ = FreeLibrary(h_mod_p);
                    hajimi_protocol::carriers::set_windows_outbound_binding(0, None);
                    hajimi_dns::resolver::set_dns_windows_outbound_binding(0, None);
                    hajimi_dns::resolver::set_dns_tun_active(false);
                    crate::klog!(eng_thread, "INFO", "Windows Wintun virtual adapter stopped and routes restored");
                })
                .map_err(|e| format!("启动 Wintun 转发线程失败: {e}"))?;

            *win_tun_state_slot().lock() = Some(WinTunActiveHandle {
                stop_flag: stop_for_handle,
                wake_ev_usize,
                join_handle,
            });

            let ip_label = phys_v4_opt.map(|v| v.to_string()).unwrap_or_else(|| "auto".to_string());
            crate::klog!(
                    engine,
                    "INFO",
                    "Windows Wintun '{effective_ifname}' (ifIndex={tun_if_idx}) active (198.18.0.1/15, bound physical NIC #{phys_idx}, ip={ip_label})"
                );
            return Ok(format!(
                "已激活 {effective_ifname} 虚拟网卡 (锁定物理出口 IP {ip_label} · 索引 #{phys_idx})"
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wintun_sha256_pinning_and_bundled_asset_match() {
        assert_eq!(
            sha256_hex_lower(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        if let Some(pin) = expected_wintun_sha256_hex() {
            assert_eq!(pin.len(), 64);
            assert!(pin.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        }
        let bundled = std::path::Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../daemon/assets/windows/wintun.dll"
        ));
        if bundled.is_file() {
            let bytes = std::fs::read(bundled).unwrap();
            assert_eq!(
                sha256_hex_lower(&bytes),
                "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
                "bundled x86_64 wintun.dll must match official Wintun 0.14.1 SHA-256"
            );
        }
    }
}
