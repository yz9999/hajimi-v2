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
use hajimi_dns::{build_fake_ip_a_reply, parse_dns_response};
use hajimi_protocol::{InboundRequestContext, ProxyTargetAddr};
use parking_lot::Mutex as SyncMutex;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

const MAX_FLOW_DOWNLINK_INFLIGHT: usize = 512 * 1024;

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
        let prev = loop {
            let next = cur.saturating_sub(drained);
            match self.queued_bytes.compare_exchange_weak(
                cur,
                next,
                AtomicOrdering::AcqRel,
                AtomicOrdering::Acquire,
            ) {
                Ok(old) => break old,
                Err(actual) => cur = actual,
            }
        };
        if prev >= MAX_FLOW_DOWNLINK_INFLIGHT / 2 {
            if let Some(w) = self.writer_waker.lock().take() {
                w.wake();
            }
        }
    }
}

pub struct FlowPumpSlot {
    pub tx: mpsc::Sender<Option<Vec<u8>>>,
    pub overflow: VecDeque<Option<Vec<u8>>>,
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
            let is_eof = front.is_none();
            match slot.tx.try_send(front) {
                Ok(()) => {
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
                    finished.push(fid);
                    break;
                }
            }
        }
        if slot.overflow.is_empty() {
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

    let fake_ip_mode = engine.profile.load().general.fake_ip_enabled;
    while let Some(intercept) = stack.pop_dns_intercept() {
        // Fake-IP A record synthesis applies only to QTYPE=A (1); AAAA and other types forward cleanly!
        let is_qtype_a = intercept.dns_query_wire.len() >= 16 && {
            let parsed = parse_dns_response(&intercept.dns_query_wire).ok();
            parsed.as_ref().map(|p| !p.qname.is_empty()).unwrap_or(false)
                && intercept.dns_query_wire.ends_with(&[0x00, 0x01, 0x00, 0x01])
        };
        if fake_ip_mode && is_qtype_a && intercept.client_addr.is_ipv4() {
            if let Ok(parsed_q) = parse_dns_response(&intercept.dns_query_wire) {
                let fake_v4 = engine.dns.fake_ip.lock().allocate(&parsed_q.qname);
                if let Some(reply_wire) = build_fake_ip_a_reply(&intercept.dns_query_wire, fake_v4, 60) {
                    stack.inject_dns_udp_response(&intercept, &reply_wire);
                    continue;
                }
            }
        }
        let eng_dns = engine.dns.clone();
        let d_tx = cmd_tx.clone();
        tokio::spawn(async move {
            if let Ok(reply_wire) = eng_dns.exchange_raw_dns_query(&intercept.dns_query_wire).await {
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
                if let Some(slot) = flow_senders.get_mut(&flow_id) {
                    if !slot.overflow.is_empty() {
                        slot.overflow.push_back(Some(payload));
                        stack.set_flow_uplink_paused(flow_id, true);
                    } else if let Err(mpsc::error::TrySendError::Full(item)) = slot.tx.try_send(Some(payload)) {
                        slot.overflow.push_back(item);
                        stack.set_flow_uplink_paused(flow_id, true);
                    }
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

fn apply_backplane_cmd(
    cmd: TunBackplaneCmd,
    stack: &mut VirtualTunStack,
    flow_senders: &mut HashMap<u64, FlowPumpSlot>,
    now_ms: i64,
) {
    match cmd {
        TunBackplaneCmd::Write { flow_id, data } => {
            let _ = stack.write_virtual_tcp(flow_id, &data, now_ms);
            sync_downlink_credits(stack, flow_senders);
        }
        TunBackplaneCmd::Close { flow_id } => {
            if let Some(slot) = flow_senders.remove(&flow_id) {
                slot.fc.release(MAX_FLOW_DOWNLINK_INFLIGHT);
            }
            stack.close_virtual_tcp(flow_id, now_ms);
            sync_downlink_credits(stack, flow_senders);
        }
        TunBackplaneCmd::Abort { flow_id } => {
            if let Some(slot) = flow_senders.remove(&flow_id) {
                slot.fc.release(MAX_FLOW_DOWNLINK_INFLIGHT);
            }
            stack.abort_virtual_tcp(flow_id, now_ms);
            sync_downlink_credits(stack, flow_senders);
        }
        TunBackplaneCmd::UdpReply {
            remote_src,
            client_dst,
            payload,
        } => {
            stack.inject_udp_response(remote_src, client_dst, &payload);
        }
        TunBackplaneCmd::DnsReply {
            intercept,
            reply_wire,
        } => {
            stack.inject_dns_udp_response(&intercept, &reply_wire);
        }
    }
}

#[cfg(unix)]
mod unix_fd_pump {
    use super::*;
    use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
    use std::time::{Duration, Instant};
    use tokio::io::unix::AsyncFd;
    use tokio::sync::watch;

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
            let mut reap_tick = tokio::time::interval(Duration::from_millis(250));
            reap_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                while let Some(l3_out) = stack.pop_outbound_l3() {
                    let frame = VirtualTunStack::encode_os_tun_frame(&l3_out, is_macos);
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

                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = reap_tick.tick() => {
                        if stack.active_flow_count() > 0 {
                            let now_ms = boot.elapsed().as_millis() as i64;
                            stack.poll_stack(now_ms);
                            process_stack_events(&engine, &mut stack, &mut flow_senders, &cmd_tx);
                        }
                    }
                    Some(first_cmd) = cmd_rx.recv() => {
                        let now_ms = boot.elapsed().as_millis() as i64;
                        apply_backplane_cmd(first_cmd, &mut stack, &mut flow_senders, now_ms);
                        for _ in 0..64 {
                            let Ok(more) = cmd_rx.try_recv() else { break };
                            apply_backplane_cmd(more, &mut stack, &mut flow_senders, now_ms);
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
    use std::ffi::c_void;
    use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::ptr::null;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;
    use tokio::sync::watch;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION_CLASS: u32 = 20;
    const WINTUN_RING_CAPACITY: u32 = 0x0040_0000; // 4 MiB ring buffer

    type FnCreateAdapter = unsafe extern "system" fn(*const u16, *const u16, *const [u8; 16]) -> *mut c_void;
    type FnOpenAdapter = unsafe extern "system" fn(*const u16) -> *mut c_void;
    type FnCloseAdapter = unsafe extern "system" fn(*mut c_void);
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
        fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
        fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
        fn CreateEventW(lp_event_attributes: *const c_void, b_manual_reset: i32, b_initial_state: i32, lp_name: *const u16) -> *mut c_void;
        fn SetEvent(h_event: *mut c_void) -> i32;
        fn WaitForMultipleObjects(n_count: u32, lp_handles: *const *mut c_void, b_wait_all: i32, dw_milliseconds: u32) -> u32;
        fn GetLastError() -> u32;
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
    }

    fn wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn is_windows_process_elevated() -> bool {
        unsafe {
            let mut h_tok: *mut c_void = std::ptr::null_mut();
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

    fn run_netsh_silent(args: &[&str]) -> bool {
        Command::new("netsh.exe")
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    pub fn locate_wintun_dll(data_dir: &Path) -> Option<PathBuf> {
        let mut candidates = Vec::new();
        candidates.push(data_dir.join("wintun.dll"));
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.insert(0, dir.join("wintun.dll"));
            }
        }
        if let Ok(pf) = std::env::var("ProgramFiles") {
            candidates.push(PathBuf::from(pf).join("Hajimi").join("wintun.dll"));
        }
        candidates
            .into_iter()
            .find(|p| p.is_file() && p.metadata().map(|m| m.len() > 100_000).unwrap_or(false))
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
            return Err("NEED_ADMIN: 创建 Windows Wintun 虚拟网卡与系统路由需要管理员权限，请点击向导中的「一键提权开启 TUN」".to_string());
        }
        if !wintun_dll_path.is_file() {
            return Err(format!("MISSING_DLL: 未找到驱动文件 {}", wintun_dll_path.display()));
        }

        // First clear any leftover Wintun split-default routes from a previous abnormal exit BEFORE probing physical NIC!
        for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
            let _ = run_netsh_silent(&["interface", "ipv4", "delete", "route", prefix, &ifname, "store=active"]);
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
            let dll_w = wide_nul(&wintun_dll_path.to_string_lossy());
            let h_mod = LoadLibraryW(dll_w.as_ptr());
            if h_mod.is_null() {
                hajimi_protocol::carriers::set_windows_outbound_binding(0, None);
                hajimi_dns::resolver::set_dns_windows_outbound_binding(0, None);
                hajimi_dns::resolver::set_dns_tun_active(false);
                return Err(format!(
                    "加载 wintun.dll 失败 (Win32 错误码 {})，请确认 64 位 Windows 系统环境",
                    GetLastError()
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
            let fn_start_session: FnStartSession = sym!("WintunStartSession", FnStartSession);
            let fn_end_session: FnEndSession = sym!("WintunEndSession", FnEndSession);
            let fn_read_wait_event: FnGetReadWaitEvent = sym!("WintunGetReadWaitEvent", FnGetReadWaitEvent);
            let fn_recv_pkt: FnReceivePacket = sym!("WintunReceivePacket", FnReceivePacket);
            let fn_release_recv_pkt: FnReleaseReceivePacket = sym!("WintunReleaseReceivePacket", FnReleaseReceivePacket);
            let fn_alloc_send_pkt: FnAllocateSendPacket = sym!("WintunAllocateSendPacket", FnAllocateSendPacket);
            let fn_send_pkt: FnSendPacket = sym!("WintunSendPacket", FnSendPacket);

            let name_w = wide_nul(&ifname);
            let tunnel_w = wide_nul("Hajimi");
            let guid: [u8; 16] = [
                0x71, 0x1a, 0x99, 0x99, 0xca, 0xfe, 0x4b, 0x20,
                0x9a, 0x11, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
            ];

            let mut adapter = fn_open(name_w.as_ptr());
            if adapter.is_null() {
                adapter = fn_create(name_w.as_ptr(), tunnel_w.as_ptr(), &guid);
            }
            if adapter.is_null() {
                let err = GetLastError();
                let _ = FreeLibrary(h_mod);
                hajimi_protocol::carriers::set_windows_outbound_binding(0, None);
                hajimi_dns::resolver::set_dns_windows_outbound_binding(0, None);
                hajimi_dns::resolver::set_dns_tun_active(false);
                return Err(format!("创建 Wintun 虚拟网卡失败 (Win32 错误码 {err})"));
            }

            let session = fn_start_session(adapter, WINTUN_RING_CAPACITY);
            if session.is_null() {
                let err = GetLastError();
                fn_close_adapter(adapter);
                let _ = FreeLibrary(h_mod);
                hajimi_protocol::carriers::set_windows_outbound_binding(0, None);
                hajimi_dns::resolver::set_dns_windows_outbound_binding(0, None);
                hajimi_dns::resolver::set_dns_tun_active(false);
                return Err(format!("启动 Wintun 环形缓冲区会话失败 (Win32 错误码 {err})"));
            }

            let _ = run_netsh_silent(&[
                "interface", "ip", "set", "address",
                &format!("name={ifname}"), "source=static",
                "addr=198.18.0.1", "mask=255.254.0.0", "gateway=none",
            ]);
            let _ = run_netsh_silent(&[
                "interface", "ipv4", "set", "subinterface",
                &ifname, &format!("mtu={mtu}"), "store=active",
            ]);
            let _ = run_netsh_silent(&[
                "interface", "ip", "set", "dns",
                &format!("name={ifname}"), "static", &dns_ip, "validate=no",
            ]);
            for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
                let _ = run_netsh_silent(&[
                    "interface", "ipv4", "add", "route",
                    prefix, &ifname, "198.18.0.1", "metric=2", "store=active",
                ]);
            }

            // Win32 auto-reset event for zero-CPU wakeup on both backplane commands and shutdown!
            let cmd_wake_ev = CreateEventW(null(), 0, 0, null());
            let wake_ev_usize = cmd_wake_ev as usize;

            let stop_flag = Arc::new(AtomicBool::new(false));
            let stop_for_watcher = stop_flag.clone();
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
            let ifname_cleanup = ifname.clone();
            let eng_thread = engine.clone();

            std::thread::Builder::new()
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

                    // Proxy channel that signals `wake_ev_p` immediately whenever Tokio sends a backplane cmd!
                    let (cmd_tx, mut bridge_rx) = mpsc::unbounded_channel::<TunBackplaneCmd>();
                    if !wake_ev_p.is_null() {
                        handle.spawn(async move {
                            while let Some(c) = bridge_rx.recv().await {
                                let _ = raw_cmd_tx.send(c);
                                while let Ok(more) = bridge_rx.try_recv() {
                                    let _ = raw_cmd_tx.send(more);
                                }
                                SetEvent(wake_ev_usize as *mut c_void);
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

                        for _ in 0..128 {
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
                        if queued_l3 > 0 {
                            stack.poll_stack(now_ms);
                            process_stack_events(&eng_thread, &mut stack, &mut flow_senders, &cmd_tx);
                        }

                        let mut handled_cmds = 0usize;
                        for _ in 0..128 {
                            let Ok(cmd) = raw_cmd_rx.try_recv() else { break };
                            apply_backplane_cmd(cmd, &mut stack, &mut flow_senders, now_ms);
                            handled_cmds += 1;
                        }
                        if handled_cmds > 0 {
                            process_stack_events(&eng_thread, &mut stack, &mut flow_senders, &cmd_tx);
                        }

                        if now_ms - last_reap_ms >= 350 {
                            last_reap_ms = now_ms;
                            if stack.active_flow_count() > 0 {
                                stack.poll_stack(now_ms);
                                process_stack_events(&eng_thread, &mut stack, &mut flow_senders, &cmd_tx);
                            }
                        }

                        let mut sent_l3 = 0usize;
                        while let Some(l3_out) = stack.pop_outbound_l3() {
                            if !l3_out.is_empty() {
                                let out_ptr = fn_alloc_send_pkt(session_p, l3_out.len() as u32);
                                if !out_ptr.is_null() {
                                    std::ptr::copy_nonoverlapping(l3_out.as_ptr(), out_ptr, l3_out.len());
                                    fn_send_pkt(session_p, out_ptr);
                                }
                            }
                            sent_l3 += 1;
                        }

                        if queued_l3 == 0 && handled_cmds == 0 && sent_l3 == 0 {
                            let sleep_ms = if stack.active_flow_count() > 0 { 250u32 } else { 1000u32 };
                            if !wait_ev.is_null() && !wake_ev_p.is_null() {
                                let handles = [wait_ev, wake_ev_p];
                                let _ = WaitForMultipleObjects(2, handles.as_ptr(), 0, sleep_ms);
                            } else {
                                std::thread::sleep(std::time::Duration::from_millis(25));
                            }
                        }
                    }

                    for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
                        let _ = run_netsh_silent(&[
                            "interface", "ipv4", "delete", "route",
                            prefix, &ifname_cleanup, "store=active",
                        ]);
                    }
                    fn_end_session(session_p);
                    fn_close_adapter(adapter_p);
                    if !wake_ev_p.is_null() {
                        let _ = CloseHandle(wake_ev_p);
                    }
                    let _ = FreeLibrary(h_mod_p);
                    hajimi_protocol::carriers::set_windows_outbound_binding(0, None);
                    hajimi_dns::resolver::set_dns_windows_outbound_binding(0, None);
                    hajimi_dns::resolver::set_dns_tun_active(false);
                    eng_thread.push_log("INFO", "Windows Wintun virtual adapter stopped and routes restored");
                })
                .map_err(|e| format!("启动 Wintun 转发线程失败: {e}"))?;
        }

        let ip_label = phys_v4_opt.map(|v| v.to_string()).unwrap_or_else(|| "auto".to_string());
        engine.push_log(
            "INFO",
            format!("Windows Wintun '{ifname}' active (198.18.0.1/15, bound physical NIC ifindex={phys_idx}, ip={ip_label})"),
        );
        Ok(format!(
            "已激活 {ifname} 虚拟网卡 (锁定物理出口 IP {ip_label} · 索引 #{phys_idx})"
        ))
    }
}
