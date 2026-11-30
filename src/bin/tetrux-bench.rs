//! Tetrux Comprehensive 7-Suite L4 NLB Benchmark Harness.
//!
//! Benchmarks:
//! 1. Kernel-Bypass Zero-Copy UMEM L4 Packet Engine (NAT, DSR, Multi-Core Scaling, Micro-Burst, 0-Alloc Proof)
//! 2. L4 TCP High-Throughput Bulk Transfer (Baseline std::net Proxy vs Tetrux)
//! 3. L4 TCP RPC Throughput & Tail Latency (Baseline vs Tetrux Interrupt vs Tetrux Adaptive Busy-Poll)
//! 4. Mixed Elephant + Mouse Tail Latency Isolation (Fair Work-Budgeting Proof)
//! 5. Extreme Burst & Connection Storm Handling + Idle CPU Recovery
//! 6. L4 UDP Mode-Switch Reduction (recvfrom/sendto vs Darwin recvmsg_x/sendmsg_x Batching)
//! 7. Low Memory Footprint & Idle Scaling (1,000 Concurrent Connections RSS & CPU)

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tetrux::control::{start_control_plane, StatsProvider};
use tetrux::engine::bypass::{
    build_test_ipv4_packet, create_bypass_queue_pair, read_bypass_stats, BypassConfig,
    BypassCounters, BypassForwardMode, BypassWorker, PacketDesc, UmemArena, BURST_SIZE,
};
use tetrux::engine::tcp::{start_tcp_nlb, TcpEngineConfig};
use tetrux::engine::udp::{start_udp_nlb, UdpEngineConfig};
use tetrux::lb::balancer::{BackendPool, BackendSpec, LbAlgorithm};
use tetrux::lb::dns::DnsManager;
use tetrux::mem::cache::CachePadded;
use tetrux::metrics::alloc_tracker::{AllocSnapshot, CountingAllocator};
use tetrux::metrics::histogram::LatencyHistogram;
use tetrux::sys::{self, EndpointV4, IoStatus, Poller, ProcessMetrics};

#[global_allocator]
static GLOBAL_ALLOC: CountingAllocator = CountingAllocator;

// ============================================================================
// High-Performance Non-Blocking kqueue TCP Echo Backends (so backends never bottleneck NLB)
// ============================================================================

struct FastTcpBackend {
    endpoint: EndpointV4,
    stop: Arc<AtomicBool>,
    wake: sys::WakeHandle,
    thread: Option<JoinHandle<()>>,
}

impl FastTcpBackend {
    fn start(wid: usize) -> Self {
        let (lfd, bound) =
            sys::create_tcp_listener(EndpointV4::from_octets(127, 0, 0, 1, 0), 4096, false, 262_144)
                .expect("backend listen failed");
        let mut poller = Poller::new(512).expect("backend poller failed");
        let wake = poller.wake_handle();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);

        let thread = std::thread::Builder::new()
            .name(format!("bench-be-{wid}"))
            .spawn(move || {
                sys::pin_thread_performance(wid + 4);
                poller.add_read(lfd, u64::MAX, false);
                let mut events = Vec::with_capacity(512);
                let mut scratch = vec![0u8; 65536];
                // Per-FD pending echo buffer (offset, buf) so backpressure NEVER stalls other conns!
                let mut pending: HashMap<sys::Fd, (usize, Vec<u8>)> = HashMap::new();
                while !stop_c.load(Ordering::Relaxed) {
                    let n = poller.poll(&mut events, Some(10_000_000)).unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    for i in 0..events.len() {
                        let ev = events[i];
                        if ev.is_user {
                            continue;
                        }
                        if ev.token == u64::MAX {
                            loop {
                                match sys::accept_nonblock(lfd, false) {
                                    Ok(Some((cfd, _))) => {
                                        poller.add_read(cfd, cfd as u64, false);
                                        pending.insert(cfd, (0, Vec::new()));
                                    }
                                    _ => break,
                                }
                            }
                        } else {
                            let fd = ev.token as sys::Fd;
                            if ev.error {
                                pending.remove(&fd);
                                sys::close_fd(fd);
                                continue;
                            }
                            if ev.writable {
                                let mut close = false;
                                if let Some((off, buf)) = pending.get_mut(&fd) {
                                    while *off < buf.len() {
                                        match sys::write_nb(fd, &buf[*off..]) {
                                            IoStatus::Ok(w) if w > 0 => *off += w,
                                            IoStatus::Ok(_) | IoStatus::WouldBlock => {
                                                poller.arm_write_oneshot(fd, fd as u64);
                                                break;
                                            }
                                            _ => {
                                                close = true;
                                                break;
                                            }
                                        }
                                    }
                                    if !close && *off >= buf.len() {
                                        buf.clear();
                                        *off = 0;
                                        poller.enable_read(fd, fd as u64);
                                    }
                                }
                                if close {
                                    pending.remove(&fd);
                                    sys::close_fd(fd);
                                    continue;
                                }
                            }
                            if ev.readable || ev.eof {
                                let has_pending = pending
                                    .get(&fd)
                                    .map(|(off, buf)| *off < buf.len())
                                    .unwrap_or(false);
                                if has_pending {
                                    poller.disable_read(fd);
                                    continue;
                                }
                                let mut close = false;
                                // Fair 1-read turn in backend so backend itself doesn't HoL-block mice!
                                match sys::read_nb(fd, &mut scratch) {
                                    IoStatus::Ok(r) => match sys::write_nb(fd, &scratch[..r]) {
                                        IoStatus::Ok(w) if w == r => {}
                                        IoStatus::Ok(w) => {
                                            if let Some((off, buf)) = pending.get_mut(&fd) {
                                                *off = 0;
                                                buf.clear();
                                                buf.extend_from_slice(&scratch[w..r]);
                                                poller.arm_write_oneshot(fd, fd as u64);
                                                poller.disable_read(fd);
                                            }
                                        }
                                        IoStatus::WouldBlock => {
                                            if let Some((off, buf)) = pending.get_mut(&fd) {
                                                *off = 0;
                                                buf.clear();
                                                buf.extend_from_slice(&scratch[..r]);
                                                poller.arm_write_oneshot(fd, fd as u64);
                                                poller.disable_read(fd);
                                            }
                                        }
                                        _ => close = true,
                                    },
                                    IoStatus::WouldBlock => {}
                                    IoStatus::Eof | IoStatus::Error(_) => close = true,
                                }
                                if close {
                                    pending.remove(&fd);
                                    sys::close_fd(fd);
                                }
                            }
                        }
                    }
                }
                for (fd, _) in pending.drain() {
                    sys::close_fd(fd);
                }
                sys::close_fd(lfd);
            })
            .expect("spawn backend failed");

        Self {
            endpoint: bound,
            stop,
            wake,
            thread: Some(thread),
        }
    }

    fn stop(mut self) {
        self.stop.store(true, Ordering::Release);
        self.wake.wake();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Fast UDP Echo Backend using Darwin `recvmsg_x`/`sendmsg_x` when available.
struct FastUdpBackend {
    endpoint: EndpointV4,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl FastUdpBackend {
    fn start(id: usize) -> Self {
        let (fd, bound) =
            sys::create_udp_socket(EndpointV4::from_octets(127, 0, 0, 1, 0), false, 2 * 1024 * 1024)
                .expect("udp backend bind");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);

        let thread = std::thread::Builder::new()
            .name(format!("bench-udp-be-{id}"))
            .spawn(move || {
                sys::pin_thread_performance(id + 6);
                let mut poller = Poller::new(16).unwrap();
                poller.add_read(fd, 1, false);
                let mut events = Vec::with_capacity(16);
                #[cfg(target_os = "macos")]
                {
                    let mut arena = vec![0u8; 64 * 2048];
                    let mut addrs = [sys::SockAddrIn::default(); 64];
                    let mut iovs = [sys::IoVec {
                        iov_base: std::ptr::null_mut(),
                        iov_len: 0,
                    }; 64];
                    let mut msgs = [sys::MsgHdrX::default(); 64];
                    while !stop_c.load(Ordering::Relaxed) {
                        let n = poller.poll(&mut events, Some(5_000_000)).unwrap_or(0);
                        if n == 0 {
                            continue;
                        }
                        loop {
                            for i in 0..64 {
                                iovs[i] = sys::IoVec {
                                    iov_base: unsafe { arena.as_mut_ptr().add(i * 2048) as *mut std::ffi::c_void },
                                    iov_len: 2048,
                                };
                                msgs[i] = sys::MsgHdrX {
                                    msg_name: &mut addrs[i] as *mut sys::SockAddrIn as *mut std::ffi::c_void,
                                    msg_namelen: std::mem::size_of::<sys::SockAddrIn>() as u32,
                                    msg_iov: &mut iovs[i] as *mut sys::IoVec,
                                    msg_iovlen: 1,
                                    msg_control: std::ptr::null_mut(),
                                    msg_controllen: 0,
                                    msg_flags: 0,
                                    msg_datalen: 0,
                                };
                            }
                            let got = sys::recv_udp_batch(fd, &mut msgs).unwrap_or(0);
                            if got == 0 {
                                break;
                            }
                            for i in 0..got {
                                iovs[i].iov_len = msgs[i].msg_datalen;
                                msgs[i].msg_flags = 0;
                                msgs[i].msg_datalen = 0;
                            }
                            let _ = sys::send_udp_batch(fd, &msgs[..got]);
                            if got < 64 {
                                break;
                            }
                        }
                    }
                }
                #[cfg(not(target_os = "macos"))]
                {
                    let mut buf = [0u8; 2048];
                    while !stop_c.load(Ordering::Relaxed) {
                        let n = poller.poll(&mut events, Some(5_000_000)).unwrap_or(0);
                        if n == 0 {
                            continue;
                        }
                        for _ in 0..128 {
                            match sys::recvfrom_nb(fd, &mut buf) {
                                Ok(Some((len, peer))) => {
                                    let _ = sys::sendto_nb(fd, &buf[..len], peer);
                                }
                                _ => break,
                            }
                        }
                    }
                }
                sys::close_fd(fd);
            })
            .unwrap();

        Self {
            endpoint: bound,
            stop,
            thread: Some(thread),
        }
    }

    fn stop(mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Baseline Naive Rust TCP Proxy (std::net thread-per-connection, blocking IO) for comparison!
struct BaselineStdProxy {
    bound_addr: EndpointV4,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl BaselineStdProxy {
    fn start(backends: Vec<EndpointV4>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = match listener.local_addr().unwrap() {
            std::net::SocketAddr::V4(v4) => EndpointV4::from_std(v4),
            _ => unreachable!(),
        };
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);

        let thread = std::thread::spawn(move || {
            let mut rr = 0usize;
            while !stop_c.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((client, _)) => {
                        let _ = client.set_nodelay(true);
                        let _ = client.set_nonblocking(false);
                        let be = backends[rr % backends.len()];
                        rr = rr.wrapping_add(1);
                        let stop_inner = Arc::clone(&stop_c);
                        std::thread::spawn(move || {
                            let Ok(backend) = TcpStream::connect(be.to_std()) else {
                                return;
                            };
                            let _ = backend.set_nodelay(true);
                            let Ok(mut c_rd) = client.try_clone() else {
                                return;
                            };
                            let Ok(mut b_wr) = backend.try_clone() else {
                                return;
                            };
                            let mut c_wr = client;
                            let mut b_rd = backend;
                            let stop_t = Arc::clone(&stop_inner);
                            let h = std::thread::spawn(move || {
                                let mut buf = vec![0u8; 65536];
                                while !stop_t.load(Ordering::Relaxed) {
                                    match c_rd.read(&mut buf) {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => {
                                            if b_wr.write_all(&buf[..n]).is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                                let _ = b_wr.shutdown(std::net::Shutdown::Write);
                            });
                            let mut buf = vec![0u8; 65536];
                            while !stop_inner.load(Ordering::Relaxed) {
                                match b_rd.read(&mut buf) {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if c_wr.write_all(&buf[..n]).is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                            let _ = c_wr.shutdown(std::net::Shutdown::Write);
                            let _ = h.join();
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_micros(200));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            bound_addr: addr,
            stop,
            thread: Some(thread),
        }
    }

    fn stop(mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

// ============================================================================
// Suite 1: True Kernel-Bypass Zero-Copy UMEM L4 Packet Engine
// ============================================================================

fn run_bypass_single(
    label: &str,
    mode: BypassForwardMode,
    workers: usize,
    payload_bytes: usize,
    pkts_per_worker: u64,
    num_flows: usize,
    inflight_cap: usize,
    micro_burst_waves: Option<(usize, usize)>, // (waves, pkts_per_wave)
) {
    let backends = vec![
        BackendSpec::new(EndpointV4::from_octets(10, 0, 1, 1, 8080))
            .with_mac([0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x01]),
        BackendSpec::new(EndpointV4::from_octets(10, 0, 1, 2, 8080))
            .with_mac([0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x02]),
        BackendSpec::new(EndpointV4::from_octets(10, 0, 1, 3, 8080))
            .with_mac([0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x03]),
        BackendSpec::new(EndpointV4::from_octets(10, 0, 1, 4, 8080))
            .with_mac([0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x04]),
    ];
    let pool = BackendPool::new(backends, LbAlgorithm::Maglev);
    let ring_size = 4096usize;
    let frames_per_worker = inflight_cap.clamp(64, 4096);

    let mut cfg = BypassConfig::default();
    cfg.mode = mode;
    cfg.conntrack_capacity = 65_536;
    cfg.gateway_ip = 0xc633_6401; // VIP 198.51.100.1

    // Lock-free atomic spin-gate handshake (zero std::sync::Barrier heap allocations!)
    let stop = Arc::new(AtomicBool::new(false));
    let ready_cnt = Arc::new(AtomicUsize::new(0));
    let go_flag = Arc::new(AtomicBool::new(false));
    let done_cnt = Arc::new(AtomicUsize::new(0));
    let mut lb_threads = Vec::with_capacity(workers);
    let mut nic_threads = Vec::with_capacity(workers);
    let mut all_counters = Vec::with_capacity(workers);

    let payload = vec![0x5Au8; payload_bytes];
    let sample_pkt_len = 14 + 20 + 20 + payload_bytes;

    for w in 0..workers {
        let umem = UmemArena::new(4096).unwrap();
        let (mut nic, lb) = create_bypass_queue_pair(ring_size);
        let counters = Arc::new(CachePadded::new(BypassCounters::default()));
        all_counters.push(Arc::clone(&counters));

        for f in 0..frames_per_worker {
            let flow_id = ((w * 4096) + f) % num_flows;
            let src_ip = 0x0a00_0001u32.wrapping_add((flow_id as u32) >> 10);
            let src_port = 10000u16.wrapping_add((flow_id & 0x3fff) as u16);
            let addr = UmemArena::frame_data_addr(f);
            unsafe {
                let slice = umem.packet_slice_mut(addr, 1500);
                build_test_ipv4_packet(
                    slice,
                    [0x10, 0x20, 0x30, 0x40, 0x50, (w as u8) + 1],
                    [0x02, 0x54, 0x45, 0x54, 0x52, 0x58],
                    src_ip,
                    0xc633_6401, // VIP 198.51.100.1
                    src_port,
                    443,
                    6, // TCP
                    &payload,
                );
            }
        }

        let worker = BypassWorker::new(
            w,
            cfg.clone(),
            Arc::clone(&umem),
            Arc::clone(&pool),
            Arc::clone(&counters),
        );
        let stop_lb = Arc::clone(&stop);
        let rc_lb = Arc::clone(&ready_cnt);
        let gf_lb = Arc::clone(&go_flag);
        lb_threads.push(
            std::thread::Builder::new()
                .name(format!("bypass-lb-{w}"))
                .spawn(move || {
                    rc_lb.fetch_add(1, Ordering::Release);
                    while !gf_lb.load(Ordering::Acquire) {
                        sys::cpu_relax();
                    }
                    worker.run_pmd_loop(lb, stop_lb);
                })
                .unwrap(),
        );

        let umem_nic = Arc::clone(&umem);
        let rc_nic = Arc::clone(&ready_cnt);
        let gf_nic = Arc::clone(&go_flag);
        let dc_nic = Arc::clone(&done_cnt);
        nic_threads.push(
            std::thread::Builder::new()
                .name(format!("bypass-nic-{w}"))
                .spawn(move || {
                    sys::pin_thread_performance(w + workers);
                    let mut hist = LatencyHistogram::new();
                    let mut free_frames: Vec<u64> = (0..frames_per_worker)
                        .map(UmemArena::frame_data_addr)
                        .collect();
                    let mut rx_batch = [PacketDesc::default(); BURST_SIZE];
                    let mut tx_batch = [PacketDesc::default(); BURST_SIZE];
                    rc_nic.fetch_add(1, Ordering::Release);
                    while !gf_nic.load(Ordering::Acquire) {
                        sys::cpu_relax();
                    }

                    if let Some((waves, pkts_per_wave)) = micro_burst_waves {
                        for _wave in 0..waves {
                            let mut sent = 0usize;
                            let mut recvd = 0usize;
                            while recvd < pkts_per_wave {
                                let mut to_send = 0usize;
                                while to_send < BURST_SIZE && sent < pkts_per_wave {
                                    if let Some(addr) = free_frames.pop() {
                                        let ts = sys::fast_now_ns();
                                        unsafe { umem_nic.write_headroom_ts(addr, ts) };
                                        tx_batch[to_send] = PacketDesc {
                                            addr,
                                            len: sample_pkt_len as u32,
                                            options: 0,
                                        };
                                        to_send += 1;
                                        sent += 1;
                                    } else {
                                        break;
                                    }
                                }
                                if to_send > 0 {
                                    let p = nic.rx_tx_to_lb.push_batch(&tx_batch[..to_send]);
                                    for d in &tx_batch[p..to_send] {
                                        free_frames.push(d.addr);
                                        sent -= 1;
                                    }
                                }
                                let got = nic.tx_rx_from_lb.pop_batch(&mut rx_batch);
                                if got > 0 {
                                    let now = sys::fast_now_ns();
                                    for d in &rx_batch[..got] {
                                        let ts = unsafe { umem_nic.read_headroom_ts(d.addr) };
                                        hist.record_ns(now.saturating_sub(ts));
                                        free_frames.push(d.addr);
                                    }
                                    recvd += got;
                                } else {
                                    sys::cpu_relax();
                                }
                            }
                        }
                    } else {
                        let target = pkts_per_worker;
                        let mut sent = 0u64;
                        let mut recvd = 0u64;
                        let mut sample_ctr = 0u64;
                        let batch_lim = BURST_SIZE.min(frames_per_worker);
                        while recvd < target {
                            let mut to_send = 0usize;
                            while to_send < batch_lim && sent < target {
                                if let Some(addr) = free_frames.pop() {
                                    let stamp = (sample_ctr & 0x7) == 0 && to_send == 0;
                                    if stamp {
                                        unsafe {
                                            umem_nic.write_headroom_ts(addr, sys::fast_now_ns())
                                        };
                                    }
                                    tx_batch[to_send] = PacketDesc {
                                        addr,
                                        len: sample_pkt_len as u32,
                                        options: if stamp { 1 } else { 0 },
                                    };
                                    to_send += 1;
                                    sent += 1;
                                } else {
                                    break;
                                }
                            }
                            if to_send > 0 {
                                sample_ctr = sample_ctr.wrapping_add(1);
                                let p = nic.rx_tx_to_lb.push_batch(&tx_batch[..to_send]);
                                for d in &tx_batch[p..to_send] {
                                    free_frames.push(d.addr);
                                    sent -= 1;
                                }
                            }
                            let got = nic.tx_rx_from_lb.pop_batch(&mut rx_batch);
                            if got > 0 {
                                for d in &rx_batch[..got] {
                                    if d.options == 1 {
                                        let ts = unsafe { umem_nic.read_headroom_ts(d.addr) };
                                        hist.record_ns(sys::fast_now_ns().saturating_sub(ts));
                                    }
                                    // Reset frame offset & EtherType/VIP for loopback UMEM reuse
                                    // (on a real NIC, incoming DMA populates fresh L2/L3 headers).
                                    let fbase = UmemArena::frame_base_of(d.addr);
                                    let orig_addr = fbase + tetrux::engine::bypass::FRAME_HEADROOM as u64;
                                    if mode == BypassForwardMode::DsrIpip {
                                        unsafe {
                                            let p = umem_nic.data_ptr(orig_addr);
                                            *p.add(12) = 0x08;
                                            *p.add(13) = 0x00;
                                        }
                                    } else if mode == BypassForwardMode::FullBidirectionalNat {
                                        unsafe {
                                            let p = umem_nic.data_ptr(orig_addr);
                                            let vip = 0xc633_6401u32.to_be_bytes();
                                            std::ptr::copy_nonoverlapping(vip.as_ptr(), p.add(30), 4);
                                        }
                                    }
                                    free_frames.push(orig_addr);
                                }
                                recvd += got as u64;
                            } else {
                                sys::cpu_relax();
                            }
                        }
                    }
                    dc_nic.fetch_add(1, Ordering::Release);
                    hist
                })
                .unwrap(),
        );
    }

    // All threads finish pre-allocation BEFORE we snapshot AllocSnapshot & RUsage!
    while ready_cnt.load(Ordering::Acquire) < workers * 2 {
        sys::cpu_relax();
    }
    let alloc_start = AllocSnapshot::now();
    let ru_start = sys::sample_process_metrics();
    let t0 = Instant::now();
    go_flag.store(true, Ordering::Release);

    while done_cnt.load(Ordering::Acquire) < workers {
        sys::cpu_relax();
    }
    let elapsed = t0.elapsed();
    let alloc_end = AllocSnapshot::now();
    let ru_end = sys::sample_process_metrics();

    let mut merged_hist = LatencyHistogram::new();
    for t in nic_threads {
        merged_hist.merge(&t.join().unwrap());
    }
    stop.store(true, Ordering::Release);
    for t in lb_threads {
        let _ = t.join();
    }

    let mut total_pkts = 0u64;
    let mut total_drops = 0u64;
    for c in &all_counters {
        let s = read_bypass_stats(c);
        total_pkts += s.tx_packets;
        total_drops += s.drops;
    }

    let secs = elapsed.as_secs_f64();
    let mpps = (total_pkts as f64 / secs) / 1_000_000.0;
    let wire_bytes = (sample_pkt_len.max(64) + 20) as f64;
    let wire_gbps = (total_pkts as f64 * wire_bytes * 8.0 / secs) / 1e9;
    let ns_per_pkt = (secs * 1e9 * workers as f64) / total_pkts.max(1) as f64;
    let alloc_d = AllocSnapshot::delta(alloc_start, alloc_end);
    let ru_d = ProcessMetrics::delta(&ru_start, &ru_end);

    println!(
        "  {:<36} | {:6.2} Mpps | {:7.2} Gbps | {:5.1} ns/pkt | lat(ns) p50={:<5} p99={:<6} p99.9={:<6} | allocs={} drops={} vcs={}",
        label,
        mpps,
        wire_gbps,
        ns_per_pkt,
        merged_hist.percentile_ns(50.0),
        merged_hist.percentile_ns(99.0),
        merged_hist.percentile_ns(99.9),
        alloc_d.allocs,
        total_drops,
        ru_d.voluntary_ctx_switches,
    );
}

fn suite_1_kernel_bypass() {
    println!("\n==================================================================================================================================");
    println!("SUITE 1: TRUE KERNEL-BYPASS ZERO-COPY UMEM L4 ENGINE (AF_XDP/DPDK Ring Model — 0 Syscalls, 0 Copies, 0 Heap Allocs)");
    println!("==================================================================================================================================");
    run_bypass_single("1a. 1-Core NAT (64B wire)", BypassForwardMode::Nat, 1, 10, 4_000_000, 4096, 4096, None);
    run_bypass_single("1b. 1-Core NAT (1024B wire)", BypassForwardMode::Nat, 1, 970, 4_000_000, 4096, 4096, None);
    run_bypass_single("1c. 1-Core DSR L2 (64B wire)", BypassForwardMode::Dsr, 1, 10, 4_000_000, 4096, 4096, None);
    run_bypass_single("1d. 1-Core DSR IPIP Encap (64B)", BypassForwardMode::DsrIpip, 1, 10, 4_000_000, 4096, 4096, None);
    run_bypass_single("1e. 1-Core Full Bidir-NAT (64B)", BypassForwardMode::FullBidirectionalNat, 1, 10, 4_000_000, 4096, 4096, None);
    run_bypass_single("1f. 1-Core Low-Queue NAT (64 inflt)", BypassForwardMode::Nat, 1, 10, 1_000_000, 1024, 64, None);
    run_bypass_single("1g. 2-Core NAT Scaling (64B)", BypassForwardMode::Nat, 2, 10, 4_000_000, 8192, 4096, None);
    run_bypass_single("1h. 4-Core DSR IPIP (1024B wire)", BypassForwardMode::DsrIpip, 4, 970, 4_000_000, 16384, 4096, None);
    run_bypass_single("1i. 4-Core DSR L2 (1024B wire)", BypassForwardMode::Dsr, 4, 970, 4_000_000, 16384, 4096, None);
    run_bypass_single("1j. Micro-Burst (5x40k, 16k flows)", BypassForwardMode::Nat, 1, 10, 0, 16384, 4096, Some((5, 40_000)));
}

// ============================================================================
// Suite 2: L4 TCP High-Throughput Bulk Transfer (Baseline vs Tetrux)
// ============================================================================

fn run_tcp_bulk(target: EndpointV4, streams: usize, duration: Duration) -> (f64, u64, sys::ProcessMetricsDelta) {
    let stop = Arc::new(AtomicBool::new(false));
    let bytes_total = Arc::new(AtomicU64::new(0));
    let bar = Arc::new(Barrier::new(streams + 1));
    let mut handles = Vec::with_capacity(streams);

    for _ in 0..streams {
        let stop_c = Arc::clone(&stop);
        let bytes_c = Arc::clone(&bytes_total);
        let bar_c = Arc::clone(&bar);
        handles.push(std::thread::spawn(move || {
            let mut s = TcpStream::connect(target.to_std()).expect("bulk connect failed");
            let _ = s.set_nodelay(true);
            let mut tx = vec![0x42u8; 65536];
            tx[0] = 0xAA;
            let mut rx = vec![0u8; 65536];
            let mut s_rd = s.try_clone().unwrap();
            let stop_rd = Arc::clone(&stop_c);
            let bytes_rd = Arc::clone(&bytes_c);
            let bar_rd_done = Arc::new(AtomicBool::new(false));

            bar_c.wait();
            let rd_handle = std::thread::spawn(move || {
                while !stop_rd.load(Ordering::Relaxed) {
                    match s_rd.read(&mut rx) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            bytes_rd.fetch_add(n as u64, Ordering::Relaxed);
                        }
                    }
                }
            });
            let _ = s.set_write_timeout(Some(Duration::from_millis(200)));
            while !stop_c.load(Ordering::Relaxed) {
                match s.write(&tx) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(ref e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut => {}
                    Err(_) => break,
                }
            }
            let _ = s.shutdown(std::net::Shutdown::Both);
            let _ = rd_handle.join();
            let _ = bar_rd_done;
        }));
    }

    let ru_start = sys::sample_process_metrics();
    let t0 = Instant::now();
    bar.wait();
    std::thread::sleep(duration);
    stop.store(true, Ordering::Release);
    for h in handles {
        let _ = h.join();
    }
    let elapsed = t0.elapsed().as_secs_f64();
    let ru_end = sys::sample_process_metrics();
    let total_bytes = bytes_total.load(Ordering::Relaxed);
    // Bidirectional echo transfers bytes both C->B and B->C (total proxy throughput = 2 * echoed)
    let gbps = (total_bytes as f64 * 2.0 * 8.0 / elapsed) / 1e9;
    (gbps, total_bytes * 2, ProcessMetrics::delta(&ru_start, &ru_end))
}

fn suite_2_tcp_bulk(backends: &[EndpointV4]) {
    println!("\n==================================================================================================================================");
    println!("SUITE 2: L4 TCP HIGH-THROUGHPUT BULK TRANSFER (8 Concurrent 64 KiB Bidirectional Streams, 2.0s)");
    println!("==================================================================================================================================");

    let dur = Duration::from_secs(2);

    // 2a. Baseline std::net proxy
    let base = BaselineStdProxy::start(backends.to_vec());
    let (b_gbps, b_bytes, b_ru) = run_tcp_bulk(base.bound_addr, 8, dur);
    base.stop();
    println!(
        "  {:<34} | {:6.2} Gbps | {:7.1} MiB | usr={:5.1}ms sys={:5.1}ms | vcs={:<7} ivcs={:<6} | rss={:.1} MiB",
        "Baseline (std::net thread/conn)",
        b_gbps,
        b_bytes as f64 / (1024.0 * 1024.0),
        b_ru.user_time_us as f64 / 1000.0,
        b_ru.sys_time_us as f64 / 1000.0,
        b_ru.voluntary_ctx_switches,
        b_ru.involuntary_ctx_switches,
        b_ru.current_rss_bytes as f64 / (1024.0 * 1024.0),
    );

    // 2b. Tetrux TCP NLB
    let pool = BackendPool::new(
        backends.iter().map(|&e| BackendSpec::new(e)).collect(),
        LbAlgorithm::P2cLeastConn,
    );
    let mut cfg = TcpEngineConfig::default();
    cfg.workers = 4;
    cfg.busy_poll_us = 150;
    cfg.work_budget_bytes = 65_536;
    let nlb = start_tcp_nlb(cfg, pool).unwrap();
    let (t_gbps, t_bytes, t_ru) = run_tcp_bulk(nlb.bound_addr(), 8, dur);
    let st = nlb.stats();
    nlb.stop();
    let fast_pct = if st.fast_path_writes + st.buffered_writes > 0 {
        (st.fast_path_writes as f64 / (st.fast_path_writes + st.buffered_writes) as f64) * 100.0
    } else {
        100.0
    };
    println!(
        "  {:<34} | {:6.2} Gbps | {:7.1} MiB | nlb_cpu={:6.1}ms | vcs={:<7} ivcs={:<6} | rss={:.1} MiB | fast_path={:.1}% ev/poll={:.1}",
        "Tetrux L4 TCP (4w, busy-poll)",
        t_gbps,
        t_bytes as f64 / (1024.0 * 1024.0),
        st.worker_cpu_ns as f64 / 1_000_000.0,
        t_ru.voluntary_ctx_switches,
        t_ru.involuntary_ctx_switches,
        t_ru.current_rss_bytes as f64 / (1024.0 * 1024.0),
        fast_pct,
        if st.poll_calls > 0 { st.poll_events as f64 / st.poll_calls as f64 } else { 0.0 },
    );
}

// ============================================================================
// Suite 3: L4 TCP RPC Throughput & Tail Latency (Baseline vs Interrupt vs Busy-Poll)
// ============================================================================

fn run_tcp_rpc(
    target: EndpointV4,
    clients: usize,
    payload_size: usize,
    duration: Duration,
    pace_us: u64, // 0 = max rate closed-loop; >0 = paced open-loop (no coordinated omission!)
) -> (f64, LatencyHistogram, sys::ProcessMetricsDelta) {
    let stop = Arc::new(AtomicBool::new(false));
    let bar = Arc::new(Barrier::new(clients + 1));
    let mut handles = Vec::with_capacity(clients);

    for _ in 0..clients {
        let stop_c = Arc::clone(&stop);
        let bar_c = Arc::clone(&bar);
        handles.push(std::thread::spawn(move || {
            let mut s = TcpStream::connect(target.to_std()).expect("rpc connect failed");
            let _ = s.set_nodelay(true);
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = s.set_write_timeout(Some(Duration::from_millis(500)));
            let req = vec![0x77u8; payload_size];
            let mut resp = vec![0u8; payload_size];
            let mut hist = LatencyHistogram::new();
            bar_c.wait();

            let mut next_scheduled_ns = sys::fast_now_ns();
            let pace_ns = pace_us * 1_000;

            while !stop_c.load(Ordering::Relaxed) {
                let send_start = if pace_ns > 0 {
                    let now = sys::fast_now_ns();
                    if now < next_scheduled_ns {
                        let wait_ns = next_scheduled_ns - now;
                        if wait_ns > 50_000 {
                            std::thread::sleep(Duration::from_nanos(wait_ns - 30_000));
                        }
                        while sys::fast_now_ns() < next_scheduled_ns {
                            sys::cpu_relax();
                        }
                    }
                    // Open-loop scheduled timestamp avoids Coordinated Omission!
                    let sched = next_scheduled_ns;
                    next_scheduled_ns += pace_ns;
                    sched
                } else {
                    sys::fast_now_ns()
                };

                if s.write_all(&req).is_err() {
                    break;
                }
                if s.read_exact(&mut resp).is_err() {
                    break;
                }
                let done = sys::fast_now_ns();
                hist.record_ns(done.saturating_sub(send_start));
            }
            hist
        }));
    }

    let ru_start = sys::sample_process_metrics();
    let t0 = Instant::now();
    bar.wait();
    std::thread::sleep(duration);
    stop.store(true, Ordering::Release);

    let mut merged = LatencyHistogram::new();
    for h in handles {
        merged.merge(&h.join().unwrap());
    }
    let elapsed = t0.elapsed().as_secs_f64();
    let ru_end = sys::sample_process_metrics();
    let rps = merged.count() as f64 / elapsed;
    (rps, merged, ProcessMetrics::delta(&ru_start, &ru_end))
}

fn suite_3_tcp_rpc(backends: &[EndpointV4]) {
    println!("\n==================================================================================================================================");
    println!("SUITE 3: L4 TCP RPC THROUGHPUT & TAIL LATENCY (32 Clients, 256B Payload, 2.0s)");
    println!("==================================================================================================================================");

    let dur = Duration::from_secs(2);
    let pool_specs: Vec<BackendSpec> = backends.iter().map(|&e| BackendSpec::new(e)).collect();

    // 3a. Max-rate Closed-Loop
    println!("  [3A] Max-Rate Throughput & Tail Latency (32 persistent clients):");
    {
        let base = BaselineStdProxy::start(backends.to_vec());
        let (rps, hist, ru) = run_tcp_rpc(base.bound_addr, 32, 256, dur, 0);
        base.stop();
        let l = hist.summary_us();
        println!(
            "    {:<32} | {:9.0} RPS | p50={:6.1}us p95={:6.1}us p99={:6.1}us p99.9={:7.1}us max={:7.1}us | vcs={:<7} sys={:5.1}ms",
            "Baseline (std::net thread/conn)",
            rps, l.p50_us, l.p95_us, l.p99_us, l.p999_us, l.max_us,
            ru.voluntary_ctx_switches, ru.sys_time_us as f64 / 1000.0
        );
    }
    for (label, busy_us) in [
        ("Tetrux TCP (Interrupt, 0us)", 0u64),
        ("Tetrux TCP (Busy-Poll, 200us)", 200u64),
    ] {
        let pool = BackendPool::new(pool_specs.clone(), LbAlgorithm::P2cLeastConn);
        let mut cfg = TcpEngineConfig::default();
        cfg.workers = 4;
        cfg.busy_poll_us = busy_us;
        let nlb = start_tcp_nlb(cfg, pool).unwrap();
        let (rps, hist, ru) = run_tcp_rpc(nlb.bound_addr(), 32, 256, dur, 0);
        let st = nlb.stats();
        nlb.stop();
        let l = hist.summary_us();
        let sc_per_req = (st.poll_calls + st.read_calls + st.write_calls) as f64 / hist.count().max(1) as f64;
        println!(
            "    {:<32} | {:9.0} RPS | p50={:6.1}us p95={:6.1}us p99={:6.1}us p99.9={:7.1}us max={:7.1}us | vcs={:<7} nlb_cpu={:6.1}ms | sc/req={:.2}",
            label,
            rps, l.p50_us, l.p95_us, l.p99_us, l.p999_us, l.max_us,
            ru.voluntary_ctx_switches, st.worker_cpu_ns as f64 / 1_000_000.0, sc_per_req
        );
    }

    // 3b. Paced Open-Loop (Coordinated-Omission-Free Tail Latency at 20,000 target RPS!)
    println!("  [3B] Open-Loop Paced Tail Latency (16 clients @ 1,250 RPS each = 20,000 RPS target, Coordinated-Omission-Free):");
    for (label, busy_us) in [
        ("Tetrux TCP (Interrupt, 0us)", 0u64),
        ("Tetrux TCP (Busy-Poll, 250us)", 250u64),
    ] {
        let pool = BackendPool::new(pool_specs.clone(), LbAlgorithm::P2cLeastConn);
        let mut cfg = TcpEngineConfig::default();
        cfg.workers = 4;
        cfg.busy_poll_us = busy_us;
        let nlb = start_tcp_nlb(cfg, pool).unwrap();
        let (rps, hist, ru) = run_tcp_rpc(nlb.bound_addr(), 16, 256, dur, 800);
        nlb.stop();
        let l = hist.summary_us();
        println!(
            "    {:<32} | {:9.0} RPS | p50={:6.1}us p95={:6.1}us p99={:6.1}us p99.9={:7.1}us max={:7.1}us | vcs={:<7}",
            label, rps, l.p50_us, l.p95_us, l.p99_us, l.p999_us, l.max_us, ru.voluntary_ctx_switches
        );
    }
}

// ============================================================================
// Suite 4: Mixed Elephant + Mouse Tail Latency Isolation (Fair Work-Budgeting)
// ============================================================================

fn suite_4_mixed_isolation(backends: &[EndpointV4]) {
    println!("\n==================================================================================================================================");
    println!("SUITE 4: TAIL LATENCY ISOLATION (6 Heavy 64 KiB Elephant Streams + 8 Latency-Sensitive 64B Mouse RPCs)");
    println!("==================================================================================================================================");
    let pool_specs: Vec<BackendSpec> = backends.iter().map(|&e| BackendSpec::new(e)).collect();

    for (label, budget, mouse_first) in [
        ("FIFO Unbounded (budget=2MiB)", 2 * 1024 * 1024usize, false),
        ("Tetrux Mouse-First + 16KiB Budget", 16 * 1024usize, true),
    ] {
        let pool = BackendPool::new(pool_specs.clone(), LbAlgorithm::P2cLeastConn);
        let mut cfg = TcpEngineConfig::default();
        cfg.workers = 2; // Deliberately share 2 workers across elephants + mice to stress scheduling fairness!
        cfg.busy_poll_us = 150;
        cfg.work_budget_bytes = budget;
        cfg.mouse_first_scheduling = mouse_first;
        let nlb = start_tcp_nlb(cfg, pool).unwrap();
        let target = nlb.bound_addr();

        let stop = Arc::new(AtomicBool::new(false));
        let elephant_bytes = Arc::new(AtomicU64::new(0));
        let mut elephants = Vec::new();
        for _ in 0..6 {
            let stop_c = Arc::clone(&stop);
            let eb = Arc::clone(&elephant_bytes);
            elephants.push(std::thread::spawn(move || {
                let mut s = TcpStream::connect(target.to_std()).unwrap();
                let _ = s.set_nodelay(true);
                let mut s_rd = s.try_clone().unwrap();
                let stop_r = Arc::clone(&stop_c);
                let eb_r = Arc::clone(&eb);
                let rh = std::thread::spawn(move || {
                    let mut rbuf = vec![0u8; 65536];
                    while !stop_r.load(Ordering::Relaxed) {
                        match s_rd.read(&mut rbuf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                eb_r.fetch_add(n as u64, Ordering::Relaxed);
                            }
                        }
                    }
                });
                let buf = vec![0x33u8; 65536];
                let _ = s.set_write_timeout(Some(Duration::from_millis(100)));
                while !stop_c.load(Ordering::Relaxed) {
                    if s.write(&buf).is_err() && stop_c.load(Ordering::Relaxed) {
                        break;
                    }
                }
                let _ = s.shutdown(std::net::Shutdown::Both);
                let _ = rh.join();
            }));
        }

        // Let elephants ramp up, then measure mouse RPC tail latency alongside them!
        std::thread::sleep(Duration::from_millis(150));
        let t0 = Instant::now();
        let eb_start = elephant_bytes.load(Ordering::Relaxed);
        let (mouse_rps, mouse_hist, _) = run_tcp_rpc(target, 8, 64, Duration::from_secs(2), 0);
        let eb_delta = elephant_bytes.load(Ordering::Relaxed) - eb_start;
        let elephant_gbps = (eb_delta as f64 * 2.0 * 8.0 / t0.elapsed().as_secs_f64()) / 1e9;

        stop.store(true, Ordering::Release);
        for e in elephants {
            let _ = e.join();
        }
        nlb.stop();

        let l = mouse_hist.summary_us();
        println!(
            "  {:<34} | Elephant {:5.2} Gbps | Mouse {:7.0} RPS | Mouse p50={:6.1}us p99={:6.1}us p99.9={:7.1}us max={:7.1}us",
            label, elephant_gbps, mouse_rps, l.p50_us, l.p99_us, l.p999_us, l.max_us
        );
    }
}

// ============================================================================
// Suite 5: Extreme Burst & Connection Storm Handling + Idle CPU Recovery
// ============================================================================

fn suite_5_burst_storm(backends: &[EndpointV4]) {
    println!("\n==================================================================================================================================");
    println!("SUITE 5: BURST & CONNECTION STORM HANDLING (5 Waves x 100 Simultaneous New Conns + 10 RPCs Each + Idle CPU Recovery)");
    println!("==================================================================================================================================");

    let pool = BackendPool::new(
        backends.iter().map(|&e| BackendSpec::new(e)).collect(),
        LbAlgorithm::P2cLeastConn,
    );
    let mut cfg = TcpEngineConfig::default();
    cfg.workers = 4;
    cfg.backlog = 4096;
    cfg.busy_poll_us = 150;
    let nlb = start_tcp_nlb(cfg, pool).unwrap();
    let target = nlb.bound_addr();

    // Measure pre-burst idle CPU over 300ms
    std::thread::sleep(Duration::from_millis(100));
    let idle1_s = sys::sample_process_metrics();
    std::thread::sleep(Duration::from_millis(300));
    let idle1_e = sys::sample_process_metrics();
    let idle1_d = ProcessMetrics::delta(&idle1_s, &idle1_e);
    let pre_idle_cpu_pct = ((idle1_d.user_time_us + idle1_d.sys_time_us) as f64 / 300_000.0) * 100.0;

    let mut total_ok = 0u64;
    let mut total_err = 0u64;
    let mut burst_hist = LatencyHistogram::new();
    let waves = 5usize;
    let conns_per_wave = 100usize;
    let rss_before = sys::sample_process_metrics().current_rss_bytes;
    let t_all = Instant::now();

    for _wave in 0..waves {
        let bar = Arc::new(Barrier::new(conns_per_wave));
        let mut hs = Vec::with_capacity(conns_per_wave);
        for _ in 0..conns_per_wave {
            let b = Arc::clone(&bar);
            hs.push(std::thread::spawn(move || {
                b.wait();
                let t0 = sys::fast_now_ns();
                let Ok(mut s) = TcpStream::connect(target.to_std()) else {
                    return (false, 0u64);
                };
                let _ = s.set_nodelay(true);
                let req = [0x99u8; 128];
                let mut resp = [0u8; 128];
                for _ in 0..10 {
                    if s.write_all(&req).is_err() || s.read_exact(&mut resp).is_err() {
                        return (false, 0u64);
                    }
                }
                (true, sys::fast_now_ns().saturating_sub(t0))
            }));
        }
        for h in hs {
            let (ok, dur_ns) = h.join().unwrap();
            if ok {
                total_ok += 1;
                burst_hist.record_ns(dur_ns);
            } else {
                total_err += 1;
            }
        }
        // Brief pause between waves so workers cycle between idle park and instant burst wakeup!
        std::thread::sleep(Duration::from_millis(25));
    }

    let burst_elapsed = t_all.elapsed();
    let st = nlb.stats();
    let rss_after = sys::sample_process_metrics().current_rss_bytes;

    // Measure post-burst idle CPU recovery over 300ms (proving adaptive busy-poll parks cleanly!)
    std::thread::sleep(Duration::from_millis(80));
    let idle2_s = sys::sample_process_metrics();
    std::thread::sleep(Duration::from_millis(300));
    let idle2_e = sys::sample_process_metrics();
    let idle2_d = ProcessMetrics::delta(&idle2_s, &idle2_e);
    let post_idle_cpu_pct = ((idle2_d.user_time_us + idle2_d.sys_time_us) as f64 / 300_000.0) * 100.0;

    nlb.stop();
    let l = burst_hist.summary_us();
    let wake_total = st.wakeups_sent + st.wakeups_suppressed;
    let wake_sup_pct = if wake_total > 0 {
        (st.wakeups_suppressed as f64 / wake_total as f64) * 100.0
    } else {
        0.0
    };
    println!(
        "  Storm Result: {}/{} succeeded ({} drops) in {:.2}s | Conn+10RPC lat: p50={:.1}us p99={:.1}us p99.9={:.1}us max={:.1}us",
        total_ok,
        waves * conns_per_wave,
        total_err,
        burst_elapsed.as_secs_f64(),
        l.p50_us,
        l.p99_us,
        l.p999_us,
        l.max_us,
    );
    println!(
        "  Efficiency  : peak_active={} peak_pool_bufs={} wakeups_suppressed={:.1}% | RSS {:.1}->{:.1} MiB | Idle CPU pre={:.2}% post={:.2}%",
        st.peak_active,
        st.peak_buffers_used,
        wake_sup_pct,
        rss_before as f64 / (1024.0 * 1024.0),
        rss_after as f64 / (1024.0 * 1024.0),
        pre_idle_cpu_pct,
        post_idle_cpu_pct,
    );
}

// ============================================================================
// Suite 6: L4 UDP Mode-Switch Reduction (recvfrom/sendto vs recvmsg_x/sendmsg_x)
// ============================================================================

fn run_udp_bench(batched: bool, udp_backends: &[EndpointV4], payload_bytes: usize) {
    let pool = BackendPool::new(
        udp_backends.iter().map(|&e| BackendSpec::new(e)).collect(),
        LbAlgorithm::Maglev,
    );
    let mut cfg = UdpEngineConfig::default();
    cfg.batched = batched;
    cfg.batch_size = 64;
    cfg.busy_poll_us = 150;

    let nlb = start_udp_nlb(cfg, pool).unwrap();
    let target = SocketAddrV4::from(nlb.bound_addr().to_std());

    let clients = 4usize;
    let window = 32usize; // Pipelined burst of 32 datagrams in flight per client to exercise batching!
    let stop = Arc::new(AtomicBool::new(false));
    let bar = Arc::new(Barrier::new(clients + 1));
    let mut handles = Vec::with_capacity(clients);

    for cid in 0..clients {
        let stop_c = Arc::clone(&stop);
        let bar_c = Arc::clone(&bar);
        handles.push(std::thread::spawn(move || {
            let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            sock.connect(target).unwrap();
            sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
            let mut tx = vec![0u8; payload_bytes.max(16)];
            let mut rx = vec![0u8; payload_bytes.max(16)];
            let mut hist = LatencyHistogram::new();
            let mut echoed = 0u64;
            bar_c.wait();

            while !stop_c.load(Ordering::Relaxed) {
                let ts = sys::fast_now_ns();
                tx[0..8].copy_from_slice(&ts.to_le_bytes());
                tx[8..16].copy_from_slice(&(cid as u64).to_le_bytes());
                for _ in 0..window {
                    let _ = sock.send(&tx);
                }
                for _ in 0..window {
                    match sock.recv(&mut rx) {
                        Ok(n) if n >= 8 => {
                            let sent_ts = u64::from_le_bytes(rx[0..8].try_into().unwrap());
                            hist.record_ns(sys::fast_now_ns().saturating_sub(sent_ts));
                            echoed += 1;
                        }
                        _ => break,
                    }
                }
            }
            (echoed, hist)
        }));
    }

    let ru_s = sys::sample_process_metrics();
    let t0 = Instant::now();
    bar.wait();
    std::thread::sleep(Duration::from_secs(2));
    stop.store(true, Ordering::Release);

    let mut total_echoed = 0u64;
    let mut merged = LatencyHistogram::new();
    for h in handles {
        let (e, hist) = h.join().unwrap();
        total_echoed += e;
        merged.merge(&hist);
    }
    let elapsed = t0.elapsed().as_secs_f64();
    let ru_e = sys::sample_process_metrics();
    let st = nlb.stats();
    nlb.stop();

    let ru_d = ProcessMetrics::delta(&ru_s, &ru_e);
    let l = merged.summary_us();
    // Each client round-trip = 2 forwarded UDP packets through NLB (C->B + B->C)
    let forwarded_pps = st.tx_packets as f64 / elapsed;
    let total_io_sc = st.recv_syscalls + st.send_syscalls;
    let nlb_cpu_ms = st.worker_cpu_ns as f64 / 1_000_000.0;
    let cpu_ns_per_pkt = st.worker_cpu_ns as f64 / st.tx_packets.max(1) as f64;
    let label = if batched {
        "Tetrux UDP Batched (recvmsg_x)"
    } else {
        "Baseline UDP Single (recvfrom)"
    };
    println!(
        "  {:<32} | {:9.0} PPS | pkts/sc={:5.2} | io_sc={:<7} | nlb_cpu={:5.1}ms ({:5.0} ns/pkt) | p50={:5.1}us p99={:6.1}us p99.9={:6.1}us",
        label,
        forwarded_pps,
        st.pkts_per_syscall(),
        total_io_sc,
        nlb_cpu_ms,
        cpu_ns_per_pkt,
        l.p50_us,
        l.p99_us,
        l.p999_us,
    );
    let _ = (total_echoed, ru_d);
}

fn suite_6_udp_batching() {
    println!("\n==================================================================================================================================");
    println!("SUITE 6: L4 UDP MODE-SWITCH REDUCTION (1-pkt recvfrom/sendto vs 64-pkt Darwin recvmsg_x/sendmsg_x, 2.0s)");
    println!("==================================================================================================================================");
    let b1 = FastUdpBackend::start(0);
    let b2 = FastUdpBackend::start(1);
    let eps = [b1.endpoint, b2.endpoint];
    run_udp_bench(false, &eps, 128);
    run_udp_bench(true, &eps, 128);
    b1.stop();
    b2.stop();
}

// ============================================================================
// Suite 7: Low Memory Footprint & Idle Scaling (1,000 Concurrent Connections)
// ============================================================================

fn suite_7_memory_footprint(backends: &[EndpointV4], nofile_limit: u64) {
    println!("\n==================================================================================================================================");
    println!("SUITE 7: LOW MEMORY FOOTPRINT & IDLE SCALING (Lazy Buffer Lease — ~96B/Conn in Slab, 0 Buffers Leased While Idle)");
    println!("==================================================================================================================================");

    // Each live proxied connection consumes 3 FDs inside this single benchmark process
    // (client + NLB client_fd + NLB backend_fd + backend accepted fd = 4 FDs!).
    let target_conns = ((nofile_limit.saturating_sub(256)) / 4).min(1000) as usize;
    let pool = BackendPool::new(
        backends.iter().map(|&e| BackendSpec::new(e)).collect(),
        LbAlgorithm::Maglev,
    );
    let mut cfg = TcpEngineConfig::default();
    cfg.workers = 4;
    cfg.max_conns_per_worker = 1024;
    cfg.pool_chunks_per_worker = 64; // Lazy pool: only 2 MiB/worker pre-allocated
    cfg.busy_poll_us = 100;
    cfg.idle_timeout_secs = 0;
    let nlb = start_tcp_nlb(cfg, pool).unwrap();
    let target = nlb.bound_addr();

    std::thread::sleep(Duration::from_millis(50));
    let rss_base = sys::sample_process_metrics().current_rss_bytes;

    let mut conns = Vec::with_capacity(target_conns);
    let ping = [0x55u8; 32];
    let mut pong = [0u8; 32];
    for _ in 0..target_conns {
        if let Ok(mut s) = TcpStream::connect(target.to_std()) {
            let _ = s.set_nodelay(true);
            if s.write_all(&ping).is_ok() && s.read_exact(&mut pong).is_ok() {
                conns.push(s);
            }
        }
    }
    let opened = conns.len();
    std::thread::sleep(Duration::from_millis(120));

    let rss_loaded = sys::sample_process_metrics().current_rss_bytes;
    let st_idle_s = nlb.stats();
    let idle_s = sys::sample_process_metrics();
    std::thread::sleep(Duration::from_millis(400));
    let idle_e = sys::sample_process_metrics();
    let st = nlb.stats();
    let idle_d = ProcessMetrics::delta(&idle_s, &idle_e);
    let proc_idle_cpu_pct = ((idle_d.user_time_us + idle_d.sys_time_us) as f64 / 400_000.0) * 100.0;
    let nlb_idle_cpu_pct = (st.worker_cpu_ns.saturating_sub(st_idle_s.worker_cpu_ns) as f64 / 400_000_000.0) * 100.0;

    let rss_delta = rss_loaded.saturating_sub(rss_base);
    let bytes_per_conn = if opened > 0 {
        rss_delta as f64 / opened as f64
    } else {
        0.0
    };
    println!(
        "  Held {} live verified TCP connections simultaneously (4 workers, slab-backed):",
        opened
    );
    println!(
        "  RSS Base={:.2} MiB -> Loaded={:.2} MiB (Delta={:.2} MiB, ~{:.0} B/conn incl. client+backend sockets!)",
        rss_base as f64 / (1024.0 * 1024.0),
        rss_loaded as f64 / (1024.0 * 1024.0),
        rss_delta as f64 / (1024.0 * 1024.0),
        bytes_per_conn,
    );
    println!(
        "  Active Conns={} | Peak Pooled Backpressure Buffers Leased={} | NLB Idle CPU={:.2}% (Total Proc Idle={:.2}%)",
        st.active, st.peak_buffers_used, nlb_idle_cpu_pct, proc_idle_cpu_pct
    );

    drop(conns);
    nlb.stop();
}

// ============================================================================
// Suite 8: Live Control Plane — Dynamic Register, Weight Tuning, DNS & Graceful Drain
// ============================================================================

fn http_call(admin: EndpointV4, method: &str, path: &str, body: &str) -> String {
    let mut s = TcpStream::connect(admin.to_std()).expect("admin connect failed");
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    let _ = s.read_to_string(&mut resp);
    resp.split("\r\n\r\n").nth(1).unwrap_or("").to_string()
}

fn suite_8_control_plane_and_weights(backends: &[EndpointV4]) {
    println!("\n==================================================================================================================================");
    println!("SUITE 8: LIVE CONTROL PLANE — DYNAMIC REGISTER, WEIGHT TUNING (1:1 -> 4:1), DNS, & GRACEFUL DRAIN");
    println!("==================================================================================================================================");

    let pool = BackendPool::new(Vec::new(), LbAlgorithm::RoundRobin);
    let dns = DnsManager::new(Arc::clone(&pool));
    let mut cfg = TcpEngineConfig::default();
    cfg.workers = 2;
    cfg.busy_poll_us = 100;
    let nlb = Arc::new(start_tcp_nlb(cfg, Arc::clone(&pool)).unwrap());
    let stop_cp = Arc::new(AtomicBool::new(false));
    let nlb_stats = Arc::clone(&nlb);
    let admin = start_control_plane(
        EndpointV4::from_octets(127, 0, 0, 1, 0),
        Arc::clone(&pool),
        Arc::clone(&dns),
        StatsProvider::Tcp(Box::new(move || nlb_stats.stats())),
        Arc::clone(&stop_cp),
    )
    .unwrap();
    let admin_ep = admin.bound_addr();
    let nlb_ep = nlb.bound_addr();

    // 1. Register backend[0] via static IP (weight=1) and backend[1] via DNS localhost (weight=1)
    let r1 = http_call(
        admin_ep,
        "POST",
        "/targets",
        &format!(r#"{{"addr":"{}","weight":1}}"#, backends[0]),
    );
    let r2 = http_call(
        admin_ep,
        "POST",
        "/targets",
        &format!(r#"{{"dns":"localhost:{}","weight":1}}"#, backends[1].port),
    );
    println!("  Register static : {r1}");
    println!("  Register DNS    : {r2}");

    // Send 100 short TCP connections -> verify ~50 / 50 split
    for _ in 0..100 {
        let mut s = TcpStream::connect(nlb_ep.to_std()).unwrap();
        s.write_all(b"ping").unwrap();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).unwrap();
    }
    let t_before: Vec<_> = pool.list_targets();
    println!(
        "  Phase 1 (1:1)   : {} total_conns={} (share={:.1}%) | {} total_conns={} (share={:.1}%)",
        t_before[0].endpoint,
        t_before[0].total_conns,
        t_before[0].effective_share_pct,
        t_before[1].endpoint,
        t_before[1].total_conns,
        t_before[1].effective_share_pct,
    );

    // 2. Live tune weight: backend[0] -> 4, backend[1] (DNS) -> 1 (expected 80% / 20%)
    let rw = http_call(
        admin_ep,
        "PUT",
        "/targets/weight",
        &format!(r#"{{"addr":"{}","weight":4}}"#, backends[0]),
    );
    println!("  Tune weight 4:1 : {rw}");
    let c0_prev = t_before[0].total_conns;
    let c1_prev = t_before[1].total_conns;

    for _ in 0..200 {
        let mut s = TcpStream::connect(nlb_ep.to_std()).unwrap();
        s.write_all(b"ping").unwrap();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).unwrap();
    }
    let t_after = pool.list_targets();
    let d0 = t_after[0].total_conns - c0_prev;
    let d1 = t_after[1].total_conns - c1_prev;
    println!(
        "  Phase 2 (4:1)   : {} +{d0} conns ({:.1}%) | {} +{d1} conns ({:.1}%)",
        t_after[0].endpoint,
        d0 as f64 * 100.0 / (d0 + d1) as f64,
        t_after[1].endpoint,
        d1 as f64 * 100.0 / (d0 + d1) as f64,
    );

    // 3. Hold an active connection open, deregister backend[1] with drain=true, verify 0 new traffic hits it!
    let mut held = TcpStream::connect(nlb_ep.to_std()).unwrap();
    held.write_all(b"hold").unwrap();
    let mut hb = [0u8; 4];
    held.read_exact(&mut hb).unwrap();

    let rd = http_call(
        admin_ep,
        "DELETE",
        "/targets",
        &format!(r#"{{"dns":"localhost:{}","drain":true}}"#, backends[1].port),
    );
    println!("  Deregister DNS  : {rd}");
    let c1_drain_base = pool
        .list_targets()
        .iter()
        .find(|t| t.endpoint == backends[1])
        .map(|t| t.total_conns)
        .unwrap_or(t_after[1].total_conns);

    for _ in 0..50 {
        let mut s = TcpStream::connect(nlb_ep.to_std()).unwrap();
        s.write_all(b"ping").unwrap();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).unwrap();
    }
    // Verify held connection still echoes cleanly during drain!
    held.write_all(b"okay").unwrap();
    held.read_exact(&mut hb).unwrap();
    assert_eq!(&hb, b"okay");
    drop(held);

    let c1_post = pool
        .list_targets()
        .iter()
        .find(|t| t.endpoint == backends[1])
        .map(|t| t.total_conns)
        .unwrap_or(c1_drain_base);
    println!(
        "  Drain Verified  : new conns to drained target={} (expected 0) | in-flight held stream=OK",
        c1_post.saturating_sub(c1_drain_base)
    );
    println!("  GET /stats      : {}", http_call(admin_ep, "GET", "/stats", ""));
    let metrics_out = http_call(admin_ep, "GET", "/metrics", "");
    println!(
        "  GET /metrics    : {} bytes (Prometheus OpenMetrics, contains tetrux_tcp_accepted_connections_total={})",
        metrics_out.len(),
        metrics_out.contains("tetrux_tcp_accepted_connections_total")
    );

    // 4. Verify live PROXY Protocol v2 header delivery through TCP NLB!
    let proxy_be = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_be_ep = match proxy_be.local_addr().unwrap() {
        std::net::SocketAddr::V4(v4) => EndpointV4::from_std(v4),
        _ => unreachable!(),
    };
    let pv2_pool = BackendPool::new(vec![BackendSpec::new(proxy_be_ep)], LbAlgorithm::RoundRobin);
    let mut pv2_cfg = TcpEngineConfig::default();
    pv2_cfg.workers = 1;
    pv2_cfg.proxy_protocol_v2 = true;
    let pv2_nlb = start_tcp_nlb(pv2_cfg, pv2_pool).unwrap();
    let pv2_ep = pv2_nlb.bound_addr();
    let pv2_server = std::thread::spawn(move || {
        let (mut s, _) = proxy_be.accept().unwrap();
        let mut buf = [0u8; 32];
        s.read_exact(&mut buf).unwrap();
        buf
    });
    let mut pv2_cli = TcpStream::connect(pv2_ep.to_std()).unwrap();
    let cli_local = match pv2_cli.local_addr().unwrap() {
        std::net::SocketAddr::V4(v4) => EndpointV4::from_std(v4),
        _ => unreachable!(),
    };
    pv2_cli.write_all(b"DATA").unwrap();
    let received = pv2_server.join().unwrap();
    let decoded = tetrux::proto::proxy_v2::decode_v2(&received[..28]).expect("valid PROXY v2 header");
    assert_eq!(&received[28..32], b"DATA");
    println!("  PROXY v2 Live   : decoded={decoded:?} matches_client={cli_local} payload=DATA (OK!)");
    drop(pv2_cli);
    pv2_nlb.drain_and_stop(Duration::from_secs(1));

    admin.stop();
    if let Ok(h) = Arc::try_unwrap(nlb) {
        h.drain_and_stop(Duration::from_secs(1));
    }
}

// ============================================================================
// Suite 9: Head-to-Head Open-Source Comparison (Tetrux vs HAProxy vs NGINX vs Envoy)
// ============================================================================

fn pick_free_tcp_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("pick free tcp port");
    l.local_addr().unwrap().port()
}

fn pick_free_udp_port() -> u16 {
    let s = UdpSocket::bind("127.0.0.1:0").expect("pick free udp port");
    s.local_addr().unwrap().port()
}

fn find_binary(candidates: &[&str]) -> Option<String> {
    for &c in candidates {
        if Path::new(c).exists() {
            return Some(c.to_string());
        }
    }
    None
}

/// Sums resident set size (in KiB) of `root_pid` and all its descendant processes (critical for NGINX master+workers!).
fn measure_process_tree_rss_kib(root_pid: u32) -> u64 {
    let Ok(out) = Command::new("ps")
        .args(["-eo", "pid=,ppid=,rss="])
        .output()
    else {
        return 0;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut rows: Vec<(u32, u32, u64)> = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let (Some(p), Some(pp), Some(r)) = (it.next(), it.next(), it.next()) else {
            continue;
        };
        if let (Ok(pid), Ok(ppid), Ok(rss)) = (p.parse::<u32>(), pp.parse::<u32>(), r.parse::<u64>()) {
            rows.push((pid, ppid, rss));
        }
    }
    let mut tree = vec![root_pid];
    let mut changed = true;
    while changed {
        changed = false;
        for &(pid, ppid, _) in &rows {
            if tree.contains(&ppid) && !tree.contains(&pid) {
                tree.push(pid);
                changed = true;
            }
        }
    }
    rows.iter()
        .filter(|(pid, _, _)| tree.contains(pid))
        .map(|(_, _, rss)| *rss)
        .sum()
}

fn wait_tcp_ready(port: u16, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let addr = format!("127.0.0.1:{port}");
    while Instant::now() < deadline {
        if let Ok(mut s) = TcpStream::connect_timeout(
            &addr.parse().unwrap(),
            Duration::from_millis(100),
        ) {
            let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
            let _ = s.set_write_timeout(Some(Duration::from_millis(200)));
            if s.write_all(b"ping").is_ok() {
                let mut b = [0u8; 4];
                if s.read_exact(&mut b).is_ok() && &b == b"ping" {
                    return true;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

fn wait_udp_ready(port: u16, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    let target: SocketAddrV4 = format!("127.0.0.1:{port}").parse().unwrap();
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let _ = sock.set_read_timeout(Some(Duration::from_millis(120)));
    let payload = [0xABu8; 32];
    let mut buf = [0u8; 64];
    while Instant::now() < deadline {
        let _ = sock.send_to(&payload, target);
        if let Ok((n, _)) = sock.recv_from(&mut buf) {
            if n == 32 && buf[..32] == payload {
                return true;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

fn terminate_child(child: &mut Child) {
    let pid = child.id();
    let _ = Command::new("kill").args(["-TERM", &pid.to_string()]).status();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn measure_external_1000_conns_rss(target: EndpointV4, pid: u32, max_conns: usize) -> (usize, f64, f64, f64) {
    std::thread::sleep(Duration::from_millis(150));
    let idle_kib = measure_process_tree_rss_kib(pid);
    let mut conns = Vec::with_capacity(max_conns);
    let ping = [0x55u8; 32];
    let mut pong = [0u8; 32];
    for _ in 0..max_conns {
        if let Ok(mut s) = TcpStream::connect(target.to_std()) {
            let _ = s.set_nodelay(true);
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
            if s.write_all(&ping).is_ok() && s.read_exact(&mut pong).is_ok() {
                conns.push(s);
            }
        }
    }
    let opened = conns.len();
    std::thread::sleep(Duration::from_millis(200));
    let loaded_kib = measure_process_tree_rss_kib(pid);
    let delta_kib = loaded_kib.saturating_sub(idle_kib);
    let kb_per_conn = if opened > 0 {
        delta_kib as f64 / opened as f64
    } else {
        0.0
    };
    drop(conns);
    std::thread::sleep(Duration::from_millis(100));
    (opened, idle_kib as f64 / 1024.0, loaded_kib as f64 / 1024.0, kb_per_conn)
}

fn run_external_udp_bench(port: u16, payload_bytes: usize, duration: Duration) -> (f64, LatencyHistogram, u64) {
    let target: SocketAddrV4 = format!("127.0.0.1:{port}").parse().unwrap();
    let clients = 4usize;
    let window = 32usize;
    let stop = Arc::new(AtomicBool::new(false));
    let bar = Arc::new(Barrier::new(clients + 1));
    let mut handles = Vec::with_capacity(clients);

    for cid in 0..clients {
        let stop_c = Arc::clone(&stop);
        let bar_c = Arc::clone(&bar);
        handles.push(std::thread::spawn(move || {
            let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            sock.connect(target).unwrap();
            sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
            let mut tx = vec![0u8; payload_bytes.max(16)];
            let mut rx = vec![0u8; payload_bytes.max(16)];
            let mut hist = LatencyHistogram::new();
            let mut echoed = 0u64;
            bar_c.wait();

            while !stop_c.load(Ordering::Relaxed) {
                let ts = sys::fast_now_ns();
                tx[0..8].copy_from_slice(&ts.to_le_bytes());
                tx[8..16].copy_from_slice(&(cid as u64).to_le_bytes());
                for _ in 0..window {
                    let _ = sock.send(&tx);
                }
                for _ in 0..window {
                    match sock.recv(&mut rx) {
                        Ok(n) if n >= 8 => {
                            let sent_ts = u64::from_le_bytes(rx[0..8].try_into().unwrap());
                            hist.record_ns(sys::fast_now_ns().saturating_sub(sent_ts));
                            echoed += 1;
                        }
                        _ => break,
                    }
                }
            }
            (echoed, hist)
        }));
    }

    let t0 = Instant::now();
    bar.wait();
    std::thread::sleep(duration);
    stop.store(true, Ordering::Release);

    let mut total_echoed = 0u64;
    let mut merged = LatencyHistogram::new();
    for h in handles {
        let (e, hist) = h.join().unwrap();
        total_echoed += e;
        merged.merge(&hist);
    }
    let elapsed = t0.elapsed().as_secs_f64();
    // Each client round-trip = 2 forwarded UDP packets through proxy (C->B + B->C)
    let forwarded_pps = (total_echoed as f64 * 2.0) / elapsed;
    (forwarded_pps, merged, total_echoed)
}

fn suite_9_compare_oss(tcp_backends: &[EndpointV4], nofile_limit: u64) {
    println!("\n==================================================================================================================================");
    println!("SUITE 9: HEAD-TO-HEAD OPEN-SOURCE L4 PROXY BENCHMARK (Isolated OS Processes, 4 Workers, Identical Backends & Load Gen)");
    println!("==================================================================================================================================");

    let tetrux_bin = find_binary(&["./target/release/tetrux", "target/release/tetrux"])
        .expect("build release binary first: cargo build --release");
    let haproxy_bin = find_binary(&["/opt/homebrew/opt/haproxy/bin/haproxy", "/opt/homebrew/bin/haproxy"]);
    let nginx_bin = find_binary(&["/opt/homebrew/opt/nginx/bin/nginx", "/opt/homebrew/bin/nginx"]);
    let envoy_bin = find_binary(&["/opt/homebrew/opt/envoy/bin/envoy", "/opt/homebrew/bin/envoy"]);

    let be_csv: String = tcp_backends
        .iter()
        .map(|e| e.to_string())
        .collect::<Vec<_>>()
        .join(",");

    let tmp_dir = std::env::temp_dir().join("tetrux_compare_bench");
    let _ = std::fs::create_dir_all(&tmp_dir);

    struct TcpCandidate {
        name: String,
        port: u16,
        cmd: String,
        args: Vec<String>,
    }

    let mut tcp_candidates: Vec<TcpCandidate> = Vec::new();

    // 1. Tetrux TCP (Busy-Poll 150us, 4 workers)
    {
        let port = pick_free_tcp_port();
        tcp_candidates.push(TcpCandidate {
            name: "Tetrux (4w, busy-poll 150us)".into(),
            port,
            cmd: tetrux_bin.clone(),
            args: vec![
                "--mode".into(), "tcp".into(),
                "--listen".into(), format!("127.0.0.1:{port}"),
                "--backends".into(), be_csv.clone(),
                "--workers".into(), "4".into(),
                "--algo".into(), "p2c".into(),
                "--busy-poll-us".into(), "150".into(),
                "--work-budget".into(), "65536".into(),
                "--max-conns".into(), "4096".into(),
                "--health-ms".into(), "0".into(),
                "--stats-secs".into(), "600".into(),
            ],
        });
    }

    // 2. Tetrux TCP (Interrupt 0us, 4 workers)
    {
        let port = pick_free_tcp_port();
        tcp_candidates.push(TcpCandidate {
            name: "Tetrux (4w, interrupt 0us)".into(),
            port,
            cmd: tetrux_bin.clone(),
            args: vec![
                "--mode".into(), "tcp".into(),
                "--listen".into(), format!("127.0.0.1:{port}"),
                "--backends".into(), be_csv.clone(),
                "--workers".into(), "4".into(),
                "--algo".into(), "p2c".into(),
                "--busy-poll-us".into(), "0".into(),
                "--work-budget".into(), "65536".into(),
                "--max-conns".into(), "4096".into(),
                "--health-ms".into(), "0".into(),
                "--stats-secs".into(), "600".into(),
            ],
        });
    }

    // 3. HAProxy 3.4 (4 threads, mode tcp, leastconn, 64KiB buffer)
    if let Some(ref bin) = haproxy_bin {
        let port = pick_free_tcp_port();
        let cfg_path = tmp_dir.join("haproxy.cfg");
        let mut servers = String::new();
        for (idx, ep) in tcp_backends.iter().enumerate() {
            servers.push_str(&format!("  server s{idx} {ep}\n"));
        }
        let cfg = format!(
            "global\n  nbthread 4\n  maxconn 16384\n  tune.bufsize 65536\n  no log\n\
             defaults\n  mode tcp\n  timeout connect 5s\n  timeout client 60s\n  timeout server 60s\n  option tcp-smart-accept\n  option tcp-smart-connect\n  option dontlognull\n\
             frontend ft_l4\n  bind 127.0.0.1:{port}\n  default_backend bk_l4\n\
             backend bk_l4\n  balance leastconn\n{servers}"
        );
        std::fs::write(&cfg_path, cfg).unwrap();
        tcp_candidates.push(TcpCandidate {
            name: "HAProxy 3.4 (4t, mode tcp)".into(),
            port,
            cmd: bin.clone(),
            args: vec!["-db".into(), "-f".into(), cfg_path.to_string_lossy().into()],
        });
    }

    // 4. NGINX 1.31 stream (4 workers, kqueue, least_conn, 64KiB buffer)
    if let Some(ref bin) = nginx_bin {
        let port = pick_free_tcp_port();
        let cfg_path = tmp_dir.join("nginx_tcp.conf");
        let pid_path = tmp_dir.join("nginx_tcp.pid");
        let mut servers = String::new();
        for ep in tcp_backends {
            servers.push_str(&format!("    server {ep};\n"));
        }
        let cfg = format!(
            "daemon off;\nworker_processes 4;\nworker_rlimit_nofile 16384;\npid {};\nerror_log /dev/null crit;\n\
             events {{\n  use kqueue;\n  worker_connections 4096;\n  multi_accept on;\n}}\n\
             stream {{\n  upstream bk_l4 {{\n    least_conn;\n{servers}  }}\n  server {{\n    listen 127.0.0.1:{port} backlog=4096;\n    proxy_pass bk_l4;\n    proxy_buffer_size 64k;\n    tcp_nodelay on;\n    proxy_connect_timeout 5s;\n    proxy_timeout 60s;\n  }}\n}}\n",
            pid_path.display()
        );
        std::fs::write(&cfg_path, cfg).unwrap();
        tcp_candidates.push(TcpCandidate {
            name: "NGINX 1.31 (4w, stream)".into(),
            port,
            cmd: bin.clone(),
            args: vec!["-c".into(), cfg_path.to_string_lossy().into()],
        });
    }

    // 5. Envoy 1.38 (4 workers, tcp_proxy, LEAST_REQUEST, 64KiB buffer)
    if let Some(ref bin) = envoy_bin {
        let port = pick_free_tcp_port();
        let cfg_path = tmp_dir.join("envoy_tcp.yaml");
        let mut eps = String::new();
        for ep in tcp_backends {
            eps.push_str(&format!(
                "            - endpoint: {{ address: {{ socket_address: {{ address: 127.0.0.1, port_value: {} }} }} }}\n",
                ep.port
            ));
        }
        let cfg = format!(
            "static_resources:\n  listeners:\n    - name: l4_tcp\n      address:\n        socket_address: {{ address: 127.0.0.1, port_value: {port} }}\n      per_connection_buffer_limit_bytes: 65536\n      filter_chains:\n        - filters:\n            - name: envoy.filters.network.tcp_proxy\n              typed_config:\n                \"@type\": type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy\n                stat_prefix: tcp_l4\n                cluster: bk_l4\n  clusters:\n    - name: bk_l4\n      type: STATIC\n      lb_policy: LEAST_REQUEST\n      connect_timeout: 5s\n      per_connection_buffer_limit_bytes: 65536\n      load_assignment:\n        cluster_name: bk_l4\n        endpoints:\n          - lb_endpoints:\n{eps}"
        );
        std::fs::write(&cfg_path, cfg).unwrap();
        tcp_candidates.push(TcpCandidate {
            name: "Envoy 1.38 (4w, tcp_proxy)".into(),
            port,
            cmd: bin.clone(),
            args: vec![
                "-c".into(), cfg_path.to_string_lossy().into(),
                "--concurrency".into(), "4".into(),
                "--log-level".into(), "error".into(),
                "--disable-hot-restart".into(),
                "--base-id".into(), "11".into(),
            ],
        });
    }

    let dur = Duration::from_secs(3);
    let target_conns = ((nofile_limit.saturating_sub(512)) / 3).min(1000) as usize;

    println!("\n  [9A] L4 TCP HEAD-TO-HEAD (3.0s each after warmup | 8x64KiB Bulk | 32c Max-RPC | 20k Open-Loop Paced | 1,000 Conns RSS):");
    let mut json_tcp_rows: Vec<String> = Vec::new();

    for cand in &tcp_candidates {
        let mut child = Command::new(&cand.cmd)
            .args(&cand.args)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("failed to launch {}: {e}", cand.name));

        if !wait_tcp_ready(cand.port, Duration::from_secs(5)) {
            terminate_child(&mut child);
            let mut err = String::new();
            if let Some(mut se) = child.stderr.take() {
                let _ = se.read_to_string(&mut err);
            }
            eprintln!("  [SKIP] {} failed to become ready on port {}: {}", cand.name, cand.port, err.trim());
            continue;
        }
        let pid = child.id();
        let target = EndpointV4::from_octets(127, 0, 0, 1, cand.port);

        // Measure 1,000 live concurrent connections RSS FIRST (clean cold baseline -> 1000 active conns!)
        let (opened, rss_idle, rss_1000, kb_per_conn) =
            measure_external_1000_conns_rss(target, pid, target_conns);

        // Warmup 300ms
        let _ = run_tcp_rpc(target, 8, 256, Duration::from_millis(300), 0);

        // Test 1: TCP Bulk Throughput (8 concurrent 64KiB bidirectional streams)
        let (bulk_gbps, _, _) = run_tcp_bulk(target, 8, dur);
        std::thread::sleep(Duration::from_millis(150));

        // Test 2: TCP Max-Rate RPC (32 persistent clients, 256B payload)
        let (rpc_rps, rpc_hist, _) = run_tcp_rpc(target, 32, 256, dur, 0);
        let rpc_l = rpc_hist.summary_us();
        std::thread::sleep(Duration::from_millis(150));

        // Test 3: Open-Loop Paced 20,000 RPS (Coordinated-Omission-Free)
        let (paced_rps, paced_hist, _) = run_tcp_rpc(target, 16, 256, dur, 800);
        let paced_l = paced_hist.summary_us();

        terminate_child(&mut child);
        std::thread::sleep(Duration::from_millis(200));

        println!(
            "  {:<29} | Bulk {:5.2} Gbps | RPC {:7.0} RPS (p50={:5.1} p99={:6.1} p99.9={:7.1}us) | Paced20k ({:5.0} RPS p50={:5.1} p99={:6.1} p99.9={:7.1}us) | RSS {:5.2}->{:5.2} MiB ({:.2} KB/c, n={})",
            cand.name,
            bulk_gbps,
            rpc_rps, rpc_l.p50_us, rpc_l.p99_us, rpc_l.p999_us,
            paced_rps, paced_l.p50_us, paced_l.p99_us, paced_l.p999_us,
            rss_idle, rss_1000, kb_per_conn, opened,
        );

        json_tcp_rows.push(format!(
            r#"{{"name":"{}","bulk_gbps":{:.2},"rpc_rps":{:.0},"rpc_p50_us":{:.1},"rpc_p99_us":{:.1},"rpc_p999_us":{:.1},"paced_rps":{:.0},"paced_p50_us":{:.1},"paced_p99_us":{:.1},"paced_p999_us":{:.1},"rss_idle_mib":{:.2},"rss_1000_mib":{:.2},"kb_per_conn":{:.2},"conns_opened":{}}}"#,
            cand.name,
            bulk_gbps,
            rpc_rps, rpc_l.p50_us, rpc_l.p99_us, rpc_l.p999_us,
            paced_rps, paced_l.p50_us, paced_l.p99_us, paced_l.p999_us,
            rss_idle, rss_1000, kb_per_conn, opened,
        ));
    }

    // ------------------------------------------------------------------------
    // 9B: L4 UDP Head-to-Head (Tetrux Batched vs Tetrux Unbatched vs NGINX UDP vs Envoy UDP)
    // ------------------------------------------------------------------------
    println!("\n  [9B] L4 UDP HEAD-TO-HEAD (3.0s each after warmup | 4 Clients x 32-Pkt Burst, 128B Payload | Note: HAProxy is TCP-only):");
    let ub1 = FastUdpBackend::start(0);
    let ub2 = FastUdpBackend::start(1);
    let udp_eps = [ub1.endpoint, ub2.endpoint];
    let udp_csv = format!("{},{}", udp_eps[0], udp_eps[1]);

    struct UdpCandidate {
        name: String,
        port: u16,
        cmd: String,
        args: Vec<String>,
    }
    let mut udp_candidates: Vec<UdpCandidate> = Vec::new();

    // 1. Tetrux UDP Batched (recvmsg_x / sendmsg_x)
    {
        let port = pick_free_udp_port();
        udp_candidates.push(UdpCandidate {
            name: "Tetrux UDP (recvmsg_x batch)".into(),
            port,
            cmd: tetrux_bin.clone(),
            args: vec![
                "--mode".into(), "udp".into(),
                "--listen".into(), format!("127.0.0.1:{port}"),
                "--backends".into(), udp_csv.clone(),
                "--workers".into(), "1".into(),
                "--algo".into(), "maglev".into(),
                "--busy-poll-us".into(), "150".into(),
                "--health-ms".into(), "0".into(),
                "--stats-secs".into(), "600".into(),
            ],
        });
    }

    // 2. Tetrux UDP Unbatched (recvfrom / sendto)
    {
        let port = pick_free_udp_port();
        udp_candidates.push(UdpCandidate {
            name: "Tetrux UDP (unbatched)".into(),
            port,
            cmd: tetrux_bin.clone(),
            args: vec![
                "--mode".into(), "udp".into(),
                "--listen".into(), format!("127.0.0.1:{port}"),
                "--backends".into(), udp_csv.clone(),
                "--workers".into(), "1".into(),
                "--algo".into(), "maglev".into(),
                "--busy-poll-us".into(), "150".into(),
                "--unbatched-udp".into(),
                "--health-ms".into(), "0".into(),
                "--stats-secs".into(), "600".into(),
            ],
        });
    }

    // 3. NGINX 1.31 stream UDP
    if let Some(ref bin) = nginx_bin {
        let port = pick_free_udp_port();
        let cfg_path = tmp_dir.join("nginx_udp.conf");
        let pid_path = tmp_dir.join("nginx_udp.pid");
        let cfg = format!(
            "daemon off;\nworker_processes 1;\nworker_rlimit_nofile 16384;\npid {};\nerror_log /dev/null crit;\n\
             events {{\n  use kqueue;\n  worker_connections 4096;\n}}\n\
             stream {{\n  upstream bk_udp {{\n    server {};\n    server {};\n  }}\n  server {{\n    listen 127.0.0.1:{port} udp;\n    proxy_pass bk_udp;\n    proxy_responses 1;\n    proxy_timeout 10s;\n  }}\n}}\n",
            pid_path.display(), udp_eps[0], udp_eps[1]
        );
        std::fs::write(&cfg_path, cfg).unwrap();
        udp_candidates.push(UdpCandidate {
            name: "NGINX 1.31 (stream UDP)".into(),
            port,
            cmd: bin.clone(),
            args: vec!["-c".into(), cfg_path.to_string_lossy().into()],
        });
    }

    // 4. Envoy 1.38 udp_proxy
    if let Some(ref bin) = envoy_bin {
        let port = pick_free_udp_port();
        let cfg_path = tmp_dir.join("envoy_udp.yaml");
        let cfg = format!(
            "static_resources:\n  listeners:\n    - name: l4_udp\n      address:\n        socket_address: {{ address: 127.0.0.1, port_value: {port}, protocol: UDP }}\n      enable_reuse_port: true\n      udp_listener_config:\n        downstream_socket_config: {{}}\n      listener_filters:\n        - name: envoy.filters.udp_listener.udp_proxy\n          typed_config:\n            \"@type\": type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.v3.UdpProxyConfig\n            stat_prefix: udp_l4\n            matcher:\n              on_no_match:\n                action:\n                  name: route\n                  typed_config:\n                    \"@type\": type.googleapis.com/envoy.extensions.filters.udp.udp_proxy.v3.Route\n                    cluster: bk_udp\n  clusters:\n    - name: bk_udp\n      type: STATIC\n      lb_policy: ROUND_ROBIN\n      connect_timeout: 5s\n      load_assignment:\n        cluster_name: bk_udp\n        endpoints:\n          - lb_endpoints:\n            - endpoint: {{ address: {{ socket_address: {{ address: 127.0.0.1, port_value: {}, protocol: UDP }} }} }}\n            - endpoint: {{ address: {{ socket_address: {{ address: 127.0.0.1, port_value: {}, protocol: UDP }} }} }}\n",
            udp_eps[0].port, udp_eps[1].port
        );
        std::fs::write(&cfg_path, cfg).unwrap();
        udp_candidates.push(UdpCandidate {
            name: "Envoy 1.38 (udp_proxy)".into(),
            port,
            cmd: bin.clone(),
            args: vec![
                "-c".into(), cfg_path.to_string_lossy().into(),
                "--concurrency".into(), "1".into(),
                "--log-level".into(), "error".into(),
                "--disable-hot-restart".into(),
                "--base-id".into(), "22".into(),
            ],
        });
    }

    let mut json_udp_rows: Vec<String> = Vec::new();
    for cand in &udp_candidates {
        let mut child = Command::new(&cand.cmd)
            .args(&cand.args)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("failed to launch {}: {e}", cand.name));

        if !wait_udp_ready(cand.port, Duration::from_secs(5)) {
            terminate_child(&mut child);
            let mut err = String::new();
            if let Some(mut se) = child.stderr.take() {
                let _ = se.read_to_string(&mut err);
            }
            eprintln!("  [SKIP] {} failed to become ready on UDP port {}: {}", cand.name, cand.port, err.trim());
            continue;
        }
        let pid = child.id();
        let _ = run_external_udp_bench(cand.port, 128, Duration::from_millis(250));
        let (pps, hist, _) = run_external_udp_bench(cand.port, 128, dur);
        let rss_mib = measure_process_tree_rss_kib(pid) as f64 / 1024.0;
        let l = hist.summary_us();
        terminate_child(&mut child);
        std::thread::sleep(Duration::from_millis(200));

        println!(
            "  {:<29} | {:9.0} PPS | p50={:6.1}us p99={:6.1}us p99.9={:7.1}us | RSS={:5.2} MiB",
            cand.name, pps, l.p50_us, l.p99_us, l.p999_us, rss_mib
        );
        json_udp_rows.push(format!(
            r#"{{"name":"{}","pps":{:.0},"p50_us":{:.1},"p99_us":{:.1},"p999_us":{:.1},"rss_mib":{:.2}}}"#,
            cand.name, pps, l.p50_us, l.p99_us, l.p999_us, rss_mib
        ));
    }

    ub1.stop();
    ub2.stop();

    let json_path = tmp_dir.join("compare_results.json");
    let json_body = format!(
        "{{\n  \"tcp\": [\n    {}\n  ],\n  \"udp\": [\n    {}\n  ]\n}}\n",
        json_tcp_rows.join(",\n    "),
        json_udp_rows.join(",\n    "),
    );
    let _ = std::fs::write(&json_path, &json_body);
    println!("\n  Saved machine-readable comparison results to {}", json_path.display());
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let suite_filter = args
        .iter()
        .position(|a| a == "--suite")
        .and_then(|i| args.get(i + 1))
        .map(|s| s.as_str())
        .unwrap_or("all");

    let nofile = sys::raise_nofile_limit(10_240);
    println!("==================================================================================================================================");
    println!(
        "TETRUX L4 NLB BENCHMARK SUITE | CPUs={} | nofile={} | suite={}",
        sys::num_cpus(),
        nofile,
        suite_filter
    );
    println!("==================================================================================================================================");

    if suite_filter == "all" || suite_filter == "bypass" {
        suite_1_kernel_bypass();
    }

    let need_tcp_backends = matches!(
        suite_filter,
        "all" | "tcp" | "rpc" | "mixed" | "burst" | "memory" | "control" | "compare"
    );
    let backends: Vec<FastTcpBackend> = if need_tcp_backends {
        (0..4).map(FastTcpBackend::start).collect()
    } else {
        Vec::new()
    };
    let be_eps: Vec<EndpointV4> = backends.iter().map(|b| b.endpoint).collect();

    if suite_filter == "all" || suite_filter == "tcp" {
        suite_2_tcp_bulk(&be_eps);
    }
    if suite_filter == "all" || suite_filter == "tcp" || suite_filter == "rpc" {
        suite_3_tcp_rpc(&be_eps);
    }
    if suite_filter == "all" || suite_filter == "mixed" {
        suite_4_mixed_isolation(&be_eps);
    }
    if suite_filter == "all" || suite_filter == "burst" {
        suite_5_burst_storm(&be_eps);
    }
    if suite_filter == "all" || suite_filter == "udp" {
        suite_6_udp_batching();
    }
    if suite_filter == "all" || suite_filter == "memory" {
        suite_7_memory_footprint(&be_eps, nofile);
    }
    if suite_filter == "all" || suite_filter == "control" {
        suite_8_control_plane_and_weights(&be_eps);
    }
    if suite_filter == "compare" {
        suite_9_compare_oss(&be_eps, nofile);
    }

    for b in backends {
        b.stop();
    }
    println!("\n==================================================================================================================================");
    println!("BENCHMARK COMPLETE");
    println!("==================================================================================================================================");
}
