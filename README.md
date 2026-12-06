<div align="center">

# Tetrux

**Zero-dependency, thread-per-core Rust Layer-4 load balancer with batched OS FFI, zero-alloc slab pools, and a zero-copy kernel-bypass UMEM datapath.**

[![Rust 2021](https://img.shields.io/badge/Rust-Edition_2021-B83B28?style=flat-square)](Cargo.toml)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0_External_Crates-0071E3?style=flat-square)](Cargo.toml)
[![Dataplane](https://img.shields.io/badge/Dataplane-AF__XDP_%2B_kqueue_%2F_epoll-1E7F43?style=flat-square)](src/engine/)
[![XDP eBPF](https://img.shields.io/badge/eBPF-XDP_Line--Rate_Filter-C87D1B?style=flat-square)](ebpf/tetrux_xdp.c)
[![Unit Tests](https://img.shields.io/badge/Unit_Tests-33_Passing-6D3AC7?style=flat-square)](src/lib.rs)

<br />

<img src="docs/assets/hero.jpg" alt="Tetrux isometric studio hardware diorama depicting client edge flows, crimson XDP eBPF silicon gate, floating optical glass zero-copy UMEM ring buffer, multi-bay backend servers, and Direct Server Return optical bypass" width="880" />

*Bare-metal Layer-4 packet forwarding: XDP ingress filtering, lock-free zero-copy UMEM rings, RCU Maglev/P2C routing, and Direct Server Return.*

</div>

---

## Why Tetrux?

General-purpose proxies like HAProxy, NGINX, and Envoy bundle full L7/TLS/HTTP2/gRPC/Wasm stacks, trading per-connection memory (`25.8–59.0 MiB` at 1,000 live TCP connections) and syscall density for L7 programmability. At Tier-0 Layer-4 edge routers, every extra mode switch, heap allocation, and lock contention point directly shows up in tail latency, RSS pressure, and CPU burn under connection storms.

Tetrux strips a Layer-4 load balancer down to zero external crates (`Cargo.toml` links only system `libc`/`libSystem`), a `733 KB` release binary, and three specialized engines: a const-generic userspace zero-copy UMEM packet engine (`src/engine/bypass.rs` + Linux `AF_XDP`/`io_uring` ABI in `src/engine/linux_bypass.rs` and `ebpf/tetrux_xdp.c`), a shared-nothing batched `kqueue`/`epoll` TCP engine (`src/engine/tcp.rs`), and a syscall-batched UDP engine (`src/engine/udp.rs`).

| Capability | How Tetrux Does It | What You Get |
|---|---|---|
| **Zero-Copy UMEM Datapath** | `UmemArena` (2048B frames, 64B `FRAME_HEADROOM`), 16B `PacketDesc` over 128B-padded SPSC rings, 64-pkt burst loop with lookahead=4 L1 write prefetch (`prfm pstl1keep`), RFC 1624 O(1) incremental checksums | **111.3 Mpps** 1-core DSR L2 (`9.0 ns/pkt`), **100.5 Mpps** 1-core DSR IPIP, **230.9 Mpps / 1.93 Tbps** 4-core DSR, **0.75 / 0.88 / 0.91 µs** low-queue p50/p99/p99.9, **0 heap allocs** |
| **Minimal Mode Switches** | Single-syscall `kevent` changelist batching, macOS listener option inheritance, coalesced `EVFILT_USER` wakeups, ARM64 `cntvct_el0` (~2 ns) clock, Darwin `recvmsg_x`/`sendmsg_x` & Linux `recvmmsg`/`sendmmsg` | **36.29 Gbps** TCP bulk (+21–29% vs HAProxy/NGINX/Envoy), **281,125 PPS** UDP (**-96.1%** I/O syscalls, `32.96` pkts/syscall), **80.7%** cross-thread wakeups suppressed |
| **Tail-Latency Isolation** | Adaptive hybrid busy-poll (`2→4→8→16 µs` exponential spin backoff) + Two-Tier Mouse-First scheduler (`ewma_turn_bytes < 8192` dispatched ahead of elephants capped at `work_budget_bytes`) | **540.7 µs** max-rate TCP p99, **-22.2% p99.9** & **-30.7% max** mouse latency under bulk saturation, **0.26%** idle CPU at 1,000 open connections |
| **Ultra-Low Memory Footprint** | Pre-allocated `Slab<TcpConn>` (~96B/slot) + bufferless 64 KiB L1-hot worker scratch fast path; lazy `BufferPool` ring chunks leased only on `EAGAIN` and returned immediately (`NO_BUF`) | **4.75 MiB** isolated RSS across 1,000 live TCP connections (`0.05 KB/conn` delta) — **5.4×–12.4×** lower RSS than HAProxy, NGINX, and Envoy |
| **Lock-Free RCU Routing & HA** | Immutable `RoutingSnapshot` published via atomic `generation` (`MaglevTable` `M=65537` with division-free `fast_mod_65537`, Weighted P2C Vose Alias, Smooth WRR), SYN-shielded 64B `ConntrackTable`, parallel health hysteresis, ExaBGP `/32` control | Zero worker locks on live weight shifts (`0..=1000`), zero established flows evicted during SYN floods, fail-open panic mode (`--max-ejection-pct`), zero-drop `SIGTERM` drain |

---

## Architecture in Motion

<table>
  <tr>
    <td width="50%" valign="top">
      <b>1. Zero-Copy UMEM Burst &amp; DSR IPIP Encapsulation</b><br />
      <img src="docs/diagrams/animated/01-bypass-umem-zerocopy.gif" alt="Animated zero-copy UMEM packet burst showing XDP drop, SPSC descriptor ring, L1 prefetch, 20B RFC 2003 IPIP headroom prepending, and Direct Server Return" width="100%" />
    </td>
    <td width="50%" valign="top">
      <b>2. Two-Tier Mouse-First Scheduler &amp; Lazy BufferPool</b><br />
      <img src="docs/diagrams/animated/02-mouse-first-scheduling.gif" alt="Animated TCP worker dispatching 256B mouse RPCs ahead of 64 KiB bulk elephants via bufferless L1 scratch and lazy BufferPool lease on EAGAIN" width="100%" />
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <b>3. Lock-Free RCU Weight Shift &amp; Graceful Drain</b><br />
      <img src="docs/diagrams/animated/03-rcu-live-reweight-drain.gif" alt="Animated HTTP control plane updating backend weights and draining targets via atomic RCU generation bumps with zero dataplane locks" width="100%" />
    </td>
    <td width="50%" valign="top">
      <b>4. SYN-Flood Conntrack Shield &amp; BGP Anycast Failover</b><br />
      <img src="docs/diagrams/animated/04-syn-shield-and-bgp-failover.gif" alt="Animated SYN flood protection preserving established 64B conntrack slots, fail-open panic mode, and ExaBGP VIP /32 withdrawal on drain" width="100%" />
    </td>
  </tr>
</table>

---

## System Architecture

<img src="docs/diagrams/01-system-architecture.svg" alt="Tetrux end-to-end L4 load balancer architecture covering XDP eBPF ingress, Kernel-Bypass UMEM, TCP and UDP engines, RCU BackendPool, health probes, and BGP Anycast" width="100%" />

<details>
<summary><b>Browse all Architecture Diagrams (SVG + Editable Excalidraw)</b></summary>

<br />

| # | Diagram | Vector SVG | Editable Excalidraw v2 |
|---|---|---|---|
| 01 | End-to-End L4 Load Balancer & Kernel-Bypass Overview | [01-system-architecture.svg](docs/diagrams/01-system-architecture.svg) | [01-system-architecture.excalidraw](docs/diagrams/01-system-architecture.excalidraw) |
| 02 | Kernel-Bypass Zero-Copy UMEM Datapath & Forwarding Modes | [02-kernel-bypass-umem-datapath.svg](docs/diagrams/02-kernel-bypass-umem-datapath.svg) | [02-kernel-bypass-umem-datapath.excalidraw](docs/diagrams/02-kernel-bypass-umem-datapath.excalidraw) |
| 03 | Thread-Per-Core TCP Engine, Mouse-First Scheduler & Memory Layout | [03-tcp-worker-and-memory-layout.svg](docs/diagrams/03-tcp-worker-and-memory-layout.svg) | [03-tcp-worker-and-memory-layout.excalidraw](docs/diagrams/03-tcp-worker-and-memory-layout.excalidraw) |
| 04 | Lock-Free RCU Routing, SYN-Shielded Conntrack & Overload Protection | [04-routing-conntrack-and-resilience.svg](docs/diagrams/04-routing-conntrack-and-resilience.svg) | [04-routing-conntrack-and-resilience.excalidraw](docs/diagrams/04-routing-conntrack-and-resilience.excalidraw) |
| 05 | Hardened Control Plane, DNS Reconciliation & BGP Anycast HA | [05-control-plane-bgp-and-ha.svg](docs/diagrams/05-control-plane-bgp-and-ha.svg) | [05-control-plane-bgp-and-ha.excalidraw](docs/diagrams/05-control-plane-bgp-and-ha.excalidraw) |
| 06 | Measured Performance & Head-to-Head Comparison (Apple M3 Pro) | [06-benchmarks-and-head-to-head.svg](docs/diagrams/06-benchmarks-and-head-to-head.svg) | [06-benchmarks-and-head-to-head.excalidraw](docs/diagrams/06-benchmarks-and-head-to-head.excalidraw) |

<br />

#### 02. Kernel-Bypass Zero-Copy UMEM Datapath
<img src="docs/diagrams/02-kernel-bypass-umem-datapath.svg" alt="Kernel-Bypass UMEM datapath, 2048B frame headroom layout, SPSC rings, and const-generic DSR/IPIP/NAT modes" width="100%" />

#### 03. Thread-Per-Core TCP Engine & Zero-Alloc Memory
<img src="docs/diagrams/03-tcp-worker-and-memory-layout.svg" alt="Thread-per-core TCP worker event loop, ShardedAcceptor SPSC rings, Mouse-First scheduler, and lazy BufferPool lease" width="100%" />

#### 04. Lock-Free RCU Routing, Conntrack & Overload Protection
<img src="docs/diagrams/04-routing-conntrack-and-resilience.svg" alt="RCU BackendPool with Maglev, P2C Vose Alias, Smooth WRR, SYN-shielded 64B ConntrackTable, and parallel health probes" width="100%" />

#### 05. Hardened Control Plane, DNS Discovery & BGP Anycast HA
<img src="docs/diagrams/05-control-plane-bgp-and-ha.svg" alt="Hardened HTTP/JSON and Prometheus control plane with Bearer auth, CIDR/SSRF guards, DNS sync, ExaBGP control, and SIGTERM drain" width="100%" />

#### 06. Measured Performance & Head-to-Head Benchmarks
<img src="docs/diagrams/06-benchmarks-and-head-to-head.svg" alt="Measured throughput, latency, and RSS comparison across Tetrux, HAProxy 3.4, NGINX 1.31, and Envoy 1.38 on Apple M3 Pro" width="100%" />

</details>

---

## Quick Start

### 1. Verify Tests & Build Optimized Binaries (`opt-level = 3`, `lto = "fat"`)

```bash
cargo test
cargo build --release
```

### 2. Run the Built-In Benchmark Harness

```bash
./target/release/tetrux-bench --suite bypass    # Suite 1: zero-copy UMEM DSR/IPIP/NAT + 0-alloc proof
./target/release/tetrux-bench --suite all       # Suites 1-8: bypass, TCP, RPC, mixed, burst, UDP, memory, control
./target/release/tetrux-bench --suite compare   # Suite 9: isolated head-to-head vs HAProxy, NGINX, Envoy
```

### 3. Run the Live L4 Load Balancer (TCP or Batched UDP)

```bash
# TCP L4 NLB with weighted static + DNS targets, PROXY v2, health probes & hardened admin API
./target/release/tetrux \
  --mode tcp \
  --listen 127.0.0.1:8080 \
  --backends 127.0.0.1:9001@5,127.0.0.1:9002@3,localhost:9003@2 \
  --admin 127.0.0.1:9090 \
  --admin-token my-secret \
  --admin-allow 127.0.0.1/32 \
  --workers 4 --algo p2c --busy-poll-us 150 --work-budget 65536 --proxy-protocol-v2

# Batched UDP L4 NLB (Weighted Maglev + Darwin recvmsg_x / Linux recvmmsg)
./target/release/tetrux \
  --mode udp --listen 127.0.0.1:8053 \
  --backends 127.0.0.1:9053@3,127.0.0.1:9054@1 \
  --admin 127.0.0.1:9091 --algo maglev
```

### 4. Mutate Targets, Weights & Scrape Metrics Live (Zero Dataplane Locks)

```bash
curl -s -X PUT http://127.0.0.1:9090/targets/weight -H 'Authorization: Bearer my-secret' \
  -d '{"addr":"127.0.0.1:9001","weight":10}'
curl -s -X DELETE http://127.0.0.1:9090/targets -H 'Authorization: Bearer my-secret' \
  -d '{"addr":"127.0.0.1:9002","drain":true}'
curl -s http://127.0.0.1:9090/metrics -H 'Authorization: Bearer my-secret'
```

See [docs/control-plane.md](docs/control-plane.md) for all 26 CLI flags, HTTP/JSON endpoints, Linux XDP compilation commands, and Anycast BGP operations.

---

## Codebase Map

```text
Tetrux/
├── Cargo.toml                      # Zero external crate dependencies; fat-LTO release & bench profiles
├── ebpf/
│   └── tetrux_xdp.c                # Linux NIC-driver XDP eBPF DDoS drop (XDP_DROP) & AF_XDP XSKMAP redirect
├── src/
│   ├── lib.rs                      # Library root exporting all 9 core modules
│   ├── config.rs                   # Atomic --state-file JSON persistence (write-tmp + fsync + rename)
│   ├── control.rs                  # Hardened HTTP/JSON + Prometheus /metrics admin plane (Bearer, CIDR, SSRF)
│   ├── vip.rs                      # VipRegistry multi-VIP service multiplexer + parallel SIGTERM drain
│   ├── bin/
│   │   ├── tetrux.rs               # Production L4 TCP/UDP CLI, signal handlers (SIGTERM/SIGHUP), ExaBGP hook
│   │   └── tetrux-bench.rs         # 9-suite benchmark harness with CountingAllocator & OSS comparison runner
│   ├── engine/
│   │   ├── bypass.rs               # Const-generic zero-copy UMEM engine (DSR L2, DSR IPIP, NAT, Full-NAT, IPv6)
│   │   ├── linux_bypass.rs         # Exact Linux AF_XDP (XDP_ZEROCOPY) & io_uring (SQPOLL) ABI & mmap rings
│   │   ├── tcp.rs                  # Thread-per-core TCP proxy (ShardedAcceptor/REUSEPORT, Mouse-First, BufferPool)
│   │   └── udp.rs                  # Batched UDP proxy (recvmsg_x/sendmsg_x & recvmmsg/sendmmsg, idle reaper)
│   ├── lb/
│   │   ├── balancer.rs             # Lock-free RCU BackendPool (512 slots), Weighted P2C Vose Alias, Smooth WRR
│   │   ├── maglev.rs               # Weighted Google Maglev consistent hashing (M = 65537, GCD replicas <= 256)
│   │   ├── conntrack.rs            # 64B cache-aligned SYN-flood-shielded stateful ConntrackTable (MAX_PROBE=16)
│   │   ├── hash.rs                 # WyHash 128-bit wymix, Xorshift64 + Lemire range, division-free fast_mod_65537
│   │   ├── health.rs               # Parallel non-blocking kqueue/epoll TCP & HTTP 2xx probes + hysteresis/jitter
│   │   ├── ratelimit.rs            # Worker-local O(1) 16,384-slot per-IP fixed-point token bucket & conn cap
│   │   ├── dns.rs                  # Background multi-A DNS pool reconciliation with last-known-good fail-safe
│   │   ├── bgp.rs                  # ExaBGP / BIRD / GoBGP Anycast VIP /32 announce & withdrawal controller
│   │   └── arp.rs                  # Dynamic RFC 826 ARP neighbor table with lock-free RCU generation counter
│   ├── mem/
│   │   ├── cache.rs                # 128B CachePadded<T> wrapper + ARM64 prfm / x86_64 _mm_prefetch hints
│   │   ├── slab.rs                 # O(1) intrusive freelist Slab<T> & page-aligned lazy-lease BufferPool
│   │   └── spsc.rs                 # Cache-padded lock-free SPSC ring with cached remote cursors & batch ops
│   ├── metrics/
│   │   ├── alloc_tracker.rs        # Opt-in global CountingAllocator proving 0 hot-path heap allocations
│   │   └── histogram.rs            # 4 KiB L1-resident log-linear HDR LatencyHistogram (10 ns to >10 s)
│   ├── proto/
│   │   ├── json.rs                 # Strict zero-dep RFC-8259 recursive-descent JSON parser (MAX_DEPTH = 16)
│   │   └── proxy_v2.rs             # Zero-alloc HAProxy PROXY Protocol v2 IPv4 (28B) & IPv6 (52B) codec
│   └── sys/
│       ├── macos.rs                # Raw Darwin FFI: batched kqueue, EVFILT_USER, recvmsg_x/sendmsg_x, P-core QoS
│       ├── linux.rs                # Raw Linux FFI: epoll EPOLLET, accept4, recvmmsg/sendmmsg, splice, affinity
│       ├── signal.rs               # Lock-free POSIX SIGTERM / SIGINT / SIGHUP / SIGPIPE handlers
│       └── mod.rs                  # Cross-platform EndpointV4, ARM64 cntvct_el0 clock, process RSS/CPU metrics
├── docs/
│   ├── benchmarks.md               # Full Suite 1-9 methodology, hardware specs & OSS comparison tables
│   ├── control-plane.md            # Complete CLI flag reference, HTTP/JSON API, Linux XDP & BGP scaling notes
│   ├── assets/hero.jpg             # Bespoke isometric studio hardware diorama
│   └── diagrams/                   # 6 Vector SVGs, 6 Editable Excalidraw v2 JSONs & 4 supersampled GIFs
└── scripts/
    └── generate_visuals.py         # Standalone offline visual asset generator (Python 3 stdlib + Pillow)
```

---

## Documentation, Visuals & Verification

- **Full Benchmark Results (Suites 1–9):** [docs/benchmarks.md](docs/benchmarks.md)
- **Control Plane API, CLI Flags & Linux XDP Guide:** [docs/control-plane.md](docs/control-plane.md)
- **Architecture Diagrams & Animations:** [docs/diagrams/](docs/diagrams/) (regenerated offline via `python3 scripts/generate_visuals.py` — see [scripts/generate_visuals.py](scripts/generate_visuals.py))
- **Verification Commands:**
  - `cargo test` — runs all 33 unit tests (ABI layout sizes, RFC 1624 10k-packet checksum verification, DSR IPIP headroom + MTU guard, Full-NAT forward/return symmetry, SYN-flood conntrack shield, Maglev churn/weighting, panic-mode hysteresis, control-plane Bearer/SSRF/Prometheus/BGP drain, atomic state reload, SPSC stress, HDR histogram accuracy)
  - `cargo build --release` — builds fat-LTO `target/release/tetrux` and `target/release/tetrux-bench`
  - `./target/release/tetrux-bench --suite all` — executes Suites 1–8 end-to-end
