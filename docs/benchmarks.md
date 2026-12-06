# Tetrux Benchmark Methodology & Full Results

All measurements below were collected using Tetrux's built-in harness (`src/bin/tetrux-bench.rs`) on **Apple M3 Pro** (11 cores: 5 P-cores + 6 E-cores, 128B L1 cache lines, macOS Darwin 27.0.0, `rustc 1.91.1 --release` with `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`).

```bash
cargo build --release
./target/release/tetrux-bench --suite all       # Suites 1-8
./target/release/tetrux-bench --suite compare   # Suite 9: head-to-head vs HAProxy, NGINX, Envoy
```

Available `--suite` filters in `src/bin/tetrux-bench.rs`: `all`, `bypass`, `tcp`, `rpc`, `mixed`, `burst`, `udp`, `memory`, `control`, `compare`.

---

## Suite 9: Head-to-Head vs Open-Source L4 Load Balancers (`--suite compare`)

Each proxy ran as its own **isolated OS process** with **4 workers** against the same 4 non-blocking Rust echo backends (`kqueue` TCP / `recvmsg_x` UDP), 64 KiB proxy/socket buffers, 3.0s timed runs after warmup, and full process-tree RSS accounting (master + workers).

### L4 TCP Head-to-Head (4 Workers, Isolated Processes)

| Proxy | Binary Size | TCP Bulk (8×64 KiB) | Max-Rate RPC (32c, 256B) | Max RPC p50 / p99 / p99.9 | Open-Loop 20k RPS p99 / p99.9 | RSS @ 1,000 Conns (Delta/Conn) |
|---|---:|---:|---:|---:|---:|---:|
| **Tetrux (busy-poll 150µs)** | **0.73 MB** | **36.29 Gbps** | 107,906 RPS | 286.7 / 573.4 / **1,212.4 µs** | 3,080.2 / 6,946.8 µs | **4.75 MiB (0.05 KB/c)** |
| **Tetrux (interrupt 0µs)** | **0.73 MB** | **36.05 Gbps** | **112,161 RPS** | 270.3 / **540.7** / 1,736.7 µs | 671.7 / **1,343.5 µs** | **4.89 MiB (0.05 KB/c)** |
| **HAProxy 3.4** (`mode tcp`, 4t) | 4.40 MB | 28.32 Gbps | 106,267 RPS | 286.7 / 671.7 / 2,162.7 µs | 10,223.6 / 20,447.2 µs | 25.81 MiB (4.30 KB/c) |
| **NGINX 1.31** (`stream`, 4w) | 1.40 MB | 28.17 Gbps | 110,496 RPS | **258.0** / 704.5 / 1,736.7 µs | 901.1 / 9,175.0 µs | 53.36 MiB (34.99 KB/c) |
| **Envoy 1.38** (`tcp_proxy`, 4w) | 103.0 MB | 30.00 Gbps | 98,424 RPS | 303.1 / 802.8 / 1,802.2 µs | **573.4** / 1,409.0 µs | 59.03 MiB (16.27 KB/c) |

### L4 UDP Head-to-Head (4 Clients × 32-Pkt Burst, 128B Payload)

| Proxy | Throughput | p50 | p99 | p99.9 | Process RSS | Notes |
|---|---:|---:|---:|---:|---:|---|
| **Tetrux UDP (`recvmsg_x` batch)** | **281,125 PPS** | **835.6 µs** | **1,409.0 µs** | 2,555.9 µs | **3.06 MiB** | +59.3% PPS vs NGINX, +70.4% vs Envoy |
| **Tetrux UDP (unbatched)** | 226,452 PPS | 1,081.3 µs | 1,540.1 µs | **1,802.2 µs** | **2.92 MiB** | Single-datagram `recvfrom`/`sendto` |
| **NGINX 1.31** (`stream` UDP) | 176,483 PPS | 1,212.4 µs | 2,687.0 µs | 3,342.3 µs | 8.94 MiB | 2.9× higher RSS, 1.9× higher p99 |
| **Envoy 1.38** (`udp_proxy`) | 165,008 PPS | 1,278.0 µs | 3,735.6 µs | 24,641.5 µs | 37.84 MiB | 12.4× higher RSS, 2.7× higher p99 |
| **HAProxy 3.4** | N/A | N/A | N/A | N/A | N/A | TCP-only (no L4 UDP proxy) |

### Scope & Platform Trade-Offs

- HAProxy, NGINX, and Envoy include full L7/TLS/HTTP2/HTTP3/gRPC/Wasm/xDS stacks, which increase per-connection state and binary size in exchange for rich L7 features.
- On Linux, HAProxy can use zero-copy `splice()` for TCP bulk streams (Tetrux also exposes `splice_zero_copy` in `src/sys/linux.rs`), and native kernel-bypass engines such as Meta Katran, Cilium XDP, DPVS, and IPVS target Linux eBPF/XDP or DPDK NIC drivers directly.

---

## Suite 1: Kernel-Bypass Zero-Copy UMEM Engine (`--suite bypass`)

Verified with `CountingAllocator` (`src/metrics/alloc_tracker.rs`): **0 syscalls, 0 packet copies, 0 heap allocations, 0 drops, 0 voluntary context switches**.

| Workload | Throughput | Wire Rate | Cost/Pkt | Ring Lat p50 / p99 / p99.9 | Heap Allocs | Drops | Vol. Ctx Sw |
|---|---:|---:|---:|---:|---:|---:|---:|
| 1a. 1-Core NAT (64B wire) | **73.35 Mpps** | 49.29 Gbps | 13.6 ns | 54.3 / 67.6 / 176.1 µs *(4k queue)* | 0 | 0 | 0 |
| 1b. 1-Core NAT (1024B wire) | **76.00 Mpps** | 634.78 Gbps | 13.2 ns | 52.2 / 67.6 / 184.3 µs *(4k queue)* | 0 | 0 | 0 |
| 1c. 1-Core DSR L2 (64B wire) | **111.26 Mpps** | 74.77 Gbps | **9.0 ns** | 35.8 / 44.0 / 124.9 µs *(4k queue)* | 0 | 0 | 0 |
| 1d. 1-Core DSR IPIP Encap (64B) | **100.51 Mpps** | 67.54 Gbps | **9.9 ns** | 39.9 / 50.2 / 116.7 µs *(4k queue)* | 0 | 0 | 0 |
| 1e. 1-Core Full Bidir-NAT (64B) | **66.55 Mpps** | 44.72 Gbps | 15.0 ns | 58.4 / 184.3 / 241.7 µs *(4k queue)* | 0 | 0 | 0 |
| 1f. 1-Core Low-Queue NAT (64 inflight) | **81.55 Mpps** | 54.80 Gbps | 12.3 ns | **0.75 / 0.88 / 0.91 µs** | 0 | 0 | 0 |
| 1g. 2-Core NAT Scaling (64B) | **141.37 Mpps** | 95.00 Gbps | 14.1 ns | 54.3 / 75.8 / 966.7 µs | 0 | 0 | 0 |
| 1h. 4-Core DSR IPIP (1024B wire) | **211.88 Mpps** | **1,769.63 Gbps** | 18.9 ns | 48.1 / 176.1 / 368.6 µs | 0 | 0 | 0 |
| 1i. 4-Core DSR L2 (1024B wire) | **230.90 Mpps** | **1,928.46 Gbps** | 17.3 ns | 42.0 / 167.9 / 335.9 µs | 0 | 0 | 0 |
| 1j. Micro-Burst (5×40k, 16k flows) | **67.24 Mpps** | 45.18 Gbps | 14.9 ns | 52.2 / 167.9 / 167.9 µs | 0 | 0 | 0 |

---

## Suites 2–8: Core Dataplane, Isolation, Burst, UDP, Memory & Control Plane

### Suite 2: L4 TCP Bulk Transfer (8 Concurrent 64 KiB Bidirectional Streams)

| Engine | Throughput | Vol. Ctx Switches | RSS | Delta vs Baseline |
|---|---:|---:|---:|---|
| Baseline (`std::net` thread/conn) | 25.15 Gbps | 444,291 | 22.2 MiB | — |
| **Tetrux L4 TCP (4w, busy-poll)** | **31.68 Gbps** | **209,546** | **16.6 MiB** | +26.0% Gbps, -52.8% vcs, -25.2% RSS |

### Suite 3: L4 TCP RPC Throughput & Tail Latency (256B Payload)

| Mode | Throughput | p50 | p99 | p99.9 | Max | Vol. Ctx Sw |
|---|---:|---:|---:|---:|---:|---:|
| 3A. Max-Rate (32c, Baseline `std::net`) | 95,692 RPS | 319.5 µs | 671.7 µs | 2,424.8 µs | 12,749.8 µs | 575,591 |
| 3A. Max-Rate (**Tetrux TCP Interrupt**) | **100,873 RPS** | 319.5 µs | 483.3 µs | **770.0 µs** | **5,719.8 µs** | **202,140** |
| 3A. Max-Rate (**Tetrux TCP Busy-Poll 200µs**) | 96,895 RPS | 319.5 µs | **466.9 µs** | 1,998.8 µs | 9,574.3 µs | **194,376** |
| 3B. Open-Loop Paced (20k RPS, Interrupt) | 19,999 RPS | 434.2 µs | 802.8 µs | **901.1 µs** | **1,015.3 µs** | 40,106 |
| 3B. Open-Loop Paced (20k RPS, Busy-Poll) | 19,998 RPS | **417.8 µs** | 802.8 µs | **901.1 µs** | 1,051.8 µs | 40,093 |

### Suite 4: Mixed Elephant + Mouse Tail-Latency Isolation (6 Bulk + 8 Mouse RPCs)

| Scheduler | Elephant Throughput | Mouse p99.9 | Mouse Max | Delta |
|---|---:|---:|---:|---|
| FIFO Unbounded (`2 MiB/turn`) | 34.55 Gbps | 2,949.1 µs | 4,394.4 µs | — |
| **Tetrux Mouse-First + 16 KiB Budget** | 29.18 Gbps | **2,293.8 µs** | **3,044.1 µs** | **-22.2% p99.9, -30.7% max** |

### Suite 5: Connection Storm & Idle Recovery (5 Waves × 100 New Conns + 5,000 RPCs)

- **Success rate:** `500 / 500` (0 drops) in `0.26s`
- **Wakeups suppressed:** `80.7%` (coalesced `EVFILT_USER` skipped on active/spinning workers)
- **Peak pooled buffers leased:** `0` | **RSS:** `7.9 -> 8.0 MiB` | **Post-burst idle CPU:** `0.67%`

### Suite 6: L4 UDP Mode-Switch Reduction (`recvfrom`/`sendto` vs `recvmsg_x`/`sendmsg_x`)

| Mode | Throughput | Pkts/Syscall | Total I/O Syscalls | NLB CPU/Pkt | p50 | p99 | p99.9 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Baseline UDP (`recvfrom`/`sendto`) | 216,188 PPS | 0.99 | 873,332 | 4,607 ns | 1,081.3 µs | 1,409.0 µs | 2,818.0 µs |
| **Tetrux UDP Batched (`recvmsg_x`)** | **279,166 PPS** | **32.96** | **33,954** | **3,553 ns** | **835.6 µs** | **1,212.4 µs** | **1,540.1 µs** |
| **Delta** | **+29.1%** | **33.3×** | **-96.1% syscalls** | **-22.9% CPU** | **-22.7%** | **-14.0%** | **-45.3%** |

### Suite 7: Memory Footprint & Idle Scaling (1,000 Live Concurrent TCP Connections)

- **RSS:** `8.02 MiB -> 8.19 MiB` (+0.17 MiB total ≈ 180 bytes/connection including client & backend sockets)
- **Peak pooled backpressure buffers leased:** `0`
- **Isolated NLB idle CPU with 1,000 open connections:** `0.26%`

### Suite 8: Live Control Plane, DNS, Weight Tuning, Prometheus & PROXY v2 (`--suite control`)

- Registered static IP (`weight=1`) + `localhost` DNS target (`weight=1`) → `50.0% / 50.0%` exact connection split.
- Live-tuned weight via `PUT /targets/weight` (`4:1`, zero restart, zero dataplane lock) → `80.0% / 20.0%` (`+160 / +40` conns).
- Deregistered DNS target with `drain: true` → `0` new connections routed to drained target while active held stream stayed alive.
- Verified `GET /metrics` (`1,449 B` Prometheus OpenMetrics) and live **HAProxy PROXY Protocol v2** binary header delivery (`28B` exact client IP:port + payload preserved).
