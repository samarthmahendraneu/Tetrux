# Tetrux : Ultra-Low-Level Rust L4 Network Load Balancer

**Tetrux** is a zero-dependency, thread-per-core Layer-4 (TCP/UDP & raw L2/L3/L4 packet) Network Load Balancer written in Rust, engineered from scratch for:

- **Minimal kernel/user mode switches & true userspace kernel bypass**
- **Maximum throughput** (111+ Mpps single-core DSR L2, 100+ Mpps single-core DSR IPIP, 230+ Mpps / 1.93 Tbps 4-core DSR, 36.29 Gbps live TCP proxy, 281k PPS live UDP proxy on Apple M3 Pro)
- **Tail-latency optimization** (sub-microsecond kernel-bypass p50/p99/p99.9, 540.7 µs max-rate TCP p99, 1.34 ms open-loop 20k RPS p99.9, mouse-first flow prioritization)
- **Burst absorption** (batched accepts, lock-free SPSC ring distribution, bounded O(1) conntrack eviction, zero drops under 500-connection storms & 200k-packet micro-bursts)
- **Ultra-low memory & CPU footprint** (4.75 MiB isolated RSS across 1,000 live TCP connections vs 25.8-59.0 MiB for HAProxy/NGINX/Envoy, 733 KB zero-dep binary, 0.26% idle NLB CPU, 0 hot-path heap allocations)

---

## Architecture & Low-Level Optimizations

![Tetrux Tier-0 L4 Architecture](docs/diagrams/tetrux-architecture.svg)

*Editable Excalidraw source: [docs/diagrams/tetrux-architecture.excalidraw](docs/diagrams/tetrux-architecture.excalidraw)*

### Key Engineering Techniques

1. **Minimizing User/Kernel Mode Switches**
   - **Single-syscall `kevent` batching (macOS/BSD)**: All FD additions, write-arming (`EV_ONESHOT`), and backpressure read-pauses (`EV_DISABLE`/`EV_ENABLE`) are queued into a `changelist` and submitted inside the **same `kevent()` call** that retrieves ready events.
   - **Listener option inheritance (macOS)**: Accepted sockets inherit `O_NONBLOCK`, `TCP_NODELAY`, `SO_NOSIGPIPE`, and buffer sizes from the listener, eliminating 3-4 syscalls per accepted connection.
   - **Coalesced cross-thread wakeups**: The sharded acceptor suppresses `EVFILT_USER` wakeup syscalls whenever the target worker is active or spinning (**80.7% wakeups suppressed** during connection storms).
   - **Short-read fast exit**: Level-triggered `EVFILT_READ` skips the redundant `EAGAIN` `read()` syscall on RPC responses smaller than the scratch buffer.
   - **Batched UDP syscalls**: Uses native macOS Darwin `recvmsg_x` / `sendmsg_x` (and Linux `recvmmsg` / `sendmmsg`) to send/receive up to 64 datagrams per mode switch (**96.1% reduction in I/O syscalls**, **32.96 pkts/syscall**).
   - **Userspace hardware clock**: Reads ARM64 `cntvct_el0` directly in userspace (~2 ns, 0 syscalls) for timestamps, idle timeouts, spin budgets, and HDR latency histograms.
2. **True Userspace Kernel-Bypass Datapath (`bypass`)**
   - Mirrors Linux `AF_XDP` (`XDP_ZEROCOPY`) / DPDK `rte_ring` + `rte_mempool`: packets remain in a page-aligned `UmemArena`; only 16-byte `PacketDesc` descriptors cross 128B cache-padded lock-free SPSC rings with cached remote head/tail indices.
   - Processes 64-packet bursts with lookahead=4 L1 write prefetch (`prfm pstl1keep` / `_mm_prefetch`), bounded O(1) 64B cache-aligned `ConntrackTable`, O(1) division-free Maglev lookup, and O(1) **RFC 1624 incremental L3/L4 checksum updates** (~10 ns/pkt without scanning payloads).
   - Includes exact Linux `AF_XDP` (`XDP_ZEROCOPY`, `XDP_UMEM_REG`) and `io_uring` (`IORING_SETUP_SQPOLL`) ABI bindings in `src/engine/linux_bypass.rs`.
3. **Tail-Latency & Burst Optimization**
   - **Adaptive Hybrid Busy-Polling with Exponential Spin Backoff** (2 µs -> 4 µs -> 8 µs -> 16 µs up to `busy_poll_us`): eliminates OS wake jitter under load while parking cleanly to **0.26% idle CPU** when quiet.
   - **Two-Tier Mouse-First Scheduler + Work-Budgeting**: Tracks EWMA transfer size per connection; dispatches latency-sensitive mouse RPCs ahead of bulk elephant flows and caps elephant turns to bound head-of-line delay (**-22% p99.9, -31% max latency** under mixed saturation).
   - **Power-of-Two-Choices (P2C) Least-Connections + EWMA Connect Latency**: Avoids herding onto slow backends during bursts.
4. **Ultra-Low Memory Footprint**
   - **Bufferless L1-Hot Fast Path + Lazy `BufferPool` Lease**: Active/idle TCP connections occupy only ~96 bytes in a pre-allocated `Slab<TcpConn>` and hold **zero per-connection buffers** unless write backpressure (`EAGAIN`) occurs, leasing a page-aligned ring chunk on demand and returning it immediately on drain.

---

## Benchmarks

Measured on **Apple M3 Pro (11 cores: 5 P-cores + 6 E-cores, 128B L1 cache lines, macOS Darwin 27.0.0, `rustc 1.91.1 --release` with `lto = "fat"`)**:

### Head-to-Head vs Open-Source L4 Load Balancers (`--suite compare`)

Every proxy ran as its own **isolated OS process** with **4 workers** against the exact same 4 non-blocking Rust backends (`kqueue` TCP / `recvmsg_x` UDP), 64 KiB proxy/socket buffers, 3.0s timed runs after warmup, and full process-tree RSS accounting (master + all workers):

![Tetrux vs HAProxy vs NGINX vs Envoy Benchmarks](docs/diagrams/tetrux-benchmarks.svg)

*Editable Excalidraw source: [docs/diagrams/tetrux-benchmarks.excalidraw](docs/diagrams/tetrux-benchmarks.excalidraw)*

#### L4 TCP Head-to-Head (4 Workers, Isolated Processes)

| Proxy | Binary Size | TCP Bulk (8x64 KiB) | Max-Rate RPC (32c, 256B) | Max RPC p50 / p99 / p99.9 | Open-Loop 20k RPS p99 / p99.9 | RSS @ 1,000 Conns (Delta/Conn) |
|---|---:|---:|---:|---:|---:|---:|
| **Tetrux (busy-poll 150µs)** | **0.73 MB** | **36.29 Gbps** | 107,906 RPS | 286.7 / 573.4 / **1,212.4 µs** | 3,080.2 / 6,946.8 µs | **4.75 MiB (0.05 KB/c)** |
| **Tetrux (interrupt 0µs)** | **0.73 MB** | **36.05 Gbps** | **112,161 RPS** | 270.3 / **540.7** / 1,736.7 µs | 671.7 / **1,343.5 µs** | **4.89 MiB (0.05 KB/c)** |
| **HAProxy 3.4** (`mode tcp`, 4t) | 4.40 MB | 28.32 Gbps | 106,267 RPS | 286.7 / 671.7 / 2,162.7 µs | 10,223.6 / 20,447.2 µs | 25.81 MiB (4.30 KB/c) |
| **NGINX 1.31** (`stream`, 4w) | 1.40 MB | 28.17 Gbps | 110,496 RPS | **258.0** / 704.5 / 1,736.7 µs | 901.1 / 9,175.0 µs | 53.36 MiB (34.99 KB/c) |
| **Envoy 1.38** (`tcp_proxy`, 4w) | 103.0 MB | 30.00 Gbps | 98,424 RPS | 303.1 / 802.8 / 1,802.2 µs | **573.4** / 1,409.0 µs | 59.03 MiB (16.27 KB/c) |

#### L4 UDP Head-to-Head (4 Clients x 32-Pkt Burst, 128B Payload)

| Proxy | Throughput | p50 | p99 | p99.9 | Process RSS | Notes |
|---|---:|---:|---:|---:|---:|---|
| **Tetrux UDP (`recvmsg_x` batch)** | **281,125 PPS** | **835.6 µs** | **1,409.0 µs** | 2,555.9 µs | **3.06 MiB** | **+59.3% PPS vs NGINX, +70.4% vs Envoy** |
| **Tetrux UDP (unbatched)** | 226,452 PPS | 1,081.3 µs | 1,540.1 µs | **1,802.2 µs** | **2.92 MiB** | Single-datagram `recvfrom`/`sendto` |
| **NGINX 1.31** (`stream` UDP) | 176,483 PPS | 1,212.4 µs | 2,687.0 µs | 3,342.3 µs | 8.94 MiB | 2.9x higher RSS, 1.9x higher p99 |
| **Envoy 1.38** (`udp_proxy`) | 165,008 PPS | 1,278.0 µs | 3,735.6 µs | 24,641.5 µs | 37.84 MiB | 12.4x higher RSS, 2.7x higher p99 |
| **HAProxy 3.4** | N/A | N/A | N/A | N/A | N/A | TCP-only (no L4 UDP proxy) |

#### Why Tetrux Outperformed (and Honest Tradeoffs)

- **Bufferless L1-hot fast path & lazy `BufferPool` lease:** Each worker reuses one L1/L2-hot 64 KiB scratch buffer (`read()` -> immediate `write()`) and allocates **0 bytes of per-connection I/O buffer** unless `EAGAIN` backpressure occurs, driving both the +21% to +29% TCP bulk lead and the 5.4x to 12.4x smaller RSS at 1,000 live connections.
- **Minimal kernel transitions & Darwin vector UDP:** Batched `kevent` changelists, short-read fast exit (skipping trailing `EAGAIN` reads on small RPCs), ARM64 `cntvct_el0` 0-syscall timestamps, and native macOS `recvmsg_x`/`sendmsg_x` (64-datagram batching) eliminate user/kernel mode switches.
- **Honest scope & OS caveats:** HAProxy, NGINX, and Envoy carry full L7/TLS/HTTP2/HTTP3/gRPC/Wasm/xDS stacks that add per-connection overhead in exchange for broad L7 capabilities. On Linux, HAProxy also benefits from kernel zero-copy `splice()` for TCP bulk transfers, and Linux kernel-bypass engines (**Meta Katran**, **Cilium XDP**, **DPVS**, **IPVS**) require native Linux eBPF/XDP or DPDK NICs rather than macOS Darwin.

### Suite 1: Kernel-Bypass Zero-Copy UMEM L4 Engine (`0` Syscalls, `0` Copies, `0` Heap Allocs)

| Workload | Throughput | Wire Rate | Cost/Pkt | Ring Lat p50 / p99 / p99.9 | Heap Allocs | Drops | Vol. Ctx Sw |
|---|---:|---:|---:|---:|---:|---:|---:|
| 1a. 1-Core NAT (64B wire) | **73.35 Mpps** | 49.29 Gbps | 13.6 ns | 54.3 / 67.6 / 176.1 µs *(4k queue)* | **0** | **0** | **0** |
| 1b. 1-Core NAT (1024B wire) | **76.00 Mpps** | 634.78 Gbps | 13.2 ns | 52.2 / 67.6 / 184.3 µs *(4k queue)* | **0** | **0** | **0** |
| 1c. 1-Core DSR L2 (64B wire) | **111.26 Mpps** | 74.77 Gbps | **9.0 ns** | 35.8 / 44.0 / 124.9 µs *(4k queue)* | **0** | **0** | **0** |
| 1d. 1-Core **DSR IPIP Encap** (64B) | **100.51 Mpps** | 67.54 Gbps | **9.9 ns** | 39.9 / 50.2 / 116.7 µs *(4k queue)* | **0** | **0** | **0** |
| 1e. 1-Core **Full Bidir-NAT** (64B) | **66.55 Mpps** | 44.72 Gbps | 15.0 ns | 58.4 / 184.3 / 241.7 µs *(4k queue)* | **0** | **0** | **0** |
| 1f. 1-Core Low-Queue NAT (64 inflight) | **81.55 Mpps** | 54.80 Gbps | 12.3 ns | **0.75 / 0.88 / 0.91 µs** | **0** | **0** | **0** |
| 1g. 2-Core NAT Scaling (64B) | **141.37 Mpps** | 95.00 Gbps | 14.1 ns | 54.3 / 75.8 / 966.7 µs | **0** | **0** | **0** |
| 1h. 4-Core **DSR IPIP** (1024B wire) | **211.88 Mpps** | **1,769.63 Gbps** | 18.9 ns | 48.1 / 176.1 / 368.6 µs | **0** | **0** | **0** |
| 1i. 4-Core **DSR L2** (1024B wire) | **230.90 Mpps** | **1,928.46 Gbps** | 17.3 ns | 42.0 / 167.9 / 335.9 µs | **0** | **0** | **0** |
| 1j. Micro-Burst (5×40k, 16k flows) | **67.24 Mpps** | 45.18 Gbps | 14.9 ns | 52.2 / 167.9 / 167.9 µs | **0** | **0** | **0** |

### Suite 2: L4 TCP High-Throughput Bulk Transfer (8 Concurrent 64 KiB Bidirectional Streams)

| Engine | Throughput | Vol. Ctx Switches | RSS | Delta vs Baseline |
|---|---:|---:|---:|---|
| Baseline (`std::net` thread/conn) | 25.15 Gbps | 444,291 | 22.2 MiB | - |
| **Tetrux L4 TCP (4w, busy-poll)** | **31.68 Gbps** | **209,546** | **16.6 MiB** | **+26.0% Gbps, -52.8% vcs, -25.2% RSS** |

### Suite 3: L4 TCP RPC Throughput & Tail Latency (256B Payload)

| Mode | Throughput | p50 | p99 | p99.9 | Max | Vol. Ctx Sw |
|---|---:|---:|---:|---:|---:|---:|
| **3A. Max-Rate (32 clients)** (Baseline `std::net`) | 95,692 RPS | 319.5 µs | 671.7 µs | 2,424.8 µs | 12,749.8 µs | 575,591 |
| **3A. Max-Rate** (**Tetrux TCP Interrupt**) | **100,873 RPS** | 319.5 µs | 483.3 µs | **770.0 µs** | **5,719.8 µs** | **202,140** |
| **3A. Max-Rate** (**Tetrux TCP Busy-Poll 200µs**) | 96,895 RPS | 319.5 µs | **466.9 µs** | 1,998.8 µs | 9,574.3 µs | **194,376** |
| **3B. Open-Loop Paced (20k RPS)** (Tetrux Interrupt) | 19,999 RPS | 434.2 µs | 802.8 µs | **901.1 µs** | **1,015.3 µs** | 40,106 |
| **3B. Open-Loop Paced (20k RPS)** (Tetrux Busy-Poll) | 19,998 RPS | **417.8 µs** | 802.8 µs | **901.1 µs** | 1,051.8 µs | 40,093 |

### Suite 4: Mixed Elephant + Mouse Tail-Latency Isolation (6 Bulk Streams + 8 Mouse RPCs)

| Scheduler | Elephant Throughput | Mouse p99.9 | Mouse Max | Improvement |
|---|---:|---:|---:|---|
| FIFO Unbounded (`2 MiB/turn`) | 34.55 Gbps | 2,949.1 µs | 4,394.4 µs | - |
| **Tetrux Mouse-First + 16 KiB Budget** | 29.18 Gbps | **2,293.8 µs** | **3,044.1 µs** | **-22.2% p99.9, -30.7% max** |

### Suite 5: Connection Storm & Idle CPU Recovery (5 Waves × 100 Simultaneous New Conns + 5,000 RPCs)

- **Success rate:** `500 / 500` (**0 drops**) in `0.26s`
- **Wakeups suppressed:** `80.7%` (coalesced `EVFILT_USER` skipped on active workers)
- **Peak pooled buffers leased:** `0` | **RSS:** `7.9 -> 8.0 MiB` | **Post-burst Idle CPU:** `0.67%`

### Suite 6: L4 UDP Mode-Switch Reduction (`recvfrom`/`sendto` vs Darwin `recvmsg_x`/`sendmsg_x`)

| Mode | Throughput | Pkts/Syscall | Total I/O Syscalls | NLB CPU/Pkt | p50 | p99 | p99.9 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Baseline UDP (`recvfrom`/`sendto`) | 216,188 PPS | 0.99 | 873,332 | 4,607 ns | 1,081.3 µs | 1,409.0 µs | 2,818.0 µs |
| **Tetrux UDP Batched (`recvmsg_x`)** | **279,166 PPS** | **32.96** | **33,954** | **3,553 ns** | **835.6 µs** | **1,212.4 µs** | **1,540.1 µs** |
| **Improvement** | **+29.1%** | **33.3x** | **-96.1% syscalls** | **-22.9% CPU** | **-22.7%** | **-14.0%** | **-45.3%** |

### Suite 7: Low Memory Footprint & Idle Scaling (1,000 Live Concurrent TCP Connections)

- **RSS:** `8.02 MiB -> 8.19 MiB` (**+0.17 MiB total ≈ 180 bytes per live connection** including client/backend socket overhead)
- **Peak pooled backpressure buffers leased:** `0`
- **Isolated NLB Idle CPU with 1,000 open connections:** **`0.26%`**

### Suite 8: Tier-0 Live Control Plane, DNS, Weight Tuning, Prometheus & PROXY v2 (`--suite control`)

- Registered static IP (`weight=1`) + `localhost` DNS target (`weight=1`) → **50.0% / 50.0%** exact connection split
- Live-tuned weight via `PUT /targets/weight` (`4:1`, zero restart, zero dataplane lock) → **80.0% / 20.0%** (`+160 / +40` conns)
- Deregistered DNS target with `drain: true` → **0 new connections** routed to drained target while active held stream stayed alive cleanly
- Verified `GET /metrics` (**1,449 B** Prometheus OpenMetrics) and live **HAProxy PROXY Protocol v2** binary header delivery (`28B` exact client IP:port + payload preserved)

---

## Tier-0 Multi-DC Production Architecture (1 Billion RPS Scale)

Tetrux implements the building blocks required to deploy horizontally across global Anycast BGP ECMP data centers:

- **XDP eBPF Line-Rate Filter & AF_XDP Redirect** ([ebpf/tetrux_xdp.c](ebpf/tetrux_xdp.c), [src/engine/linux_bypass.rs](src/engine/linux_bypass.rs)): Drops blocked DDoS source IPs in the NIC driver before `sk_buff` allocation (`XDP_DROP`), redirects matched VIP flows straight to per-core zero-copy `AF_XDP` UMEM rings (`BPF_MAP_TYPE_XSKMAP`), and passes BGP/SSH management traffic to the kernel (`XDP_PASS`).
- **Cross-Rack DSR IPIP Encapsulation + Dynamic ARP** ([src/engine/bypass.rs](src/engine/bypass.rs), [src/lb/arp.rs](src/lb/arp.rs)): Prepends a 20B RFC 2003 IPIP outer IPv4 header directly into `FRAME_HEADROOM` (**0 payload copies**, 3-cycle precomputed checksum, **100.5 Mpps/core**), with MTU/PMTUD guard and lock-free RCU ARP neighbor resolution.
- **SYN-Flood-Shielded Stateful Conntrack & Rate Limiter** ([src/lb/conntrack.rs](src/lb/conntrack.rs), [src/lb/ratelimit.rs](src/lb/ratelimit.rs)): Tracks `SynSeen`/`Established`/`Closing` TCP states with distinct timeouts and **never evicts live `Established` flows for unestablished `SYN` packets**, paired with O(1) per-source-IP token-bucket & concurrent-conn admission caps and idle UDP session reaping.
- **Parallel Non-Blocking Health Probes, Hysteresis & Panic Mode** ([src/lb/health.rs](src/lb/health.rs)): Probes hundreds of backends concurrently via `kqueue`/`epoll` (TCP or HTTP `GET <path>` 2xx) with rise/fall hysteresis, ±10% jitter, and configurable `--max-ejection-pct` fail-open panic threshold.
- **BGP Anycast Route Control & Zero-Drop `SIGTERM` Drain** ([src/lb/bgp.rs](src/lb/bgp.rs), [src/sys/signal.rs](src/sys/signal.rs), [src/vip.rs](src/vip.rs)): Announces VIP `/32` when healthy, immediately withdraws BGP routes on `SIGTERM` or `POST /drain` while draining in-flight TCP connections up to `--drain-timeout-secs`, supports `SIGHUP` + atomic `--state-file` persistence, and multiplexes isolated VIPs via `VipRegistry`.
- **Hardened Control Plane & Observability** ([src/control.rs](src/control.rs), [src/proto/json.rs](src/proto/json.rs)): Constant-time `--admin-token` Bearer auth, `--admin-allow` source CIDR allowlist, SSRF metadata target block (`169.254.0.0/16`), slowloris concurrency/size cap, `catch_unwind` isolation, strict RFC-8259 JSON parser, structured JSON `--audit-log`, and native `GET /metrics` Prometheus exposition.

### Fleet Capacity Model for 1 Billion RPS Across Global Anycast DCs
- **Per-core measured DSR IPIP packet budget**: `~100.5 Mpps` (userspace UMEM); accounting for real Linux NIC PCIe/DMA overhead (~20-30 Mpps/core on 100G/200G ConnectX-6/7 with `AF_XDP` zero-copy + RSS), a single 64-core L4 edge node sustains **~1.2-1.5 Bpps / ~250-400M RPS** (at ~3-5 packets/RPC in DSR where return traffic bypasses the NLB completely).
- **1,000,000,000 RPS global footprint**: ~**4-6 active 64-core edge nodes per major region across 10-20 Anycast PoPs** (with 2x N+1 DDoS headroom) behind BGP ECMP routers sharing deterministic Maglev tables + ExaBGP health withdrawal.

---

## Registering, Deregistering, DNS & Weight Tuning

### 1. Startup CLI Target Syntax (Static IPv4, DNS & Inline Weights)

Weights range from `0` (soft-drain: no new flows) to `1000` (proportional share across **Maglev**, **Weighted P2C**, and **Smooth Weighted Round-Robin**):

```bash
./target/release/tetrux \
  --mode tcp \
  --listen 127.0.0.1:8080 \
  --backends 127.0.0.1:9001@5,127.0.0.1:9002@3,api.internal:9003@2 \
  --admin 127.0.0.1:9090 \
  --dns-refresh-secs 10 \
  --workers 4 \
  --algo p2c
```

- `127.0.0.1:9001`: static IPv4, default weight `1`
- `127.0.0.1:9001@5` (or `@w=5`): static IPv4, weight `5`
- `api.internal:8080@3` or `dns://svc.cluster.local:8080@10`: background DNS subscription (resolves all IPv4 A records, auto-registers new IPs, gracefully drains removed IPs, and keeps last-known-good IPs if DNS transiently fails)

### 2. Live HTTP/JSON Control Plane (`--admin <ip:port>`)

All mutations rebuild an immutable routing snapshot off the dataplane and atomically bump `generation` (zero worker locks).

| Action | Method & Path | Input JSON | Output JSON |
|---|---|---|---|
| **Register IP target** | `POST /targets` | `{"addr":"127.0.0.1:9004","weight":5}` *(optional `"mac"` for DSR)* | `{"status":"registered","endpoint":"127.0.0.1:9004","slot_id":3,"weight":5,"generation":4}` |
| **Register DNS pool** | `POST /targets` | `{"dns":"api.internal:8080","weight":3}` | `{"status":"registered_dns","dns":"api.internal:8080","weight":3,"resolved":["10.0.1.10:8080"],"added":1,"drained":0,"generation":5}` |
| **Tune weight live** | `PUT /targets/weight` | `{"addr":"127.0.0.1:9001","weight":10}` or `{"dns":"api.internal:8080","weight":0}` | `{"status":"updated","endpoint":"127.0.0.1:9001","slot_id":0,"weight":10,"generation":6}` |
| **Deregister / drain** | `DELETE /targets` | `{"addr":"127.0.0.1:9002","drain":true}` or `{"dns":"api.internal:8080","drain":true}` | `{"status":"draining","endpoint":"127.0.0.1:9002","slot_id":1,"active_conns":4,"generation":7}` |
| **Force DNS refresh** | `POST /dns/refresh` | *(empty)* | `{"status":"refreshed","changes":1,"generation":8}` |
| **List targets & shares** | `GET /targets` | *(empty)* | `{"generation":8,"algorithm":"P2cLeastConn","targets":[...],"dns_subscriptions":[...]}` |
| **Live metrics** | `GET /stats` | *(empty)* | `{"mode":"tcp","active_conns":...,"fast_path_pct":...,"nlb_cpu_ms":...,"rss_mib":...}` |
| **Health check** | `GET /health` | *(empty)* | `{"status":"ok","generation":8,"targets":3}` |

#### Quick `curl` Examples
```bash
# Register a canary backend with weight 1
curl -s -X POST http://127.0.0.1:9090/targets -d '{"addr":"127.0.0.1:9004","weight":1}'

# Register a multi-A-record DNS service pool
curl -s -X POST http://127.0.0.1:9090/targets -d '{"dns":"backends.internal:8080","weight":4}'

# Shift canary traffic up to weight 8 live (zero dropped connections)
curl -s -X PUT http://127.0.0.1:9090/targets/weight -d '{"addr":"127.0.0.1:9004","weight":8}'

# Gracefully drain & deregister an old backend (in-flight TCP streams finish cleanly)
curl -s -X DELETE http://127.0.0.1:9090/targets -d '{"addr":"127.0.0.1:9001","drain":true}'

# Inspect live targets, effective share %, health, DNS pools & stats
curl -s http://127.0.0.1:9090/targets
curl -s http://127.0.0.1:9090/stats
```

---

## Building & Running

### Run Unit Tests
```bash
cargo test
```

### Build Optimized Release Binaries
```bash
cargo build --release
```

### Run the Benchmark Suite
```bash
./target/release/tetrux-bench --suite all
# Or run individual suites: bypass | tcp | rpc | mixed | burst | udp | memory | control | compare
./target/release/tetrux-bench --suite bypass
./target/release/tetrux-bench --suite compare   # Head-to-head vs HAProxy, NGINX, Envoy
```

### Run Tetrux L4 Load Balancer CLI
```bash
# TCP L4 NLB with live HTTP control plane, weighted backends, and DNS discovery
./target/release/tetrux \
  --mode tcp \
  --listen 127.0.0.1:8080 \
  --backends 127.0.0.1:9001@5,127.0.0.1:9002@3,localhost:9003@2 \
  --admin 127.0.0.1:9090 \
  --dns-refresh-secs 10 \
  --workers 4 \
  --algo p2c \
  --busy-poll-us 150 \
  --work-budget 65536

# Batched UDP L4 NLB (Weighted Maglev + recvmsg_x/sendmsg_x)
./target/release/tetrux \
  --mode udp \
  --listen 127.0.0.1:8053 \
  --backends 127.0.0.1:9053@3,127.0.0.1:9054@1 \
  --admin 127.0.0.1:9091 \
  --algo maglev
```
