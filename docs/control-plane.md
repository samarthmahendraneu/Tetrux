# Tetrux Control Plane, CLI & Multi-DC Operations Reference

Tetrux exposes a zero-dependency HTTP/JSON and Prometheus/OpenMetrics admin plane (`src/control.rs`) backed by an immutable RCU `RoutingSnapshot` (`src/lb/balancer.rs`). Every mutation rebuilds routing tables off the dataplane and atomically increments `generation` with zero worker locks.

---

## Hardening & Safety Controls

- **Constant-time Bearer auth** (`--admin-token <SECRET>`): All endpoints except `GET /health` validate `Authorization: Bearer <token>` via `constant_time_eq` (returns `401 Unauthorized` on mismatch).
- **Source CIDR allowlist** (`--admin-allow <CIDR,...>`): Checked on `accept()` before spawning a handler or reading the request body (`403 Forbidden`).
- **SSRF / Cloud-Metadata CIDR guard**: `POST /targets` blocks `169.254.0.0/16` (IMDS/link-local) and `0.0.0.0/8` (`403 Forbidden`).
- **Slowloris & crash isolation**: Bounded to `MAX_CONCURRENT_ADMIN = 16` concurrent requests, `MAX_REQ_BYTES = 65_536` (64 KiB cap, `413 Payload Too Large`), 1s read/write timeouts, strict RFC-8259 JSON parser (`MAX_DEPTH = 16` in `src/proto/json.rs`), and `panic::catch_unwind` isolation.
- **Persistence & audit**: `--state-file <PATH>` saves static targets and DNS subscriptions via temp-file + `fsync` + atomic rename (`src/config.rs`), reloadable live on `SIGHUP`; `--audit-log` writes structured JSON audit records to `stderr`.

---

## HTTP/JSON & Prometheus Endpoints (`--admin <ip:port>`)

| Action | Method & Path | Input JSON | Output Summary |
|---|---|---|---|
| **Register IP target** | `POST /targets` (or `/targets/register`) | `{"addr":"127.0.0.1:9004","weight":5}` *(optional `"mac"` for DSR)* | `{"status":"registered","endpoint":"127.0.0.1:9004","slot_id":3,"weight":5,"generation":4}` |
| **Register DNS pool** | `POST /targets` | `{"dns":"api.internal:8080","weight":3}` | `{"status":"registered_dns","dns":"api.internal:8080","weight":3,"resolved":[...],"added":1,"drained":0,"generation":5}` |
| **Tune weight live** | `PUT` / `PATCH` / `POST /targets/weight` | `{"addr":"127.0.0.1:9001","weight":10}` or `{"dns":"api.internal:8080","weight":0}` | `{"status":"updated","endpoint":"127.0.0.1:9001","slot_id":0,"weight":10,"generation":6}` |
| **Deregister / drain** | `DELETE /targets` (or `POST /targets/deregister`) | `{"addr":"127.0.0.1:9002","drain":true}` or `{"dns":"api.internal:8080","drain":true}` | `{"status":"draining","endpoint":"127.0.0.1:9002","slot_id":1,"active_conns":4,"generation":7}` |
| **Force DNS refresh** | `POST /dns/refresh` | *(empty)* | `{"status":"refreshed","changes":1,"generation":8}` |
| **List targets & shares** | `GET /targets` | *(empty)* | `{"generation":8,"algorithm":"P2cLeastConn","panic_mode":false,"targets":[...],"dns_subscriptions":[...]}` |
| **Live JSON stats** | `GET /stats` | *(empty)* | `{"mode":"tcp","generation":8,"active_conns":...,"fast_path_pct":...,"nlb_cpu_ms":...,"rss_mib":...}` |
| **Prometheus metrics** | `GET /metrics` | *(empty)* | OpenMetrics text: `tetrux_routing_generation`, `tetrux_pool_panic_mode`, `tetrux_bgp_route_announced`, `tetrux_tcp_*`, `tetrux_udp_*`, `tetrux_backend_*` |
| **BGP route status** | `GET /bgp` | *(empty)* | `{"vip":"...","state":"announced","draining":false,"healthy_targets":3,"exabgp_cmd":"announce route .../32 next-hop self"}` |
| **Maintenance drain** | `POST /drain` | `{"drain":true}` | Immediately withdraws BGP VIP `/32` and flips `GET /health` to `503 Service Unavailable` |
| **Liveness probe** | `GET /health` | *(empty)* | `200 OK` (`{"status":"ok",...}`) or `503 Service Unavailable` when draining |

### Quick `curl` Examples

```bash
# Register a canary backend with weight 1 (with optional Bearer auth)
curl -s -X POST http://127.0.0.1:9090/targets \
  -H 'Authorization: Bearer my-secret' \
  -d '{"addr":"127.0.0.1:9004","weight":1}'

# Register a multi-A-record DNS service pool
curl -s -X POST http://127.0.0.1:9090/targets -d '{"dns":"backends.internal:8080","weight":4}'

# Shift canary traffic to weight 8 live (zero dropped connections)
curl -s -X PUT http://127.0.0.1:9090/targets/weight -d '{"addr":"127.0.0.1:9004","weight":8}'

# Gracefully drain & deregister an old backend (in-flight TCP streams finish cleanly)
curl -s -X DELETE http://127.0.0.1:9090/targets -d '{"addr":"127.0.0.1:9001","drain":true}'

# Scrape Prometheus metrics & inspect BGP route state
curl -s http://127.0.0.1:9090/metrics
curl -s http://127.0.0.1:9090/bgp
```

---

## Complete CLI Reference (`src/bin/tetrux.rs`)

### Target Syntax (`--backends`)

Weights span `0` (soft-drain: no new flows) through `1000` (proportional share across `maglev`, `p2c`, and `rr`):

- `127.0.0.1:9001` — static IPv4 target, default weight `1`
- `127.0.0.1:9001@5` (or `@w=5` / `@weight=5`) — static IPv4 target, weight `5`
- `api.internal:8080@3` or `dns://svc.cluster.local:8080@10` — periodic DNS A-record pool reconciliation (preserves last-known-good IPs on transient DNS errors)

### Dataplane Flags

| Flag | Default | Description |
|---|---|---|
| `--mode <tcp\|udp>` | `tcp` | Select L4 TCP (`kqueue`/`epoll`) or batched L4 UDP (`recvmsg_x`/`recvmmsg`) engine |
| `--listen <ip:port>` | `127.0.0.1:8080` | Frontend VIP listen socket |
| `--backends <spec,...>` | *(empty)* | Comma-separated static IPv4 or DNS specs with optional `@weight` |
| `--workers <N>` | `4` | Worker threads (`SO_REUSEPORT` or sharded acceptor) |
| `--algo <maglev\|p2c\|rr>` | `p2c` | Weighted balancing algorithm (`Maglev`, `P2cLeastConn`, Smooth WRR) |
| `--busy-poll-us <US>` | `150` | Adaptive hybrid busy-poll window in microseconds (`0` = pure interrupt) |
| `--work-budget <BYTES>` | `65536` | Fair per-turn byte budget per connection (protects mouse RPC tail latency) |
| `--max-conns <N>` | `4096` | Pre-allocated `Slab<TcpConn>` capacity per worker |
| `--proxy-protocol-v2` | `false` | Prepend 28B binary HAProxy PROXY Protocol v2 header to backend sockets |
| `--keepalive-secs <S>` | `30` | TCP keepalive idle time (`0` = off; sets `TCP_USER_TIMEOUT` on Linux) |
| `--rate-limit-rps <N>` | `0` | Per-source-IP token-bucket rate/sec (`0` = off) |
| `--rate-limit-burst <N>` | `100` | Per-source-IP token-bucket burst capacity |
| `--max-conns-per-ip <N>` | `0` | Per-source-IP concurrent connection cap (`0` = off) |
| `--reuseport` | `true` on Linux, `false` on macOS | Use per-worker `SO_REUSEPORT` listeners instead of `ShardedAcceptor` |
| `--unbatched-udp` | `false` | Disable `recvmsg_x`/`recvmmsg` UDP batching |

### Operations, Security & High-Availability Flags

| Flag | Default | Description |
|---|---|---|
| `--admin <ip:port>` | *(disabled)* | Enable HTTP/JSON & Prometheus `/metrics` admin plane |
| `--admin-token <SECRET>` | *(none)* | Require constant-time Bearer token on non-`/health` admin endpoints |
| `--admin-allow <CIDR,...>` | *(allow all)* | Comma-separated IPv4 CIDRs permitted to reach `--admin` |
| `--state-file <PATH>` | *(none)* | Persist targets/weights/DNS atomically; reloaded live on `SIGHUP` |
| `--audit-log` | `false` | Emit structured JSON audit records to `stderr` for control-plane mutations |
| `--bgp-route-file <PATH>` | *(none)* | Write ExaBGP `announce`/`withdraw route <vip>/32 next-hop self` updates |
| `--drain-timeout-secs <S>` | `30` | Max graceful in-flight TCP drain window on `SIGTERM`/`SIGINT` |
| `--dns-refresh-secs <S>` | `10` | Background DNS reconciliation interval (`0` = off) |
| `--health-ms <MS>` | `2000` | Parallel non-blocking health probe sweep interval (`0` = off) |
| `--health-http <PATH>` | *(TCP connect)* | Use HTTP `GET <PATH>` 2xx probes instead of TCP 3-way handshake |
| `--max-ejection-pct <PCT>` | `50` | Fail-open panic-mode threshold % (routes across all eligible targets if exceeded) |
| `--stats-secs <S>` | `5` | Periodic stdout telemetry interval |

---

## Linux XDP eBPF Compilation & Global Anycast Scaling

Compile and attach the companion NIC-driver XDP redirect & DDoS drop program (`ebpf/tetrux_xdp.c`) on Linux:

```bash
clang -O2 -g -target bpf -c ebpf/tetrux_xdp.c -o ebpf/tetrux_xdp.o
ip link set dev eth0 xdpdrv obj ebpf/tetrux_xdp.o sec xdp   # or xdpgeneric
```

- **Per-core DSR IPIP budget**: `~100.5 Mpps` measured in userspace UMEM; accounting for Linux NIC PCIe/DMA overhead (`~20–30 Mpps/core` on 100G/200G ConnectX-6/7 with `AF_XDP` zero-copy + RSS), a single 64-core edge node sustains `~1.2–1.5 Bpps / ~250–400M RPS` (at ~3–5 pkts/RPC in DSR where return traffic bypasses the load balancer).
- **1B RPS Anycast fleet**: ~4–6 active 64-core edge nodes per major region across 10–20 Anycast PoPs (with 2× N+1 headroom) behind BGP ECMP routers sharing deterministic Maglev tables and ExaBGP health withdrawal.
