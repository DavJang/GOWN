# GOWN FINAL — component bundle

Curated 2026-10-11. Final design = **opt3 L4 (HASH + probe-mask)** + **L7 content-gate + Hyperscan (ufunc)** + **RO hardening + 2-vector syscall (event) watchdog** + **kernel-eBPF resource plane**.

Decisions that shaped this bundle (confirmed by the author):
- **L4 = opt3**, not flowcache. opt3 (hash+probe-mask @16k) is the chosen main method (2026-10-05); it has no stale-cache hole. The old `comm_filter_final.bpf.o` (flowcache) is NOT here.
- **L7 = content-gate + Hyperscan** (DNS/HTTP/TLS) via ufunc provider, plus exact-domain hash. Rulesets: Suricata ET Open + URLhaus.
- **Watchdog = event only.** The polling policy/prologue sidecars are superseded by RO-mapping (`gown_harden.so`) + the 2-vector syscall watchdog, so they are NOT here.

## Layout

| Dir | File | Role |
|---|---|---|
| `substrate/` | `libbpftime-agent.so` | in-tenant bpftime agent: Frida hooks + LLVM-JIT eBPF |
| | `libbpftime-syscall-server.so` | loader-side shm / hook registration |
| `loaders/` | `comm_loader_cgroup_burst_opt3` | comm-plane loader (opt3; `--policy`, auto probe-mask, scoped attach) |
| | `resource_loader` | resource-plane loader: installs kernel-eBPF + policy (limits) |
| `comm_plane_L4/` | `comm_filter_opt3_16k.bpf.o` | **L4 filter** — opt3 HASH + probe-mask, per-tenant (cgroup_id) |
| `comm_plane_L7/` | `comm_filter_opt3_16k_hs_gate.bpf.o` | **L4+L7 filter** — opt3 + content-gate (DNS/TLS/HTTP prescan) + Hyperscan ufunc |
| | `gown_suricata_dns_ufunc.so` | L7 provider: Suricata-style DNS-query matching (ET Open) |
| | `gown_hybrid_ufunc.so` | L7 provider: DNS qname / HTTP Host / TLS SNI |
| | `gown_hs_ctl_rx` / `gown_hs_ctl_bulk` | load regex / literal patterns into Hyperscan DB |
| | `gown_dom_ctl_bulk` | load exact domains into hash DB (URLhaus) |
| | `comm_filter_opt3_16k_block{get,set}.bpf.o` (+ src `comm_filter_opt3_16k_redis.bpf.c`) | Redis command-block on **opt3** — verb-block ported onto opt3 base, `-DBLOCK_GET`/`-DBLOCK_SET`. **VERIFIED** (40G UDP, redis RESP payloads): baseline GET 24.2M pass; blockget → GET 3 (drop) / SET 22.3M (pass); blockset → SET 4 (drop) / GET 23.0M (pass) — command-selective |
| | `rules/emerging-dns.rules` | Suricata ET Open DNS rules |
| | `rules/pat_18k.txt` | URLhaus malicious domains (18k) |
| `resource_plane/` | `resource_monitor.bpf.o` | kernel eBPF, 11 uprobes on EAL/mem resource APIs (lcore/mbuf/queue/socket-mem), PID-scoped, KILL on violation |
| `integrity/` | `gown_harden.so` / `.c` | RO-maps code + comm_policy + RCFG; L7 Hyperscan/domain DBs are O_RDONLY (RO by construction, not via harden) |
| | `gown_watchdog_final.sh` | 2-vector event watchdog: `mprotect(RW)` / `openat(/proc/self/mem)` → SIGKILL (kernel tracepoints; 0 idle CPU) |
| `identity_abi/` | `gown_pidcg_verify.py` | per-tenant cgroup identity bind/verify |
| | `offsets.json` | rte_mbuf field offsets (DPDK 24.11) |
| `runners/integrity/` | `run_tenant_harden.sh`, `h_final.sh`, `wd_verify.sh` | final VF tenant runner / hardening-enforcement integration / watchdog self-test |
| `runners/opt3_40g/` | `auto_case_hs.sh`, `auto_case_hist.sh`, `server_harness_4mode.sh`, `gown_40g_host1_vf_prepare.sh` | 40G opt3 campaign runners (throughput / RTT-hist / server harness / VF prep) |
| `runners/fstack_app/` | `l7_perf.sh`, `l7_block_demo.sh`, `nginx_perf.sh`, `boot_ff_redis.sh` | real-app (f-stack redis/nginx) throughput + command-block demos |

## Notes
- **Runners reference their ORIGINAL absolute paths** (e.g. `/home/sungwoo/gown40g_hpol_20261004/...`). This bundle is a curated *collection*; the runners still execute against the original component locations, not `finalGOWN/`. For a fully self-contained runnable bundle the paths would be rewritten — ask if you want that.
- **Platform**: mlx5 BlueField-2 40G (opt3 campaigns, inter-host), Intel 82599 10G VF-to-VF (multi-tenant / hardening), f-stack redis 6.2.6 / nginx 1.28.
- **Modes**: none (DPDK bypass) / kernel (eBPF uprobe) / bpftime (GOWN userspace).

## Done
- **redis command-block on opt3** (author decision "C"): DONE + verified 2026-10-11. The Redis RESP verb-block (GET/SET substring scan → `action=ACT_DROP`, `#ifdef BLOCK_GET/BLOCK_SET`) was ported verbatim from the proven flowcache filter onto the opt3 L4 base (`comm_filter_opt3_16k_redis.bpf.c`), built with `clang -O2 -g -target bpf -D__TARGET_ARCH_x86_64 -DGOWN_STRICT -mllvm -unroll-threshold=10000 -I. -I/home/sungwoo/GOWN -I/home/sungwoo/GOWN/ebpf` plus `-DBLOCK_GET` / `-DBLOCK_SET`. Verified on the 40G opt3 path (UDP, redis RESP payloads, 5/5 OK) — see the L7 table. Note: tested via 40G dperf rather than f-stack redis because the opt3 *burst* loader hangs on f-stack redis after RX attach (loader↔app integration, not a filter issue); the plain `comm_loader_cgroup` is the path for a real f-stack redis run if wanted.
