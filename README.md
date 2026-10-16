# GOWN — a transparent security layer for kernel-bypass (DPDK) container communications

GOWN brings **resource quotas** and **communication policies** to multi-tenant DPDK
containers without modifying the DPDK application, the PMD libraries, or the host kernel.
It enforces policy at the DPDK API and PMD function boundaries that every unmodified DPDK
application traverses:

- **Resource Control** — PID-scoped **kernel eBPF uprobes** on 11 EAL/memory APIs account
  hugepages, lcores, mbufs, and NIC queues per process and terminate a process before an
  over-quota allocation commits.
- **Communication Control (L4)** — an in-process **bpftime** filter on the PMD RX/TX burst
  classifies every packet against a read-only `comm_policy` hash table (16,384 entries)
  using **masking + hashing** (a fixed, bounded sequence of masked probes), keyed by the
  tenant's cgroup-v2 identity. No per-flow cache.
- **Communication Control (L7)** — optional payload matching via the bpftime **ufunc**
  provider: a **Hyperscan** regex matcher (primary; e.g. Suricata ET Open DNS rules) and an
  exact-domain hash matcher (e.g. URLhaus), both batched per burst.
- **Integrity** — the hook code, the whole `comm_policy` buffer (including empty slots), and
  the load-time config `RCFG` are mapped **read-only**; a root-owned **two-vector syscall
  watchdog** (`mprotect(PROT_WRITE)`, `openat(/proc/self/mem)`) SIGKILLs any self-tamper
  attempt. L7 databases are `O_RDONLY` by ownership.

This is the **final (opt3)** design. See [`MANIFEST.md`](MANIFEST.md) for the component bundle
and the decisions that shaped it.

## Source map

| Path | Purpose |
| --- | --- |
| `ebpf/comm_filter_opt3_16k.bpf.c` | **L4 filter** — opt3 HASH + masked-probe lookup, per-tenant (cgroup_id). |
| `ebpf/comm_filter_opt3_16k_hs_gate.bpf.c` | **L4+L7 filter** — opt3 plus content-gate + Hyperscan ufunc call. |
| `ebpf/comm_filter_opt3_16k_redis.bpf.c` | Redis RESP command-block variant on the opt3 base (`-DBLOCK_GET`/`-DBLOCK_SET`). |
| `ebpf/resource_monitor.bpf.c` | Kernel eBPF, 11 PID-scoped uprobes on EAL/mem resource APIs. |
| `ebpf/comm_filter.bpf.c`, `ebpf/bpftime_variant/` | Legacy comparison / earlier bpftime paths (superseded by opt3). |
| `l7/gown_hs_ufunc_batch.c`, `l7/gown_hs_ufunc_dns.c` | Native Hyperscan ufunc providers (batched scan, DNS qname). |
| `l7/gown_hs_ctl.c` | Loads regex/literal patterns into the Hyperscan DB. |
| `l7/rules/emerging-dns.rules`, `l7/rules/pat_18k.txt` | Suricata ET Open DNS rules; URLhaus malicious domains (18k). |
| `integrity/gown_harden.c` | RO-maps code + the whole `comm_policy` buffer (incl. empty slots) + `RCFG`. |
| `integrity/gown_watchdog_final.sh` | Two-vector event watchdog (`mprotect(RW)` / `openat(/proc/self/mem)` → SIGKILL). |
| `loader/comm_loader_cgroup.c`, `loader/resource_loader.c`, `loader/gown_comm_loader.sh` | Communication / resource loaders and launcher. |
| `cgroup/gown_pidcg_verify.py` | Per-tenant cgroup identity bind/verify. |
| `tools/offsets.json` | `rte_mbuf` field offsets (DPDK 24.11). |
| `runners/opt3_40g/` | 40 GbE opt3 campaign runners (throughput / RTT-hist / 4-mode server harness / VF prep). |
| `runners/fstack_app/` | Real-app (f-stack Redis/nginx) throughput + command-block demos. |
| `runners/integrity/` | Tenant hardening runner, hardening-enforcement integration, watchdog self-test. |
| `admission/candidate_20260923/`, `cgroup/longlived_integrated.sh` | Opt-in cgroup/VFIO/hugetlb admission prototype and launcher. |
| `upstream-patches/` | Local changes to bpftime, its LLVM-JIT submodule, and dperf, plus upstream commit IDs. |
| `watchdog/` | Legacy polling sidecars, **superseded** by `integrity/` (read-only mapping + two-vector watchdog). |

## What is *not* in this repository

This is a **source and script archive**, not a turnkey build. By design it omits:

- Compiled objects and libraries — the `.bpf.o` filter objects and, in particular, the
  bpftime runtime libraries (`libbpftime-agent.so`, `libbpftime-syscall-server.so`, ~235 MB)
  are not tracked (`*.o` / `*.so` are gitignored). Build bpftime from upstream with the
  patches in `upstream-patches/` and compile the `.bpf.c` sources against the headers here.
- Experiment output, run logs, backups, and host credentials.

## Platform and build

Validated on an Intel Xeon testbed (Ubuntu 22.04, kernel 6.8, DPDK 24.11): a Mellanox
ConnectX-6 Dx 40 GbE NIC for the opt3 performance campaigns and an Intel 82599ES 10 GbE NIC
for the f-stack Redis/nginx application runs. The BPF filters are built with, e.g.:

```
clang -O2 -g -target bpf -D__TARGET_ARCH_x86_64 -DGOWN_STRICT \
      -mllvm -unroll-threshold=10000 -I. -Iebpf \
      -c ebpf/comm_filter_opt3_16k.bpf.c -o comm_filter_opt3_16k.bpf.o
```

Add `-DBLOCK_GET` / `-DBLOCK_SET` for the Redis command-block variant.

## Caveats

- **Runner scripts reference their original absolute paths** under `/home/sungwoo/...`; they
  are a curated collection, not a self-contained bundle. Adapt paths, and audit privileges,
  VFIO groups, CPU affinity, and policy before running on another host.
- The admission prototype was verified with a copied dperf binary that pauses before EAL
  initialization, a configured VFIO group, and tested ixgbe symbols; it does not claim
  mandatory admission for arbitrary unmodified DPDK applications.
- Read-only mapping and the watchdog are armed after the agent installs its hooks; the
  interval before they are armed is covered at the network layer by the start-gate.
