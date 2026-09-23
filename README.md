# GOWN source snapshot

GOWN combines PID-scoped kernel eBPF resource probes with bpftime-based PMD RX/TX filtering for DPDK workloads. This repository contains a curated snapshot of source files and launcher scripts used in the nss-worker validation environment on 2026-09-23. It deliberately omits experiment output, compiled binaries, backups, and host credentials.

## Source map

| Path | Purpose |
| --- | --- |
| `ebpf/resource_monitor.bpf.c`, `loader/resource_loader.c` | Kernel resource API probes and host loader. |
| `ebpf/comm_filter.bpf.c` | Kernel communication comparison program. |
| `ebpf/bpftime_variant/comm_filter_bpftime.bpf.c`, `loader/comm_loader.c` | Earlier PID-scoped bpftime communication path. |
| `ebpf/bpftime_variant/comm_filter_bpftime_cgroup.bpf.c`, `loader/comm_loader_cgroup.c` | Opt-in cgroup-bound bpftime communication path. The host resolves the cgroup ID before attachment; no cgroup lookup is added to each packet. Parsed IPv4 policy misses are dropped in this variant. |
| `watchdog/gown_watchdog_sidecar.c`, `watchdog/gown_policy_watchdog_cgroup.cpp` | Root-owned prologue and policy/runtime integrity sidecars. |
| `cgroup/longlived_integrated.sh` | Cgroup-mode integration launcher. |
| `admission/candidate_20260923/` | Host role policy and scoped VFIO/hugetlb admission prototype. `unpriv_gated_cgroup.sh` is its tested launcher. |
| `gown_unpriv_20260922_2105/scripts/resource_loader_nopin_candidate.c` | Resource-loader source used by the non-root admission validation launcher. |
| `upstream-patches/` | Local changes to bpftime, its LLVM-JIT submodule, and dperf, plus the upstream commit IDs. |

The admission prototype was verified with a **copied dperf binary that pauses before EAL initialization**, a configured VFIO device group, and tested ixgbe symbols. This snapshot does not claim mandatory admission for arbitrary unmodified DPDK applications. The two watchdogs poll selected state outside the packet path; they have no automatic supervisor and can miss a change restored between scans.

## Dependencies and local setup

The source checkouts recorded in `upstream-patches/commits.json` were bpftime `edcc8ec1c0d9cff7a241ad7b7467117a81887878`, LLVM-JIT submodule `8fc0ceee6ca814cc2c25dff3f789bf7ea0d9ebc5`, dperf `69998e55f0d9e968e3d53dcb7e1b32d8094144e8`, and DPDK `f262f16087ea6a77357a915cf4c0d10ddc7b6562`. The patches are snapshots of **working-tree differences**, not proof that every patched line was present in each installed binary. Build and launcher paths are currently specific to `/home/sungwoo`; adapt them to another host and audit privileges, VFIO groups, CPU affinity, and policy before running.

To configure roles for an authorized test host, copy `admission/candidate_20260923/host_tenants.example.json` to the ignored `host_tenants.json` and replace the example account names, UIDs, VFIO groups, and host operator UIDs with that host's actual values. Enabling a role does not itself grant VFIO access. The host controller admits a target only after loader, agent, and watchdog readiness checks.

This is a source archive, not a turnkey installer. The current test host's compiled objects, libraries, and run logs remain outside Git. Historical performance results from earlier configurations must not be treated as measurements of the cgroup/admission prototype.
