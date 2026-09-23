# GOWN bpftime cgroup mode

This mode is opt-in and leaves the existing bpftime and kernel comparison binaries intact. It binds one bpftime loader/shared-memory instance to one host cgroup-v2 inode. Multiple `--attach-pid` arguments are allowed only when all target PIDs are in that same cgroup. Use a separate shared-memory name and loader for each other cgroup.

The host gates the target before DPDK startup, places its PID into a dedicated cgroup, and starts `loader/comm_loader_cgroup` with `ebpf/bpftime_variant/comm_filter_bpftime_cgroup.bpf.o`. The loader resolves `/proc/PID/cgroup` and `/sys/fs/cgroup` before attachment, injects a nonzero ID into BPF `.rodata`, checks all PIDs again before attachment, and monitors PID exit and cgroup movement outside the packet path. The BPF hooks read the injected ID for policy lookup; they perform no cgroup filesystem query, cgroup helper call, or PID-to-cgroup map lookup. The existing `comm_policy` key still supports cgroup-specific rules followed by wildcard rules; an absent injected ID fails closed to KILL.

Before target continuation, root starts `watchdog/gown_policy_watchdog_cgroup PID` with the same `BPFTIME_GLOBAL_SHM_NAME` and waits for `POLICY_READY`. It checks policy keys/actions and the BPF runtime config every 1 ms nominal, and host cgroup membership every 100 scans. After DPDK agent installation, root starts the existing `watchdog/gown_prologue_watchdog` with the hook manifest and waits for `READY`. Both sidecars are separate processes outside the packet path.

Build: `python3 /home/sungwoo/GOWN/cgroup/build_cgroup_mode.py`. Example integrated run: `/home/sungwoo/GOWN/cgroup/longlived_integrated.sh bpftime cgfinal 10 64`. Both scripts require the existing bpftime, DPDK, dperf, and GOWN paths on nss-worker.

This mode does not prevent an untrusted process from bypassing the bpftime agent at startup. Shared-memory tampering is detected by polling, with the existing detection gap between scans. Host launch control and agent enforcement remain separate system limitations.
