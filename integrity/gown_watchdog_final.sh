#!/bin/bash
# GOWN FINAL integrity watchdog — 2-vector event/syscall design (prof's RO+syscall proposal).
# Pairs with gown_harden.so (maps code/comm_policy/RCFG read-only; the L7 Hyperscan/domain DBs
# are O_RDONLY shared memory, read-only by construction) so every tamper of an RO page MUST
# issue one of the two syscalls below. Idle userspace CPU ~0 (no polling).
#
# Watches the scoped target PID for the two effective RO-bypass vectors and SIGKILLs:
#   - mprotect(..., PROT_WRITE)  : re-grant write to an RO-mapped hook/policy page
#   - openat("/proc/self/mem")   : write RO memory via FOLL_FORCE, bypassing page perms
# Out of scope (deliberately NOT monitored; ineffective against in-process self-tamper):
#   - ptrace            : a process cannot PTRACE_ATTACH itself (needs a separate helper pid)
#   - process_vm_writev : honors destination page perms -> EFAULT on RO pages
#
# Arm AFTER warmup: the agent's own JIT/hook mprotect(RW) happens during startup.
# Usage: gown_watchdog_final.sh <target_pid> [core]
set -u
PID=${1:?target pid}
CORE=${2:-10}
BT='tracepoint:syscalls:sys_enter_mprotect /pid=='"$PID"' && (args->prot & 2)/ { printf("[EVWD] mprotect_rw pid=%d\n",pid); signal(9); }
tracepoint:syscalls:sys_enter_openat /pid=='"$PID"'/ { $fn=str(args->filename); if($fn=="/proc/self/mem"){ printf("[EVWD] procmem pid=%d\n",pid); signal(9); } }'
exec sudo -n taskset -c "$CORE" bpftrace --unsafe -e "$BT"
