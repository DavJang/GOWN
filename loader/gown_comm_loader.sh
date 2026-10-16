#!/usr/bin/env bash
# GOWN Communication Loader (UNIFIED) — single trusted entry point for the whole comm plane.
# Replaces the previously-separate comm_loader + gown_hs_ctl_rx + gown_dom_ctl_bulk by one component.
# Injects, as root, into the per-tenant bpftime runtime (RO to the untrusted tenant):
#   L4:  comm filter (.bpf.o) + 5-tuple+cgroup_id policy into comm_policy map + RCFG (tenant_cgroup_id)
#   L7:  Suricata regex  -> Hyperscan DB  (/gown_hs_db)   [--hs-regex FILE]
#        URLhaus  exact  -> domain hash   (/gown_dom_db)  [--dom-exact FILE]
# Usage:
#   gown_comm_loader.sh --attach-pid PID --bpf OBJ --policy policy.json \
#       [--max-burst-inspect N] [--hs-regex suri.txt] [--dom-exact urlhaus.txt] [-- <extra comm_loader args>]
set -u
CORE_LOADER=${GOWN_CORE_LOADER:-/home/sungwoo/gown40g_lookupopt_20261002/opt3/comm_loader_cgroup_burst_opt3}
HS_CTL=${GOWN_HS_CTL:-/home/sungwoo/finalGOWN/comm_plane_L7/gown_hs_ctl_rx}
DOM_CTL=${GOWN_DOM_CTL:-/home/sungwoo/finalGOWN/comm_plane_L7/gown_dom_ctl_bulk}
HS_DB=${GOWN_HS_DB:-/gown_hs_db}; DOM_DB=${GOWN_DOM_DB:-/gown_dom_db}
APP=${APP:-/home/sungwoo/gown40g_probe_dperf/build/dperf}; LIB=${LIB:-}
SERVER_PRELOAD=${GOWN_SYSCALL_SERVER:-/home/sungwoo/.bpftime/libbpftime-syscall-server.so}
OFFSETS=${GOWN_OFFSETS:-/home/sungwoo/GOWN/tools/offsets.json}

PID= BPF= POLICY= MBI=128 HSREGEX= DOMEXACT= EXTRA=()
while [ $# -gt 0 ]; do case "$1" in
  --attach-pid) PID=$2; shift 2;;
  --bpf) BPF=$2; shift 2;;
  --policy) POLICY=$2; shift 2;;
  --max-burst-inspect) MBI=$2; shift 2;;
  --hs-regex) HSREGEX=$2; shift 2;;
  --dom-exact) DOMEXACT=$2; shift 2;;
  --) shift; EXTRA=("$@"); break;;
  *) EXTRA+=("$1"); shift;;
esac; done
[ -n "$PID" ] && [ -n "$BPF" ] && [ -n "$POLICY" ] || { echo "need --attach-pid --bpf --policy" >&2; exit 2; }

log(){ echo "[gown_comm_loader] $*"; }

# ---- L7 patterns first (so the Hyperscan/dom DBs exist before the filter's ufunc maps them RO) ----
if [ -n "$HSREGEX" ]; then log "L7 regex -> $HS_DB  ($(basename "$HSREGEX"))"
  "$HS_CTL" "$HS_DB" "$HSREGEX" >/tmp/gcl_hs.log 2>&1 || { echo "HS_CTL failed"; cat /tmp/gcl_hs.log; }
  grep -aoE "patterns total|version=[0-9]+" /tmp/gcl_hs.log | tail -1
fi
if [ -n "$DOMEXACT" ]; then log "L7 exact -> $DOM_DB  ($(basename "$DOMEXACT"))"
  "$DOM_CTL" "$DOM_DB" "$DOMEXACT" none >/tmp/gcl_dom.log 2>&1 || { echo "DOM_CTL failed"; cat /tmp/gcl_dom.log; }
  grep -aoE "domains total|ndom=[0-9]+" /tmp/gcl_dom.log | tail -1
fi

# ---- L4: comm filter + policy + RCFG + attach (the core loader) ----
log "L4 comm_loader: bpf=$(basename "$BPF") policy=$(basename "$POLICY") pid=$PID mbi=$MBI"
exec env BPFTIME_LOG_OUTPUT=console SPDLOG_LEVEL=Info LD_PRELOAD="$SERVER_PRELOAD" \
  "$CORE_LOADER" --max-burst-inspect "$MBI" --bpf "$BPF" --lib "$APP" --pmd-lib "$APP" \
  --offsets "$OFFSETS" --policy "$POLICY" --no-pin --enforcement --attach-pid "$PID" -v "${EXTRA[@]}"
