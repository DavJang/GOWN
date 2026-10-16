#!/usr/bin/env bash
# Per-tenant driver with a host-controlled SR-IOV VF admission gate.
# In bpftime mode the server VF is assigned a reserved quarantine VLAN before
# the target starts. The host releases it only after agent, RO and watchdog
# readiness checks pass. The resource loader is launched by the orchestrator.
set -u
MODE=${MODE:?none|bpftime}
OUT=${OUT:?out}
PAYLOAD=${PAYLOAD:-64}; CC=${CC:-100}; CPS=${CPS:-10}; KEEPALIVE=${KEEPALIVE:-1ms}
SERVER_CPU=${SERVER_CPU:?}; CLIENT_CPU=${CLIENT_CPU:?}; POLICY_CPU=${POLICY_CPU:?}; PROLOGUE_CPU=${PROLOGUE_CPU:?}
SERVER_DUR=${SERVER_DUR:-45s}; CLIENT_DUR=${CLIENT_DUR:-40s}; HIST_START=${HIST_START:-20}
TX_BURST=${TX_BURST:-32}; SOCKET_MEM=${SOCKET_MEM:-512}
S_NIC=${S_NIC:?}; S_IP=${S_IP:?}; S_PEER=${S_PEER:?}; S_MAC=${S_MAC:?}
C_NIC=${C_NIC:?}; C_MAC=${C_MAC:?}
R=/home/sungwoo/GOWN
APP=/home/sungwoo/dperf/build/dperf
CLIENT_APP=${CLIENT_APP:-/home/sungwoo/dperf/build/dperf}
LIB=/home/sungwoo/dpdk-24.11/build/lib
AGENT=${GOWN_AGENT_PATH:-/home/sungwoo/gown_agent_candidate_20260924/bpftime/build/runtime/agent/libbpftime-agent.so}
SERVER=/home/sungwoo/.bpftime/libbpftime-syscall-server.so
COMBO_OBJ=${GOWN_COMBO_OBJ:-/home/sungwoo/gown_final/comm_filter_final.bpf.o}
GUARD=$R/watchdog; IDENTITY_TOOL=$R/cgroup/gown_pidcg_verify.py
mkdir -p "$OUT"
srv= cli= loader= sampler= policy_watch= prologue_watch= policy_real= prologue_real= CG_DIR=
GATE_ACTIVE=0; GATE_PF=; GATE_VF=; GATE_CLOSED_NS=
GATE_VLAN=${GOWN_GATE_VLAN:-4094}
gate_line() { ip -d link show dev "$GATE_PF" | grep -E "^[[:space:]]*vf $GATE_VF[[:space:]]"; }
gate_prepare() {
  [[ "$GATE_VLAN" =~ ^[0-9]+$ ]] && (( GATE_VLAN >= 1 && GATE_VLAN <= 4094 )) ||
    { echo "FAIL invalid quarantine VLAN" >> "$OUT/run.log"; return 1; }
  local vfdev pfdev netdir v idx= found=0 line
  vfdev=$(readlink -f "/sys/bus/pci/devices/$S_NIC") || return 1
  pfdev=$(readlink -f "$vfdev/physfn") || return 1
  netdir="$pfdev/net"
  [[ -d "$netdir" ]] || return 1
  GATE_PF=$(find "$netdir" -mindepth 1 -maxdepth 1 -printf '%f\n' | head -1)
  [[ -n "$GATE_PF" ]] || return 1
  for v in "$pfdev"/virtfn*; do
    [[ -e "$v" ]] || continue
    if [[ "$(readlink -f "$v")" == "$vfdev" ]]; then
      idx=${v##*virtfn}; found=1; break
    fi
  done
  (( found == 1 )) || return 1
  GATE_VF=$idx
  line=$(gate_line) || return 1
  [[ "$line" != *"vlan "* ]] ||
    { echo "FAIL VF already has a VLAN; refusing to overwrite it" >> "$OUT/run.log"; return 1; }
  if ip -d link show dev "$GATE_PF" | grep -E "^[[:space:]]*vf [0-9]+.*vlan $GATE_VLAN([ ,]|$)" | grep -qv "^[[:space:]]*vf $GATE_VF[[:space:]]"; then
    echo "FAIL quarantine VLAN already used by another VF" >> "$OUT/run.log"; return 1
  fi
  sudo -n ip link set dev "$GATE_PF" vf "$GATE_VF" vlan "$GATE_VLAN" || return 1
  GATE_ACTIVE=1
  line=$(gate_line) || return 1
  [[ "$line" == *"vlan $GATE_VLAN"* ]] || return 1
  GATE_CLOSED_NS=$(date +%s%N)
  echo "gate=closed pf=$GATE_PF vf=$GATE_VF vlan=$GATE_VLAN at=$GATE_CLOSED_NS" >> "$OUT/run.log"
}
gate_release() {
  [[ "$GATE_ACTIVE" == 1 ]] || return 1
  sudo -n ip link set dev "$GATE_PF" vf "$GATE_VF" vlan 0 || return 1
  local line
  line=$(gate_line) || return 1
  [[ "$line" != *"vlan "* ]] || return 1
  GATE_ACTIVE=0
  local now
  now=$(date +%s%N)
  echo "gate=open pf=$GATE_PF vf=$GATE_VF at=$now closed_ms=$(((now-GATE_CLOSED_NS)/1000000))" >> "$OUT/run.log"
}
SHM_NAME=gown_mt_$(basename "$OUT")_$(date +%s%N); export BPFTIME_GLOBAL_SHM_NAME=$SHM_NAME
printf '%s\n' "$SHM_NAME" > "$OUT/shm_name.txt"
cleanup(){
  for p in "${policy_real:-}" "${prologue_real:-}"; do [[ $p =~ ^[0-9]+$ ]] && sudo -n kill -TERM "$p" 2>/dev/null||true; done
  for p in "${cli:-}" "${srv:-}" "${loader:-}" "${sampler:-}" "${policy_watch:-}" "${prologue_watch:-}"; do [[ $p =~ ^[0-9]+$ ]] && kill -TERM "$p" 2>/dev/null||true; done
  sleep 1
  for p in "${cli:-}" "${srv:-}" "${loader:-}" "${sampler:-}" "${policy_watch:-}" "${prologue_watch:-}"; do [[ $p =~ ^[0-9]+$ ]] && kill -KILL "$p" 2>/dev/null||true; [[ $p =~ ^[0-9]+$ ]] && wait "$p" 2>/dev/null||true; done
  # Restore the VF only after the target has stopped. If restoration fails,
  # the quarantine stays closed for host-side recovery.
  if [[ "$GATE_ACTIVE" == 1 ]]; then
    sudo -n ip link set dev "$GATE_PF" vf "$GATE_VF" vlan 0 2>/dev/null || true
  fi
  [[ -f /dev/shm/$SHM_NAME ]] && sudo -n rm -f -- "/dev/shm/$SHM_NAME" 2>/dev/null||true
  [[ -n ${CG_DIR:-} && -d $CG_DIR ]] && sudo -n rmdir -- "$CG_DIR" 2>/dev/null||true
  for hp in "${srv:-}" "${cli:-}"; do [[ $hp =~ ^[0-9]+$ ]] && ! kill -0 "$hp" 2>/dev/null && rm -f /dev/hugepages/dperf-${hp}map_* 2>/dev/null||true; done
}
trap cleanup EXIT
cat > "$OUT/server.conf" <<EOF
mode server
tx_burst $TX_BURST
cpu $SERVER_CPU
duration $SERVER_DUR
payload_size $PAYLOAD
protocol tcp
keepalive $KEEPALIVE
socket_mem $SOCKET_MEM
port $S_NIC $S_IP $S_PEER $S_MAC
client $S_PEER 1
server $S_IP 1
listen 9 1
EOF
cat > "$OUT/client.conf" <<EOF
mode client
tx_burst $TX_BURST
cpu $CLIENT_CPU
duration $CLIENT_DUR
payload_size $PAYLOAD
protocol tcp
cps $CPS
cc $CC
keepalive $KEEPALIVE
socket_mem $SOCKET_MEM
port $C_NIC $S_PEER $S_IP $C_MAC
client $S_PEER 1
server $S_IP 1
listen 9 1
EOF
echo "start=$(date -Ins) mode=$MODE payload=$PAYLOAD keepalive=$KEEPALIVE scpu=$SERVER_CPU ccpu=$CLIENT_CPU polcpu=$POLICY_CPU procpu=$PROLOGUE_CPU vf_s=$S_NIC vf_c=$C_NIC" > "$OUT/run.log"
if [[ $MODE == bpftime ]]; then
  gate_prepare || { echo 'FAIL gate preparation' >> "$OUT/run.log"; exit 1; }
fi
if [[ $MODE == none ]]; then
  env -u LD_PRELOAD LD_LIBRARY_PATH="$LIB" "$APP" -c "$OUT/server.conf" > "$OUT/server.log" 2>&1 </dev/null & srv=$!
  echo "bpf_object=NONE" >> "$OUT/run.log"
else
  bash -c 'kill -STOP "$$"; exec env LD_PRELOAD="$1" LD_LIBRARY_PATH="$2" GOWN_HARDEN_TRIGGER="$5" GOWN_HARDEN_LOG="$6" GOWN_HARDEN_SHM="$7" "$3" -c "$4"' _ "$AGENT:/home/sungwoo/gown_final/gown_harden.so" "$LIB" "$APP" "$OUT/server.conf" "$OUT/harden.trigger" "$OUT/harden.log" "${GOWN_HARDEN_SHM:-}" > "$OUT/server.log" 2>&1 </dev/null & srv=$!
  obj=$COMBO_OBJ; echo "bpf_object=$obj obj_sha=$(sha256sum "$obj"|cut -d' ' -f1) agent_sha=$(sha256sum "$AGENT"|cut -d' ' -f1) scope=cgroup" >> "$OUT/run.log"
  sleep 1; state=$(awk '{print $3}' /proc/$srv/stat 2>/dev/null||true); [[ $state == T || $state == t ]] || { echo 'FAIL stopped' >> "$OUT/run.log"; exit 1; }
  CG_DIR=/sys/fs/cgroup/gown_mt_$(basename "$OUT")_${srv}
  sudo -n mkdir -- "$CG_DIR" || { echo 'FAIL cgroup create' >> "$OUT/run.log"; exit 1; }; sudo -n chmod 755 "$CG_DIR"
  printf '%s\n' "$srv" | sudo -n tee "$CG_DIR/cgroup.procs" >/dev/null || { echo 'FAIL cgroup move' >> "$OUT/run.log"; exit 1; }
  python3 "$IDENTITY_TOOL" init "$srv" "$CG_DIR" "$OUT/identity.json" >> "$OUT/identity_checks.log" 2>&1 || { echo 'FAIL identity' >> "$OUT/run.log"; exit 1; }
  CG_ID=$(stat -c %i "$CG_DIR"); echo "policy_cgroup_id=$CG_ID" >> "$OUT/run.log"
  A="${GOWN_ACTION:-ALLOW}"; printf '{"rules":[{"layer":"L2","cgroup_id":%s,"dst_ip":"%s","proto":6,"dst_port":9,"action":"%s"},{"layer":"L2","cgroup_id":%s,"dst_ip":"%s","proto":6,"action":"ALLOW"}]}\n' "$CG_ID" "$S_IP" "$A" "$CG_ID" "$S_PEER" > "$OUT/policy.json"
  args=("$R/loader/comm_loader_cgroup" --bpf "$obj" --lib "$APP" --pmd-lib "$APP" --offsets "$R/tools/offsets.json" --policy "$OUT/policy.json" --no-pin --enforcement --attach-pid "$srv" -v)
  env BPFTIME_LOG_OUTPUT=console SPDLOG_LEVEL=Info LD_PRELOAD="$SERVER" "${args[@]}" > "$OUT/loader.log" 2>&1 & loader=$!
  echo "loader_pid=$loader" >> "$OUT/run.log"
  ready=NO; for ((j=0;j<40;j++)); do grep -q "scoped uprobe target pid=$srv" "$OUT/loader.log" && grep -q 'attach summary: RX=OK TX=OK' "$OUT/loader.log" && grep -q 'L2 rules loaded=2' "$OUT/loader.log" && { ready=YES; break; }; kill -0 "$loader" 2>/dev/null||break; sleep 1; done
  echo "attach_ready=$ready" >> "$OUT/run.log"; [[ $ready == YES ]] || { echo 'FAIL attach' >> "$OUT/run.log"; exit 1; }
  kill -CONT "$srv"; for w in $(seq 1 25); do grep -q '^pktRx' "$OUT/server.log" 2>/dev/null && break; sleep 1; done; sleep 4
  echo "rwxp_before=$(grep -c ' rwxp ' /proc/$srv/maps 2>/dev/null)" >> "$OUT/run.log"
  echo "$CG_ID" > "$OUT/harden.trigger"
  for w in $(seq 1 25); do grep -q 'DONE:' "$OUT/harden.log" 2>/dev/null && break; sleep 1; done
  echo "rwxp_after=$(grep -c ' rwxp ' /proc/$srv/maps 2>/dev/null)" >> "$OUT/run.log"
  echo "shm_perms_after=$(grep '/dev/shm/' /proc/$srv/maps 2>/dev/null | awk '{print $2}' | sort | uniq -c | tr '\n' ' ')" >> "$OUT/run.log"
  echo "harden_log=$(tr '\n' '|' < "$OUT/harden.log" 2>/dev/null)" >> "$OUT/run.log"
  pr=$(sed -n 's/.*policy_pages_RO=\([0-9]*\).*/\1/p' "$OUT/harden.log"|tail -1)
  cr=$(sed -n 's/.*rcfg_pages_RO=\([0-9]*\).*/\1/p' "$OUT/harden.log"|tail -1)
  ra=$(sed -n 's/rwxp_after=//p' "$OUT/run.log"|tail -1)
  echo "harden_check policy=${pr:-0} rcfg=${cr:-0} rwxp_after=${ra:-NA}" >> "$OUT/run.log"
  # fail-closed: require code RO (rwxp->0) and, when a policy cgid was given, the
  # comm_policy + RCFG pages to have been found and RO-mapped, else refuse to serve.
  { [[ "${ra:-1}" == 0 ]] && [[ "${pr:-0}" -ge 1 ]] && [[ "${cr:-0}" -ge 1 ]]; } \
    || { echo 'FAIL harden pages (fail-closed)' >> "$OUT/run.log"; exit 1; }
  # NEW event-driven integrity watchdog (prof RO+syscall design): replaces polling policy+prologue sidecars
  EVBT='tracepoint:syscalls:sys_enter_mprotect /pid=='"$srv"' && (args->prot & 2)/ { printf("[EVWD] mprotect_rw pid=%d\n",pid); signal(9); }
tracepoint:syscalls:sys_enter_openat /pid=='"$srv"'/ { $fn=str(args->filename); if($fn=="/proc/self/mem"){ printf("[EVWD] procmem pid=%d\n",pid); signal(9); } }'
  sudo -n taskset -c "$POLICY_CPU" bpftrace --unsafe -e "$EVBT" > "$OUT/evwd.log" 2>&1 & policy_watch=$!
  for ((j=0;j<160;j++)); do grep -q Attaching "$OUT/evwd.log" 2>/dev/null && break; kill -0 "$policy_watch" 2>/dev/null||break; sleep 0.5; done
  grep -q 'Attaching 4 probes' "$OUT/evwd.log" 2>/dev/null || { echo 'FAIL evwd readiness' >> "$OUT/run.log"; exit 1; }
  policy_real=$(pgrep -P "$policy_watch" | head -1); [ -z "$policy_real" ] && policy_real=$policy_watch
  prologue_real=
  echo "gate_preopen agent=$(grep -c 'Attach successfully' "$OUT/server.log") server_pid=$srv loader_pid=$loader watchdog_pid=$policy_real" >> "$OUT/run.log"
  grep -q 'Attach successfully' "$OUT/server.log" &&
    kill -0 "$srv" 2>/dev/null && kill -0 "$loader" 2>/dev/null &&
    sudo -n kill -0 "$policy_real" 2>/dev/null ||
    { echo 'FAIL agent/loader/watchdog not ready' >> "$OUT/run.log"; exit 1; }
  gate_release || { echo 'FAIL gate release' >> "$OUT/run.log"; exit 1; }
fi
echo "server_running_pid=$srv" >> "$OUT/run.log"
sleep 3
kill -0 "$srv" 2>/dev/null || { echo 'FAIL server startup' >> "$OUT/run.log"; exit 1; }
sample_pids=$srv
[[ $MODE == bpftime && $loader =~ ^[0-9]+$ ]] && sample_pids=$sample_pids,$loader
[[ $policy_real =~ ^[0-9]+$ ]] && sample_pids=$sample_pids,$policy_real
[[ $prologue_real =~ ^[0-9]+$ ]] && sample_pids=$sample_pids,$prologue_real
env -u LD_PRELOAD -u LD_LIBRARY_PATH GOWN_HIST_FILE="$OUT/hist.txt" GOWN_HIST_START_SEC="$HIST_START" "$CLIENT_APP" -c "$OUT/client.conf" > "$OUT/client.log" 2>&1 </dev/null & cli=$!
sample_pids=$sample_pids,$cli
echo "client_pid=$cli policy_wd_pid=${policy_real:-} prologue_wd_pid=${prologue_real:-} loader_pid=${loader:-} sample_pids=$sample_pids" >> "$OUT/run.log"
pidstat -u -w -h -p "$sample_pids" 1 45 > "$OUT/cpu.log" 2>&1 & sampler=$!
wait "$cli" 2>/dev/null; crc=$?
echo "client_exit=$crc" >> "$OUT/run.log"
if [[ $MODE == bpftime ]]; then kill -USR1 "$loader" 2>/dev/null||true; sleep 1; fi
kill -TERM "$sampler" 2>/dev/null||true; wait "$sampler" 2>/dev/null||true; sampler=
res=0
[[ "$crc" == 0 ]] || { echo 'FAIL client exit' >> "$OUT/run.log"; res=1; }
if [[ $MODE == bpftime ]]; then
  grep -q '^\[EVWD\]' "$OUT/evwd.log" 2>/dev/null &&
    { echo 'FAIL watchdog violation' >> "$OUT/run.log"; res=1; }
  sudo -n kill -0 "$policy_real" 2>/dev/null ||
    { echo 'FAIL watchdog stopped' >> "$OUT/run.log"; res=1; }
fi
if [[ -f "$OUT/hist.txt" ]]; then
  hs=$(sed -n 's/.*samples=\([0-9]*\) .*/\1/p' "$OUT/hist.txt"|head -1); ee=$(sed -n 's/.*early_excluded=\([0-9]*\) .*/\1/p' "$OUT/hist.txt"|head -1)
  srx=$(grep -oE 'tcpRx\s+[0-9,]+' "$OUT/server.log"|tr -d ','|awk '{print $2}'|sort -n|tail -1)
  echo "hist_samples=$hs hist_early=$ee server_tcpRx_max=$srx" >> "$OUT/run.log"
fi
echo "done=YES verdict=$([[ $res == 0 ]] && echo PASS || echo FAIL)" >> "$OUT/run.log"
exit $res
