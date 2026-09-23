#!/usr/bin/env bash
set -u
mode=${1:?none|kernel|bpftime} run=${2:?run} cps=${3:-10} payload=${4:-64}
[[ $mode == bpftime ]] || { echo 'cgroup mode supports bpftime only'; exit 2; }
[[ $run =~ ^[a-zA-Z0-9_-]+$ && $cps =~ ^[0-9]+$ && $payload =~ ^[0-9]+$ ]] || exit 2
(( cps > 0 && cps <= 100 && payload >= 16 && payload <= 1400 )) || exit 2
R=/home/sungwoo/GOWN
D=$R/cgroup/longlived_integrated
GUARD=$R/watchdog
GUARD_PART=${GOWN_GUARD_PART:-both}
[[ $GUARD_PART == both || $GUARD_PART == policy || $GUARD_PART == prologue || $GUARD_PART == none ]] || exit 2
I=$D/${run}_${mode}_c${cps}_p${payload}
mkdir -p "$I"
APP=/home/sungwoo/dperf/build/dperf
CLIENT_APP=$R/gown_longlived_20260922/dperf_rtt/build/dperf
LIB=/home/sungwoo/dpdk-24.11/build/lib
AGENT=${GOWN_AGENT_PATH:-/home/sungwoo/.bpftime/libbpftime-agent.so}
SERVER=/home/sungwoo/.bpftime/libbpftime-syscall-server.so
srv= cli= loader= sampler= kernel_real= policy_watch= prologue_watch= policy_real= prologue_real= resource_loader= resource_real=
CG_DIR=
IDENTITY_TOOL=$R/cgroup/gown_pidcg_verify.py
SHM_NAME=gown_long_${run}_${mode}_$(date +%s%N)
export BPFTIME_GLOBAL_SHM_NAME=$SHM_NAME
printf '%s\n' "$SHM_NAME" > "$I/shm_name.txt"
cleanup(){
  for p in "${policy_real:-}" "${prologue_real:-}"; do
    [[ $p =~ ^[0-9]+$ ]] && sudo -n kill -TERM "$p" 2>/dev/null || true
  done
  if [[ ${kernel_real:-} =~ ^[0-9]+$ ]]; then sudo -n kill -TERM "$kernel_real" 2>/dev/null || true; fi
  if [[ ${resource_real:-} =~ ^[0-9]+$ ]]; then sudo -n kill -TERM "$resource_real" 2>/dev/null || true; fi
  if [[ ${resource_loader:-} =~ ^[0-9]+$ ]]; then sudo -n kill -TERM "$resource_loader" 2>/dev/null || true; fi
  for p in "${cli:-}" "${srv:-}" "${loader:-}" "${sampler:-}" "${policy_watch:-}" "${prologue_watch:-}"; do
    [[ $p =~ ^[0-9]+$ ]] && kill -0 "$p" 2>/dev/null && kill -TERM "$p" 2>/dev/null || true
  done
  sleep 1
  for p in "${cli:-}" "${srv:-}" "${loader:-}" "${sampler:-}" "${policy_watch:-}" "${prologue_watch:-}"; do
    [[ $p =~ ^[0-9]+$ ]] && kill -0 "$p" 2>/dev/null && kill -KILL "$p" 2>/dev/null || true
  done
  for p in "${cli:-}" "${srv:-}" "${loader:-}" "${sampler:-}" "${policy_watch:-}" "${prologue_watch:-}"; do
    [[ $p =~ ^[0-9]+$ ]] && wait "$p" 2>/dev/null || true
  done
  [[ -f /dev/shm/$SHM_NAME ]] && sudo -n rm -- "/dev/shm/$SHM_NAME"
  [[ -n ${CG_DIR:-} && -d $CG_DIR ]] && sudo -n rmdir -- "$CG_DIR" 2>/dev/null || true
}
trap cleanup EXIT
cat > "$I/server.conf" <<EOF
mode server
tx_burst 32
cpu 2
duration 55s
payload_size $payload
protocol tcp
keepalive 10ms
socket_mem 512
port 0000:5e:10.1 192.168.50.1 192.168.50.2 02:09:c0:bb:bb:02
client 192.168.50.2 1
server 192.168.50.1 1
listen 9 1
EOF
cat > "$I/client.conf" <<EOF
mode client
tx_burst 32
cpu 3
duration 45s
payload_size $payload
protocol tcp
cps $cps
cc 100
keepalive 10ms
socket_mem 512
port 0000:5e:10.3 192.168.50.2 192.168.50.1 02:09:c0:bb:bb:01
client 192.168.50.2 1
server 192.168.50.1 1
listen 9 1
EOF
printf '{"rules":[{"layer":"L2","dst_ip":"192.168.50.1","proto":6,"dst_port":9,"action":"ALLOW"},{"layer":"L2","dst_ip":"192.168.50.2","proto":6,"action":"ALLOW"}]}\n' > "$I/policy.json"
echo "start=$(date -Ins) mode=$mode cps=$cps payload=$payload guard_part=$GUARD_PART" > "$I/run.log"
if [[ $mode == none ]]; then
  env -u LD_PRELOAD LD_LIBRARY_PATH="$LIB" "$APP" -c "$I/server.conf" > "$I/server.log" 2>&1 </dev/null & srv=$!
else
  if [[ $mode == bpftime ]]; then
    bash -c 'kill -STOP "$$"; exec env LD_PRELOAD="$1" LD_LIBRARY_PATH="$2" "$3" -c "$4"' _ "$AGENT" "$LIB" "$APP" "$I/server.conf" > "$I/server.log" 2>&1 </dev/null & srv=$!
    obj=$R/ebpf/bpftime_variant/comm_filter_bpftime_cgroup.bpf.o
  else
    bash -c 'kill -STOP "$$"; exec env -u LD_PRELOAD LD_LIBRARY_PATH="$1" "$2" -c "$3"' _ "$LIB" "$APP" "$I/server.conf" > "$I/server.log" 2>&1 </dev/null & srv=$!
    obj=$R/gown_rtt_compare_20260922/comm_filter_kernel_perf.bpf.o
  fi
  echo "bpf_object=$obj" >> "$I/run.log"
  sleep 1
  state=$(awk '{print $3}' /proc/$srv/stat 2>/dev/null || true)
  echo "server_pid=$srv stopped_state=$state" >> "$I/run.log"
  [[ $state == T || $state == t ]] || { echo 'FAIL stopped target' >> "$I/run.log"; exit 1; }
  CG_DIR=/sys/fs/cgroup/gown_pidcg_${run}_${srv}
  sudo -n mkdir -- "$CG_DIR" || { echo 'FAIL cgroup create' >> "$I/run.log"; exit 1; }
  sudo -n chmod 755 "$CG_DIR"
  printf '%s\n' "$srv" | sudo -n tee "$CG_DIR/cgroup.procs" > /dev/null || { echo 'FAIL cgroup move' >> "$I/run.log"; exit 1; }
  python3 "$IDENTITY_TOOL" init "$srv" "$CG_DIR" "$I/identity.json" >> "$I/identity_checks.log" 2>&1 || { echo 'FAIL identity capture' >> "$I/run.log"; exit 1; }
  echo "identity_captured=YES cg_dir=$CG_DIR" >> "$I/run.log"
  CG_ID=$(stat -c %i "$CG_DIR")
  printf '{"rules":[{"layer":"L2","cgroup_id":%s,"dst_ip":"192.168.50.1","proto":6,"dst_port":9,"action":"ALLOW"},{"layer":"L2","cgroup_id":%s,"dst_ip":"192.168.50.2","proto":6,"action":"ALLOW"}]}\n' "$CG_ID" "$CG_ID" > "$I/policy.json"
  echo "policy_cgroup_id=$CG_ID" >> "$I/run.log"
  args=("$R/loader/comm_loader_cgroup" --bpf "$obj" --lib "$APP" --pmd-lib "$APP" --offsets "$R/tools/offsets.json" --policy "$I/policy.json" --no-pin --enforcement --attach-pid "$srv" -v)
  if [[ $mode == kernel ]]; then
    sudo -n "${args[@]}" > "$I/loader.log" 2>&1 & loader=$!
    sleep 1
    kernel_real=$(pgrep -P "$loader" | head -1 || true)
    echo "kernel_loader_pid=$kernel_real" >> "$I/run.log"
  else
    env BPFTIME_LOG_OUTPUT=console SPDLOG_LEVEL=Info LD_PRELOAD="$SERVER" "${args[@]}" > "$I/loader.log" 2>&1 & loader=$!
  fi
  echo "loader_pid=$loader" >> "$I/run.log"
  ready=NO
  for ((j=0;j<35;j++)); do
    if grep -q "scoped uprobe target pid=$srv" "$I/loader.log" && grep -q 'attach summary: RX=OK TX=OK' "$I/loader.log" && grep -q 'L2 rules loaded=2' "$I/loader.log"; then ready=YES; break; fi
    kill -0 "$loader" 2>/dev/null || break
    sleep 1
  done
  echo "attach_ready=$ready" >> "$I/run.log"
  [[ $ready == YES ]] || { echo 'FAIL attach' >> "$I/run.log"; exit 1; }
  python3 "$IDENTITY_TOOL" check "$srv" "$CG_DIR" "$I/identity.json" >> "$I/identity_checks.log" 2>&1 || { echo 'FAIL identity changed after attach' >> "$I/run.log"; exit 1; }
  echo 'identity_after_attach=OK' >> "$I/run.log"
  printf '{"default":{"max_lcore_count":64,"max_mbuf_count":1048576,"max_tx_queues":128,"max_socket_mem_mb":4096,"action_on_violation":"KILL"}}\n' > "$I/resource_policy.json"
  sudo -n "$R/loader/resource_loader" --bpf "$R/ebpf/resource_monitor.bpf.o" --lib /usr/local/lib/x86_64-linux-gnu/librte_eal.so --policy "$I/resource_policy.json" -v > "$I/resource_loader.log" 2>&1 & resource_loader=$!
  for ((j=0;j<30;j++)); do grep -q '\[resource_loader\] ready' "$I/resource_loader.log" && break; sleep 0.25; done
  grep -q '\[resource_loader\] ready' "$I/resource_loader.log" || { echo 'FAIL resource loader readiness' >> "$I/run.log"; exit 1; }
  resource_real=$(pgrep -P "$resource_loader" | head -1 || true)
  echo "resource_loader_ready=YES resource_loader_pid=$resource_loader" >> "$I/run.log"
  if [[ $mode == bpftime && ( $GUARD_PART == both || $GUARD_PART == policy ) ]]; then
    sudo -n taskset -c 4 env BPFTIME_GLOBAL_SHM_NAME="$SHM_NAME" "$GUARD/gown_policy_watchdog_cgroup" "$srv" > "$I/policy_watch.log" 2>&1 & policy_watch=$!
    for ((j=0;j<40;j++)); do
      grep -q "POLICY_READY .* pid=$srv " "$I/policy_watch.log" && break
      sleep 0.1
    done
    grep -q "POLICY_READY .* pid=$srv " "$I/policy_watch.log" || { echo 'FAIL policy watchdog readiness' >> "$I/run.log"; exit 1; }
    policy_real=$(sed -n 's/.*POLICY_READY self_pid=\([0-9]*\).*/\1/p' "$I/policy_watch.log" | head -1)
  fi
  kill -CONT "$srv"
fi
echo "server_pid=$srv" >> "$I/run.log"
sleep 3
kill -0 "$srv" 2>/dev/null || { echo 'FAIL server startup' >> "$I/run.log"; exit 1; }
python3 "$IDENTITY_TOOL" check "$srv" "$CG_DIR" "$I/identity.json" >> "$I/identity_checks.log" 2>&1 || { echo 'FAIL identity changed after exec' >> "$I/run.log"; exit 1; }
echo 'identity_after_exec=OK' >> "$I/run.log"
if [[ $mode == bpftime && ( $GUARD_PART == both || $GUARD_PART == prologue ) ]]; then
  sed -n 's/.*DRIVER level: \([^ ]*\) @ .*offset=0x\([0-9a-fA-F]*\)).*/0x\2 \1/p' "$I/loader.log" | sort -u -k1,1 > "$I/manifest.txt"
  [[ $(wc -l < "$I/manifest.txt") -eq 22 ]] || { echo 'FAIL hook manifest' >> "$I/run.log"; exit 1; }
  sudo -n taskset -c 5 "$GUARD/gown_prologue_watchdog" "$srv" "$APP" "$I/manifest.txt" > "$I/watch.log" 2>&1 & prologue_watch=$!
  for ((j=0;j<40;j++)); do
    grep -q "READY .* pid=$srv hooks=22" "$I/watch.log" && break
    sleep 0.1
  done
  grep -q "READY .* pid=$srv hooks=22" "$I/watch.log" || { echo 'FAIL prologue watchdog readiness' >> "$I/run.log"; exit 1; }
  prologue_real=$(sed -n 's/.*READY self_pid=\([0-9]*\).*/\1/p' "$I/watch.log" | head -1)
fi
sample_pids=$srv
if [[ $mode == kernel && $kernel_real =~ ^[0-9]+$ ]]; then sample_pids=$srv,$kernel_real; fi
if [[ $mode == bpftime && $loader =~ ^[0-9]+$ ]]; then sample_pids=$srv,$loader; fi
pidstat -u -w -p "$sample_pids" 1 46 > "$I/cpu.log" 2>&1 & sampler=$!
env -u LD_PRELOAD -u LD_LIBRARY_PATH "$CLIENT_APP" -c "$I/client.conf" > "$I/client.log" 2>&1 </dev/null & cli=$!
echo "client_pid=$cli" >> "$I/run.log"
wait "$cli" 2>/dev/null; crc=$?
echo "client_exit=$crc" >> "$I/run.log"
if [[ $mode != none ]]; then
  if [[ $mode == kernel && $kernel_real =~ ^[0-9]+$ ]]; then
    sudo -n kill -USR1 "$kernel_real" 2>/dev/null || true
  else
    kill -USR1 "$loader" 2>/dev/null || true
  fi
  sleep 1
fi
kill -TERM "$sampler" 2>/dev/null || true; wait "$sampler" 2>/dev/null || true; sampler=
python3 - "$I" "$mode" "$crc" <<'PY'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1]); mode=sys.argv[2]; rc=int(sys.argv[3]); data=(p/'client.log').read_text(errors='replace').split('dperf Test Finished')[0]
lines=re.findall(r'skCon\s+([\d,]+)\s+skErr\s+0\s+appRtt\(us\)\s+([\d.]+)\s+appRttN\s+([\d,]+)',data)
vals=[(int(c.replace(',','')),float(a),int(n.replace(',',''))) for c,a,n in lines if float(a)>0 and int(n.replace(',',''))>0]
steady=[(a,n) for c,a,n in vals if c>=90 and n>=1000][-20:]
weighted=sum(a*n for a,n in steady)/sum(n for a,n in steady) if steady else None
connections=[int(x.replace(',','')) for x in re.findall(r'skCon\s+([\d,]+)',data)]
srv=(p/'server.log').read_text(errors='replace')
rx=[int(x.replace(',','')) for x in re.findall(r'tcpRx\s+([\d,]+)',srv)]
ld=(p/'loader.log').read_text(errors='replace') if mode!='none' else ''
cpu=(p/'cpu.log').read_text(errors='replace')
cpu_average=[]; switches=[]
for line in cpu.splitlines():
 f=line.split()
 if not f or f[0]!='Average:' or len(f)<6 or not f[2].isdigit(): continue
 try:
  if len(f)>=10: cpu_average.append((int(f[2]),float(f[3]),float(f[4]),float(f[7])))
  elif len(f)==6: switches.append((int(f[2]),float(f[3]),float(f[4])))
 except ValueError: pass
allow=re.findall(r'^\s*0\s+0\s+\d+\s+\d+\s+\d+\s+(\d+)',ld,re.M)
result=f'app_rtt_steady_weighted_us={weighted if weighted is not None else "NA"} app_rtt_last_us={vals[-1][1] if vals else "NA"} app_rtt_samples={len(vals)} app_rtt_steady_seconds={len(steady)} app_rtt_steady_responses={sum(n for a,n in steady)} client_connections_max={max(connections) if connections else 0} server_tcp_rx={max(rx) if rx else 0} allow_counter={max(map(int,allow)) if allow else 0} cpu_average={cpu_average} switches_per_s={switches}'
with (p/'run.log').open('a') as out: out.write(result+'\n')
print(result)
if rc or len(steady)<10 or sum(n for a,n in steady)<10000 or not connections or max(connections)<90 or not rx or max(rx)==0 or (mode!='none' and not re.search(r'attach summary: RX=OK TX=OK',ld)):
 sys.exit(1)
PY
res=$?
if grep -qE "pid=($srv|$cli) .*\[VIOLATION\]" "$I/resource_loader.log"; then
  echo 'FAIL resource plane normal-traffic violation' >> "$I/run.log"
  res=1
fi
if [[ $mode == bpftime && ( $GUARD_PART == both || $GUARD_PART == policy ) ]]; then
  if grep -q '^VIOLATION' "$I/policy_watch.log" ||
     { ! sudo -n kill -0 "$policy_real" 2>/dev/null &&
       ! grep -q "^POLICY_TARGET_EXIT pid=$srv " "$I/policy_watch.log"; }; then
    echo 'FAIL policy watchdog violation or premature exit' >> "$I/run.log"
    res=1
  fi
fi
if [[ $mode == bpftime && ( $GUARD_PART == both || $GUARD_PART == prologue ) ]]; then
  if grep -q '^VIOLATION' "$I/watch.log" ||
     { ! sudo -n kill -0 "$prologue_real" 2>/dev/null &&
       ! grep -q "^TARGET_EXIT pid=$srv " "$I/watch.log"; }; then
    echo 'FAIL prologue watchdog violation or premature exit' >> "$I/run.log"
    res=1
  fi
fi
[[ $res == 0 ]] && echo 'verdict=PASS' >> "$I/run.log" || echo 'verdict=FAIL' >> "$I/run.log"
exit "$res"
