#!/usr/bin/env bash
set -Eeuo pipefail
run=${1:-gate_smoke}
[[ $run =~ ^[a-zA-Z0-9_-]+$ ]] || exit 2
policy_case=${GOWN_POLICY_CASE:-allow}
[[ $policy_case == allow || $policy_case == unmatched ]] || exit 2
R=/home/sungwoo/GOWN
I=$R/admission/candidate_20260923/runs/$run
S=/tmp/gown_unpriv_20260922_2105
APP=$S/dperf_gate
CLIENT=/home/sungwoo/dperf/build/dperf
LIB=$S/lib
AGENT=$S/libbpftime-agent.so
SERVER=/home/sungwoo/.bpftime/libbpftime-syscall-server.so
W=$R/watchdog
POLICY_TOOL=$R/admission/candidate_20260923/host_tenant_policy.py
role=${GOWN_TENANT_ROLE:-trusted}
read -r tenant_user tenant_uid < <(python3 "$POLICY_TOOL" resolve "$role")
[[ $tenant_user =~ ^[a-z_][a-z0-9_-]*$ && $tenant_uid =~ ^[0-9]+$ ]] || exit 2
exec 9>"$R/admission/candidate_20260923/vfio156.lock"
flock -n 9 || { echo 'VFIO group 156 is already assigned'; exit 1; }
OBJ=${GOWN_COMM_OBJECT:-$R/ebpf/bpftime_variant/comm_filter_bpftime_cgroup.bpf.o}
mkdir -p "$I"
SHM=gown_gate_${run}_$(date +%s%N)
GO=$S/go_gate_${run}_$$
CONF=$S/tenant_gate_${run}_$$.conf
RUNTIME=$S/runtime_${role}_${run}_$$
CG=
target= wrapper= loader= resource= resource_real= policy_watch= policy_real= prologue_watch= prologue_real= client=
admitted=0 acl=0
cleanup() {
  set +e
  if [[ $admitted == 1 && $target =~ ^[0-9]+$ ]]; then python3 "$POLICY_TOOL" revoke "$target" >>"$I/cleanup.log" 2>&1; fi
  if [[ $acl == 1 ]]; then sudo -n setfacl -x "u:$tenant_user" /dev/vfio/156 >>"$I/cleanup.log" 2>&1; fi
  for p in "$client" "$target" "$wrapper" "$loader" "$resource" "$resource_real" "$policy_watch" "$policy_real" "$prologue_watch" "$prologue_real"; do
    [[ $p =~ ^[0-9]+$ ]] && sudo -n kill -CONT "$p" 2>/dev/null && sudo -n kill -TERM "$p" 2>/dev/null
  done
  sleep 1
  for p in "$client" "$target" "$wrapper" "$loader" "$resource" "$resource_real" "$policy_watch" "$policy_real" "$prologue_watch" "$prologue_real"; do
    [[ $p =~ ^[0-9]+$ ]] && sudo -n kill -KILL "$p" 2>/dev/null
  done
  [[ -n $CG ]] && sudo -n rmdir "$CG" 2>/dev/null
  sudo -n rm -f "$GO" "$CONF" "/dev/shm/$SHM" 2>/dev/null
}
trap cleanup EXIT
echo "start=$(date -Ins) object=$OBJ app=$APP policy_case=$policy_case role=$role user=$tenant_user uid=$tenant_uid" >"$I/run.log"
[[ -f /sys/fs/bpf/gown_admission_v2_20260923/maps/admitted ]]
program_id=$(sudo -n bpftool -j prog show pinned /sys/fs/bpf/gown_admission_v2_20260923/prog | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
sudo -n bpftool cgroup show /sys/fs/cgroup | grep -q "^$program_id "
[[ ! -e $GO ]]
cat >"$I/server.conf" <<'EOF'
mode server
tx_burst 32
cpu 2
duration 70s
payload_size 64
protocol tcp
keepalive 10ms
socket_mem 512
port 0000:5e:10.1 192.168.50.1 192.168.50.2 02:09:c0:bb:bb:02
client 192.168.50.2 1
server 192.168.50.1 1
listen 9 1
EOF
cat >"$I/client.conf" <<'EOF'
mode client
tx_burst 32
cpu 3
duration 25s
payload_size 64
protocol tcp
cps 10
cc 100
keepalive 10ms
socket_mem 512
port 0000:5e:10.3 192.168.50.2 192.168.50.1 02:09:c0:bb:bb:01
client 192.168.50.2 1
server 192.168.50.1 1
listen 9 1
EOF
sudo -n cp "$I/server.conf" "$CONF"
sudo -n chown root:root "$CONF"
sudo -n chmod 644 "$CONF"
sudo -n install -d -m 700 -o "$tenant_user" -g "$tenant_user" "$RUNTIME"
sudo -n -u "$tenant_user" bash -c 'while [[ ! -e "$1" ]]; do sleep 0.05; done; exec env BPFTIME_GLOBAL_SHM_NAME="$6" BPFTIME_LOG_OUTPUT=console SPDLOG_LEVEL=Info XDG_RUNTIME_DIR="$7" HOME="$7" LD_PRELOAD="$2" LD_LIBRARY_PATH="$3" "$4" -c "$5"' _ \
  "$GO" "$AGENT" "$LIB" "$APP" "$CONF" "$SHM" "$RUNTIME" >"$I/server.log" 2>&1 </dev/null &
wrapper=$!
for _ in $(seq 1 50); do target=$(pgrep -P "$wrapper" | head -1 || true); [[ -n $target ]] && break; sleep 0.1; done
[[ $target =~ ^[0-9]+$ ]]
echo "target=$target wrapper=$wrapper" >>"$I/run.log"
CG=/sys/fs/cgroup/gown_gate_${run}_${target}
sudo -n mkdir "$CG"
sudo -n chmod 755 "$CG"
printf '%s\n' 0 | sudo -n tee "$CG/hugetlb.2MB.max" >/dev/null
printf '%s\n' "$target" | sudo -n tee "$CG/cgroup.procs" >/dev/null
cgid=$(stat -c %i "$CG")
policy_port=9
[[ $policy_case == unmatched ]] && policy_port=10
printf '{"rules":[{"layer":"L2","cgroup_id":%s,"dst_ip":"192.168.50.1","proto":6,"dst_port":%s,"action":"ALLOW"},{"layer":"L2","cgroup_id":%s,"dst_ip":"192.168.50.2","proto":6,"action":"ALLOW"}]}\n' "$cgid" "$policy_port" "$cgid" >"$I/policy.json"
echo "cgroup=$CG cgid=$cgid hugepage_limit_pre=0" >>"$I/run.log"
sudo -n "$R/gown_unpriv_20260922_2105/scripts/resource_loader_nopin_candidate" \
  --bpf "$R/ebpf/resource_monitor.bpf.o" --lib "$APP" --policy "$R/admission/candidate_20260923/resource_policy.json" \
  --no-pin --attach-pid "$target" -v >"$I/resource.log" 2>&1 & resource=$!
for _ in $(seq 1 60); do grep -q '\[resource_loader\] ready' "$I/resource.log" && break; sleep 0.25; done
grep -q '\[resource_loader\] ready' "$I/resource.log"
resource_real=$(pgrep -P "$resource" | head -1 || true)
env BPFTIME_GLOBAL_SHM_NAME="$SHM" BPFTIME_LOG_OUTPUT=console SPDLOG_LEVEL=Info LD_PRELOAD="$SERVER" \
  "$R/loader/comm_loader_cgroup" --bpf "$OBJ" --lib "$APP" --pmd-lib "$APP" \
  --offsets "$R/tools/offsets.json" --policy "$I/policy.json" --no-pin --enforcement \
  --attach-pid "$target" -v >"$I/loader.log" 2>&1 & loader=$!
for _ in $(seq 1 120); do
  grep -q 'attach summary: RX=OK TX=OK' "$I/loader.log" && grep -q 'L2 rules loaded=2' "$I/loader.log" && break
  sleep 0.25
done
grep -q 'attach summary: RX=OK TX=OK' "$I/loader.log"
grep -q 'L2 rules loaded=2' "$I/loader.log"
sudo -n taskset -c 4 env BPFTIME_GLOBAL_SHM_NAME="$SHM" "$W/gown_policy_watchdog_cgroup" "$target" >"$I/policy_watch.log" 2>&1 & policy_watch=$!
for _ in $(seq 1 80); do grep -q "POLICY_READY .* pid=$target " "$I/policy_watch.log" && break; sleep 0.1; done
grep -q "POLICY_READY .* pid=$target " "$I/policy_watch.log"
policy_real=$(sed -n 's/.*POLICY_READY self_pid=\([0-9]*\).*/\1/p' "$I/policy_watch.log" | head -1)
sudo -n setfacl -m "u:$tenant_user:rw" "/dev/shm/$SHM"
echo 'loader=READY policy_watchdog=READY resource_loader=READY' >>"$I/run.log"
sudo -n touch "$GO"
for _ in $(seq 1 150); do grep -q "GOWN_EAL_WAIT pid=$target" "$I/server.log" && break; sleep 0.1; done
grep -q "GOWN_EAL_WAIT pid=$target" "$I/server.log"
sudo -n grep -q 'libbpftime-agent.so' "/proc/$target/maps"
sed -n 's/.*DRIVER level: \([^ ]*\) @ .*offset=0x\([0-9a-fA-F]*\)).*/0x\2 \1/p' "$I/loader.log" | sort -u -k1,1 >"$I/manifest.txt"
[[ $(wc -l <"$I/manifest.txt") -eq 22 ]]
sudo -n taskset -c 5 "$W/gown_prologue_watchdog" "$target" "$APP" "$I/manifest.txt" >"$I/prologue_watch.log" 2>&1 & prologue_watch=$!
for _ in $(seq 1 80); do grep -q "READY .* pid=$target hooks=22" "$I/prologue_watch.log" && break; sleep 0.1; done
grep -q "READY .* pid=$target hooks=22" "$I/prologue_watch.log"
prologue_real=$(sed -n 's/.*READY self_pid=\([0-9]*\).*/\1/p' "$I/prologue_watch.log" | head -1)
echo 'agent_mapped=YES prologue_watchdog=READY eal_wait=YES' >>"$I/run.log"
sudo -n setfacl -m "u:$tenant_user:rw" /dev/vfio/156
acl=1
if sudo -n -u "$tenant_user" head -c 0 /dev/vfio/156 >"$I/bypass_open.log" 2>&1; then
  echo 'FAIL unadmitted PID opened VFIO' >>"$I/run.log"; exit 1
fi
grep -q 'Operation not permitted' "$I/bypass_open.log"
printf '%s\n' 1073741824 | sudo -n tee "$CG/hugetlb.2MB.max" >/dev/null
python3 "$POLICY_TOOL" admit "$role" "$target" >>"$I/run.log"
admitted=1
echo 'unadmitted_vfio=DENIED admitted=YES hugepage_limit=1GiB' >>"$I/run.log"
sudo -n kill -CONT "$target"
sudo -n kill -CONT "$wrapper" 2>/dev/null || true
sleep 3
sudo -n kill -0 "$target"
if [[ $policy_case == unmatched ]]; then
  timeout 15s env -u LD_PRELOAD LD_LIBRARY_PATH="$LIB" "$CLIENT" -c "$I/client.conf" >"$I/client.log" 2>&1 </dev/null & client=$!
  wait "$client" || true
  kill -USR1 "$loader"
  sleep 1
  drop_count=$(awk '$1==0 && $2==0 && NF>=6 {d=$5} END{print d+0}' "$I/loader.log")
  echo "unmatched_drop_count=$drop_count" >>"$I/run.log"
  [[ $drop_count -gt 0 ]]
else
  env -u LD_PRELOAD LD_LIBRARY_PATH="$LIB" "$CLIENT" -c "$I/client.conf" >"$I/client.log" 2>&1 </dev/null & client=$!
  if [[ ${GOWN_PMD_DIAG:-0} == 1 ]]; then
    sleep 3
    sudo -n python3 "$R/admission/candidate_20260923/read_pmd_ptr_gate.py" "$target" "$APP" >"$I/pmd_ptr.log"
    grep -q 'symbol=ixgbe_.*recv' "$I/pmd_ptr.log"
    grep -q 'symbol=ixgbe_.*xmit' "$I/pmd_ptr.log"
    echo 'pmd_rx_tx_pointers=FOUND' >>"$I/run.log"
    sudo -n kill -0 "$policy_real" "$prologue_real"
  fi
  wait "$client"
  tail -18 "$I/client.log" | grep -q 'skErr   0'
  tail -18 "$I/client.log" | grep -Eq 'tcpRsp +[1-9][0-9,]+'
  kill -USR1 "$loader"
  sleep 1
  stats=$(awk '$1==0 && $2==0 && NF>=6 {rx=$3;tx=$4;drop=$5} END{print rx+0,tx+0,drop+0}' "$I/loader.log")
  echo "queue_stats=$stats" >>"$I/run.log"
  read -r rx_count tx_count drop_count <<<"$stats"
  [[ $rx_count -gt 0 && $tx_count -gt 0 && $drop_count == 0 ]]
fi
grep -q 'GOWN_EAL_WAIT' "$I/server.log"
if grep -q '^VIOLATION' "$I/policy_watch.log" "$I/prologue_watch.log"; then
  echo 'FAIL watchdog violation' >>"$I/run.log"; exit 1
fi
echo 'verdict=PASS' >>"$I/run.log"
echo "$I"
