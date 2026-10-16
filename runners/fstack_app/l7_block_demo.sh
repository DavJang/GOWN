#!/bin/bash
# L7 command-selective enforcement, TWO-HOST: f-stack redis on host1 under GOWN with
# blockget / blockset filter; host2 sends SET & GET; blocked verb -> dropped (timeout).
# Also dumps GOWN queue_stats (drop/allow/policy_hits).
set -u
R=/home/sungwoo/GOWN
AGENT=/home/sungwoo/gown_agent_candidate_20260924/bpftime/build/runtime/agent/libbpftime-agent.so
SERVER=/home/sungwoo/.bpftime/libbpftime-syscall-server.so
MC=/home/sungwoo/gown_agent_candidate_20260924/abtest/combined
REDIS=/home/sungwoo/f-stack/app/redis-6.2.6/src/redis-server
FFLIB=/home/sungwoo/fstack-dpdk-install/lib/x86_64-linux-gnu:/usr/local/lib/x86_64-linux-gnu
H2="ssh -o ConnectTimeout=10 -i /home/sungwoo/.ssh/gown_h2_key -o IdentitiesOnly=yes -o BatchMode=yes -p 9022 sungwoo@143.248.57.12"
OUT=/home/sungwoo/l7block_$(date +%s); mkdir -p "$OUT"; echo "$OUT">/home/sungwoo/.l7block_dir; rm -f "$OUT/.done"
LOG=$OUT/result.txt; echo "L7 two-host command-block demo $(date)" > "$LOG"

# host2 python probe: SET then GET, each on a fresh connection with 3s timeout
cat > "$OUT/probe.py" <<'PY'
import socket,sys
def op(cmd):
    try:
        s=socket.create_connection(("192.168.1.1",6379),timeout=3); s.settimeout(3)
        s.sendall(cmd)
        try: r=s.recv(200)
        except socket.timeout: r=b"<TIMEOUT=BLOCKED>"
        s.close(); return r
    except Exception as e: return ("<ERR %r>"%e).encode()
print("SET:", op(b"SET dk vv\r\n"))
print("GET:", op(b"GET dk\r\n"))
PY
$H2 "cat > /tmp/l7probe.py" < "$OUT/probe.py"

clean(){ pkill -9 -x redis-server 2>/dev/null; sudo -n pkill -9 -f comm_loader 2>/dev/null
  for cg in /sys/fs/cgroup/gown_ffredis_*; do sudo -n rmdir "$cg" 2>/dev/null; done
  sudo -n rm -f /dev/shm/bpftime_maps_shm 2>/dev/null; sleep 3; }

run(){ local name=$1 combo=$2; local O=$OUT/$name; mkdir -p "$O"; clean
  cd /home/sungwoo/f-stack/app/redis-6.2.6/src
  export BPFTIME_GLOBAL_SHM_NAME=gown_ffredis_${name}_$(date +%s%N)
  bash -c 'kill -STOP "$$"; exec env LD_PRELOAD="$1" LD_LIBRARY_PATH="$2" "$3" /home/sungwoo/ff_redis.conf --conf /home/sungwoo/ff_redis.ini --proc-type=primary --proc-id=0' \
    _ "$AGENT" "$FFLIB" "$REDIS" > "$O/redis.log" 2>&1 </dev/null & local srv=$!
  sleep 1
  local CG=/sys/fs/cgroup/gown_ffredis_${name}_${srv}
  sudo -n mkdir -- "$CG" 2>/dev/null; sudo -n chmod 755 "$CG"; printf '%s\n' "$srv"|sudo -n tee "$CG/cgroup.procs" >/dev/null
  python3 "$R/cgroup/gown_pidcg_verify.py" init "$srv" "$CG" "$O/id.json" >>"$O/id.log" 2>&1
  local CGID=$(stat -c %i "$CG")
  printf '{"rules":[{"layer":"L2","cgroup_id":%s,"dst_ip":"192.168.1.1","proto":6,"action":"ALLOW"},{"layer":"L2","cgroup_id":%s,"dst_ip":"192.168.1.2","proto":6,"action":"ALLOW"}]}\n' "$CGID" "$CGID" > "$O/policy.json"
  env BPFTIME_LOG_OUTPUT=console SPDLOG_LEVEL=Info LD_PRELOAD="$SERVER" "$R/loader/comm_loader_cgroup" --bpf "$combo" --lib "$REDIS" --pmd-lib "$REDIS" --offsets "$R/tools/offsets.json" --policy "$O/policy.json" --no-pin --enforcement --attach-pid "$srv" -v > "$O/loader.log" 2>&1 & local ld=$!
  local j; for j in $(seq 1 40); do grep -q 'attach summary: RX=OK TX=OK' "$O/loader.log" 2>/dev/null && break; sleep 1; done
  kill -CONT "$srv"
  for j in $(seq 1 30); do grep -q 'Ready to accept' "$O/redis.log" 2>/dev/null && break; sleep 1; done; sleep 2
  echo "===== FILTER: $name =====" >> "$LOG"
  echo "attach: $(grep -oE 'attach summary: RX=OK TX=OK' "$O/loader.log" | head -1)  $(grep -oE 'L2 rules loaded=[0-9]+' "$O/loader.log"|head -1)" >> "$LOG"
  echo "--- host2 probe (SET then GET) ---" >> "$LOG"
  $H2 'python3 /tmp/l7probe.py' >> "$LOG" 2>&1
  # dump queue_stats
  kill -USR1 "$ld" 2>/dev/null; sleep 1
  echo "--- GOWN queue_stats ---" >> "$LOG"
  awk '/policy_hits/{h=1;print "  "$0;next} h&&/^[[:space:]]*[0-9]/{print "  "$0; h=0}' "$O/loader.log" | tail -4 >> "$LOG"
  echo >> "$LOG"
  kill -TERM "$ld" 2>/dev/null; kill -9 "$srv" 2>/dev/null; clean; }

run blockget "$MC/comm_filter_l7_blockget.bpf.o"
run blockset "$MC/comm_filter_l7_blockset.bpf.o"
run baseline "$MC/comm_filter_flowcache.bpf.o"
echo "=== DONE ===" >> "$LOG"; cat "$LOG"; touch "$OUT/.done"
