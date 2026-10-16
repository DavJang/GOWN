#!/bin/bash
# L7 performance: f-stack redis throughput/latency, none vs GOWN (bpftime flowcache filter).
# Server = f-stack redis on host1 PF 5e:00.1 (192.168.1.1). Client = redis-benchmark on host2 (kernel).
# Watchdog omitted (off-path, does not affect throughput/latency). 3 reps per mode.
set -u
R=/home/sungwoo/GOWN
AGENT=/home/sungwoo/gown_agent_candidate_20260924/bpftime/build/runtime/agent/libbpftime-agent.so
SERVER=/home/sungwoo/.bpftime/libbpftime-syscall-server.so
COMBO=/home/sungwoo/gown_agent_candidate_20260924/abtest/combined/comm_filter_flowcache.bpf.o
REDIS=/home/sungwoo/f-stack/app/redis-6.2.6/src/redis-server
FFLIB=/home/sungwoo/fstack-dpdk-install/lib/x86_64-linux-gnu:/usr/local/lib/x86_64-linux-gnu
H2="ssh -o ConnectTimeout=10 -i /home/sungwoo/.ssh/gown_h2_key -o IdentitiesOnly=yes -o BatchMode=yes -p 9022 sungwoo@143.248.57.12"
RBOPTS="-h 192.168.1.1 -p 6379 -t set,get -n 300000 -c 50 -P 16 -d 32 --csv"
RB="LD_LIBRARY_PATH=/tmp/rbench /tmp/rbench/redis-benchmark $RBOPTS"
OUT=/home/sungwoo/l7perf_$(date +%s); mkdir -p "$OUT"; echo "$OUT">/home/sungwoo/.l7perf_dir; rm -f "$OUT/.done"
RES=$OUT/results.tsv; printf 'mode\trep\ttest\trps\tavg_ms\tp50_ms\tp99_ms\n' > "$RES"
LOG=$OUT/log; echo "start $(date)" > "$LOG"

clean(){ pkill -9 -x redis-server 2>/dev/null; sudo -n pkill -9 -f comm_loader 2>/dev/null
  for cg in /sys/fs/cgroup/gown_ffredis_*; do sudo -n rmdir "$cg" 2>/dev/null; done
  sudo -n rm -f /dev/shm/bpftime_maps_shm 2>/dev/null; sleep 3; }

boot_none(){ cd /home/sungwoo/f-stack/app/redis-6.2.6/src
  setsid env -u LD_PRELOAD LD_LIBRARY_PATH="$FFLIB" "$REDIS" /home/sungwoo/ff_redis.conf --conf /home/sungwoo/ff_redis.ini --proc-type=primary --proc-id=0 > "$OUT/redis_none.log" 2>&1 </dev/null & echo $!; }

boot_gown(){ cd /home/sungwoo/f-stack/app/redis-6.2.6/src
  export BPFTIME_GLOBAL_SHM_NAME=gown_ffredis_$(date +%s%N)
  bash -c 'kill -STOP "$$"; exec env LD_PRELOAD="$1" LD_LIBRARY_PATH="$2" "$3" /home/sungwoo/ff_redis.conf --conf /home/sungwoo/ff_redis.ini --proc-type=primary --proc-id=0' \
    _ "$AGENT" "$FFLIB" "$REDIS" > "$OUT/redis_gown.log" 2>&1 </dev/null & local srv=$!
  sleep 1
  local CG=/sys/fs/cgroup/gown_ffredis_${srv}
  sudo -n mkdir -- "$CG" 2>/dev/null; sudo -n chmod 755 "$CG"; printf '%s\n' "$srv"|sudo -n tee "$CG/cgroup.procs" >/dev/null
  python3 "$R/cgroup/gown_pidcg_verify.py" init "$srv" "$CG" "$OUT/identity.json" >>"$OUT/id.log" 2>&1
  local CGID=$(stat -c %i "$CG")
  printf '{"rules":[{"layer":"L2","cgroup_id":%s,"dst_ip":"192.168.1.1","proto":6,"action":"ALLOW"},{"layer":"L2","cgroup_id":%s,"dst_ip":"192.168.1.2","proto":6,"action":"ALLOW"}]}\n' "$CGID" "$CGID" > "$OUT/policy.json"
  env BPFTIME_LOG_OUTPUT=console SPDLOG_LEVEL=Info LD_PRELOAD="$SERVER" "$R/loader/comm_loader_cgroup" --bpf "$COMBO" --lib "$REDIS" --pmd-lib "$REDIS" --offsets "$R/tools/offsets.json" --policy "$OUT/policy.json" --no-pin --enforcement --attach-pid "$srv" -v > "$OUT/loader.log" 2>&1 &
  local j; for j in $(seq 1 40); do grep -q 'attach summary: RX=OK TX=OK' "$OUT/loader.log" 2>/dev/null && break; sleep 1; done
  grep -q 'attach summary: RX=OK TX=OK' "$OUT/loader.log" 2>/dev/null || { echo "GOWN_ATTACH_FAIL" >> "$LOG"; }
  kill -CONT "$srv"; echo $srv; }

wait_ready(){ local lg=$1 j; for j in $(seq 1 30); do grep -q 'Ready to accept' "$lg" 2>/dev/null && return 0; sleep 1; done; return 1; }

bench(){ local mode=$1 rep=$2
  $H2 "$RB" > "$OUT/bench_${mode}_${rep}.csv" 2>"$OUT/bench_${mode}_${rep}.err"
  grep -E '^"(SET|GET)"' "$OUT/bench_${mode}_${rep}.csv" | while IFS=',' read t rps avg mn p50 p95 p99 mx; do
    t=${t//\"/}; rps=${rps//\"/}; avg=${avg//\"/}; p50=${p50//\"/}; p99=${p99//\"/}
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$mode" "$rep" "$t" "$rps" "$avg" "$p50" "$p99" >> "$RES"
  done
  echo "[$mode r$rep] $(grep -E '^\"(SET|GET)\"' "$OUT/bench_${mode}_${rep}.csv" | tr '\n' ' ')" >> "$LOG"; }

for mode in none gown; do
  clean
  if [ "$mode" = none ]; then srv=$(boot_none); LG=$OUT/redis_none.log; else srv=$(boot_gown); LG=$OUT/redis_gown.log; fi
  if wait_ready "$LG"; then sleep 2
    for rep in 1 2 3; do bench "$mode" "$rep"; sleep 1; done
  else echo "[$mode] REDIS_NOT_READY" >> "$LOG"; fi
  kill -9 "$srv" 2>/dev/null; clean
done
echo "=== RESULTS ===" >> "$LOG"
awk -F'\t' 'NR>1{k=$1"_"$3; r[k]+=$4; rn[k]++; p[k]+=$6; pn[k]++} END{print "mode_test  mean_rps  mean_p50ms"; for(k in rn)printf "%-10s %10.0f %8.3f\n",k,r[k]/rn[k],p[k]/pn[k]}' "$RES" >> "$LOG"
cat "$RES"; echo "---"; tail -8 "$LOG"; touch "$OUT/.done"
