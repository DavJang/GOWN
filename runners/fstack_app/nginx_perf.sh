#!/bin/bash
# [#18] f-stack nginx L7 perf: none vs GOWN (flowcache). master_process ON (worker model,
# required for correct f-stack HTTP serving). GOWN attaches to the WORKER pid. Client = ab
# on host2 (wrk is incompatible with f-stack nginx -> read errors; ab works). 3 reps.
set -u
R=/home/sungwoo/GOWN
AGENT=/home/sungwoo/gown_agent_candidate_20260924/bpftime/build/runtime/agent/libbpftime-agent.so
SERVER=/home/sungwoo/.bpftime/libbpftime-syscall-server.so
COMBO=/home/sungwoo/gown_final/comm_filter_final.bpf.o
NGINX=/home/sungwoo/nginx_fstack/sbin/nginx
CONF=/home/sungwoo/nginx_fstack/conf/nginx.conf
ELOG=/home/sungwoo/nginx_fstack/logs/error.log
FFLIB=/home/sungwoo/fstack-dpdk-install/lib/x86_64-linux-gnu:/usr/local/lib/x86_64-linux-gnu
H2="ssh -o ConnectTimeout=10 -i /home/sungwoo/.ssh/gown_h2_key -o IdentitiesOnly=yes -o BatchMode=yes -p 9022 sungwoo@143.248.57.12"
AB='LD_LIBRARY_PATH=/tmp/ab /tmp/ab/ab -n 30000 -c 50 http://192.168.1.1/'
OUT=/home/sungwoo/nginxperf_$(date +%s); mkdir -p "$OUT"; echo "$OUT">/home/sungwoo/.nginxperf_dir; rm -f "$OUT/.done"
RES=$OUT/results.tsv; printf 'mode\trep\treq_per_s\tmean_ms\tp50_ms\tp99_ms\tfailed\n' > "$RES"
LOG=$OUT/log; echo "start $(date)" > "$LOG"

# ensure master_process on
sed -i 's/master_process off;/master_process on;/' "$CONF" 2>/dev/null
grep -q 'master_process on;' "$CONF" || echo 'master_process on;' # (config already has it)

clean(){ pkill -9 -x nginx 2>/dev/null; P=$(pgrep -f "$(printf 'comm%sloader' _)"|head -1); [ -n "$P" ] && sudo -n kill -9 "$P" 2>/dev/null
  for cg in /sys/fs/cgroup/gown_ngxw_*; do sudo -n rmdir "$cg" 2>/dev/null; done; sudo -n rm -f /dev/shm/gown_ngx* 2>/dev/null; sleep 3; }

boot_none(){ : > "$ELOG"; setsid env LD_LIBRARY_PATH="$FFLIB" "$NGINX" -c "$CONF" > "$OUT/nginx_none.log" 2>&1 </dev/null & disown
  echo $(pgrep -f 'nginx: master'|head -1); }

boot_gown(){ : > "$ELOG"; export BPFTIME_GLOBAL_SHM_NAME=gown_ngx_$(date +%s%N)
  setsid env LD_PRELOAD="$AGENT" LD_LIBRARY_PATH="$FFLIB" "$NGINX" -c "$CONF" > "$OUT/nginx_gown.log" 2>&1 </dev/null & disown
  local j W; for j in $(seq 1 30); do grep -q 'register dpdk interface' "$ELOG" 2>/dev/null && break; sleep 1; done
  for j in $(seq 1 15); do W=$(pgrep -f 'nginx: worker'|head -1); [ -n "$W" ] && break; sleep 1; done
  echo "gown worker=$W" >> "$LOG"
  local CG=/sys/fs/cgroup/gown_ngxw_$W; sudo -n mkdir "$CG" 2>/dev/null; sudo -n chmod 755 "$CG"; printf '%s\n' "$W"|sudo -n tee "$CG/cgroup.procs" >/dev/null
  python3 "$R/cgroup/gown_pidcg_verify.py" init "$W" "$CG" "$OUT/id.json" >>"$OUT/id.log" 2>&1; local CGID=$(stat -c %i "$CG")
  printf '{"rules":[{"layer":"L2","cgroup_id":%s,"dst_ip":"192.168.1.1","proto":6,"action":"ALLOW"},{"layer":"L2","cgroup_id":%s,"dst_ip":"192.168.1.2","proto":6,"action":"ALLOW"}]}\n' "$CGID" "$CGID" > "$OUT/policy.json"
  env BPFTIME_LOG_OUTPUT=console SPDLOG_LEVEL=Info LD_PRELOAD="$SERVER" "$R/loader/comm_loader_cgroup" --bpf "$COMBO" --lib "$NGINX" --pmd-lib "$NGINX" --offsets "$R/tools/offsets.json" --policy "$OUT/policy.json" --no-pin --enforcement --attach-pid "$W" -v > "$OUT/loader.log" 2>&1 &
  for j in $(seq 1 40); do grep -q 'attach summary: RX=OK TX=OK' "$OUT/loader.log" 2>/dev/null && break; sleep 1; done
  grep -q 'attach summary: RX=OK TX=OK' "$OUT/loader.log" 2>/dev/null || echo "GOWN_ATTACH_FAIL" >> "$LOG"
  echo $(pgrep -f 'nginx: master'|head -1); }

wait_ready(){ local j; for j in $(seq 1 30); do grep -q 'register dpdk interface' "$ELOG" 2>/dev/null && { sleep 2; $H2 'curl -s -m3 -o /dev/null -w "%{http_code}" http://192.168.1.1/' 2>/dev/null | grep -q 200 && return 0; }; sleep 1; done; return 1; }

bench(){ local mode=$1 rep=$2 O=$OUT/ab_${mode}_${rep}.txt
  $H2 "$AB" > "$O" 2>&1
  local rps=$(grep -oE 'Requests per second:[[:space:]]+[0-9.]+' "$O"|grep -oE '[0-9.]+')
  local mean=$(grep -A1 'Time per request' "$O"|grep -oE '[0-9.]+ \[ms\] \(mean\)'|head -1|grep -oE '[0-9.]+'|head -1)
  local p50=$(awk '/Percentage of the requests/{f=1} f&&/^[[:space:]]*50%/{print $2;exit}' "$O")
  local p99=$(awk '/Percentage of the requests/{f=1} f&&/^[[:space:]]*99%/{print $2;exit}' "$O")
  local failed=$(grep -oE 'Failed requests:[[:space:]]+[0-9]+' "$O"|grep -oE '[0-9]+')
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$mode" "$rep" "${rps:-NA}" "${mean:-NA}" "${p50:-NA}" "${p99:-NA}" "${failed:-NA}" >> "$RES"
  echo "[$mode r$rep] rps=${rps:-NA} mean=${mean:-NA}ms p50=${p50:-NA} p99=${p99:-NA} failed=${failed:-NA}" >> "$LOG"; }

for mode in none gown; do
  clean
  if [ "$mode" = none ]; then srv=$(boot_none); else srv=$(boot_gown); fi
  if wait_ready; then for rep in 1 2 3; do bench "$mode" "$rep"; sleep 1; done
  else echo "[$mode] NGINX_NOT_READY" >> "$LOG"; tail -6 "$ELOG" >> "$LOG" 2>/dev/null; fi
  pkill -9 -x nginx 2>/dev/null; clean
done
echo "=== RESULTS ===" >> "$LOG"
awk -F'\t' 'NR>1&&$3!="NA"{r[$1]+=$3;n[$1]++; p[$1]+=$6;pn[$1]++} END{print "mode mean_rps mean_p99ms"; for(k in n)printf "%-6s %.0f %s\n",k,r[k]/n[k],(pn[k]?sprintf("%.1f",p[k]/pn[k]):"NA")}' "$RES" >> "$LOG"
cat "$RES"; echo "---"; tail -6 "$LOG"; touch "$OUT/.done"
