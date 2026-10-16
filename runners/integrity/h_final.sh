#!/bin/bash
# FINAL integration: full hardening (code+comm_policy+RCFG RO via gown_harden.so + 4-vector
# event watchdog) under ALLOW and DROP. Proves enforcement still correct with policy pages RO.
set -u
DRV=/home/sungwoo/gown_final/run_tenant_harden.sh
FINAL=/home/sungwoo/gown_final/comm_filter_final.bpf.o
CAPP=/home/sungwoo/dperf/build/dperf
OUT=/home/sungwoo/hfinal_$(date +%s); mkdir -p "$OUT"; echo "$OUT">/home/sungwoo/.hfinal_dir; rm -f "$OUT/.done"
R=$OUT/result.txt; : > "$R"
clean(){ pkill -9 -x dperf 2>/dev/null; pkill -9 -f comm_loader 2>/dev/null; sudo -n pkill -9 -x bpftrace 2>/dev/null
  for cg in /sys/fs/cgroup/gown_mt_*; do sudo -n rmdir "$cg" 2>/dev/null; done; sudo -n rm -f /dev/shm/gown_* 2>/dev/null
  for f in /dev/hugepages/dperf-*map_*; do [ -e "$f" ]||continue; pp=$(echo "$f"|sed -E "s#.*dperf-([0-9]+)map_.*#\1#"); [[ $pp =~ ^[0-9]+$ ]]&&! kill -0 "$pp" 2>/dev/null&&rm -f "$f" 2>/dev/null; done; sleep 2; }
Aenv="SERVER_CPU=2 CLIENT_CPU=3 POLICY_CPU=10 PROLOGUE_CPU=11 S_NIC=0000:5e:10.1 C_NIC=0000:5e:10.3 S_IP=192.168.50.1 S_PEER=192.168.50.2 S_MAC=02:09:c0:bb:bb:02 C_MAC=02:09:c0:bb:bb:01"
pps(){ grep "^pktRx" "$1/server.log" 2>/dev/null|awk "{print \$2}"|tr -d ,|tail -8|sort -n|awk "{a[NR]=\$1}END{if(NR)print a[int((NR+1)/2)]}"; }
run(){ local act=$1; clean; local O=$OUT/$act; mkdir -p "$O"
  env MODE=bpftime GOWN_COMBO_OBJ="$FINAL" CLIENT_APP=$CAPP GOWN_ACTION=$act PAYLOAD=64 CC=100 CPS=20 KEEPALIVE=1ms \
      CLIENT_DUR=35s SERVER_DUR=50s $Aenv OUT="$O" bash "$DRV" > "$O.drv.log" 2>&1 & local p=$!
  wait $p 2>/dev/null
  local ar=$(grep -oE "attach_ready=[A-Z]+" "$O/run.log"); local rb=$(sed -n "s/rwxp_before=//p" "$O/run.log")
  local ra=$(sed -n "s/rwxp_after=//p" "$O/run.log"); local sp=$(sed -n "s/shm_perms_after=//p" "$O/run.log")
  local hd=$(grep -oE "DONE: code_RX=[0-9]+ policy_pages_RO=[0-9]+ rcfg_pages_RO=[0-9]+" "$O/harden.log")
  local ev=$(grep -c "EVWD" "$O/evwd.log" 2>/dev/null); local px=$(pps "$O")
  local kv=$(grep -oE "ACT_KILL|SIGKILL" "$O/loader.log" 2>/dev/null|head -1)
  { echo "=== $act ==="; echo "  $ar rwxp:$rb->$ra shm:[$sp]"; echo "  harden: $hd"; echo "  evwd_events=$ev pktRx_median=${px:-0}"; } >> "$R"
}
run ALLOW
run DROP
clean; echo "=== DONE ===" >> "$R"; cat "$R"; touch "$OUT/.done"
