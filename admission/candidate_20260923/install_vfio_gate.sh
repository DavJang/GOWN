#!/usr/bin/env bash
set -Eeuo pipefail
C=/home/sungwoo/GOWN/admission/candidate_20260923
P=/sys/fs/bpf/gown_admission_v2_20260923
OLD=/sys/fs/bpf/gown_admission_20260923/prog
[[ -s $C/vfio_admission.bpf.o ]]
[[ -f $C/host_tenants.json ]]
if [[ ! -e $P/prog ]]; then
  sudo -n mkdir -p "$P/maps"
  sudo -n bpftool prog load "$C/vfio_admission.bpf.o" "$P/prog" \
    type cgroup/dev pinmaps "$P/maps"
fi
python3 "$C/host_tenant_policy.py" sync
program_id=$(sudo -n bpftool -j prog show pinned "$P/prog" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
if ! sudo -n bpftool cgroup show /sys/fs/cgroup | grep -q "^$program_id "; then
  sudo -n bpftool cgroup attach /sys/fs/cgroup cgroup_device \
    pinned "$P/prog" multi
fi
if [[ -e $OLD ]]; then
  old_id=$(sudo -n bpftool -j prog show pinned "$OLD" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
  if sudo -n bpftool cgroup show /sys/fs/cgroup | grep -q "^$old_id "; then
    sudo -n bpftool cgroup detach /sys/fs/cgroup cgroup_device pinned "$OLD"
  fi
fi
sudo -n bpftool cgroup show /sys/fs/cgroup | grep "^$program_id "
