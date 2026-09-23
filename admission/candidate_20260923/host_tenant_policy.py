#!/usr/bin/env python3
"""Trusted-host policy and admission controller for the research VF."""
import json
import os
import pathlib
import pwd
import stat
import struct
import subprocess
import sys
import tempfile
import time

BASE = pathlib.Path("/home/sungwoo/GOWN/admission/candidate_20260923")
CONFIG = BASE / "host_tenants.json"
PIN = "/sys/fs/bpf/gown_admission_v2_20260923/maps"


def bpftool(*args, capture=False):
    command = ["sudo", "-n", "bpftool", *map(str, args)]
    return subprocess.run(command, check=True, text=True,
                          capture_output=capture).stdout if capture else subprocess.run(command, check=True)


def map_entries(name):
    raw = bpftool("-j", "map", "dump", "pinned", f"{PIN}/{name}", capture=True)
    return json.loads(raw)


def key_hex(raw):
    return [f"{b:02x}" for b in raw]


def map_update(name, key, value=b"\x01"):
    bpftool("map", "update", "pinned", f"{PIN}/{name}",
            "key", "hex", *key_hex(key), "value", "hex", *key_hex(value))


def map_delete(name, key):
    bpftool("map", "delete", "pinned", f"{PIN}/{name}",
            "key", "hex", *key_hex(key))


def config():
    data = json.loads(CONFIG.read_text())
    if data.get("schema") != 1:
        raise ValueError("unsupported host policy schema")
    return data


def write_config(data):
    with tempfile.NamedTemporaryFile("w", dir=CONFIG.parent,
                                     prefix=".host_tenants.", delete=False) as out:
        os.chmod(out.name, 0o600)
        json.dump(data, out, indent=2)
        out.write("\n")
        tmp = out.name
    os.replace(tmp, CONFIG)


def role_identity(role):
    data = config()
    item = data["tenants"].get(role)
    if item is None:
        raise ValueError(f"unknown role: {role}")
    if not item["enabled"] or item["user"] is None or item["uid"] is None:
        raise ValueError(f"role {role} is disabled or unassigned")
    actual = pwd.getpwnam(item["user"])
    if actual.pw_uid != item["uid"]:
        raise ValueError(f"role {role} UID no longer matches passwd")
    return item["user"], item["uid"]


def pid_identity(pid):
    status = pathlib.Path(f"/proc/{pid}/status").read_text().splitlines()
    uid_line = next(x for x in status if x.startswith("Uid:"))
    uid = int(uid_line.split()[1])
    cgroup = pathlib.Path(f"/proc/{pid}/cgroup").read_text().splitlines()
    unified = next(x.split("::", 1)[1] for x in cgroup if x.startswith("0::"))
    cgid = os.stat("/sys/fs/cgroup" + unified).st_ino
    return uid, cgid


def admission_key(pid):
    uid, cgid = pid_identity(pid)
    return struct.pack("<QII", cgid, pid, uid)


def admitted_entries():
    items = []
    for entry in map_entries("admitted"):
        raw = bytes(int(x, 16) for x in entry["key"])
        cgid, pid, uid = struct.unpack("<QII", raw)
        items.append((raw, cgid, pid, uid))
    return items


def sync_maps():
    data = config()
    desired_devices = set()
    for group in data["vfio_groups"]:
        info = os.stat(f"/dev/vfio/{group}")
        if not stat.S_ISCHR(info.st_mode):
            raise ValueError(f"VFIO group {group} is not a device")
        raw = struct.pack("<II", os.major(info.st_rdev), os.minor(info.st_rdev))
        desired_devices.add(raw)
        map_update("protected_devices", raw)
    for entry in map_entries("protected_devices"):
        raw = bytes(int(x, 16) for x in entry["key"])
        if raw not in desired_devices:
            map_delete("protected_devices", raw)
    desired_hosts = {struct.pack("<I", uid) for uid in data["host_operator_uids"]}
    for uid in data["host_operator_uids"]:
        map_update("host_uids", struct.pack("<I", uid))
    for entry in map_entries("host_uids"):
        raw = bytes(int(x, 16) for x in entry["key"])
        if raw not in desired_hosts:
            map_delete("host_uids", raw)
    print(f"protected_vfio_groups={data['vfio_groups']} host_operator_uids={data['host_operator_uids']}")


def toggle_malicious(state, user=None):
    data = config()
    item = data["tenants"]["malicious"]
    if state == "on":
        if user is not None:
            account = pwd.getpwnam(user)
            if account.pw_uid in data["host_operator_uids"] or account.pw_uid == 0:
                raise ValueError("host operator/root cannot be the malicious tenant")
            if account.pw_uid == data["tenants"]["trusted"]["uid"]:
                raise ValueError("malicious and trusted roles must differ")
            item["user"], item["uid"] = user, account.pw_uid
        if item["user"] is None:
            raise ValueError("assign an existing account: malicious on USER")
        if pwd.getpwnam(item["user"]).pw_uid != item["uid"]:
            raise ValueError("malicious account UID changed")
        item["enabled"] = True
        write_config(data)
        print(f"malicious=ON user={item['user']} uid={item['uid']} (not admitted until readiness)")
        return
    if state != "off":
        raise ValueError("expected on or off")
    item["enabled"] = False
    write_config(data)
    if item["uid"] is not None:
        for raw, cgid, pid, uid in admitted_entries():
            if uid != item["uid"]:
                continue
            try:
                if pid_identity(pid) == (uid, cgid):
                    cgroup_line = next(x.split("::", 1)[1] for x in
                                       pathlib.Path(f"/proc/{pid}/cgroup").read_text().splitlines()
                                       if x.startswith("0::"))
                    procs = pathlib.Path("/sys/fs/cgroup" + cgroup_line) / "cgroup.procs"
                    targets = []
                    for candidate in (int(x) for x in procs.read_text().splitlines()):
                        try:
                            if pid_identity(candidate) == (uid, cgid):
                                targets.append(candidate)
                        except FileNotFoundError:
                            pass
                    for target in targets:
                        subprocess.run(["sudo", "-n", "kill", "-TERM", str(target)], check=False)
                    time.sleep(0.2)
                    for target in targets:
                        if pathlib.Path(f"/proc/{target}").exists():
                            subprocess.run(["sudo", "-n", "kill", "-KILL", str(target)], check=False)
            except FileNotFoundError:
                pass
            map_delete("admitted", raw)
        for group in data["vfio_groups"]:
            subprocess.run(["sudo", "-n", "setfacl", "-x",
                            f"u:{item['user']}", f"/dev/vfio/{group}"], check=False)
    print(f"malicious=OFF user={item['user']} uid={item['uid']}")


def main():
    args = sys.argv[1:]
    if args == ["status"]:
        print(json.dumps(config(), indent=2))
        print("admitted", [(cgid, pid, uid) for _, cgid, pid, uid in admitted_entries()])
    elif len(args) == 2 and args[0] == "resolve":
        user, uid = role_identity(args[1]); print(user, uid)
    elif args == ["sync"]:
        sync_maps()
    elif len(args) == 3 and args[0] == "admit":
        user, uid = role_identity(args[1]); pid = int(args[2])
        actual_uid, _ = pid_identity(pid)
        if actual_uid != uid:
            raise ValueError(f"PID {pid} does not belong to {user}")
        map_update("admitted", admission_key(pid))
        print(f"admit role={args[1]} user={user} uid={uid} pid={pid}")
    elif len(args) == 2 and args[0] == "revoke":
        pid = int(args[1])
        for raw, _, stored_pid, _ in admitted_entries():
            if stored_pid == pid:
                map_delete("admitted", raw)
        print(f"revoke pid={pid}")
    elif len(args) in (2, 3) and args[0] == "malicious":
        toggle_malicious(args[1], args[2] if len(args) == 3 else None)
    else:
        raise SystemExit("usage: status | sync | resolve ROLE | admit ROLE PID | revoke PID | malicious on [USER] | malicious off")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, FileNotFoundError) as exc:
        raise SystemExit(f"host policy error: {exc}") from None
