#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct admission_key {
    __u64 cgroup_id;
    __u32 tgid;
    __u32 uid;
};

struct device_key {
    __u32 major;
    __u32 minor;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, struct admission_key);
    __type(value, __u8);
} admitted SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32);
    __type(key, struct device_key);
    __type(value, __u8);
} protected_devices SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8);
    __type(key, __u32);
    __type(value, __u8);
} host_uids SEC(".maps");

/* Device and host-operator lists are loaded from the host policy. */
SEC("cgroup/dev")
int vfio_admission(struct bpf_cgroup_dev_ctx *ctx)
{
    struct device_key device = { .major = ctx->major, .minor = ctx->minor };
    if (!bpf_map_lookup_elem(&protected_devices, &device))
        return 1;

    __u32 uid = (__u32)bpf_get_current_uid_gid();
    if (uid == 0 || bpf_map_lookup_elem(&host_uids, &uid)) return 1;

    struct admission_key key = {
        .cgroup_id = bpf_get_current_cgroup_id(),
        .tgid = (__u32)(bpf_get_current_pid_tgid() >> 32),
        .uid = uid,
    };
    return bpf_map_lookup_elem(&admitted, &key) != 0;
}

char LICENSE[] SEC("license") = "GPL";
