/*
 * resource_monitor.bpf.c
 * --------------------------------------------------------------
 * Phase 1 - DPDK 자원 접근 제어 (자원 모니터링 + 정책 시행)
 *
 * 후킹 대상 (DPDK 24.11, libdpdk.so 또는 librte_*.so):
 *   rte_eal_init                  - 프로세스 등록
 *   rte_pktmbuf_pool_create       - mbuf 풀 생성
 *   rte_mempool_create            - generic mempool
 *   rte_eth_dev_configure         - 디바이스 구성
 *   rte_eth_rx_queue_setup        - rx 큐
 *   rte_eth_tx_queue_setup        - tx 큐
 *   rte_eth_dev_start             - 디바이스 기동
 *   rte_malloc / rte_zmalloc      - DPDK 메모리 할당
 *   rte_memzone_reserve           - 메모리존
 *
 * 빌드: clang -O2 -g -target bpf -D__BPF__ -c resource_monitor.bpf.c
 *
 * Userspace attach 시 ELF section 명을 사용한다.
 * Section 형식: uprobe/<symbol>  또는  uretprobe/<symbol>
 * libbpf >= 1.0 부터는 SEC("uprobe/..") 자동 매칭 지원.
 */

#include "common.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

/* --------------------------------------------------------------------- */
/*  Runtime config (.rodata) - 로더가 load 전에 채운다.                   */
/*  하드코딩 금지 - 모든 가변 값은 여기로.                                */
/* --------------------------------------------------------------------- */

const volatile struct runtime_config cfg = {
    .mbuf_off_buf_addr   = 0xffff,
    .mbuf_off_data_off   = 0xffff,
    .mbuf_off_pkt_len    = 0xffff,
    .mbuf_off_data_len   = 0xffff,
    .max_burst_inspect   = 32,
    .kill_signal         = 9,
    .features            = 0,
    .enabled             = 1,
    .generation          = 0,
};

/* --------------------------------------------------------------------- */
/*  Maps                                                                  */
/* --------------------------------------------------------------------- */

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key,   __u32);                     /* pid */
    __type(value, struct pid_resource_stats);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} pid_res_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key,   __u32);                     /* pid, 0 = default */
    __type(value, struct resource_policy);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} res_policy SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);             /* 1 MiB */
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} res_events SEC(".maps");

/* --------------------------------------------------------------------- */
/*  Helpers                                                               */
/* --------------------------------------------------------------------- */

static __always_inline __u32 cur_pid(void)
{
    return (__u32)(bpf_get_current_pid_tgid() >> 32);
}

static __always_inline __u32 cur_tgid(void)
{
    return (__u32)(bpf_get_current_pid_tgid() & 0xffffffff);
}

static __always_inline struct pid_resource_stats *
get_or_init_stats(__u32 pid)
{
    struct pid_resource_stats *st = bpf_map_lookup_elem(&pid_res_stats, &pid);
    if (st)
        return st;

    struct pid_resource_stats fresh = {};
    fresh.pid = pid;
    fresh.tgid = cur_tgid();
    fresh.first_seen_ns = bpf_ktime_get_ns();
    bpf_map_update_elem(&pid_res_stats, &pid, &fresh, BPF_NOEXIST);
    return bpf_map_lookup_elem(&pid_res_stats, &pid);
}

static __always_inline struct resource_policy *
lookup_policy(__u32 pid)
{
    struct resource_policy *p = bpf_map_lookup_elem(&res_policy, &pid);
    if (p)
        return p;
    __u32 def = 0;
    return bpf_map_lookup_elem(&res_policy, &def);
}

static __always_inline void
emit_event(__u32 api_id,
           __u32 violation,
           __u32 action,
           const void *arg_blob,
           __u32 arg_len)
{
    struct resource_event *e =
        bpf_ringbuf_reserve(&res_events, sizeof(*e), 0);
    if (!e)
        return;

    __builtin_memset(e, 0, sizeof(*e));
    e->ts_ns        = bpf_ktime_get_ns();
    e->pid          = cur_pid();
    e->tgid         = cur_tgid();
    e->api_id       = api_id;
    e->action_taken = action;
    e->violation    = violation;

    if (arg_blob && arg_len <= sizeof(e->arg))
        bpf_probe_read_kernel(&e->arg, arg_len, arg_blob);

    bpf_ringbuf_submit(e, 0);
}

/*
 * 위반 시 정책에 따라 액션을 시행한다.
 * - ACT_KILL: bpf_send_signal(SIGKILL) 직접 송신
 * - ACT_ALLOW: 위반 이벤트를 기록하지만 프로세스는 진행
 */
static __always_inline __u32
apply_action_on_violation(struct resource_policy *p)
{
    if (!p)
        return ACT_ALLOW;

    if (p->action_on_violation == ACT_KILL) {
        bpf_send_signal(cfg.kill_signal);
        return ACT_KILL;
    }
    return p->action_on_violation;
}

/* --------------------------------------------------------------------- */
/*  1) rte_eal_init                                                       */
/*                                                                        */
/*  --socket-mem=A,B,...  形式으로 각 NUMA 소켓 MB 합산.                  */
/*  BPF verifier 제약 때문에 최대 64인자, 인자당 64바이트만 읽는다.        */
/* --------------------------------------------------------------------- */

#define SOCKM_PREFIX_LEN  12   /* strlen("--socket-mem") */
#define MAX_ARGV_SCAN     64
#define MAX_ARG_BUF       64

static __always_inline __u64
parse_uint_str(const char *s, int len)
{
    __u64 val = 0;
    for (int i = 0; i < len && i < MAX_ARG_BUF; i++) {
        char c = s[i];
        if (c < '0' || c > '9')
            break;
        val = val * 10 + (c - '0');
    }
    return val;
}

/* "A,B,C,..." 형태의 소켓 메모리 스트링에서 MB 합산 */
static __always_inline __u64
sum_socket_mem(const char *s, int len)
{
    __u64 total = 0, cur = 0;
    int in_num = 0;
    for (int i = 0; i < len && i < MAX_ARG_BUF; i++) {
        char c = s[i];
        if (c >= '0' && c <= '9') {
            cur = cur * 10 + (c - '0');
            in_num = 1;
        } else if (c == ',') {
            if (in_num) total += cur;
            cur = 0; in_num = 0;
        } else {
            break;
        }
    }
    if (in_num) total += cur;
    return total;
}

SEC("uprobe/rte_eal_init")
int BPF_UPROBE(uprobe_eal_init, int argc, char **argv)
{
    if (!cfg.enabled) return 0;
    __u32 pid = cur_pid();
    struct pid_resource_stats *st = get_or_init_stats(pid);

    /* --socket-mem 파싱: argv를 순회하며 값 추출 */
    __u64 socket_mem_mb = 0;
    char arg[MAX_ARG_BUF];

    for (int i = 0; i < MAX_ARGV_SCAN; i++) {
        if (i >= argc)
            break;

        char *argp = NULL;
        if (bpf_probe_read_user(&argp, sizeof(argp), argv + i) || !argp)
            break;

        __builtin_memset(arg, 0, sizeof(arg));
        if (bpf_probe_read_user_str(arg, sizeof(arg), argp) <= 0)
            continue;

        /* "--socket-mem=VALUE" 형태 */
        if (arg[0]  == '-' && arg[1]  == '-' &&
            arg[2]  == 's' && arg[3]  == 'o' &&
            arg[4]  == 'c' && arg[5]  == 'k' &&
            arg[6]  == 'e' && arg[7]  == 't' &&
            arg[8]  == '-' && arg[9]  == 'm' &&
            arg[10] == 'e' && arg[11] == 'm') {

            if (arg[12] == '=') {
                socket_mem_mb = sum_socket_mem(&arg[13],
                                               MAX_ARG_BUF - 13);
                break;
            }
            /* "--socket-mem VALUE" 형태 (다음 인자) */
            if (arg[12] == '\0' && i + 1 < argc && i + 1 < MAX_ARGV_SCAN) {
                char *nextp = NULL;
                char next[MAX_ARG_BUF];
                if (bpf_probe_read_user(&nextp, sizeof(nextp), argv + i + 1) == 0
                    && nextp
                    && bpf_probe_read_user_str(next, sizeof(next), nextp) > 0) {
                    socket_mem_mb = sum_socket_mem(next, MAX_ARG_BUF);
                }
                break;
            }
        }
    }

    /* stats 업데이트 */
    if (st)
        st->socket_mem_mb = socket_mem_mb;

    /* 정책 적용 */
    struct resource_policy *pol = lookup_policy(pid);
    __u32 violation = 0;
    if (pol && pol->max_socket_mem_mb > 0 &&
        socket_mem_mb > pol->max_socket_mem_mb)
        violation = 1;

    if (violation) {
        if (st) st->violation_count++;
        __u32 act = apply_action_on_violation(pol);
        emit_event(API_RTE_EAL_INIT, 1, act, NULL, 0);
    } else {
        emit_event(API_RTE_EAL_INIT, 0, ACT_ALLOW, NULL, 0);
    }
    return 0;
}

/* --------------------------------------------------------------------- */
/*  2) rte_pktmbuf_pool_create                                            */
/*                                                                        */
/*  Signature:                                                            */
/*    struct rte_mempool *                                                */
/*    rte_pktmbuf_pool_create(const char *name, unsigned int n,           */
/*                            unsigned int cache_size,                    */
/*                            uint16_t priv_size,                         */
/*                            uint16_t data_room_size,                    */
/*                            int socket_id);                             */
/* --------------------------------------------------------------------- */

struct mbuf_pool_ctx {
    __u32 n;
    __u32 cache_size;
    __u32 priv_size;
    __u32 data_room_size;
    __s32 socket_id;
    __u32 _rsvd;
    char  name[32];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key,   __u32);                /* tid */
    __type(value, struct mbuf_pool_ctx);
} mbuf_pool_pending SEC(".maps");

SEC("uprobe/rte_pktmbuf_pool_create")
int BPF_UPROBE(uprobe_pktmbuf_pool_create,
               const char *name,
               unsigned int n,
               unsigned int cache_size,
               unsigned short priv_size,
               unsigned short data_room_size,
               int socket_id)
{
    if (!cfg.enabled) return 0;
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    struct mbuf_pool_ctx mctx = {};
    mctx.n              = n;
    mctx.cache_size     = cache_size;
    mctx.priv_size      = priv_size;
    mctx.data_room_size = data_room_size;
    mctx.socket_id      = socket_id;
    if (name)
        bpf_probe_read_user_str(mctx.name, sizeof(mctx.name), name);

    bpf_map_update_elem(&mbuf_pool_pending, &tid, &mctx, BPF_ANY);

    __u32 pid = cur_pid();
    struct pid_resource_stats *st = get_or_init_stats(pid);
    if (!st)
        return 0;

    /* 정책 검사 */
    struct resource_policy *p = lookup_policy(pid);
    __u32 projected_count = st->mbuf_total_count + n;
    __u64 projected_bytes = st->mbuf_total_bytes +
                            (__u64)n * (__u64)data_room_size;
    __u32 violation = 0;

    if (p) {
        if (p->max_mbuf_count &&
            projected_count > p->max_mbuf_count)
            violation = 1;
        if (p->max_mbuf_total_bytes &&
            projected_bytes > p->max_mbuf_total_bytes)
            violation = 1;
    }

    if (violation) {
        st->violation_count++;
        st->last_event_ns = bpf_ktime_get_ns();
        __u32 act = apply_action_on_violation(p);
        emit_event(API_RTE_PKTMBUF_POOL_CREATE, 1, act, &mctx, sizeof(ctx));
        return 0;
    }

    /* 통과: 통계 누적 */
    st->mbuf_pool_count++;
    st->mbuf_total_count += n;
    st->mbuf_total_bytes += (__u64)n * (__u64)data_room_size;
    st->last_event_ns = bpf_ktime_get_ns();

    emit_event(API_RTE_PKTMBUF_POOL_CREATE, 0, ACT_ALLOW, &mctx, sizeof(ctx));
    return 0;
}

SEC("uretprobe/rte_pktmbuf_pool_create")
int BPF_URETPROBE(uretprobe_pktmbuf_pool_create, void *ret)
{
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    bpf_map_delete_elem(&mbuf_pool_pending, &tid);

    /* 위반 처리는 uprobe 단계(SIGKILL/ringbuf)에서 완료됨. no-op */
    return 0;
}

/* --------------------------------------------------------------------- */
/*  3) rte_mempool_create                                                 */
/* --------------------------------------------------------------------- */

SEC("uprobe/rte_mempool_create")
int BPF_UPROBE(uprobe_mempool_create,
               const char *name,
               unsigned int n,
               unsigned int elt_size,
               unsigned int cache_size)
{
    if (!cfg.enabled) return 0;
    __u32 pid = cur_pid();
    struct pid_resource_stats *st = get_or_init_stats(pid);
    if (st) {
        st->mempool_count++;
        st->last_event_ns = bpf_ktime_get_ns();
    }
    struct mbuf_pool_ctx mctx = {};
    mctx.n              = n;
    mctx.cache_size     = cache_size;
    mctx.data_room_size = elt_size;
    if (name)
        bpf_probe_read_user_str(mctx.name, sizeof(mctx.name), name);
    emit_event(API_RTE_MEMPOOL_CREATE, 0, ACT_ALLOW, &mctx, sizeof(ctx));
    return 0;
}

/* --------------------------------------------------------------------- */
/*  4) rte_eth_dev_configure                                              */
/*                                                                        */
/*  int rte_eth_dev_configure(uint16_t port_id,                           */
/*                            uint16_t nb_rx_queue,                       */
/*                            uint16_t nb_tx_queue,                       */
/*                            const struct rte_eth_conf *dev_conf);       */
/* --------------------------------------------------------------------- */

SEC("uprobe/rte_eth_dev_configure")
int BPF_UPROBE(uprobe_eth_dev_configure,
               unsigned short port_id,
               unsigned short nb_rx_queue,
               unsigned short nb_tx_queue)
{
    if (!cfg.enabled) return 0;
    __u32 pid = cur_pid();
    struct pid_resource_stats *st = get_or_init_stats(pid);
    struct resource_policy *p = lookup_policy(pid);

    struct {
        __u16 port_id;
        __u16 nb_rx_queue;
        __u16 nb_tx_queue;
        __u16 _rsvd;
    } a = { port_id, nb_rx_queue, nb_tx_queue, 0 };

    __u32 violation = 0;
    if (st && p) {
        if (p->max_rx_queues && nb_rx_queue > p->max_rx_queues)
            violation = 1;
        if (p->max_tx_queues && nb_tx_queue > p->max_tx_queues)
            violation = 1;
        if (p->max_ports &&
            st->ports_configured + 1 > p->max_ports)
            violation = 1;
    }

    if (violation) {
        if (st) {
            st->violation_count++;
            st->last_event_ns = bpf_ktime_get_ns();
        }
        __u32 act = apply_action_on_violation(p);
        emit_event(API_RTE_ETH_DEV_CONFIGURE, 1, act, &a, sizeof(a));
        return 0;
    }

    if (st) {
        st->rx_queues_total += nb_rx_queue;
        st->tx_queues_total += nb_tx_queue;
        st->ports_configured++;
        st->last_event_ns = bpf_ktime_get_ns();
    }
    emit_event(API_RTE_ETH_DEV_CONFIGURE, 0, ACT_ALLOW, &a, sizeof(a));
    return 0;
}

/* --------------------------------------------------------------------- */
/*  5) rte_eth_rx_queue_setup                                             */
/*                                                                        */
/*  int rte_eth_rx_queue_setup(uint16_t port_id,                          */
/*                             uint16_t rx_queue_id,                      */
/*                             uint16_t nb_rx_desc,                       */
/*                             unsigned int socket_id, ...);              */
/* --------------------------------------------------------------------- */

SEC("uprobe/rte_eth_rx_queue_setup")
int BPF_UPROBE(uprobe_eth_rx_queue_setup,
               unsigned short port_id,
               unsigned short rx_queue_id,
               unsigned short nb_rx_desc,
               unsigned int socket_id)
{
    if (!cfg.enabled) return 0;
    struct {
        __u16 port_id;
        __u16 queue_id;
        __u32 nb_desc;
        __s32 socket_id;
    } a = { port_id, rx_queue_id, nb_rx_desc, (int)socket_id };
    emit_event(API_RTE_ETH_RX_QUEUE_SETUP, 0, ACT_ALLOW, &a, sizeof(a));
    return 0;
}

SEC("uprobe/rte_eth_tx_queue_setup")
int BPF_UPROBE(uprobe_eth_tx_queue_setup,
               unsigned short port_id,
               unsigned short tx_queue_id,
               unsigned short nb_tx_desc,
               unsigned int socket_id)
{
    if (!cfg.enabled) return 0;
    struct {
        __u16 port_id;
        __u16 queue_id;
        __u32 nb_desc;
        __s32 socket_id;
    } a = { port_id, tx_queue_id, nb_tx_desc, (int)socket_id };
    emit_event(API_RTE_ETH_TX_QUEUE_SETUP, 0, ACT_ALLOW, &a, sizeof(a));
    return 0;
}

/* --------------------------------------------------------------------- */
/*  6) rte_eth_dev_start                                                  */
/* --------------------------------------------------------------------- */

SEC("uprobe/rte_eth_dev_start")
int BPF_UPROBE(uprobe_eth_dev_start, unsigned short port_id)
{
    if (!cfg.enabled) return 0;
    emit_event(API_RTE_ETH_DEV_START, 0, ACT_ALLOW, &port_id, sizeof(port_id));
    return 0;
}

/* --------------------------------------------------------------------- */
/*  7) rte_malloc / rte_zmalloc / rte_memzone_reserve                     */
/*                                                                        */
/*  void *rte_malloc(const char *type, size_t size, unsigned int align);  */
/* --------------------------------------------------------------------- */

static __always_inline int
handle_rte_alloc(__u32 api_id, __u64 size, __u32 align)
{
    if (!cfg.enabled) return 0;
    __u32 pid = cur_pid();
    struct pid_resource_stats *st = get_or_init_stats(pid);
    struct resource_policy *p = lookup_policy(pid);

    struct {
        __u64 size;
        __u32 align;
        __s32 socket_id;
    } a = { size, align, -1 };

    __u32 violation = 0;
    if (st && p && p->max_rte_malloc_bytes &&
        st->rte_malloc_bytes + size > p->max_rte_malloc_bytes)
        violation = 1;

    if (violation) {
        if (st) {
            st->violation_count++;
            st->last_event_ns = bpf_ktime_get_ns();
        }
        __u32 act = apply_action_on_violation(p);
        emit_event(api_id, 1, act, &a, sizeof(a));
        return 0;
    }
    if (st) {
        st->rte_malloc_bytes += size;
        st->last_event_ns = bpf_ktime_get_ns();
    }
    emit_event(api_id, 0, ACT_ALLOW, &a, sizeof(a));
    return 0;
}

SEC("uprobe/rte_malloc")
int BPF_UPROBE(uprobe_rte_malloc,
               const char *type, unsigned long size, unsigned int align)
{
    return handle_rte_alloc(API_RTE_MALLOC, size, align);
}

SEC("uprobe/rte_zmalloc")
int BPF_UPROBE(uprobe_rte_zmalloc,
               const char *type, unsigned long size, unsigned int align)
{
    return handle_rte_alloc(API_RTE_ZMALLOC, size, align);
}

SEC("uprobe/rte_memzone_reserve")
int BPF_UPROBE(uprobe_memzone_reserve,
               const char *name, unsigned long len,
               int socket_id, unsigned int flags)
{
    return handle_rte_alloc(API_RTE_MEMZONE_RESERVE, len, 0);
}

/* --------------------------------------------------------------------- */
/*  8) rte_eal_remote_launch — lcore 과점유 감지                          */
/*                                                                        */
/*  int rte_eal_remote_launch(lcore_function_t *f,                        */
/*                            void *arg, unsigned lcore_id);              */
/*                                                                        */
/*  호출마다 lcore_count 증가; max_lcore_count 초과 시 정책 시행.          */
/* --------------------------------------------------------------------- */

SEC("uprobe/rte_eal_remote_launch")
int BPF_UPROBE(uprobe_eal_remote_launch,
               void *f, void *arg, unsigned int lcore_id)
{
    if (!cfg.enabled) return 0;

    __u32 pid = cur_pid();
    struct pid_resource_stats *st = get_or_init_stats(pid);
    if (!st) return 0;

    st->lcore_count++;
    st->last_event_ns = bpf_ktime_get_ns();

    struct resource_policy *p = lookup_policy(pid);
    __u32 violation = 0;
    if (p && p->max_lcore_count && st->lcore_count > p->max_lcore_count)
        violation = 1;

    struct {
        __u32 lcore_id;
        __u32 total_lcores;
    } a = { lcore_id, st->lcore_count };

    if (violation) {
        st->violation_count++;
        __u32 act = apply_action_on_violation(p);
        emit_event(API_RTE_EAL_REMOTE_LAUNCH, 1, act, &a, sizeof(a));
        return 0;
    }
    emit_event(API_RTE_EAL_REMOTE_LAUNCH, 0, ACT_ALLOW, &a, sizeof(a));
    return 0;
}

/* --------------------------------------------------------------------- */
/*  Process exit cleanup                                                  */
/*  - kprobe로 do_exit 또는 sched_process_exit tracepoint 후킹             */
/* --------------------------------------------------------------------- */

SEC("tracepoint/sched/sched_process_exit")
int handle_process_exit(void *ctx)
{
    (void)ctx;
    __u32 pid = cur_pid();
    bpf_map_delete_elem(&pid_res_stats, &pid);
    return 0;
}
