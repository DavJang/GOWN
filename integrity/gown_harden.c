/* gown_harden.so — GOWN integrity hardening shim (professor's RO-mapping design).
 *
 * LD_PRELOAD'd into the tenant ALONGSIDE libbpftime-agent.so. A background thread waits until
 * the harness signals steady state (trigger file appears) — i.e. after the agent's Frida hook
 * install and LLVM JIT are done — then removes write permission from the security-relevant,
 * runtime-immutable regions so any later tamper must go through a syscall the FINAL watchdog
 * catches the 2 effective vectors (mprotect(RW) / openat of /proc/self/mem):
 *
 *   H2/H3 (always): every "rwxp" region -> PROT_READ|PROT_EXEC  (Frida-patched PMD prologue
 *                   pages + anon JIT/trampoline pages). Closes prologue-restore / filter-rewrite.
 *   H1 (opt-in via GOWN_HARDEN_CGID): the bpftime shm pages holding comm_policy and RCFG
 *                   (runtime_config) -> PROT_READ. Both are read-only in the opt3 program
 *                   (comm_policy is looked-up-only; RCFG is const; hit_count/policy_hits live in
 *                   the separate RW queue_stats map), so RO breaks nothing. Closes policy /
 *                   RCFG(enabled=0 total-bypass) direct-store tamper.
 *
 * The flow_cache / queue_stats / lat_hist maps stay RW (written per packet) and are NOT RO'd.
 *
 * Env:
 *   GOWN_HARDEN_TRIGGER : file path; hardening runs once it exists (arm-after-warmup).
 *   GOWN_HARDEN_LOG     : append log (default stderr).
 *   GOWN_HARDEN_CGID    : tenant cgroup-v2 inode (decimal). If set, also RO the comm_policy +
 *                         RCFG pages located by content signature. Off => code-only (H2/H3).
 *
 * build: gcc -shared -fPIC -O2 gown_harden.c -o gown_harden.so -lpthread
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>

static FILE *hlog;
static void hlogf(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    if (!hlog) hlog = stderr;
    fprintf(hlog, "[harden] ");
    vfprintf(hlog, fmt, ap);
    fputc('\n', hlog); fflush(hlog);
    va_end(ap);
}

#define PAGE 4096UL
static unsigned long page_down(unsigned long a) { return a & ~(PAGE - 1); }

/* Pass 1: drop W from all writable-executable code regions (H2/H3). */
static int harden_code(void) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) { hlogf("open maps failed"); return -1; }
    char line[1024]; int n = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long a, b; char perms[8] = {0};
        if (sscanf(line, "%lx-%lx %7s", &a, &b, perms) != 3) continue;
        if (perms[1] != 'w' || perms[2] != 'x') continue;   /* only rwx code */
        if (mprotect((void *)a, (size_t)(b - a), PROT_READ | PROT_EXEC) == 0) n++;
        else hlogf("mprotect RX failed @ %lx-%lx", a, b);
    }
    fclose(f);
    return n;
}

/* Find the tenant's bpftime shm mapping [start,end). Returns 1 if found. */
static int find_shm(unsigned long *start, unsigned long *end) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return 0;
    char line[1024]; int got = 0;
    while (fgets(line, sizeof line, f)) {
        if (!strstr(line, "/dev/shm/")) continue;
        /* the big bpftime maps segment is rw-s and tens of MB */
        unsigned long a, b; char perms[8] = {0};
        if (sscanf(line, "%lx-%lx %7s", &a, &b, perms) != 3) continue;
        if (perms[0] == 'r' && perms[1] == 'w' && (b - a) >= (1UL << 20)) {
            *start = a; *end = b; got = 1; break;
        }
    }
    fclose(f);
    return got;
}

/* RO one page (rounded) if not already done; returns 1 on success. */
static int ro_page(unsigned long addr, unsigned long shm_s, unsigned long shm_e) {
    unsigned long p = page_down(addr);
    if (p < shm_s || p + PAGE > shm_e) return 0;
    if (mprotect((void *)p, PAGE, PROT_READ) == 0) return 1;
    hlogf("mprotect RO failed @ %lx", p);
    return 0;
}

/* --- L1: fix_size_hash_map (bpftime) stores the whole table in ONE contiguous
 *   data_buffer of num_buckets*(4+key+value) bytes. Each slot =
 *   [state u32: 0 EMPTY / 1 FILLED / 2 DELETED][key][value].
 *   comm_policy: key=24, value=8 -> slot=36; num_buckets=next_prime(16384).
 *   We RO the ENTIRE buffer (incl empty slots) so a tenant cannot forge a rule
 *   into an unused slot. The filter only READS comm_policy; the host loader writes
 *   it through its own separate mapping, so whole-buffer RO in the tenant is safe. */
static int gh_is_prime(unsigned long n){ if(n<2)return 0; if(n<4)return 1;
    if(n%2==0||n%3==0)return 0; for(unsigned long i=5;i*i<=n;i+=6){ if(n%i==0||n%(i+2)==0)return 0;} return 1; }
static unsigned long gh_next_prime(unsigned long n){ while(!gh_is_prime(n)) n++; return n; }
static int ro_range(unsigned long a, unsigned long b){ int n=0;
    for(unsigned long p=page_down(a); p<b; p+=PAGE){ if(mprotect((void*)p,PAGE,PROT_READ)==0) n++; } return n; }

/* Pass 2 (opt-in): RO the whole comm_policy contiguous buffer + the RCFG page. */
static void harden_policy(uint64_t cgid, int *out_pol, int *out_cfg) {
    unsigned long s, e;
    *out_pol = *out_cfg = 0;
    if (!find_shm(&s, &e)) { hlogf("shm not found; policy RO skipped"); return; }
    hlogf("shm %lx-%lx (%lu MB)", s, e, (e - s) >> 20);
    unsigned char *base = (unsigned char *)s;
    unsigned long len = e - s;
    const unsigned long SLOT = 4UL + 24UL + 8UL;        /* state+key+value */
    const unsigned long NB   = gh_next_prime(16384UL);  /* fix_hash_map buckets */
    const unsigned long TSZ  = NB * SLOT;               /* contiguous buffer size */
    int pol_done = 0; unsigned long last_cfg = 0;

    for (unsigned long i = 0; i + 32 <= len; i += 4) {
        /* ---- comm_policy: find a FILLED slot, then RO the whole contiguous buffer ---- */
        if (!pol_done) {
            uint64_t k = *(uint64_t *)(base + i);           /* key.cgroup_id @ slot+4 */
            if (k == cgid && i >= 4) {
                unsigned long A = s + i - 4;                /* slot start */
                uint8_t proto = *(base + i + 20), layer = *(base + i + 21);
                uint16_t pad  = *(uint16_t *)(base + i + 22);
                if (*(uint32_t *)A == 1u &&
                    (proto==1||proto==6||proto==17) && (layer==1||layer==2) && pad==0) {
                    unsigned long lo = A, hi = A;
                    while (lo >= s + SLOT) { uint32_t st = *(uint32_t *)(lo - SLOT);
                        if (st > 2u) break; lo -= SLOT; if (A - lo >= TSZ) break; }
                    while (hi + 2*SLOT <= e) { uint32_t st = *(uint32_t *)(hi + SLOT);
                        if (st > 2u) break; hi += SLOT; if (hi - lo >= TSZ) break; }
                    unsigned long bend = hi + SLOT, span = bend - lo;
                    unsigned long roend = lo + TSZ; if (bend > roend) roend = bend; if (roend > e) roend = e;
                    int n = ro_range(lo, roend);
                    *out_pol = n; pol_done = 1;
                    hlogf("comm_policy buffer: base=%lx span=%lu TSZ=%lu pages_RO=%d", lo, span, TSZ, n);
                    if (roend > s) i = roend - s;           /* skip past buffer */
                    continue;
                }
            }
        }
        /* ---- RCFG struct ---- */
        uint32_t a0 = *(uint32_t *)(base + i);
        if (a0 >= 1u && a0 <= 256u) {
            uint32_t kill = *(uint32_t *)(base + i + 4), en = *(uint32_t *)(base + i + 8);
            uint64_t rc_cg = (i + 32 <= len) ? *(uint64_t *)(base + i + 24) : 0;
            if (kill == 9u && en == 1u && rc_cg == cgid) {
                unsigned long pg = page_down(s + i);
                if (pg != last_cfg) { if (ro_page(s + i, s, e)) { (*out_cfg)++; last_cfg = pg; } }
            }
        }
    }
    if (!pol_done) hlogf("comm_policy buffer: no FILLED slot found (policy_pages_RO=0)");
}

static void *harden_thread(void *arg) {
    (void)arg;
    const char *trig = getenv("GOWN_HARDEN_TRIGGER");
    const char *logp = getenv("GOWN_HARDEN_LOG");
    const char *cgs = getenv("GOWN_HARDEN_CGID");
    if (logp) hlog = fopen(logp, "a");
    if (!hlog) hlog = stderr;
    if (!trig || !trig[0]) { hlogf("no GOWN_HARDEN_TRIGGER; disabled"); return NULL; }
    uint64_t cgid = (cgs && cgs[0]) ? strtoull(cgs, NULL, 10) : 0;
    hlogf("armed; waiting for %s (policy_cgid=%llu)", trig, (unsigned long long)cgid);

    struct stat st; int waited = 0;
    while (stat(trig, &st) != 0) {
        struct timespec ts = { 0, 100 * 1000 * 1000 }; nanosleep(&ts, NULL);
        if (++waited > 1200) { hlogf("trigger never appeared"); return NULL; }
    }
    struct timespec ts = { 1, 0 }; nanosleep(&ts, NULL);
    /* The trigger file may carry the policy cgroup id (computed after server launch,
     * so it cannot be passed via the launch env). It overrides GOWN_HARDEN_CGID. */
    { FILE *tf = fopen(trig, "r"); if (tf) { unsigned long long v = 0;
        if (fscanf(tf, "%llu", &v) == 1 && v) cgid = (uint64_t)v; fclose(tf); } }

    int code = harden_code();
    int pol = 0, cfg = 0;
    if (cgid) harden_policy(cgid, &pol, &cfg);
    hlogf("DONE: code_RX=%d policy_pages_RO=%d rcfg_pages_RO=%d", code, pol, cfg);
    return NULL;
}

__attribute__((constructor))
static void gown_harden_init(void) {
    pthread_t t;
    if (pthread_create(&t, NULL, harden_thread, NULL) == 0) pthread_detach(t);
}
