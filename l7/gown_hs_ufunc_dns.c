/* gown_hs_ufunc_dns.so -- Hyperscan L7 payload-scan provider for GOWN, with DNS parsing.
 *
 * Same name/symbol as gown_hs_scan so NO agent rebuild and NO BPF-filter change is needed
 * (the existing filter already forwards TCP/UDP payload ptr+len; UDP:53 payload == DNS msg).
 *
 * gown_hs_scan(payload,len):
 *   (1) ALWAYS scan the raw payload (HTTP Host, TLS SNI, any substring/regex).
 *   (2) If no raw hit, speculatively parse the payload as a DNS message (header-sanity gated,
 *       not port-gated -> also catches DNS on non-standard ports), reconstruct the first
 *       QNAME in dotted form (www.evil.com), and scan that -> matches dotted-domain patterns
 *       that the raw wire-format (length-prefixed labels) would NOT match.
 *       Tries UDP framing (offset 0) then TCP-DNS framing (2-byte length prefix, offset 2).
 *
 * Hardening unchanged: compiled HS DB on page-aligned mmap -> mprotect RO; db/scratch pointers
 * isolated on their own page -> mprotect RO. Scratch stays RW. Watchdog catches RO-bypass.
 *
 * build: gcc -shared -fPIC -O2 gown_hs_ufunc_dns.c -o gown_hs_ufunc_dns.so -lhs -Wl,-z,relro,-z,now
 */
#define _GNU_SOURCE
#include <hs/hs.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define PAGE 4096UL
static unsigned long pdown(unsigned long a){ return a & ~(PAGE-1); }
static unsigned long pup(unsigned long a){ return (a + PAGE - 1) & ~(PAGE-1); }

/* ---- protected state: its own page, RO'd after init ---- */
struct hs_state {
    hs_database_t *db;
    hs_scratch_t  *scratch_proto;
    unsigned long  db_ro_base;
    unsigned long  db_ro_len;
};
static union { struct hs_state s; char pad[PAGE]; }
    g_sp __attribute__((aligned(4096)));
#define g_db            (g_sp.s.db)
#define g_scratch_proto (g_sp.s.scratch_proto)
#define g_db_ro_base    (g_sp.s.db_ro_base)
#define g_db_ro_len     (g_sp.s.db_ro_len)

static __thread hs_scratch_t *t_scratch = NULL;   /* per-thread, stays RW (TLS) */
static int g_dns_debug = 0;

/* page-aligned allocator used ONLY for the HS database (so it can be RO'd). */
#define MAXDB 64
static struct { void *base; size_t len; } g_dba[MAXDB];
static int g_ndba = 0;
static void *db_alloc(size_t n){
    size_t len = pup(n ? n : 1);
    void *p = mmap(NULL, len, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return NULL;
    if (g_ndba < MAXDB) { g_dba[g_ndba].base = p; g_dba[g_ndba].len = len; g_ndba++; }
    return p;
}
static void db_free(void *p){
    if (!p) return;
    for (int i = 0; i < g_ndba; i++) if (g_dba[i].base == p) { munmap(p, g_dba[i].len); g_dba[i].base = NULL; return; }
}

static int on_match(unsigned int id, unsigned long long from,
                    unsigned long long to, unsigned int flags, void *ctx)
{ (void)id;(void)from;(void)to;(void)flags; *(int*)ctx = 1; return 1; }

__attribute__((constructor))
static void gown_hs_init(void)
{
    g_dns_debug = (getenv("GOWN_HS_DNS_DEBUG") != NULL);
    char **pats = NULL; unsigned n = 0, cap = 0;
    const char *env = getenv("GOWN_HS_PATTERNS");
    if (env && *env) {
        char *dup = strdup(env);
        for (char *tok = strtok(dup, ","); tok; tok = strtok(NULL, ",")) {
            if (n >= cap) { cap = cap ? cap*2 : 8; pats = realloc(pats, cap*sizeof(char*)); }
            pats[n++] = strdup(tok);
        }
        free(dup);
    } else {
        static const char *def[] = { "evil", "malware", "phishing", "baddomain" };
        n = 4; pats = malloc(n*sizeof(char*));
        for (unsigned i=0;i<n;i++) pats[i] = strdup(def[i]);
    }
    if (n == 0) { fprintf(stderr, "[gown_hs] no patterns\n"); return; }

    unsigned *ids = malloc(n*sizeof(unsigned)), *flags = malloc(n*sizeof(unsigned));
    for (unsigned i=0;i<n;i++){ ids[i]=i; flags[i]=HS_FLAG_DOTALL|HS_FLAG_SINGLEMATCH|HS_FLAG_CASELESS; }

    hs_set_database_allocator(db_alloc, db_free);   /* DB on page-aligned mem */

    hs_compile_error_t *err = NULL;
    if (hs_compile_multi((const char*const*)pats, flags, ids, n, HS_MODE_BLOCK, NULL, &g_db, &err) != HS_SUCCESS) {
        fprintf(stderr, "[gown_hs] compile failed: %s\n", err?err->message:"?");
        hs_free_compile_error(err); return;
    }
    if (hs_alloc_scratch(g_db, &g_scratch_proto) != HS_SUCCESS) {
        fprintf(stderr, "[gown_hs] scratch alloc failed\n"); return;
    }

    /* (1) RO the compiled DB */
    size_t dbsz = 0;
    if (hs_database_size(g_db, &dbsz) == HS_SUCCESS) {
        unsigned long base = pdown((unsigned long)g_db);
        unsigned long len  = pup(((unsigned long)g_db - base) + dbsz);
        if (mprotect((void*)base, len, PROT_READ) == 0) { g_db_ro_base = base; g_db_ro_len = len; }
    }
    /* (2) RO the state page (db / scratch_proto pointers) */
    int sp_ro = (mprotect(&g_sp, PAGE, PROT_READ) == 0);
    fprintf(stderr, "[gown_hs+dns] compiled %u patterns (caseless), DB RO @ %lx(%zuB), state-page RO=%d, dns_debug=%d\n",
            n, g_db_ro_base, dbsz, sp_ro, g_dns_debug);
}

/* RO'd DB range + state-page address (for verification / watchdog) */
void gown_hs_db_region(void **addr, unsigned long *len){ if(addr)*addr=(void*)g_db_ro_base; if(len)*len=g_db_ro_len; }
void *gown_hs_dbptr_addr(void){ return (void*)&g_db; }

/* --- DNS helpers (host-side, full C; no BPF limits) --- */
/* header sanity: 12B min, QDCOUNT 1..8, opcode(standard/inverse/status)<=2 */
static int dns_sane(const unsigned char *p, uint32_t len){
    if (len < 12) return 0;
    uint32_t qd = ((uint32_t)p[4] << 8) | p[5];
    if (qd < 1 || qd > 8) return 0;
    uint32_t opcode = (p[2] >> 3) & 0xf;
    if (opcode > 2) return 0;
    return 1;
}
/* reconstruct the first QNAME (question section starts at offset 12) into dotted form.
 * returns dotted length (no trailing dot), or 0. compression pointer in a question is
 * abnormal -> stop. */
static uint32_t dns_qname(const unsigned char *p, uint32_t len, char *out, uint32_t outcap){
    uint32_t off = 12, o = 0;
    for (int i = 0; i < 64; i++) {
        if (off >= len) return 0;
        uint8_t ll = p[off];
        if (ll == 0) break;                 /* end of name */
        if (ll & 0xC0) break;               /* compression pointer -> stop */
        off++;
        if (off + ll > len) return 0;        /* truncated */
        if (o + ll + 1 >= outcap) break;     /* buffer full */
        for (uint32_t j = 0; j < ll; j++) out[o++] = (char)p[off + j];
        off += ll;
        out[o++] = '.';
    }
    if (o > 0 && out[o-1] == '.') o--;       /* strip trailing dot */
    return o;
}

/* scan one buffer against the RO DB with the per-thread scratch */
static int hs_hit(const char *buf, uint32_t len){
    int matched = 0;
    hs_scan(g_db, buf, len, 0, t_scratch, on_match, &matched);
    return matched;
}

uint64_t gown_hs_scan(const void *payload, uint32_t len)
{
    if (!g_db || !payload || len == 0) return 0;
    if (!t_scratch) { if (hs_clone_scratch(g_scratch_proto, &t_scratch) != HS_SUCCESS) return 0; }

    /* (1) raw full-payload scan: HTTP/SNI/arbitrary substrings & regex */
    if (hs_hit((const char *)payload, len)) return 1;

    /* (2) speculative DNS parse: UDP framing (off=0) then TCP-DNS framing (off=2) */
    const unsigned char *p = (const unsigned char *)payload;
    for (int t = 0; t < 2; t++) {
        uint32_t base = (t == 0) ? 0u : 2u;
        if (len <= base + 12) continue;
        const unsigned char *d = p + base;
        uint32_t dlen = len - base;
        if (!dns_sane(d, dlen)) continue;
        char qn[256];
        uint32_t ql = dns_qname(d, dlen, qn, sizeof(qn));
        if (ql == 0) continue;
        if (g_dns_debug) { qn[ql] = 0; fprintf(stderr, "[gown_hs+dns] qname(off=%u)='%s'\n", base, qn); }
        if (hs_hit(qn, ql)) return 1;
    }
    return 0;
}
