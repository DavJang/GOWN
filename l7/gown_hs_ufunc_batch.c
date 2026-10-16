/* gown_hs_ufunc_batch.so — BATCHED Hyperscan provider. gown_hs_scan is OVERLOADED here to take
 * (items_ptr, count): one ufunc call scans the whole burst's payloads in a host-side loop and
 * writes each packet's ACTION back into the array -> amortizes the BPF->host ufunc + Frida cost
 * over the whole burst (per-burst instead of per-packet). Full per-packet inspection is kept
 * (every item is scanned); only the CALL is batched. Reuses the host-RW/tenant-RO shm (HS DB +
 * per-pattern action table) and cgroup-keyed naming. Same ufunc name -> no agent rebuild.
 * build: gcc -shared -fPIC -O2 gown_hs_ufunc_batch.c -o gown_hs_ufunc_batch.so -lhs -lrt -Wl,-z,relro,-z,now
 */
#define _GNU_SOURCE
#include <hs/hs.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "gown_hs_shm.h"

#define PAGE 4096UL
#define BATCH_MAX 128

/* MUST match the filter's per-cpu batch map item layout */
struct hs_batch_item { uint64_t pl_ptr; uint32_t pl_len; uint32_t act; };

struct hs_state { struct gown_hs_shm *shm; };
static union { struct hs_state s; char pad[PAGE]; } g_sp __attribute__((aligned(4096)));
#define g_shm (g_sp.s.shm)
static char g_name[64];
const char *gown_hs_shm_name_resolved(void){ return g_name; }
static int g_dbg=0;

static __thread hs_scratch_t *t_scratch=NULL;
static __thread uint32_t t_version=0xffffffffu;
static __thread const hs_database_t *t_db=NULL;

struct mctx { const volatile uint8_t *pa; int matched; int best; };
static int on_match(unsigned id,unsigned long long f,unsigned long long t,unsigned fl,void*ctx){
    (void)f;(void)t;(void)fl; struct mctx*c=ctx; if(id<GOWN_HS_MAXPAT){int a=c->pa[id]; if(a!=GOWN_ACT_NONE&&a>c->best)c->best=a;} c->matched=1; return 0; }

static unsigned long long self_cgid(void){
    FILE*fp=fopen("/proc/self/cgroup","r"); if(!fp)return 0; char line[512]; unsigned long long cg=0;
    while(fgets(line,sizeof line,fp)){ if(!strncmp(line,"0::",3)){char*p=line+3,*nl=strchr(p,'\n'); if(nl)*nl=0;
        char path[600]; snprintf(path,sizeof path,"/sys/fs/cgroup%s",p); struct stat st; if(stat(path,&st)==0)cg=st.st_ino; break;} }
    fclose(fp); return cg;
}

__attribute__((constructor))
static void bi(void){
    g_dbg=(getenv("GOWN_HS_DNS_DEBUG")!=NULL);
    const char*env=getenv("GOWN_HS_SHM");
    if(env&&*env) snprintf(g_name,sizeof g_name,"%s",env);
    else { unsigned long long cg=self_cgid(); if(cg) gown_hs_shm_name(g_name,sizeof g_name,cg); else snprintf(g_name,sizeof g_name,"%s",GOWN_HS_SHM_DEFAULT); }
    int fd=shm_open(g_name,O_RDONLY,0);
    if(fd<0&&!(env&&*env)&&strcmp(g_name,GOWN_HS_SHM_DEFAULT)){ snprintf(g_name,sizeof g_name,"%s",GOWN_HS_SHM_DEFAULT); fd=shm_open(g_name,O_RDONLY,0); }
    if(fd<0){ fprintf(stderr,"[gown_hs_batch] shm_open(%s) failed\n",g_name); return; }
    void*p=mmap(NULL,sizeof(struct gown_hs_shm),PROT_READ,MAP_SHARED,fd,0); close(fd);
    if(p==MAP_FAILED){ fprintf(stderr,"[gown_hs_batch] mmap failed\n"); return; }
    g_shm=(struct gown_hs_shm*)p;
    int ro=(mprotect(&g_sp,PAGE,PROT_READ)==0);
    fprintf(stderr,"[gown_hs_batch] attached RO shm=%s magic=%x ver=%u ptr-RO=%d\n",g_name,g_shm->magic,g_shm->version,ro);
}

static const hs_database_t *current_db(uint32_t *slot){
    if(!g_shm||g_shm->magic!=GOWN_HS_SHM_MAGIC) return NULL;
    uint32_t ver=g_shm->version, s=g_shm->active_slot&1u;
    const hs_database_t*db=(const hs_database_t*)g_shm->db[s];
    if(t_version!=ver||t_db!=db||!t_scratch){ if(t_scratch){hs_free_scratch(t_scratch);t_scratch=NULL;} if(hs_alloc_scratch(db,&t_scratch)!=HS_SUCCESS){t_scratch=NULL;return NULL;} t_version=ver; t_db=db; }
    *slot=s; return db;
}
static int dns_sane(const unsigned char*p,uint32_t len){ if(len<12)return 0; uint32_t qd=(p[4]<<8)|p[5]; if(qd<1||qd>8)return 0; if(((p[2]>>3)&0xf)>2)return 0; return 1; }
static uint32_t dns_qname(const unsigned char*p,uint32_t len,char*out,uint32_t cap){ uint32_t off=12,o=0;
    for(int i=0;i<64;i++){ if(off>=len)return 0; uint8_t ll=p[off]; if(ll==0)break; if(ll&0xC0)break; off++; if(off+ll>len)return 0; if(o+ll+1>=cap)break; for(uint32_t j=0;j<ll;j++)out[o++]=(char)p[off+j]; off+=ll; out[o++]='.'; }
    if(o>0&&out[o-1]=='.')o--; return o; }

static uint32_t scan_one(const hs_database_t*db,uint32_t slot,const void*payload,uint32_t len){
    if(!payload||len==0) return GOWN_ACT_NONE;
    struct mctx c={ g_shm->pat_action[slot],0,GOWN_ACT_ALLOW };
    hs_scan(db,(const char*)payload,len,0,t_scratch,on_match,&c);
    const unsigned char*p=payload;
    for(int t=0;t<2;t++){ uint32_t b=t?2:0; if(len<=b+12)continue; if(!dns_sane(p+b,len-b))continue; char qn[256]; uint32_t ql=dns_qname(p+b,len-b,qn,sizeof qn); if(ql==0)continue; hs_scan(db,qn,ql,0,t_scratch,on_match,&c); }
    return c.matched ? (uint32_t)c.best : g_shm->default_action[slot];
}

/* OVERLOADED: gown_hs_scan(items_ptr, count) — batch scan the whole burst */
uint64_t gown_hs_scan(const void *arg, uint32_t count){
    struct hs_batch_item *it = (struct hs_batch_item*)(void*)(uintptr_t)arg;
    if(!it) return 0;
    uint32_t slot; const hs_database_t*db=current_db(&slot);
    if(!db||!t_scratch){ for(uint32_t i=0;i<count&&i<BATCH_MAX;i++) it[i].act=GOWN_ACT_NONE; return 0; }
    for(uint32_t i=0;i<count&&i<BATCH_MAX;i++){
        if(it[i].pl_ptr && it[i].pl_len) it[i].act = scan_one(db,slot,(const void*)(uintptr_t)it[i].pl_ptr,it[i].pl_len);
        else it[i].act = GOWN_ACT_NONE;
    }
    if(g_dbg) fprintf(stderr,"[gown_hs_batch] scanned %u items\n",count);
    return 0;
}
