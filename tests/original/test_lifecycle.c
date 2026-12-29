/* SPDX-License-Identifier: GPL-3.0-or-later
 * Exercise one already authenticated hosted Common V2 module. All block
 * callbacks use a new, anonymous file. There is no device/path argument.
 * Check persistent namespace changes and file contents after closing the writer.
 */
#define _POSIX_C_SOURCE 200809L
#define _FILE_OFFSET_BITS 64
#include <infiltratr/filesystem_module_v2.h>
#include <dlfcn.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    int fd;
    uint64_t bytes, reads, writes;
    uint32_t sector;
    int violation;
} Disk;

static int transfer(Disk *d,uint64_t at,void *buf,uint32_t n,int writing)
{
    if(!buf || !n || at>d->bytes || n>d->bytes-at || at%d->sector ||
       n%d->sector || n>1048576u) {
        d->violation=1;
        return -1;
    }
    if(writing)++d->writes;else ++d->reads;
    const ssize_t done=writing ? pwrite(d->fd,buf,n,(off_t)at)
                               : pread(d->fd,buf,n,(off_t)at);
    return done==(ssize_t)n?0:-1;
}
static int read_at(void *d,uint64_t at,void *buf,uint32_t n)
{return transfer(d,at,buf,n,0);}
static int write_at(void *d,uint64_t at,const void *buf,uint32_t n)
{return transfer(d,at,(void *)buf,n,1);}
static int flush(void *d){return fdatasync(((Disk *)d)->fd);}
static void *allocate(void *d,size_t n){(void)d;return malloc(n);}
static void release(void *d,void *p){(void)d;free(p);}
static int entropy(void *d,void *buf,uint32_t n)
{
    (void)d;
    unsigned char *p=buf;
    while(n) {
        ssize_t done=getrandom(p,n,0);
        if(done<0 && errno==EINTR)continue;
        if(done<=0)return -1;
        p+=done;n-=(uint32_t)done;
    }
    return 0;
}
static uint64_t now(clockid_t id)
{
    struct timespec t;
    if(clock_gettime(id,&t))abort();
    return (uint64_t)t.tv_sec*1000000000u+(uint64_t)t.tv_nsec;
}
static uint64_t mono(void *ctx){(void)ctx;return now(CLOCK_MONOTONIC);}
static uint64_t real(void *ctx){(void)ctx;return now(CLOCK_REALTIME);}
#define TRY(name,op) do { int rc_=(op); \
    if(rc_ || d.violation){printf("FAILED:%s:%d:%d\n",name,rc_,d.violation);return 1;} \
    printf("%s ",name); } while(0)
int main(int argc,char **argv)
{
    if(argc!=4)return 2;
    setvbuf(stdout,NULL,_IONBF,0);
    const uint32_t sector=(uint32_t)strtoul(argv[3],NULL,10);
    if(sector!=512 && sector!=4096)return 2;
    void *so=dlopen(argv[1],RTLD_LOCAL|RTLD_NOW);
    if(!so){fprintf(stderr,"%s\n",dlerror());return 2;}
    void *sym=dlsym(so,IFS_FS_COMMON_EXPORT_V2);
    IfsFsModuleApiEntryV2 entry=NULL;
    if(!sym || sizeof entry != sizeof sym)return 2;
    memcpy(&entry,&sym,sizeof entry);
    const IfsFsModuleApiV2 *api=entry();
    if(!ifs_fs_api_v2_valid(api,argv[2])){
        fprintf(stderr,"Unexpected module %s\n",api && api->format_id?api->format_id:"(null)");return 2;
    }
    const IfsFsCoreOpsV2 *c=(const void *)ifs_fs_group_v2(api,IFS_FS_GROUP_CORE);
    const IfsFsVolumeOpsV2 *v=(const void *)ifs_fs_group_v2(api,IFS_FS_GROUP_VOLUME);
    const IfsFsFormatProfileOpsV2 *f=(const void *)ifs_fs_group_v2(api,IFS_FS_GROUP_FORMAT_PROFILE);
    FILE *tmp=tmpfile();
    if(!tmp)return 2;
    Disk d={.fd=fileno(tmp),.bytes=128u*1024*1024,.sector=sector};
    IfsFsFormatProfileV2 p={.structure_bytes=sizeof p};
    const int can_format=f && f->get_default && v && v->format;
    printf("caps=%" PRIx64 " ",c->header.capabilities);
    if(can_format) {
        TRY("profile",f->get_default(&p));
        if(!ifs_fs_format_profile_v2_valid(&p))return 2;
        d.bytes=p.recommended_bytes;
        if(d.bytes>UINT64_C(2147483648))d.bytes=p.minimum_bytes;
    }
    if(!d.bytes || d.bytes>UINT64_C(8589934592) || d.bytes%sector ||
       ftruncate(d.fd,(off_t)d.bytes))return 2;
    IfsFsHostRuntimeV2 h={.abi_version=2,.structure_bytes=sizeof h,
        .capabilities=IFS_FS_HOST_READ_ONLY|IFS_FS_HOST_CLOCK,.context=&d,
        .volume_bytes=d.bytes,.logical_sector_bytes=sector,.physical_sector_bytes=sector,
        .maximum_transfer_bytes=1048576,.read_at=read_at,.allocate=allocate,.release=release,
        .monotonic_ns=mono,.realtime_ns=real,.random_bytes=entropy};
    if(!ifs_fs_host_v2_valid(&h))return 2;
    uint32_t variant=0;
    int blank=c->probe(&h,&variant);
    if(blank!=IFS_FS_NOT_FOUND || d.writes || d.violation){
        printf("FAILED:blank:%d:%d\n",blank,d.violation);return 1;
    }
    printf("blank=%d reads=%" PRIu64 " ",blank,d.reads);
    if(!can_format){puts("NO_DEFAULT_FORMAT");return 3;}
    h.write_at=write_at;h.flush=flush;
    h.capabilities=IFS_FS_HOST_CLOCK|IFS_FS_HOST_EXCLUSIVE|IFS_FS_HOST_DURABLE;
    TRY("format",v->format(&h,p.format_variant,
                           (p.flags&IFS_FS_FORMAT_ACCEPTS_LABEL)?"QA":NULL,0));
    if(!d.writes)return 1;
    TRY("probe",c->probe(&h,&variant));
    if(variant!=p.probe_variant)return 1;
    if(!strcmp(api->format_id,"swap")){
        if(c->mount||c->header.capabilities!=IFS_FS_CORE_PROBE||p.layout!=IFS_FS_LAYOUT_NO_NAMESPACE)return 1;
        puts("swap signature PASS");fclose(tmp);return dlclose(so)!=0;
    }
    if((c->header.capabilities&IFS_FS_CORE_ALL)!=IFS_FS_CORE_ALL)return 1;
    IfsFsVolumeInfoV2 info={.structure_bytes=sizeof info};
    void *vol=NULL;
    const int cpm=!strcmp(api->format_id,"cpm");
    const char *a=cpm?"/03/TEST.BIN":"/TEST.BIN";
    const char *b=cpm?"/03/PROOF.BIN":"/PROOF.BIN";
    const char *k=cpm?"/03/KEEP.BIN":"/KEEP.BIN";
    unsigned char data[16384],got[sizeof data];
    for(unsigned i=0;i<sizeof data;i++)data[i]=(unsigned char)(187*i+19);
    char name[256];
    IfsFsEntryV2 e={.structure_bytes=sizeof e,.name=name,.name_capacity=sizeof name};
    TRY("mount",c->mount(&h,&vol,&info));
    TRY("create",c->create(vol,a,IFS_FS_ENTRY_FILE));
    TRY("write",c->write(vol,a,0,data,sizeof data));
    TRY("sibling",c->create(vol,k,IFS_FS_ENTRY_FILE));
    TRY("preserve",c->write(vol,k,0,"KEEP",4));
    if(!c->rename(vol,a,k)){puts("unexpected overwrite");return 1;}
    TRY("rename",c->rename(vol,a,b));
    if(c->stat(vol,a,&e)!=IFS_FS_NOT_FOUND){puts("old name visible");return 1;}
    const unsigned cut=cpm?4224:4097;
    TRY("shrink",c->truncate(vol,b,cut));
    TRY("stat",c->stat(vol,b,&e));
    if(e.size_bytes!=cut){printf("size=%" PRIu64 "\n",e.size_bytes);return 1;}
    TRY("close",c->unmount(vol));vol=NULL;
    TRY("reopen",c->mount(&h,&vol,&info));
    TRY("grow",c->truncate(vol,b,sizeof data));
    memset(data+cut,0,sizeof data-cut);
    TRY("read",c->read(vol,b,0,got,sizeof got));
    TRY("compare",memcmp(data,got,sizeof data));
    TRY("remove",c->remove(vol,b));
    if(c->stat(vol,b,&e)!=IFS_FS_NOT_FOUND){puts("removed file visible");return 1;}
    TRY("recreate",c->create(vol,b,IFS_FS_ENTRY_FILE));
    TRY("write-again",c->write(vol,b,0,data,512));
    TRY("empty",c->truncate(vol,b,0));
    TRY("stat-empty",c->stat(vol,b,&e));
    if(e.size_bytes)return 1;
    TRY("remove-again",c->remove(vol,b));
    TRY("unmount",c->unmount(vol));vol=NULL;
    h.capabilities=IFS_FS_HOST_READ_ONLY|IFS_FS_HOST_EXCLUSIVE|IFS_FS_HOST_CLOCK;
    h.write_at=NULL;h.flush=NULL;
    const uint64_t count=d.writes;
    TRY("remount",c->mount(&h,&vol,&info));
    if(c->stat(vol,a,&e)!=IFS_FS_NOT_FOUND||c->stat(vol,b,&e)!=IFS_FS_NOT_FOUND)return 1;
    TRY("sibling-read",c->read(vol,k,0,got,4));
    TRY("sibling-compare",memcmp("KEEP",got,4));
    if(!c->remove(vol,k)||!c->rename(vol,k,a)||!c->truncate(vol,k,0))return 1;
    if(v->check){
        uint64_t errors=0;
        TRY("check",v->check(vol,0,&errors));
        if(errors)return 1;
    }
    TRY("close",c->unmount(vol));
    if(count!=d.writes||dlclose(so))return 1;
    printf("reads=%" PRIu64 " writes=%" PRIu64 " PASS\n",d.reads,d.writes);
    fclose(tmp);return 0;
}
