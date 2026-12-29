// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "filesystem_partition_v2.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <vector>
#include <ctime>
#include <dlfcn.h>
#include <sys/random.h>
#define REQUIRE(x) do {if(!(x)){std::fprintf(stderr,"%s:%d failed %s\n",__FILE__,__LINE__,#x); std::exit(1);}}while(false)
#define OK(x) do {int rc_=(x);if(rc_){std::fprintf(stderr,"%s:%d status %d from %s\n",__FILE__,__LINE__,rc_,#x); std::exit(1);}}while(false)
using u32=uint32_t;
using u64=uint64_t;
using u8=unsigned char;
using Host=IfsFsHostRuntimeV2;
using Info=IfsFsVolumeInfoV2;
using Entry=IfsFsEntryV2;
struct Driver {
    void* so;
    const IfsFsModuleApiV2* api;
    const IfsFsCoreOpsV2* c;
    const IfsFsVolumeOpsV2* v;
    const IfsFsDefragOpsV2* df;
    const IfsFsAllocationOpsV2* space;
    explicit Driver(const char* path,const char* id){
        so=dlopen(path,RTLD_LOCAL|RTLD_NOW);
        if(!so)std::fprintf(stderr,"%s\n",dlerror());
        REQUIRE(so);
        auto entry=(IfsFsModuleApiEntryV2)dlsym(so,IFS_FS_COMMON_EXPORT_V2);
        REQUIRE(entry);
        api=entry();
        REQUIRE(ifs_fs_api_v2_valid(api,id));
        c=(const IfsFsCoreOpsV2*)ifs_fs_group_v2(api,7);
        v=(const IfsFsVolumeOpsV2*)ifs_fs_group_v2(api,3);
        df=(const IfsFsDefragOpsV2*)ifs_fs_group_v2(api,4);
        space=(const IfsFsAllocationOpsV2*)ifs_fs_group_v2(api,8);
        REQUIRE(c&&v&&df&&space);
    }
    Driver(const Driver&)=delete;
    ~Driver(){REQUIRE(!dlclose(so));}
};
inline u64 tick(clockid_t kind){
    timespec ts{};
    REQUIRE(!clock_gettime(kind,&ts));
    return u64(ts.tv_sec)*1000000000+ts.tv_nsec;
}
struct Counts {u64 reads=0,writes=0,bytes=0,flushes=0;};
struct Disk {
    std::vector<u8> image;
    u32 sector;
    Counts io{};
    bool cancelled=false,no_entropy=false;
    u64 fail_read=0,fail_write=0,fail_flush=0,limit=1048576;
    int allocated=0;
    explicit Disk(u32 s,u64 size=64ull<<20):image(size),sector(s){}
    bool valid(u64 off,u32 n)const{
        return n&&n<=limit&&!(off%sector)&&!(n%sector)&&off<=image.size()&&n<=image.size()-off;
    }
    Host host(bool ro=false){
        Host h{}; h.abi_version=2; h.structure_bytes=sizeof h;
        h.capabilities=IFS_FS_HOST_CLOCK|IFS_FS_HOST_CANCEL|
            (ro?IFS_FS_HOST_READ_ONLY:IFS_FS_HOST_EXCLUSIVE|IFS_FS_HOST_DURABLE);
        h.context=this; h.volume_bytes=image.size();
        h.logical_sector_bytes=h.physical_sector_bytes=sector;
        h.maximum_transfer_bytes=limit;
        h.read_at=[](void* ctx,u64 off,void*p,u32 n){
            auto& d=*static_cast<Disk*>(ctx);
            REQUIRE(d.valid(off,n)&&p);
            if(++d.io.reads==d.fail_read)return -1;
            std::memcpy(p,d.image.data()+off,n);return 0;
        };
        if(!ro){
            h.write_at=[](void* ctx,u64 off,const void*p,u32 n){
                auto& d=*static_cast<Disk*>(ctx);
                REQUIRE(d.valid(off,n)&&p);
                if(++d.io.writes==d.fail_write)return -1;
                d.io.bytes+=n;std::memcpy(d.image.data()+off,p,n);return 0;
            };
            h.flush=[](void* ctx){
                auto& d=*static_cast<Disk*>(ctx);
                return ++d.io.flushes==d.fail_flush?-1:0;
            };
        }
        h.allocate=[](void*ctx,size_t n){
            auto p=std::malloc(n);
            if(p)++static_cast<Disk*>(ctx)->allocated;
            return p;
        };
        h.release=[](void*ctx,void*p){
            if(p)--static_cast<Disk*>(ctx)->allocated;
            std::free(p);
        };
        h.cancelled=[](void*ctx){return int(static_cast<Disk*>(ctx)->cancelled);};
        h.random_bytes=[](void*ctx,void*p,u32 n){
            return static_cast<Disk*>(ctx)->no_entropy||getrandom(p,n,0)!=n?-1:0;
        };
        h.monotonic_ns=[](void*){return tick(CLOCK_MONOTONIC);};
        h.realtime_ns=[](void*){return tick(CLOCK_REALTIME);};
        REQUIRE(ifs_fs_host_v2_valid(&h));
        return h;
    }
};
