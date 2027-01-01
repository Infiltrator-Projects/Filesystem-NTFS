// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"
#include <string>
static u64 get(const u8*p,u32 n=4){u64 x=0;std::memcpy(&x,p,n);return x;}
static void fix(u8*p,u32 n,bool encode){
    auto usa=p+get(p+4,2);REQUIRE(get(p+6,2)==n/512+1);
    for(u32 i=1;i<=n/512;i++){
        auto at=p+512*i-2;
        if(encode){std::memcpy(usa+2*i,at,2);std::memcpy(at,usa,2);}
        else{REQUIRE(!std::memcmp(usa,at,2));std::memcpy(at,usa+2*i,2);}
    }
}
static void put(u8*p,u64 x,u32 bytes=4){std::memcpy(p,&x,bytes);}
static void exercise(Driver&d,u32 sector,u32 variant){
    Disk disk(sector,16u<<20);auto h=disk.host(),ro=disk.host(true);auto c=d.c;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    OK(d.v->format(&h,variant,"POINTS",0));OK(c->mount(&h,&v,&info));
    const u32 links=160;
    auto name=[](u32 i){return "/link-"+std::to_string(i);};
    for(u32 i=0;i<links;i++)OK(m->symlink(v,name(i).c_str(),"target"));
    IfsFsExtentV2 map[64]{};u32 n=0;OK(d.df->map(v,"/$MFT",0,map,64,&n));OK(c->unmount(v));
    auto raw=disk.image.data();
    const u32 cluster=raw[13]*sector,rs=raw[64]>=128?1u<<(256-raw[64]):cluster*raw[64];
    const u64 offset=26*rs;u8*r=nullptr;
    for(u32 i=0;i<n;i++)if(offset>=map[i].logical_offset&&offset+rs<=map[i].logical_offset+map[i].length)
        r=raw+map[i].physical_offset+(offset-map[i].logical_offset);
    REQUIRE(r);const auto original=disk.image;
    auto omit=[&](u32 mode){
        std::memcpy(raw,original.data(),original.size());fix(r,rs,false);
        u32 removed=0;u8*bitmap=nullptr;
        for(auto a=r+get(r+20,2);get(a)!=UINT32_MAX;a+=get(a+4)){
            REQUIRE(get(a+4)>=24&&a+get(a+4)<=r+rs);
            if(a[9]!=2||get(a+get(a+10,2))!=0x00520024u)continue;
            if(get(a)==0xb0){REQUIRE(!a[8]);bitmap=a+get(a+20,2);}
            if(get(a)!=0xa0)continue;
            auto runs=a+get(a+32,2);
            const u64 lcn=get(runs+1+(*runs&15),*runs>>4),size=get(a+48,8);
            REQUIRE(lcn&&lcn*cluster+size<=disk.image.size()&&size<=get(runs+1,*runs&15)*cluster);
            for(u64 j=0;j<size&&!removed;j+=4096){
                auto p=raw+lcn*cluster+j;REQUIRE(!std::memcmp(p,"INDX",4));
                if(p[36])continue;
                fix(p,4096,false);auto index=p+24;
                const u32 len=get(index+4),at=get(index);
                auto entry=index+at;REQUIRE(len>=at+112&&len<=4096-24&&get(entry+8,2)==32);
                removed=mode==1?64:32;
                std::memmove(entry,entry+removed,len-at-removed);
                std::memset(index+len-removed,0,removed);put(index+4,len-removed);
                if(mode==2)entry[26]^=1;
                fix(p,4096,true);
            }
        }
        REQUIRE(bitmap&&removed);
        if(mode==3)*bitmap|=128;
        if(mode==4)*bitmap&=~1u;
        fix(r,rs,true);
    };
    u64 fixed=7;
    for(u32 mode=1;mode<=4;mode++){
        omit(mode);const auto writes=disk.io.writes;
        OK(c->mount(&h,&v,&info));REQUIRE(d.v->repair(v,16,&fixed)!=0&&!fixed);
        OK(c->unmount(v));REQUIRE(writes==disk.io.writes&&!disk.allocated);
    }
    omit(0);const auto saved=disk.image;
    OK(c->mount(&ro,&v,&info));REQUIRE(d.v->repair(v,16,&fixed)==IFS_FS_ACCESS&&!fixed);OK(c->unmount(v));
    OK(c->mount(&h,&v,&info));const auto start=disk.io;
    OK(d.v->repair(v,16,&fixed));REQUIRE(fixed==1);
    const auto writes=disk.io.writes-start.writes,flushes=disk.io.flushes-start.flushes;
    REQUIRE(writes&&flushes);OK(d.v->repair(v,16,&fixed));REQUIRE(!fixed&&disk.io.writes==start.writes+writes);
    OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
    for(u32 i=0;i<links;i++){
        char out[16];OK(m->readlink(v,name(i).c_str(),out,sizeof out,&n));REQUIRE(n==6&&!std::memcmp(out,"target",6));
    }
    u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
    OK(c->unmount(v));OK(c->mount(&h,&v,&info));
    OK(m->symlink(v,"/next","target"));OK(c->unmount(v));
    for(bool flush:{false,true})for(u64 j=1;j<=(flush?flushes:writes);j++){
        disk.image=saved;OK(c->mount(&h,&v,&info));
        if(flush)disk.fail_flush=disk.io.flushes+j;else disk.fail_write=disk.io.writes+j;
        REQUIRE(d.v->repair(v,16,&fixed)==IFS_FS_IO_ERROR&&!fixed);
        disk.fail_flush=disk.fail_write=0;OK(c->unmount(v));REQUIRE(disk.image==saved&&!disk.allocated);
    }
    std::printf("NTFS %u sector %u external $R, %u targets, four refusals and %llu interruptions PASS\n",
        variant,sector,links,(unsigned long long)(writes+flushes));
}
int main(int argc,char**argv){
    REQUIRE(argc==2);Driver d(argv[1],"ntfs");
    for(u32 s:{512u,4096u})for(u32 version:{1u,30u})exercise(d,s,version);
}
