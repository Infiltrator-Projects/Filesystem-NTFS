// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
#include <algorithm>
static void mixed_streams(Driver&d,u32 sector,u32 variant,bool fragmented=false,const char*save=nullptr){
    Disk disk(sector,32u<<20);
    auto h=disk.host();auto ro=disk.host(true);auto c=d.c;
    auto meta=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    auto streams=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_STREAMS);
    OK(d.v->format(&h,variant,"Mixed",0));
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    OK(c->mount(&h,&v,&info));OK(c->create(v,"/main",IFS_FS_ENTRY_FILE));
    OK(meta->hardlink(v,"/main","/link"));
    IfsFsMetadataV2 m{};m.structure_bytes=sizeof m;m.mask=IFS_FS_METADATA_ATTRIBUTES;
    const u64 cluster=info.block_bytes;REQUIRE(cluster==4096);
    if(fragmented){
        // Reserve all space, then open 48 seven-cluster windows. Every
        // compression unit containing 8..16 clusters must cross a fence.
        OK(c->create(v,"/fences",IFS_FS_ENTRY_FILE));
        OK(c->create(v,"/padding",IFS_FS_ENTRY_FILE));
        m.attributes=0x220;OK(meta->set(v,"/fences",&m));
        std::vector<u8> blocks(cluster*48*8,0x5b);
        OK(c->write(v,"/fences",0,blocks.data(),blocks.size()));
        auto gaps=[&](u64 limit){
            u64 available=0;
            for(u64 pos=0;pos<info.total_bytes;){
                IfsFsAllocationRangeV2 range{};u32 count=0;
                OK(d.space->map(v,pos,&range,1,&count));REQUIRE(count==1&&range.length);
                if(range.state==IFS_FS_SPACE_FREE){
                    REQUIRE(range.length<=limit);available+=range.length;
                }
                pos+=range.length;
            }
            return available;
        };
        u64 reserve=gaps(info.total_bytes)-cluster;
        OK(meta->set_xattr(v,"/padding","system.ntfs_allocation_size",&reserve,8,0));
        for(u64 i=0;i<48;i++){
            u64 span[]={cluster*8*i,cluster*(8*i+7)};
            OK(meta->set_xattr(v,"/fences","system.ntfs_zero_data",span,sizeof span,0));
        }
        REQUIRE(gaps(8*cluster)>=48*7*cluster);
    }
    u32 random=1234567,done=0;
    auto bytes=[&](){random=random*1664525u+1013904223u;return u8(random>>24);};
    std::vector<u8> input(327717),side(135193),data;
    for(u32 i=0;i<input.size();i++)input[i]=(i<65536||i>262141)?bytes():(i>131072&&i<196608)?'p':0;
    for(u32 i=0;i<side.size();i++)side[i]=i<65532?'A':bytes();
    // The second stream includes a partially compressed unit whose
    // physical prefix cannot fit in a seven-cluster gap.
    if(fragmented)for(u32 i=0;i<41001;i++)side[i]=bytes();
    OK(c->write(v,"/main",0,input.data(),input.size()));
    OK(streams->write(v,"/link","auxiliary",0,side.data(),side.size(),&done));REQUIRE(done==side.size());
    auto check=[&](){
        data.resize(input.size());OK(c->read(v,"/link",0,data.data(),data.size()));REQUIRE(data==input);
        data.resize(side.size());OK(streams->read(v,"/main","AUXILIARY",0,data.data(),data.size(),&done));REQUIRE(done==side.size()&&side==data);
        u64 issues=1;OK(d.v->check(v,0,&issues));REQUIRE(!issues);
    };
    u32 checkpoint=0;
    for(u32 flag:{0x820u,0x220u,0x20u,0x820u,0x20u,0x220u}){
        m.attributes=flag;OK(meta->set(v,"/link",&m));check();
        if(fragmented&&flag!=0x820){
            IfsFsExtentV2 ext[128]{};u32 n=0;
            OK(d.df->map(v,"/main",0,ext,128,&n));REQUIRE(n>2);
            for(u32 i=0;i<n;i++)if(!(ext[i].flags&IFS_FS_EXTENT_HOLE))
                REQUIRE(ext[i].length<=8*cluster);
        }
        if(fragmented){
            std::vector<u8> stripe(55849);
            for(auto&b:stripe)b=bytes();
            OK(c->write(v,"/main",8201,stripe.data(),stripe.size()));
            std::copy(stripe.begin(),stripe.end(),input.begin()+8201);
        }
        u64 offsets[2]={65531,131075};
        OK(meta->set_xattr(v,"/main","system.ntfs_zero_data",offsets,sizeof offsets,0));
        std::fill(input.begin()+offsets[0],input.begin()+offsets[1],0);
        for(u32 at:{4093u,65534u,131069u}){
            u8 patch[17];for(auto&b:patch)b=bytes();
            OK(c->write(v,"/main",at,patch,sizeof patch));
            memcpy(input.data()+at,patch,sizeof patch);
            OK(streams->write(v,"/link","auxiliary",at-3,patch,sizeof patch,&done));REQUIRE(done==sizeof patch);
            memcpy(side.data()+at-3,patch,sizeof patch);
        }
        OK(c->truncate(v,"/main",196611));input.resize(196611);OK(c->truncate(v,"/link",327717));input.resize(327717);
        check();OK(c->unmount(v));OK(c->mount(&ro,&v,&info));check();OK(c->unmount(v));
        if(save){
            auto dump=[&](const char*suffix,const std::vector<u8>&content){
                char name[256];std::snprintf(name,sizeof name,"%s-%u.%s",save,checkpoint,suffix);
                auto f=std::fopen(name,"wbx");REQUIRE(f);
                REQUIRE(std::fwrite(content.data(),1,content.size(),f)==content.size()&&!std::fclose(f));
            };
            dump("img",disk.image);dump("data",input);dump("ads",side);
        }
        ++checkpoint;OK(c->mount(&h,&v,&info));
    }
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    std::printf("NTFS %u sector %u %s six mixed policies, 18 dual-stream writes, sparse zero, shrink, regrowth and cold checks PASS\n",variant,sector,fragmented?"fragmented":"standard");
}
