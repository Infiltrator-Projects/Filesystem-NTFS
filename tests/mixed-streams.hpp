// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
#include <algorithm>
static void mixed_streams(Driver&d,u32 sector,u32 variant){
    Disk disk(sector,32u<<20);
    auto h=disk.host();auto ro=disk.host(true);auto c=d.c;
    auto meta=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    auto streams=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_STREAMS);
    OK(d.v->format(&h,variant,"Mixed",0));
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    OK(c->mount(&h,&v,&info));OK(c->create(v,"/main",IFS_FS_ENTRY_FILE));
    OK(meta->hardlink(v,"/main","/link"));
    u32 random=1234567,done=0;
    auto bytes=[&](){random=random*1664525u+1013904223u;return u8(random>>24);};
    std::vector<u8> input(327717),side(135193),data;
    for(u32 i=0;i<input.size();i++)input[i]=(i<65536||i>262141)?bytes():(i>131072&&i<196608)?'p':0;
    for(u32 i=0;i<side.size();i++)side[i]=i<65532?'A':bytes();
    OK(c->write(v,"/main",0,input.data(),input.size()));
    OK(streams->write(v,"/link","auxiliary",0,side.data(),side.size(),&done));REQUIRE(done==side.size());
    auto check=[&](){
        data.resize(input.size());OK(c->read(v,"/link",0,data.data(),data.size()));REQUIRE(data==input);
        data.resize(side.size());OK(streams->read(v,"/main","AUXILIARY",0,data.data(),data.size(),&done));REQUIRE(done==side.size()&&side==data);
        u64 issues=1;OK(d.v->check(v,0,&issues));REQUIRE(!issues);
    };
    IfsFsMetadataV2 m{};m.structure_bytes=sizeof m;m.mask=IFS_FS_METADATA_ATTRIBUTES;
    for(u32 flag:{0x820u,0x220u,0x20u,0x820u,0x20u,0x220u}){
        m.attributes=flag;OK(meta->set(v,"/link",&m));check();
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
        check();OK(c->unmount(v));OK(c->mount(&ro,&v,&info));check();OK(c->unmount(v));OK(c->mount(&h,&v,&info));
    }
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    std::printf("NTFS %u sector %u six mixed policies, 18 dual-stream writes, sparse zero, shrink, regrowth and cold checks PASS\n",variant,sector);
}
