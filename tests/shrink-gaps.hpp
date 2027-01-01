// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
// Force every destination to be smaller than each stored stream. No
// external image, raw bitmap manipulation or allocation hints are used.
static void shrink_gaps(Driver&d,u32 sector,u32 variant){
    constexpr u64 dest=12ull<<20,unit=4096;
    Disk disk(sector,16ull<<20);auto h=disk.host(),ro=disk.host(true);
    auto c=d.c;auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    auto streams=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_STREAMS);
    Info info{sizeof info};void*v=nullptr;
    OK(d.v->format(&h,variant,"Split",0));OK(c->mount(&h,&v,&info));
    for(auto name:{"/fence","/fill","/dense","/holes","/packed"})OK(c->create(v,name,IFS_FS_ENTRY_FILE));
    IfsFsMetadataV2 a{};a.structure_bytes=sizeof a;a.mask=IFS_FS_METADATA_ATTRIBUTES;a.attributes=0x220;
    OK(m->set(v,"/fence",&a));OK(m->set(v,"/holes",&a));a.attributes=0x820;OK(m->set(v,"/packed",&a));
    std::vector<u8> fence(24*8*unit,0x5b);
    OK(c->write(v,"/fence",0,fence.data(),fence.size()));
    u64 reserve=0;
    for(u64 pos=0;pos<dest-unit;){
        IfsFsAllocationRangeV2 gap{};u32 n=0;
        OK(d.space->map(v,pos,&gap,1,&n));REQUIRE(n==1&&gap.length);
        if(gap.state==IFS_FS_SPACE_FREE)reserve+=std::min(gap.length,dest-unit-pos);
        pos+=gap.length;
    }
    OK(m->set_xattr(v,"/fill","system.ntfs_allocation_size",&reserve,8,0));
    std::vector<u8> data(94213),side(65547),back(data.size());
    u32 random=73571,done=0;
    for(auto&b:data){random=random*1664525+1013904223;b=u8(random>>24);}
    for(auto&b:side){random=random*1664525+1013904223;b=u8(random>>24);}
    for(auto path:{"/dense","/holes","/packed"})OK(c->write(v,path,!std::strcmp(path,"/holes")?65536:0,data.data(),data.size()));
    OK(streams->write(v,"/dense","other",0,side.data(),side.size(),&done));REQUIRE(done==side.size());
    IfsFsExtentV2 ext[64]{};u32 count=0;OK(d.df->map(v,"/dense",0,ext,64,&count));
    REQUIRE(count&&ext[0].physical_offset>=dest);
    for(u64 j=0;j<24;j++){
        u64 span[]={8*j*unit,(8*j+7)*unit};
        OK(m->set_xattr(v,"/fence","system.ntfs_zero_data",span,sizeof span,0));
        std::memset(fence.data()+span[0],0,7*unit);
    }
    OK(c->unmount(v));const auto saved=disk.image;
    auto verify=[&](u64 volume){
        ro.volume_bytes=volume;OK(c->mount(&ro,&v,&info));
        REQUIRE(info.total_bytes==volume-sector);
        for(auto path:{"/dense","/holes","/packed"}){
            OK(c->read(v,path,!std::strcmp(path,"/holes")?65536:0,back.data(),back.size()));REQUIRE(back==data);
        }
        std::vector<u8> mirror(fence.size());OK(c->read(v,"/fence",0,mirror.data(),mirror.size()));REQUIRE(mirror==fence);
        OK(streams->read(v,"/dense","other",0,mirror.data(),side.size(),&done));
        REQUIRE(done==side.size()&&!std::memcmp(side.data(),mirror.data(),done));
        OK(c->read(v,"/holes",0,mirror.data(),65536));for(u32 i=0;i<65536;i++)REQUIRE(!mirror[i]);
        if(volume==dest){
            OK(d.df->map(v,"/dense",0,ext,64,&count));REQUIRE(count>=4);
            for(u32 i=0;i<count;i++)REQUIRE(ext[i].physical_offset+ext[i].length<dest);
        }
        u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);OK(c->unmount(v));REQUIRE(!disk.allocated);
    };
    OK(c->mount(&h,&v,&info));disk.io={};OK(d.v->resize(v,dest,0));
    const auto counts=disk.io;OK(c->unmount(v));verify(dest);
    for(bool write:{false,true})for(u64 j=1;j<=(write?counts.writes:counts.flushes);j++){
        disk.image=saved;OK(c->mount(&h,&v,&info));disk.io={};
        (write?disk.fail_write:disk.fail_flush)=j;
        REQUIRE(d.v->resize(v,dest,0)==IFS_FS_IO_ERROR);
        disk.fail_write=disk.fail_flush=0;OK(c->unmount(v));verify(h.volume_bytes);
    }
    std::printf("NTFS %u sector %u fragmented shrink, sparse, compressed and ADS, %llu failure points PASS\n",
                variant,sector,(unsigned long long)(counts.writes+counts.flushes));
}
