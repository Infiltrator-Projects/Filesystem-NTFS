// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
// A real medium is never damaged. Fail reads at nominated sectors in
// a disposable image and reject writes overlapping either defect.
struct DefectDisk:Disk {
    using Disk::Disk;
    u64 bad[3]={UINT64_MAX,UINT64_MAX,UINT64_MAX};
    u32 matches=0,stop_after=0;
    Host fixture(bool ro=false){
        auto h=host(ro);
        h.read_at=[](void*ctx,u64 pos,void*out,u32 len){
            auto&d=*static_cast<DefectDisk*>(static_cast<Disk*>(ctx));
            REQUIRE(d.valid(pos,len)&&out);++d.io.reads;
            for(u64 spot:d.bad)if(spot>=pos&&spot<pos+len&&(!d.stop_after||d.matches<d.stop_after)){
                ++d.matches;return -1;
            }
            std::memcpy(out,d.image.data()+pos,len);return 0;
        };
        if(!ro)h.write_at=[](void*ctx,u64 pos,const void*in,u32 len){
            auto&d=*static_cast<DefectDisk*>(static_cast<Disk*>(ctx));
            REQUIRE(d.valid(pos,len)&&in);
            for(u64 spot:d.bad)REQUIRE(spot<pos||spot>=pos+len);
            if(++d.io.writes==d.fail_write)return -1;
            std::memcpy(d.image.data()+pos,in,len);return 0;
        };
        return h;
    }
};
static void exercise_defects(Driver&d,DefectDisk&disk,u32 variant,bool interrupt=true,bool across=false){
    auto h=disk.fixture(),ro=disk.fixture(true);
    auto c=d.c;auto ops=d.v;
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    OK(c->mount(&h,&v,&info));u64 changes=0;
    const u64 cluster=info.block_bytes;
    if(interrupt){
        OK(c->create(v,"/live",IFS_FS_ENTRY_FILE));
        std::vector<u8> bytes(8192,55),result(8192);
        OK(c->write(v,"/live",0,bytes.data(),bytes.size()));
        IfsFsExtentV2 ext[4]{};u32 n=0;
        OK(d.df->map(v,"/live",0,ext,4,&n));REQUIRE(n&&ext[0].physical_offset);
        disk.bad[0]=ext[0].physical_offset;
        const auto before=disk.io.writes;
        OK(ops->scrub(v,2,&changes));REQUIRE(!changes);
        OK(ops->repair(v,2,&changes));REQUIRE(!changes&&disk.io.writes==before);
        disk.bad[0]=UINT64_MAX;
        OK(c->read(v,"/live",0,result.data(),result.size()));REQUIRE(bytes==result);
    }
    u64 free_at=0;
    auto map=[&](u64 pos){
        IfsFsAllocationRangeV2 a{};u32 n=0;
        OK(d.space->map(v,pos,&a,1,&n));REQUIRE(n==1&&a.length);return a;
    };
    const u64 start=across?(cluster*8-3)*cluster:0;
    for(u64 pos=start;pos<info.total_bytes;){
        auto a=map(pos);
        if(a.state==IFS_FS_SPACE_FREE&&a.length>=8*cluster){free_at=pos;break;}
        pos+=a.length;
    }
    REQUIRE(free_at&&!(free_at%cluster)&&(!across||free_at==start));
    const auto saved=disk.image;
    const auto writes=disk.io.writes;
    disk.bad[0]=free_at+2*cluster-disk.sector;
    disk.bad[1]=free_at+2*cluster;
    disk.bad[2]=free_at+5*cluster;
    // A transient fault, even one lasting through the first scan,
    // cannot cause an allocation or a partially published bad list.
    disk.stop_after=1;
    REQUIRE(ops->repair(v,2,&changes)==IFS_FS_IO_ERROR&&!changes);
    disk.matches=0;disk.stop_after=0;
    REQUIRE(ops->scrub(v,2,&changes)==IFS_FS_IO_ERROR&&changes==3);
    disk.stop_after=disk.matches;disk.matches=0;
    REQUIRE(ops->repair(v,2,&changes)==IFS_FS_IO_ERROR&&!changes);
    REQUIRE(disk.io.writes==writes&&disk.image==saved);
    disk.stop_after=0;
    OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
    REQUIRE(ops->repair(v,2,&changes)==IFS_FS_ACCESS&&!changes);
    REQUIRE(ops->scrub(v,2,&changes)==IFS_FS_IO_ERROR&&changes==3);
    OK(c->unmount(v));OK(c->mount(&h,&v,&info));
    const auto flushes=disk.io.flushes;
    OK(ops->repair(v,2,&changes));REQUIRE(changes==3);
    const auto nw=disk.io.writes-writes,nf=disk.io.flushes-flushes;
    REQUIRE(nw&&nf);const auto final=disk.image;
    OK(ops->repair(v,2,&changes));REQUIRE(!changes&&disk.io.writes==writes+nw);
    OK(c->unmount(v));OK(c->mount(&ro,&v,&info));OK(ops->check(v,0,&changes));
    OK(ops->scrub(v,2,&changes));REQUIRE(!changes);
    REQUIRE(ops->scrub(v,0,&changes)==IFS_FS_IO_ERROR&&changes);
    for(u32 i=0;i<8;i++)REQUIRE(map(free_at+i*cluster).state==
        (i==1||i==2||i==5?IFS_FS_SPACE_ALLOCATED:IFS_FS_SPACE_FREE));
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    if(interrupt&&variant==1){
        for(u64 j=0;j<nw+nf;j++){
            disk.image=saved;OK(c->mount(&h,&v,&info));
            if(j<nw)disk.fail_write=disk.io.writes+j+1;
            else disk.fail_flush=disk.io.flushes+j-nw+1;
            REQUIRE(ops->repair(v,2,&changes)==IFS_FS_IO_ERROR&&!changes);
            disk.fail_flush=disk.fail_write=0;
            REQUIRE(disk.image==saved);OK(c->unmount(v));REQUIRE(!disk.allocated);
            OK(c->mount(&ro,&v,&info));OK(ops->check(v,0,&changes));OK(c->unmount(v));
        }
    }
    // Previously pinned runs must survive the addition of another run.
    disk.image=final;disk.bad[0]=free_at+3*cluster;
    OK(c->mount(&h,&v,&info));OK(ops->repair(v,2,&changes));REQUIRE(changes==1);
    OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
    for(u32 i:{1u,2u,3u,5u})REQUIRE(map(free_at+i*cluster).state==IFS_FS_SPACE_ALLOCATED);
    OK(ops->check(v,0,&changes));OK(c->unmount(v));REQUIRE(!disk.allocated);
    std::printf("NTFS %u sector %u repeated free defects, transient refusal and preserved bad runs PASS\n",variant,disk.sector);
}
