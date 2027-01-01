// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
// Size-only logging for an ordinary nonresident DATA run. No bitmap
// changes are allowed and regrowth must never reveal the old suffix.
static void log_allocation(Driver&d,Disk&disk){
    auto c=d.c;auto rw=disk.host(),logged=rw,ro=disk.host(true);
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    auto ads=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_STREAMS);
    logged.options_format_id="ntfs";logged.options_data="logresident";logged.options_bytes=11;
    void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
    const char*file="/storage/bulk",*link="/aliases/second";
    const auto space="system.ntfs_allocation_size",vdl="system.ntfs_valid_data_length";
    const u64 reserve=32768;const u32 original=12288,shorter=4097,longer=29001;
    std::vector<u8> seed(original,0x51);
    OK(c->mount(&rw,&v,&info));
    OK(c->create(v,"/storage",IFS_FS_ENTRY_DIRECTORY));
    OK(c->create(v,"/aliases",IFS_FS_ENTRY_DIRECTORY));
    OK(c->create(v,file,IFS_FS_ENTRY_FILE));
    OK(c->write(v,file,0,seed.data(),original));
    OK(m->set_xattr(v,file,space,&reserve,8,0));OK(m->hardlink(v,file,link));
    u32 got=0;OK(ads->write(v,link,"check",0,"side",4,&got));REQUIRE(got==4);
    OK(c->unmount(v));const auto before=disk.image;
    auto verify=[&](u32 size,u32 valid,u32 kept=UINT32_MAX){
        OK(c->mount(&ro,&v,&info));
        for(auto path:{file,link}){
            Entry e{};e.structure_bytes=sizeof e;OK(c->stat(v,path,&e));REQUIRE(e.size_bytes==size);
            u64 value=0;OK(m->get_xattr(v,path,space,&value,8,&got));REQUIRE(got==8&&value==reserve);
            OK(m->get_xattr(v,path,vdl,&value,8,&got));REQUIRE(got==8&&value==valid);
            std::vector<u8> out(size,0xcc);
            if(size)OK(c->read(v,path,0,out.data(),size));
            for(u32 i=0;i<size;i++)REQUIRE(out[i]==(i<valid&&i<kept?0x51:0));
            char keep[4];OK(ads->read(v,path,"check",0,keep,4,&got));REQUIRE(got==4&&!std::memcmp(keep,"side",4));
        }
        u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    };
    verify(original,original);
    OK(c->mount(&ro,&v,&info));
    IfsFsExtentV2 map[16]{};u32 extent_count=0;u64 physical=0;
    OK(d.df->map(v,file,0,map,16,&extent_count));
    for(u32 j=0;j<extent_count;j++){
        const auto&part=map[j];
        if(part.logical_offset<=shorter&&shorter<part.logical_offset+part.length)
            physical=part.physical_offset+shorter-part.logical_offset;
    }
    REQUIRE(physical&&physical<disk.image.size()&&disk.image[physical]==0x51);
    OK(c->unmount(v));
    OK(c->mount(&logged,&v,&info));
    auto writes=disk.io.writes,flushes=disk.io.flushes;
    REQUIRE(c->truncate(v,link,reserve+1)==IFS_FS_UNSUPPORTED);
    REQUIRE(c->write(v,file,17,"no",2)==IFS_FS_UNSUPPORTED);
    REQUIRE(disk.io.writes==writes&&disk.io.flushes==flushes);
    OK(c->truncate(v,link,shorter));
    writes=disk.io.writes-writes;flushes=disk.io.flushes-flushes;
    REQUIRE(writes==11&&flushes==9);OK(c->unmount(v));verify(shorter,shorter);
    for(u32 target:{shorter,longer})for(bool flush:{false,true}){
        for(u64 j=1;j<=(flush?flushes:writes);j++){
            disk.image=before;OK(c->mount(&logged,&v,&info));
            if(flush)disk.fail_flush=disk.io.flushes+j;
            else disk.fail_write=disk.io.writes+j;
            REQUIRE(c->truncate(v,link,target)==IFS_FS_IO_ERROR);
            REQUIRE(c->unmount(v)==IFS_FS_IO_ERROR&&!disk.allocated);
            disk.fail_write=disk.fail_flush=0;
            const bool committed=j>(flush?1u:2u),completed=flush&&j==flushes;
            if(!committed)REQUIRE(disk.image==before);
            if(committed&&!completed)REQUIRE(c->mount(&ro,&v,&info)==IFS_FS_BUSY&&!v);
            OK(c->mount(&rw,&v,&info));u64 done=0;OK(d.v->repair(v,0,&done));
            REQUIRE(bool(done)==(committed&&!completed));OK(c->unmount(v));
            verify(committed?target:original,committed&&target==shorter?shorter:original);
        }
    }
    disk.image=before;OK(c->mount(&logged,&v,&info));OK(c->truncate(v,file,0));
    OK(c->unmount(v));verify(0,0);
    OK(c->mount(&logged,&v,&info));OK(c->truncate(v,link,reserve));
    OK(c->unmount(v));verify(reserve,0);
    disk.image=before;OK(c->mount(&logged,&v,&info));OK(c->truncate(v,link,shorter));
    OK(c->truncate(v,file,longer));OK(c->unmount(v));verify(longer,shorter);
    std::puts("Logged nonresident allocation, VDL, EOF, hard links, zero regrowth and 40 cold interruptions PASS");
    const auto hidden=disk.image;
    const u64 target=12003;
    auto advance=[&](u64 length){return m->set_xattr(v,link,vdl,&length,8,0);};
    OK(c->mount(&logged,&v,&info));
    REQUIRE(disk.image[physical]==0x51);
    const auto begin=disk.io;
    for(u64 bad:{u64(0),u64(shorter-1),u64(shorter),u64(longer+1),UINT64_MAX})
        REQUIRE(advance(bad)==IFS_FS_INVALID);
    REQUIRE(m->set_xattr(v,file,vdl,&target,4,0)==IFS_FS_INVALID);
    REQUIRE(disk.io.writes==begin.writes&&disk.io.flushes==begin.flushes);
    OK(advance(target));REQUIRE(!disk.image[physical]);
    const auto total_writes=disk.io.writes-begin.writes,total_flushes=disk.io.flushes-begin.flushes;
    REQUIRE(total_writes>writes&&total_flushes==flushes+1);
    OK(c->unmount(v));verify(longer,target,shorter);
    OK(c->mount(&logged,&v,&info));OK(advance(longer));OK(c->unmount(v));
    verify(longer,longer,shorter);
    // A valid-range operation flushes cleared storage before its log
    // page. Every failure leaves the old or new VDL, never a live tail.
    for(bool flush:{false,true})for(u64 j=1;j<=(flush?total_flushes:total_writes);j++){
        disk.image=hidden;OK(c->mount(&logged,&v,&info));
        if(flush)disk.fail_flush=disk.io.flushes+j;
        else disk.fail_write=disk.io.writes+j;
        REQUIRE(advance(target)==IFS_FS_IO_ERROR);
        REQUIRE(c->unmount(v)==IFS_FS_IO_ERROR&&!disk.allocated);
        disk.fail_write=disk.fail_flush=0;
        const bool committed=j>(flush?2:total_writes-writes+2);
        if(flush&&j==3){
            // A committed, incomplete history is insufficient when the
            // physical interval no longer matches its durable zeros.
            const u64 issued=disk.io.writes;
            REQUIRE(!disk.image[physical]);disk.image[physical]=0x71;
            REQUIRE(c->mount(&rw,&v,&info)!=0&&!v&&!disk.allocated&&disk.io.writes==issued);
            disk.image[physical]=0;
        }
        OK(c->mount(&rw,&v,&info));u64 done=0;OK(d.v->repair(v,0,&done));
        REQUIRE(bool(done)==(committed&&!(flush&&j==total_flushes)));
        OK(c->unmount(v));verify(longer,committed?target:shorter,shorter);
    }
    std::printf("Logged VDL advance, physical zero verification, altered storage refusal and %llu cold interruptions PASS\n",
                (unsigned long long)(total_writes+total_flushes));
}
