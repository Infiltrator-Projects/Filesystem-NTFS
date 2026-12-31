// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
// Start from a real Windows checkpoint. Keep the final image for the
// independent native remount and file-content checks in windows-vhd.ps1.
static void log_write(Driver&d,Disk&disk){
    auto c=d.c;auto rw=disk.host(),ro=disk.host(true),logged=disk.host();
    auto streams=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_STREAMS);REQUIRE(streams);
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    const char*name="/ledger";
    OK(c->mount(&rw,&v,&info));OK(c->create(v,name,IFS_FS_ENTRY_FILE));
    OK(c->write(v,name,0,"before!!",8));u32 got=0;
    OK(streams->write(v,name,"detail",0,"previous",8,&got));REQUIRE(got==8);
    OK(c->unmount(v));
    logged.options_format_id="ntfs";logged.options_data="logresident";logged.options_bytes=11;
    const auto prior=disk.image;
    OK(c->mount(&logged,&v,&info));
    auto writes=disk.io.writes,flushed=disk.io.flushes;
    REQUIRE(c->write(v,name,8,"x",1)==IFS_FS_UNSUPPORTED);
    REQUIRE(streams->write(v,name,"absent",0,"a",1,&got)==IFS_FS_UNSUPPORTED&&!got);
    REQUIRE(disk.io.writes==writes);
    OK(c->write(v,name,0,"journal!",8));
    auto barriers=disk.io.flushes-flushed,total=disk.io.writes-writes;
    std::printf("Resident WAL %llu barriers, %llu writes\n",(unsigned long long)barriers,(unsigned long long)total);
    REQUIRE(barriers==9&&total==9);
    OK(c->unmount(v));
    for(bool flush:{true,false})for(u64 fail=1;fail<=barriers;fail++){
        disk.image=prior;OK(c->mount(&logged,&v,&info));
        if(flush)disk.fail_flush=disk.io.flushes+fail;
        else disk.fail_write=disk.io.writes+fail;
        REQUIRE(c->write(v,name,0,"journal!",8)==IFS_FS_IO_ERROR);
        REQUIRE(c->unmount(v)==IFS_FS_IO_ERROR&&!disk.allocated);
        disk.fail_flush=disk.fail_write=0;
        if((flush&&fail==1)||(!flush&&fail<=2))REQUIRE(disk.image==prior);
        const bool committed=fail>(flush?1u:2u);
        const bool complete=flush&&fail==barriers;
        if(committed&&!complete)REQUIRE(c->mount(&ro,&v,&info)==IFS_FS_BUSY&&!v);
        OK(c->mount(&rw,&v,&info));u64 done=0;
        OK(d.v->repair(v,0,&done));REQUIRE(done==u64(committed&&!complete));OK(c->unmount(v));
        OK(c->mount(&ro,&v,&info));char value[8]{};OK(c->read(v,name,0,value,8));
        REQUIRE(!std::memcmp(value,committed?"journal!":"before!!",8));
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    disk.image=prior;OK(c->mount(&logged,&v,&info));
    OK(c->write(v,name,0,"journal!",8));
    OK(streams->write(v,name,"detail",0,"recorded",8,&got));REQUIRE(got==8);
    OK(c->write(v,name,7,".",1));OK(c->unmount(v));
    OK(c->mount(&ro,&v,&info));char out[8]{};
    OK(c->read(v,name,0,out,8));REQUIRE(!std::memcmp(out,"journal.",8));
    OK(streams->read(v,name,"detail",0,out,8,&got));REQUIRE(got==8&&!std::memcmp(out,"recorded",8));
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    std::puts("Native resident WAL, named stream, repeated commits and 18 interrupted writes or barriers PASS");
}
