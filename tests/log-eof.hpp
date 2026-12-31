// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
// One DATA attribute and two different $I30 roots must reach the same
// final length. Interrupt both the file writes and the restart sequence.
static void log_eof(Driver&d,Disk&disk){
    auto c=d.c;auto rw=disk.host(),logged=rw,ro=disk.host(true);
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    auto streams=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_STREAMS);
    REQUIRE(m&&streams);
    logged.options_format_id="ntfs";logged.options_data="logresident";logged.options_bytes=11;
    void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
    const char*file="/box/logfile",*link="/links/alias";
    OK(c->mount(&rw,&v,&info));OK(c->create(v,"/box",IFS_FS_ENTRY_DIRECTORY));
    OK(c->create(v,"/links",IFS_FS_ENTRY_DIRECTORY));
    OK(c->create(v,file,IFS_FS_ENTRY_FILE));OK(c->write(v,file,0,"orig",4));
    OK(m->hardlink(v,file,link));u32 got=0;
    OK(streams->write(v,file,"keep",0,"kept",4,&got));REQUIRE(got==4);
    OK(c->unmount(v));
    const auto before=disk.image;
    auto verify=[&](const char*expected,u32 length){
        OK(c->mount(&ro,&v,&info));
        for(auto path:{file,link}){
            Entry e{};e.structure_bytes=sizeof e;OK(c->stat(v,path,&e));REQUIRE(e.size_bytes==length);
            char out[32]{};
            if(length){OK(c->read(v,path,0,out,length));REQUIRE(!std::memcmp(out,expected,length));}
            OK(streams->read(v,path,"keep",0,out,4,&got));REQUIRE(got==4&&!std::memcmp(out,"kept",4));
        }
        u64 errors=99;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    };
    OK(c->mount(&logged,&v,&info));
    const u64 start=disk.io.writes,initial=disk.io.flushes;
    REQUIRE(c->truncate(v,link,8192)==IFS_FS_UNSUPPORTED&&disk.io.writes==start);
    OK(c->write(v,file,9,"new",3));
    const auto writes=disk.io.writes-start,flushes=disk.io.flushes-initial;
    REQUIRE(writes==11&&flushes==9);OK(c->unmount(v));verify("orig\0\0\0\0\0new",12);
    for(u32 kind=0;kind<3;kind++)for(bool flush:{true,false}){
        for(u64 j=1;j<=(flush?flushes:writes);j++){
            disk.image=before;OK(c->mount(&logged,&v,&info));
            if(flush)disk.fail_flush=disk.io.flushes+j;
            else disk.fail_write=disk.io.writes+j;
            int rc=kind?c->truncate(v,link,kind==1?2:10):c->write(v,file,9,"new",3);
            REQUIRE(rc==IFS_FS_IO_ERROR&&c->unmount(v)==IFS_FS_IO_ERROR&&!disk.allocated);
            disk.fail_write=disk.fail_flush=0;
            const bool committed=j>(flush?1u:2u),completed=flush&&j==flushes;
            if(!committed)REQUIRE(disk.image==before);
            if(committed&&!completed)REQUIRE(c->mount(&ro,&v,&info)==IFS_FS_BUSY&&!v);
            OK(c->mount(&rw,&v,&info));u64 done=0;OK(d.v->repair(v,0,&done));
            REQUIRE(bool(done)==(committed&&!completed));OK(c->unmount(v));
            if(!committed)verify("orig",4);
            else if(kind==0)verify("orig\0\0\0\0\0new",12);
            else if(kind==1)verify("or",2);
            else verify("orig\0\0\0\0\0\0",10);
        }
    }
    disk.image=before;OK(c->mount(&logged,&v,&info));
    OK(c->truncate(v,link,0));OK(c->unmount(v));verify("",0);
    OK(c->mount(&logged,&v,&info));OK(c->write(v,file,0,"abcdef",6));
    OK(c->truncate(v,link,3));OK(c->write(v,link,3,"-logged",7));OK(c->unmount(v));
    verify("abc-logged",10);
    std::puts("Logged resident growth and truncation, two directory roots, named data and 60 cold interruptions PASS");
}
