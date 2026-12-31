// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
static void share_delete(Driver&d,Disk&disk){
    auto c=d.c;auto h=disk.host(),ro=disk.host(true);
    auto f=(const IfsFsHandlesV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_HANDLES);
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    void*v=nullptr,*a=nullptr,*b=nullptr,*third=nullptr;
    Info info{};info.structure_bytes=sizeof info;
    h.options_format_id="ntfs";
    auto option=[&](const char*value){h.options_data=value;h.options_bytes=std::strlen(value);};
    option("sharedelete,");REQUIRE(c->mount(&h,&v,&info)==IFS_FS_UNSUPPORTED&&!v);
    option("sharedelete,shortnames");OK(c->mount(&h,&v,&info));
    const char*path="/pending/Long Delete Name.txt";
    const auto rw=IFS_FS_OPEN_READ|IFS_FS_OPEN_WRITE;
    OK(c->create(v,"/pending",IFS_FS_ENTRY_DIRECTORY));OK(c->create(v,"/retire",IFS_FS_ENTRY_DIRECTORY));
    OK(f->open_dir(v,"/pending",&third));REQUIRE(c->remove(v,"/pending")==IFS_FS_BUSY);
    OK(f->close_dir(v,third));third=nullptr;
    OK(f->open(v,path,rw|IFS_FS_OPEN_CREATE,&a));
    u32 count=0;OK(f->pwrite(v,a,0,"data",4,&count));REQUIRE(count==4);
    OK(m->hardlink(v,path,"/retire/copy"));
    u64 id=0;OK(m->get_xattr(v,path,"system.ntfs_file_reference",&id,8,&count));
    char locator[24];std::snprintf(locator,sizeof locator,"fileid:%016llx",(unsigned long long)id);
    OK(f->open(v,locator,rw,&b));
    OK(c->remove(v,"/retire/copy"));Entry e{};e.structure_bytes=sizeof e;
    REQUIRE(c->stat(v,"/retire/copy",&e)==IFS_FS_NOT_FOUND);OK(c->stat(v,path,&e));
    const auto before=disk.image;const auto writes=disk.io.writes;
    OK(c->remove(v,"/pending/LONGDE~1.TXT"));REQUIRE(disk.io.writes==writes);
    REQUIRE(c->remove(v,path)==IFS_FS_BUSY);
    REQUIRE(c->truncate(v,path,0)==IFS_FS_BUSY);
    REQUIRE(c->rename(v,path,"/still")==IFS_FS_BUSY);
    REQUIRE(m->hardlink(v,path,"/newlink")==IFS_FS_BUSY);
    for(auto name:{path,"/pending/LONGDE~1.TXT",static_cast<const char*>(locator)})
        REQUIRE(f->open(v,name,rw,&third)==IFS_FS_BUSY&&!third);
    REQUIRE(disk.image==before);
    // The lease remains usable. Moving the parent must not invalidate
    // the pending request or redirect it to a new file at the old path.
    OK(c->rename(v,"/pending","/shifted"));OK(c->create(v,"/pending",IFS_FS_ENTRY_DIRECTORY));
    OK(c->create(v,path,IFS_FS_ENTRY_FILE));OK(c->write(v,path,0,"safe",4));
    OK(f->pwrite(v,b,0,"kept",4,&count));OK(f->close(v,b));
    char buf[8]{};OK(f->pread(v,a,0,buf,8,&count));REQUIRE(count==4&&!std::memcmp(buf,"kept",4));
    REQUIRE(c->unmount(v)==IFS_FS_BUSY);
    disk.cancelled=true;REQUIRE(f->close(v,a)==IFS_FS_BUSY);disk.cancelled=false;
    OK(f->pread(v,a,0,buf,8,&count));REQUIRE(count==4);
    OK(f->close(v,a));REQUIRE(f->close(v,a)==IFS_FS_INVALID);
    REQUIRE(f->open(v,locator,rw,&third)==IFS_FS_NOT_FOUND&&!third);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    auto final=disk.image;
    disk.image=before;OK(c->mount(&ro,&v,&info));OK(c->read(v,path,0,buf,4));
    REQUIRE(!std::memcmp(buf,"data",4));OK(c->unmount(v));
    disk.image=final;OK(c->mount(&ro,&v,&info));OK(c->read(v,path,0,buf,4));
    REQUIRE(!std::memcmp(buf,"safe",4));
    REQUIRE(c->stat(v,"/shifted/Long Delete Name.txt",&e)==IFS_FS_NOT_FOUND);
    REQUIRE(c->stat(v,"/shifted/LONGDE~1.TXT",&e)==IFS_FS_NOT_FOUND);
    u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    std::puts("NTFS share-delete, hard links, DOS pair, moved parent, retained and cancelled handles PASS");
}
static void link_ceiling(Driver&d,Disk&disk){
    auto c=d.c;auto h=disk.host(),ro=disk.host(true);
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
    OK(c->mount(&h,&v,&info));
    const char*first="/ceiling/first";
    OK(c->create(v,"/ceiling",IFS_FS_ENTRY_DIRECTORY));OK(c->create(v,first,IFS_FS_ENTRY_FILE));
    OK(c->write(v,first,0,"alias",5));
    for(u32 i=1;i<1024;i++){
        char path[32];std::snprintf(path,sizeof path,"/ceiling/n%04u",i);
        OK(m->hardlink(v,first,path));
    }
    auto writes=disk.io.writes;
    REQUIRE(m->hardlink(v,first,"/ceiling/excess")==IFS_FS_ACCESS&&disk.io.writes==writes);
    OK(c->unmount(v));OK(c->mount(&h,&v,&info));
    OK(c->remove(v,"/ceiling/n0512"));OK(m->hardlink(v,first,"/ceiling/last"));
    OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
    u64 ref=0;u32 bytes=0;
    for(auto path:{"/ceiling/first","/ceiling/n0001","/ceiling/n1023","/ceiling/last"}){
        u64 id=0;OK(m->get_xattr(v,path,"system.ntfs_file_reference",&id,8,&bytes));
        REQUIRE(bytes==8&&id&&(!ref||ref==id));ref=id;
        char data[5];OK(c->read(v,path,0,data,5));REQUIRE(!std::memcmp(data,"alias",5));
    }
    u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    std::puts("NTFS 1024 links, excess refused before writing, slot reused and cold check PASS");
}
