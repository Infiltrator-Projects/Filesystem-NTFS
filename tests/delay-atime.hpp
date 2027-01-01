// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
static void delayed_time(Driver&d,Disk&disk){
    auto c=d.c;auto rw=disk.host(),ro=disk.host(true);
    auto f=(const IfsFsHandlesV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_HANDLES);
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    constexpr int64_t at=1760000000000000900LL;
    rw.realtime_ns=[](void*)->u64{return at+71;};
    rw.options_format_id="ntfs";rw.options_data="delayatime";rw.options_bytes=10;
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr,*a=nullptr,*b=nullptr;
    OK(c->mount(&rw,&v,&info));
    const char*path="/clock-start",*alias="/clock-alias",*after="/clock-new";
    OK(c->create(v,path,IFS_FS_ENTRY_FILE));OK(c->write(v,path,0,"X",1));
    OK(m->hardlink(v,path,alias));
    IfsFsMetadataV2 value{};value.structure_bytes=sizeof value;
    auto set=[&](int64_t ns){
        value.mask=IFS_FS_METADATA_ACCESSED;value.accessed_ns=ns;OK(m->set(v,alias,&value));
    };
    auto check=[&](const char*name,int64_t ns){
        OK(m->get(v,name,&value));REQUIRE(value.accessed_ns==ns&&(value.mask&IFS_FS_METADATA_ACCESSED));
    };
    set(0);OK(f->open(v,path,IFS_FS_OPEN_READ,&a));OK(f->open(v,alias,IFS_FS_OPEN_READ,&b));
    auto read=[&](void*token){
        u32 n=0;char ch=0;OK(f->pread(v,token,0,&ch,1,&n));REQUIRE(ch=='X'&&n==1);
    };
    auto before=disk.io.writes;read(a);read(a);OK(f->close(v,a));check(alias,0);
    REQUIRE(before==disk.io.writes);OK(c->rename(v,path,after));
    OK(f->sync(v,b,IFS_FS_SYNC_DATA_ONLY));check(after,0);
    disk.cancelled=true;REQUIRE(f->close(v,b)==IFS_FS_BUSY);disk.cancelled=false;
    OK(f->close(v,b));check(after,at);check(alias,at);
    set(0);OK(f->open(v,after,IFS_FS_OPEN_READ,&a));read(a);
    OK(f->sync(v,a,0));check(alias,at);
    read(a);set(100);OK(f->close(v,a));check(after,100);
    OK(f->open(v,after,IFS_FS_OPEN_READ,&a));read(a);
    OK(d.v->sync(v));check(alias,at);before=disk.io.writes;
    OK(f->close(v,a));REQUIRE(before==disk.io.writes);
    OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
    check(after,at);check(alias,at);OK(c->unmount(v));REQUIRE(!disk.allocated);
    std::printf("NTFS delayed access, two handles, alias, rename, explicit override, sync and close PASS\n");
}
