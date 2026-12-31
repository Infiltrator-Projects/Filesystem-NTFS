// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
#include <string>
static void windows_names(Driver&d,Disk&disk,u32 variant){
    auto h=disk.host(),ro=disk.host(true);auto c=d.c;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    h.options_format_id="ntfs";h.options_data="win32names";h.options_bytes=10;
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    OK(c->mount(&h,&v,&info));OK(c->create(v,"/names",IFS_FS_ENTRY_DIRECTORY));
    const char*path="/names/control",*alias="/names/companion";
    OK(c->create(v,path,IFS_FS_ENTRY_FILE));OK(c->write(v,path,0,"flags",5));
    OK(m->hardlink(v,path,alias));
    auto before=disk.io.writes;
    for(auto leaf:{"AUX","Con","prn.doc","nUL.bin.txt","CoM1","lPt9.zip","LPT².doc","com³",
                   "Lpt¹.test","con  .txt","bad ","dot.","..","bad*","bad:stream","bad\\component"}){
        std::string name=std::string("/names/")+leaf;
        REQUIRE(c->create(v,name.c_str(),IFS_FS_ENTRY_FILE)==IFS_FS_INVALID);
        REQUIRE(c->rename(v,path,name.c_str())==IFS_FS_INVALID);
        REQUIRE(m->hardlink(v,path,name.c_str())==IFS_FS_INVALID);
        REQUIRE(disk.io.writes==before);
    }
    for(auto leaf:{"CONX","COM10","LPT0","NUL-1",".AUX","x.y.z"}){
        std::string name=std::string("/names/")+leaf;
        OK(c->create(v,name.c_str(),IFS_FS_ENTRY_FILE));OK(c->remove(v,name.c_str()));
    }
    // The last scalar takes two UTF-16 units. A component's byte count
    // alone cannot distinguish the accepted name from the rejected one.
    std::string limit="/names/";
    for(u32 i=0;i<253;i++)limit+="文";
    limit+="🌏";
    OK(c->create(v,limit.c_str(),IFS_FS_ENTRY_FILE));
    OK(c->write(v,limit.c_str(),0,"edge",4));
    before=disk.io.writes;
    REQUIRE(c->create(v,(limit+"x").c_str(),IFS_FS_ENTRY_FILE)==IFS_FS_INVALID);
    REQUIRE(disk.io.writes==before);
    IfsFsMetadataV2 meta{};meta.structure_bytes=sizeof meta;meta.mask=IFS_FS_METADATA_ATTRIBUTES;
    meta.attributes=0x120;
    REQUIRE(m->set(v,"/names",&meta)==IFS_FS_UNSUPPORTED&&disk.io.writes==before);
    if(variant==12){
        REQUIRE(m->set(v,path,&meta)==IFS_FS_UNSUPPORTED&&disk.io.writes==before);
    }else for(u32 flags:{0x120u,0x1020u,0x20u,0x1120u}){
        meta.attributes=flags;OK(m->set(v,alias,&meta));
        Entry e{};e.structure_bytes=sizeof e;OK(c->stat(v,path,&e));REQUIRE(e.attributes==flags);
    }
    OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
    char data[5];OK(c->read(v,limit.c_str(),0,data,4));REQUIRE(!std::memcmp(data,"edge",4));
    for(auto source:{path,alias}){
        Entry e{};e.structure_bytes=sizeof e;OK(c->stat(v,source,&e));
        REQUIRE(e.attributes==(variant==12?0x20u:0x1120u));
        OK(c->read(v,source,0,data,5));REQUIRE(!std::memcmp(data,"flags",5));
    }
    u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    std::printf("NTFS device names, 255 UTF-16 units, supplementary scalar and file flags variant %u sectors %u PASS\n",variant,disk.sector);
}
