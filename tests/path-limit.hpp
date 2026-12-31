// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
#include <string>
// The Common V2 path is volume relative. Count the leading slash and
// every separator once, supplementary scalars twice and no terminator.
[[maybe_unused]] static void path_limit(Driver&d,u32 variant,u32 sector){
    Disk disk(sector,32u<<20);auto c=d.c;auto h=disk.host(),ro=disk.host(true);
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    OK(d.v->format(&h,variant,"Long",0));
    for(auto p:{&h,&ro}){p->options_format_id="ntfs";p->options_data="win32names";p->options_bytes=10;}
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;OK(c->mount(&h,&v,&info));
    std::string part="/",parent;
    for(u32 j=0;j<253;j++)part+="文";
    part+="🌏";
    for(u32 j=0;j<127;j++){
        parent+=part;
        OK(c->create(v,parent.c_str(),IFS_FS_ENTRY_DIRECTORY));
    }
    const std::string limit=parent+"/"+std::string(251,'v')+"🌏",too_long=limit+"x";
    OK(c->create(v,limit.c_str(),IFS_FS_ENTRY_FILE));
    OK(c->write(v,limit.c_str(),0,"last",4));
    OK(c->create(v,"/short",IFS_FS_ENTRY_FILE));
    auto before=disk.io.writes;
    REQUIRE(c->create(v,too_long.c_str(),IFS_FS_ENTRY_FILE)==IFS_FS_INVALID);
    REQUIRE(c->rename(v,"/short",too_long.c_str())==IFS_FS_INVALID);
    REQUIRE(m->hardlink(v,"/short",too_long.c_str())==IFS_FS_INVALID);
    REQUIRE(c->write(v,too_long.c_str(),0,"x",1)==IFS_FS_INVALID);
    REQUIRE(disk.io.writes==before);
    OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
    char data[4];OK(c->read(v,limit.c_str(),0,data,4));REQUIRE(!std::memcmp(data,"last",4));
    REQUIRE(c->read(v,too_long.c_str(),0,data,4)==IFS_FS_INVALID);
    u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
    OK(c->unmount(v));REQUIRE(!disk.allocated&&disk.io.writes==before);
    for(auto value:{"win32names=","win32names=0","win32names=-2","win32names=32767",
                    "win32names=004","win32names=9x","win32names=42949672961"}){
        h.options_data=value;h.options_bytes=std::strlen(value);
        REQUIRE(c->mount(&h,&v,&info)!=IFS_FS_OK&&!disk.allocated&&disk.io.writes==before);
    }
    h.options_data="win32names=6";h.options_bytes=12;
    OK(c->mount(&h,&v,&info));
    OK(c->read(v,"/short",0,data,0));REQUIRE(c->read(v,"/longer",0,data,1)==IFS_FS_INVALID);
    REQUIRE(c->create(v,"/longer",IFS_FS_ENTRY_FILE)==IFS_FS_INVALID);
    REQUIRE(disk.io.writes==before);OK(c->unmount(v));
    std::printf("NTFS %u sector %u 32766 UTF-16 units, cold read and 32767 refusal PASS\n",variant,sector);
}

// The Windows guest adds six UTF-16 units for the extended drive prefix.
[[maybe_unused]] static void drive_limit(Driver&d,Disk&disk){
    auto h=disk.host();auto c=d.c;
    h.options_format_id="ntfs";h.options_data="win32names=32760";h.options_bytes=16;
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;OK(c->mount(&h,&v,&info));
    const auto part="/"+std::string(255,'p');std::string path;
    for(u32 j=0;j<127;j++){
        path+=part;OK(c->create(v,path.c_str(),IFS_FS_ENTRY_DIRECTORY));
    }
    const std::string control=path+"/"+std::string(185,'a');
    REQUIRE(control.size()==32698);
    OK(c->create(v,control.c_str(),IFS_FS_ENTRY_FILE));OK(c->write(v,control.c_str(),0,"drive",5));
    path+="/"+std::string(247,'v');REQUIRE(path.size()==32760);
    OK(c->create(v,path.c_str(),IFS_FS_ENTRY_FILE));OK(c->write(v,path.c_str(),0,"limit",5));
    char buf[5];OK(c->read(v,control.c_str(),0,buf,5));REQUIRE(!std::memcmp(buf,"drive",5));
    OK(c->read(v,path.c_str(),0,buf,5));REQUIRE(!std::memcmp(buf,"limit",5));
    const auto writes=disk.io.writes;
    REQUIRE(c->create(v,(path+"x").c_str(),IFS_FS_ENTRY_FILE)==IFS_FS_INVALID&&disk.io.writes==writes);
    u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    std::puts("NTFS extended drive prefix and 32760-unit path PASS");
}
