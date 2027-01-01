// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
static void posix_names(Driver&d,u32 revision,u32 sector,const char*image=nullptr){
    Disk disk(sector,16ull<<20);auto ordinary=disk.host(),h=disk.host(),ro=disk.host(true);
    auto c=d.c;auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    OK(d.v->format(&ordinary,revision,"Case",0));
    h.options_format_id="ntfs";
    for(auto opt:{"posixnames,win32names","posixnames,shortnames","posixnames,shortnames=932"}){
        h.options_data=opt;h.options_bytes=std::strlen(opt);
        REQUIRE(c->mount(&h,&v,&info)==IFS_FS_UNSUPPORTED&&!v);
    }
    h.options_data="posixnames";h.options_bytes=10;
    OK(c->mount(&h,&v,&info));
    auto put=[&](const char*path,char ch){
        OK(c->create(v,path,IFS_FS_ENTRY_FILE));OK(c->write(v,path,0,&ch,1));
    };
    auto read=[&](const char*path,char ch){
        char value=0;OK(c->read(v,path,0,&value,1));REQUIRE(value==ch);
    };
    OK(c->create(v,"/Names",IFS_FS_ENTRY_DIRECTORY));
    OK(c->create(v,"/names",IFS_FS_ENTRY_DIRECTORY));
    put("/Names/Readme",'A');put("/Names/README",'B');put("/Names/readme",'C');
    put("/names/Readme",'D');put("/Names/été",'E');put("/Names/ÉTÉ",'F');
    put("/Names/last. ",'G');put("/Names/with:colon",'H');
    OK(m->hardlink(v,"/Names/README","/Names/readME"));
    for(u32 i=0;i<50;i++){
        char path[64];std::snprintf(path,sizeof path,"/Names/extra%02u",i);put(path,'X');
    }
    auto before=disk.io.writes;Entry e{};e.structure_bytes=sizeof e;
    REQUIRE(c->stat(v,"/Names/ReADME",&e)==IFS_FS_NOT_FOUND);
    REQUIRE(c->create(v,"/Names/readme",IFS_FS_ENTRY_FILE)==IFS_FS_EXISTS);
    REQUIRE(c->rename(v,"/Names/Readme","/Names/readme")==IFS_FS_EXISTS);
    REQUIRE(c->remove(v,"/Names/READme")==IFS_FS_NOT_FOUND&&disk.io.writes==before);
    OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
    read("/Names/Readme",'A');read("/Names/README",'B');read("/Names/readme",'C');
    read("/names/Readme",'D');read("/Names/été",'E');read("/Names/ÉTÉ",'F');
    REQUIRE(c->stat(v,"/NAMES/Readme",&e)==IFS_FS_UNSUPPORTED);
    REQUIRE(c->stat(v,"/Names/ReADME",&e)==IFS_FS_UNSUPPORTED);
    OK(c->unmount(v));OK(c->mount(&ordinary,&v,&info));before=disk.io.writes;
    REQUIRE(c->remove(v,"/Names/ReADME")==IFS_FS_UNSUPPORTED&&disk.io.writes==before);
    OK(c->unmount(v));OK(c->mount(&h,&v,&info));
    OK(c->rename(v,"/Names/readME","/names/alias"));OK(c->remove(v,"/Names/README"));
    read("/names/alias",'B');read("/Names/Readme",'A');read("/Names/readme",'C');
    read("/Names/last. ",'G');read("/Names/with:colon",'H');
    u64 errors=9;OK(d.v->check(v,0,&errors));REQUIRE(!errors);OK(c->unmount(v));REQUIRE(!disk.allocated);
    if(image){
        auto f=std::fopen(image,"wbx");REQUIRE(f);
        REQUIRE(std::fwrite(disk.image.data(),1,disk.image.size(),f)==disk.image.size()&&!std::fclose(f));
    }
    std::printf("NTFS revision %u sector %u exact POSIX names, ambiguous lookup, index split and hard links PASS\n",revision,sector);
}
