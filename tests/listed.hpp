// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
static void listed_streams(Driver&d,void*v,bool edit,bool edited){
    auto a=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_STREAMS);
    const char*path="/series";u32 got=0;
    char data[32]{},name[32]{},expect[32]{};
    OK(d.c->read(v,path,0,data,4));REQUIRE(!std::memcmp(data,edited?"done":"main",4));
    for(int i=0;i<32;i++){
        char key[12];std::snprintf(key,sizeof key,"side%02d",i);
        OK(a->list(v,path,i,name,sizeof name,&got));REQUIRE(!std::strcmp(name,key));
        OK(a->read(v,path,key,0,data,sizeof data,&got));
        std::snprintf(expect,sizeof expect,edited&&i==31?"edited-%02d":"native-%02d",i);
        REQUIRE(got==9&&!std::memcmp(data,expect,got));
    }
    REQUIRE(a->list(v,path,32,name,sizeof name,&got)==IFS_FS_END&&!got);
    if(edited){
        OK(a->read(v,"/adjacent","more47",8192,data,4,&got));
        REQUIRE(got==4&&!std::memcmp(data,"last",4));
        REQUIRE(a->read(v,"/adjacent","more02",0,data,4,&got)==IFS_FS_NOT_FOUND);
        return;
    }
    if(!edit)return;
    OK(d.c->write(v,path,0,"done",4));
    OK(a->write(v,path,"SIDE31",0,"edited-31",9,&got));REQUIRE(got==9);
    OK(d.c->create(v,"/adjacent",IFS_FS_ENTRY_FILE));
    OK(d.c->write(v,"/adjacent",0,"fresh",5));
    // Grow an existing native attribute list, reuse the freed slots,
    // then create a new one from an ordinary single-record file.
    for(const char*file:{path,"/adjacent"}){
        for(int j=47;j>=0;--j){
            std::snprintf(name,sizeof name,"more%02d",j);
            OK(a->write(v,file,name,0,name,6,&got));REQUIRE(got==6);
        }
        OK(d.c->write(v,file,12345,"end",3));OK(d.c->read(v,file,12344,data,4));
        REQUIRE(!std::memcmp(data,"\0end",4));
        OK(d.c->truncate(v,file,file==path?4:5));
        OK(a->write(v,file,"MORE47",8192,"last",4,&got));REQUIRE(got==4);
        OK(a->read(v,file,"more47",8191,data,5,&got));REQUIRE(got==5&&!std::memcmp(data,"\0last",5));
        for(int j=0;j<(file==path?48:21);j++){
            std::snprintf(name,sizeof name,"more%02d",j);OK(a->remove(v,file,name));
        }
    }
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    OK(m->hardlink(v,"/adjacent","/second-name"));
    OK(d.c->rename(v,"/second-name","/another-name"));
    OK(a->read(v,"/another-name","more47",8192,data,4,&got));
    REQUIRE(got==4&&!std::memcmp(data,"last",4));
    OK(d.c->remove(v,"/another-name"));
    void*plan=nullptr;u64 moved=0;
    OK(d.df->plan(v,"/adjacent",10,&plan));OK(d.df->execute(v,plan,&moved));
    REQUIRE(moved>=8196);OK(d.df->verify(v,plan));d.df->release_plan(v,plan);
    OK(a->read(v,"/adjacent","more47",8192,data,4,&got));
    REQUIRE(got==4&&!std::memcmp(data,"last",4));
    OK(d.df->plan(v,"/adjacent",0,&plan));OK(d.df->execute(v,plan,&moved));
    REQUIRE(!moved);OK(d.df->verify(v,plan));d.df->release_plan(v,plan);
    std::puts("Attribute list defrag, named extension and stable remap PASS");
    OK(d.c->create(v,"/throwaway",IFS_FS_ENTRY_FILE));
    for(int j=0;j<32;++j){
        std::snprintf(name,sizeof name,"data%02d",j);
        OK(a->write(v,"/throwaway",name,0,name,6,&got));
    }
    OK(d.c->remove(v,"/throwaway"));
    for(auto folder:{"/parent-a","/parent-b"}){
        OK(d.c->create(v,folder,IFS_FS_ENTRY_DIRECTORY));
        for(int j=0;j<72;++j){
            std::snprintf(name,sizeof name,"child%02d",j);
            OK(a->write(v,folder,name,0,name,7,&got));
        }
    }
    for(int j=0;j<45;j++){
        std::snprintf(name,sizeof name,"/parent-a/data%02d",j);
        OK(d.c->create(v,name,IFS_FS_ENTRY_FILE));
    }
    OK(d.c->write(v,"/parent-a/data03",0,"inside",6));
    OK(d.c->rename(v,"/parent-a/data03","/parent-b/result"));
    OK(m->hardlink(v,"/parent-b/result","/parent-a/second"));
    OK(d.c->remove(v,"/parent-a/data38"));
    OK(d.c->read(v,"/parent-a/second",0,data,6));REQUIRE(!std::memcmp(data,"inside",6));
    for(auto folder:{"/parent-a","/parent-b"})for(int j=0;j<72;++j){
        std::snprintf(name,sizeof name,"child%02d",j);
        OK(a->read(v,folder,name,0,data,7,&got));REQUIRE(got==7&&!std::memcmp(data,name,7));
    }
    std::puts("Listed parents, directory streams, cross-parent move and hardlink PASS");
}
