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
    if(!edit)return;
    OK(d.c->write(v,path,0,"done",4));
    OK(a->write(v,path,"SIDE31",0,"edited-31",9,&got));REQUIRE(got==9);
    OK(d.c->create(v,"/adjacent",IFS_FS_ENTRY_FILE));
    OK(d.c->write(v,"/adjacent",0,"fresh",5));
}
