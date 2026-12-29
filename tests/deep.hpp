// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
// More than 64 INDX pages and several levels of internal separator keys.
// Long, equal-width names sort in numeric order even in the Windows index.
static void deep_index(Driver&d,void*v,bool create){
    auto c=d.c;
    constexpr int total=536;
    char path[256]{};
    auto name=[&](int i){
        REQUIRE(std::snprintf(path,sizeof path,"/tree/%0230d",i)==236);
        return path;
    };
    if(create){
        OK(c->create(v,"/tree",IFS_FS_ENTRY_DIRECTORY));
        for(int i=0;i<total;i++)OK(c->create(v,name((i*197)%total),IFS_FS_ENTRY_FILE));
        OK(c->write(v,name(511),0,"branch",6));
        OK(c->rename(v,name(7),"/outside"));OK(c->remove(v,name(8)));
        OK(c->rename(v,"/outside",name(7)));OK(c->create(v,name(8),IFS_FS_ENTRY_FILE));
    }
    char component[256]{},buf[6]{};
    Entry e{};e.structure_bytes=sizeof e;e.name=component;e.name_capacity=sizeof component;
    for(int i=0;i<total;i++){
        OK(c->directory_entry(v,"/tree",i,&e));
        REQUIRE(!std::strcmp(name(i)+6,component));
    }
    REQUIRE(c->directory_entry(v,"/tree",total,&e)==IFS_FS_END);
    OK(c->read(v,name(511),0,buf,6));REQUIRE(!std::memcmp(buf,"branch",6));
}
