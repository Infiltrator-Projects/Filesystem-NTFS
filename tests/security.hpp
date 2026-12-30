// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
static void access_control(Driver&driver,void*v,bool create){
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_METADATA);
    REQUIRE(m&&m->get_acl&&m->set_acl);
    // Protected DACL. Local Administrators own the file. SYSTEM and
    // Administrators have full control. Everyone has read and execute.
    const u8 sd[]={
        1,0,4,0x90, 92,0,0,0, 108,0,0,0, 0,0,0,0, 20,0,0,0,
        2,0,72,0,3,0,0,0,
        0,0,20,0,255,1,31,0, 1,1,0,0,0,0,0,5,18,0,0,0,
        0,0,24,0,255,1,31,0, 1,2,0,0,0,0,0,5,32,0,0,0,32,2,0,0,
        0,0,20,0,169,0,18,0, 1,1,0,0,0,0,0,1,0,0,0,0,
        1,2,0,0,0,0,0,5,32,0,0,0,32,2,0,0,
        1,2,0,0,0,0,0,5,32,0,0,0,32,2,0,0
    };
    static_assert(sizeof sd==124);
    u32 size=0;u8 actual[2048];auto c=driver.c;
    if(create){
        OK(c->create(v,"/acl-test",IFS_FS_ENTRY_FILE));
        OK(c->write(v,"/acl-test",0,"rights",6));
        OK(m->hardlink(v,"/acl-test","/acl-alias"));
        OK(m->get_acl(v,"/acl-test",actual,sizeof actual,&size));REQUIRE(size>=20);
        for(int k:{0,3,4,16,22,30,37}){
            auto bad=std::vector<u8>(sd,sd+sizeof sd);bad[k]^=0x80;
            REQUIRE(m->set_acl(v,"/acl-test",bad.data(),bad.size())==IFS_FS_INVALID);
        }
        OK(m->set_acl(v,"/acl-test",sd,sizeof sd));
        OK(m->set_acl(v,"/acl-alias",sd,sizeof sd));
    }
    for(auto path:{"/acl-test","/acl-alias"}){
        REQUIRE(m->get_acl(v,path,nullptr,0,&size)==IFS_FS_NO_SPACE&&size==sizeof sd);
        OK(m->get_acl(v,path,actual,sizeof actual,&size));
        REQUIRE(size==sizeof sd&&!std::memcmp(sd,actual,sizeof sd));
    }
}
