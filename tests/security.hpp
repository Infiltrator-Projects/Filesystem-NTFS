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
    // The administrator and SYSTEM rules are effective on both
    // directories and files. Everyone's generic read is file-only.
    if(create){
        std::vector<u8> parent(sd,sd+sizeof sd);
        parent[29]=parent[49]=3;parent[73]=9;
        parent[76]=parent[77]=parent[78]=0;parent[79]=128;
        OK(c->create(v,"/permissions",IFS_FS_ENTRY_DIRECTORY));
        OK(m->set_acl(v,"/permissions",parent.data(),parent.size()));
        OK(c->create(v,"/permissions/sub",IFS_FS_ENTRY_DIRECTORY));
        OK(c->create(v,"/permissions/sub/test",IFS_FS_ENTRY_FILE));
        OK(c->write(v,"/permissions/sub/test",0,"inherited",9));
        // Cache invalidation and NO_PROPAGATE_INHERIT.
        parent[73]=7;
        OK(m->set_acl(v,"/permissions",parent.data(),parent.size()));
        OK(c->create(v,"/permissions/once",IFS_FS_ENTRY_DIRECTORY));
        OK(c->create(v,"/permissions/once/test",IFS_FS_ENTRY_FILE));
    }
    auto check=[&](const char*path,u32 entries,u8 last,u32 rights){
        OK(m->get_acl(v,path,actual,sizeof actual,&size));
        REQUIRE(size>=20&&(actual[3]&0x84)==0x84&&!(actual[3]&0x10));
        u32 start=0;std::memcpy(&start,actual+16,4);
        REQUIRE(start<=size-8&&actual[start+4]==entries);
        u32 at=start+8;
        for(u32 j=0;j<entries;j++){
            REQUIRE(at+8<=size&&actual[at]==0&&(actual[at+1]&16));
            if(j==2){
                u32 mask=0;std::memcpy(&mask,actual+at+4,4);
                REQUIRE(actual[at+1]==last&&mask==rights);
            }
            at+=actual[at+2];
        }
    };
    check("/permissions/sub",3,25,0x80000000);
    check("/permissions/sub/test",3,16,0x120089);
    check("/permissions/once",3,16,0x120089);
    check("/permissions/once/test",2,0,0);
    for(auto path:{"/acl-test","/acl-alias"}){
        REQUIRE(m->get_acl(v,path,nullptr,0,&size)==IFS_FS_NO_SPACE&&size==sizeof sd);
        OK(m->get_acl(v,path,actual,sizeof actual,&size));
        REQUIRE(size==sizeof sd&&!std::memcmp(sd,actual,sizeof sd));
    }
}
