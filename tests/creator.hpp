// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
static void creator_security(Driver&d,u32 sector,u32 version){
    auto c=d.c;Disk disk(sector,32u<<20);auto plain=disk.host(),h=plain,ro=disk.host(true);
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    OK(d.v->format(&plain,version,"CREATE",0));
    const u8 token[]={
        1,0,4,128, 20,0,0,0, 36,0,0,0, 0,0,0,0, 52,0,0,0,
        1,2,0,0,0,0,0,5,21,0,0,0,101,0,0,0,
        1,2,0,0,0,0,0,5,21,0,0,0,102,0,0,0,
        2,0,32,0,1,0,0,0,0,0,24,0,255,1,31,0,
        1,2,0,0,0,0,0,5,21,0,0,0,101,0,0,0
    };
    const u8 parent[]={
        1,0,4,128, 20,0,0,0, 20,0,0,0, 0,0,0,0, 32,0,0,0,
        1,1,0,0,0,0,0,5,18,0,0,0,
        2,0,48,0,2,0,0,0,
        0,3,20,0,0,0,0,128,1,1,0,0,0,0,0,3,0,0,0,0,
        0,3,20,0,0,0,0,64,1,1,0,0,0,0,0,3,1,0,0,0
    };
    const auto header=sector==512?"shortnames=850,creator=":"creator=";
    const u32 prefix=std::strlen(header);
    std::vector<u8> opt(prefix+sizeof token);
    std::memcpy(opt.data(),header,prefix);std::memcpy(opt.data()+prefix,token,sizeof token);
    h.options_format_id="ntfs";h.options_bytes=opt.size();h.options_data=opt.data();
    Info info{sizeof(Info)};void*v=nullptr;
    auto before=disk.io.writes;
    for(int offset:{0,4,8,16,21,54}){
        u8 saved=opt[prefix+offset];opt[prefix+offset]=255;
        REQUIRE(c->mount(&h,&v,&info)==IFS_FS_UNSUPPORTED&&!v);
        opt[prefix+offset]=saved;
    }
    REQUIRE(disk.io.writes==before&&d.v->format(&h,version,"",0)==IFS_FS_UNSUPPORTED);
    OK(c->mount(&h,&v,&info));std::memset(opt.data(),0,opt.size());
    if(version==1||version==30){
        const u64 policy[]={0,0,0,100,256,2};
        OK(m->set_xattr(v,"/","system.ntfs_quota_control",policy,sizeof policy,0));
    }
    OK(c->create(v,"/folder",IFS_FS_ENTRY_DIRECTORY));OK(m->set_acl(v,"/folder",parent,sizeof parent));
    OK(c->create(v,"/folder/child",IFS_FS_ENTRY_DIRECTORY));
    OK(c->create(v,"/folder/child/first",IFS_FS_ENTRY_FILE));
    OK(c->create(v,"/folder/child/second",IFS_FS_ENTRY_FILE));
    OK(c->write(v,"/folder/child/first",0,"text",4));
    if(version==1||version==30){
        REQUIRE(c->truncate(v,"/folder/child/second",253)==IFS_FS_NO_SPACE);
    }
    OK(c->unmount(v));REQUIRE(!disk.allocated);OK(c->mount(&ro,&v,&info));
    auto number=[](const u8*p){u32 x;std::memcpy(&x,p,4);return x;};
    for(auto path:{"/folder/child","/folder/child/first","/folder/child/second"}){
        u8 value[1024];u32 n=0;OK(m->get_acl(v,path,value,sizeof value,&n));
        REQUIRE(n>=84&&number(value+4)<=n-16&&number(value+8)<=n-16);
        REQUIRE(!std::memcmp(value+number(value+4),token+20,16));
        REQUIRE(!std::memcmp(value+number(value+8),token+36,16));
        const bool folder=!std::strcmp(path,"/folder/child");
        u32 i=number(value+16);REQUIRE(i+8<=n&&value[i+4]==(folder?4:2));i+=8;
        for(u32 q=0;q<2;q++){
            REQUIRE(i+24<=n&&value[i+1]==16&&value[i+2]==24);
            REQUIRE(!std::memcmp(value+i+8,token+20+16*q,16));i+=24;
            if(folder){
                REQUIRE(i+20<=n&&value[i+1]==27&&value[i+2]==20);
                REQUIRE(!std::memcmp(value+i+8,parent+48+20*q,12));i+=20;
            }
        }
    }
    u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    std::printf("NTFS %u sectors %u lease owner, group, creator inheritance and quotas PASS\n",version,sector);
}
