// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
// These attributes are obsolete. Build a FILE independently of the
// provider, including USA fixups, without changing the format tables.
static void historical_values(Driver&d,u32 sector,u32 version){
    auto c=d.c;Disk disk(sector,32u<<20);auto rw=disk.host(),ro=disk.host(true);
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    OK(d.v->format(&rw,version,"LEGACY",0));Info info{sizeof(Info)};void*v=nullptr;
    OK(c->mount(&rw,&v,&info));OK(c->create(v,"/old",IFS_FS_ENTRY_FILE));
    const char*pkey="system.ntfs_property_set",*lkey="system.ntfs_symbolic_link",*vkey="system.ntfs_volume_version";
    auto field=[](const u8*p,u32 n){u64 value=0;std::memcpy(&value,p,n);return value;};
    auto set=[](u8*p,u64 value,u32 n){std::memcpy(p,&value,n);};
    u32 got=0;u64 ref=0;
    OK(m->get_xattr(v,"/old","system.ntfs_file_reference",&ref,8,&got));
    if(version==30||version==1){
        for(auto key:{vkey,lkey,pkey}){
            REQUIRE(m->get_xattr(v,"/old",key,&ref,8,&got)==IFS_FS_UNSUPPORTED);
            REQUIRE(m->set_xattr(v,"/old",key,"abc",3,0)==IFS_FS_UNSUPPORTED);
        }
        OK(c->unmount(v));return;
    }
    REQUIRE(m->set_xattr(v,"/old",pkey,"abc",3,0)==IFS_FS_NOT_FOUND);
    OK(c->unmount(v));
    auto boot=disk.image.data();
    const u32 unit=boot[13]*sector;
    const u32 stride=int8_t(boot[64])<0?1u<<(-int8_t(boot[64])):boot[64]*unit;
    const u64 offset=field(boot+48,8)*unit+(ref&0xffffffffffffull)*stride;
    REQUIRE(offset+stride<=disk.image.size());auto record=boot+offset;
    REQUIRE(!std::memcmp(record,"FILE",4)&&field(record+4,2)==42);
    auto usa=record+42;u32 slots=field(record+6,2);REQUIRE(slots==stride/512+1);
    for(u32 i=1;i<slots;i++){
        auto tail=record+i*512-2;REQUIRE(!std::memcmp(tail,usa,2));std::memcpy(tail,usa+2*i,2);
    }
    auto insert=[&](u32 kind,const char*data,u32 bytes){
        u32 at=field(record+20,2),used=field(record+24,4);
        const u32 amount=(24+bytes+7)&~7u;
        while(field(record+at,4)<kind)at+=field(record+at+4,4);
        REQUIRE(used+amount<=stride&&at<used);
        auto p=record+at;std::memmove(p+amount,p,used-at);std::memset(p,0,amount);
        set(p,kind,4);set(p+4,amount,4);set(p+10,24,2);set(p+14,field(record+40,2),2);
        set(record+40,field(record+40,2)+1,2);set(p+16,bytes,4);set(p+20,24,2);
        std::memcpy(p+24,data,bytes);set(record+24,used+amount,4);
    };
    insert(0x40,"00000001",8);insert(0xc0,"link",4);insert(0xf0,"a\0b",3);
    for(u32 i=1;i<slots;i++){
        auto tail=record+i*512-2;std::memcpy(usa+2*i,tail,2);std::memcpy(tail,usa,2);
    }
    OK(c->mount(&rw,&v,&info));u8 buffer[32]{};
    auto read=[&](const char*name,const char*key){return m->get_xattr(v,name,key,buffer,sizeof buffer,&got);};
    OK(read("/old",vkey));REQUIRE(got==8&&!std::memcmp(buffer,"00000001",8));
    REQUIRE(read("/old","system.ntfs_object_id")==IFS_FS_UNSUPPORTED);
    REQUIRE(read("/old","system.ntfs_reparse_data")==IFS_FS_UNSUPPORTED);
    REQUIRE(m->get_xattr(v,"/old",pkey,nullptr,0,&got)==IFS_FS_NO_SPACE&&got==3);
    OK(read("/old",pkey));REQUIRE(got==3&&!std::memcmp(buffer,"a\0b",3));
    OK(read("/old",lkey));REQUIRE(got==4&&!std::memcmp(buffer,"link",4));
    REQUIRE(m->set_xattr(v,"/old",vkey,"00000002",8,0)==IFS_FS_UNSUPPORTED);
    OK(m->set_xattr(v,"/old",pkey,"changed",7,0));OK(c->write(v,"/old",0,"disk",4));
    OK(c->rename(v,"/old","/moved"));OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
    OK(read("/moved",pkey));REQUIRE(got==7&&!std::memcmp(buffer,"changed",7));
    REQUIRE(m->set_xattr(v,"/moved",lkey,nullptr,0,0)==IFS_FS_ACCESS);
    OK(c->unmount(v));OK(c->mount(&rw,&v,&info));
    OK(m->set_xattr(v,"/moved",pkey,nullptr,0,0));REQUIRE(read("/moved",pkey)==IFS_FS_NOT_FOUND);
    OK(c->remove(v,"/moved"));u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    std::printf("NTFS %u sector %u synthetic legacy attribute separation and preservation PASS\n",version,sector);
}
