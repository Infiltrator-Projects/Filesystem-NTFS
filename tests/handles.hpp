// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
static void handle_exchange(Driver&driver,u32 sector,u32 version){
    Disk disk(sector,16u<<20);auto rw=disk.host(),ro=disk.host(true);
    auto c=driver.c;
    auto f=(const IfsFsHandlesV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_HANDLES);
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_METADATA);
    REQUIRE(f&&f->header.capabilities==IFS_FS_HANDLE_ALL);
    OK(driver.v->format(&rw,version,"Handles",0));
    Info info{sizeof(Info)};void*v=nullptr,*a=nullptr,*b=nullptr,*cursor=nullptr,*other=nullptr;
    OK(c->mount(&rw,&v,&info));OK(c->create(v,"/dir",IFS_FS_ENTRY_DIRECTORY));
    constexpr u32 R=IFS_FS_OPEN_READ,W=IFS_FS_OPEN_WRITE,C=IFS_FS_OPEN_CREATE;
    for(u32 flags:{0u,C,R|C,W|IFS_FS_OPEN_EXCLUSIVE,R|IFS_FS_OPEN_TRUNCATE,R|0x80000000u})
        REQUIRE(f->open(v,"/a",flags,&a)==IFS_FS_INVALID&&!a);
    OK(f->open(v,"/a",R|W|C|IFS_FS_OPEN_EXCLUSIVE,&a));
    REQUIRE(f->open(v,"/a",R|W|C|IFS_FS_OPEN_EXCLUSIVE,&b)==IFS_FS_EXISTS&&!b);
    u32 count=0;
    OK(f->pwrite(v,a,4094,"wide",4,&count));REQUIRE(count==4);
    char data[16]{};
    OK(f->pread(v,a,4093,data,16,&count));REQUIRE(count==5&&!std::memcmp(data,"\0wide",5));
    OK(f->pread(v,a,4098,data,16,&count));REQUIRE(!count);
    REQUIRE(f->pwrite(v,a,UINT64_MAX,"xx",2,&count)==IFS_FS_INVALID&&!count);
    OK(m->hardlink(v,"/a","/second"));
    OK(c->rename(v,"/a","/dir/renamed"));
    OK(f->pwrite(v,a,4095,"ork",3,&count));REQUIRE(count==3);
    OK(c->read(v,"/second",4094,data,4));REQUIRE(!std::memcmp(data,"work",4));
    REQUIRE(c->remove(v,"/second")==IFS_FS_BUSY);
    REQUIRE(c->unmount(v)==IFS_FS_BUSY);
    u64 id=0;OK(m->get_xattr(v,"/second","system.ntfs_file_reference",&id,8,&count));REQUIRE(count==8);
    char locator[24];std::snprintf(locator,sizeof locator,"fileid:%016llx",(unsigned long long)id);
    OK(f->open(v,locator,R,&b));
    REQUIRE(f->pwrite(v,b,0,"x",1,&count)==IFS_FS_ACCESS&&!count);
    OK(f->pread(v,b,4094,data,8,&count));REQUIRE(count==4&&!std::memcmp(data,"work",4));
    OK(f->close(v,b));REQUIRE(f->close(v,b)==IFS_FS_INVALID);
    REQUIRE(f->open(v,"fileid:FFFFFFFFFFFFFFFF",R,&b)==IFS_FS_NOT_FOUND&&!b);
    REQUIRE(f->open(v,"fileid:000000000000000x",R,&b)==IFS_FS_INVALID&&!b);
    REQUIRE(f->open(v,locator,W|C,&b)==IFS_FS_INVALID&&!b);
    char oid[42]="objectid:";
    if(version!=12){
        OK(m->set_xattr(v,"/second","system.ntfs_object_id_ensure",nullptr,0,0));
        u8 bytes[64];OK(m->get_xattr(v,"/second","system.ntfs_object_id",bytes,64,&count));
        for(u32 i=0;i<16;i++)std::snprintf(oid+9+2*i,3,"%02x",unsigned(bytes[i]));
        OK(f->open(v,oid,R|W,&b));OK(f->resize(v,b,4096));OK(f->close(v,b));
        OK(f->pread(v,a,4094,data,8,&count));REQUIRE(count==2&&!std::memcmp(data,"wo",2));
    }
    OK(f->sync(v,a,IFS_FS_SYNC_DATA_ONLY));REQUIRE(f->sync(v,a,2)==IFS_FS_INVALID);
    OK(f->open_dir(v,"/dir",&cursor));
    Entry e{sizeof(Entry)};char name[32];e.name=name;e.name_capacity=2;
    REQUIRE(f->next_dir(v,cursor,&e)==IFS_FS_NO_SPACE);e.name_capacity=sizeof name;
    OK(f->next_dir(v,cursor,&e));REQUIRE(!std::strcmp(name,"renamed"));
    REQUIRE(f->next_dir(v,cursor,&e)==IFS_FS_END);REQUIRE(f->close(v,cursor)==IFS_FS_INVALID);
    OK(f->close_dir(v,cursor));OK(f->close(v,a));OK(c->unmount(v));
    OK(c->mount(&ro,&v,&info));OK(c->mount(&ro,&other,&info));
    REQUIRE(f->open(v,locator,W,&b)==IFS_FS_ACCESS&&!b);
    OK(f->open(v,locator,R|IFS_FS_OPEN_NOFOLLOW,&b));
    REQUIRE(f->pread(v,a,0,data,1,&count)==IFS_FS_INVALID&&!count);
    REQUIRE(f->close(other,b)==IFS_FS_INVALID);
    OK(f->pread(v,b,4094,data,2,&count));REQUIRE(count==2&&!std::memcmp(data,"wo",2));
    OK(f->close(v,b));OK(c->unmount(other));OK(c->unmount(v));
    OK(c->mount(&rw,&v,&info));
    OK(f->open(v,locator,W|IFS_FS_OPEN_TRUNCATE,&a));OK(f->close(v,a));
    OK(c->stat(v,"/second",&e));REQUIRE(!e.size_bytes);
    OK(c->remove(v,"/second"));OK(c->remove(v,"/dir/renamed"));
    OK(c->create(v,"/reused",IFS_FS_ENTRY_FILE));
    u64 fresh=0;OK(m->get_xattr(v,"/reused","system.ntfs_file_reference",&fresh,8,&count));
    REQUIRE((fresh&0xffffffffffffULL)==(id&0xffffffffffffULL)&&fresh!=id);
    REQUIRE(f->open(v,locator,R,&a)==IFS_FS_NOT_FOUND&&!a);
    if(version!=12)REQUIRE(f->open(v,oid,R,&a)==IFS_FS_NOT_FOUND&&!a);
    u64 errors=1;OK(driver.v->check(v,0,&errors));REQUIRE(!errors);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    std::printf("NTFS variant %u sectors %u handles, identity, move, cursor, EOF and stale references PASS\n",version,sector);
}
