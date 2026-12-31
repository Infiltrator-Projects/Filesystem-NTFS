// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
static constexpr char oid_key[]="system.ntfs_object_id";
static constexpr char oid_extra[]="system.ntfs_object_id_extended";
static void object_ids(Driver&driver,Disk&disk,u32 version){
    auto h=disk.host(),ro=disk.host(true);auto c=driver.c;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_METADATA);
    void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
    OK(driver.v->format(&h,version,"IDs",0));OK(c->mount(&h,&v,&info));
    OK(c->create(v,"/fixed",IFS_FS_ENTRY_FILE));OK(c->create(v,"/folder",IFS_FS_ENTRY_DIRECTORY));
    u8 id[64]{},got[64]{};for(u32 i=0;i<64;i++)id[i]=u8(i+1);
    u32 count=0;
    auto set=[&](const char*path){return m->set_xattr(v,path,oid_key,id,64,0);};
    auto clear=[&](const char*path){return m->set_xattr(v,path,oid_key,nullptr,0,0);};
    auto check=[&](const char*path){
        REQUIRE(m->get_xattr(v,path,oid_key,nullptr,0,&count)==IFS_FS_NO_SPACE&&count==64);
        OK(m->get_xattr(v,path,oid_key,got,64,&count));
        REQUIRE(count==64&&!std::memcmp(id,got,64));
    };
    auto ensure=[&](const char*path){
        return m->set_xattr(v,path,"system.ntfs_object_id_ensure",nullptr,0,0);
    };
    auto before=disk.io.writes;
    if(version==12){
        REQUIRE(ensure("/fixed")==IFS_FS_UNSUPPORTED);
        REQUIRE(set("/fixed")==IFS_FS_UNSUPPORTED&&disk.io.writes==before);
        OK(c->unmount(v));REQUIRE(!disk.allocated);return;
    }
    disk.no_entropy=true;
    REQUIRE(ensure("/fixed")==IFS_FS_IO_ERROR&&before==disk.io.writes);
    disk.no_entropy=false;
    OK(ensure("/fixed"));OK(m->get_xattr(v,"/fixed",oid_key,got,64,&count));
    REQUIRE(count==64&&(got[7]&240)==64&&(got[8]&192)==128&&!std::memcmp(got,got+32,16));
    for(unsigned i=0;i<16;i++)REQUIRE(!got[16+i]&&!got[48+i]);
    OK(m->hardlink(v,"/fixed","/auto-link"));OK(c->unmount(v));
    OK(c->mount(&h,&v,&info));disk.no_entropy=true;before=disk.io.writes;
    OK(ensure("/auto-link"));REQUIRE(disk.io.writes==before);
    u8 cold[64];OK(m->get_xattr(v,"/auto-link",oid_key,cold,64,&count));
    REQUIRE(count==64&&!std::memcmp(got,cold,64));disk.no_entropy=false;
    OK(c->remove(v,"/auto-link"));OK(clear("/fixed"));OK(c->unmount(v));
    auto repeated=h;repeated.random_bytes=[](void*,void*p,u32 n){std::memset(p,0x55,n);return 0;};
    OK(c->mount(&repeated,&v,&info));OK(ensure("/fixed"));before=disk.io.writes;
    REQUIRE(ensure("/folder")==IFS_FS_EXISTS&&disk.io.writes==before);
    OK(clear("/fixed"));OK(c->unmount(v));OK(c->mount(&h,&v,&info));
    before=disk.io.writes;
    REQUIRE(m->set_xattr(v,"/fixed",oid_key,id,63,0)==IFS_FS_INVALID);
    REQUIRE(clear("/fixed")==IFS_FS_NOT_FOUND&&disk.io.writes==before);
    OK(set("/fixed"));check("/fixed");
    before=disk.io.writes;
    REQUIRE(set("/fixed")==IFS_FS_EXISTS&&set("/folder")==IFS_FS_EXISTS&&disk.io.writes==before);
    OK(m->hardlink(v,"/fixed","/other"));OK(c->rename(v,"/fixed","/folder/moved"));
    OK(c->remove(v,"/other"));check("/folder/moved");
    id[29]^=7;
    OK(m->set_xattr(v,"/folder/moved",oid_extra,id+16,48,0));check("/folder/moved");
    OK(m->get_xattr(v,"/folder/moved",oid_extra,got,48,&count));
    REQUIRE(count==48&&!std::memcmp(id+16,got,48));
    OK(c->remove(v,"/folder/moved"));OK(set("/folder"));check("/folder");
    OK(clear("/folder"));REQUIRE(clear("/folder")==IFS_FS_NOT_FOUND);
    // Force a user attribute list and keep the identity in step with
    // changes to extension records and deletion of the final link.
    auto streams=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_STREAMS);
    OK(c->create(v,"/listed",IFS_FS_ENTRY_FILE));
    u8 payload[141];std::memset(payload,0x7b,sizeof payload);
    for(unsigned i=0;i<32;i++){
        char label[16];std::snprintf(label,sizeof label,"part%02u",i);
        OK(streams->write(v,"/listed",label,0,payload,sizeof payload,&count));REQUIRE(count==sizeof payload);
    }
    OK(set("/listed"));OK(m->hardlink(v,"/listed","/second"));
    OK(c->remove(v,"/listed"));check("/second");
    u8 result[141]{};
    OK(streams->read(v,"/second","part30",0,result,sizeof result,&count));
    REQUIRE(count==sizeof result&&!std::memcmp(result,payload,sizeof result));
    OK(c->remove(v,"/second"));
    // Enough independent keys to split the root, exercise promotions
    // and force an external bitmap. Insert in reverse numerical order.
    for(unsigned i=60;i;i--){
        char path[16];std::snprintf(path,sizeof path,"/id%02u",i);id[0]=u8(i);
        OK(c->create(v,path,IFS_FS_ENTRY_FILE));OK(set(path));
    }
    OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
    for(unsigned i=1;i<=60;i++){
        char path[16];std::snprintf(path,sizeof path,"/id%02u",i);id[0]=u8(i);check(path);
    }
    REQUIRE(clear("/id01")==IFS_FS_ACCESS);OK(c->unmount(v));
    OK(c->mount(&h,&v,&info));
    for(unsigned i=60;i>=2;i--){
        char path[16];std::snprintf(path,sizeof path,"/id%02u",i);
        if(i%2)OK(clear(path));else OK(c->remove(v,path));
    }
    id[0]=1;check("/id01");
    u64 errors=1;OK(driver.v->check(v,0,&errors));REQUIRE(!errors);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    // The collapsed root is resident in $ObjId on these fresh volumes.
    // Corrupt only the reference sequence, keeping the same FILE slot.
    const u32 stride=disk.sector>1024?disk.sector:1024;
    auto raw=disk.image.data()+4*4096+25*stride;
    u32 off=16;
    while(off+24<=stride&&(std::memcmp(raw+off,id,16)||raw[off-8]!=88))++off;
    REQUIRE(off+24<=stride&&(off+22)%512<510);
    raw[off+22]^=1;before=disk.io.writes;
    OK(c->mount(&h,&v,&info));
    REQUIRE(driver.v->check(v,0,&errors)==IFS_FS_CORRUPT&&errors==1);
    REQUIRE(m->get_xattr(v,"/id01",oid_key,got,64,&count)==IFS_FS_CORRUPT&&!count);
    u64 fixed=99;REQUIRE(driver.v->repair(v,32,&fixed)==IFS_FS_CORRUPT&&!fixed);
    REQUIRE(clear("/id01")==IFS_FS_CORRUPT&&disk.io.writes==before);
    OK(c->unmount(v));REQUIRE(!disk.allocated);raw[off+22]^=1;
    std::printf("NTFS version %u sector %u object ID identity, uniqueness, index split and collapse PASS\n",version,disk.sector);
}
