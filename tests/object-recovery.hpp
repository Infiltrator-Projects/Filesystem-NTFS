// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
// Remove only an OBJECT_ID from a clean fixture, retaining the matching
// native index, names, data, record sequence and all birth information.
static void object_recovery(Driver&d,Disk&disk,bool two,bool external=false){
    auto h=disk.host(),ro=disk.host(true);auto c=d.c;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
    const char*path="/oid-restore",*other="/oid-other",*key="system.ntfs_object_id";
    u8 ids[2][64]{},got[64]{};u32 bytes=0;
    OK(c->mount(&h,&v,&info));
    for(u32 i=0;i<=(two?1u:0u);i++){
        const char*name=i?other:path;
        OK(c->create(v,name,IFS_FS_ENTRY_FILE));OK(c->write(v,name,0,"stored",6));
        for(u32 b=0;b<64;b++)ids[i][b]=u8(160+b+i);
        OK(m->set_xattr(v,name,key,ids[i],64,0));
    }
    auto populate=[&](bool create){
        if(!external)return;
        for(u32 i=1;i<=52;i++){
            char name[24];std::snprintf(name,sizeof name,"/oid-page-%02u",i);
            u8 item[64];std::memcpy(item,ids[0],64);item[0]=u8(i);item[30]=u8(i+64);
            if(create){
                OK(c->create(v,name,IFS_FS_ENTRY_FILE));OK(m->set_xattr(v,name,key,item,64,0));
            }else{
                OK(m->get_xattr(v,name,key,got,64,&bytes));
                REQUIRE(bytes==64&&!std::memcmp(item,got,64));OK(c->remove(v,name));
            }
        }
    };
    populate(true);
    u64 fixed=1,errors=1;OK(d.v->repair(v,32,&fixed));REQUIRE(!fixed);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    auto base=disk.image.data();
    const u32 stride=base[64]>=128?1u<<(256-base[64]):base[64]*base[13]*disk.sector;
    REQUIRE(stride>=1024&&stride<=4096);
    auto word=[](const u8*p,u32 n=4){u32 x=0;std::memcpy(&x,p,n);return x;};
    auto locate=[&](u32 index){
        u8*record=nullptr;
        for(u64 k=0;k+stride<=disk.image.size();k+=stride){
            auto r=base+k;if(std::memcmp(r,"FILE",4)||word(r+28)!=stride||!(r[22]&1))continue;
            for(u32 at=word(r+20,2);at+40<=stride;){
                auto a=r+at;const u32 size=word(a+4);
                if(word(a)==0xffffffff||size<24||size>stride-at)break;
                if(word(a)==64&&size==40&&word(a+16)==16&&!std::memcmp(a+24,ids[index],16)){
                    REQUIRE(!record);record=r;
                }
                at+=size;
            }
        }
        REQUIRE(record);return record;
    };
    auto erase=[&](u8*r){
        auto usa=r+word(r+4,2);
        for(u32 k=1;k<=stride/512;k++){
            auto end=r+k*512-2;REQUIRE(!std::memcmp(end,usa,2));std::memcpy(end,usa+k*2,2);
        }
        u32 used=word(r+24),at=word(r+20,2);
        while(at+40<=used&&word(r+at)!=64){
            const u32 size=word(r+at+4);REQUIRE(size>=24&&size<=used-at);at+=size;
        }
        REQUIRE(at+40<=used&&used<=stride&&word(r+at+4)==40);
        used-=40;std::memmove(r+at,r+at+40,used-at);std::memset(r+used,0,40);std::memcpy(r+24,&used,4);
        for(u32 k=1;k<=stride/512;k++){
            auto end=r+k*512-2;std::memcpy(usa+k*2,end,2);std::memcpy(end,usa,2);
        }
    };
    auto record=locate(0);std::vector<u8> clean(record,record+stride);
    auto original=disk.io.writes;
    if(two){
        auto second=locate(1);std::vector<u8> saved(second,second+stride);
        erase(second);erase(record);OK(c->mount(&h,&v,&info));
        REQUIRE(d.v->repair(v,32,&fixed)==IFS_FS_CORRUPT&&!fixed);OK(c->unmount(v));
        std::memcpy(second,saved.data(),stride);std::memcpy(record,clean.data(),stride);
        REQUIRE(disk.io.writes==original);
    }
    for(u32 fault:{1u,2u,0u}){
        std::memcpy(record,clean.data(),stride);erase(record);
        OK(c->mount(&ro,&v,&info));REQUIRE(d.v->check(v,0,&errors)==IFS_FS_CORRUPT);
        REQUIRE(d.v->repair(v,32,&fixed)==IFS_FS_ACCESS&&!fixed);OK(c->unmount(v));
        OK(c->mount(&h,&v,&info));original=disk.io.writes;
        REQUIRE(d.v->repair(v,16,&fixed)==IFS_FS_CORRUPT&&!fixed);
        record[8]^=1;REQUIRE(d.v->repair(v,32,&fixed)!=0&&!fixed);record[8]^=1;
        REQUIRE(original==disk.io.writes);
        if(fault){
            if(fault==1)disk.fail_write=original+1;else disk.fail_flush=disk.io.flushes+1;
            REQUIRE(d.v->repair(v,32,&fixed)==IFS_FS_IO_ERROR&&!fixed);
            REQUIRE(c->unmount(v)!=0&&!disk.allocated);disk.fail_write=disk.fail_flush=0;
            OK(c->mount(&h,&v,&info));original=disk.io.writes;
        }
        const u32 expected=fault==2?0:1;
        OK(d.v->repair(v,32,&fixed));REQUIRE(fixed==expected&&disk.io.writes==original+expected);
        OK(d.v->repair(v,32,&fixed));REQUIRE(!fixed&&disk.io.writes==original+expected);
        OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
        OK(m->get_xattr(v,path,key,got,64,&bytes));REQUIRE(bytes==64&&!std::memcmp(got,ids[0],64));
        OK(c->read(v,path,0,got,6));REQUIRE(!std::memcmp(got,"stored",6));
        OK(d.v->check(v,0,&errors));REQUIRE(!errors);OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    if(external){
        OK(c->mount(&h,&v,&info));populate(false);OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    std::printf("NTFS object identity restored from intact %s index with write and flush restarts, sector %u PASS\n",external?"external":"resident",disk.sector);
}
