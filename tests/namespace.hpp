// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
// Work only on a private partition. Remove a resident key without
// disturbing any FILE_NAME attribute or using a provider repair helper.
static void lost_key(Driver&d,Disk&disk){
    auto h=disk.host(),ro=disk.host(true);auto c=d.c;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    OK(c->mount(&h,&v,&info));
    OK(c->create(v,"/recovered",IFS_FS_ENTRY_DIRECTORY));
    for(auto path:{"/recovered/z","/recovered/kept","/recovered/a"})
        OK(c->create(v,path,IFS_FS_ENTRY_FILE));
    OK(c->write(v,"/recovered/kept",0,"survived",8));
    u64 parent=0;u32 n=0;
    OK(m->get_xattr(v,"/recovered","system.ntfs_file_reference",&parent,8,&n));REQUIRE(n==8);
    IfsFsExtentV2 map[128]{};OK(d.df->map(v,"/$MFT",0,map,128,&n));
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    auto get=[](const u8*p,u32 bytes=4){u64 value=0;std::memcpy(&value,p,bytes);return value;};
    auto put=[](u8*p,u32 value){std::memcpy(p,&value,4);};
    auto raw=disk.image.data();u32 rs=raw[64]>=128?1u<<(256-raw[64]):raw[64]*raw[13]*disk.sector;
    const u64 off=(parent&0xffffffffffffULL)*rs;
    u8*record=nullptr;
    for(u32 i=0;i<n;i++){
        auto&e=map[i];
        if(e.logical_offset<=off&&off+rs<=e.logical_offset+e.length){
            const u64 pos=e.physical_offset+off-e.logical_offset;
            REQUIRE(pos+rs<=disk.image.size());record=raw+pos;
        }
    }
    REQUIRE(record&&rs>=1024&&rs<=4096&&!std::memcmp(record,"FILE",4));
    auto fix=[&](bool protect){
        auto usa=record+get(record+4,2);
        for(u32 i=1;i<=rs/512;i++){
            auto p=record+i*512-2;
            if(protect){std::memcpy(usa+2*i,p,2);std::memcpy(p,usa,2);}
            else{REQUIRE(!std::memcmp(p,usa,2));std::memcpy(p,usa+2*i,2);}
        }
    };
    const auto clean=disk.image;
    auto damage=[&](u32 mode){
        std::memcpy(raw,clean.data(),clean.size());fix(false);
        u8*a=record+get(record+20,2);
        while(get(a)!=0x90){REQUIRE(get(a+4)>=24&&get(a+4)<=u64(record+rs-a)-24);a+=get(a+4);}
        auto index=a+get(a+20,2)+16;REQUIRE(!index[12]);
        auto first=index+get(index),item=first+get(first+8,2);REQUIRE(item[80]==4&&item[82]=='k');
        if(mode==1)item[16+6]^=1; // parent sequence
        else if(mode==2)item[82]='x'; // unmatched key
        else if(mode==3)item[6]^=1; // child sequence
        else{
            const u32 size=get(item+8,2)+(mode==4?get(first+8,2):0);
            if(mode==4)item=first;
            const u32 used=get(record+24);
            REQUIRE(item+size<=record+used);
            std::memmove(item,item+size,record+used-item-size);std::memset(record+used-size,0,size);
            for(auto p:{index+4,index+8,a+4,a+16,record+24})put(p,get(p)-size);
        }
        fix(true);
    };
    u64 fixes=1,errors=0;
    for(u32 mode=1;mode<=4;mode++){
        damage(mode);const u64 before=disk.io.writes;
        OK(c->mount(&h,&v,&info));
        REQUIRE(d.v->check(v,0,&errors)==IFS_FS_CORRUPT&&errors==1);
        REQUIRE(d.v->repair(v,8,&fixes)!=0&&!fixes&&disk.io.writes==before);
        OK(c->unmount(v));
    }
    for(u32 fault:{1u,2u,0u}){
        damage(0);auto writes=disk.io.writes;
        OK(c->mount(&h,&v,&info));
        REQUIRE(d.v->check(v,0,&errors)==IFS_FS_CORRUPT&&errors==1);
        REQUIRE(d.v->repair(v,0,&fixes)==IFS_FS_CORRUPT&&!fixes);
        REQUIRE(c->create(v,"/recovered/new",IFS_FS_ENTRY_FILE)==IFS_FS_CORRUPT);
        record[8]^=1;REQUIRE(d.v->repair(v,8,&fixes)!=0&&!fixes);record[8]^=1;
        REQUIRE(disk.io.writes==writes);
        if(fault){
            if(fault==1)disk.fail_write=writes+1;else disk.fail_flush=disk.io.flushes+1;
            REQUIRE(d.v->repair(v,8,&fixes)==IFS_FS_IO_ERROR&&!fixes);
            REQUIRE(c->unmount(v)!=0&&!disk.allocated);disk.fail_write=disk.fail_flush=0;
            OK(c->mount(&h,&v,&info));writes=disk.io.writes;
        }
        const u64 expected=fault==2?0:1;
        OK(d.v->repair(v,8,&fixes));REQUIRE(fixes==expected&&disk.io.writes==writes+expected);
        OK(d.v->repair(v,8,&fixes));REQUIRE(!fixes&&disk.io.writes==writes+expected);
        OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
        char data[8];OK(c->read(v,"/recovered/kept",0,data,8));REQUIRE(!std::memcmp(data,"survived",8));
        OK(d.v->check(v,0,&errors));REQUIRE(!errors);OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    std::printf("NTFS resident index key, stale references, second omission, changed evidence and two cold retries sector %u PASS\n",disk.sector);
}
