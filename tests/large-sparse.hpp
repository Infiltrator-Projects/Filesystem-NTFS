// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
static void large_sparse(Driver&d,u32 revision,u32 sector,const char*image=nullptr){
    Disk disk(sector,16ull<<20);auto h=disk.host();auto c=d.c;
    // Force a growth failure at the first mapping past 2,048 runs.
    struct Failure {static bool& armed(){static bool value=false;return value;}};
    h.allocate=[](void*context,size_t bytes)->void*{
        if(Failure::armed()&&bytes==65536){Failure::armed()=false;return nullptr;}
        auto p=std::malloc(bytes);
        if(p)++static_cast<Disk*>(context)->allocated;
        return p;
    };
    auto meta=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    OK(d.v->format(&h,revision,"Virtual",0));OK(c->mount(&h,&v,&info));
    const char *path="/virtual";
    OK(c->create(v,path,IFS_FS_ENTRY_FILE));OK(c->write(v,path,0,"head",4));
    IfsFsMetadataV2 m{};m.structure_bytes=sizeof m;m.mask=IFS_FS_METADATA_ATTRIBUTES;m.attributes=0x220;
    OK(meta->set(v,path,&m));
    const u64 C=info.block_bytes,offset=(1ull<<40)+123,limit=C*UINT32_MAX;
    const u64 before=disk.io.bytes;
    OK(c->write(v,path,offset,"tail",4));REQUIRE(disk.io.bytes-before<disk.image.size());
    auto verify=[&](u64 length,bool tail){
        OK(c->unmount(v));REQUIRE(!disk.allocated);OK(c->mount(&h,&v,&info));
        Entry e{};e.structure_bytes=sizeof e;OK(c->stat(v,path,&e));REQUIRE(e.size_bytes==length);
        char data[8];OK(c->read(v,path,0,data,4));REQUIRE(!std::memcmp(data,"head",4));
        OK(c->read(v,path,offset-4,data,8));REQUIRE(!std::memcmp(data,tail?"\0\0\0\0tail":"\0\0\0\0\0\0\0\0",8));
        OK(c->read(v,path,1ull<<39,data,8));REQUIRE(!std::memcmp(data,"\0\0\0\0\0\0\0\0",8));
        IfsFsExtentV2 ext[10]{};u32 n=0;OK(d.df->map(v,path,0,ext,10,&n));
        u64 sum=0,stored=0;
        for(u32 i=0;i<n;i++){
            sum+=ext[i].length;
            if(!(ext[i].flags&IFS_FS_EXTENT_HOLE))stored+=ext[i].length;
        }
        REQUIRE(sum==length&&stored<=(tail?2:1)*C);
        u64 errors=9;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
    };
    verify(offset+4,true);
    void*token=nullptr;u64 moved=0;
    OK(d.df->plan(v,path,10,&token));OK(d.df->execute(v,token,&moved));
    OK(d.df->verify(v,token));d.df->release_plan(v,token);
    verify(offset+4,true);
    // Alternating stored clusters and holes overflow the base record and
    // then a whole extension record on the 512-byte sector fixture.
    if(sector==512){
        constexpr u64 base=1ull<<40;
        constexpr u32 samples=2113;
        for(u32 i=1;i<=samples;i++){
            // Head, long hole, tail and two runs for each new sample.
            if(i==1023){
                Failure::armed()=true;
                REQUIRE(c->write(v,path,base+8192*i,&i,4)==IFS_FS_NO_MEMORY&&!Failure::armed());
                OK(c->unmount(v));REQUIRE(!disk.allocated);OK(c->mount(&h,&v,&info));
                Entry e{};e.structure_bytes=sizeof e;OK(c->stat(v,path,&e));
                REQUIRE(e.size_bytes==base+8192*(i-1)+4);
                u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
            }
            OK(c->write(v,path,base+8192*i,&i,4));
            if(i%80==0){OK(c->unmount(v));OK(c->mount(&h,&v,&info));}
        }
        OK(c->unmount(v));OK(c->mount(&h,&v,&info));
        for(u32 i=1;i<=samples;i++){
            u32 value[2]={1,0};OK(c->read(v,path,base+8192*i-4,value,8));
            REQUIRE(!value[0]&&value[1]==i);
        }
        std::vector<IfsFsExtentV2>map(2*samples+4);u32 entries=0;
        OK(d.df->map(v,path,0,map.data(),map.size(),&entries));REQUIRE(entries==2*samples+3);
        u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        std::printf("Mapped %u runs after allocation failure and retry PASS\n",entries);
    }
    if(image){
        auto f=std::fopen(image,"wbx");REQUIRE(f);
        REQUIRE(std::fwrite(disk.image.data(),1,disk.image.size(),f)==disk.image.size()&&!std::fclose(f));
    }
    OK(c->truncate(v,path,offset+4));verify(offset+4,true);
    OK(c->truncate(v,path,limit));verify(limit,true);
    auto writes=disk.io.writes;
    REQUIRE(c->truncate(v,path,limit+1)==IFS_FS_NO_SPACE);
    REQUIRE(c->write(v,path,limit,"x",1)==IFS_FS_NO_SPACE&&disk.io.writes==writes);
    u64 range[2]={C,limit};OK(meta->set_xattr(v,path,"system.ntfs_zero_data",range,16,0));
    verify(limit,false);
    OK(c->write(v,path,limit-1,"z",1));char z=0;OK(c->read(v,path,limit-1,&z,1));REQUIRE(z=='z');
    OK(c->truncate(v,path,4));OK(c->truncate(v,path,limit));verify(limit,false);
    OK(c->remove(v,path));OK(c->unmount(v));REQUIRE(!disk.allocated);
    std::printf("NTFS %u sector %u sparse 1 TiB seek, 32-bit cluster limit, relocation and zero regrowth PASS\n",revision,sector);
}
