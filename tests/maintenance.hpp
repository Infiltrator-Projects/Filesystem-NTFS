// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
// This host can only discard bytes of its own vector. The test compares
// every callback against an independent copy of the public free-space map.
struct TrimDisk:Disk {
    using Disk::Disk;
    std::vector<u8> allowed,seen;
    bool fail=false;
    u64 lo=0,hi=0,n=0;
    static int discard(void*ctx,u64 off,u64 length){
        auto&d=*static_cast<TrimDisk*>(static_cast<Disk*>(ctx));
        REQUIRE(length&&length<=d.limit&&!(off%4096)&&!(length%4096));
        REQUIRE(off>=d.lo&&off+length<=d.hi);
        if(d.fail)return -1;
        for(u64 i=off/4096;i<(off+length)/4096;i++){
            REQUIRE(d.allowed.at(i)&&!d.seen.at(i));
            d.seen[i]=1;
        }
        std::memset(d.image.data()+off,0xd7,length);d.n+=length;return 0;
    }
};
static void maintenance(Driver&mod,u32 sector,u32 order){
    auto c=mod.c;auto ops=mod.v;
    REQUIRE(ops->trim&&ops->repair&&ops->scrub);
    TrimDisk disk(sector);disk.limit=16384;
    auto h=disk.host();h.physical_sector_bytes=4096;
    const u64 length=disk.image.size();
    disk.lo=1234;disk.hi=length-12345;
    disk.allowed.resize(length/4096);disk.seen.resize(disk.allowed.size());
    OK(ops->format(&h,order,"CHECK",0));
    void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
    OK(c->mount(&h,&v,&info));REQUIRE(ops->trim(v,0,length)==IFS_FS_UNSUPPORTED);
    OK(c->create(v,"/kept",IFS_FS_ENTRY_FILE));
    std::vector<u8> expected(313337,81),actual(expected.size());
    OK(c->write(v,"/kept",0,expected.data(),expected.size()));
    OK(c->unmount(v));
    h.capabilities|=IFS_FS_HOST_DISCARD;h.discard=TrimDisk::discard;
    OK(c->mount(&h,&v,&info));
    u64 errors=1;
    OK(ops->repair(v,0,&errors));REQUIRE(!errors);
    REQUIRE(ops->scrub(v,1,&errors)==IFS_FS_UNSUPPORTED&&!errors);
    disk.fail_read=disk.io.reads+1;
    REQUIRE(ops->scrub(v,0,&errors)==IFS_FS_IO_ERROR&&errors==1);disk.fail_read=0;
    REQUIRE(ops->trim(v,UINT64_MAX,1)==IFS_FS_INVALID);
    REQUIRE(ops->trim(v,length-2,4)==IFS_FS_INVALID);
    disk.cancelled=true;
    REQUIRE(ops->trim(v,0,length)==IFS_FS_BUSY&&ops->scrub(v,0,&errors)==IFS_FS_BUSY);
    disk.cancelled=false;
    for(u64 pos=0;pos<length;){
        IfsFsAllocationRangeV2 area{};u32 count=0;
        OK(mod.space->map(v,pos,&area,1,&count));REQUIRE(count==1&&area.length&&area.length<=length-pos);
        if(area.state==IFS_FS_SPACE_FREE){
            for(u64 k=(pos+4095)/4096;k<(pos+area.length)/4096;k++)
                if(k*4096>=disk.lo&&(k+1)*4096<=disk.hi)disk.allowed.at(k)=1;
        }
        pos+=area.length;
    }
    // A freshly detected metadata error must block the first discard.
    const u64 ix=!std::strcmp(mod.api->format_id,"ntfs")?510:8192+1372;
    disk.image[ix]^=1;
    REQUIRE(ops->trim(v,disk.lo,disk.hi-disk.lo)!=0&&!disk.n);
    disk.image[ix]^=1;
    disk.fail=true;REQUIRE(ops->trim(v,disk.lo,disk.hi-disk.lo)==IFS_FS_IO_ERROR&&!disk.n);
    disk.fail=false;OK(ops->trim(v,disk.lo,disk.hi-disk.lo));
    REQUIRE(disk.n&&disk.allowed==disk.seen);
    OK(c->unmount(v));
    auto ro=disk.host(true);OK(c->mount(&ro,&v,&info));
    REQUIRE(ops->repair(v,0,&errors)==IFS_FS_ACCESS&&ops->trim(v,0,length)==IFS_FS_ACCESS);
    auto before=disk.io.reads;OK(ops->scrub(v,0,&errors));
    REQUIRE(!errors&&disk.io.reads-before>=length/disk.limit);
    OK(c->read(v,"/kept",0,actual.data(),actual.size()));REQUIRE(actual==expected);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    std::printf("%s sector %u variant %u scrub, repair and bounded discard PASS\n",mod.api->format_id,sector,order);
}
