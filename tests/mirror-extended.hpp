// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
// Run against both formatter origins after a clean Windows dismount.
// Every repair below works on a private copy of the partition.
static void extended_mirror(Driver&d,Disk&disk,u32 unit){
    auto raw=disk.image.data();const auto clean=disk.image;
    auto quad=[](const u8*p){u64 x;std::memcpy(&x,p,8);return x;};
    const u64 mft=quad(raw+48)*unit,mirror=quad(raw+56)*unit;
    REQUIRE(raw[64]>=240);
    const u32 size=1u<<(256-raw[64]);
    REQUIRE(size>=1024&&size<=4096);
    const u32 n=unit/size,slots=n<4?4:n>16?16:n;
    REQUIRE(mft+slots*size<=disk.image.size()&&mirror+slots*size<=disk.image.size());
    REQUIRE(!std::memcmp(raw+mft,raw+mirror,slots*size));
    const auto a=mft+(slots-1)*size,b=mirror+(slots-1)*size;
    auto rw=disk.host(),ro=disk.host(true);auto c=d.c;
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;u64 fixed=1;
    auto restore=[&](){std::memcpy(raw,clean.data(),clean.size());};
    const auto writes=disk.io.writes;
    // A bad signature can never justify replacing an unrelated payload.
    std::memcpy(raw+a,"BAAD",4);raw[a+88]^=1;
    REQUIRE(c->mount(&rw,&v,&info)!=0&&!v);restore();
    std::memset(raw+b,0,4);raw[b+size-1]^=1;
    REQUIRE(c->mount(&rw,&v,&info)!=0&&!v);restore();
    std::memcpy(raw+a,"BAAD",4);std::memcpy(raw+b,"BAAD",4);
    REQUIRE(c->mount(&rw,&v,&info)!=0&&!v);restore();
    std::memcpy(raw+a,"BAD!",4);
    REQUIRE(c->mount(&rw,&v,&info)!=0&&!v);restore();
    REQUIRE(!disk.allocated&&disk.io.writes==writes);
    for(u64 pos:{a,b}){
        for(u32 kind=0;kind<7;kind++){
            if(!kind)std::memcpy(raw+pos,"BAAD",4);
            else std::memset(raw+pos,kind%2?0:255,4u<<((kind-1)/2));
            const auto start=disk.io.writes;
            OK(c->mount(&rw,&v,&info));
            REQUIRE(start==disk.io.writes);
            raw[(pos==a?b:a)+96]^=1;
            REQUIRE(d.v->repair(v,0,&fixed)!=0&&!fixed&&start==disk.io.writes);
            raw[(pos==a?b:a)+96]^=1;
            OK(d.v->repair(v,0,&fixed));
            REQUIRE(fixed==1&&disk.io.writes==start+1&&disk.image==clean);
            OK(c->unmount(v));REQUIRE(!disk.allocated);
        }
    }
    // Interrupt a multi-record recovery, then reopen from disk. The
    // newly intact slot must be skipped on the retry.
    for(u32 fail=1;fail<=3;fail++){
        raw[mft+510]^=1;std::memcpy(raw+a,"BAAD",4);
        REQUIRE(c->mount(&ro,&v,&info)!=0&&!v);
        OK(c->mount(&rw,&v,&info));
        if(fail==3)disk.fail_flush=disk.io.flushes+1;
        else disk.fail_write=disk.io.writes+fail;
        REQUIRE(d.v->repair(v,0,&fixed)==IFS_FS_IO_ERROR&&!fixed);
        REQUIRE(c->unmount(v)!=0&&!disk.allocated);
        disk.fail_flush=disk.fail_write=0;
        OK(c->mount(&rw,&v,&info));OK(d.v->repair(v,0,&fixed));
        REQUIRE(fixed==3-fail&&disk.image==clean);OK(c->unmount(v));
    }
    OK(c->mount(&ro,&v,&info));OK(d.v->check(v,0,&fixed));
    REQUIRE(!fixed);OK(c->unmount(v));REQUIRE(!disk.allocated&&disk.image==clean);
    std::printf("NTFS mirrored slots 0 to %u, signature recovery and 3 cold retries PASS\n",slots-1);
}
