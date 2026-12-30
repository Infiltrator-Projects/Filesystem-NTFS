// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
// The entire test partition lives in RAM. Both copies must start out
// equal. The successful path must change only the damaged primary.
static void boot_repair(Driver&d,Disk&disk,u32 version,bool middle=false){
    const auto clean=disk.image;
    auto rw=disk.host(),ro=disk.host(true);auto c=d.c;
    void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
    auto primary=disk.image.data();const u32 s=disk.sector;
    auto alt=primary+(middle?disk.image.size()/s/2*s:disk.image.size()-s);
    REQUIRE(!std::memcmp(primary,alt,s));
    u64 mft=0;std::memcpy(&mft,primary+48,8);mft*=s*primary[13];
    REQUIRE(mft+1024<disk.image.size());
    u64 repairs=0;const auto initial=disk.io.writes;
    if(middle){
        // A stale, plausible second BPB at the partition end must never
        // compete with the live midpoint on loss of the primary.
        auto last=primary+disk.image.size()-s;
        std::memcpy(last,primary,s);
        u64 end=disk.image.size()/s-1;
        std::memcpy(last+40,&end,8);
        std::memset(primary,0,s);
        REQUIRE(c->mount(&rw,&v,&info)!=0&&!v&&!disk.allocated);
        REQUIRE(disk.io.writes==initial);
        std::memcpy(primary,clean.data(),s);
        std::memcpy(last,clean.data()+clean.size()-s,s);
    }
    primary[13]=0;
    for(u32 fault:{13u,72u,128u,s-1}){
        alt[fault]^=1;
        REQUIRE(c->mount(&rw,&v,&info)!=0&&!v);
        alt[fault]^=1;
    }
    primary[510]^=1;
    REQUIRE(c->mount(&rw,&v,&info)!=0&&!v);primary[510]^=1;
    primary[mft+510]^=1;
    REQUIRE(c->mount(&rw,&v,&info)!=0&&!v);primary[mft+510]^=1;
    REQUIRE(disk.io.writes==initial);primary[13]=alt[13];
    for(u32 field:{11u,13u,40u,48u,56u,64u,510u}){
        std::memset(primary+field,0,field==11?2:field>=40&&field<64?8:1);
        const auto before=disk.io.writes;
        REQUIRE(c->mount(&ro,&v,&info)!=0&&!v);
        OK(c->mount(&rw,&v,&info));REQUIRE(info.variant==version&&disk.io.writes==before);
        REQUIRE(c->create(v,"/busy",IFS_FS_ENTRY_FILE)==IFS_FS_BUSY);
        for(auto changed:{primary,alt}){
            changed[72]^=1;
            REQUIRE(d.v->repair(v,0,&repairs)!=0&&!repairs&&disk.io.writes==before);
            changed[72]^=1;
        }
        if(field==11||field==13){
            if(field==11)disk.fail_write=before+1;
            else disk.fail_flush=disk.io.flushes+1;
            REQUIRE(d.v->repair(v,0,&repairs)==IFS_FS_IO_ERROR&&!repairs);
            REQUIRE(c->unmount(v)!=0&&!disk.allocated);
            disk.fail_write=disk.fail_flush=0;
            OK(c->mount(&rw,&v,&info));
        }
        OK(d.v->repair(v,0,&repairs));REQUIRE(repairs==u64(field!=13)&&disk.image==clean);
        const auto after=disk.io.writes;
        OK(d.v->repair(v,0,&repairs));REQUIRE(!repairs&&disk.io.writes==after);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    std::memset(primary,0,s);primary[30]=1;
    REQUIRE(c->mount(&rw,&v,&info)!=0&&!v);primary[30]=0;
    OK(c->mount(&rw,&v,&info));OK(d.v->repair(v,0,&repairs));
    REQUIRE(repairs==1&&disk.image==clean);OK(c->unmount(v));
    OK(c->mount(&rw,&v,&info));
    alt[72]^=1;const auto before=disk.io.writes;
    REQUIRE(d.v->repair(v,0,&repairs)!=0&&!repairs&&disk.io.writes==before);alt[72]^=1;
    alt[13]=0;OK(d.v->repair(v,0,&repairs));REQUIRE(repairs==1&&disk.image==clean);
    std::memset(alt,0,s);OK(d.v->repair(v,0,&repairs));REQUIRE(repairs==1&&disk.image==clean);
    OK(d.v->repair(v,0,&repairs));REQUIRE(!repairs);OK(c->unmount(v));REQUIRE(!disk.allocated);
    std::printf("NTFS variant %u sector %u seven boot fields, lost primary or secondary, alternate disagreement and two cold retries byte exact PASS\n",version,s);
}
