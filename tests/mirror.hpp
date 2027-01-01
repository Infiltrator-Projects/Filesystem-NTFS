// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
// Damage one copy at a time on a disposable partition.
// A clean retry must restore exactly the original protected bytes.
static void mirror_repair(Driver&driver,Disk&disk,u32 variant){
    auto rw=disk.host(),ro=disk.host(true);auto c=driver.c;
    auto get=[](const u8*p){u64 v;std::memcpy(&v,p,8);return v;};
    u64 fixes=0;Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    const u32 sector=disk.sector;
    const auto clean=disk.image;
    const u64 cluster=sector*clean[13],mft=get(clean.data()+48)*cluster,mirror=get(clean.data()+56)*cluster;
    REQUIRE(clean[64]<128||clean[64]>=240);
    const u32 rs=clean[64]>=128?1u<<(256-clean[64]):cluster*clean[64];
    REQUIRE(rs>=1024&&rs<=4096&&rs>=sector&&mirror+4*rs<=clean.size());
    auto restore=[&](){std::memcpy(disk.image.data(),clean.data(),clean.size());};
    // Uniform loss of the signature, update array location and LSN.
    // Never reconstruct a changed sequence number or divergent payload.
    for(u64 pos:{mft,mirror})for(u32 n:{8u,16u})for(u8 fill:{0,255}){
        auto start=disk.io.writes;
        std::memset(disk.image.data()+pos,fill,n);disk.image[pos+16]^=1;
        REQUIRE(c->mount(&rw,&v,&info)!=0&&!v&&disk.io.writes==start);
        disk.image[pos+16]^=1;
        OK(c->mount(&rw,&v,&info));OK(driver.v->repair(v,0,&fixes));
        REQUIRE(fixes==1&&disk.io.writes==start+1&&disk.image==clean);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    // Erase complete fields through the start of the USA. This removes
    // the FILE sequence. The root index must independently agree on it.
    for(u64 pos:{mft,mirror})for(u32 id=0;id<4;id++){
        const u64 at=pos+id*rs,other=(pos==mft?mirror:mft)+id*rs;
        const u32 head=clean[at+4];REQUIRE(head==42||head==48);
        for(u32 n:{24u,32u,40u,head}){
            const u8 fill=(id+n/8)%2?255:0;
            auto start=disk.io.writes;
            std::memset(disk.image.data()+at,fill,n);
            disk.image[at+head]^=4;
            REQUIRE(c->mount(&rw,&v,&info)!=0&&!v&&disk.io.writes==start);
            disk.image[at+head]^=4;
            disk.image[other+16]^=0x40;
            REQUIRE(c->mount(&rw,&v,&info)!=0&&!v&&disk.io.writes==start);
            disk.image[other+16]^=0x40;
            OK(c->mount(&rw,&v,&info));REQUIRE(disk.io.writes==start);
            OK(driver.v->repair(v,0,&fixes));
            REQUIRE(fixes==1&&disk.io.writes==start+1&&disk.image==clean);
            OK(c->unmount(v));REQUIRE(!disk.allocated);
        }
    }
    for(u64 pos:{mft,mirror})for(u32 id=0;id<4;id++){
        const u64 at=pos+id*rs,other=(pos==mft?mirror:mft)+id*rs;
        const u32 off=clean[at+4],end=off+2*(rs/512+1);
        for(u32 first:{0u,off})for(u8 fill:{0,255}){
            const auto start=disk.io.writes;
            std::memset(disk.image.data()+at+first,fill,end-first);
            for(auto conflict:{at+end+8,at+rs-2,other+16}){
                disk.image[conflict]^=0x40;
                REQUIRE(c->mount(&rw,&v,&info)!=0&&!v&&disk.io.writes==start);
                disk.image[conflict]^=0x40;
            }
            OK(c->mount(&rw,&v,&info));REQUIRE(disk.io.writes==start);
            OK(driver.v->repair(v,0,&fixes));
            REQUIRE(fixes==1&&disk.io.writes==start+1&&disk.image==clean);
            OK(c->unmount(v));REQUIRE(!disk.allocated);
        }
    }
    if(sector==512){
        for(u64 pos:{mft,mirror})for(u32 id=0;id<4;id++)for(u8 fill:{0,255}){
            const u64 at=pos+id*rs,other=(pos==mft?mirror:mft)+id*rs;
            std::memset(disk.image.data()+at,fill,512);
            const auto start=disk.io.writes;
            // Keep the surviving payload and fixup, missing sector
            // pattern and independently named FILE sequence mandatory.
            for(auto conflict:{at+511,at+512,at+rs-2,other+16}){
                disk.image[conflict]^=0x40;
                REQUIRE(c->mount(&rw,&v,&info)!=0&&!v&&disk.io.writes==start);
                disk.image[conflict]^=0x40;
            }
            OK(c->mount(&rw,&v,&info));REQUIRE(disk.io.writes==start);
            OK(driver.v->repair(v,0,&fixes));REQUIRE(fixes==1&&disk.image==clean);
            OK(c->unmount(v));REQUIRE(!disk.allocated);
        }
        for(u64 pos:{mft,mirror})for(bool barrier:{false,true}){
            std::memset(disk.image.data()+pos,0,512);
            OK(c->mount(&rw,&v,&info));
            if(barrier)disk.fail_flush=disk.io.flushes+1;
            else disk.fail_write=disk.io.writes+1;
            REQUIRE(driver.v->repair(v,0,&fixes)==IFS_FS_IO_ERROR&&!fixes);
            REQUIRE(c->unmount(v)!=0&&!disk.allocated);
            disk.fail_write=disk.fail_flush=0;
            OK(c->mount(&rw,&v,&info));OK(driver.v->repair(v,0,&fixes));
            REQUIRE(fixes==u64(!barrier)&&disk.image==clean);
            OK(c->unmount(v));REQUIRE(!disk.allocated);
        }
        for(u64 pos:{mft,mirror}){
            std::memset(disk.image.data()+pos,255,512);
            auto partial=rw;
            partial.write_at=[](void*ctx,u64 at,const void*src,u32 n){
                auto&d=*(Disk*)ctx;REQUIRE(d.valid(at,n));
                bool stop=++d.io.writes==d.fail_write;
                std::memcpy(d.image.data()+at,src,stop?231:n);return stop?-1:0;
            };
            OK(c->mount(&partial,&v,&info));disk.fail_write=disk.io.writes+1;
            REQUIRE(driver.v->repair(v,0,&fixes)==IFS_FS_IO_ERROR&&!fixes);
            REQUIRE(c->unmount(v)!=0&&!disk.allocated);
            for(u32 k=0;k<512;k++)REQUIRE(disk.image[pos+k]==255);
            disk.fail_write=0;
            OK(c->mount(&rw,&v,&info));OK(driver.v->repair(v,0,&fixes));
            REQUIRE(fixes==1&&disk.image==clean);
            OK(c->unmount(v));REQUIRE(!disk.allocated);
        }
        std::printf("NTFS %u first sector, 16 erasures, 64 refusals and 6 cold retries PASS\n",variant);
    }
    for(bool array:{false,true})for(bool barrier:{false,true}){
        std::memset(disk.image.data()+mft,0,clean[mft+4]+(array?2*(rs/512+1):0));
        OK(c->mount(&rw,&v,&info));
        if(barrier)disk.fail_flush=disk.io.flushes+1;
        else disk.fail_write=disk.io.writes+1;
        REQUIRE(driver.v->repair(v,0,&fixes)==IFS_FS_IO_ERROR&&!fixes);
        REQUIRE(c->unmount(v)!=0&&!disk.allocated);
        disk.fail_write=disk.fail_flush=0;
        OK(c->mount(&rw,&v,&info));OK(driver.v->repair(v,0,&fixes));
        REQUIRE(fixes==u64(!barrier)&&disk.image==clean);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    std::printf("NTFS variant %u sector %u root-confirmed primary and mirror headers, 64 losses and 4 cold retries PASS\n",variant,sector);
    auto damage=[&](){
        disk.image[mirror+510]^=1;
        std::memset(disk.image.data()+mirror+4*rs-512,255,512);
    };
    const auto writes=disk.io.writes;
    damage();
    OK(c->mount(&ro,&v,&info));
    IfsFsExtentV2 location[128]{};u32 mapped=0;
    OK(driver.df->map(v,"/$LogFile",0,location,128,&mapped));
    REQUIRE(mapped&&location[0].logical_offset==0&&location[0].length>=8192);
    REQUIRE(driver.v->check(v,0,&fixes)!=0);
    OK(c->unmount(v));
    auto log=disk.image.data()+location[0].physical_offset;
    // In a blank log change the last byte of the first extent. On a
    // Windows checkpoint break only the second restart page's fixup.
    auto bad=!std::memcmp(log,"RSTR",4)?log+4096+510:log+location[0].length-1;
    *bad^=1;REQUIRE(c->mount(&rw,&v,&info)!=0&&!v);*bad^=1;
    // Surviving different data, a stale but protected FILE, and a
    // primary with a bad update sequence all require native inspection.
    disk.image[mirror+91]^=2;
    REQUIRE(c->mount(&rw,&v,&info)!=0&&!v);restore();
    disk.image[mirror+rs+90]^=1;
    REQUIRE(c->mount(&rw,&v,&info)!=0&&!v);restore();
    damage();disk.image[mft+510]^=1;
    REQUIRE(c->mount(&rw,&v,&info)!=0&&!v);restore();
    damage();OK(c->mount(&rw,&v,&info));REQUIRE(info.variant==variant);
    Entry e{};e.structure_bytes=sizeof e;
    REQUIRE(c->stat(v,"/",&e)==IFS_FS_BUSY&&c->create(v,"/locked",IFS_FS_ENTRY_FILE)==IFS_FS_BUSY);
    disk.image[mirror+511]^=2;
    REQUIRE(driver.v->repair(v,0,&fixes)!=0&&!fixes&&disk.io.writes==writes);
    disk.image[mirror+511]^=2;
    disk.image[mft+510]^=1;
    REQUIRE(driver.v->repair(v,0,&fixes)!=0&&!fixes&&disk.io.writes==writes);
    disk.image[mft+510]^=1;
    OK(driver.v->repair(v,0,&fixes));REQUIRE(fixes==2&&disk.io.writes==writes+2&&clean==disk.image);
    OK(driver.v->repair(v,0,&fixes));REQUIRE(!fixes&&disk.io.writes==writes+2);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    for(int i=1;i<=3;i++){
        damage();OK(c->mount(&rw,&v,&info));
        if(i==3)disk.fail_flush=disk.io.flushes+1;
        else disk.fail_write=disk.io.writes+i;
        REQUIRE(driver.v->repair(v,0,&fixes)==IFS_FS_IO_ERROR&&!fixes);
        REQUIRE(c->unmount(v)!=0&&!disk.allocated);
        disk.fail_flush=disk.fail_write=0;
        OK(c->mount(&rw,&v,&info));OK(driver.v->repair(v,0,&fixes));
        REQUIRE(fixes==u64(3-i)&&disk.image==clean);OK(c->unmount(v));
        OK(c->mount(&ro,&v,&info));OK(driver.v->check(v,0,&fixes));REQUIRE(!fixes);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    std::printf("NTFS variant %u sector %u mirror repair, changed evidence, three cold retries byte exact PASS\n",variant,sector);
    // Exercise the reverse direction on this image. Include FILE zero,
    // so opening the MFT itself depends on the verified alternate.
    auto tear=[&](){
        disk.image[mft+510]^=1;
        std::memset(disk.image.data()+mft+4*rs-512,0,512);
    };
    const auto before=disk.io.writes;
    tear();REQUIRE(c->mount(&ro,&v,&info)!=0&&!v);
    disk.image[mft+97]^=1;
    REQUIRE(c->mount(&rw,&v,&info)!=0&&!v);restore();
    tear();disk.image[mft+4*rs-450]=0x61;
    REQUIRE(c->mount(&rw,&v,&info)!=0&&!v);restore();
    tear();disk.image[mirror+2*rs+510]^=1;
    REQUIRE(c->mount(&rw,&v,&info)!=0&&!v);restore();
    tear();*bad^=1;
    REQUIRE(c->mount(&rw,&v,&info)!=0&&!v);restore();
    tear();OK(c->mount(&rw,&v,&info));
    REQUIRE(c->stat(v,"/",&e)==IFS_FS_BUSY&&c->create(v,"/locked",IFS_FS_ENTRY_FILE)==IFS_FS_BUSY);
    REQUIRE(driver.df->recover(v,0,&fixes)==IFS_FS_UNSUPPORTED&&!fixes);
    for(auto pos:{mirror+510,mft+511}){
        disk.image[pos]^=2;
        REQUIRE(driver.v->repair(v,0,&fixes)!=0&&!fixes&&disk.io.writes==before);
        disk.image[pos]^=2;
    }
    OK(driver.v->repair(v,0,&fixes));REQUIRE(fixes==2&&disk.io.writes==before+2&&clean==disk.image);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    for(u32 i=1;i<=3;i++){
        tear();OK(c->mount(&rw,&v,&info));
        if(i==3)disk.fail_flush=disk.io.flushes+1;
        else disk.fail_write=disk.io.writes+i;
        REQUIRE(driver.v->repair(v,0,&fixes)==IFS_FS_IO_ERROR&&!fixes);
        REQUIRE(c->unmount(v)!=0&&!disk.allocated);
        disk.fail_flush=disk.fail_write=0;
        OK(c->mount(&rw,&v,&info));OK(driver.v->repair(v,0,&fixes));
        REQUIRE(fixes==3-i&&disk.image==clean);OK(c->unmount(v));
        OK(c->mount(&ro,&v,&info));OK(driver.v->check(v,0,&fixes));REQUIRE(!fixes);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    for(u32 i:{1u,2u}){
        disk.image[mft+i*rs+510]^=2;
        OK(c->mount(&rw,&v,&info));OK(driver.v->repair(v,0,&fixes));
        REQUIRE(fixes==1&&disk.image==clean);OK(c->unmount(v));
    }
    std::printf("NTFS variant %u sector %u primary MFT 0-3 and three cold retries byte exact PASS\n",variant,sector);
}
