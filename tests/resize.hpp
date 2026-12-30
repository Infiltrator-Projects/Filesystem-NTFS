// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
static void test_resize(Driver&driver){
    constexpr u64 MB=1ull<<20,initial=16*MB,grown=27*MB,smaller=8*MB;
    auto c=driver.c;auto ops=driver.v;
    for(u32 variant:{1u,12u,30u})for(u32 sector:{512u,4096u}){
        Disk disk(sector,grown+MB);auto h=disk.host(),small=h,ro=disk.host(true);
        small.volume_bytes=initial;
        OK(ops->format(&small,variant,"Resize",0));Info info{sizeof(Info)};void*v=nullptr;
        OK(c->mount(&h,&v,&info));
        OK(c->create(v,"/keep",IFS_FS_ENTRY_FILE));OK(c->write(v,"/keep",5812,"data",4));
        const auto writes=disk.io.writes;
        OK(ops->resize(v,initial,0));REQUIRE(ops->resize(v,initial+1,0));
        REQUIRE(ops->resize(v,7*MB,0));REQUIRE(ops->resize(v,h.volume_bytes+sector,0));
        REQUIRE(ops->resize(v,grown,1));
        disk.cancelled=true;REQUIRE(ops->resize(v,grown,0)==IFS_FS_BUSY);disk.cancelled=false;
        REQUIRE(disk.io.writes==writes);
        OK(c->unmount(v));std::memset(disk.image.data()+initial,0xa6,disk.image.size()-initial);
        auto verify=[&](u64 size){
            OK(ops->query(v,&info));REQUIRE(info.total_bytes==size-sector&&info.variant==variant);
            char buf[4];OK(c->read(v,"/keep",5812,buf,4));REQUIRE(!std::memcmp(buf,"data",4));
            u64 errors=0;OK(ops->check(v,0,&errors));REQUIRE(!errors);
            REQUIRE(!std::memcmp(disk.image.data(),disk.image.data()+size-sector,sector));
            for(u64 j=grown;j<disk.image.size();j++)REQUIRE(disk.image[j]==0xa6);
        };
        u64 from=initial;
        for(u64 to:{grown,smaller}){
            const auto original=disk.image;
            OK(c->mount(&h,&v,&info));disk.io={};
            OK(ops->resize(v,to,0));auto count=disk.io;verify(to);
            OK(c->unmount(v));OK(c->mount(&ro,&v,&info));verify(to);
            REQUIRE(ops->resize(v,from,0)==IFS_FS_ACCESS);OK(c->unmount(v));
            for(unsigned mode:{0u,1u})for(u64 fault=1;fault<=(mode?count.writes:count.flushes);fault++){
                disk.image=original;OK(c->mount(&h,&v,&info));disk.io={};
                (mode?disk.fail_write:disk.fail_flush)=fault;
                REQUIRE(ops->resize(v,to,0)==IFS_FS_IO_ERROR);
                disk.fail_write=disk.fail_flush=0;OK(c->unmount(v));
                OK(c->mount(&ro,&v,&info));verify(from);OK(c->unmount(v));REQUIRE(!disk.allocated);
            }
            disk.image=original;OK(c->mount(&h,&v,&info));OK(ops->resize(v,to,0));verify(to);
            OK(c->unmount(v));from=to;
            std::printf("NTFS %u sector %u resize to %llu MB, %llu injected failures PASS\n",variant,sector,
                        (unsigned long long)(to/MB),(unsigned long long)(count.writes+count.flushes));
        }
        OK(c->mount(&h,&v,&info));OK(c->write(v,"/keep",0,"after",5));OK(c->unmount(v));
        auto exact=ro;exact.volume_bytes=smaller;OK(c->mount(&exact,&v,&info));verify(smaller);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    // Grow past one full 4096-byte bitmap cluster, then fit in one again.
    Disk disk(512,144*MB);auto h=disk.host(),small=h;small.volume_bytes=32*MB;
    OK(ops->format(&small,1,"Bitmap",0));Info info{sizeof(Info)};void*v=nullptr;
    OK(c->mount(&h,&v,&info));OK(ops->resize(v,h.volume_bytes,0));
    OK(c->create(v,"/large",IFS_FS_ENTRY_FILE));std::vector<u8> data(38*MB,0x43);
    OK(c->write(v,"/large",0,data.data(),data.size()));
    auto writes=disk.io.writes;REQUIRE(ops->resize(v,small.volume_bytes,0)==IFS_FS_ACCESS&&disk.io.writes==writes);
    OK(c->unmount(v));OK(c->mount(&h,&v,&info));
    u8 tail=0;OK(c->read(v,"/large",data.size()-1,&tail,1));REQUIRE(tail==0x43);
    OK(c->remove(v,"/large"));OK(ops->resize(v,small.volume_bytes,0));
    u64 errors=1;OK(ops->check(v,0,&errors));REQUIRE(!errors);OK(c->unmount(v));
    REQUIRE(!disk.allocated);std::puts("NTFS bitmap relocation and live tail refusal PASS");
}
static void large_units(Driver&d){
    for(u32 sector:{512u,4096u}){
        Disk disk(sector,96ull<<20);auto h=disk.host(),ro=disk.host(true);
        auto c=d.c;auto ops=d.v;Info info{sizeof(Info)};void*v=nullptr;
        for(u32 unit=8192;unit<=2u<<20;unit*=2){
            auto small=h;small.volume_bytes=80ull<<20;
            OK(ops->format(&small,1,"Allocation",unit));
            REQUIRE(disk.image[13]==(unit/sector<=128?unit/sector:256-__builtin_ctz(unit/sector)));
            // Inspect the initial attributes before later edits can rebuild them.
            auto word=[](const u8*p){return u32(p[0])+(u32(p[1])<<8);};
            auto number=[&](const u8*p){return word(p)+(word(p+2)<<16);};
            const u32 record=sector<1024?1024:sector;
            u32 roots=0;
            for(u32 id:{5u,9u,11u,24u,25u,26u}){
                const auto file=disk.image.data()+u64(number(disk.image.data()+48))*unit+id*record;
                for(u32 a=word(file+20);a+24<=record&&number(file+a)!=0xffffffffu;){
                    const u32 n=number(file+a+4);REQUIRE(n>=24&&n<=record-a);
                    if(number(file+a)==0x90){
                        const auto start=word(file+a+20);REQUIRE(start+16<=n);
                        const auto key=file+a+start;
                        REQUIRE(number(key+8)==4096&&key[12]==8);roots++;
                    }
                    a+=n;
                }
            }
            REQUIRE(roots==8);
            OK(c->mount(&h,&v,&info));REQUIRE(info.block_bytes==unit);
            OK(c->create(v,"/child",IFS_FS_ENTRY_DIRECTORY));OK(c->create(v,"/child/proof",IFS_FS_ENTRY_FILE));
            OK(c->write(v,"/child/proof",unit-2,"abcd",4));
            OK(ops->resize(v,h.volume_bytes,0));OK(c->unmount(v));
            if(unit/record>27){
                auto mirror=disk.image.data()+u64(number(disk.image.data()+56))*unit;
                auto mft=disk.image.data()+u64(number(disk.image.data()+48))*unit;
                REQUIRE(word(mft+27*record+22)&1);
                for(u32 j=16;j<unit/record;j++){
                    const auto slot=mirror+j*record;
                    REQUIRE(!std::memcmp(slot,"FILE",4)&&!word(slot+18)&&!word(slot+22)&&number(slot+44)==j);
                }
            }
            OK(c->mount(&ro,&v,&info));char sample[5]{};
            OK(c->read(v,"/child/proof",unit-3,sample,5));REQUIRE(!std::memcmp(sample,"\0abcd",5));
            u64 errors=1;OK(ops->check(v,0,&errors));REQUIRE(!errors);
            OK(c->unmount(v));REQUIRE(!disk.allocated);
            if(unit==32768&&sector==512){
                // Model an existing full mirror from a different formatter.
                // A contradictory live entry must still stop the writer.
                auto mirror=disk.image.data()+u64(number(disk.image.data()+56))*unit;
                auto mft=disk.image.data()+u64(number(disk.image.data()+48))*unit;
                std::memcpy(mirror,mft,unit);mirror[27*record+88]^=1;
                const auto before=disk.io.writes;
                REQUIRE(c->mount(&h,&v,&info)!=0&&!v&&disk.io.writes==before);
                mirror[27*record+88]^=1;
                OK(c->mount(&h,&v,&info));
                OK(c->write(v,"/child/proof",unit+7,"e",1));
                OK(c->create(v,"/later",IFS_FS_ENTRY_FILE));
                OK(ops->check(v,0,&errors));REQUIRE(!errors);
                OK(c->unmount(v));REQUIRE(!std::memcmp(mirror,mft,unit));
                std::puts("NTFS full-cluster mirror updates and divergence refusal PASS");
            }
            std::printf("NTFS sector %u allocation unit %u format, directory, data, mirror and resize PASS\n",sector,unit);
        }
        const auto writes=disk.io.writes;
        for(u32 bad:{8191u,65537u,4194304u})REQUIRE(ops->format(&h,1,"Invalid",bad));
        for(u32 early:{12u,30u})REQUIRE(ops->format(&h,early,"Invalid",131072));
        REQUIRE(writes==disk.io.writes);
    }
}
