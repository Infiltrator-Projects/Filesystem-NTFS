// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
#include "mirror-extended.hpp"
#include "shrink-gaps.hpp"
static void shrink_occupied_tail(Driver&driver){
    constexpr u64 MB=1u<<20,initial=16*MB,smaller=8*MB;
    auto c=driver.c;auto ops=driver.v;
    auto meta=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_METADATA);
    auto ads=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_STREAMS);
    for(u32 variant:{1u,12u,30u})for(u32 sector:{512u,4096u}){
        Disk disk(sector,initial);auto h=disk.host(),ro=disk.host(true);
        Info info{sizeof(Info)};void*v=nullptr;
        OK(ops->format(&h,variant,"Retain",0));OK(c->mount(&h,&v,&info));
        OK(c->create(v,"/pad",IFS_FS_ENTRY_FILE));
        char path[24];const u32 files=variant==1?17:3;
        auto name=[&](u32 i){std::snprintf(path,sizeof path,"/file-%u",i);return path;};
        for(u32 i=0;i<files;i++)OK(c->create(v,name(i),IFS_FS_ENTRY_FILE));
        OK(meta->hardlink(v,name(0),"/saved"));
        u64 allocation=9*MB;
        OK(meta->set_xattr(v,"/pad","system.ntfs_allocation_size",&allocation,8,0));
        std::vector<u8> expected(49161),actual(expected.size());u32 done=0;
        for(u32 i=0;i<expected.size();i++)expected[i]=u8(i*137+19);
        for(u32 i=0;i<files;i++){
            expected[0]=u8(i+1);
            if(variant==1&&(i==1||i==2)){
                IfsFsMetadataV2 policy{sizeof(IfsFsMetadataV2)};
                policy.mask=IFS_FS_METADATA_ATTRIBUTES;policy.attributes=i==1?0x220:0x820;
                OK(meta->set(v,name(i),&policy));
            }
            OK(c->write(v,name(i),i==1?65536:0,expected.data(),expected.size()));
        }
        OK(ads->write(v,"/saved","other",0,expected.data(),expected.size(),&done));
        REQUIRE(done==expected.size());
        // Check that the exercise really requires moving live user bytes.
        bool beyond=false;
        for(u64 j=smaller;j+4096<=initial;j+=4096)
            if(!std::memcmp(disk.image.data()+j,expected.data(),4096))beyond=true;
        REQUIRE(beyond);
        const auto before=disk.io.writes;
        const int denied=ops->resize(v,smaller,0);
        REQUIRE((denied==IFS_FS_ACCESS||denied==IFS_FS_NO_SPACE)&&before==disk.io.writes);
        OK(c->remove(v,"/pad"));OK(c->unmount(v));
        const auto original=disk.image;
        auto verify=[&](u64 size){
            ro.volume_bytes=size;OK(c->mount(&ro,&v,&info));
            REQUIRE(info.total_bytes==size-sector&&info.variant==variant);
            for(u32 i=0;i<files;i++){
                expected[0]=u8(i+1);const auto key=i?name(i):"/saved";
                OK(c->read(v,key,i==1?65536:0,actual.data(),actual.size()));REQUIRE(actual==expected);
                if(i==1){u8 hole=1;OK(c->read(v,key,8192,&hole,1));REQUIRE(!hole);}
            }
            actual[17]^=1;
            OK(ads->read(v,name(0),"other",0,actual.data(),actual.size(),&done));
            REQUIRE(done==expected.size()&&actual==expected);
            u64 errors=1;OK(ops->check(v,0,&errors));REQUIRE(!errors);
            OK(c->unmount(v));REQUIRE(!disk.allocated);
        };
        OK(c->mount(&h,&v,&info));disk.io={};
        OK(ops->resize(v,smaller,0));const auto counts=disk.io;
        OK(c->unmount(v));verify(smaller);
        for(bool write:{false,true})for(u64 j=1;j<=(write?counts.writes:counts.flushes);j++){
            disk.image=original;OK(c->mount(&h,&v,&info));disk.io={};
            (write?disk.fail_write:disk.fail_flush)=j;
            REQUIRE(ops->resize(v,smaller,0)==IFS_FS_IO_ERROR);
            disk.fail_write=disk.fail_flush=0;OK(c->unmount(v));verify(initial);
        }
        std::printf("NTFS %u sector %u shrink %u files, alias, stream and %llu failures PASS\n",
                    variant,sector,files,(unsigned long long)(counts.writes+counts.flushes));
    }
}
static void test_resize(Driver&driver){
    shrink_occupied_tail(driver);
    for(u32 variant:{1u,30u})for(u32 sector:{512u,4096u})shrink_gaps(driver,sector,variant);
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
            if(unit==8192||unit==65536||unit==2097152)extended_mirror(d,disk,unit);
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
