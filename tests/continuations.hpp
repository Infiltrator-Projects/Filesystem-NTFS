// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
// Controlled LFS 2.0 records on a disposable 4 KiB FILE volume. The
// middle page of the second update contains no complete log record.
static void continuation_history(Driver&driver){
    Disk disk(4096,16u<<20);
    auto c=driver.c;auto rw=disk.host(),ro=disk.host(true);
    void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
    OK(driver.v->format(&rw,1,"LOG",0));OK(c->mount(&rw,&v,&info));
    constexpr u32 size=3000;
    std::vector<u8> before(size),between(size),after(size),out(size);
    for(u32 i=0;i<size;i++){
        before[i]=u8(i*13+7);between[i]=i<1504?u8(i*41+3):before[i];after[i]=u8(i*71+9);
    }
    OK(c->create(v,"/large",IFS_FS_ENTRY_FILE));OK(c->write(v,"/large",0,before.data(),size));
    auto address=[&](const char*name){
        IfsFsExtentV2 span{};u32 n=0;
        OK(driver.df->map(v,name,0,&span,1,&n));REQUIRE(n==1);
        return span.physical_offset;
    };
    const auto mft=address("/$MFT"),log=address("/$LogFile"),value=address("/large");
    const u64 file=value/4096*4096;
    REQUIRE(file>=mft+27*4096&&value-file>=24&&value-file+size<4096);
    OK(c->unmount(v));auto original=disk.image;
    auto put=[](u8*p,u64 x,u32 n=8){std::memcpy(p,&x,n);};
    auto protect=[&](u8*p,u32 off){
        put(p+4,off,2);put(p+6,9,2);put(p+off,0x5533,2);
        for(u32 j=1;j<=8;j++){
            std::memcpy(p+off+2*j,p+j*512-2,2);std::memcpy(p+j*512-2,p+off,2);
        }
    };
    constexpr u32 base=34*4096;
    const u64 first=(1ull<<19)+(base+64)/8,open=first+33,small=open+16,large=small+387;
    for(u32 trial=0;trial<10;trial++){
        std::memcpy(disk.image.data(),original.data(),original.size());
        auto head=disk.image.data()+log,a=head+base,b=a+4096,last=b+4096;
        std::memset(a,0,3*4096);
        const bool undo=trial==1||trial==3;
        auto frame=[&](u8*p,u64 seq,u64 prev,u32 kind,u32 length){
            put(p,seq);put(p+8,prev);put(p+24,length,4);put(p+32,1,4);put(p+36,24,4);
            auto op=p+48;put(op,kind,2);put(op+4,40,2);put(op+12,24,2);
            return op;
        };
        auto update=[&](u8*p,u64 seq,u64 prev,u32 n,const u8*old,const u8*next){
            auto op=frame(p,seq,prev,7,40+2*n);
            put(op+2,7,2);put(op+6,n,2);put(op+8,40+n,2);put(op+10,n,2);put(op+14,1,2);
            put(op+16,value-file-24,2);put(op+18,24,2);put(op+22,8,2);
            put(op+24,(file-mft)/4096);put(op+32,file/4096);
            std::memcpy(op+40,next,n);std::memcpy(op+40+n,old,n);
        };
        put(a+64,first);put(a+88,56,4);put(a+96,1,4);
        put(a+168,first+13);put(a+192,112,4);put(a+200,2,4);
        put(a+216,1);put(a+224,first);put(a+320,first);
        auto opened=frame(a+328,open,0,28,80);
        put(opened+6,40,2);put(opened+8,80,2);put(opened+32,UINT64_MAX);
        put(opened+40,UINT32_MAX,4);put(opened+48,0x80,4);put(opened+56,1ull<<48);
        update(a+456,small,open,1504,before.data(),between.data());
        u8 full[6088]{};update(full,large,small,size,between.data(),after.data());
        put(full+16,small);put(full+40,1,2);
        std::memcpy(a+3552,full,544);std::memcpy(b+64,full+544,4032);
        std::memcpy(last+64,full+4576,1512);
        const u64 tip=undo?large:first+1024+1512/8;
        if(!undo){
            auto done=frame(last+1576,tip,large,27,40);put(done+2,1,2);put(done+8,40,2);
        }
        for(u32 j=0;j<3;j++){
            auto p=a+j*4096;std::memcpy(p,"RCRD",4);
            put(p+8,j==2?tip:large);put(p+16,j==1?0:1,4);
            put(p+20,3,2);put(p+22,j+1,2);put(p+24,!j?3552:j==1?64:undo?1576:1664,2);
            put(p+32,!j?small:j==1?0:tip);
        }
        for(u32 slot:{17u,33u}){
            auto tail=head+slot*4096;std::memcpy(tail,b,4096);
            put(tail+60,base+4096,4);
            if(slot==33){
                if(trial==5)tail[1034]^=1;
                if(trial==6)put(tail+60,base+8192,4);
                if(trial==7)put(tail+32,small);
                if(trial==8)put(tail+22,3,2);
            }
            protect(tail,40);
        }
        for(u32 j=0;j<3;j++)protect(a+j*4096,40);
        if(trial==2||trial==3||trial==4)std::memset(b,0xff,4096);
        if(trial==4)std::memset(head+17*4096,0xff,4096);
        if(trial==9)b[510]^=1;
        std::memset(head,0,4096);std::memcpy(head,"RSTR",4);
        put(head+16,4096,4);put(head+20,4096,4);put(head+24,48,2);put(head+28,2,2);
        auto r=head+48;put(r,tip);put(r+8,1,2);put(r+10,65535,2);
        put(r+16,45,4);put(r+20,224,2);put(r+22,64,2);put(r+24,2u<<20);
        put(r+32,undo?6040:40,4);put(r+36,48,2);put(r+38,64,2);
        put(r+64,first);put(r+72,first+13);put(r+80,UINT32_MAX,4);put(r+92,8,4);
        std::memcpy(r+96,"N\0T\0F\0S\0",8);protect(head,30);std::memcpy(head+4096,head,4096);
        const auto writes=disk.io.writes;
        REQUIRE(c->mount(&ro,&v,&info)==IFS_FS_BUSY&&!v);
        if(trial>=4&&trial<=8){
            REQUIRE(c->mount(&rw,&v,&info)!=0&&!v&&!disk.allocated&&writes==disk.io.writes);
            continue;
        }
        OK(c->mount(&rw,&v,&info));REQUIRE(disk.io.writes==writes);
        u64 repaired=0;
        if(trial==9){
            disk.fail_flush=disk.io.flushes+1;
            REQUIRE(driver.v->repair(v,0,&repaired)!=0&&!repaired);
            REQUIRE(c->unmount(v)!=0&&!disk.allocated);disk.fail_flush=0;
            OK(c->mount(&rw,&v,&info));
        }
        OK(driver.v->repair(v,0,&repaired));REQUIRE(repaired==1);OK(c->unmount(v));
        OK(c->mount(&ro,&v,&info));OK(c->read(v,"/large",0,out.data(),size));
        REQUIRE(out==(undo?before:after));OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    std::puts("LFS 2.0 three-page record, continuation-only tails, redo, undo and cold restart PASS");
}
