// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
// Build a small active LFS 1.1 checkpoint. The open-attribute dump
// straddles a page boundary. The new tail supersedes an older main page.
static void metadata_checkpoint_test(Driver&driver){
    Disk disk(512,16u<<20);auto c=driver.c;auto rw=disk.host(),ro=disk.host(true);
    void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
    OK(driver.v->format(&rw,30,"CHECKPOINT",0));OK(c->mount(&rw,&v,&info));
    IfsFsExtentV2 span{};u32 count=0;
    OK(driver.df->map(v,"/$LogFile",0,&span,1,&count));REQUIRE(count==1&&span.length==2u<<20);
    OK(c->unmount(v));auto original=disk.image;
    auto put=[](u8*p,u64 x,u32 n=8){std::memcpy(p,&x,n);};
    auto protect=[&](u8*p,u32 off){
        put(p+4,off,2);put(p+6,9,2);put(p+off,0x6635,2);
        for(u32 j=1;j<=8;j++){
            std::memcpy(p+off+2*j,p+j*512-2,2);std::memcpy(p+j*512-2,p+off,2);
        }
    };
    constexpr u32 base=8*4096,start=3800,from=start+152,split=4096-from;
    constexpr u32 end=64+248+112-split;
    const u64 seq=1ull<<19,prev=seq+(base+start)/8,last=seq+(base+4096+end)/8;
    const u64 open=prev+19,names=last-14;
    for(u32 trial=0;trial<16;trial++){
        std::memcpy(disk.image.data(),original.data(),original.size());
        auto p=disk.image.data()+span.physical_offset;
        std::memset(p,0,span.length);
        for(u32 j=0;j<2;j++){
            const bool newer=j==(trial==1);
            auto head=p+j*4096,r=head+48;
            std::memcpy(head,"RSTR",4);put(head+16,4096,4);put(head+20,4096,4);put(head+24,48,2);
            put(head+26,1,2);put(head+28,1,2);
            put(r,newer?last:prev);put(r+8,1,2);put(r+10,65535,2);
            put(r+16,45,4);put(r+20,208,2);put(r+22,48,2);put(r+24,span.length);
            put(r+32,104,4);put(r+36,48,2);put(r+38,64,2);
            put(r+48,newer?prev:prev-15);put(r+56,newer?last:prev);put(r+64,UINT32_MAX,4);
            put(r+76,8,4);std::memcpy(r+80,"N\0T\0F\0S\0",8);
            if(trial==2&&newer)r[48]^=1;
            protect(head,30);
        }
        for(u32 j=8192;j<span.length;j+=4096){
            auto r=p+j;std::memcpy(r,"RCRD",4);put(r+16,1,4);put(r+20,1,2);put(r+22,1,2);
            put(r+8,seq/2+j/8+8);put(r+24,64,2);
        }
        auto first=p+base,old=p+(trial==1?8192:12288),tail=p+(trial==1?12288:8192);
        put(first+8,open);put(first+24,start+152,2);put(first+32,prev);
        auto a=first+start;
        put(a,prev);put(a+24,104,4);put(a+32,2,4);put(a+56,prev-7);
        std::memcpy(old,first,4096);put(old+8,base);
        auto b=tail+end;put(tail+8,base+4096);put(tail+24,end+152,2);put(tail+32,last);
        put(b,last);put(b+24,104,4);put(b+32,2,4);put(b+56,prev);
        put(b+64,open);put(b+72,names);put(b+96,156,4);put(b+100,18,4);
        u8 raw[360]{};
        auto dump=[&](u8*q,u64 lsn,u64 link,u32 bytes,u32 op){
            const u32 length=40+((bytes+7)&~7u);
            put(q,lsn);put(q+8,link);put(q+16,link);put(q+24,length,4);
            put(q+32,1,4);put(q+36,24,4);put(q+40,!link,2);
            put(q+48,op,2);put(q+52,40,2);put(q+54,bytes,2);put(q+56,length,2);put(q+60,24,2);
        };
        dump(raw,open,0,156,29);dump(raw+248,names,open,18,30);
        auto table=raw+88;put(table,44,2);put(table+2,3,2);put(table+4,3,2);
        for(u32 j=24;j<156;j+=44)put(table+j,UINT32_MAX,4);
        auto string=raw+248+88;put(string,24,2);put(string+2,8,2);
        std::memcpy(string+4,"$\0I\x00""3\x00""0\x00",8);
        if(trial==3)put(b+80,prev);
        if(trial==4)put(b+88,prev);
        if(trial==5)put(b+104,64);
        if(trial==6)put(old+start+56,prev-1);
        if(trial==7)put(p+base+4096+8,last+1);
        if(trial==8)put(raw+48,7,2);
        if(trial==9)put(raw+248+8,open+1);
        if(trial==10)put(table+4,2,2);
        if(trial==11)put(string+2,65534,2);
        if(trial==12)put(string,25,2);
        if(trial==13)put(b+96,UINT32_MAX,4);
        if(trial==14)put(tail+8,base+8192);
        std::memcpy(first+from,raw,split);std::memcpy(tail+64,raw+split,sizeof raw-split);
        for(u32 j=8192;j<span.length;j+=4096)protect(p+j,40);
        if(trial==15)tail[510]^=1;
        auto writes=disk.io.writes;
        for(auto h:{&ro,&rw}){
            v=nullptr;
            if(trial>=2){
                REQUIRE(c->mount(h,&v,&info)!=0&&!v&&disk.io.writes==writes&&!disk.allocated);
            }else{
                OK(c->mount(h,&v,&info));REQUIRE(disk.io.writes==writes);
                if(h==&rw)OK(c->create(v,"/written",IFS_FS_ENTRY_FILE));
                OK(c->unmount(v));REQUIRE(!disk.allocated);
            }
        }
        if(trial<2){
            OK(c->mount(&ro,&v,&info));Entry e{};e.structure_bytes=sizeof e;
            OK(c->stat(v,"/written",&e));OK(c->unmount(v));REQUIRE(!disk.allocated);
        }
    }
    std::puts("NTFS 3.0 paired restart, split metadata dump, 2 orders and 14 read-only/writable refusals PASS");
}
