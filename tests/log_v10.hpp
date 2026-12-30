// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
// No archived data. Build a small LFS 1.0 checkpoint over a genuine
// NTFS 1.1 formatted volume. Manufacture a durable write whose VDL
// update is committed in the log but not yet on the FILE page.
static void nt31_restart(Driver&d){
    Disk disk(512,16u<<20);auto c=d.c;auto rw=disk.host(),ro=disk.host(true);
    void*v=nullptr;Info info{sizeof(Info)};
    OK(d.v->format(&rw,11,"NT31",0));OK(c->mount(&rw,&v,&info));
    OK(c->create(v,"/saved",IFS_FS_ENTRY_FILE));
    std::vector<u8> bytes(16384),out(bytes.size());
    for(u32 j=0;j<bytes.size();j++)bytes[j]=u8(j*31+7);
    OK(c->write(v,"/saved",0,bytes.data(),bytes.size()));
    IfsFsExtentV2 span{};u32 count=0;
    OK(d.df->map(v,"/$LogFile",0,&span,1,&count));REQUIRE(count==1&&span.length==2u<<20);
    OK(c->unmount(v));const auto original=disk.image;
    auto put=[](u8*p,u64 x,u32 n=8){std::memcpy(p,&x,n);};
    auto get=[](const u8*p,u32 n=8){u64 a=0;std::memcpy(&a,p,n);return a;};
    auto protect=[&](u8*p){
        put(p+4,30,2);put(p+6,9,2);put(p+30,37,2);
        for(u32 k=1;k<=8;k++){put(p+30+2*k,get(p+512*k-2,2),2);put(p+512*k-2,37,2);}
    };
    const u64 mft=get(original.data()+48),slot=16,vcn=slot*2;
    constexpr u64 seq=1u<<19,prev=seq+1024+6,start=prev+512,first=start+512;
    constexpr u32 open=112,names=8,dirty=224;
    const u64 second=first+(88+open)/8,third=first+512,last=third+(88+dirty)/8;
    auto base=disk.image.data(),p=base+span.physical_offset,record=base+(mft+vcn)*512;
    u32 pos=get(record+20,2);
    while(pos<960&&get(record+pos,4)!=128){
        u32 length=get(record+pos+4,4);REQUIRE(length>=24&&length<=1024-pos);pos+=length;
    }
    REQUIRE(pos<960&&record[pos+8]&&get(record+pos+56)==bytes.size());
    for(u32 trial=0;trial<20;trial++){
        std::memcpy(base,original.data(),original.size());
        put(record+pos+56,4096);
        for(u32 j=0;j<2;j++){
            auto h=p+j*4096,r=h+48;
            bool latest=(trial==1)==bool(j);
            std::memset(h,0,4096);std::memcpy(h,"RSTR",4);put(h+8,span.length);
            put(h+16,4096,4);put(h+20,4096,4);put(h+24,48,2);put(h+28,1,2);
            put(r,latest?last:prev);put(r+8,1,2);put(r+10,65535,2);put(r+14,1,2);
            put(r+16,45,4);put(r+24,span.length);put(r+32,64,4);put(r+36,40,2);put(r+38,48,2);
            put(r+40,latest?start:prev-22);put(r+48,latest?last:prev);put(r+56,UINT32_MAX,4);
            put(r+68,8,4);std::memcpy(r+72,"N\0T\0F\0S\0",8);protect(h);
        }
        auto frame=[&](u64 lsn,u32 len,u32 type,u64 previous=0,u64 undo=0){
            auto r=p+8*(lsn-seq);std::memset(r,0,len+48);
            put(r,lsn);put(r+8,previous);put(r+16,undo);put(r+24,len,4);
            put(r+32,type,4);if(type==1)put(r+36,24,4);
            return r;
        };
        for(auto l:{prev,start+18,second,last}){
            auto h=p+(8*(l-seq)/4096)*4096;
            std::memcpy(h,"RCRD",4);put(h+8,l);put(h+16,1,4);put(h+20,1,2);put(h+22,1,2);
        }
        frame(prev,64,2);
        auto op=frame(start,96,1);
        put(op+48,11,2);put(op+50,11,2);put(op+52,48,2);put(op+54,24,2);
        put(op+56,72,2);put(op+58,24,2);put(op+60,24,2);put(op+62,2,2);
        put(op+64,pos,2);put(op+72,vcn);put(op+80,mft+vcn);put(op+88,mft+vcn+1);
        for(auto q:{op+96,op+120}){
            put(q,get(record+pos+40));put(q+8,q==op+96?bytes.size():4096);put(q+16,bytes.size());
        }
        auto done=frame(start+18,40,1,start);
        put(done+48,27,2);put(done+50,1,2);put(done+52,40,2);
        put(done+56,40,2);put(done+58,8,2);put(done+60,24,2);
        auto dump=[&](u64 n,u64 back,u32 len,u32 kind){
            auto q=frame(n,40+len,1,back,back);
            put(q+48,kind,2);put(q+52,40,2);put(q+54,len,2);put(q+56,len+40,2);put(q+60,24,2);
            return q+88;
        };
        auto table=[&](u8*q,u32 size){
            put(q,size,2);put(q+2,2,2);put(q+4,1,4);put(q+12,UINT32_MAX,4);
            put(q+16,24+size,4);put(q+20,24+size,4);put(q+24,UINT32_MAX,4);return q+24;
        };
        auto entry=table(dump(first,0,open,29),44);
        put(entry+8,get(base+mft*512+16,2)<<48);put(entry+24,1,4);put(entry+28,128,4);
        auto list=dump(second,first,names,30);
        auto row=table(dump(third,second,dirty,31),100);
        put(row+4,24,4);put(row+8,4096,4);put(row+12,8,4);put(row+20,vcn);put(row+28,start);
        for(u32 j=0;j<8;j++)put(row+36+j*8,mft+vcn+j);
        auto cp=frame(last,64,2);
        put(cp+56,start+18);put(cp+64,first);put(cp+72,second);put(cp+80,third);
        put(cp+96,open,4);put(cp+100,names,4);put(cp+104,dirty,4);
        switch(trial){
        case 2:op[80]^=1;break;
        case 3:op[88]^=1;break;
        case 4:op[120]^=1;break;
        case 5:op[128]^=1;break;
        case 6:op[104]^=1;break;
        case 7:op[112]^=1;break;
        case 8:done[48]^=1;break;
        case 9:done[8]^=1;break;
        case 10:entry[8]^=1;break;
        case 11:row[28]^=1;break;
        case 12:row[36+7*8]^=1;break;
        case 13:list[0]=24;break;
        case 14:cp[88]=1;break;
        case 15:cp[100]^=1;break;
        case 16:cp[112]=0;break;
        case 17:p[6*4096]=0;break;
        case 18:put(op+64,65535,2);break;
        case 19:cp[104]^=1;break;
        }
        for(u32 i=2;i<6;i++)protect(p+i*4096);
        auto writes=disk.io.writes;
        if(trial>=2){
            for(auto h:{&rw,&ro})REQUIRE(c->mount(h,&v,&info)!=0&&!v&&!disk.allocated);
            REQUIRE(writes==disk.io.writes);continue;
        }
        REQUIRE(c->mount(&ro,&v,&info)==IFS_FS_BUSY&&!v&&!disk.allocated);
        OK(c->mount(&rw,&v,&info));REQUIRE(writes==disk.io.writes);
        u64 fixed=0;
        REQUIRE(c->read(v,"/saved",0,out.data(),1)==IFS_FS_BUSY);
        row[28]^=1;REQUIRE(d.v->repair(v,0,&fixed)!=0&&!fixed&&disk.io.writes==writes);row[28]^=1;
        OK(d.v->repair(v,0,&fixed));REQUIRE(fixed==1);
        REQUIRE(get(record+pos+56)==bytes.size()&&get(record+8)==start);
        OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
        OK(c->read(v,"/saved",0,out.data(),out.size()));REQUIRE(bytes==out);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    std::puts("NT 3.1 committed size replay, both restart orders, 18 damaged states and stale plan PASS");
}
