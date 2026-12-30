// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
// Controlled header-layout fixtures. These are not NT 4 or Windows 2000
// formatter images. Keep the actual MFT, namespace, data and runlists
// while changing FILE layout, version, and the old information length.
#include "host.hpp"
static u64 old_field(const u8*p,unsigned n){
    u64 v=0;std::memcpy(&v,p,n);return v;
}
static void old_headers(Disk&d,bool nt4){
    auto p=d.image.data();
    const u32 cluster=d.sector*p[13];
    const int code=int8_t(p[64]);
    const u32 rs=code<0?1u<<-code:code*cluster;
    const u64 mft=old_field(p+48,8)*cluster;
    const u64 mirror=old_field(p+56,8)*cluster;
    REQUIRE(rs>=1024&&rs<=4096&&mft+64ull*rs<=d.image.size()&&mirror+4ull*rs<=d.image.size());
    for(unsigned j=0;j<64;j++){
        auto r=p+mft+rs*j;
        if(std::memcmp(r,"FILE",4)||!(old_field(r+22,2)&1))continue;
        auto put=[](u8*q,u64 n,u32 bytes){std::memcpy(q,&n,bytes);};
        const u32 old=old_field(r+4,2),words=old_field(r+6,2);
        REQUIRE(old==48&&words==1+rs/512);
        for(u32 k=1;k<words;k++){
            auto tail=r+512*k-2;REQUIRE(!std::memcmp(tail,r+old,2));
            std::memcpy(tail,r+old+2*k,2);
        }
        const u32 first=old_field(r+20,2),start=(42+2*words+7)&~7u;
        auto used=u32(old_field(r+24,4));
        REQUIRE(first>=start&&used<=rs&&first+8<=used);
        std::memmove(r+start,r+first,used-first);used-=first-start;
        std::memset(r+42,0,start-42);put(r+4,42,2);put(r+20,start,2);
        for(u32 off=start;off+8<=used;){
            auto a=r+off;u32 type=old_field(a,4),length=old_field(a+4,4);
            if(type==UINT32_MAX)break;
            REQUIRE(length>=24&&length<=used-off);
            if(type==0x70){
                REQUIRE(j==3&&!a[8]&&old_field(a+16,4)>=12);
                auto v=a+old_field(a+20,2);
                v[8]=nt4?1:3;v[9]=nt4?2:0;
            }
            if(nt4&&type==0x10&&old_field(a+16,4)==72){
                REQUIRE(!a[8]&&length==96);
                std::memmove(a+72,a+96,used-off-96);
                used-=24;length=72;put(a+4,length,4);put(a+16,48,4);
            }
            off+=length;
        }
        std::memset(r+used,0,rs-used);put(r+24,used,4);
        put(r+42,0x5522,2);
        for(u32 k=1;k<words;k++){
            auto tail=r+512*k-2;
            std::memcpy(r+42+2*k,tail,2);std::memcpy(tail,r+42,2);
        }
        if(j<4)std::memcpy(p+mirror+j*rs,r,rs);
    }
}
static inline void historical_read(Driver&driver,u32 sector){
    Disk disk(sector,16u<<20);auto rw=disk.host(),ro=disk.host(true);
    auto c=driver.c;
    const auto meta=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_METADATA);
    const auto streams=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_STREAMS);
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    OK(driver.v->format(&rw,1,"ARCHIVE",0));OK(c->mount(&rw,&v,&info));
    OK(c->create(v,"/History",IFS_FS_ENTRY_FILE));
    OK(c->write(v,"/History",0,"archive",7));OK(meta->hardlink(v,"/History","/Saved"));
    std::vector<u8> src(8207),out(src.size());u32 actual=0;
    for(size_t i=0;i<src.size();i++)src[i]=u8(i*193+7);
    OK(streams->write(v,"/History","data",0,src.data(),src.size(),&actual));REQUIRE(actual==src.size());
    OK(c->unmount(v));const auto clean=disk.image;const auto writes=disk.io.writes;
    for(bool nt4:{false,true}){
        disk.image=clean;old_headers(disk,nt4);const auto before=disk.image;
        REQUIRE(c->mount(&rw,&v,&info)==IFS_FS_UNSUPPORTED&&!v);
        OK(c->mount(&ro,&v,&info));
        OK(c->read(v,"/saved",0,out.data(),7));REQUIRE(!std::memcmp(out.data(),"archive",7));
        OK(streams->read(v,"/history","data",0,out.data(),out.size(),&actual));
        REQUIRE(actual==src.size()&&src==out);
        IfsFsExtentV2 location[4]{};u32 mapped=0;
        OK(driver.df->map(v,"/History",0,location,4,&mapped));REQUIRE(mapped==1);
        REQUIRE(!std::memcmp(before.data()+location[0].physical_offset,"archive",7));
        u32 bytes=0;std::vector<u8> security(65536);
        OK(meta->get_acl(v,"/",security.data(),security.size(),&bytes));REQUIRE(bytes>=20);
        REQUIRE(c->write(v,"/Saved",0,"x",1)==IFS_FS_ACCESS);
        OK(c->unmount(v));REQUIRE(before==disk.image);
        const auto mft=old_field(before.data()+48,8)*sector*before[13];
        disk.image[mft+510]^=1;
        REQUIRE(c->mount(&ro,&v,&info)!=0&&!v);
        disk.image=before;
        // Pending or inconsistent restart data must not be exposed.
        OK(c->mount(&ro,&v,&info));
        OK(driver.df->map(v,"/$LogFile",0,location,4,&mapped));REQUIRE(mapped>=1);
        OK(c->unmount(v));
        std::memcpy(disk.image.data()+location[0].physical_offset,"RSTR",4);
        REQUIRE(c->mount(&ro,&v,&info)!=0&&!v&&!disk.allocated&&writes==disk.io.writes);
        std::printf("NTFS %s short FILE headers, links, named data, old fixups and log refusal %u PASS\n",
                    nt4?"1.2":"3.0",sector);
    }
}
