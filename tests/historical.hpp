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
static inline void historical_read(Driver&driver,u32 sector,bool exchange=false,bool formatted=false){
    Disk disk(sector,16u<<20);auto rw=disk.host(),ro=disk.host(true);
    auto c=driver.c;
    const auto meta=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_METADATA);
    const auto streams=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_STREAMS);
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    std::vector<u8> src(8207),out(src.size());u32 actual=0;
    for(size_t i=0;i<src.size();i++)src[i]=u8(i*193+7);
    auto seed=[&](u32 variant){
        OK(driver.v->format(&rw,variant,"ARCHIVE",0));
        u32 detected=0;OK(c->probe(&ro,&detected));REQUIRE(detected==variant);
        OK(c->mount(&rw,&v,&info));REQUIRE(info.variant==variant);
        OK(c->create(v,"/History",IFS_FS_ENTRY_FILE));
        OK(c->write(v,"/History",0,"archive",7));OK(meta->hardlink(v,"/History","/Saved"));
        OK(streams->write(v,"/History","data",0,src.data(),src.size(),&actual));REQUIRE(actual==src.size());
        OK(c->unmount(v));
    };
    seed(1);const auto clean=disk.image;
    for(bool nt4:{false,true}){
        const u32 version=nt4?12:30;
        if(formatted){
            std::memset(disk.image.data(),0xa5,disk.image.size());
            seed(version);
        }else{
            disk.image=clean;old_headers(disk,nt4);
        }
        const auto before=disk.image;
        const auto writes=disk.io.writes;
        OK(c->mount(&ro,&v,&info));
        REQUIRE(info.variant==version);
        if(formatted){
            Entry e{};e.structure_bytes=sizeof e;
            OK(c->stat(v,"/$AttrDef",&e));REQUIRE(e.size_bytes==(nt4?36864:2560));
            std::vector<u8> table(e.size_bytes);
            OK(c->read(v,"/$AttrDef",0,table.data(),table.size()));
            REQUIRE(old_field(table.data()+152,8)==(nt4?48:72));
            for(u32 row=0;row<(nt4?14u:15u);row++)
                REQUIRE(old_field(table.data()+row*160+128,4)==(row==14?0x100:16*(row+1)));
            for(u32 i=(nt4?14:15)*160;i<table.size();i++)REQUIRE(!table[i]);
            auto check_name=[&](u32 row,const char*expected){
                for(u32 i=0;i<=std::strlen(expected);i++)
                    REQUIRE(old_field(table.data()+row*160+2*i,2)==u8(expected[i]));
            };
            check_name(3,nt4?"$VOLUME_VERSION":"$OBJECT_ID");
            check_name(11,nt4?"$SYMBOLIC_LINK":"$REPARSE_POINT");
            if(nt4){
                OK(c->stat(v,"/$Quota",&e));REQUIRE(!e.size_bytes);
                REQUIRE(c->stat(v,"/$Secure",&e)==IFS_FS_NOT_FOUND);
                REQUIRE(c->stat(v,"/$Extend",&e)==IFS_FS_NOT_FOUND);
            }else{
                OK(c->stat(v,"/$Secure",&e));
                OK(c->stat(v,"/$Extend/$Quota",&e));
            }
        }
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
        REQUIRE(c->mount(&rw,&v,&info)!=0&&!v&&!disk.allocated&&writes==disk.io.writes);
        disk.image=before;
        // A short MFT cannot authorise new records in an otherwise
        // different layout. Neither a torn fixup nor a stale mirror is
        // a reason to rewrite or silently upgrade the volume.
        const u32 rs=sector<1024?1024:sector;
        const u32 first=formatted&&nt4?16:27;
        std::memcpy(disk.image.data()+mft+first*rs,clean.data()+mft+27*rs,rs);
        REQUIRE(c->mount(&rw,&v,&info)!=0&&!v&&disk.io.writes==writes);
        disk.image=before;
        const u64 mirror=old_field(before.data()+56,8)*sector*before[13];
        disk.image[mirror+44]^=1;
        REQUIRE(c->mount(&rw,&v,&info)!=0&&!v&&disk.io.writes==writes);
        disk.image=before;
        OK(c->mount(&rw,&v,&info));
        if(nt4){
            REQUIRE(meta->symlink(v,"/bad","/History")==IFS_FS_UNSUPPORTED);
            REQUIRE(disk.io.writes==writes);
        }
        OK(c->write(v,"/Saved",2,"BCD",3));
        OK(c->create(v,"/new",IFS_FS_ENTRY_DIRECTORY));
        OK(c->rename(v,"/History","/new/renamed"));
        OK(c->create(v,"/new/item",IFS_FS_ENTRY_FILE));
        OK(c->write(v,"/new/item",0,src.data(),src.size()));
        OK(meta->hardlink(v,"/new/item","/link"));
        OK(meta->get_acl(v,"/link",security.data(),security.size(),&bytes));REQUIRE(bytes>=20);
        // An ordinary self-relative descriptor with one Administrators SID.
        const u8 sd[]={1,0,4,128,20,0,0,0,0,0,0,0,0,0,0,0,36,0,0,0,
                       1,2,0,0,0,0,0,5,32,0,0,0,32,2,0,0,2,0,8,0,0,0,0,0};
        OK(meta->set_acl(v,"/link",sd,sizeof sd));
        OK(streams->write(v,"/new/item","history",0,src.data(),src.size(),&actual));REQUIRE(actual==src.size());
        OK(driver.v->set_label(v,"EARLY"));
        // Cross the initial 64-record boundary and force an external
        // directory index. Several FILE records must be newly allocated.
        for(unsigned n=0;n<53;n++){
            char file[48];std::snprintf(file,sizeof file,"/new/file-%03u",n);
            OK(c->create(v,file,IFS_FS_ENTRY_FILE));
        }
        OK(c->write(v,"/new/file-052",0,"newslot",7));
        OK(c->unmount(v));REQUIRE(!disk.allocated);
        for(unsigned j:{0u,3u,5u,first,first+1,first+2}){
            const u8*r=disk.image.data()+mft+j*rs;
            REQUIRE(old_field(r+4,2)==42&&old_field(r+6,2)==1+rs/512);
            for(u32 n=1;n<=rs/512;n++)REQUIRE(!std::memcmp(r+42,r+n*512-2,2));
            if(j<4)REQUIRE(!std::memcmp(r,disk.image.data()+mirror+j*rs,rs));
            if(j==first+2){
                auto si=r+old_field(r+20,2);
                REQUIRE(old_field(si,4)==0x10&&old_field(si+16,4)==(nt4?48:72));
            }
        }
        OK(c->mount(&ro,&v,&info));
        OK(c->read(v,"/new/renamed",0,out.data(),7));REQUIRE(!std::memcmp(out.data(),"arBCDve",7));
        OK(c->read(v,"/new/file-052",0,out.data(),7));REQUIRE(!std::memcmp(out.data(),"newslot",7));
        OK(c->read(v,"/link",0,out.data(),out.size()));REQUIRE(out==src);
        OK(meta->get_acl(v,"/new/item",security.data(),security.size(),&bytes));
        REQUIRE(bytes==sizeof sd&&!std::memcmp(sd,security.data(),bytes));
        out[3]^=1;OK(streams->read(v,"/link","history",0,out.data(),out.size(),&actual));
        REQUIRE(actual==src.size()&&out==src);
        u64 issues=1;OK(driver.v->check(v,0,&issues));REQUIRE(!issues);OK(c->unmount(v));
        if(formatted){
            // Interrupt defragmentation on either side of the FILE
            // switch. Only a duplicate backed by live data may retire.
            const auto ready=disk.image;
            for(unsigned barrier:{2u,3u}){
                disk.image=ready;OK(c->mount(&rw,&v,&info));
                void*plan=nullptr;OK(driver.df->plan(v,"/link",10,&plan));
                disk.fail_flush=disk.io.flushes+barrier;
                REQUIRE(driver.df->execute(v,plan,&issues)==IFS_FS_IO_ERROR&&!issues);
                driver.df->release_plan(v,plan);disk.fail_flush=0;
                REQUIRE(c->unmount(v)!=0&&!disk.allocated);
                REQUIRE(c->mount(&ro,&v,&info)!=0&&!v);
                OK(c->mount(&rw,&v,&info));
                REQUIRE(c->read(v,"/link",0,out.data(),1)==IFS_FS_BUSY);
                const auto last=disk.io.writes;
                disk.image[location[0].physical_offset]^=1;
                REQUIRE(driver.v->repair(v,0,&issues)!=0&&!issues&&disk.io.writes==last);
                disk.image[location[0].physical_offset]^=1;
                OK(driver.v->repair(v,0,&issues));REQUIRE(issues>0);
                OK(driver.v->repair(v,0,&issues));REQUIRE(!issues);
                OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
                OK(c->read(v,"/link",0,out.data(),out.size()));REQUIRE(out==src);
                OK(streams->read(v,"/link","history",0,out.data(),out.size(),&actual));
                REQUIRE(actual==src.size()&&out==src&&info.variant==version);
                OK(c->unmount(v));
            }
        }
        if(exchange){
            char path[64];std::snprintf(path,sizeof path,"%s-%s-%u.img",formatted?"fresh":"earlier",nt4?"1.2":"3.0",sector);
            auto f=std::fopen(path,"wbx");REQUIRE(f);
            REQUIRE(std::fwrite(disk.image.data(),1,disk.image.size(),f)==disk.image.size()&&!std::fclose(f));
        }
        OK(c->mount(&rw,&v,&info));OK(c->truncate(v,"/link",3));
        OK(c->remove(v,"/new/item"));OK(c->remove(v,"/new/file-052"));
        OK(c->create(v,"/new/reused",IFS_FS_ENTRY_FILE));OK(c->unmount(v));
        OK(c->mount(&ro,&v,&info));OK(c->read(v,"/link",0,out.data(),3));
        REQUIRE(!std::memcmp(out.data(),src.data(),3));OK(driver.v->check(v,0,&issues));
        REQUIRE(!issues);OK(c->unmount(v));REQUIRE(!disk.allocated);
        std::printf("NTFS %s %s short FILE headers, writes, MFT growth, links, named data, ACL, fixups and log refusal %u PASS\n",
                    nt4?"1.2":"3.0",formatted?"fresh format and relocation repair":"controlled",sector);
    }
}
