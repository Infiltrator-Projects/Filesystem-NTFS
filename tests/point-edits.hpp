// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
static void point_edits(Driver&d,Disk&disk){
    auto h=disk.host(),ro=disk.host(true);auto c=d.c;void*v=nullptr;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    Info info{};info.structure_bytes=sizeof info;OK(c->mount(&h,&v,&info));
    constexpr char key[]="system.ntfs_reparse_data",del[]="system.ntfs_reparse_remove";
    auto attach=[&](const char*name,const u8*p,u32 n){return m->set_xattr(v,name,key,p,n,0);};
    auto detach=[&](const char*name,const u8*p,u32 n){return m->set_xattr(v,name,del,p,n,0);};
    auto value=[&](const char*name){
        std::vector<u8> data(16384);u32 bytes=0;
        OK(m->get_xattr(v,name,key,data.data(),data.size(),&bytes));data.resize(bytes);return data;
    };
    const char*live="/point-live",*plain="/point-plain";
    OK(c->create(v,"/goal",IFS_FS_ENTRY_FILE));OK(c->write(v,"/goal",0,"target",6));
    OK(m->symlink(v,live,"old"));OK(m->symlink(v,plain,"goal"));
    auto old=value(live),now=value(plain);
    OK(attach(live,now.data(),now.size()));REQUIRE(value(live)==now);
    u64 start=disk.io.writes;
    OK(attach(live,now.data(),now.size()));REQUIRE(disk.io.writes==start);
    now[4]=now[5]=0;
    REQUIRE(detach(plain,now.data(),now.size())!=0&&disk.io.writes==start);
    now[0]=3;REQUIRE(detach(plain,now.data(),8)==IFS_FS_ACCESS&&disk.io.writes==start);
    now[0]=12;OK(detach(plain,now.data(),8));
    OK(c->write(v,plain,0,"ordinary",8));
    OK(c->create(v,"/point-dir",IFS_FS_ENTRY_DIRECTORY));
    OK(attach("/point-dir",old.data(),old.size()));
    OK(detach("/point-dir",now.data(),8));OK(c->create(v,"/point-dir/normal",IFS_FS_ENTRY_FILE));
    // Simulated third-party GUID data. It never leaves the fixture as
    // a registered tag. Exercise resident and nonresident forms.
    const char*test="/opaque-value";
    OK(c->create(v,test,IFS_FS_ENTRY_FILE));
    std::vector<u8> raw(16384);
    raw[0]=0x42;raw[1]=0x51;
    auto length=[&](u32 n){raw[4]=u8(n);raw[5]=u8(n>>8);};
    start=disk.io.writes;
    REQUIRE(attach(test,raw.data(),24)==IFS_FS_INVALID&&disk.io.writes==start);
    for(u32 j=8;j<raw.size();j++)raw[j]=u8(37*j+1);
    length(1);OK(attach(test,raw.data(),25));
    length(raw.size()-24);OK(attach(test,raw.data(),raw.size()));
    start=disk.io.writes;
    raw[8]^=1;REQUIRE(attach(test,raw.data(),raw.size())==IFS_FS_ACCESS);
    length(0);REQUIRE(detach(test,raw.data(),24)==IFS_FS_ACCESS);raw[8]^=1;
    raw[3]=0x20;REQUIRE(attach(test,raw.data(),24)==IFS_FS_UNSUPPORTED);raw[3]=0;
    REQUIRE(disk.io.writes==start);OK(c->rename(v,test,"/opaque-renamed"));
    OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
    length(raw.size()-24);REQUIRE(value("/opaque-renamed")==raw);
    char word[32]{};u32 n=0;
    OK(m->readlink(v,live,word,sizeof word,&n));REQUIRE(n==4&&!std::memcmp(word,"goal",4));
    OK(c->read(v,plain,0,word,8));REQUIRE(!std::memcmp(word,"ordinary",8));
    REQUIRE(m->readlink(v,"/opaque-renamed",word,sizeof word,&n)==IFS_FS_UNSUPPORTED);
    OK(c->unmount(v));OK(c->mount(&h,&v,&info));
    length(7);OK(attach("/opaque-renamed",raw.data(),31));
    length(0);OK(detach("/opaque-renamed",raw.data(),24));
    OK(c->write(v,"/opaque-renamed",0,"back",4));
    OK(c->create(v,test,IFS_FS_ENTRY_FILE));OK(attach(test,raw.data(),24));OK(c->remove(v,test));
    u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
    const auto original=value(live);
    u8 keybytes[12]={12,0,0,0xa0};
    OK(m->get_xattr(v,live,"system.ntfs_file_reference",keybytes+4,8,&n));REQUIRE(n==8);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    {
        // Locate the newly created $R key. Change only its tag,
        // then only its sequence number. Neither check may write.
        u8*entry=nullptr;
        for(u32 off=16;off+12<=disk.image.size();off+=8){
            auto q=disk.image.data()+off;
            if(q[-16]==28&&q[-8]==32&&q[-6]==12&&!std::memcmp(q,keybytes,12)){
                REQUIRE(!entry);entry=q;
            }
        }
        REQUIRE(entry);start=disk.io.writes;
        for(u32 byte:{0u,10u}){
            entry[byte]^=1;
            OK(c->mount(&ro,&v,&info));
            REQUIRE(d.v->check(v,0,&errors)==IFS_FS_CORRUPT);
            OK(c->unmount(v));OK(c->mount(&h,&v,&info));
            REQUIRE(c->create(v,"/unrelated",IFS_FS_ENTRY_FILE)==IFS_FS_CORRUPT);
            u64 fixed=7;REQUIRE(d.v->repair(v,16,&fixed)==IFS_FS_CORRUPT&&!fixed);
            OK(c->unmount(v));REQUIRE(disk.io.writes==start);entry[byte]^=1;
        }
        // Remove only this 32-byte resident $R entry. Preserve all
        // remaining entries, the end marker and the protected FILE tails.
        auto base=disk.image.data();
        auto read=[](const u8*p,u32 bytes=4){u32 n=0;std::memcpy(&n,p,bytes);return n;};
        const u32 rs=base[64]>=128?1u<<(256-base[64]):base[64]*base[13]*disk.sector;
        REQUIRE(rs>=1024&&rs<=4096);
        auto record=base+((entry-base)/rs)*rs;
        REQUIRE(!std::memcmp(record,"FILE",4)&&read(record+28)==rs);
        std::vector<u8> clean(record,record+rs);
        auto protect=[&](bool save){
            auto usa=record+read(record+4,2);
            for(u32 j=1;j<=rs/512;j++){
                auto dest=record+j*512-2;
                if(save){std::memcpy(usa+2*j,dest,2);std::memcpy(dest,usa,2);}
                else{REQUIRE(!std::memcmp(dest,usa,2));std::memcpy(dest,usa+2*j,2);}
            }
        };
        for(u32 fault:{1u,2u,0u}){
            std::memcpy(record,clean.data(),rs);protect(false);
            auto root=record+read(record+20,2);
            while(read(root)!=0x90){
                REQUIRE(read(root+4)>=24&&read(root+4)<=u32(record+rs-root)-24);root+=read(root+4);
            }
            auto index=root+read(root+20,2)+16,item=entry-16;
            const u32 used=read(record+24);
            REQUIRE(!index[12]&&item>=index+16&&item+32<=record+used&&item+32<=index+read(index+4)-16);
            std::memmove(item,item+32,record+used-item-32);std::memset(record+used-32,0,32);
            for(auto count:{index+4,index+8,root+4,root+16,record+24}){
                u32 left=read(count)-32;std::memcpy(count,&left,4);
            }
            protect(true);
            OK(c->mount(&h,&v,&info));u64 fixed=1;start=disk.io.writes;
            REQUIRE(d.v->check(v,0,&errors)==IFS_FS_CORRUPT);
            REQUIRE(d.v->repair(v,8,&fixed)==IFS_FS_CORRUPT&&!fixed);
            record[8]^=1;REQUIRE(d.v->repair(v,16,&fixed)!=0&&!fixed);record[8]^=1;
            REQUIRE(disk.io.writes==start);
            if(fault){
                if(fault==1)disk.fail_write=start+1;else disk.fail_flush=disk.io.flushes+1;
                REQUIRE(d.v->repair(v,16,&fixed)==IFS_FS_IO_ERROR&&!fixed);
                REQUIRE(c->unmount(v)!=0&&!disk.allocated);disk.fail_write=disk.fail_flush=0;
                OK(c->mount(&h,&v,&info));start=disk.io.writes;
            }
            const u32 expect=fault==2?0:1;
            OK(d.v->repair(v,16,&fixed));REQUIRE(fixed==expect&&disk.io.writes==start+expect);
            OK(d.v->repair(v,16,&fixed));REQUIRE(!fixed&&disk.io.writes==start+expect);
            REQUIRE(value(live)==original);
            OK(m->readlink(v,live,word,sizeof word,&n));REQUIRE(n==4&&!std::memcmp(word,"goal",4));
            OK(c->unmount(v));REQUIRE(!disk.allocated);
        }
        OK(c->mount(&ro,&v,&info));OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    std::printf("NTFS retarget, detach, ordinary directory, GUID ownership, 16384-byte point and two cold $R repairs sector %u PASS\n",disk.sector);
}
