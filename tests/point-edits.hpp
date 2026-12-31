// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
#include <algorithm>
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
    // Exercise the length-delimited Linux format independently of
    // Windows UTF-16 substitute names. Leave one native point for the VHD.
    constexpr const char*lx="system.ntfs_lx_symlink";
    constexpr const char*path="/lx-test";
    constexpr const char target[]="../folder/naïve/\xf0\x9f\x98\x80";
    OK(c->mount(&h,&v,&info));OK(c->create(v,path,IFS_FS_ENTRY_FILE));
    auto change=[&](const void*data,u32 count){return m->set_xattr(v,path,lx,data,count,0);};
    auto confirm=[&](const char*file,const u8*text,u32 length){
        const auto bytes=value(file);
        REQUIRE(bytes.size()==length+12&&bytes[0]==29&&bytes[1]==0&&bytes[2]==0&&bytes[3]==160);
        REQUIRE((bytes[4]+256u*bytes[5])==length+4&&!bytes[6]&&!bytes[7]);
        REQUIRE(bytes[8]==2&&!bytes[9]&&!bytes[10]&&!bytes[11]);
        REQUIRE(!std::memcmp(bytes.data()+12,text,length));
        std::vector<char> found(length+2,'!');
        REQUIRE(m->get_xattr(v,file,lx,nullptr,0,&n)==IFS_FS_NO_SPACE&&n==length);
        OK(m->get_xattr(v,file,lx,found.data(),length,&n));
        REQUIRE(n==length&&!std::memcmp(text,found.data(),length)&&found[length]=='!');
        std::fill(found.begin(),found.end(),'!');
        REQUIRE(m->readlink(v,file,found.data(),length,&n)==IFS_FS_NO_SPACE&&!n);
        for(auto ch:found)REQUIRE(ch=='!');
        OK(m->readlink(v,file,found.data(),length+1,&n));
        REQUIRE(n==length&&!std::memcmp(text,found.data(),length)&&!found[length]&&found[length+1]=='!');
    };
    std::vector<u8> large(16384-12,'a');large[0]='/';
    start=disk.io.writes;
    REQUIRE(change(nullptr,0)==IFS_FS_INVALID&&change(large.data(),large.size()+1)==IFS_FS_INVALID);
    for(const char*bad:{"\x80","\xc0\x80","\xed\xa0\x80","\xf4\x90\x80\x80","x\xf0\x9f","\xe2\x82"})
        REQUIRE(change(bad,std::strlen(bad))==IFS_FS_CORRUPT);
    REQUIRE(change("a\0b",3)==IFS_FS_CORRUPT);
    REQUIRE(m->set_xattr(v,"/point-dir",lx,target,sizeof target-1,0)!=0);
    REQUIRE(m->get_xattr(v,live,lx,nullptr,0,&n)==IFS_FS_NOT_FOUND);
    REQUIRE(disk.io.writes==start);
    OK(change(target,sizeof target-1));confirm(path,(const u8*)target,sizeof target-1);
    auto wire=value(path);
    start=disk.io.writes;
    OK(attach(path,wire.data(),wire.size()));
    wire[8]=1;REQUIRE(attach(path,wire.data(),wire.size())==IFS_FS_UNSUPPORTED);wire[8]=2;
    wire[4]--;REQUIRE(attach(path,wire.data(),wire.size())==IFS_FS_CORRUPT);wire[4]++;
    REQUIRE(attach(path,old.data(),old.size())==IFS_FS_ACCESS);
    REQUIRE(detach(path,now.data(),8)==IFS_FS_ACCESS);
    REQUIRE(disk.io.writes==start);
    // NTFS-3G updates the parent $I30 key and leaves an empty tag
    // in the FILE copy. A different nonzero tag is never a cache miss.
    OK(c->unmount(v));u8*cached=nullptr;
    const u32 stride=disk.image[64]>=128?1u<<(256-disk.image[64]):disk.image[64]*disk.image[13]*disk.sector;
    REQUIRE(stride>=1024&&stride<=4096);
    for(u64 off=0;off+stride<=disk.image.size();off+=stride){
        auto r=disk.image.data()+off;
        if(std::memcmp(r,"FILE",4)||!(r[22]&1))continue;
        auto word=[](const u8*q,u32 count=4){u32 x=0;std::memcpy(&x,q,count);return x;};
        for(u32 at=word(r+20,2);at+24<=stride;){
            auto a=r+at;const u32 length=word(a+4);
            if(word(a)==UINT32_MAX||length<24||length>stride-at)break;
            const u32 value=word(a+20,2);
            if(word(a)==48&&value+80<=length){
                auto fn=a+value;
                if(word(fn+60)==0xa000001d&&fn[64]==7&&!std::memcmp(fn+66,u"lx-test",14)){
                    REQUIRE(!cached&&(at+value+56)%512<503);cached=fn;
                }
            }
            at+=length;
        }
    }
    REQUIRE(cached);cached[60]=12;
    OK(c->mount(&h,&v,&info));start=disk.io.writes;
    REQUIRE(change("new",3)==IFS_FS_CORRUPT&&disk.io.writes==start);OK(c->unmount(v));
    cached[57]&=~4u;std::memset(cached+60,0,4);
    OK(c->mount(&h,&v,&info));
    OK(change(large.data(),large.size()));OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
    confirm(path,large.data(),large.size());
    REQUIRE(change(target,sizeof target-1)==IFS_FS_ACCESS);
    OK(c->unmount(v));OK(c->mount(&h,&v,&info));
    wire[6]=1;OK(attach(path,wire.data(),wire.size()));
    OK(m->readlink(v,path,word,sizeof word,&n));REQUIRE(!std::strcmp(word,target));
    wire[6]=wire[4]=wire[5]=0;OK(detach(path,wire.data(),8));
    OK(c->write(v,path,0,"file",4));OK(c->remove(v,path));
    OK(c->create(v,path,IFS_FS_ENTRY_FILE));OK(change("gone",4));OK(c->remove(v,path));
    OK(c->create(v,path,IFS_FS_ENTRY_FILE));OK(change(target,sizeof target-1));
    OK(c->rename(v,path,"/lx-link"));OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
    confirm("/lx-link",(const u8*)target,sizeof target-1);
    OK(d.v->check(v,0,&errors));REQUIRE(!errors);OK(c->unmount(v));REQUIRE(!disk.allocated);
    std::printf("NTFS LX v2 UTF-8, retarget, nonresident maximum, detach and cold rename sector %u PASS\n",disk.sector);
}
