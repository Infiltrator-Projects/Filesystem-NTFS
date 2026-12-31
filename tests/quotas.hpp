// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
static void owner_quotas(Driver&d,u32 sector,u32 variant){
    Disk disk(sector,32u<<20);auto rw=disk.host(),ro=disk.host(true);auto c=d.c;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    auto ads=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_STREAMS);
    const char*control="system.ntfs_quota_control",*rows="system.ntfs_quota",*charge="system.ntfs_quota_charge";
    Info info{sizeof(Info)};void*v=nullptr;OK(d.v->format(&rw,variant,"QUOTAS",0));OK(c->mount(&rw,&v,&info));
    u64 policy[6]={0,0,0,8,12,0x32},current[6]{};u32 size=0;
    auto configure=[&](){return m->set_xattr(v,"/",control,policy,sizeof policy,0);};
    auto query=[&](){return m->get_xattr(v,"/",control,current,sizeof current,&size);};
    const auto writes=disk.io.writes;
    if(variant==12){
        REQUIRE(configure()==IFS_FS_UNSUPPORTED&&query()==IFS_FS_UNSUPPORTED&&disk.io.writes==writes);
        OK(c->unmount(v));return;
    }
    OK(query());REQUIRE(size==48&&!current[5]);
    policy[4]=5;REQUIRE(configure()==IFS_FS_INVALID&&disk.io.writes==writes);policy[4]=12;
    OK(c->create(v,"/old",IFS_FS_ENTRY_FILE));OK(c->write(v,"/old",0,"1234",4));
    OK(configure());OK(query());REQUIRE(!std::memcmp(policy,current,48));
    auto file=[&](const char*name,u64 expected){
        u8 data[12]{};u32 owner;u64 used;
        OK(m->get_xattr(v,name,charge,data,12,&size));REQUIRE(size==12);
        std::memcpy(&owner,data,4);std::memcpy(&used,data+4,8);REQUIRE(used==expected);return owner;
    };
    u8 listing[8192]{};
    auto number=[](const u8*p){u32 n;std::memcpy(&n,p,4);return n;};
    auto usage=[&](const u8*sid,u32 length,u32 count){
        REQUIRE(m->get_xattr(v,"/",rows,listing,1,&size)==IFS_FS_NO_SPACE&&size>=56);
        OK(m->get_xattr(v,"/",rows,listing,sizeof listing,&size));
        u64 used=UINT64_MAX;u32 seen=0;
        for(u32 k=0;k<size;){
            REQUIRE(size-k>=48);u8*p=listing+k;u32 next=number(p),bytes=number(p+4);
            REQUIRE(bytes<=size-k-40);++seen;
            if(bytes==length&&!std::memcmp(p+40,sid,length))std::memcpy(&used,p+16,8);
            if(!next)break;
            REQUIRE(!(next%8)&&next>=40+bytes&&next<size-k);k+=next;
        }
        REQUIRE(seen>=count&&used!=UINT64_MAX);return used;
    };
    auto original=file("/old",4);REQUIRE(original>=256);
    u8 sd[2048];OK(m->get_acl(v,"/old",sd,sizeof sd,&size));u32 len=size,off=number(sd+4);
    REQUIRE(off&&off+12<=len);auto sid=sd+off;u32 bytes=8+4*sid[1];REQUIRE(off+bytes<=len);
    REQUIRE(usage(sid,bytes,1)==4);
    u64 journal[2]={8192,4096};
    OK(m->set_xattr(v,"/","system.ntfs_usn_journal",journal,sizeof journal,0));
    OK(c->create(v,"/more",IFS_FS_ENTRY_FILE));OK(c->write(v,"/more",0,"abcde",5));
    OK(m->hardlink(v,"/more","/alias"));
    OK(ads->write(v,"/more","extra",0,"xyz",3,&size));
    REQUIRE(file("/alias",8)==original&&usage(sid,bytes,1)==12);
    REQUIRE(c->write(v,"/alias",5,"!",1)==IFS_FS_NO_SPACE);
    REQUIRE(ads->write(v,"/alias","extra",3,"!",1,&size)==IFS_FS_NO_SPACE);
    REQUIRE(file("/more",8)==original&&usage(sid,bytes,1)==12);
    OK(c->remove(v,"/more"));REQUIRE(usage(sid,bytes,1)==12);
    OK(ads->remove(v,"/alias","extra"));REQUIRE(usage(sid,bytes,1)==9);
    OK(c->remove(v,"/alias"));REQUIRE(usage(sid,bytes,1)==4);
    u8 row[108]{};std::memcpy(row+4,&bytes,4);std::memcpy(row+40,sid,bytes);
    auto set=[&](){return m->set_xattr(v,"/",rows,row,40+bytes,0);};
    row[24]=4;row[32]=6;OK(set());REQUIRE(c->truncate(v,"/old",7)==IFS_FS_NO_SPACE);
    OK(c->truncate(v,"/old",6));REQUIRE(usage(sid,bytes,1)==6);
    u8 prior[68];std::memcpy(prior,sid,bytes);
    u32 account=123456;std::memcpy(sid+bytes-4,&account,4);
    OK(m->set_acl(v,"/old",sd,len));REQUIRE(file("/old",6)!=original);
    REQUIRE(usage(prior,bytes,2)==0&&usage(sid,bytes,2)==6);
    OK(c->truncate(v,"/old",11));REQUIRE(usage(sid,bytes,2)==11);
    for(account=123457;account<123481;account++){
        std::memcpy(row+40+bytes-4,&account,4);OK(set());
    }
    OK(c->unmount(v));REQUIRE(!disk.allocated);OK(c->mount(&ro,&v,&info));
    REQUIRE(configure()==IFS_FS_ACCESS&&set()==IFS_FS_ACCESS);
    REQUIRE(usage(sid,bytes,26)==11&&file("/old",11)!=original);OK(query());REQUIRE(current[5]==0x32);
    u64 issues=9;OK(d.v->check(v,0,&issues));REQUIRE(!issues);
    OK(c->unmount(v));OK(c->mount(&rw,&v,&info));policy[5]=1;OK(configure());
    OK(c->truncate(v,"/old",20480));REQUIRE(usage(sid,bytes,26)==20480);
    policy[5]=2;OK(configure());OK(c->truncate(v,"/old",64));
    REQUIRE(c->truncate(v,"/old",65)==IFS_FS_NO_SPACE&&usage(sid,bytes,26)==64);
    policy[5]=0;OK(configure());REQUIRE(!file("/old",0)&&!usage(sid,bytes,26));
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    std::printf("NTFS %u sector %u owner quotas, reconciliation, limits and transfer PASS\n",variant,sector);
}
