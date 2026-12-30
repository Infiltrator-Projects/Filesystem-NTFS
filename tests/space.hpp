// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
static void space_controls(Driver&d,u32 variant){
    Disk disk(512,32u<<20);auto c=d.c;auto rw=disk.host(),ro=disk.host(true);
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    auto ads=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_STREAMS);
    Info info{sizeof(Info)};void*v=nullptr;
    OK(d.v->format(&rw,variant,"Space",0));OK(c->mount(&rw,&v,&info));
    const u32 C=info.block_bytes;
    const char*name="/data",*other="/link";
    const auto space="system.ntfs_allocation_size",vdl="system.ntfs_valid_data_length";
    const auto clear="system.ntfs_zero_data";
    OK(c->create(v,name,IFS_FS_ENTRY_FILE));OK(m->hardlink(v,name,other));
    auto reserve=[&](u64 value){return m->set_xattr(v,name,space,&value,8,0);};
    auto zero=[&](u64 a,u64 b){
        u64 range[2]={a,b};return m->set_xattr(v,other,clear,range,16,0);
    };
    u32 used=0;
    auto query=[&](const char*key){
        u64 value=UINT64_MAX;
        REQUIRE(m->get_xattr(v,other,key,nullptr,0,&used)==IFS_FS_NO_SPACE&&used==8);
        OK(m->get_xattr(v,other,key,&value,8,&used));REQUIRE(used==8);return value;
    };
    std::vector<u8> expected;
    auto verify=[&](u64 allocation){
        OK(c->unmount(v));REQUIRE(!disk.allocated);OK(c->mount(&ro,&v,&info));
        REQUIRE(query(space)==allocation&&query(vdl)==expected.size());
        for(auto p:{name,other}){
            Entry e{sizeof(Entry)};OK(c->stat(v,p,&e));REQUIRE(e.size_bytes==expected.size());
            std::vector<u8> out(expected.size());
            if(out.size()){OK(c->read(v,p,0,out.data(),out.size()));REQUIRE(expected==out);}
        }
        REQUIRE(reserve(8192)==IFS_FS_ACCESS&&zero(0,14)==IFS_FS_ACCESS);
        u64 issues=99;OK(d.v->check(v,0,&issues));REQUIRE(!issues);
        OK(c->unmount(v));REQUIRE(!disk.allocated);OK(c->mount(&rw,&v,&info));
    };
    const auto before=disk.io.writes;
    REQUIRE(zero(4,3)==IFS_FS_INVALID&&zero(0,UINT64_MAX)==IFS_FS_INVALID);
    REQUIRE(reserve(UINT64_MAX)==IFS_FS_INVALID);
    REQUIRE(reserve(1ull<<40)==IFS_FS_NO_SPACE);
    u64 value=8;
    REQUIRE(m->set_xattr(v,name,clear,&value,8,0)==IFS_FS_INVALID);
    REQUIRE(m->set_xattr(v,name,vdl,&value,8,0)==IFS_FS_UNSUPPORTED);
    OK(zero(5,5));OK(zero(0,1ull<<34));REQUIRE(disk.io.writes==before);
    const u64 space_bytes=std::uint64_t(C)*128;
    disk.fail_write=disk.io.writes+1;
    REQUIRE(reserve(space_bytes)==IFS_FS_IO_ERROR);
    disk.fail_write=0;verify(0);
    OK(reserve(space_bytes-1));verify(space_bytes);
    expected.resize(23,37);OK(c->write(v,name,0,expected.data(),23));verify(space_bytes);
    expected.resize(C+7,0);expected[C+6]=94;
    OK(c->write(v,other,C+6,expected.data()+C+6,1));verify(space_bytes);
    OK(reserve(3*C-1));verify(3*C);
    OK(reserve(15));expected.resize(15);verify(16);
    OK(zero(3,9));std::memset(expected.data()+3,0,6);verify(16);
    OK(reserve(space_bytes));verify(space_bytes);
    OK(c->truncate(v,name,C*6+17));expected.resize(C*6+17);verify(space_bytes);
    OK(reserve(0));expected.clear();verify(0);
    expected.resize(262144+17);for(u32 i=0;i<expected.size();i++)expected[i]=u8(1+i%199);
    OK(c->write(v,name,0,expected.data(),expected.size()));
    const auto dense=query(space);REQUIRE(dense>=expected.size());
    OK(zero(17,2*C+3));std::memset(expected.data()+17,0,2*C+3-17);verify(dense);
    if(variant==1){
        IfsFsMetadataV2 meta{};meta.structure_bytes=sizeof meta;meta.mask=IFS_FS_METADATA_ATTRIBUTES;
        for(u32 policy:{0x220u,0x820u}){
            meta.attributes=policy;OK(m->set(v,name,&meta));
            REQUIRE(reserve(65536)==IFS_FS_UNSUPPORTED);
            const auto old=query(space);
            const u64 start=policy==0x220?3*C+1:131071,end=policy==0x220?131070:262143;
            OK(zero(start,end));std::memset(expected.data()+start,0,end-start);
            auto now=query(space);REQUIRE(now<old);verify(now);
            OK(zero(start,end));verify(now);
        }
        meta.attributes=0x20;OK(m->set(v,name,&meta));
        // Force $ATTRIBUTE_LIST. Preserve all unrelated named streams.
        for(u32 i=0;i<28;i++){
            char key[32];std::snprintf(key,sizeof key,"descriptive-stream-%02u",i);
            OK(ads->write(v,name,key,0,&i,4,&used));REQUIRE(used==4);
        }
        OK(reserve(512*1024));verify(512*1024);
        OK(zero(1,1ull<<36));std::memset(expected.data()+1,0,expected.size()-1);verify(512*1024);
        for(u32 i=0;i<28;i++){
            u32 n=0;char key[32];std::snprintf(key,sizeof key,"descriptive-stream-%02u",i);
            OK(ads->read(v,other,key,0,&n,4,&used));REQUIRE(n==i&&used==4);
        }
    }
    auto unchanged=disk.io.writes;
    OK(zero(1ull<<34,1ull<<36));REQUIRE(unchanged==disk.io.writes);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    std::printf("NTFS %u preallocation, VDL, zero data, aliases and reopen PASS\n",variant);
}
