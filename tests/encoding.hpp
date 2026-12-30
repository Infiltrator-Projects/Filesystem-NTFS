// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
// The Windows exchange retains the two final files for an independent read.
static void exercise_encoding(Driver&drv,void*v,bool retain){
    const auto c=drv.c;
    auto meta=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(drv.api,IFS_FS_GROUP_METADATA);
    auto streams=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(drv.api,IFS_FS_GROUP_STREAMS);
    REQUIRE(meta&&streams);
    const char*path="/encoded";const char*alias="/copy";const char*thin="/holes";
    OK(c->create(v,path,IFS_FS_ENTRY_FILE));
    OK(meta->hardlink(v,path,alias));
    IfsFsMetadataV2 m{};m.structure_bytes=sizeof m;m.mask=IFS_FS_METADATA_ATTRIBUTES;
    m.attributes=0x4000;REQUIRE(meta->set(v,path,&m)==IFS_FS_UNSUPPORTED);
    m.attributes=0xa20;REQUIRE(meta->set(v,path,&m)==IFS_FS_INVALID);
    m.attributes=0x23;OK(meta->set(v,path,&m));REQUIRE(c->write(v,alias,0,"x",1)!=0);
    m.attributes=0x22;OK(meta->set(v,alias,&m));
    std::vector<u8> expected(196608),out(expected.size());
    for(u32 i=0;i<expected.size();i++)expected[i]="abcd1234"[i%8];
    std::vector<u8> side(131072,97),copy(side.size());
    u32 count=0;
    OK(c->write(v,path,0,expected.data(),expected.size()));
    OK(streams->write(v,path,"side",0,side.data(),side.size(),&count));REQUIRE(count==side.size());
    auto check=[&](){
        Entry e{};e.structure_bytes=sizeof e;OK(c->stat(v,path,&e));
        REQUIRE(e.attributes==m.attributes&&e.size_bytes==expected.size());
        OK(c->read(v,alias,0,out.data(),out.size()));REQUIRE(out==expected);
        OK(streams->read(v,alias,"SIDE",0,copy.data(),copy.size(),&count));
        REQUIRE(count==side.size()&&copy==side);
    };
    for(u32 flags:{0x820u,0x20u,0x220u,0x820u}){
        m.attributes=flags;OK(meta->set(v,alias,&m));check();
        OK(streams->write(v,alias,"side",65534,"abcd",4,&count));REQUIRE(count==4);
        std::memcpy(side.data()+65534,"abcd",4);check();
    }
    OK(streams->write(v,alias,"bonus",0,"bonus",5,&count));
    char small[6]{};OK(streams->read(v,path,"bonus",0,small,6,&count));
    REQUIRE(count==5&&!std::strcmp(small,"bonus"));OK(streams->remove(v,path,"bonus"));
    OK(c->remove(v,alias));
    OK(c->create(v,thin,IFS_FS_ENTRY_FILE));
    m.attributes=0x220;OK(meta->set(v,thin,&m));
    OK(c->write(v,thin,0,"left",4));OK(c->write(v,thin,327675,"right",5));
    std::vector<u8> want(327680),actual(want.size());
    std::memcpy(want.data(),"left",4);std::memcpy(want.data()+327675,"right",5);
    for(u32 flags:{0x20u,0x220u}){
        m.attributes=flags;OK(meta->set(v,thin,&m));
        OK(c->read(v,thin,0,actual.data(),actual.size()));REQUIRE(actual==want);
        IfsFsExtentV2 ext[64]{};u32 used=0;u64 holes=0;
        OK(drv.df->map(v,thin,0,ext,64,&used));
        for(u32 j=0;j<used;j++)if(ext[j].flags&IFS_FS_EXTENT_HOLE)holes+=ext[j].length;
        REQUIRE((flags&0x200)?holes>=262144:holes==0);
    }
    // A directory controls the creation policy of future children.
    // Neither changing the policy nor a rename converts existing data.
    auto flags=[&](const char*file){
        Entry e{};e.structure_bytes=sizeof e;OK(c->stat(v,file,&e));return e.attributes;
    };
    const char*parent="/packed-dir",*nested="/packed-dir/nested";
    const char*prior="/packed-dir/first",*child="/packed-dir/nested/second";
    OK(c->create(v,parent,IFS_FS_ENTRY_DIRECTORY));OK(c->create(v,prior,IFS_FS_ENTRY_FILE));
    m.attributes=flags(parent)|0x800;OK(meta->set(v,parent,&m));
    REQUIRE(!(flags(prior)&0x800));
    OK(c->create(v,nested,IFS_FS_ENTRY_DIRECTORY));REQUIRE(flags(nested)&0x800);
    m.attributes=flags(parent)&~0x800u;OK(meta->set(v,parent,&m));
    REQUIRE(!(flags(parent)&0x800)&&(flags(nested)&0x800));
    OK(c->create(v,child,IFS_FS_ENTRY_FILE));REQUIRE(flags(child)&0x800);
    OK(c->write(v,child,0,expected.data(),expected.size()));
    OK(c->read(v,child,0,out.data(),out.size()));REQUIRE(out==expected);
    OK(streams->write(v,child,"side",0,"child",5,&count));REQUIRE(count==5);
    OK(c->rename(v,prior,"/packed-dir/nested/first"));
    REQUIRE(!(flags("/packed-dir/nested/first")&0x800));
    if(!retain){
        OK(c->remove(v,child));OK(c->remove(v,"/packed-dir/nested/first"));
        OK(c->remove(v,nested));OK(c->remove(v,parent));
        OK(c->remove(v,path));OK(c->remove(v,thin));
    }
}
