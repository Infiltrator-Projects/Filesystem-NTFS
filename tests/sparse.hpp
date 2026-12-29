// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
// Input contains two short strings separated by unallocated space.
static void exercise_sparse(Driver&drv,void*v,const char*path){
    auto c=drv.c;
    Entry entry{};entry.structure_bytes=sizeof entry;OK(c->stat(v,path,&entry));
    REQUIRE(entry.size_bytes==327680&&(entry.attributes&0x200));
    std::vector<u8> expected(327680),data;
    std::memcpy(expected.data(),"head",4);std::memcpy(expected.data()+327676,"tail",4);
    auto verify=[&]{
        data.assign(expected.size(),255);
        OK(c->read(v,path,0,data.data(),data.size()));REQUIRE(data==expected);
        IfsFsExtentV2 ext[64]{};u32 used=0;
        OK(drv.df->map(v,path,0,ext,64,&used));
        u64 holes=0,total=0;
        for(u32 i=0;i<used;++i){
            REQUIRE(ext[i].logical_offset==total);
            if(ext[i].flags&IFS_FS_EXTENT_HOLE)holes+=ext[i].length;
            total+=ext[i].length;
        }
        REQUIRE(total==data.size()&&holes>=65536);
    };
    verify();
    // Stage a cross-cluster update, discard an old tail, and create
    // another hole on extension. The old tail must read back as zeroes.
    OK(c->write(v,path,131070,"abcd",4));std::memcpy(expected.data()+131070,"abcd",4);
    verify();
    OK(c->truncate(v,path,196609));expected.resize(196609);
    OK(c->truncate(v,path,458752));expected.resize(458752);
    OK(c->write(v,path,458748,"last",4));std::memcpy(expected.data()+458748,"last",4);
    verify();
    void* plan=nullptr;u64 moved=0;
    OK(drv.df->plan(v,path,10,&plan));OK(drv.df->execute(v,plan,&moved));
    REQUIRE(moved==expected.size());OK(drv.df->verify(v,plan));drv.df->release_plan(v,plan);
    verify();
    OK(drv.df->plan(v,path,0,&plan));OK(drv.df->execute(v,plan,&moved));
    REQUIRE(!moved);OK(drv.df->verify(v,plan));drv.df->release_plan(v,plan);
}
