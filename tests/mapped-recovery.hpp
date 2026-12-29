// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
// Only blank-log test images made with mkntfs are used here. An
// interrupted real Windows checkpoint needs its native recovery path.
static void check_recovery(Driver&drv,Disk&disk,const char*path){
    auto c=drv.c;auto df=drv.df;
    auto h=disk.host();auto ro=disk.host(true);
    Info info{};info.structure_bytes=sizeof info;
    Entry e{};e.structure_bytes=sizeof e;
    void*v=nullptr;
    OK(c->mount(&ro,&v,&info));OK(c->stat(v,path,&e));REQUIRE(e.size_bytes&&e.size_bytes<=(1<<20));
    std::vector<u8> expected(e.size_bytes),actual(e.size_bytes);
    OK(c->read(v,path,0,expected.data(),expected.size()));
    OK(c->unmount(v));const auto seed=disk.image;
    for(unsigned barrier:{2u,3u}){
        disk.image=seed;OK(c->mount(&h,&v,&info));
        void*plan=nullptr;u64 moved=0;
        OK(df->plan(v,path,10,&plan));
        disk.fail_flush=disk.io.flushes+barrier;
        REQUIRE(df->execute(v,plan,&moved)!=0&&!moved);
        df->release_plan(v,plan);REQUIRE(c->unmount(v)!=0);
        disk.fail_flush=0;
        REQUIRE(c->mount(&ro,&v,&info)!=0&&!v);
        OK(c->mount(&h,&v,&info));
        u64 count=0;OK(df->recover(v,0,&count));REQUIRE(count);
        OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
        OK(c->read(v,path,0,actual.data(),actual.size()));REQUIRE(actual==expected);
        u64 errors=1;OK(drv.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    disk.image=seed;
    std::printf("Mapped DATA recovery before and after record switch PASS %s\n",path);
}
