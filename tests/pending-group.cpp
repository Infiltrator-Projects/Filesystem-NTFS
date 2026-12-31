// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"
int main(int argc,char**argv){
    REQUIRE(argc==2);Driver d(argv[1],"ntfs");
    auto c=d.c;auto f=(const IfsFsHandlesV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_HANDLES);
    for(u32 s:{512u,4096u})for(u32 version:{1u,30u,12u}){
        Disk disk(s,48u<<20);auto host=disk.host(),small=host;
        small.volume_bytes=32u<<20;OK(d.v->format(&small,version,"STRESS",0));
        void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
        host.options_format_id="ntfs";host.options_data="sharedelete";host.options_bytes=11;
        OK(c->mount(&host,&v,&info));
        OK(c->create(v,"/group",IFS_FS_ENTRY_DIRECTORY));
        constexpr u32 N=64;void*opened[N][2]{};char name[96];
        auto path=[&](u32 idx,const char*dir){std::snprintf(name,sizeof name,"/%s/case%04u",dir,idx);return name;};
        for(u32 i=0;i<N;i++){
            OK(f->open(v,path(i,"group"),IFS_FS_OPEN_READ|IFS_FS_OPEN_WRITE|IFS_FS_OPEN_CREATE,&opened[i][0]));
            OK(f->open(v,name,IFS_FS_OPEN_READ,&opened[i][1]));
            OK(c->remove(v,name));
        }
        OK(d.v->resize(v,host.volume_bytes,0));
        OK(c->rename(v,"/group","/renamed"));
        for(u32 i=0;i<N;i++){
            void*other=nullptr;
            REQUIRE(f->open(v,path(i,"renamed"),IFS_FS_OPEN_READ,&other)==IFS_FS_BUSY&&!other);
            u32 got=0;OK(f->pwrite(v,opened[i][0],4095,&i,4,&got));REQUIRE(got==4);
            OK(f->close(v,opened[i][0]));
        }
        for(u32 i=N;i-->0;){
            u32 value=999,got=0;OK(f->pread(v,opened[i][1],4095,&value,4,&got));REQUIRE(got==4&&value==i);
            OK(f->close(v,opened[i][1]));
            Entry e{};e.structure_bytes=sizeof e;
            REQUIRE(c->stat(v,path(i,"renamed"),&e)==IFS_FS_NOT_FOUND);
        }
        OK(c->remove(v,"/renamed"));OK(c->unmount(v));REQUIRE(!disk.allocated);
        auto ro=disk.host(true);OK(c->mount(&ro,&v,&info));
        u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);OK(c->unmount(v));REQUIRE(!disk.allocated);
        std::printf("128 open handles, resize with 64 pending, move, reverse close version %u sectors %u PASS\n",version,s);std::fflush(stdout);
    }
}
