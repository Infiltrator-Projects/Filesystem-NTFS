// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"
int main(int argc,char**argv){
    REQUIRE(argc==2);
    Driver d(argv[1],"ntfs");auto c=d.c;
    auto ops=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_STREAMS);
    for(u32 sector:{512,4096}){
        Disk disk(sector);auto h=disk.host(),ro=disk.host(true);
        void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
        OK(d.v->format(&h,1,"EXTENTS",0));OK(c->mount(&h,&v,&info));
        const char*path="/records";OK(c->create(v,path,IFS_FS_ENTRY_FILE));
        std::vector<u8> base(9001,0x67),actual(base.size());u32 got=0;
        OK(c->write(v,path,0,base.data(),base.size()));
        char name[24];
        auto streams=[&](bool create){
            for(u32 i=0;i<84;i++){
                std::snprintf(name,sizeof name,"fork%03u",i);
                u32 offset=i%13?0:8192;
                if(create)OK(ops->write(v,path,name,offset,name,7,&got));
                else {
                    char buf[8]{};OK(ops->read(v,path,name,offset,buf,7,&got));
                    REQUIRE(got==7&&!std::memcmp(buf,name,7));
                }
            }
        };
        streams(true);OK(c->unmount(v));
        auto clean=disk.image;
        for(int phase:{2,3,0}){
            disk.image=clean;
            OK(c->mount(&h,&v,&info));
            u64 moved=0,number=0;void*plan=nullptr;
            OK(d.df->plan(v,path,10,&plan));
            if(phase){
                disk.fail_flush=disk.io.flushes+phase;
                REQUIRE(d.df->execute(v,plan,&moved)!=0&&!moved);disk.fail_flush=0;
                d.df->release_plan(v,plan);REQUIRE(c->unmount(v)!=0);
                REQUIRE(c->mount(&ro,&v,&info)!=0&&!v);
                auto writes=disk.io.writes;OK(c->mount(&h,&v,&info));
                REQUIRE(disk.io.writes==writes);
                OK(d.df->recover(v,0,&number));REQUIRE(number>0);
                writes=disk.io.writes;OK(d.v->repair(v,0,&number));REQUIRE(!number&&writes==disk.io.writes);
            }else{
                OK(d.df->execute(v,plan,&moved));REQUIRE(moved>=base.size()+7*8199);
                OK(d.df->verify(v,plan));d.df->release_plan(v,plan);
            }
            OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
            OK(c->read(v,path,0,actual.data(),actual.size()));REQUIRE(base==actual);streams(false);
            OK(d.v->check(v,0,&number));REQUIRE(!number);
            OK(c->unmount(v));REQUIRE(!disk.allocated);
        }
        std::printf("NTFS 84 named streams, recovery before and after FILE switches, sector %u PASS\n",sector);
    }
}
