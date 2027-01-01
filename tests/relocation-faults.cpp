// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"
static void exercise(Driver&d,u32 sector,u32 variant){
    Disk disk(sector,16u<<20);auto rw=disk.host(),ro=disk.host(true);auto c=d.c;
    void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
    const auto path="/data";
    std::vector<u8> data(5*4096+17),out(data.size());
    for(u32 k=0;k<data.size();k++)data[k]=u8(13*k+k/4096+1);
    OK(d.v->format(&rw,variant,"RECOVER",0));OK(c->mount(&rw,&v,&info));
    OK(c->create(v,path,IFS_FS_ENTRY_FILE));OK(c->write(v,path,0,data.data(),data.size()));
    OK(c->unmount(v));const auto clean=disk.image;
    u32 attempts=0,cuts=0,refused=0;
    for(u32 barrier:{2u,3u}){
        disk.image=clean;OK(c->mount(&rw,&v,&info));
        void*plan=nullptr;u64 moved=0;
        OK(d.df->plan(v,path,10,&plan));disk.fail_flush=disk.io.flushes+barrier;
        REQUIRE(d.df->execute(v,plan,&moved)!=0&&!moved);d.df->release_plan(v,plan);
        REQUIRE(c->unmount(v)!=0&&!disk.allocated);disk.fail_flush=0;
        const auto interrupted=disk.image;
        u64 count=0;
        auto recover=[&](){
            REQUIRE(c->mount(&ro,&v,&info)!=0&&!v);
            OK(c->mount(&rw,&v,&info));disk.io={};
            OK(d.df->recover(v,0,&count));REQUIRE(count);
            auto cost=disk.io;
            OK(d.v->repair(v,0,&count));REQUIRE(!count&&disk.io.writes==cost.writes);
            OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
            OK(c->read(v,path,0,out.data(),out.size()));REQUIRE(out==data);
            OK(d.v->check(v,0,&count));REQUIRE(!count);
            OK(c->unmount(v));REQUIRE(!disk.allocated);
            return cost;
        };
        const auto cost=recover();REQUIRE(cost.writes>=3&&cost.flushes>=2);
        const auto repaired=disk.image;
        for(u32 mode=0;mode<3;mode++)for(u64 k=1;k<=(mode==2?cost.flushes:cost.writes);k++){
            disk.image=interrupted;auto h=rw;
            if(mode==1)h.write_at=[](void*ctx,u64 at,const void*p,u32 n){
                auto&d=*(Disk*)ctx;REQUIRE(d.valid(at,n));bool stop=++d.io.writes==d.fail_write;
                std::memcpy(d.image.data()+at,p,stop?n/2:n);return stop?-1:0;
            };
            OK(c->mount(&h,&v,&info));disk.io={};
            (mode==2?disk.fail_flush:disk.fail_write)=k;
            REQUIRE(d.v->repair(v,0,&count)==IFS_FS_IO_ERROR&&!count);
            REQUIRE(c->unmount(v)==IFS_FS_IO_ERROR&&!disk.allocated);
            disk.fail_write=disk.fail_flush=0;REQUIRE(disk.image==interrupted);
            recover();REQUIRE(disk.image==repaired);attempts++;
        }
        // Lose the host after a whole write. No subsequent rollback
        // write can reach the image. Reopen with a new exclusive lease.
        for(u64 cut=0;cut<=cost.writes;++cut){
            disk.image=interrupted;auto stop=rw;
            stop.write_at=[](void*ctx,u64 off,const void*p,u32 n){
                auto&host=*(Disk*)ctx;REQUIRE(host.valid(off,n));
                if(++host.io.writes>host.fail_write)return -1;
                std::memcpy(host.image.data()+off,p,n);return 0;
            };
            OK(c->mount(&stop,&v,&info));disk.io={};disk.fail_write=cut;
            const int rc=d.v->repair(v,0,&count);disk.fail_write=0;
            const int status=cut==cost.writes?0:IFS_FS_IO_ERROR;
            REQUIRE(rc==status&&c->unmount(v)==status&&!disk.allocated);
            if(!cut){REQUIRE(disk.image==interrupted);recover();}
            if(cut&&cut<cost.writes){
                REQUIRE(c->mount(&ro,&v,&info)!=0&&!v);
                const auto writes=disk.io.writes;
                u64 mirror=0;std::memcpy(&mirror,disk.image.data()+56,8);
                const u64 start=mirror*4096+3*(sector==512?1024:4096);
                REQUIRE(start+sector<=disk.image.size());
                const auto pending=disk.image;
                for(u32 off:{16u,91u,510u}){
                    disk.image[start+off]^=1;
                    REQUIRE(c->mount(&rw,&v,&info)!=0&&!v&&!disk.allocated&&writes==disk.io.writes);
                    disk.image=pending;++refused;
                }
                OK(c->mount(&rw,&v,&info));
                REQUIRE(d.df->recover(v,0,&count)==IFS_FS_UNSUPPORTED&&!count);
                disk.image[start+91]^=1;
                REQUIRE(d.v->repair(v,0,&count)!=0&&!count&&writes==disk.io.writes);
                disk.image[start+91]^=1;++refused;
                OK(d.v->repair(v,0,&count));REQUIRE(count);OK(c->unmount(v));
            }
            REQUIRE(disk.image==repaired);
            OK(c->mount(&ro,&v,&info));OK(c->read(v,path,0,out.data(),out.size()));
            REQUIRE(out==data);OK(d.v->check(v,0,&count));REQUIRE(!count);
            OK(c->unmount(v));REQUIRE(!disk.allocated);++cuts;
        }
    }
    std::printf("NTFS %u sector %u, %u simulated storage cuts and %u mirror refusals PASS\n",
                variant,sector,cuts,refused);
    std::printf("NTFS %u sector %u relocation before and after switch, %u returned faults, byte-exact retry PASS\n",
        variant,sector,attempts);
}
int main(int argc,char**argv){
    REQUIRE(argc==2);Driver d(argv[1],"ntfs");
    for(u32 v:{1u,30u,12u})for(u32 s:{512u,4096u})exercise(d,s,v);
}
