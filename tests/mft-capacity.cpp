// SPDX-License-Identifier: GPL-3.0-or-later
// Grow the real table in a single batch. The cold reader and writer
// then use only the packaged V2 driver and an ordinary memory host.
#include "host.hpp"
#define SANITISE
#include "../src/volume.hpp"
int main(int argc,char**argv){
    REQUIRE(argc==2);Driver d(argv[1],"ntfs");auto c=d.c;
    for(u32 sector:{512u,4096u}){
        Disk disk(sector,320ull<<20);
        auto h=disk.host(),ro=disk.host(true);
        OK(d.v->format(&h,1,"CAPACITY",0));Info info{};info.structure_bytes=sizeof info;
        {
            fs::Volume v(h);OK(v.open());OK(v.prepare_writer());
            OK(v.grow_mft((260u<<20)/v.g.R));
            REQUIRE(v.records.size>256ull<<20&&v.count>65536);
            OK(v.check());
        }
        // A universal/boot host need not allocate the inactive suffix.
        ro.allocate=[](void*ctx,size_t bytes)->void*{
            if(bytes>2u<<20)return nullptr;
            auto p=std::malloc(bytes);if(p)++static_cast<Disk*>(ctx)->allocated;return p;
        };
        void*v=nullptr;u64 errors=1;
        OK(c->mount(&ro,&v,&info));OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
        OK(c->mount(&h,&v,&info));OK(c->create(v,"/after",IFS_FS_ENTRY_FILE));
        OK(c->write(v,"/after",0,"grown",5));OK(c->unmount(v));REQUIRE(!disk.allocated);
        char buf[5];OK(c->mount(&ro,&v,&info));
        OK(c->read(v,"/after",0,buf,5));REQUIRE(!std::memcmp(buf,"grown",5));
        OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
        std::printf("NTFS 260 MB MFT, cold 2 MB allocation ceiling, write and reopen sector %u PASS\n",sector);
    }
}
