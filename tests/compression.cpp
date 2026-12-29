// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"
#include "mapped-recovery.hpp"
#include <sys/stat.h>
static std::vector<u8> load(const char*path){
    struct stat st{};REQUIRE(!lstat(path,&st)&&S_ISREG(st.st_mode)&&st.st_size>0&&st.st_size<=(128<<20));
    std::vector<u8> data(st.st_size);
    auto f=std::fopen(path,"rb");REQUIRE(f);
    REQUIRE(std::fread(data.data(),1,data.size(),f)==data.size()&&!std::fclose(f));return data;
}
int main(int argc,char**argv){
    REQUIRE(argc==5||argc==6);
    Driver drv(argv[1],"ntfs");Disk d(512,0);
    d.image=load(argv[2]);auto expected=load(argv[4]);std::vector<u8> data(expected.size());
    auto h=d.host(true);Info info{};info.structure_bytes=sizeof info;void*v=nullptr;Entry e{};e.structure_bytes=sizeof e;
    OK(drv.c->mount(&h,&v,&info));OK(drv.c->stat(v,argv[3],&e));
    REQUIRE(e.size_bytes==expected.size()&&(e.attributes&0x800));
    OK(drv.c->read(v,argv[3],0,data.data(),data.size()));REQUIRE(data==expected);
    for(u32 i=0;i<data.size();i+=4003){
        u32 n=data.size()-i;if(n>8213)n=8213;
        OK(drv.c->read(v,argv[3],i,data.data(),n));REQUIRE(!std::memcmp(data.data(),expected.data()+i,n));
    }
    OK(drv.c->unmount(v));REQUIRE(!d.allocated&&!d.io.writes);
    if(argc==6){
        check_recovery(drv,d,argv[3]);
        REQUIRE(expected.size()>65540);
        auto writer=d.host();OK(drv.c->mount(&writer,&v,&info));
        OK(drv.c->write(v,argv[3],65532,"boundary!",9));
        std::memcpy(expected.data()+65532,"boundary!",9);
        void* plan=nullptr;u64 moved=0;
        OK(drv.df->plan(v,argv[3],10,&plan));
        OK(drv.df->execute(v,plan,&moved));REQUIRE(moved==expected.size());
        OK(drv.df->verify(v,plan));drv.df->release_plan(v,plan);
        OK(drv.c->read(v,argv[3],0,data.data(),data.size()));REQUIRE(data==expected);
        OK(drv.df->plan(v,argv[3],0,&plan));
        OK(drv.df->execute(v,plan,&moved));REQUIRE(!moved);
        OK(drv.df->verify(v,plan));drv.df->release_plan(v,plan);
        OK(drv.c->unmount(v));OK(drv.c->mount(&h,&v,&info));
        OK(drv.c->read(v,argv[3],0,data.data(),data.size()));REQUIRE(data==expected);
        OK(drv.c->unmount(v));REQUIRE(!d.allocated);
        auto out=std::fopen(argv[5],"wbx");REQUIRE(out);
        REQUIRE(std::fwrite(d.image.data(),1,d.image.size(),out)==d.image.size()&&!std::fclose(out));
    }
    std::printf("NTFS LZNT1 whole and partial reads passed for %u byte clusters\n",info.block_bytes);
}
