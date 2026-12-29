// SPDX-License-Identifier: GPL-3.0-or-later
#include "deep.hpp"
int main(int argc,char**argv){
    REQUIRE(argc==4);Driver d(argv[1],"ntfs");Disk disk(std::atoi(argv[2]));
    auto c=d.c;auto rw=disk.host();auto ro=disk.host(true);
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    OK(d.v->format(&rw,1,"TREE",0));OK(c->mount(&rw,&v,&info));
    deep_index(d,v,true);
    u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
    OK(c->unmount(v));OK(c->mount(&ro,&v,&info));deep_index(d,v,false);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    auto f=std::fopen(argv[3],"wbx");REQUIRE(f);
    REQUIRE(std::fwrite(disk.image.data(),1,disk.image.size(),f)==disk.image.size()&&!std::fclose(f));
    std::printf("Deep directory passed with 536 names at sector %u\n",disk.sector);
}
