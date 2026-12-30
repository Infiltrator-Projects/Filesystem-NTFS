// SPDX-License-Identifier: GPL-3.0-or-later
#include "deep.hpp"
int main(int argc,char**argv){
    REQUIRE(argc==4);Driver d(argv[1],"ntfs");Disk disk(std::atoi(argv[2]));
    auto c=d.c;auto rw=disk.host();auto ro=disk.host(true);
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    OK(d.v->format(&rw,1,"TREE",0));OK(c->mount(&rw,&v,&info));
    deep_index(d,v,true);
    // Make it impossible to stage the next 64+ page index in a single
    // run. The free-space check ensures the test cannot silently pass
    // by storing the pages contiguously.
    for(char k='a';k<='p';k++){
        char path[]="/a";path[1]=k;
        OK(c->create(v,path,IFS_FS_ENTRY_FILE));OK(c->truncate(v,path,info.block_bytes*24));
    }
    OK(c->create(v,"/filler",IFS_FS_ENTRY_FILE));OK(d.v->query(v,&info));
    REQUIRE(info.block_bytes==4096&&info.free_bytes>12*info.block_bytes);
    OK(c->truncate(v,"/filler",info.free_bytes-10*info.block_bytes));
    for(char k='a';k<='p';k+=2){
        char path[]="/a";path[1]=k;OK(c->remove(v,path));
    }
    u64 largest=0;
    for(u64 pos=0;pos<disk.image.size();){
        IfsFsAllocationRangeV2 a{};u32 n=0;
        OK(d.space->map(v,pos,&a,1,&n));REQUIRE(n==1&&a.length);
        if(a.state==IFS_FS_SPACE_FREE&&a.length>largest)largest=a.length;
        pos+=a.length;
    }
    REQUIRE(largest<64*4096);
    char changed[256];REQUIRE(std::snprintf(changed,sizeof changed,"/tree/%0230d",399)==236);
    OK(c->write(v,changed,0,"spanning",8));
    u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
    OK(c->unmount(v));OK(c->mount(&ro,&v,&info));deep_index(d,v,false);
    char value[8];OK(c->read(v,changed,0,value,8));REQUIRE(!std::memcmp(value,"spanning",8));
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    auto f=std::fopen(argv[3],"wbx");REQUIRE(f);
    REQUIRE(std::fwrite(disk.image.data(),1,disk.image.size(),f)==disk.image.size()&&!std::fclose(f));
    std::printf("Deep directory passed with 536 names at sector %u\n",disk.sector);
}
