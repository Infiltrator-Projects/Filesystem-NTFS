// SPDX-License-Identifier: GPL-3.0-or-later
// Test-only, single 128 MiB partition exchanged with the Windows job.
#include "host.hpp"
int main(int argc,char**argv){
    REQUIRE(argc==4);
    Driver driver(argv[1],"ntfs");Disk disk(512,128ull<<20);
    auto c=driver.c;
    auto a=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_STREAMS);
    REQUIRE(a);u32 count=0;
    Info info{};info.structure_bytes=sizeof info;void* v=nullptr;
    const char*path="/lab/proof.bin";
    if(!std::strcmp(argv[2],"create")){
        auto h=disk.host();OK(driver.v->format(&h,1,"COMMON",0));OK(c->mount(&h,&v,&info));
        OK(c->create(v,"/dir",IFS_FS_ENTRY_DIRECTORY));
        OK(c->create(v,"/dir/proof.bin",IFS_FS_ENTRY_FILE));
        OK(c->write(v,"/dir/proof.bin",0,"provider",8));
        OK(c->rename(v,"/dir","/lab"));
        OK(a->write(v,path,"test",0,"named",5,&count));REQUIRE(count==5);
        OK(c->unmount(v));
        auto f=std::fopen(argv[3],"wbx");REQUIRE(f);
        REQUIRE(std::fwrite(disk.image.data(),1,disk.image.size(),f)==disk.image.size()&&!std::fclose(f));
    }else{
        auto f=std::fopen(argv[3],"rb");REQUIRE(f);
        REQUIRE(std::fread(disk.image.data(),1,disk.image.size(),f)==disk.image.size()&&
                std::fgetc(f)==EOF&&!std::ferror(f)&&!std::fclose(f));
    }
    auto ro=disk.host(true);OK(c->mount(&ro,&v,&info));
    bool returned=!std::strcmp(argv[2],"returned");
    const char*main=returned?"windows!":"provider";
    char buf[16]{};
    OK(c->read(v,path,0,buf,8));REQUIRE(!std::memcmp(buf,main,8));
    OK(a->read(v,path,"test",0,buf,sizeof buf,&count));
    REQUIRE(count==5&&!std::memcmp(buf,returned?"reply":"named",5));
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    std::printf("Verified %s data and named stream in %s\n",main,argv[3]);
}
