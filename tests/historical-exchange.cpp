// SPDX-License-Identifier: GPL-3.0-or-later
#include "historical.hpp"
// The test harness writes only disposable images in its temporary directory.
int main(int argc,char**argv){
    REQUIRE(argc==2||argc==4);
    Driver driver(argv[1],"ntfs");
    if(argc==2){
        for(u32 sector:{512u,4096u}){
            historical_read(driver,sector,true);
            historical_read(driver,sector,true,true);
        }
        return 0;
    }
    Disk disk(std::atoi(argv[2]),16u<<20);auto host=disk.host();
    FILE*f=std::fopen(argv[3],"rb");REQUIRE(f);
    REQUIRE(std::fread(disk.image.data(),1,disk.image.size(),f)==disk.image.size());
    REQUIRE(std::fgetc(f)==EOF&&!std::ferror(f)&&!std::fclose(f));
    auto c=driver.c;void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
    OK(c->mount(&host,&v,&info));
    char data[8];OK(c->read(v,"/new/renamed",0,data,8));REQUIRE(!std::memcmp(data,"exchange",8));
    OK(c->read(v,"/Saved",0,data,8));REQUIRE(!std::memcmp(data,"exchange",8));
    OK(c->write(v,"/Saved",0,"returned",8));
    u64 issues=1;OK(driver.v->check(v,0,&issues));REQUIRE(!issues);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    f=std::fopen("returned.img","wbx");REQUIRE(f);
    REQUIRE(std::fwrite(disk.image.data(),1,disk.image.size(),f)==disk.image.size()&&!std::fclose(f));
}
