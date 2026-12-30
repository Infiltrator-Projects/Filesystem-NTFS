// SPDX-License-Identifier: GPL-3.0-or-later
#include "security.hpp"
int main(int argc,char**argv){
    REQUIRE(argc==4);
    Driver driver(argv[1],"ntfs");Disk d(std::atoi(argv[2]));
    auto h=d.host(),ro=d.host(true);auto c=driver.c;
    Info info{};info.structure_bytes=sizeof info;void*vol=nullptr;
    OK(driver.v->format(&h,1,"RIGHTS",0));OK(c->mount(&h,&vol,&info));
    access_control(driver,vol,true);OK(c->unmount(vol));
    OK(c->mount(&ro,&vol,&info));access_control(driver,vol,false);
    u64 errors=1;OK(driver.v->check(vol,0,&errors));REQUIRE(!errors);
    OK(c->unmount(vol));REQUIRE(!d.allocated);
    auto f=std::fopen(argv[3],"wbx");REQUIRE(f);
    REQUIRE(std::fwrite(d.image.data(),1,d.image.size(),f)==d.image.size()&&!std::fclose(f));
    std::puts("NTFS security descriptor, SII, SDH, SDS mirrors, alias and remount PASS");
}
