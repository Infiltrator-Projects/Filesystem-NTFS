// SPDX-License-Identifier: GPL-3.0-or-later
#include "sparse.hpp"
#include "mapped-recovery.hpp"
#include <sys/stat.h>
int main(int argc,char**argv){
    REQUIRE(argc==4);
    Driver driver(argv[1],"ntfs");Disk d(512);
    struct stat st{};
    REQUIRE(!lstat(argv[2],&st)&&S_ISREG(st.st_mode)&&u64(st.st_size)==d.image.size());
    auto f=std::fopen(argv[2],"rb");REQUIRE(f);
    REQUIRE(std::fread(d.image.data(),1,d.image.size(),f)==d.image.size()&&!std::fclose(f));
    check_recovery(driver,d,"/fixture");
    auto h=d.host();void*v=nullptr;
    Info info{};info.structure_bytes=sizeof info;
    OK(driver.c->mount(&h,&v,&info));
    exercise_sparse(driver,v,"/fixture");
    OK(driver.c->unmount(v));REQUIRE(!d.allocated);
    OK(driver.c->mount(&h,&v,&info));
    char buf[4];OK(driver.c->read(v,"/fixture",458748,buf,4));REQUIRE(!std::memcmp(buf,"last",4));
    u64 errors=1;OK(driver.v->check(v,0,&errors));REQUIRE(!errors);
    OK(driver.c->unmount(v));REQUIRE(!d.allocated);
    f=std::fopen(argv[3],"wbx");REQUIRE(f);
    REQUIRE(std::fwrite(d.image.data(),1,d.image.size(),f)==d.image.size()&&!std::fclose(f));
    std::printf("Sparse NTFS edit, shrink, extend, defrag and remount passed for %u byte clusters\n",info.block_bytes);
}
