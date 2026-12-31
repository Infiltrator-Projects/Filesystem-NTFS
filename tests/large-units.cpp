// SPDX-License-Identifier: GPL-3.0-or-later
// The Windows job copies each exact partition into a disposable VHD.
#include "host.hpp"
#include "mirror-extended.hpp"
int main(int argc,char**argv){
    REQUIRE(argc==5);Driver d(argv[1],"ntfs");
    const u32 unit=std::atoi(argv[3]);REQUIRE(unit==8192||unit==65536||unit==131072||unit==2097152);
    Disk disk(512,128ull<<20);auto h=disk.host(),ro=disk.host(true);auto c=d.c;
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    if(!std::strcmp(argv[2],"create")){
        OK(d.v->format(&h,1,"LARGE",unit));OK(c->mount(&h,&v,&info));
        OK(c->create(v,"/wide",IFS_FS_ENTRY_FILE));OK(c->write(v,"/wide",unit-2,"abcd",4));
        OK(c->unmount(v));
        FILE*f=std::fopen(argv[4],"wbx");REQUIRE(f);
        REQUIRE(std::fwrite(disk.image.data(),1,disk.image.size(),f)==disk.image.size()&&!std::fclose(f));
    }else{
        REQUIRE(!std::strcmp(argv[2],"returned"));FILE*f=std::fopen(argv[4],"rb");REQUIRE(f);
        REQUIRE(std::fread(disk.image.data(),1,disk.image.size(),f)==disk.image.size()&&
                std::fgetc(f)==EOF&&!std::ferror(f)&&!std::fclose(f));
    }
    extended_mirror(d,disk,unit);
    std::printf("Checking %s\n",argv[4]);
    OK(c->mount(&ro,&v,&info));REQUIRE(info.block_bytes==unit);
    const char*word=!std::strcmp(argv[2],"create")?"abcd":"WXYZ";
    char data[5]{};OK(c->read(v,"/wide",unit-3,data,5));
    REQUIRE(!data[0]&&!std::memcmp(data+1,word,4));
    u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);OK(c->unmount(v));
    REQUIRE(!disk.allocated);std::printf("NTFS %s allocation unit %u PASS\n",argv[2],unit);
}
