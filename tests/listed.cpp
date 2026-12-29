// SPDX-License-Identifier: GPL-3.0-or-later
#include "listed.hpp"
int main(int argc,char**argv){
    REQUIRE(argc==5);
    Driver driver(argv[1],"ntfs");Disk disk(std::atoi(argv[2]));
    auto in=std::fopen(argv[3],"rb");REQUIRE(in);
    REQUIRE(std::fread(disk.image.data(),1,disk.image.size(),in)==disk.image.size()&&
        std::fgetc(in)==EOF&&!std::ferror(in)&&!std::fclose(in));
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    auto rw=disk.host(),ro=disk.host(true);auto c=driver.c;
    if(disk.sector==512){
        // Locate the last entry in the native nonresident list. Changing
        // its length, VCN, record sequence or ID must prevent all writes.
        const u8 tail[]={115,0,105,0,100,0,101,0,51,0,49,0};
        auto p=disk.image.data();size_t found=0;
        for(size_t i=0;i+40<=disk.image.size();i+=8)
            if(p[i]==0x80&&!p[i+1]&&!p[i+2]&&!p[i+3]&&p[i+6]==6&&p[i+7]==26&&
               !std::memcmp(p+i+26,tail,sizeof tail)){found=i;break;}
        REQUIRE(found);
        for(int off:{4,8,22,24}){
            p[found+off]^=1;
            REQUIRE(c->mount(&rw,&v,&info)!=0&&!v&&!disk.allocated&&!disk.io.writes);
            p[found+off]^=1;
        }
    }
    OK(c->mount(&rw,&v,&info));listed_streams(driver,v,true,false);
    u64 errors=1;OK(driver.v->check(v,0,&errors));REQUIRE(!errors);
    OK(c->unmount(v));OK(c->mount(&ro,&v,&info));listed_streams(driver,v,false,true);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    auto out=std::fopen(argv[4],"wbx");REQUIRE(out);
    REQUIRE(std::fwrite(disk.image.data(),1,disk.image.size(),out)==disk.image.size()&&!std::fclose(out));
    std::printf("Listed streams and independent file edit passed at sector %u\n",disk.sector);
}
