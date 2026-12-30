// SPDX-License-Identifier: GPL-3.0-or-later
// Independent NTFS-3G image with a short, resident reparse value.
#include "host.hpp"
#include <algorithm>
int main(int argc,char**argv){
    REQUIRE(argc==3);
    Driver driver(argv[1],"ntfs");Disk d(512);auto h=d.host(true);
    auto c=driver.c;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_METADATA);
    REQUIRE(m&&m->readlink&&(m->header.capabilities&IFS_FS_META_READLINK));
    FILE*f=std::fopen(argv[2],"rb");
    REQUIRE(f&&std::fread(d.image.data(),1,d.image.size(),f)==d.image.size()&&
        std::fgetc(f)==EOF&&!std::ferror(f)&&!std::fclose(f));
    const u8 header[]={12,0,0,160,30,0,0,0,6,0,12,0,0,0,4,0,1,0,0,0};
    auto it=std::search(d.image.begin(),d.image.end(),std::begin(header),std::end(header));
    REQUIRE(it!=d.image.end()&&d.image.end()-it>=38);
    Info info{};info.structure_bytes=sizeof info;void* v=nullptr;
    for(int offset:{-1,0,4,8,10,12,14,16,27,37}){
        if(offset>=0)it[offset]^=offset==16?4:offset==27?0xdc:offset==37?0x10:1;
        OK(c->mount(&h,&v,&info));
        char out[16]="unchanged";u32 size=777;
        if(offset<0){
            REQUIRE(m->readlink(v,"/fixture",out,8,&size)!=0&&!size&&!std::strcmp(out,"unchanged"));
            OK(m->readlink(v,"/fixture",out,9,&size));
            REQUIRE(size==8&&!std::strcmp(out,"abcd\xf0\x9f\x98\x80"));
        }else{
            REQUIRE(m->readlink(v,"/fixture",out,sizeof out,&size)!=0&&!size&&!std::strcmp(out,"unchanged"));
        }
        OK(c->unmount(v));REQUIRE(!d.allocated&&!d.io.writes);
        if(offset>=0)it[offset]^=offset==16?4:offset==27?0xdc:offset==37?0x10:1;
    }
    std::puts("NTFS-3G link, alternate display name, Unicode, boundaries and invalid reparse values PASS");
}
