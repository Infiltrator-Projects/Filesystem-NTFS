// SPDX-License-Identifier: GPL-3.0-or-later
// Independent NTFS-3G image with a short, resident reparse value.
#include "host.hpp"
#include <algorithm>
int main(int argc,char**argv){
    REQUIRE(argc==4);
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
    auto rw=d.host();OK(c->mount(&rw,&v,&info));
    char path[40],answer[1024];u32 bytes=0;
    OK(m->readlink(v,"/lx",answer,sizeof answer,&bytes));
    REQUIRE(bytes==7&&!std::strcmp(answer,"../goal"));
    const char target_lx[]="../folder/naïve/\xf0\x9f\x98\x80";
    OK(m->set_xattr(v,"/lx","system.ntfs_lx_symlink",target_lx,sizeof target_lx-1,0));
    OK(c->unmount(v));REQUIRE(!d.allocated);
    f=std::fopen(argv[3],"wbx");
    REQUIRE(f&&std::fwrite(d.image.data(),1,d.image.size(),f)==d.image.size()&&!std::fclose(f));
    OK(c->mount(&rw,&v,&info));
    for(int j=0;j<150;j++){
        std::snprintf(path,sizeof path,"/new-%03d",j);
        OK(m->symlink(v,path,"folder/naïve"));
    }
    OK(c->rename(v,"/new-001","/renamed"));
    OK(c->remove(v,"/new-002"));
    OK(m->symlink(v,"/absolute","C:/Users/test"));
    char target[800];std::memset(target,'a',sizeof target-1);target[sizeof target-1]=0;
    OK(m->symlink(v,"/long",target));
    u64 errors=0;OK(driver.v->check(v,0,&errors));REQUIRE(!errors);
    OK(c->unmount(v));OK(c->mount(&h,&v,&info));
    OK(m->readlink(v,"/renamed",answer,sizeof answer,&bytes));
    REQUIRE(!std::strcmp(answer,"folder\\naïve"));
    OK(m->readlink(v,"/absolute",answer,sizeof answer,&bytes));
    REQUIRE(!std::strcmp(answer,R"(\??\C:\Users\test)"));
    OK(m->readlink(v,"/long",answer,sizeof answer,&bytes));
    REQUIRE(!std::strcmp(answer,target));
    REQUIRE(m->readlink(v,"/new-002",answer,sizeof answer,&bytes)==IFS_FS_NOT_FOUND);
    OK(c->unmount(v));REQUIRE(!d.allocated);
    std::puts("NTFS-3G link, alternate display name, Unicode, boundaries and invalid reparse values PASS");
}
