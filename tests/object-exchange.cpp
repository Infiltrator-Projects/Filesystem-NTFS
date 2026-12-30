// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"
int main(int argc,char**argv){
    REQUIRE(argc==3);
    Driver driver(argv[1],"ntfs");Disk disk(512);auto h=disk.host();
    auto c=driver.c;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_METADATA);
    auto file=std::fopen(argv[2],"rb");
    REQUIRE(file&&std::fread(disk.image.data(),1,disk.image.size(),file)==disk.image.size()&&
            std::fgetc(file)==EOF&&!std::ferror(file)&&!std::fclose(file));
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    OK(c->mount(&h,&v,&info));
    constexpr char key[]="system.ntfs_object_id";
    u8 id[64]{};u32 length=0;
    OK(m->get_xattr(v,"/fixture",key,id,64,&length));REQUIRE(length==64);
    for(u32 i=0;i<64;i++)REQUIRE(id[i]==i+1);
    id[63]=0x81;
    OK(m->set_xattr(v,"/fixture","system.ntfs_object_id_extended",id+16,48,0));
    for(unsigned n=2;n<=61;n++){
        char path[24];std::snprintf(path,sizeof path,"/entry-%u",n);
        OK(c->create(v,path,IFS_FS_ENTRY_FILE));
        id[0]=u8(n);OK(m->set_xattr(v,path,key,id,64,0));
    }
    u64 errors=1;OK(driver.v->check(v,0,&errors));REQUIRE(!errors);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    file=std::fopen(argv[2],"wb");
    REQUIRE(file&&std::fwrite(disk.image.data(),1,disk.image.size(),file)==disk.image.size()&&!std::fclose(file));
}
