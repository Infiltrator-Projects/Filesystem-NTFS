// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"
// On both volume origins, check the policy and the SID-specific quota
// written by Windows. Cold reopen with a different implementation each way.
int main(int argc,char**argv){
    REQUIRE(argc==4||argc==5);
    Driver d(argv[1],"ntfs");auto c=d.c;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    Disk disk(512,128ull<<20);auto h=disk.host();
    const bool create=!std::strcmp(argv[2],"create");
    if(create){REQUIRE(argc==4);OK(d.v->format(&h,1,"ACCOUNTING",0));}
    else{
        REQUIRE(argc==5&&!std::strcmp(argv[2],"returned"));
        auto f=std::fopen(argv[3],"rb");REQUIRE(f);
        REQUIRE(std::fread(disk.image.data(),1,disk.image.size(),f)==disk.image.size());
        REQUIRE(std::fgetc(f)==EOF&&!std::ferror(f)&&!std::fclose(f));
    }
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;OK(c->mount(&h,&v,&info));
    const auto control="system.ntfs_quota_control";
    u64 policy[6]={0,0,0,16777216,33554432,1},current[6]{};u32 n=0;
    if(create){
        OK(m->set_xattr(v,"/",control,policy,48,0));
        OK(c->create(v,"/from-provider.txt",IFS_FS_ENTRY_FILE));
        OK(c->write(v,"/from-provider.txt",0,"quota",5));
    }
    OK(m->get_xattr(v,"/",control,current,sizeof current,&n));REQUIRE(n==48&&(current[5]&3)==1);
    if(create)REQUIRE(!std::memcmp(policy,current,48));
    else{
        u8 list[8192]{};
        OK(m->get_xattr(v,"/","system.ntfs_quota",list,sizeof list,&n));
        bool found=false;
        for(u32 j=0;j<n;){
            REQUIRE(n-j>=48);u64 soft,hard;u32 next;
            std::memcpy(&next,list+j,4);std::memcpy(&soft,list+j+24,8);std::memcpy(&hard,list+j+32,8);
            if(soft==5242880&&hard==10485760)found=true;
            if(!next)break;
            REQUIRE(next<=n-j&&next%8==0);j+=next;
        }
        REQUIRE(found);char input[6];OK(c->read(v,"/from-windows.txt",0,input,sizeof input));
        REQUIRE(!std::memcmp(input,"native",6));
        OK(c->create(v,"/from-linux.txt",IFS_FS_ENTRY_FILE));
        OK(c->write(v,"/from-linux.txt",0,"reopen",6));
        u8 charge[12];OK(m->get_xattr(v,"/from-linux.txt","system.ntfs_quota_charge",charge,sizeof charge,&n));
        u64 used;std::memcpy(&used,charge+4,8);REQUIRE(n==12&&used==6);
    }
    u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    auto f=std::fopen(argv[argc-1],"wbx");REQUIRE(f);
    REQUIRE(std::fwrite(disk.image.data(),1,disk.image.size(),f)==disk.image.size()&&!std::fclose(f));
    std::printf("NTFS owner quota exchange %s PASS\n",argv[3]);
}
