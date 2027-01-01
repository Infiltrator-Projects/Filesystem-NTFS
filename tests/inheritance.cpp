// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"
static u32 word(const u8*p){u32 n;std::memcpy(&n,p,4);return n;}
static void exercise(Driver&driver,u32 sector,u32 variant){
    Disk disk(sector,16u<<20);
    auto c=driver.c;auto h=disk.host(),cold=disk.host(true);
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_METADATA);
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    OK(driver.v->format(&h,variant,"INHERIT",0));
    // One compound allow with a literal server SID and a CREATOR_OWNER
    // client. The callback ACE has two different GUIDs and opaque data.
    u8 parent[]={
        1,0,4,128,20,0,0,0,20,0,0,0,0,0,0,0,32,0,0,0,
        1,1,0,0,0,0,0,5,18,0,0,0,
        4,0,104,0,2,0,0,0,
        4,3,36,0,0,0,0,128,1,0,0,0,
        1,1,0,0,0,0,0,5,18,0,0,0,
        1,1,0,0,0,0,0,3,0,0,0,0,
        11,3,60,0,0,0,0,64,3,0,0,0,
        1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,
        16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1,
        1,1,0,0,0,0,0,3,1,0,0,0,0x23,0x42,0x58,0x11
    };
    const u8 token[]={
        1,0,4,128,20,0,0,0,20,0,0,0,0,0,0,0,36,0,0,0,
        1,2,0,0,0,0,0,5,21,0,0,0,107,0,0,0,
        2,0,8,0,0,0,0,0
    };
    std::vector<u8> opt(8+sizeof token);
    std::memcpy(opt.data(),"creator=",8);std::memcpy(opt.data()+8,token,sizeof token);
    h.options_format_id="ntfs";h.options_bytes=opt.size();h.options_data=opt.data();
    OK(c->mount(&h,&v,&info));OK(c->create(v,"/p",IFS_FS_ENTRY_DIRECTORY));
    const auto writes=disk.io.writes;
    for(auto offset:{32,48,50,52,64,84}){
        parent[offset]^=0x80;
        REQUIRE(m->set_acl(v,"/p",parent,sizeof parent)==IFS_FS_INVALID&&disk.io.writes==writes);
        parent[offset]^=0x80;
    }
    OK(m->set_acl(v,"/p",parent,sizeof parent));
    OK(c->create(v,"/p/sub",IFS_FS_ENTRY_DIRECTORY));
    OK(c->create(v,"/p/sub/grand",IFS_FS_ENTRY_DIRECTORY));
    OK(c->create(v,"/p/sub/grand/file",IFS_FS_ENTRY_FILE));
    parent[77]|=4;OK(m->set_acl(v,"/p",parent,sizeof parent));
    OK(c->create(v,"/p/limited",IFS_FS_ENTRY_DIRECTORY));
    OK(c->unmount(v));OK(c->mount(&cold,&v,&info));
    for(auto path:{"/p/sub","/p/sub/grand","/p/sub/grand/file","/p/limited"}){
        const bool file=std::strstr(path,"file")!=nullptr,limited=std::strstr(path,"limited")!=nullptr;
        u8 out[512]{};u32 n=0;OK(m->get_acl(v,path,out,sizeof out,&n));
        const auto at=word(out+16);
        REQUIRE(at+48<=n&&out[at]==4&&out[at+4]==(file?1:limited?2:3));
        auto a=out+at+8;
        REQUIRE(a[0]==4&&a[1]==16&&a[2]==40&&word(a+4)==0x120089);
        REQUIRE(!std::memcmp(a+8,parent+48,16)&&!std::memcmp(a+24,token+20,16));
        if(file)continue;
        REQUIRE(at+84<=n);a+=40;
        REQUIRE(a[0]==4&&a[1]==27&&!std::memcmp(a+2,parent+42,34));
        if(limited)continue;
        REQUIRE(at+144<=n);a+=36;
        REQUIRE(a[0]==11&&a[1]==27&&!std::memcmp(a+2,parent+78,58));
    }
    u64 errors=1;OK(driver.v->check(v,0,&errors));REQUIRE(!errors);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    std::printf("NTFS %u sectors %u compound client, inherited GUID, callback and no-propagate PASS\n",variant,sector);
}
int main(int argc,char**argv){
    REQUIRE(argc==2);Driver driver(argv[1],"ntfs");
    for(u32 s:{512u,4096u})for(u32 v:{1u,30u,12u})exercise(driver,s,v);
}
