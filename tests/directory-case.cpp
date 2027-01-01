// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"
#include <string>
static void exercise(Driver&d,u32 sector,u32 version,const char*source=nullptr,const char*dest=nullptr){
    Disk disk(sector,(source?128u:16u)<<20);
    auto h=disk.host(),ro=disk.host(true);auto c=d.c;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
    if(source){
        auto f=std::fopen(source,"rb");REQUIRE(f);
        REQUIRE(std::fread(disk.image.data(),1,disk.image.size(),f)==disk.image.size());
        REQUIRE(std::fgetc(f)==EOF&&!std::ferror(f)&&!std::fclose(f));
    }else OK(d.v->format(&h,version,"DIRCASE",0));
    OK(c->mount(&h,&v,&info));
    const auto key="system.ntfs_case_sensitive";u32 n=0;
    auto set=[&](const char*path,u32 value){return m->set_xattr(v,path,key,&value,4,0);};
    auto policy=[&](const char*path,u32 expected){
        u32 value=77;
        REQUIRE(m->get_xattr(v,path,key,nullptr,0,&n)==IFS_FS_NO_SPACE&&n==4);
        OK(m->get_xattr(v,path,key,&value,4,&n));REQUIRE(n==4&&value==expected);
    };
    auto consistent=[&](){
        u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        if(source){u64 fixed=1;OK(d.v->repair(v,256,&fixed));REQUIRE(!fixed);}
    };
    if(!source){
        OK(c->create(v,"/sensitive",IFS_FS_ENTRY_DIRECTORY));
        OK(c->create(v,"/ordinary",IFS_FS_ENTRY_DIRECTORY));
        if(version!=1){
            auto before=disk.io.writes;
            REQUIRE(set("/sensitive",1)==IFS_FS_UNSUPPORTED);
            REQUIRE(m->get_xattr(v,"/ordinary",key,nullptr,0,&n)==IFS_FS_UNSUPPORTED);
            REQUIRE(disk.io.writes==before);OK(c->unmount(v));return;
        }
        OK(set("/sensitive",1));
    }else{
        auto charge=[&](const char*name,u64 expected){
            u8 raw[12]{};u64 used=0;
            OK(m->get_xattr(v,name,"system.ntfs_quota_charge",raw,sizeof raw,&n));
            std::memcpy(&used,raw+4,8);REQUIRE(n==12&&used==expected);
        };
        for(auto k:{0u,6u,511u,1023u,1025u,4095u,4096u,4097u,8193u,65537u}){
            char name[64];std::snprintf(name,sizeof name,"/size-%u",k);
            charge(name,1024+(k<=511?0:4096*((k+4095)/4096)));
        }
        charge("/hole",590848);charge("/repeat",197632);charge("/streams",15360);
        consistent();
        // Generate the corresponding data using the offline driver.
        const auto extra=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_STREAMS);
        std::vector<u8> data(8193,0x43);
        OK(c->create(v,"/charged",IFS_FS_ENTRY_FILE));charge("/charged",1024);
        OK(c->write(v,"/charged",0,data.data(),17));charge("/charged",1024);
        OK(extra->write(v,"/charged","small",0,data.data(),19,&n));REQUIRE(n==19);
        OK(extra->write(v,"/charged","large",0,data.data(),data.size(),&n));REQUIRE(n==8193);
        charge("/charged",15360);
        OK(m->hardlink(v,"/charged","/second"));charge("/second",15360);
        OK(c->create(v,"/external",IFS_FS_ENTRY_FILE));
        OK(c->write(v,"/external",0,data.data(),data.size()));charge("/external",13312);
        consistent();
        u64 policy[6]{};
        OK(m->get_xattr(v,"/","system.ntfs_quota_control",policy,sizeof policy,&n));
        OK(m->set_xattr(v,"/","system.ntfs_quota_control",policy,sizeof policy,0));
        consistent();charge("/external",13312);charge("/charged",15360);
        std::printf("Windows quota records for 13 file layouts agree with complete owner totals PASS\n");
    }
    policy("/sensitive",1);policy("/ordinary",0);
    OK(c->create(v,"/switch",IFS_FS_ENTRY_DIRECTORY));
    auto before=disk.io.writes;
    REQUIRE(set("/switch",2)==IFS_FS_INVALID&&set("/",1)==IFS_FS_ACCESS);
    OK(set("/switch",0));REQUIRE(disk.io.writes==before);
    u64 trials=0;
    if(!source){
        OK(c->unmount(v));const auto original=disk.image;
        OK(c->mount(&h,&v,&info));disk.io={};OK(set("/switch",1));
        const auto cost=disk.io;REQUIRE(cost.writes&&cost.flushes);OK(c->unmount(v));
        for(bool flush:{false,true})for(u64 j=1;j<=(flush?cost.flushes:cost.writes);j++){
            disk.image=original;OK(c->mount(&h,&v,&info));disk.io={};
            (flush?disk.fail_flush:disk.fail_write)=j;
            REQUIRE(set("/switch",1)==IFS_FS_IO_ERROR);
            disk.fail_flush=disk.fail_write=0;
            REQUIRE(c->unmount(v)==(flush&&j==1?0:IFS_FS_IO_ERROR));
            REQUIRE(disk.image==original&&!disk.allocated);
            OK(c->mount(&ro,&v,&info));policy("/switch",0);OK(c->unmount(v));++trials;
        }
        disk.image=original;OK(c->mount(&h,&v,&info));
    }
    OK(set("/switch",1));policy("/switch",1);OK(set("/switch",0));policy("/switch",0);
    OK(c->create(v,"/active",IFS_FS_ENTRY_DIRECTORY));OK(set("/active",1));
    OK(c->create(v,"/sensitive/child",IFS_FS_ENTRY_DIRECTORY));policy("/sensitive/child",1);
    auto put=[&](const char*path,char value){
        OK(c->create(v,path,IFS_FS_ENTRY_FILE));OK(c->write(v,path,0,&value,1));
    };
    auto get=[&](const char*path,char expected){
        char value=0;OK(c->read(v,path,0,&value,1));REQUIRE(value==expected);
    };
    put("/sensitive/Case",'A');put("/sensitive/case",'B');
    put("/active/Name",'C');put("/active/NAME",'D');
    put("/ordinary/Single",'E');get("/ordinary/sINGLE",'E');
    put("/sensitive/child/é",'F');put("/sensitive/child/É",'G');
    OK(m->hardlink(v,"/sensitive/Case","/sensitive/CASE"));
    Entry e{};e.structure_bytes=sizeof e;before=disk.io.writes;
    REQUIRE(c->stat(v,"/sensitive/CaSe",&e)==IFS_FS_NOT_FOUND);
    REQUIRE(c->create(v,"/ordinary/SINGLE",IFS_FS_ENTRY_FILE)==IFS_FS_EXISTS);
    REQUIRE(set("/sensitive",0)==IFS_FS_BUSY&&set("/ordinary",1)==IFS_FS_BUSY);
    REQUIRE(set("/sensitive/Case",1)==IFS_FS_INVALID);
    REQUIRE(c->remove(v,"/sensitive/cASe")==IFS_FS_NOT_FOUND&&before==disk.io.writes);
    OK(c->rename(v,"/sensitive/CASE","/ordinary/alias"));get("/ordinary/ALIAS",'A');
    for(u32 j=0;j<32;j++){
        char path[64];std::snprintf(path,sizeof path,"/active/long-indexed-file-%03u",j);
        put(path,'X');
    }
    consistent();OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
    policy("/switch",0);policy("/active",1);policy("/sensitive/child",1);
    REQUIRE(set("/switch",1)==IFS_FS_ACCESS);
    REQUIRE(c->stat(v,"/SENSITIVE/CaSe",&e)==IFS_FS_NOT_FOUND);
    get("/sensitive/Case",'A');get("/sensitive/case",'B');
    get("/active/Name",'C');get("/active/NAME",'D');
    get("/sensitive/child/é",'F');get("/sensitive/child/É",'G');
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    if(dest){
        auto f=std::fopen(dest,"wbx");REQUIRE(f);
        REQUIRE(std::fwrite(disk.image.data(),1,disk.image.size(),f)==disk.image.size()&&!std::fclose(f));
    }
    std::printf("NTFS %s sector %u directory policy, split index, hard links, inheritance, %llu interruptions PASS\n",
                source?"Windows":"formatted",sector,(unsigned long long)trials);
}
int main(int argc,char**argv){
    REQUIRE(argc==2||argc==4);Driver d(argv[1],"ntfs");
    if(argc==4)exercise(d,512,1,argv[2],argv[3]);
    else for(u32 sector:{512u,4096u})for(u32 version:{1u,12u,30u})exercise(d,sector,version);
}
