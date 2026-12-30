// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "boot-recovery.hpp"
static void early_windows(Driver&d){
    // FNV-1a over the complete numeric tables of independent disk images.
    struct Case{u32 version;bool middle;u64 up;};
    const Case entries[]={{11,true,0x223306f2e08dce70ULL},{12,true,0xcd9c6c149f069d2dULL},
                         {12,false,0x5c0c09dbc89939cbULL},{30,false,0xfeff151516f84deaULL}};
    for(auto x:entries){
        Disk disk(512,(16u<<20)+512);auto rw=disk.host(),ro=disk.host(true),format=rw;
        if(x.middle&&x.version==12){
            format.options_format_id="ntfs";format.options_bytes=5;format.options_data="nt351";
        }
        OK(d.v->format(&format,x.version,"Original",0));
        const auto boot=disk.image.data();
        if(x.middle){
            REQUIRE(boot[13]==1&&boot[64]==2&&boot[68]==4);
            REQUIRE(!std::memcmp(boot,boot+disk.image.size()/512/2*512,512));
            REQUIRE(std::memcmp(boot,boot+disk.image.size()-512,512));
            boot_repair(d,disk,x.version,true);
        }
        auto c=d.c;Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
        u32 profile=0;OK(c->probe(&ro,&profile));REQUIRE(profile==x.version);
        OK(c->mount(&rw,&v,&info));REQUIRE(info.variant==x.version);
        auto fingerprint=[&](const char*path,u64 expected){
            Entry e{};e.structure_bytes=sizeof e;OK(c->stat(v,path,&e));REQUIRE(e.size_bytes==expected);
            std::vector<u8> data(expected);OK(c->read(v,path,0,data.data(),expected));
            u64 digest=14695981039346656037ULL;
            for(auto b:data)digest=(digest^b)*1099511628211ULL;
            return digest;
        };
        REQUIRE(fingerprint("/$UpCase",131072)==x.up);
        const bool old=x.version<30;
        REQUIRE(fingerprint("/$AttrDef",old?36000:2560)==(old?0x7784a6c6f528f0cdULL:0x5f3b79e701ee11eaULL));
        auto meta=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
        REQUIRE(meta);u8 acl[4200];u32 size=0;
        for(auto name:{"/$Volume","/$AttrDef","/$Boot"}){
            OK(meta->get_acl(v,name,acl,sizeof acl,&size));
            REQUIRE(size==104&&acl[4]==72&&acl[8]==88&&acl[24]==2);
            REQUIRE(acl[32]==(name[2]=='V'?0x9f:0x89)&&acl[52]==acl[32]);
            REQUIRE(!std::memcmp(acl+72,acl+88,16));
        }
        if(old){
            OK(meta->get_acl(v,"/",acl,sizeof acl,&size));
            REQUIRE(size==(x.middle?308:2100)&&acl[24]==4&&acl[29]==3);
            REQUIRE(!std::memcmp(acl+size-32,acl+size-16,16));
            for(u32 i=112;i<size-32;i++)REQUIRE(!acl[i]);
        }
        OK(c->create(v,"/Directory",IFS_FS_ENTRY_DIRECTORY));
        for(u32 i=0;i<80;i++){
            char path[48];std::snprintf(path,sizeof path,"/Directory/File%03u",i);
            OK(c->create(v,path,IFS_FS_ENTRY_FILE));
            OK(c->write(v,path,4096+i,&i,4));
        }
        OK(c->rename(v,"/Directory/File042","/Member"));
        OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
        u32 n=0;OK(c->read(v,"/member",4096+42,&n,4));REQUIRE(n==42);
        OK(c->read(v,"/directory/file079",4096+79,&n,4));REQUIRE(n==79);
        u64 issues=0;OK(d.v->check(v,0,&issues));REQUIRE(!issues);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
        std::printf("NTFS %u middle %u matching UpCase and AttrDef, 80 files, MFT and index growth PASS\n",x.version,x.middle);
    }
}
