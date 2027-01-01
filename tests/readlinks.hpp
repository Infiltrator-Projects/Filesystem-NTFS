// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
static void relative_links(Driver&d,u32 sector,u32 variant){
    Disk disk(sector,16ull<<20);auto h=disk.host(),ro=disk.host(true);auto c=d.c;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    auto f=(const IfsFsHandlesV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_HANDLES);
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr,*token=nullptr;
    OK(d.v->format(&h,variant,"Links",0));OK(c->mount(&h,&v,&info));
    OK(c->create(v,"/docs",IFS_FS_ENTRY_DIRECTORY));
    OK(c->create(v,"/docs/naïve",IFS_FS_ENTRY_FILE));OK(c->write(v,"/docs/naïve",0,"text",4));
    OK(c->create(v,"/relative",IFS_FS_ENTRY_DIRECTORY));
    auto lx=[&](const char*name,const char*target){
        OK(c->create(v,name,IFS_FS_ENTRY_FILE));
        OK(m->set_xattr(v,name,"system.ntfs_lx_symlink",target,std::strlen(target),0));
    };
    lx("/relative/up","../docs");lx("/bridge","relative/up/./naïve");lx("/circle","other");
    lx("/escape","../docs/naïve");lx("/absolute","/docs/naïve");lx("/bad","lost/../docs/naïve");
    lx("/colon","docs/naïve:private");lx("/bad-dir","docs/naïve/../naïve");
    OK(m->symlink(v,"/other","circle"));OK(m->symlink(v,"/windows","relative/up/naïve"));
    OK(m->symlink(v,"/drive","C:/docs/naïve"));OK(m->symlink(v,"/chain","bridge"));
    lx("/relative/lx","/docs");lx("/lxroot","/");lx("/lx-unc","//docs/naïve");
    lx("/lx-escape","/../docs/naïve");lx("/switch","/relative/drive");
    OK(m->symlink(v,"/relative/drive","c:/docs"));OK(m->symlink(v,"/droot","c:/"));
    OK(m->symlink(v,"/other-drive","D:/docs/naïve"));OK(m->symlink(v,"/stream","c:/docs/naïve:stream"));
    OK(m->symlink(v,"/escape-drive","c:/../docs/naïve"));OK(m->symlink(v,"/metadata","c:/$MFT"));
    OK(m->symlink(v,"/unc",R"(\??\UNC\host\remote\file)"));
    OK(m->symlink(v,"/loop","c:/loop"));
    const u32 read=IFS_FS_OPEN_READ;
    REQUIRE(f->open(v,"/chain",read,&token)==IFS_FS_UNSUPPORTED&&!token);
    OK(c->unmount(v));
    const char opts[]="sharedelete,followlinks,win32names=100";
    for(auto host:{&h,&ro}){
        host->options_format_id="ntfs";host->options_data=opts;host->options_bytes=sizeof opts-1;
        OK(c->mount(host,&v,&info));const auto before=disk.io.writes;
        for(const char*path:{"/bridge","/relative/up/naïve","/chain","/windows","/docs/naïve"}){
            OK(f->open(v,path,read,&token));char data[4];u32 bytes=0;
            OK(f->pread(v,token,0,data,4,&bytes));REQUIRE(bytes==4&&!std::memcmp(data,"text",4));
            OK(f->close(v,token));
        }
        OK(f->open_dir(v,"/relative/up",&token));
        Entry entry{};entry.structure_bytes=sizeof entry;char name[32];entry.name=name;entry.name_capacity=sizeof name;
        OK(f->next_dir(v,token,&entry));REQUIRE(!std::strcmp(name,"naïve"));OK(f->close_dir(v,token));
        for(const char*path:{"/circle","/escape","/drive","/absolute","/bad","/colon","/bad-dir","/docs/../bridge"})
            REQUIRE(f->open(v,path,read,&token)!=0&&!token);
        for(const char*path:{"/chain","/relative/up/naïve"}){
            REQUIRE(f->open(v,path,read|IFS_FS_OPEN_NOFOLLOW,&token)!=0&&!token);
            REQUIRE(f->open(v,path,IFS_FS_OPEN_WRITE|IFS_FS_OPEN_TRUNCATE,&token)!=0&&!token);
        }
        REQUIRE(disk.io.writes==before);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    for(const char*policy:{"followlinks=c","followlinks,lxroot","followlinks=C,lxroot,win32names=100"}){
        const bool dos=policy[11]=='=',linux_root=std::strstr(policy,"lxroot");
        for(auto host:{&h,&ro}){
            host->options_data=policy;host->options_bytes=std::strlen(policy);
            OK(c->mount(host,&v,&info));const auto before=disk.io.writes;
            auto expect=[&](const char*path,bool allowed){
                const int status=f->open(v,path,read,&token);
                if(!allowed){REQUIRE(status&&!token);return;}
                REQUIRE(!status&&token);char data[4];u32 bytes=0;
                OK(f->pread(v,token,0,data,4,&bytes));REQUIRE(bytes==4&&!std::memcmp(data,"text",4));
                OK(f->close(v,token));
                REQUIRE(f->open(v,path,read|IFS_FS_OPEN_NOFOLLOW,&token)!=0&&!token);
                REQUIRE(f->open(v,path,IFS_FS_OPEN_WRITE|IFS_FS_OPEN_TRUNCATE,&token)!=0&&!token);
            };
            for(const char*path:{"/drive","/relative/drive/naïve","/droot/docs/naïve"})expect(path,dos);
            for(const char*path:{"/absolute","/relative/lx/naïve","/lxroot/docs/naïve"})expect(path,linux_root);
            expect("/switch/naïve",dos&&linux_root);
            for(const char*path:{"/other-drive","/stream","/unc","/escape-drive","/metadata","/loop","/lx-unc","/lx-escape"})
                expect(path,false);
            OK(f->open_dir(v,dos?"/droot":"/lxroot",&token));OK(f->close_dir(v,token));
            REQUIRE(disk.io.writes==before);
            OK(c->unmount(v));REQUIRE(!disk.allocated);
        }
    }
    for(const char*bad:{"followlinks=","followlinks=1","followlinks=C:","followlinks=cc","lxroot","followlinks,lxroot,lxroot"}){
        ro.options_data=bad;ro.options_bytes=std::strlen(bad);
        REQUIRE(c->mount(&ro,&v,&info)!=0&&!v&&!disk.allocated);
    }
    const char short_path[]="followlinks,win32names=7";
    ro.options_data=short_path;ro.options_bytes=sizeof short_path-1;
    OK(c->mount(&ro,&v,&info));REQUIRE(f->open(v,"/chain",read,&token)==IFS_FS_INVALID&&!token);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    std::printf("NTFS %u sector %u relative and root-bound Windows and LX links, nested paths, directory, boundaries and cycles PASS\n",variant,sector);
}
