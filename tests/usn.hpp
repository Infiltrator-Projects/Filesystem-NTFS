// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
static void change_journal(Driver&d,u32 sector,u32 variant){
    Disk disk(sector,32u<<20);auto rw=disk.host(),ro=disk.host(true);auto c=d.c;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    auto ads=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_STREAMS);
    const char*key="system.ntfs_usn_journal",*fn="/$Extend/$UsnJrnl";
    Info info{sizeof(Info)};void*v=nullptr;OK(d.v->format(&rw,variant,"USN",0));OK(c->mount(&rw,&v,&info));
    u64 limits[2]={8192,4096},j[7]{},usn=0;u32 used=0;
    auto configure=[&](){return m->set_xattr(v,"/",key,limits,16,0);};
    auto query=[&](){return m->get_xattr(v,"/",key,j,sizeof j,&used);};
    const auto writes=disk.io.writes;
    if(variant==12){
        REQUIRE(configure()==IFS_FS_UNSUPPORTED&&disk.io.writes==writes);
        OK(c->unmount(v));return;
    }
    REQUIRE(query()==IFS_FS_NOT_FOUND);
    REQUIRE(m->set_xattr(v,"/",key,limits,8,0)==IFS_FS_INVALID);
    limits[1]=0;REQUIRE(configure()==IFS_FS_INVALID&&writes==disk.io.writes);limits[1]=4096;
    OK(configure());OK(query());REQUIRE(used==56&&j[0]&&j[1]==0&&j[2]==0&&j[5]==8192&&j[6]==4096);
    // The fresh journal is the first user-range slot, 27. CHKDSK
    // requires the extension flag in addition to FILE_RECORD_IN_USE.
    u64 mft=0;std::memcpy(&mft,disk.image.data()+48,8);
    const auto cluster=sector*disk.image[13];
    const auto sizing=int8_t(disk.image[64]);
    const u32 record=sizing<0?1u<<(-sizing):sizing*cluster;
    const u64 flags=mft*cluster+27ull*record+22;
    REQUIRE(flags+1<disk.image.size()&&disk.image[flags]==5&&!disk.image[flags+1]);
    const auto serial=j[0];
    REQUIRE(ads->write(v,fn,"$J",0,"H",1,&used)==IFS_FS_ACCESS);
    auto check=[&](){u64 issues=7;OK(d.v->check(v,0,&issues));REQUIRE(!issues);};
    check();
    OK(c->create(v,"/old",IFS_FS_ENTRY_FILE));OK(c->write(v,"/old",0,"ABCD",4));
    OK(c->rename(v,"/old","/New file"));OK(c->truncate(v,"/New file",2));
    OK(ads->write(v,"/New file","named",0,"yes",3,&used));
    OK(m->hardlink(v,"/New file","/linked"));OK(c->remove(v,"/linked"));
    OK(c->create(v,"/remove",IFS_FS_ENTRY_FILE));OK(c->remove(v,"/remove"));
    OK(c->unmount(v));REQUIRE(!disk.allocated);OK(c->mount(&ro,&v,&info));
    REQUIRE(configure()==IFS_FS_ACCESS);OK(query());REQUIRE(j[0]==serial&&j[2]>0);check();
    u8 entries[8192];u32 reasons[]={0x100,2,0x1000,0x2000,4,0x20,0x10000,0x10000,0x100,0x200};
    auto records=[&](u64 cursor,u32 cap){
        char name[72];std::snprintf(name,sizeof name,"system.ntfs_usn_records.%llu",(unsigned long long)cursor);
        return m->get_xattr(v,"/",name,entries,cap,&used);
    };
    REQUIRE(records(1,sizeof entries)==IFS_FS_INVALID);
    REQUIRE(records(0,8)==IFS_FS_NO_SPACE&&used>8);
    u64 pos=0;unsigned index=0;
    while(pos<j[2]){
        OK(records(pos,160));REQUIRE(used>8);
        u64 next;std::memcpy(&next,entries,8);REQUIRE(next>pos&&next<=j[2]);
        for(u32 offset=8;offset<used;){
            const auto p=entries+offset;u32 bytes=0,reason=0;u64 actual=0;
            std::memcpy(&bytes,p,4);std::memcpy(&reason,p+40,4);std::memcpy(&actual,p+24,8);
            REQUIRE(bytes>=64&&bytes%8==0&&bytes<=used-offset&&p[4]==2&&p[58]==60);
            REQUIRE(index<10&&(reason&0x7fffffff)==reasons[index]&&actual==pos);
            if(index==7)usn=actual;
            if(index==2)REQUIRE(p[56]==6&&p[60]=='o');
            if(index==3)REQUIRE(p[56]==16&&p[60]=='N');
            pos+=bytes;offset+=bytes;++index;
        }
        REQUIRE(pos==next);
    }
    REQUIRE(index==10);u64 stored=0;
    OK(m->get_xattr(v,"/New file","system.ntfs_usn",&stored,8,&used));REQUIRE(stored==usn);
    OK(records(pos,8));REQUIRE(used==8);
    OK(c->unmount(v));OK(c->mount(&rw,&v,&info));
    limits[0]=24576;OK(configure());OK(query());REQUIRE(j[0]==serial&&j[5]==24576);
    std::vector<u8> content(10000,42);OK(c->write(v,"/New file",0,content.data(),content.size()));
    for(u32 i=0;i<220;i++)OK(c->write(v,"/New file",i,&i,1));
    OK(query());REQUIRE(!j[1]&&j[2]>16384);limits[0]=8192;OK(configure());
    for(u32 i=0;i<65;i++)OK(c->write(v,"/New file",i,&i,1));
    check();OK(c->unmount(v));OK(c->mount(&rw,&v,&info));OK(query());
    REQUIRE(j[0]==serial&&j[1]>0&&j[1]%4096==0&&j[2]-j[1]<12288);
    REQUIRE(records(0,sizeof entries)==IFS_FS_NOT_FOUND);
    pos=j[1];while(pos<j[2]){
        OK(records(pos,sizeof entries));u64 next;std::memcpy(&next,entries,8);
        REQUIRE(next>pos&&next<=j[2]);pos=next;
    }
    disk.cancelled=true;REQUIRE(configure()==IFS_FS_BUSY);disk.cancelled=false;
    disk.fail_write=disk.io.writes+1;
    REQUIRE(c->create(v,"/rejected",IFS_FS_ENTRY_FILE)==IFS_FS_IO_ERROR);
    disk.fail_write=0;OK(c->unmount(v));OK(c->mount(&rw,&v,&info));OK(query());
    Entry e{sizeof(Entry)};REQUIRE(c->stat(v,"/rejected",&e)==IFS_FS_NOT_FOUND&&pos==j[2]);check();
    OK(m->set_xattr(v,"/",key,nullptr,0,0));OK(c->unmount(v));OK(c->mount(&rw,&v,&info));
    REQUIRE(query()==IFS_FS_NOT_FOUND&&c->stat(v,fn,&e)==IFS_FS_NOT_FOUND);
    OK(m->get_xattr(v,"/New file","system.ntfs_usn",&stored,8,&used));REQUIRE(!stored);
    OK(configure());OK(query());REQUIRE(j[0]!=serial&&j[2]==0);check();
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    std::printf("NTFS %u sector %u USN journal v2 lifecycle, rollover and cold reads PASS\n",variant,sector);
}
