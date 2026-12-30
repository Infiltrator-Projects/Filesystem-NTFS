// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
static void native_metadata(Driver&driver,Disk&disk,bool exchange=false,bool windows_ea=false){
    auto c=driver.c;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_METADATA);
    auto streams=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_STREAMS);
    auto h=disk.host(),ro=disk.host(true);
    void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
    if(!exchange)OK(driver.v->format(&h,1,"ALIASES",0));
    OK(c->mount(&h,&v,&info));
    constexpr char path[]="/Quarterly report.txt",key[]="system.ntfs_dos_name";
    auto set=[&](const char*p,const char*s){return m->set_xattr(v,p,key,s,s?std::strlen(s):0,0);};
    auto expect=[&](const char*p,const char*want){
        char tmp[64];u32 got=0;
        int rc=m->get_xattr(v,p,key,nullptr,0,&got);
        if(!want){REQUIRE(rc==IFS_FS_NOT_FOUND&&!got);return;}
        REQUIRE(rc==IFS_FS_NO_SPACE&&got==std::strlen(want));
        OK(m->get_xattr(v,p,key,tmp,sizeof tmp,&got));
        REQUIRE(got==std::strlen(want)&&!std::memcmp(tmp,want,got));
    };
    OK(c->create(v,path,IFS_FS_ENTRY_FILE));OK(c->write(v,path,0,"April",5));
    OK(c->create(v,"/Draft documents",IFS_FS_ENTRY_DIRECTORY));
    OK(c->create(v,"/Draft documents/test",IFS_FS_ENTRY_FILE));
    OK(c->write(v,"/Draft documents/test",0,"ok",2));
    expect(path,nullptr);
    const auto writes=disk.io.writes;
    for(auto bad:{"one two","Longname9","..","file.","foo.a.b","NUL.txt","con","a*","a.1234","a/b"})
        REQUIRE(set(path,bad)==IFS_FS_INVALID);
    REQUIRE(disk.io.writes==writes);
    OK(set("/Draft documents","drafts~1"));
    REQUIRE(set(path,"DRAFTS~1")==IFS_FS_EXISTS);
    OK(set(path,"first~1.txt"));expect(path,"FIRST~1.TXT");
    if(!exchange){
        OK(m->hardlink(v,path,"/archive"));expect("/archive",nullptr);
        for(int j=0;j<26;j++){
            char name[16];std::snprintf(name,sizeof name,"data-%02d",j);
            u32 put=0;OK(streams->write(v,path,name,0,"value",5,&put));REQUIRE(put==5);
        }
    }
    OK(set("/first~1.txt","review~1.txt"));expect(path,"REVIEW~1.TXT");
    char tmp[16];REQUIRE(c->read(v,"/FIRST~1.TXT",0,tmp,5)==IFS_FS_NOT_FOUND);
    OK(set("/review~1.txt",nullptr));expect(path,nullptr);
    OK(set(path,"quarte~1.txt"));expect("/QUARTE~1.TXT","QUARTE~1.TXT");
    OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
    expect(path,"QUARTE~1.TXT");expect("/DRAFTS~1","DRAFTS~1");
    REQUIRE(set(path,nullptr)==IFS_FS_ACCESS);
    OK(c->read(v,"/DRAFTS~1/test",0,tmp,2));REQUIRE(!std::memcmp(tmp,"ok",2));
    OK(c->read(v,"/QUARTE~1.TXT",0,tmp,5));REQUIRE(!std::memcmp(tmp,"April",5));
    OK(c->unmount(v));OK(c->mount(&h,&v,&info));
    constexpr auto ea="system.ntfs_ea",patch="system.ntfs_ea_update";
    const u8 example[]={20,0,0,0,0,7,4,0,'P','R','O','J','E','C','T',0,33,0,128,255};
    auto check=[&](const char*p,const u8*data,u32 n){
        u32 got=0;REQUIRE(m->get_xattr(v,p,ea,nullptr,0,&got)==IFS_FS_NO_SPACE&&got==n);
        std::vector<u8> copy(n);OK(m->get_xattr(v,p,ea,copy.data(),n,&got));
        REQUIRE(got==n&&!std::memcmp(copy.data(),data,n));
    };
    if(windows_ea){
        u8 native[20];u32 got=0;
        OK(m->get_xattr(v,"/ea-windows",ea,native,sizeof native,&got));
        REQUIRE(got==20&&(native[0]==0||native[0]==20)&&!std::memcmp(native+4,example+4,12));
        REQUIRE(!std::memcmp(native+16,"WINS",4));
        OK(m->set_xattr(v,"/ea-windows",patch,example,sizeof example,0));
    }
    if(!exchange){
        u8 bad[40];std::memcpy(bad,example,20);std::memcpy(bad+20,example,20);
        bad[28]='p';const auto before=disk.io.writes;
        REQUIRE(m->set_xattr(v,path,ea,bad,40,0)==IFS_FS_INVALID);
        for(int j:{0,4,5,6,15}){
            std::memcpy(bad,example,20);bad[j]=255;
            REQUIRE(m->set_xattr(v,path,ea,bad,20,0)==IFS_FS_INVALID);
        }
        REQUIRE(before==disk.io.writes);
        // Set, replace and delete selected records without replacing siblings.
        const u8 setting[]={0,0,0,0,128,1,2,0,'x',0,5,7};
        const u8 erase[]={0,0,0,0,0,1,0,0,'X',0};
        OK(m->set_xattr(v,path,ea,example,sizeof example,0));
        OK(m->set_xattr(v,"/archive",patch,setting,sizeof setting,0));
        u8 both[32];std::memcpy(both,example,20);std::memcpy(both+20,setting,12);
        both[20]=12;both[28]='X';check(path,both,32);
        std::memcpy(both,example,20);std::memcpy(both+20,erase,10);
        both[8]='p';both[16]=99;
        OK(m->set_xattr(v,path,patch,both,30,0));both[8]='P';check("/archive",both,20);
        auto unchanged=disk.io.writes;
        both[8]=129;
        REQUIRE(m->set_xattr(v,path,patch,both,30,0)==IFS_FS_UNSUPPORTED&&disk.io.writes==unchanged);
        const u8 drop[]={0,0,0,0,0,7,0,0,'P','R','O','J','E','C','T',0};
        OK(m->set_xattr(v,path,patch,drop,sizeof drop,0));
        u32 none=0;REQUIRE(m->get_xattr(v,path,ea,nullptr,0,&none)==IFS_FS_NOT_FOUND&&!none);
        std::vector<u8> block(65536,91);std::memcpy(block.data(),example,20);
        std::memcpy(block.data()+20,example,20);block[28]='A';block[24]=128;
        block[20]=236;block[21]=255;block[26]=220;block[27]=255;
        OK(m->set_xattr(v,path,ea,block.data(),block.size(),0));
        OK(c->unmount(v));OK(c->mount(&h,&v,&info));
        check("/archive",block.data(),block.size());unchanged=disk.io.writes;
        REQUIRE(m->set_xattr(v,path,patch,setting,sizeof setting,0)==IFS_FS_NO_SPACE);
        REQUIRE(disk.io.writes==unchanged);check("/archive",block.data(),block.size());
        OK(m->set_xattr(v,"/archive",ea,nullptr,0,0));
        u32 got=0;REQUIRE(m->get_xattr(v,path,ea,nullptr,0,&got)==IFS_FS_NOT_FOUND);
        OK(m->set_xattr(v,"/DRAFTS~1",ea,example,20,0));
        check("/Draft documents",example,20);
    }
    OK(m->set_xattr(v,"/QUARTE~1.TXT",ea,example,20,0));
    OK(c->unmount(v));OK(c->mount(&h,&v,&info));
    check(path,example,20);
    if(windows_ea)check("/ea-windows",example,20);
    std::puts("Native EA and EA_INFORMATION round trip PASS");
    if(!exchange){
        OK(c->rename(v,"/QUARTE~1.TXT","/REVISED.TXT"));
        OK(set("/REVISED.TXT","REVISED.TXT"));expect("/REVISED.TXT","REVISED.TXT");
        OK(set("/REVISED.TXT",nullptr));expect("/REVISED.TXT",nullptr);
        OK(c->remove(v,"/REVISED.TXT"));
        OK(c->read(v,"/archive",0,tmp,5));REQUIRE(!std::memcmp(tmp,"April",5));
        u32 got=0;OK(streams->read(v,"/archive","data-25",0,tmp,5,&got));
        REQUIRE(got==5&&!std::memcmp(tmp,"value",5));
        OK(c->remove(v,"/DRAFTS~1/test"));OK(c->remove(v,"/DRAFTS~1"));
    }
    u64 errors=1;OK(driver.v->check(v,0,&errors));REQUIRE(!errors);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    std::puts("Native DOS and Win32 file and directory name exchange PASS");
}
