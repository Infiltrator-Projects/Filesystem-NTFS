// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"
static void replace(Driver&d,u32 sector,u32 version,bool move,bool linked){
    Disk disk(sector,16u<<20);auto host=disk.host(),ro=disk.host(true);
    auto c=d.c;auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    auto f=(const IfsFsHandlesV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_HANDLES);
    void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
    const char*dst=move?"/folder/dst":"/dst";
    OK(d.v->format(&host,version,"Replace",0));OK(c->mount(&host,&v,&info));
    OK(c->create(v,"/folder",IFS_FS_ENTRY_DIRECTORY));OK(c->create(v,"/src",IFS_FS_ENTRY_FILE));
    OK(c->create(v,dst,IFS_FS_ENTRY_FILE));
    std::vector<u8>older(16385,0x43),newer(9001,0x86);
    OK(c->write(v,dst,0,older.data(),older.size()));OK(c->write(v,"/src",0,newer.data(),newer.size()));
    OK(m->hardlink(v,"/src","/keep"));
    auto ref=[&](const char*path){
        u64 value=0;u32 n=0;OK(m->get_xattr(v,path,"system.ntfs_file_reference",&value,8,&n));
        REQUIRE(n==8);return value;
    };
    const auto source=ref("/src"),target=ref(dst);
    REQUIRE(c->rename(v,"/src",dst)==IFS_FS_EXISTS);OK(c->unmount(v));
    host.options_format_id="ntfs";host.options_data="sharedelete,rename_replace";host.options_bytes=26;
    OK(c->mount(&host,&v,&info));
    void*opened=nullptr;OK(f->open(v,dst,IFS_FS_OPEN_READ,&opened));
    auto before=disk.io.writes;
    REQUIRE(c->rename(v,"/src",dst)==IFS_FS_BUSY&&disk.io.writes==before);OK(f->close(v,opened));
    OK(m->hardlink(v,dst,"/linked"));before=disk.io.writes;
    REQUIRE(m->hardlink(v,"/src",dst)==IFS_FS_EXISTS);
    REQUIRE(c->rename(v,"/src","/folder")!=0&&disk.io.writes==before);
    if(linked){
        OK(m->hardlink(v,dst,move?"/folder/same":"/folder/other"));
    }else OK(c->remove(v,"/linked"));
    OK(c->unmount(v));const auto saved=disk.image;
    auto verify=[&](bool done){
        OK(c->mount(&ro,&v,&info));
        Entry e{};e.structure_bytes=sizeof e;
        if(done)REQUIRE(c->stat(v,"/src",&e)==IFS_FS_NOT_FOUND);
        else REQUIRE(ref("/src")==source);
        REQUIRE(ref(dst)==(done?source:target)&&ref("/keep")==source);
        auto check=[&](const char*path,const std::vector<u8>&data){
            std::vector<u8>got(data.size());OK(c->read(v,path,0,got.data(),got.size()));REQUIRE(got==data);
        };
        check(dst,done?newer:older);check("/keep",newer);
        if(linked)for(auto path:{"/linked",move?"/folder/same":"/folder/other"}){
            REQUIRE(ref(path)==target);check(path,older);
        }
        u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);OK(c->unmount(v));REQUIRE(!disk.allocated);
    };
    OK(c->mount(&host,&v,&info));OK(f->open(v,"/src",IFS_FS_OPEN_READ,&opened));disk.io={};
    void*displaced=nullptr;
    if(linked)OK(f->open(v,dst,IFS_FS_OPEN_READ,&displaced));
    disk.io={};OK(c->rename(v,"/src",dst));const auto cost=disk.io;
    if(linked){
        u32 used=0;u8 byte=0;
        OK(f->pread(v,displaced,16384,&byte,1,&used));REQUIRE(used==1&&byte==0x43);
        OK(f->close(v,displaced));
    }
    u32 n=0;u8 value=0;OK(f->pread(v,opened,9000,&value,1,&n));REQUIRE(n==1&&value==0x86);
    OK(f->close(v,opened));OK(c->unmount(v));verify(true);
    for(bool write:{false,true})for(u64 j=1;j<=(write?cost.writes:cost.flushes);j++){
        disk.image=saved;OK(c->mount(&host,&v,&info));disk.io={};
        (write?disk.fail_write:disk.fail_flush)=j;
        REQUIRE(c->rename(v,"/src",dst)==IFS_FS_IO_ERROR);
        disk.fail_write=disk.fail_flush=0;
        const int status=c->unmount(v);
        REQUIRE((status==IFS_FS_IO_ERROR||(!status&&disk.io.flushes<=1))&&!disk.allocated);verify(false);
    }
    std::printf("NTFS %u sector %u %s %s replacement, source handle and hard link, %llu failures PASS\n",
        version,sector,linked?"linked":"last",move?"cross-directory":"same-directory",(unsigned long long)(cost.writes+cost.flushes));
}
int main(int argc,char**argv){
    REQUIRE(argc==2);Driver d(argv[1],"ntfs");
    for(u32 s:{512u,4096u})for(u32 version:{1u,30u,12u})for(bool move:{false,true})for(bool links:{false,true})replace(d,s,version,move,links);
}
