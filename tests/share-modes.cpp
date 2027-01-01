// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"

static void run(Driver&d,u32 sector,u32 version){
    Disk disk(sector,16u<<20);auto h=disk.host(),ro=disk.host(true);
    auto c=d.c;
    auto f=(const IfsFsHandlesV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_HANDLES);
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    void *v=nullptr,*a=nullptr,*b=nullptr;Info info{sizeof info};
    OK(d.v->format(&h,version,"Modes",0));
    h.options_format_id="ntfs";h.options_data="sharemodes,rename_replace";h.options_bytes=25;
    OK(c->mount(&h,&v,&info));
    OK(c->create(v,"/a",IFS_FS_ENTRY_FILE));OK(c->write(v,"/a",0,"xyz",3));
    OK(m->hardlink(v,"/a","/alias"));
    u64 ref=0;u32 n=0;
    OK(m->get_xattr(v,"/a","system.ntfs_file_reference",&ref,8,&n));
    char locator[32];std::snprintf(locator,sizeof locator,"fileid:%016llx",(unsigned long long)ref);
    auto open=[&](const char*name,u32 access,u32 share,void**token){
        char path[64];std::snprintf(path,sizeof path,"share:%u%s:%s",share,access&4?"d":"",name);
        return f->open(v,path,access&3,token);
    };
    const auto writes=disk.io.writes;
    for(auto bad:{"share:8:/a","share::/a","share:5:","share:77:/a","share:1d","share:1dd:/a"})
        REQUIRE(f->open(v,bad,1,&b)==IFS_FS_INVALID&&!b);
    u32 pairs=0,accepted=0;
    for(u32 access:{1u,2u,3u,5u,6u,7u})for(u32 share=0;share<8;share++){
        OK(open("/a",access,share,&a));
        for(u32 next:{1u,2u,3u,5u,6u,7u})for(u32 mode=0;mode<8;mode++){
            const int rc=open(mode&1?locator:"/alias",next,mode,&b);
            const bool compatible=(share&next)==next&&(access&mode)==access;
            if(compatible){REQUIRE(!rc&&b);OK(f->close(v,b));++accepted;}
            else REQUIRE(rc==IFS_FS_BUSY&&!b);
            ++pairs;
        }
        OK(f->close(v,a));
    }
    REQUIRE(pairs==2304&&disk.io.writes==writes);
    OK(open("/a",3,0,&a));char out[3]{};
    REQUIRE(c->read(v,"/alias",0,out,3)==IFS_FS_BUSY);
    REQUIRE(c->write(v,"/alias",0,"z",1)==IFS_FS_BUSY);
    REQUIRE(c->rename(v,"/alias","/bad")==IFS_FS_BUSY);
    REQUIRE(c->remove(v,"/alias")==IFS_FS_BUSY);
    REQUIRE(f->open(v,locator,IFS_FS_OPEN_WRITE|IFS_FS_OPEN_TRUNCATE,&b)==IFS_FS_BUSY&&!b);
    REQUIRE(disk.io.writes==writes);
    OK(f->pread(v,a,0,out,3,&n));REQUIRE(n==3&&!std::memcmp(out,"xyz",3));
    OK(f->pwrite(v,a,0,"ABC",3,&n));OK(f->close(v,a));
    OK(open("/a",1,7,&a));OK(c->remove(v,"/alias"));OK(c->rename(v,"/a","/new"));
    OK(c->remove(v,"/new"));REQUIRE(f->open(v,locator,1,&b)==IFS_FS_BUSY&&!b);
    OK(f->close(v,a));OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
    REQUIRE(f->open(v,locator,1,&b)==IFS_FS_NOT_FOUND&&!b);
    u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);OK(c->unmount(v));
    REQUIRE(!disk.allocated);
    std::printf("NTFS %u sector %u checked %u mask pairs (%u compatible), paths, IDs, aliases and final close PASS\n",
        version,sector,pairs,accepted);
}
int main(int argc,char**argv){
    REQUIRE(argc==2);Driver d(argv[1],"ntfs");
    for(u32 s:{512u,4096u})for(u32 v:{1u,30u,12u})run(d,s,v);
}
