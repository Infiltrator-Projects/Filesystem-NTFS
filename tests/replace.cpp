// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"
static void replace(Driver&d,u32 sector,u32 version,bool move,bool linked,u32 split=0){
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
    auto streams=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_STREAMS);
    auto parts=[&](const char*path,u8 pattern,bool build){
        for(u32 j=0;j<32;j++){
            char label[16];std::snprintf(label,sizeof label,"part%02u",j);
            std::vector<u8> payload(j==31?9000:141,pattern+j);
            u32 done=0;
            if(build)OK(streams->write(v,path,label,0,payload.data(),payload.size(),&done));
            else{
                std::vector<u8> got(payload.size());
                OK(streams->read(v,path,label,0,got.data(),got.size(),&done));REQUIRE(got==payload);
            }
            REQUIRE(done==payload.size());
        }
    };
    if(split&1)parts("/src",0x13,true);
    if(split&2)parts(dst,0x72,true);
    const bool tracked=split&4;
    u8 from[64],to[64];
    for(u32 j=0;j<64;j++){from[j]=u8(1+j);to[j]=u8(135+j);}
    const char*key="system.ntfs_object_id";
    if(tracked){
        OK(m->set_xattr(v,"/src",key,from,64,0));OK(m->set_xattr(v,dst,key,to,64,0));
        u64 policy[]={0,0,0,UINT64_MAX,UINT64_MAX,2};
        OK(m->set_xattr(v,"/","system.ntfs_quota_control",policy,sizeof policy,0));
    }
    auto ref=[&](const char*path){
        u64 value=0;u32 n=0;OK(m->get_xattr(v,path,"system.ntfs_file_reference",&value,8,&n));
        REQUIRE(n==8);return value;
    };
    const auto source=ref("/src"),target=ref(dst);
    const char*control="system.ntfs_usn_journal";
    const bool journal=split&8;
    u64 cursor=0;
    auto tail=[&](){
        u64 hdr[7]{};u32 length=0;OK(m->get_xattr(v,"/",control,hdr,sizeof hdr,&length));
        REQUIRE(length==sizeof hdr);return hdr[2];
    };
    if(journal){u64 limits[]={8u<<20,1u<<20};OK(m->set_xattr(v,"/",control,limits,16,0));}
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
    if(journal)cursor=tail();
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
        if(journal){
            if(!done)REQUIRE(tail()==cursor);
            else{
                char value[80];std::snprintf(value,sizeof value,"system.ntfs_usn_records.%llu",(unsigned long long)cursor);
                u8 data[4096]{};u32 n=0,at=8;
                OK(m->get_xattr(v,"/",value,data,sizeof data,&n));
                auto num=[](const u8*p,u32 size=8){u64 x=0;std::memcpy(&x,p,size);return x;};
                REQUIRE(num(data)==tail());
                for(u32 k=0;k<4;k++){
                    REQUIRE(at+60<=n);const auto p=data+at;
                    const u32 reasons[]={linked?0x80010000u:0x80000200u,0x1000,0x2000,0x80002000};
                    REQUIRE(num(p+4,2)==2&&num(p+8)==(k?source:target)&&num(p+40,4)==reasons[k]);
                    REQUIRE(num(p,4)==72&&at+72<=n&&num(p+56,2)==6&&num(p+58,2)==60);
                    const auto name=k==1?"src":"dst";
                    for(u32 j=0;j<3;++j)REQUIRE(num(p+60+2*j,2)==u8(name[j]));
                    if((!k&&linked)||k==3){
                        u64 usn=0;u32 length=0;
                        OK(m->get_xattr(v,k?dst:"/linked","system.ntfs_usn",&usn,8,&length));
                        REQUIRE(length==8&&usn==num(p+24));
                    }
                    at+=72;
                }
                REQUIRE(at==n);
            }
        }
        if(tracked){
            auto verify_tracking=[&](const char*path,const u8*id,u64 size,bool extra){
                u8 got[64]{};u32 used=0;u64 bytes=0;
                OK(m->get_xattr(v,path,key,got,64,&used));REQUIRE(used==64&&!std::memcmp(got,id,64));
                OK(m->get_xattr(v,path,"system.ntfs_quota_charge",got,12,&used));REQUIRE(used==12);
                std::memcpy(&bytes,got+4,8);REQUIRE(bytes==size+(extra?31*141+9000:0));
            };
            verify_tracking(done?dst:"/src",from,newer.size(),split&1);
            if(!done||linked)verify_tracking(done?"/linked":dst,to,older.size(),split&2);
        }
        if(split&1){parts(done?dst:"/src",0x13,false);parts("/keep",0x13,false);}
        if((split&2)&&(!done||linked))parts(done?"/linked":dst,0x72,false);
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
    std::printf("NTFS %u sector %u lists %u %s %s replacement, source handle and hard link, %llu failures PASS\n",
        version,sector,split,linked?"linked":"last",move?"cross-directory":"same-directory",(unsigned long long)(cost.writes+cost.flushes));
}
int main(int argc,char**argv){
    REQUIRE(argc==2);Driver d(argv[1],"ntfs");
    for(u32 s:{512u,4096u})for(u32 version:{1u,30u})for(bool move:{false,true})for(bool links:{false,true})
        for(u32 split:{8u,15u,4u,7u})replace(d,s,version,move,links,split);
    for(u32 s:{512u,4096u})for(u32 version:{1u,30u,12u})for(bool move:{false,true})for(bool links:{false,true})replace(d,s,version,move,links);
    for(u32 s:{512u,4096u})for(u32 version:{1u,30u,12u})for(bool move:{false,true})for(bool links:{false,true})
        for(u32 split:{1u,2u,3u})replace(d,s,version,move,links,split);
}
