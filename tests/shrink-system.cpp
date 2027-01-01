// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"
#include <algorithm>
static u64 get(const u8*p,u32 n){u64 x=0;std::memcpy(&x,p,n);return x;}
static void gaps(Driver&d,u32 sector,bool bitmap,const char*dir){
    const u64 MB=1u<<20,unit=4096;
    const u64 dest=(bitmap?136:8)*MB;
    Disk disk(sector,bitmap?144*MB:16*MB);auto h=disk.host(),ro=disk.host(true);
    auto c=d.c;auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    Info info{sizeof info};void*v=nullptr;
    OK(d.v->format(&h,1,"Split",0));OK(c->mount(&h,&v,&info));
    for(auto path:{"/fence","/test"})OK(c->create(v,path,IFS_FS_ENTRY_FILE));
    IfsFsMetadataV2 a{sizeof a};a.mask=IFS_FS_METADATA_ATTRIBUTES;a.attributes=0x220;
    OK(m->set(v,"/fence",&a));
    const u64 width=bitmap?2:65,slots=bitmap?4:9;
    std::vector<u8> bytes(width*slots*unit,0x5c),check(bytes.size());
    OK(c->write(v,"/fence",0,bytes.data(),bytes.size()));
    OK(c->write(v,"/test",0,"present",7));
    for(u32 j=0;;j++){
        u64 largest=0;
        for(u64 pos=0;pos<dest-unit;){
            IfsFsAllocationRangeV2 gap{};u32 n=0;
            OK(d.space->map(v,pos,&gap,1,&n));REQUIRE(n==1&&gap.length);
            if(gap.state==IFS_FS_SPACE_FREE)largest=std::max(largest,std::min(gap.length,dest-unit-pos));
            pos+=gap.length;
        }
        if(largest<width*unit)break;
        char name[32];REQUIRE(j<16);std::snprintf(name,sizeof name,"/fill-%u",j);
        OK(c->create(v,name,IFS_FS_ENTRY_FILE));
        OK(m->set_xattr(v,name,"system.ntfs_allocation_size",&largest,8,0));
    }
    for(u64 j=0;j<slots;j++){
        u64 span[]={width*j*unit,(width*j+width-1)*unit};
        OK(m->set_xattr(v,"/fence","system.ntfs_zero_data",span,sizeof span,0));
        std::memset(bytes.data()+span[0],0,span[1]-span[0]);
    }

    for(u64 pos=0;pos<dest-unit;){
        IfsFsAllocationRangeV2 gap{};u32 n=0;
        OK(d.space->map(v,pos,&gap,1,&n));REQUIRE(n==1&&gap.length);
        if(gap.state==IFS_FS_SPACE_FREE)REQUIRE(std::min(gap.length,dest-unit-pos)<width*unit);
        pos+=gap.length;
    }
    OK(c->unmount(v));const auto original=disk.image;
    auto verify=[&](u64 volume){
        ro.volume_bytes=volume;
        OK(c->mount(&ro,&v,&info));REQUIRE(info.total_bytes==volume-sector);
        OK(c->read(v,"/fence",0,check.data(),check.size()));REQUIRE(bytes==check);
        char word[7];OK(c->read(v,"/TEST",0,word,7));REQUIRE(!std::memcmp(word,"present",7));
        u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    };
    OK(c->mount(&h,&v,&info));disk.io={};OK(d.v->resize(v,dest,0));
    auto io=disk.io;OK(c->unmount(v));verify(dest);
    auto record=disk.image.data()+get(disk.image.data()+48,8)*unit+(bitmap?6:2)*std::max(1024u,sector);
    auto data=record+get(record+20,2);
    while(get(data,4)!=128){
        REQUIRE(get(data,4)!=UINT32_MAX&&get(data+4,4)>=24);data+=get(data+4,4);
    }
    auto run=data+get(data+32,2);u32 count=0;
    while(*run){
        const auto head=*run;REQUIRE((head>>4)&&(head&15));
        run+=1+(head>>4)+(head&15);REQUIRE(run<data+get(data+4,4));++count;
    }
    REQUIRE(count>=2);
    if(dir){
        char path[1024];
        auto n=std::snprintf(path,sizeof path,"%s/split-%s-%u.img",dir,bitmap?"bitmap":"log",sector);
        REQUIRE(n>0&&n<int(sizeof path));
        auto f=std::fopen(path,"wbx");REQUIRE(f);
        REQUIRE(std::fwrite(disk.image.data(),1,dest,f)==dest&&!std::fclose(f));
    }
    for(bool write:{false,true})for(u64 j=1;j<=(write?io.writes:io.flushes);++j){
        disk.image=original;OK(c->mount(&h,&v,&info));disk.io={};
        (write?disk.fail_write:disk.fail_flush)=j;
        REQUIRE(d.v->resize(v,dest,0)==IFS_FS_IO_ERROR);
        disk.fail_write=disk.fail_flush=0;OK(c->unmount(v));verify(h.volume_bytes);
    }
    std::printf("NTFS sector %u split %s, %u runs and %llu interrupted writes or flushes PASS\n",
                sector,bitmap?"bitmap":"log",count,(unsigned long long)(io.writes+io.flushes));
}
int main(int argc,char**argv){
    REQUIRE(argc==2||argc==3);Driver d(argv[1],"ntfs");
    for(bool bitmap:{false,true})for(u32 sector:{512u,4096u})gaps(d,sector,bitmap,argc==3?argv[2]:nullptr);
}
