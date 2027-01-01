// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"
#include <string>
#include <algorithm>
static u64 get(const u8*p,u32 n=4){u64 x=0;std::memcpy(&x,p,n);return x;}
static void fix(u8*p,u32 n,bool encode){
    auto usa=p+get(p+4,2);REQUIRE(get(p+6,2)==n/512+1);
    for(u32 i=1;i<=n/512;i++){
        auto at=p+512*i-2;
        if(encode){std::memcpy(usa+2*i,at,2);std::memcpy(at,usa,2);}
        else{REQUIRE(!std::memcmp(usa,at,2));std::memcpy(at,usa+2*i,2);}
    }
}
static void exercise(Driver&driver,u32 sector,u32 variant,bool root){
    Disk disk(sector,24u<<20);auto h=disk.host(),ro=disk.host(true);auto c=driver.c;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_METADATA);
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    OK(driver.v->format(&h,variant,"INDEX",0));OK(c->mount(&h,&v,&info));
    if(!root)OK(c->create(v,"/tree",IFS_FS_ENTRY_DIRECTORY));
    std::vector<std::string> names;
    for(u32 i=0;i<84;i++){
        names.push_back((root?"/":"/tree/")+std::to_string(100+i)+std::string(178,'x'));
        OK(c->create(v,names.back().c_str(),IFS_FS_ENTRY_FILE));
        OK(c->write(v,names.back().c_str(),0,&i,4));
    }
    if(!root)OK(m->hardlink(v,names[1].c_str(),"/retained"));
    u64 ref=5;u32 n=0;if(!root)OK(m->get_xattr(v,"/tree","system.ntfs_file_reference",&ref,8,&n));
    IfsFsExtentV2 map[64]{};OK(driver.df->map(v,"/$MFT",0,map,64,&n));OK(c->unmount(v));
    auto raw=disk.image.data();
    const u32 cluster=raw[13]*sector,rs=raw[64]>=128?1u<<(256-raw[64]):cluster*raw[64];
    const u64 offset=(ref&0xffffffffffffull)*rs;u8*r=nullptr;
    for(u32 i=0;i<n;i++)if(offset>=map[i].logical_offset&&offset+rs<=map[i].logical_offset+map[i].length)
        r=raw+map[i].physical_offset+(offset-map[i].logical_offset);
    REQUIRE(r);fix(r,rs,false);
    auto a=r+get(r+20,2);
    while(get(a)!=0xa0){REQUIRE(get(a+4)>=24&&get(a+4)<u64(r+rs-a));a+=get(a+4);}
    REQUIRE(a[8]);auto runs=a+get(a+32,2);
    const u64 lcn=get(runs+1+(*runs&15),*runs>>4);
    REQUIRE(lcn&&lcn*cluster+4096<=disk.image.size());
    const bool split=variant==11;
    const u32 block=split?2048:4096;
    u32 count=0;
    auto area=raw+lcn*cluster;
    if(split){
        // Rotate the allocated clusters by one. The first page now
        // spans two runs, starting at the last physical cluster.
        REQUIRE(*runs==0x21&&!runs[4]&&get(a+4)-(runs-a)>=8&&cluster==512);
        count=runs[1];REQUIRE(count>=4&&count<128&&lcn+count<32768);
        REQUIRE((lcn+count)*cluster<=disk.image.size());
        std::rotate(area,area+cluster,area+count*cluster);
        const u32 last=lcn+count-1;
        runs[1]=1;runs[2]=u8(last);runs[3]=u8(last>>8);
        runs[4]=0x11;runs[5]=u8(count-1);runs[6]=u8(1-count);runs[7]=0;
    }
    fix(r,rs,true);
    std::vector<u8> buffer(block);auto page=buffer.data();
    auto copy_page=[&](bool write){
        for(u32 k=0;k<block;k++){
            auto pos=split?(k+count*cluster-cluster)%(count*cluster):k;
            if(write)area[pos]=page[k];else page[k]=area[pos];
        }
    };
    copy_page(false);
    REQUIRE(!std::memcmp(page,"INDX",4)&&!page[36]);
    const auto clean=disk.image;
    auto damage=[&](u32 mode){
        std::memcpy(raw,clean.data(),clean.size());copy_page(false);fix(page,block,false);
        auto index=page+24,first=index+get(index);
        while(first<index+get(index+4)-16&&first[80]!=181)first+=get(first+8,2);
        REQUIRE(first<index+get(index+4)-16);
        auto item=first+get(first+8,2);
        REQUIRE(item[80]==181&&item[82]=='1'&&item[84]=='0'&&item[86]=='1');
        auto size=get(item+8,2);auto used=get(index+4);
        if(mode==1){size+=get(first+8,2);item=first;}
        REQUIRE(item+size<index+used-16);
        std::memmove(item,item+size,index+used-item-size);std::memset(index+used-size,0,size);
        used-=size;std::memcpy(index+4,&used,4);
        if(mode==2)page[16]^=1;
        if(mode==3)index[8]^=8;
        if(mode==4){
            auto len=get(first+8,2);REQUIRE(len==get(item+8,2));
            for(u32 k=0;k<len;k++)std::swap(item[k],first[k]);
        }
        fix(page,block,true);copy_page(true);
    };
    u64 fixed=0,errors=0;
    for(u32 mode:{1u,2u,3u,4u}){
        damage(mode);auto writes=disk.io.writes;
        int rc=c->mount(&h,&v,&info);
        if(!rc){
            REQUIRE(driver.v->repair(v,8,&fixed)!=0&&!fixed);
            OK(c->unmount(v));
        }
        REQUIRE(!disk.allocated&&writes==disk.io.writes);
    }
    for(u32 fail:{1u,2u,3u,0u}){
        if(!split&&fail==3)continue;
        damage(0);const auto broken=disk.image;
        OK(c->mount(&h,&v,&info));disk.io={};
        REQUIRE(driver.v->check(v,0,&errors)==IFS_FS_CORRUPT&&errors==1);
        if(fail==1)disk.fail_write=1;
        if(fail==2)disk.fail_flush=1;
        if(fail==3)disk.fail_write=2;
        const int rc=driver.v->repair(v,8,&fixed);disk.fail_write=disk.fail_flush=0;
        if(fail)REQUIRE(rc==IFS_FS_IO_ERROR&&!fixed&&disk.image==broken);
        else{
            OK(rc);const u32 writes=split?2:1;REQUIRE(fixed==1&&disk.io.writes==writes);
            OK(driver.v->repair(v,8,&fixed));REQUIRE(!fixed&&disk.io.writes==writes);
        }
        OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
        if(fail)REQUIRE(driver.v->check(v,0,&errors)==IFS_FS_CORRUPT&&errors==1);
        else{
            OK(driver.v->check(v,0,&errors));REQUIRE(!errors);
            for(u32 i=0;i<names.size();i++){
                u32 val=0;OK(c->read(v,names[i].c_str(),0,&val,4));REQUIRE(val==i);
            }
            if(!root){
                u32 data=0;OK(c->read(v,"/retained",0,&data,4));REQUIRE(data==1);
                u64 a=0,b=0;OK(m->get_xattr(v,"/retained","system.ntfs_file_reference",&a,8,&n));
                OK(m->get_xattr(v,names[1].c_str(),"system.ntfs_file_reference",&b,8,&n));REQUIRE(a==b);
            }
            const u64 start=area-raw,stop=start+(split?count*cluster:block);
            REQUIRE(!std::memcmp(raw,clean.data(),start)&&!std::memcmp(raw+stop,clean.data()+stop,clean.size()-stop));
            if(split)REQUIRE(!std::memcmp(area+block-cluster,clean.data()+start+block-cluster,count*cluster-block));
        }
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    std::printf("NTFS variant %u sector %u %s external leaf, 84 files, 4 refusals and %u interruptions PASS\n",variant,sector,root?"root":"user",split?3:2);
}
int main(int argc,char**argv){
    REQUIRE(argc==2);Driver d(argv[1],"ntfs");
    exercise(d,512,11,false);
    for(u32 v:{1u,30u,12u})for(u32 sector:{512u,4096u})for(bool root:{false,true})exercise(d,sector,v,root);
}
