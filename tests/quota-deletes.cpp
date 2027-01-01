// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"
#include <string>
static u64 get(const u8*p,u32 n=4){u64 x=0;std::memcpy(&x,p,n);return x;}
static void fix(u8*p,u32 n,bool encode){
    auto usa=p+get(p+4,2);REQUIRE(get(p+6,2)==n/512+1);
    for(u32 i=1;i<=n/512;i++){
        auto at=p+512*i-2;
        if(encode){std::memcpy(usa+2*i,at,2);std::memcpy(at,usa,2);}
        else{REQUIRE(!std::memcmp(usa,at,2));std::memcpy(at,usa+2*i,2);}
    }
}
static void put(u8*p,u64 x,u32 bytes=4){std::memcpy(p,&x,bytes);}
static void exercise(Driver&d,u32 sector,u32 variant,u32 users){
    Disk disk(sector,16u<<20);auto h=disk.host(),ro=disk.host(true);auto c=d.c;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    OK(d.v->format(&h,variant,"PENDING",0));OK(c->mount(&h,&v,&info));
    OK(c->create(v,"/empty",IFS_FS_ENTRY_FILE));
    const auto control="system.ntfs_quota_control",rows="system.ntfs_quota";
    u64 limits[6]={0,0,0,16384,32768,2};u32 n=0;
    OK(m->set_xattr(v,"/",control,limits,48,0));
    u8 sd[4096]{};OK(m->get_acl(v,"/empty",sd,sizeof sd,&n));
    const u32 bytes=n,off=get(sd+4);REQUIRE(off&&off+12<=bytes);
    auto sid=sd+off;const u32 length=8+4*sid[1];REQUIRE(length>=12&&length<=68&&off+length<=bytes);
    put(sid+length-4,8710);OK(m->set_acl(v,"/empty",sd,bytes));
    u8 charge[12]{};OK(m->get_xattr(v,"/empty","system.ntfs_quota_charge",charge,12,&n));
    const u32 live=get(charge);REQUIRE(live>256&&!get(charge+4,8));
    u8 row[108]{};put(row+4,length);put(row+24,200,8);put(row+32,500,8);std::memcpy(row+40,sid,length);
    auto configure=[&](){return m->set_xattr(v,"/",rows,row,40+length,0);};
    for(u32 j=1;j<=users;j++){put(row+40+length-4,8710+j);OK(configure());}
    auto verify=[&](bool repaired){
        u8 b[16384]{};OK(m->get_xattr(v,"/",rows,b,sizeof b,&n));
        u32 seen=0;
        for(u32 pos=0;pos<n;){
            auto p=b+pos;const auto next=get(p),size=get(p+4);REQUIRE(size>=12&&pos+40+size<=n);
            const auto id=get(p+40+size-4);
            if(id>=8710&&id<=8710+users){
                REQUIRE(!get(p+16,8));if(id!=8710)REQUIRE(get(p+24,8)==200&&get(p+32,8)==500);
                REQUIRE(!repaired||id==8710||(id!=8711&&id!=8710+users));++seen;
            }
            if(!next)break;
            REQUIRE(next<n-pos);pos+=next;
        }
        REQUIRE(seen==users+1-(repaired?(users>1?2:1):0));
    };
    verify(false);
    IfsFsExtentV2 map[64]{};OK(d.df->map(v,"/$MFT",0,map,64,&n));OK(c->unmount(v));
    auto raw=disk.image.data();
    const u32 cluster=raw[13]*sector,rs=raw[64]>=128?1u<<(256-raw[64]):cluster*raw[64];
    const u64 offset=24*rs;u8*r=nullptr;
    for(u32 i=0;i<n;i++)if(offset>=map[i].logical_offset&&offset+rs<=map[i].logical_offset+map[i].length)
        r=raw+map[i].physical_offset+(offset-map[i].logical_offset);
    REQUIRE(r);const auto original=disk.image;
    auto mark=[&](u32 mode){
        std::memcpy(raw,original.data(),original.size());fix(r,rs,false);
        u32 defaults=0,deleted=0;bool external=false;
        auto entries=[&](u8*index){
            for(auto p=index+get(index);p<index+get(index+4)&&!(get(p+12,2)&2);p+=get(p+8,2)){
                const auto id=get(p+16);REQUIRE(get(p+8,2)>=72&&get(p+20)==2);
                if(id==1){if(mode!=1)put(p+24,get(p+24)|0x800|(mode==5?0x200:0));++defaults;}
                if(mode==2)continue;
                if(mode==3?id==live:mode==9?id==256:(id==live+1||id==live+users)){
                    put(p+24,get(p+24)|4);if(mode==4)put(p+28,1,8);
                    if(mode==6)put(p+20,1);
                    if(mode==7)put(p+24,0x24);
                    if(mode==8)p[68+get(p+2,2)-49]^=0x40;
                    ++deleted;
                }
            }
        };
        for(auto a=r+get(r+20,2);get(a)!=UINT32_MAX;a+=get(a+4)){
            REQUIRE(get(a+4)>=24&&a+get(a+4)<=r+rs);
            if(a[9]!=2||get(a+get(a+10,2))!=0x00510024u)continue;
            if(get(a)==0x90)entries(a+get(a+20,2)+16);
            if(get(a)!=0xa0)continue;
            external=true;auto runs=a+get(a+32,2);
            const u64 lcn=get(runs+1+(*runs&15),*runs>>4),size=get(a+48,8);
            REQUIRE(lcn&&lcn*cluster+size<=disk.image.size()&&size<=get(runs+1,*runs&15)*cluster);
            for(u64 j=0;j<size;j+=4096){
                auto p=raw+lcn*cluster+j;REQUIRE(!std::memcmp(p,"INDX",4));
                fix(p,4096,false);entries(p+24);fix(p,4096,true);
            }
        }
        fix(r,rs,true);REQUIRE(defaults==1&&deleted==(mode==2?0u:mode==3||mode==9||users==1?1u:2u));
        if(users>1)REQUIRE(external);
    };
    for(u32 mode=1;mode<=9;mode++){
        mark(mode);auto before=disk.io.writes;u64 fixed=8;OK(c->mount(&h,&v,&info));
        REQUIRE(d.v->repair(v,64,&fixed)!=0&&!fixed);OK(c->unmount(v));REQUIRE(disk.io.writes==before&&!disk.allocated);
    }
    mark(0);const auto saved=disk.image;u64 fixed=8;
    OK(c->mount(&ro,&v,&info));REQUIRE(d.v->repair(v,64,&fixed)==IFS_FS_ACCESS&&!fixed);OK(c->unmount(v));
    OK(c->mount(&h,&v,&info));const auto start=disk.io;
    REQUIRE(configure()==IFS_FS_UNSUPPORTED&&disk.io.writes==start.writes);
    OK(d.v->repair(v,64,&fixed));REQUIRE(fixed==(users>1?2u:1u));verify(true);
    auto writes=disk.io.writes-start.writes,flushes=disk.io.flushes-start.flushes;
    REQUIRE(writes&&flushes);OK(d.v->repair(v,64,&fixed));REQUIRE(!fixed&&disk.io.writes==start.writes+writes);
    OK(c->unmount(v));OK(c->mount(&ro,&v,&info));verify(true);OK(c->unmount(v));
    OK(c->mount(&h,&v,&info));OK(c->write(v,"/empty",0,"ok",2));OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
    u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);OK(c->unmount(v));
    for(bool flush:{false,true})for(u64 j=1;j<=(flush?flushes:writes);j++){
        disk.image=saved;OK(c->mount(&h,&v,&info));
        if(flush)disk.fail_flush=disk.io.flushes+j;else disk.fail_write=disk.io.writes+j;
        REQUIRE(d.v->repair(v,64,&fixed)==IFS_FS_IO_ERROR&&!fixed);
        disk.fail_flush=disk.fail_write=0;OK(c->unmount(v));REQUIRE(disk.image==saved&&!disk.allocated);
        OK(c->mount(&ro,&v,&info));verify(false);OK(c->unmount(v));
    }
    std::printf("NTFS %u sector %u quota owners %u: nine refusals, stable retry and %llu interrupted edits PASS\n",
        variant,sector,users,(unsigned long long)(writes+flushes));
}
int main(int argc,char**argv){
    REQUIRE(argc==2);Driver d(argv[1],"ntfs");
    for(u32 s:{512u,4096u})for(u32 version:{1u,30u})for(u32 users:{1u,35u})exercise(d,s,version,users);
}
