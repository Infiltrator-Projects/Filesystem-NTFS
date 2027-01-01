// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"
#include <string>
static u64 get(const u8*p,u32 n=4){u64 x=0;std::memcpy(&x,p,n);return x;}
static void exercise(Driver&d,u32 sector,u32 variant){
    constexpr u64 dest=12ull<<20,unit=4096;
    Disk disk(sector,16ull<<20);auto h=disk.host(),ro=disk.host(true);
    auto c=d.c;auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    OK(d.v->format(&h,variant,"Index",0));OK(c->mount(&h,&v,&info));
    OK(c->create(v,"/fence",IFS_FS_ENTRY_FILE));OK(c->create(v,"/fill",IFS_FS_ENTRY_FILE));
    OK(c->create(v,"/tree",IFS_FS_ENTRY_DIRECTORY));
    IfsFsMetadataV2 a{};a.structure_bytes=sizeof a;a.mask=IFS_FS_METADATA_ATTRIBUTES;a.attributes=0x220;
    OK(m->set(v,"/fence",&a));
    std::vector<u8> fence(64*unit,0x5b);
    OK(c->write(v,"/fence",0,fence.data(),fence.size()));
    u64 reserve=0;
    for(u64 pos=0;pos<dest-unit;){
        IfsFsAllocationRangeV2 gap{};u32 n=0;
        OK(d.space->map(v,pos,&gap,1,&n));REQUIRE(n==1&&gap.length);
        if(gap.state==IFS_FS_SPACE_FREE)reserve+=std::min(gap.length,dest-unit-pos);
        pos+=gap.length;
    }
    OK(m->set_xattr(v,"/fill","system.ntfs_allocation_size",&reserve,8,0));
    std::vector<std::string> names;
    for(u32 k=0;k<30;k++){
        names.push_back((k%2?"/tree/":"/")+std::to_string(100+k)+std::string(210,'x'));
        OK(c->create(v,names.back().c_str(),IFS_FS_ENTRY_FILE));
        OK(c->write(v,names.back().c_str(),0,&k,4));
    }
    OK(c->create(v,"/beyond",IFS_FS_ENTRY_FILE));
    OK(m->set(v,"/beyond",&a));
    constexpr u64 far=(1ull<<40)+123,limit=unit*UINT32_MAX;
    OK(c->write(v,"/beyond",0,"head",4));
    OK(c->write(v,"/beyond",far,"tail",4));
    OK(c->write(v,"/beyond",limit-1,"z",1));
    for(u64 j=0;j<32;j++){
        u64 span[]={2*j*unit,(2*j+1)*unit};
        OK(m->set_xattr(v,"/fence","system.ntfs_zero_data",span,sizeof span,0));
        std::memset(fence.data()+span[0],0,unit);
    }
    u64 tree=0;u32 n=0;OK(m->get_xattr(v,"/tree","system.ntfs_file_reference",&tree,8,&n));
    const auto rs=sector==512?1024:4096;
    auto inspect=[&](u32 id,bool split){
        std::vector<u8> record(rs);auto r=record.data();
        std::memcpy(r,disk.image.data()+4*unit+u64(id)*rs,rs);
        auto usa=r+get(r+4,2);
        for(u32 j=1;j<get(r+6,2);j++)std::memcpy(r+512*j-2,usa+2*j,2);
        auto a=r+get(r+20,2);
        while(get(a)!=0xa0){REQUIRE(get(a+4)>=24&&get(a+4)<u64(r+rs-a));a+=get(a+4);}
        auto p=a+get(a+32,2);u32 runs=0;u64 pos=0,bytes=0;bool high=false;
        while(*p){
            const u32 l=*p&15,k=*p>>4;REQUIRE(l&&l<=8&&k&&k<=8&&p+1+l+k<r+rs);
            const auto blocks=get(p+1,l);u64 delta=get(p+1+l,k);
            if(k<8&&(p[l+k]&128))delta|=UINT64_MAX<<(8*k);
            pos+=delta;bytes+=blocks*unit;high|=(pos+blocks)*unit>=dest;
            ++runs;p+=1+l+k;
        }
        REQUIRE(bytes>=2*unit&&high!=split);
        if(split)REQUIRE(runs>1);
    };
    OK(c->unmount(v));inspect(5,false);inspect(u32(tree),false);const auto saved=disk.image;
    auto verify=[&](u64 volume){
        ro.volume_bytes=volume;OK(c->mount(&ro,&v,&info));REQUIRE(info.total_bytes==volume-sector);
        for(u32 k=0;k<names.size();k++){
            u32 number=~0u;OK(c->read(v,names[k].c_str(),0,&number,4));REQUIRE(number==k);
        }
        std::vector<u8> back(fence.size());OK(c->read(v,"/fence",0,back.data(),back.size()));REQUIRE(back==fence);
        char b[8];OK(c->read(v,"/beyond",0,b,4));REQUIRE(!std::memcmp(b,"head",4));
        OK(c->read(v,"/beyond",far-4,b,8));REQUIRE(!std::memcmp(b,"\0\0\0\0tail",8));
        OK(c->read(v,"/beyond",limit-8,b,8));REQUIRE(!std::memcmp(b,"\0\0\0\0\0\0\0z",8));
        IfsFsExtentV2 map[10]{};u32 entries=0;OK(d.df->map(v,"/beyond",0,map,10,&entries));
        u64 total=0,stored=0;
        for(u32 i=0;i<entries;i++){
            total+=map[i].length;if(!(map[i].flags&IFS_FS_EXTENT_HOLE))stored+=map[i].length;
        }
        REQUIRE(total==limit&&stored==3*unit);
        u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);OK(c->unmount(v));REQUIRE(!disk.allocated);
    };
    OK(c->mount(&h,&v,&info));disk.io={};OK(d.v->resize(v,dest,0));
    const auto counts=disk.io;OK(c->unmount(v));verify(dest);inspect(5,true);inspect(u32(tree),true);
    for(bool write:{false,true})for(u64 j=1;j<=(write?counts.writes:counts.flushes);j++){
        disk.image=saved;OK(c->mount(&h,&v,&info));disk.io={};
        (write?disk.fail_write:disk.fail_flush)=j;
        REQUIRE(d.v->resize(v,dest,0)==IFS_FS_IO_ERROR);
        disk.fail_write=disk.fail_flush=0;OK(c->unmount(v));verify(h.volume_bytes);
    }
    std::printf("NTFS %u sector %u fragmented root and child indexes, 30 names, maximum sparse DATA and %llu failures PASS\n",
                variant,sector,(unsigned long long)(counts.writes+counts.flushes));
}
int main(int argc,char**argv){
    REQUIRE(argc==2);Driver d(argv[1],"ntfs");
    for(u32 s:{512u,4096u})for(u32 version:{1u,30u})exercise(d,s,version);
}
