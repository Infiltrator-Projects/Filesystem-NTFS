// SPDX-License-Identifier: GPL-3.0-or-later
// All destructive calls target memory owned by this test process.
#include "encoding.hpp"
#include <algorithm>
#include "maintenance.hpp"
#include "bad-clusters.hpp"
#include "native_metadata.hpp"
#include "historical.hpp"
#include "continuations.hpp"
#include "mirror.hpp"
#include "namespace.hpp"
#include "windows-names.hpp"
#include "point-edits.hpp"
#include "mixed-streams.hpp"
#include "readlinks.hpp"
#include "path-limit.hpp"
#include "boot-recovery.hpp"
#include "early-windows.hpp"
#include "checkpoint.hpp"
#include "log-write.hpp"
#include "log-eof.hpp"
#include "log-allocation.hpp"
#include "log_v10.hpp"
#include "space.hpp"
#include "shortnames.hpp"
#include "posix-names.hpp"
#include "large-sparse.hpp"
#include "usn.hpp"
#include "quotas.hpp"
#include "creator.hpp"
#include "legacy_attrs.hpp"
#include "objects.hpp"
#include "object-recovery.hpp"
#include "handles.hpp"
#include "share-delete.hpp"
#include "delay-atime.hpp"
static constexpr char file[]="/PROOF.BIN";
static u64 get(const u8*p,unsigned n){
    u64 v=0;while(n)v=(v<<8)|p[--n];return v;
}
static u32 crc(const u8*p,u32 bytes){
    u32 table[256];
    for(u32 i=0;i<256;i++){
        u32 a=i;for(int j=0;j<8;j++)a=(a&1)?(a>>1)^0xedb88320u:a>>1;
        table[i]=a;
    }
    u32 v=~0u;
    while(bytes--)v=(v>>8)^table[(v^*p++)&255];
    return ~v;
}
static void partition(Driver& mod,Disk& d){
    const auto* ext=ifs_fs_partition_v2(mod.api);REQUIRE(ext);
    auto h=d.host();u32 s=d.sector;
    auto plan=[&](IfsPartitionV2& slot,u64 previous=0){
        return ext->plan_partition(mod.api,d.image.size(),s,previous,&slot);
    };
    IfsPartitionV2 slots[]={{0,16<<20,"A"},{0,16<<20,"B"}};
    IfsPartitionV2 bad{0,1048576,"small"};
    REQUIRE(plan(bad)!=0);
    OK(plan(slots[0]));OK(plan(slots[1],slots[0].offset+slots[0].bytes));
    REQUIRE(slots[0].offset==1048576&&slots[1].offset==(17<<20));
    std::vector<u8> mem(ifs_partition_workspace_v2(s));
    IfsPartitionHostV2 ph{sizeof ph,IFS_PARTITION_V2_EXCLUSIVE,d.image.size(),s,s,
        &d,h.read_at,h.write_at,h.flush,h.random_bytes,mem.data(),u32(mem.size()),0};
    auto apply=[&]{return ext->create_partitions(&ph,slots,2);};
    ph.flags=0;REQUIRE(apply()!=0);ph.flags=IFS_PARTITION_V2_EXCLUSIVE;
    --ph.workspace_bytes;REQUIRE(apply()!=0);++ph.workspace_bytes;
    --slots[1].offset;REQUIRE(apply()!=0);++slots[1].offset;
    d.no_entropy=true;REQUIRE(apply()!=0&&!d.io.writes);d.no_entropy=false;
    d.fail_flush=1;REQUIRE(apply()!=0&&d.io.writes==1&&d.io.flushes==1);
    REQUIRE(!get(d.image.data()+510,2));
    d.fail_flush=0;d.io={};
    d.fail_read=1;REQUIRE(apply()!=0&&d.io.writes==1);d.fail_read=0;d.io={};
    OK(apply());REQUIRE(d.io.writes==2&&d.io.flushes==2);
    REQUIRE(get(d.image.data()+510,2)==0xaa55&&d.image[450]==0xee);
    u64 last=d.image.size()/s-1;
    for(u64 k:{u64(1),last}){
        u8* p=d.image.data()+k*s;
        REQUIRE(!std::memcmp(p,"EFI PART",8)&&get(p+24,8)==k&&get(p+32,8)==last+1-k);
        u8 buf[92];std::memcpy(buf,p,92);std::memset(buf+16,0,4);
        REQUIRE(get(p+12,4)==92&&crc(buf,92)==get(p+16,4));
        auto lba=get(p+72,8);REQUIRE(lba==(k==1?2:last-16384/s));
        u8* entries=d.image.data()+lba*s;
        REQUIRE(crc(entries,16384)==get(p+88,4));
        REQUIRE(!std::memcmp(entries,d.image.data()+2*s,16384));
        for(int j=0;j<2;j++){
            auto row=entries+j*128;
            REQUIRE(get(row+32,8)*s==slots[j].offset);
            REQUIRE((get(row+40,8)+1)*s==slots[j].offset+slots[j].bytes);
        }
    }
    std::fill(d.image.begin(),d.image.end(),0);d.io={};
}
static void mapping(Driver& mod,Disk& d,void* v,const u8*p,u32 n){
    u64 pos=0;u32 count=0;
    for(u32 i=0;i<4096;i++){
        IfsFsExtentV2 e{};int rc=mod.df->map(v,file,i,&e,1,&count);
        if(rc==IFS_FS_END){REQUIRE(pos==n&&!count);break;}
        REQUIRE(!rc&&count==1&&e.logical_offset==pos&&!e.flags&&e.length&&e.length<=n-pos);
        REQUIRE(e.physical_offset<d.image.size()&&e.length<=d.image.size()-e.physical_offset);
        REQUIRE(!std::memcmp(p+pos,d.image.data()+e.physical_offset,e.length));pos+=e.length;
    }
    REQUIRE(pos==n);
    Info info{};info.structure_bytes=sizeof info;OK(mod.v->query(v,&info));
    u64 at=0,unknown=0,available=0;
    for(u32 i=0;i<10000;i++){
        IfsFsAllocationRangeV2 range{};
        int rc=mod.space->map(v,at,&range,1,&count);
        REQUIRE(ifs_fs_allocation_page_v2_valid(d.image.size(),at,rc,&range,1,count,&at,&unknown));
        if(rc==IFS_FS_END)break;
        if(range.state==IFS_FS_SPACE_FREE)available+=range.length;
    }
    REQUIRE(at==d.image.size()&&!unknown&&available==info.free_bytes);
    IfsFsAllocationRangeV2 range{};
    REQUIRE(mod.space->map(v,at+1,&range,1,&count)!=0&&!count);
}
static void run(Driver& mod,u32 s){
    bool nt=!std::strcmp(mod.api->format_id,"ntfs");
    Disk d(s);partition(mod,d);
    d.limit=4096;auto h=d.host();auto ro=d.host(true);
    auto c=mod.c;auto v=mod.v;auto df=mod.df;
    void* vol=nullptr;Info info{};info.structure_bytes=sizeof info;
    u32 variant=42;
    REQUIRE(c->probe(&ro,&variant)==IFS_FS_NOT_FOUND&&variant==0);
    auto bad=h;bad.capabilities&=~IFS_FS_HOST_DURABLE;
    REQUIRE(v->format(&bad,1,"",0)!=0&&v->format(&ro,1,"",0)!=0);
    bad=h;bad.legacy_codepage=437;REQUIRE(v->format(&bad,1,"",0)==IFS_FS_UNSUPPORTED);
    d.cancelled=true;REQUIRE(v->format(&h,1,"",0)!=0);d.cancelled=false;
    d.no_entropy=true;bad=h;bad.structure_bytes=IFS_FS_HOST_V2_ENTROPY_BYTES;
    REQUIRE(v->format(&bad,1,"",0)!=0);d.no_entropy=false;
    REQUIRE(v->format(&h,1,"",1)!=0&&!d.io.writes);
    d.fail_flush=1;REQUIRE(v->format(&h,1,"",0)!=0);d.fail_flush=0;
    REQUIRE(c->probe(&ro,&variant)!=0);
    OK(v->format(&h,1,"Lab",0));OK(c->probe(&ro,&variant));REQUIRE(variant==1);
    d.fail_read=d.io.reads+1;REQUIRE(c->mount(&h,&vol,&info)!=0&&!vol&&!d.allocated);d.fail_read=0;
    OK(c->mount(&h,&vol,&info));REQUIRE(vol);
    void* other=nullptr;REQUIRE(c->mount(&ro,&other,&info)!=0&&!other&&v->format(&h,1,"",0)!=0);
    char label[64];u32 size=0;OK(v->label(vol,label,sizeof label,&size));REQUIRE(size==3&&!std::strcmp(label,"Lab"));
    REQUIRE(v->label(vol,label,2,&size)!=0);
    auto writes=d.io.writes;
    d.cancelled=true;REQUIRE(c->create(vol,file,IFS_FS_ENTRY_FILE)!=0);d.cancelled=false;
    REQUIRE(c->create(vol,"/../x",IFS_FS_ENTRY_FILE)!=0&&d.io.writes==writes);
    OK(c->create(vol,file,IFS_FS_ENTRY_FILE));REQUIRE(c->create(vol,file,IFS_FS_ENTRY_FILE)==IFS_FS_EXISTS);
    std::vector<u8> src(77767),out(src.size());
    for(u32 i=0;i<src.size();i++)src[i]=u8(i*37+i/17);
    OK(c->write(vol,file,0,src.data(),465));mapping(mod,d,vol,src.data(),465);
    if(nt){
        auto reserved_tile=[&](){
            void* token=nullptr;u64 moved=0;
            OK(df->plan(vol,file,10,&token));OK(df->execute(vol,token,&moved));
            OK(df->verify(vol,token));df->release_plan(vol,token);
            REQUIRE(moved==465);mapping(mod,d,vol,src.data(),465);
            IfsFsExtentV2 extent{};u32 used=0;
            OK(df->map(vol,file,0,&extent,1,&used));
            REQUIRE(used==1&&extent.length==465&&!(extent.physical_offset%info.block_bytes));
            IfsFsAllocationRangeV2 r{};
            OK(mod.space->map(vol,extent.physical_offset+info.block_bytes,&r,1,&used));
            REQUIRE(used==1&&r.state==IFS_FS_SPACE_FREE&&r.length>=info.block_bytes);
        };
        reserved_tile();
    }
    REQUIRE(c->read(vol,file,UINT64_MAX,out.data(),1)!=0&&c->write(vol,file,UINT64_MAX,src.data(),2)!=0);
    OK(c->write(vol,file,0,src.data(),src.size()));
    std::memset(src.data()+4093,133,20000);
    OK(c->write(vol,file,4093,src.data()+4093,20000));
    mapping(mod,d,vol,src.data(),src.size());
    if(nt){
        OK(c->create(vol,"/Café.txt",IFS_FS_ENTRY_FILE));REQUIRE(c->create(vol,"/CAFÉ.TXT",IFS_FS_ENTRY_FILE)==IFS_FS_EXISTS);
        OK(c->create(vol,"/.hidden",IFS_FS_ENTRY_FILE));OK(c->create(vol,"/dir",IFS_FS_ENTRY_DIRECTORY));
        OK(c->rename(vol,"/.hidden","/dir/moved"));REQUIRE(c->remove(vol,"/dir")!=0);
        OK(c->create(vol,"/parent",IFS_FS_ENTRY_DIRECTORY));
        OK(c->create(vol,"/dir/child",IFS_FS_ENTRY_DIRECTORY));
        REQUIRE(c->rename(vol,"/dir","/DIR/CHILD/cycle")!=0);
        OK(c->rename(vol,"/dir","/parent/sub"));
        OK(c->remove(vol,"/parent/sub/child"));OK(c->remove(vol,"/parent/sub/moved"));
        OK(c->remove(vol,"/parent/sub"));OK(c->remove(vol,"/parent"));OK(c->remove(vol,"/Café.txt"));
        auto streams=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(mod.api,IFS_FS_GROUP_STREAMS);
        auto meta=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(mod.api,IFS_FS_GROUP_METADATA);
        REQUIRE(streams&&meta&&streams->header.capabilities==IFS_FS_STREAM_ALL);
        char stream[64]{};u32 got=0;
        REQUIRE((meta->header.capabilities&IFS_FS_META_HARDLINK)&&meta->hardlink);
        exercise_encoding(mod,vol,false);
        OK(c->create(vol,"/original",IFS_FS_ENTRY_FILE));
        OK(c->write(vol,"/original",0,"orig",4));
        for(auto dir:{"/one","/two","/three"})OK(c->create(vol,dir,IFS_FS_ENTRY_DIRECTORY));
        REQUIRE(meta->hardlink(vol,"/one","/another")!=0);
        REQUIRE(meta->hardlink(vol,"/original","/original")==IFS_FS_EXISTS);
        REQUIRE(meta->hardlink(vol,"/original","/missing/leaf")!=0);
        REQUIRE(meta->hardlink(vol,"/original","/hiberfil.sys")!=0);
        OK(meta->hardlink(vol,"/original","/ONE/first"));
        OK(meta->hardlink(vol,"/one/first","/one/other"));
        OK(meta->hardlink(vol,"/ONE/other","/two/second"));
        OK(meta->hardlink(vol,"/two/second","/three/third"));
        REQUIRE(c->rename(vol,"/one/other","/one/first")==IFS_FS_EXISTS);
        OK(c->write(vol,"/two/second",0,src.data(),src.size()));
        OK(streams->write(vol,"/one/first","named",0,"link",4,&got));
        OK(c->remove(vol,"/original"));OK(c->rename(vol,"/one/other","/three/last"));
        OK(c->unmount(vol));OK(c->mount(&ro,&vol,&info));
        REQUIRE(meta->hardlink(vol,"/one/first","/missing")==IFS_FS_ACCESS);
        for(auto alias:{"/one/first","/two/second","/three/last","/three/third"}){
            Entry e{};e.structure_bytes=sizeof e;OK(c->stat(vol,alias,&e));REQUIRE(e.size_bytes==src.size());
            OK(c->read(vol,alias,0,out.data(),out.size()));REQUIRE(out==src);
            OK(streams->read(vol,alias,"named",0,out.data(),4,&got));REQUIRE(got==4&&!std::memcmp(out.data(),"link",4));
        }
        OK(c->unmount(vol));OK(c->mount(&h,&vol,&info));
        OK(c->truncate(vol,"/three/third",4));OK(c->rename(vol,"/three/last","/three/LAST"));
        OK(c->remove(vol,"/three/third"));OK(c->remove(vol,"/two/second"));
        OK(c->remove(vol,"/one/first"));OK(c->read(vol,"/three/last",0,out.data(),4));
        REQUIRE(!std::memcmp(src.data(),out.data(),4));OK(c->remove(vol,"/three/last"));
        for(auto dir:{"/one","/two","/three"})OK(c->remove(vol,dir));
        REQUIRE(streams->list(vol,file,0,stream,sizeof stream,&got)==IFS_FS_END&&!got);
        REQUIRE(streams->write(vol,file,"",0,src.data(),1,&got)!=0&&!got);
        REQUIRE(streams->write(vol,file,"bad:name",0,src.data(),1,&got)!=0&&!got);
        OK(streams->write(vol,file,"Zêta",0,"abc",3,&got));REQUIRE(got==3);
        OK(streams->write(vol,file,"ZÊTA",5,"de",2,&got));REQUIRE(got==2);
        OK(streams->write(vol,file,"alpha",0,src.data(),src.size(),&got));REQUIRE(got==src.size());
        OK(streams->list(vol,file,0,stream,sizeof stream,&got));REQUIRE(!std::strcmp(stream,"alpha"));
        OK(streams->list(vol,file,1,stream,sizeof stream,&got));REQUIRE(!std::strcmp(stream,"Zêta"));
        REQUIRE(streams->list(vol,file,1,stream,2,&got)==IFS_FS_NO_SPACE&&!got);
        REQUIRE(streams->list(vol,file,2,stream,sizeof stream,&got)==IFS_FS_END&&!got);
        OK(streams->read(vol,file,"zêta",0,out.data(),256,&got));REQUIRE(got==7&&!std::memcmp(out.data(),"abc\0\0de",7));
        OK(streams->read(vol,file,"alpha",src.size(),out.data(),32,&got));REQUIRE(!got);
        OK(c->rename(vol,file,"/RENAMED"));OK(c->rename(vol,"/RENAMED",file));
        IfsFsMetadataV2 m{sizeof m},initial{sizeof initial};
        OK(meta->get(vol,file,&initial));m.mask=IFS_FS_METADATA_ACCESSED|IFS_FS_METADATA_CREATED;
        m.accessed_ns=1673000000123456700LL;m.created_ns=-1000000000;
        OK(meta->set(vol,file,&m));m.accessed_ns++;REQUIRE(meta->set(vol,file,&m)!=0);
        OK(v->set_label(vol,"Café 🚀"));OK(v->sync(vol));
        OK(c->unmount(vol));OK(c->mount(&ro,&vol,&info));
        OK(v->label(vol,label,sizeof label,&size));REQUIRE(!std::strcmp(label,"Café 🚀"));
        REQUIRE(v->set_label(vol,"x")==IFS_FS_ACCESS);
        OK(meta->get(vol,file,&m));
        REQUIRE(m.accessed_ns==1673000000123456700LL&&m.created_ns==-1000000000&&m.modified_ns==initial.modified_ns);
        REQUIRE(streams->remove(vol,file,"alpha")==IFS_FS_ACCESS);
        OK(streams->read(vol,file,"ALPHA",0,out.data(),out.size(),&got));REQUIRE(got==out.size()&&src==out);
        OK(c->unmount(vol));OK(c->mount(&h,&vol,&info));OK(v->set_label(vol,"Lab"));
        void* together=nullptr;u64 copied=0;
        OK(df->plan(vol,file,10,&together));
        REQUIRE(streams->remove(vol,file,"alpha")==IFS_FS_BUSY);
        OK(df->execute(vol,together,&copied));REQUIRE(copied==2*src.size()+7);
        OK(df->verify(vol,together));df->release_plan(vol,together);
        OK(streams->read(vol,file,"alpha",0,out.data(),out.size(),&got));REQUIRE(got==out.size()&&out==src);
        OK(streams->read(vol,file,"zêta",0,out.data(),8,&got));REQUIRE(got==7&&!std::memcmp(out.data(),"abc\0\0de",7));
        OK(streams->remove(vol,file,"alpha"));
        REQUIRE(streams->remove(vol,file,"alpha")==IFS_FS_NOT_FOUND);
        OK(streams->remove(vol,file,"zÊta"));
        OK(c->read(vol,file,0,out.data(),out.size()));REQUIRE(src==out);
    }else{
        auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(mod.api,2);REQUIRE(m);
        IfsFsMetadataV2 meta{};meta.structure_bytes=sizeof meta;
        OK(m->get(vol,file,&meta));REQUIRE((meta.mask&IFS_FS_METADATA_MODE)&&(meta.mode&0777)==0644);
        REQUIRE(c->create(vol,"/dir",IFS_FS_ENTRY_DIRECTORY)==IFS_FS_UNSUPPORTED);
    }
    for(u32 policy:{0u,10u}){
        void* plan=nullptr;u64 moved=0;
        REQUIRE(df->plan(vol,file,11,&plan)!=0&&!plan);
        OK(df->plan(vol,file,policy,&plan));REQUIRE(plan&&df->verify(vol,plan)!=0);
        REQUIRE(c->remove(vol,file)!=0&&df->execute(vol,nullptr,&moved)!=0);
        OK(df->execute(vol,plan,&moved));if(policy)REQUIRE(moved==src.size());
        OK(df->verify(vol,plan));REQUIRE(df->execute(vol,plan,&moved)!=0);
        df->release_plan(vol,plan);REQUIRE(df->verify(vol,plan)!=0);
        std::fill(out.begin(),out.end(),0);OK(c->read(vol,file,0,out.data(),out.size()));REQUIRE(src==out);
        mapping(mod,d,vol,src.data(),src.size());
    }
    char name[32];
    for(int i=0;i<128;i++){
        std::snprintf(name,sizeof name,"/N%03d",i);
        OK(c->create(vol,name,IFS_FS_ENTRY_FILE));
    }
    u64 errors=1;OK(v->check(vol,0,&errors));REQUIRE(!errors);
    u64 fixes=1;OK(df->recover(vol,0,&fixes));REQUIRE(!fixes);
    auto stale=vol;OK(c->unmount(vol));REQUIRE(!d.allocated);
    ro.structure_bytes=IFS_FS_HOST_V2_BASE_BYTES;ro.random_bytes=nullptr;
    writes=d.io.writes;OK(c->mount(&ro,&vol,&info));OK(c->mount(&ro,&other,&info));
    REQUIRE(c->unmount(stale)==IFS_FS_INVALID&&c->remove(vol,file)!=0);
    OK(c->unmount(other));
    for(int i=0;i<128;i++){
        std::snprintf(name,sizeof name,"/N%03d",i);
        Entry e{};e.structure_bytes=sizeof e;
        OK(c->stat(vol,name,&e));REQUIRE(e.type==IFS_FS_ENTRY_FILE);
    }
    OK(c->read(vol,file,0,out.data(),out.size()));REQUIRE(src==out);
    REQUIRE(df->recover(vol,0,&fixes)!=0);OK(c->unmount(vol));REQUIRE(d.io.writes==writes&&!d.allocated);
    auto clean=d.image;
    if(nt){
        // Corrupt the last byte, well beyond both journal restart pages.
        const auto* boot=d.image.data();
        const u64 mirror=get(boot+56,8)*s*boot[13];
        const u64 last=mirror+4*std::max(s,1024u)+(2u<<20)-1;
        REQUIRE(last<d.image.size()&&d.image[last]==255);
        d.image[last]^=1;
        const auto written=d.io.writes;
        OK(c->mount(&h,&vol,&info));
        OK(c->read(vol,file,0,out.data(),out.size()));REQUIRE(src==out);
        void* badplan=nullptr;
        REQUIRE(c->write(vol,file,0,src.data(),4096)==IFS_FS_UNSUPPORTED);
        REQUIRE(c->create(vol,"/REFUSE",IFS_FS_ENTRY_FILE)==IFS_FS_UNSUPPORTED);
        REQUIRE(df->plan(vol,file,10,&badplan)==IFS_FS_UNSUPPORTED&&!badplan);
        OK(c->unmount(vol));REQUIRE(written==d.io.writes&&!d.allocated);
        d.image=clean;
        OK(c->mount(&h,&vol,&info));
        d.fail_read=d.io.reads+1;
        Entry e{};e.structure_bytes=sizeof e;
        REQUIRE(c->stat(vol,file,&e)==IFS_FS_IO_ERROR);
        d.fail_read=0;
        OK(c->stat(vol,file,&e));REQUIRE(e.size_bytes==src.size());
        REQUIRE(c->create(vol,"/HiberFil.Sys",IFS_FS_ENTRY_FILE)==IFS_FS_ACCESS);
        REQUIRE(c->rename(vol,file,"/hiberfil.sys")==IFS_FS_ACCESS);
        OK(c->unmount(vol));REQUIRE(written==d.io.writes&&!d.allocated);
    }
    // Reuse a name and inode after shrink, rename and removal. Positive
    // writable lookups must never obscure a change or leak into a new lease.
    OK(c->mount(&h,&vol,&info));
    Entry entry{};entry.structure_bytes=sizeof entry;
    OK(c->stat(vol,file,&entry));REQUIRE(entry.size_bytes==src.size());
    OK(c->truncate(vol,file,37));
    OK(c->stat(vol,file,&entry));REQUIRE(entry.size_bytes==37);
    OK(c->rename(vol,file,"/MOVED.BIN"));
    REQUIRE(c->stat(vol,file,&entry)==IFS_FS_NOT_FOUND);
    OK(c->stat(vol,"/MOVED.BIN",&entry));REQUIRE(entry.size_bytes==37);
    OK(c->remove(vol,"/MOVED.BIN"));
    REQUIRE(c->stat(vol,"/MOVED.BIN",&entry)==IFS_FS_NOT_FOUND);
    OK(c->create(vol,file,IFS_FS_ENTRY_FILE));OK(c->stat(vol,file,&entry));
    REQUIRE(!entry.size_bytes);OK(c->unmount(vol));REQUIRE(!d.allocated);
    d.image=clean;
    // Force the reservation barrier to fail after its writes. A fresh session
    // must verify ownership before accepting explicit recovery.
    OK(c->mount(&h,&vol,&info));void* plan=nullptr;
    OK(df->plan(vol,file,10,&plan));
    u64 moved=0;d.fail_flush=d.io.flushes+(nt?2:4);
    REQUIRE(df->execute(vol,plan,&moved)!=0&&!moved);df->release_plan(vol,plan);
    REQUIRE(c->unmount(vol)!=0);d.fail_flush=0;
    REQUIRE(c->mount(&ro,&vol,&info)!=0&&!vol);OK(c->mount(&h,&vol,&info));
    REQUIRE(c->read(vol,file,0,out.data(),out.size())!=0);
    auto interrupted=d.image;
    OK(df->recover(vol,0,&fixes));REQUIRE(fixes);
    OK(c->read(vol,file,0,out.data(),out.size()));REQUIRE(src==out);OK(c->unmount(vol));
    d.image=interrupted;OK(c->mount(&h,&vol,&info));
    OK(v->repair(vol,0,&fixes));REQUIRE(fixes);
    OK(v->repair(vol,0,&fixes));REQUIRE(!fixes);
    OK(c->read(vol,file,0,out.data(),out.size()));REQUIRE(src==out);
    OK(c->unmount(vol));REQUIRE(!d.allocated);
    d.image=clean;writes=d.io.writes;
    if(nt){
        auto p=d.image.data();auto mft=get(p+48,8)*s*p[13];REQUIRE(mft+510<d.image.size());
        p[mft+510]^=1;
        REQUIRE(c->mount(&ro,&vol,&info)!=0&&!vol&&d.io.writes==writes);
        OK(c->mount(&h,&vol,&info));
        REQUIRE(c->read(vol,file,0,out.data(),out.size())==IFS_FS_BUSY&&d.io.writes==writes);
        OK(v->repair(vol,0,&fixes));REQUIRE(fixes==1&&d.image==clean);
        OK(c->read(vol,file,0,out.data(),out.size()));REQUIRE(src==out);
        OK(c->unmount(vol));REQUIRE(!d.allocated);
        // A second fault in the surviving LSN prevents reconstruction.
        writes=d.io.writes;d.image[mft+510]^=1;d.image[mft+8]^=1;
    }else d.image[8192+1312]=1;
    REQUIRE(c->mount(&h,&vol,&info)!=0&&!vol&&d.io.writes==writes);
    d.image=clean;OK(c->mount(&h,&vol,&info));
    d.fail_write=d.io.writes+1;
    REQUIRE(c->write(vol,file,0,src.data(),4096)!=0);REQUIRE(c->unmount(vol)!=0&&!d.allocated);
    std::printf("%s %u Contract, partitions, mapping, edits, defrag, recovery, damaged media PASS\n",mod.api->format_id,s);
}
#include "resize.hpp"
static void log_wrap(Driver&d){
    auto c=d.c;
    for(u32 sector:{512u,4096u}){
        Disk disk(sector,32u<<20);auto h=disk.host(),rw=h,ro=disk.host(true);
        h.options_format_id="ntfs";h.options_data="logresident";h.options_bytes=11;
        OK(d.v->format(&h,1,"LOGGED",0));
        Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
        u64 expected=0;
        OK(c->mount(&rw,&v,&info));OK(c->create(v,"/data",IFS_FS_ENTRY_FILE));
        OK(c->write(v,"/data",0,&expected,8));OK(c->unmount(v));
        // The 2 MB LFS 1.1 log has 508 usable pages. Exercise two
        // sequence changes and interrupt each of the nine barriers
        // while the writer is replacing the first data page.
        for(u64 i=1;i<=1100;++i){
            if(i%508==0){
                auto prior=disk.image;
                for(u64 fail=1;fail<=9;++fail){
                    disk.image=prior;OK(c->mount(&h,&v,&info));
                    disk.fail_flush=disk.io.flushes+fail;
                    REQUIRE(c->write(v,"/data",0,&i,8)==IFS_FS_IO_ERROR);
                    REQUIRE(c->unmount(v)==IFS_FS_IO_ERROR);disk.fail_flush=0;
                    OK(c->mount(&rw,&v,&info));u64 done=0;OK(d.v->repair(v,0,&done));OK(c->unmount(v));
                    OK(c->mount(&ro,&v,&info));u64 actual=0;OK(c->read(v,"/data",0,&actual,8));
                    REQUIRE(actual==(fail==1?expected:i));OK(c->unmount(v));
                }
                disk.image=prior;
                std::printf("%u-byte sectors: failed flush recovery at %llu PASS\n",sector,(unsigned long long)i);
            }
            OK(c->mount(&h,&v,&info));OK(c->write(v,"/data",0,&i,8));
            OK(c->unmount(v));expected=i;
            OK(c->mount(&ro,&v,&info));u64 actual=0;OK(c->read(v,"/data",0,&actual,8));
            OK(c->unmount(v));REQUIRE(actual==expected&&!disk.allocated);
        }
        std::printf("1100 committed transactions and cold remounts, sector %u PASS\n",sector);
    }
}
int main(int argc,char**argv){
    REQUIRE(argc==3);
    Driver driver(argv[1],argv[2]);
    for(u32 version:{1u,30u,12u,11u})for(u32 sector:{512u,4096u})
        if(version!=11||sector==512)posix_names(driver,version,sector);
    for(u32 version:{1u,30u})for(u32 sector:{512u,4096u})large_sparse(driver,version,sector);
    // The interface is a menu. Only advertise native operations.
    const u64 groups=IFS_FS_GROUP_BIT(IFS_FS_GROUP_CORE)|IFS_FS_GROUP_BIT(IFS_FS_GROUP_VOLUME)|
        IFS_FS_GROUP_BIT(IFS_FS_GROUP_DEFRAG)|IFS_FS_GROUP_BIT(IFS_FS_GROUP_ALLOCATION)|
        IFS_FS_GROUP_BIT(IFS_FS_GROUP_FORMAT_PROFILE)|IFS_FS_GROUP_BIT(IFS_FS_GROUP_METADATA)|
        IFS_FS_GROUP_BIT(IFS_FS_GROUP_STREAMS)|IFS_FS_GROUP_BIT(IFS_FS_GROUP_HANDLES);
    REQUIRE(driver.api->group_mask==groups);
    for(u32 sector:{512u,4096u}){
        Disk disk(sector,32u<<20);auto h=disk.host();
        h.options_format_id="ntfs";h.options_data="logresident";h.options_bytes=11;
        REQUIRE(driver.v->format(&h,30,"OLD",0)==IFS_FS_UNSUPPORTED);
        REQUIRE(driver.v->format(&h,1,"LARGE",8192)==IFS_FS_UNSUPPORTED&&!disk.io.writes);
        OK(driver.v->format(&h,1,"LOGGED",0));
        log_write(driver,disk);
        log_eof(driver,disk);
        log_allocation(driver,disk);
    }
    for(u32 s:{512u,4096u})for(u32 v:{1u,30u,12u}){
        handle_exchange(driver,s,v);
        Disk links(s,32u<<20);auto host=links.host();OK(driver.v->format(&host,v,"LINKS",0));
        delayed_time(driver,links);
        share_delete(driver,links);
        if(v==1&&s==512)link_ceiling(driver,links);
    }
    REQUIRE(!driver.api->query_group(IFS_FS_GROUP_SNAPSHOTS,2,2));
    REQUIRE(driver.v->resize&&(driver.v->header.capabilities&IFS_FS_VOLUME_RESIZE));
    test_resize(driver);
    log_wrap(driver);
    large_units(driver);
    auto meta_group=driver.api->query_group(IFS_FS_GROUP_METADATA,2,2);
    REQUIRE(meta_group&&meta_group->capabilities==(IFS_FS_META_ALL&~(IFS_FS_META_GET_MODE|IFS_FS_META_SET_MODE)));
    for(u32 sector:{512u,4096u})for(u32 variant:{1u,12u,30u}){
        DefectDisk disk(sector,8ull<<20);auto h=disk.fixture();
        OK(driver.v->format(&h,variant,"Fault",0));exercise_defects(driver,disk,variant);
    }
    maintenance(driver,512,1);maintenance(driver,4096,1);
    if(!std::strcmp(argv[2],"ufs1"))maintenance(driver,512,2);
    auto api=driver.api;
    REQUIRE(!ifs_fs_api_v2_valid(api,"other"));
    for(unsigned i=0;i<=10;i++){
        auto g=ifs_fs_group_v2(api,i);
        REQUIRE(!api->query_group(i,1,1)&&!api->query_group(i,3,4)&&!api->query_group(i,3,1));
        REQUIRE(api->query_group(i,2,2)==g&&api->query_group(i,1,3)==g);
    }
    auto f=(const IfsFsFormatProfileOpsV2*)ifs_fs_group_v2(api,9);
    IfsFsFormatProfileV2 p{};p.structure_bytes=sizeof p;
    REQUIRE(f);OK(f->get_default(&p));REQUIRE(ifs_fs_format_profile_v2_valid(&p));
    for(u32 s:{512u,4096u})for(u32 version:{12u,30u,1u}){
        Disk ids(s,16ull<<20);object_ids(driver,ids,version);
        if(version!=12){
            auto host=ids.host();OK(driver.v->format(&host,version,"Restore",0));
            object_recovery(driver,ids,true);
            OK(driver.v->format(&host,version,"Pages",0));
            object_recovery(driver,ids,true,true);
        }
    }
    for(u32 s:{512u,4096u}){Disk disk(s);native_metadata(driver,disk);}
    early_windows(driver);
    metadata_checkpoint_test(driver);
    nt31_restart(driver);
    for(u32 key:{11u,12u,30u,1u})space_controls(driver,key);
    for(u32 unit:{512u,4096u})for(u32 version:{1u,30u,12u})change_journal(driver,unit,version);
    for(u32 unit:{512u,4096u})for(u32 version:{1u,30u,12u,11u}){
        if(unit==4096&&version==11)continue;
        if(version!=11)owner_quotas(driver,unit,version);
        creator_security(driver,unit,version);historical_values(driver,unit,version);
    }
    for(u32 key:{11u,12u,30u,1u}){Disk sample(512,32u<<20);generated_names(driver,sample,key,false);}
    for(u32 s:{512u,4096u}){run(driver,s);historical_read(driver,s);}
    for(u32 s:{512u,1024u,2048u,4096u})historical_read(driver,s,false,true);
    for(u32 s:{512u,1024u,2048u,4096u})for(u32 variant:{12u,30u,1u}){
        Disk disk(s,8ull<<20);auto h=disk.host();
        OK(driver.v->format(&h,variant,"Mirror",0));mirror_repair(driver,disk,variant);
        boot_repair(driver,disk,variant);
        lost_key(driver,disk);
        windows_names(driver,disk,variant);
        if(variant!=12){
            point_edits(driver,disk);
            mixed_streams(driver,s,variant);
            mixed_streams(driver,s,variant,true);
            relative_links(driver,s,variant);
        }
    }
    for(u32 variant:{11u,12u,30u,1u})for(u32 sector:{512u,4096u})
        if(variant!=11||sector==512)path_limit(driver,variant,sector);
    continuation_history(driver);
    for(u32 s:{512u,1024u,2048u,4096u}){
        bool ufs=!std::strcmp(argv[2],"ufs1");
        Disk d(s,p.minimum_bytes+(ufs?16384:0));auto h=d.host();
        OK(driver.v->format(&h,p.format_variant,"Min",0));
        void* vol=nullptr;Info info{};info.structure_bytes=sizeof info;
        OK(driver.c->mount(&h,&vol,&info));OK(driver.c->unmount(vol));REQUIRE(!d.allocated);
    }
}
