// SPDX-License-Identifier: GPL-3.0-or-later
// Populate a full mapping list in a disposable journal using a record
// emitted by the driver. The module under test performs every append.
#include "host.hpp"
#define SANITISE
#include "../src/volume.hpp"
static void exercise(Driver&d,u32 sector,u32 variant,u32 prefix){
    Disk disk(sector,32u<<20);auto h=disk.host(),ro=disk.host(true);auto c=d.c;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    auto ads=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_STREAMS);
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    const char*control="system.ntfs_usn_journal";u64 params[]={16u<<20,1u<<20};
    OK(d.v->format(&h,variant,"PACKED",0));OK(c->mount(&h,&v,&info));
    OK(m->set_xattr(v,"/",control,params,16,0));
    OK(c->create(v,"/x",IFS_FS_ENTRY_FILE));OK(c->unmount(v));
    constexpr u32 unit=4096;
    const u64 low=u64(prefix)*unit;
    u64 serial=0,tail=0;
    std::vector<u8> original;
    {
        fs::Volume vol(h);OK(vol.open());OK(vol.prepare_writer());
        fs::Volume::Journal journal;
        const auto id=vol.journal_slot;OK(vol.load_journal(id,journal));
        REQUIRE(vol.g.C==unit&&journal.tail==64);
        serial=journal.serial;u8 sample[64];OK(vol.transfer(journal.data,0,sample,64));
        REQUIRE(fs::r32(sample)==64);
        fs::Volume::EditSet t;OK(t.prepare(vol));OK(t.add(vol,id));
        const auto old=vol.rec(id);std::vector<fs::Run> runs;
        if(prefix)runs.push_back({0,prefix});
        u32 count=0;
        for(u32 k=64;k+1<vol.g.clusters&&runs.size()<1600;k+=2){
            if(!fs::bit(t.map.p,k))runs.push_back({k,1});
        }
        auto build=[&](u32 n){
            auto b=vol.build_record(t.record(0),id,fs::r16(old+16),fs::r16(old+22));
            return fs::visit(old,vol.g.R,[&](fs::Attr a){
                if(a.p==journal.data.p)
                    return b.remote(fs::stream,low+u64(n)*unit,unit,runs.data(),n+bool(prefix),"$J",false,0x8000,4);
                return b.copy(a);
            });
        };
        while(count+bool(prefix)<runs.size()&&build(count+1)==0)++count;
        REQUIRE(count>64&&count+bool(prefix)<runs.size());OK(build(count));
        auto max=fs::attr(t.record(0),fs::stream,"$Max");REQUIRE(max&&!max.remote());
        fs::w64(max.value()+24,low);tail=low+u64(count)*unit;
        original.resize(count*unit);
        for(u32 k=0;k<count;k++){
            const auto at=runs[k+bool(prefix)].at;fs::mark(t.map.p,at,true);
            auto page=original.data()+k*unit;
            for(u32 j=0;j<unit;j+=64){
                std::memcpy(page+j,sample,64);fs::w64(page+j+24,low+u64(k)*unit+j);
            }
            OK(vol.write(at*unit,page,unit));
        }
        OK(vol.retire(journal.data,t.retired.p));OK(vol.commit(t,false,true));
    }
    REQUIRE(!disk.allocated);
    auto verify=[&](bool appended){
        OK(c->mount(&ro,&v,&info));u64 journal[7]{};u32 n=0;
        OK(m->get_xattr(v,"/",control,journal,sizeof journal,&n));
        REQUIRE(journal[0]==serial&&journal[1]==low&&journal[2]==tail+(appended?64:0));
        u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        std::vector<u8> observed(original.size());
        OK(ads->read(v,"/$Extend/$UsnJrnl","$J",low,observed.data(),observed.size(),&n));
        REQUIRE(n==observed.size()&&observed==original);
        if(prefix){
            u8 zero[16];OK(ads->read(v,"/$Extend/$UsnJrnl","$J",low-16,zero,16,&n));
            REQUIRE(n==16);for(auto x:zero)REQUIRE(!x);
        }
        Entry e{};e.structure_bytes=sizeof e;
        REQUIRE(c->stat(v,"/y",&e)==(appended?0:IFS_FS_NOT_FOUND));
        if(appended){
            char key[72];std::snprintf(key,sizeof key,"system.ntfs_usn_records.%llu",(unsigned long long)tail);
            u8 entry[72];OK(m->get_xattr(v,"/",key,entry,sizeof entry,&n));
            REQUIRE(n==72&&fs::r64(entry)==tail+64&&fs::r64(entry+32)==tail&&entry[68]=='y');
        }
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    };
    verify(false);const auto saved=disk.image;
    OK(c->mount(&h,&v,&info));disk.io={};
    OK(c->create(v,"/y",IFS_FS_ENTRY_FILE));const auto cost=disk.io;
    OK(c->unmount(v));verify(true);
    REQUIRE(cost.writes&&cost.flushes);
    for(u32 mode:{0u,1u,2u})for(u64 j=1;j<=(mode==2?cost.flushes:cost.writes);j++){
        disk.image=saved;auto trial=h;
        if(mode==1)trial.write_at=[](void*ctx,u64 off,const void*buf,u32 bytes){
            auto&store=*static_cast<Disk*>(ctx);REQUIRE(store.valid(off,bytes));
            const bool cut=++store.io.writes==store.fail_write;
            std::memcpy(store.image.data()+off,buf,cut?bytes/2:bytes);return cut?-1:0;
        };
        OK(c->mount(&trial,&v,&info));disk.io={};
        (mode==2?disk.fail_flush:disk.fail_write)=j;
        REQUIRE(c->create(v,"/y",IFS_FS_ENTRY_FILE)==IFS_FS_IO_ERROR);
        disk.fail_flush=disk.fail_write=0;
        const int rc=c->unmount(v);REQUIRE(!rc||rc==IFS_FS_IO_ERROR);
        verify(false);
    }
    std::printf("NTFS %u sector %u compacted %zu-run journal with %u sparse prefix blocks, %llu interruptions PASS\n",
        variant,sector,original.size()/unit,prefix,(unsigned long long)(2*cost.writes+cost.flushes));
}
int main(int argc,char**argv){
    REQUIRE(argc==2);Driver d(argv[1],"ntfs");
    for(u32 s:{512u,4096u})for(u32 version:{1u,30u})for(u32 prefix:{0u,128u})exercise(d,s,version,prefix);
}
