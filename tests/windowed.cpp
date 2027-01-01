// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"
#include <unistd.h>
#define SANITISE
#include "../src/volume.hpp"
// Use a sparse temporary backing file so the fixture consumes only the
// actual metadata and user data. All I/O stays inside this file.
struct LargeHost:Disk{
    FILE*f=std::tmpfile();
    static constexpr u64 capacity=(81ull<<30)+4096*37;
    u64 peak=0;
    explicit LargeHost(u32 s):Disk(s,1ull<<20){REQUIRE(f&&!ftruncate(fileno(f),capacity));}
    ~LargeHost(){REQUIRE(!std::fclose(f));}
    Host media(bool ro){
        auto h=host(ro);h.volume_bytes=capacity;
        h.read_at=[](void*ctx,u64 off,void*p,u32 n){
            auto&d=*static_cast<LargeHost*>(static_cast<Disk*>(ctx));
            REQUIRE(off<=capacity&&n<=capacity-off&&n<=d.limit&&off%d.sector==0&&n%d.sector==0);
            if(++d.io.reads==d.fail_read)return -1;
            return pread(fileno(d.f),p,n,off)==n?0:-1;
        };
        if(!ro)h.write_at=[](void*ctx,u64 off,const void*p,u32 n){
            auto&d=*static_cast<LargeHost*>(static_cast<Disk*>(ctx));
            REQUIRE(off<=capacity&&n<=capacity-off&&n<=d.limit&&off%d.sector==0&&n%d.sector==0);
            ++d.io.writes;
            return pwrite(fileno(d.f),p,n,off)==n?0:-1;
        };
        if(ro)h.allocate=[](void*ctx,size_t bytes)->void*{
            auto&d=*static_cast<LargeHost*>(static_cast<Disk*>(ctx));
            if(bytes>d.peak)d.peak=bytes;
            if(bytes>512*1024)return nullptr;
            void*p=std::malloc(bytes);if(p)++d.allocated;return p;
        };
        return h;
    }
};
// Build ordinary and listed tables directly on sparse formatter output.
// The upper run is allocated in NTFS, but has no active FILE records.
static void wide_table(Driver&d,u32 sector,bool split){
    LargeHost disk(sector);auto rw=disk.media(false),ro=disk.media(true);
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;auto c=d.c;
    OK(d.v->format(&rw,1,"WIDE",4096));
    OK(c->mount(&rw,&v,&info));OK(c->create(v,"/sample",IFS_FS_ENTRY_FILE));
    OK(c->write(v,"/sample",0,"live",4));OK(c->unmount(v));
    const u64 map_at=512ull<<20,tail_at=1ull<<30;
    const u64 gap=split?16ull<<20:0;
    const u32 cut=768u<<10;
    const u32 mask_size=(1u<<20)+4096;
    u64 total=0,expected=0;
    {
        fs::Volume vol(rw);OK(vol.open());OK(vol.prepare_writer());
        const auto r=vol.g.R,unit=vol.g.C;
        total=u64(mask_size)*8*r;
        REQUIRE(vol.count==64&&vol.used.size==8&&unit==4096&&vol.active(12));
        std::vector<u8> mask(mask_size);
        std::memcpy(mask.data(),vol.used.p,vol.used.size);
        OK(vol.write(map_at,mask.data(),cut));
        OK(vol.write(map_at+cut+gap,mask.data()+cut,mask_size-cut));
        const u64 first=vol.records.size/unit,blocks=total/unit;
        REQUIRE(fs::bit(vol.bitmap.p,2));
        fs::mark(vol.bitmap.p,2,false);
        auto claim=[&](u64 start,u64 n){
            REQUIRE(start+n<vol.g.mirror);
            for(u64 i=start;i<start+n;++i){
                REQUIRE(!fs::bit(vol.bitmap.p,i));fs::mark(vol.bitmap.p,i,true);
            }
        };
        claim(map_at/unit,cut/unit);claim((map_at+cut+gap)/unit,(mask_size-cut)/unit);
        claim(tail_at/unit,blocks-first);
        OK(vol.transfer(fs::attr(vol.rec(6),fs::stream),0,vol.bitmap.p,vol.bitmap.size,true));
        expected=vol.info.free_bytes-(blocks-first+mask_size/unit-1)*unit;
        const auto base=fs::reference(vol.rec(0)),ext=fs::reference(vol.rec(12));
        std::vector<u8> record(r),extra(r);
        auto b=vol.build_record(record.data(),0,fs::r16(vol.rec(0)+16));
        OK(b.copy(fs::attr(vol.rec(0),fs::standard)));
        u8 list[5*32]{};
        if(split)OK(b.local(fs::attrlist,list,sizeof list));
        OK(b.copy(fs::attr(vol.rec(0),fs::filename)));
        auto name=fs::attr(b.r,fs::filename).value();fs::w64(name+40,total);fs::w64(name+48,total);
        fs::Run runs[2]={{vol.g.mft,first},{tail_at/unit,blocks-first}};
        if(split){
            OK(b.remote(fs::stream,total,unit,runs,1));
            auto data=fs::attr(b.r,fs::stream);fs::w64(data.p+40,total);
            auto e=vol.build_record(extra.data(),12,fs::r16(vol.rec(12)+16),1,0);
            fs::w64(e.r+32,base);
            OK(e.remote(fs::stream,0,unit,runs+1,1));
            auto next=fs::attr(e.r,fs::stream);fs::w64(next.p+16,first);
            fs::w64(next.p+24,blocks-1);fs::w64(next.p+40,0);
            fs::Run parts[]={{map_at/unit,cut/unit},{(map_at+cut+gap)/unit,(mask_size-cut)/unit}};
            OK(e.remote(fs::bits,mask_size,unit,parts,2));
            auto key=fs::attr(b.r,fs::attrlist).value();
            auto add=[&](fs::Attr a,u64 ref){
                fs::w32(key,a.type());fs::w16(key+4,32);key[7]=26;
                fs::w64(key+8,vol.low(a));fs::w64(key+16,ref);
                fs::w16(key+24,fs::r16(a.p+14));key+=32;
            };
            add(fs::attr(b.r,fs::standard),base);add(fs::attr(b.r,fs::filename),base);
            add(data,base);add(next,ext);add(fs::attr(e.r,fs::bits),ext);
            OK(vol.save(12,e.r));
        }else{
            OK(b.remote(fs::stream,total,unit,runs,2));
            OK(b.extent(fs::bits,mask_size,unit,map_at/unit));
        }
        OK(vol.save(0,b.r));OK(vol.flush());
    }
    const auto writes=disk.io.writes;
    REQUIRE(!disk.allocated&&c->mount(&rw,&v,&info)==IFS_FS_UNSUPPORTED&&!v);
    auto limited=ro;
    limited.allocate=[](void*ctx,size_t bytes)->void*{
        if(bytes>64*1024)return nullptr;
        auto p=std::malloc(bytes);if(p)++static_cast<Disk*>(ctx)->allocated;return p;
    };
    REQUIRE(c->mount(&limited,&v,&info)==IFS_FS_NO_MEMORY&&!v&&!disk.allocated);
    auto fail=ro;
    fail.read_at=[](void*ctx,u64 offset,void*out,u32 n){
        auto&host=*static_cast<LargeHost*>(static_cast<Disk*>(ctx));
        const u64 last=map_at+mask_size;
        if((offset<last&&offset+n>=last)||(offset<last+(16u<<20)&&offset+n>=last+(16u<<20)))return -1;
        return pread(fileno(host.f),out,n,offset)==n?0:-1;
    };
    REQUIRE(c->mount(&fail,&v,&info)==IFS_FS_IO_ERROR&&!v&&!disk.allocated);
    // Never truncate a high active slot into a valid-looking low offset.
    for(u64 last:{u64(map_at+UINT32_MAX/(sector==512?1024:4096)/8),map_at+cut+gap,map_at+gap+mask_size-1}){
        u8 high=128;
        REQUIRE(pwrite(fileno(disk.f),&high,1,last)==1);
        REQUIRE(c->mount(&ro,&v,&info)==IFS_FS_UNSUPPORTED&&!v&&!disk.allocated);
        high=0;REQUIRE(pwrite(fileno(disk.f),&high,1,last)==1);
    }
    OK(c->mount(&ro,&v,&info));REQUIRE(info.free_bytes==expected);
    char out[4];OK(c->read(v,"/sample",0,out,4));REQUIRE(!std::memcmp(out,"live",4));
    u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
    OK(c->unmount(v));REQUIRE(!disk.allocated&&disk.io.writes==writes);
    REQUIRE(disk.peak<=512*1024);
    std::printf("NTFS %llu MiB %s MFT, sector %u, 512 KiB ceiling, high bits, failed bitmap read and cold audit PASS\n",
                (unsigned long long)(total>>20),split?"listed":"ordinary",sector);
}
int main(int argc,char**argv){
    REQUIRE(argc==2);
    Driver d(argv[1],"ntfs");const auto c=d.c;
    auto meta=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    for(u32 s:{512u,4096u}){
        for(bool split:{false,true})wide_table(d,s,split);
        LargeHost disk(s);auto rw=disk.media(false),ro=disk.media(true);
        Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
        OK(d.v->format(&rw,1,"Windows",0));OK(c->mount(&rw,&v,&info));
        std::vector<u8> content(65536,'P');
        for(auto path:{"/ordinary","/packed"}){
            OK(c->create(v,path,IFS_FS_ENTRY_FILE));
            OK(c->write(v,path,0,content.data(),content.size()));
        }
        IfsFsMetadataV2 m{};m.structure_bytes=sizeof m;m.mask=IFS_FS_METADATA_ATTRIBUTES;m.attributes=0x820;
        OK(meta->set(v,"/packed",&m));
        OK(d.v->query(v,&info));const auto free=info.free_bytes;
        OK(c->unmount(v));REQUIRE(!disk.allocated);
        auto writes=disk.io.writes;OK(c->mount(&ro,&v,&info));REQUIRE(info.free_bytes==free);
        u32 n=0;IfsFsAllocationRangeV2 ranges[16]{};
        disk.fail_read=disk.io.reads+1;
        REQUIRE(d.space->map(v,0,ranges,16,&n)==IFS_FS_IO_ERROR&&!n);
        disk.fail_read=0;
        u64 cursor=0,seen=0;
        while(cursor<disk.capacity){
            OK(d.space->map(v,cursor,ranges,16,&n));REQUIRE(n&&n<=16);
            for(u32 i=0;i<n;i++){
                auto&r=ranges[i];REQUIRE(r.physical_offset==cursor&&r.length&&r.length<=disk.capacity-cursor);
                cursor+=r.length;if(r.state==IFS_FS_SPACE_FREE)seen+=r.length;
            }
        }
        REQUIRE(seen==free);
        std::vector<u8> out(content.size());
        OK(c->read(v,"/packed",0,out.data(),out.size()));REQUIRE(content==out);
        IfsFsExtentV2 ext[4]{};OK(d.df->map(v,"/ordinary",0,ext,4,&n));REQUIRE(n&&ext[0].physical_offset);
        u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->unmount(v));REQUIRE(!disk.allocated&&writes==disk.io.writes&&disk.peak<=512*1024);
        std::printf("NTFS 81 GiB, sector %u bitmap windows, failed fill retry, map, compressed read and audit, peak request %llu PASS\n",
                    s,(unsigned long long)disk.peak);
    }
}
