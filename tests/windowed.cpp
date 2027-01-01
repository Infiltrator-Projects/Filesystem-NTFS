// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"
#include <unistd.h>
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
int main(int argc,char**argv){
    REQUIRE(argc==2);
    Driver d(argv[1],"ntfs");const auto c=d.c;
    auto meta=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    for(u32 s:{512u,4096u}){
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
