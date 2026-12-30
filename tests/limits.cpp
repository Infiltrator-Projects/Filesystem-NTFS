// SPDX-License-Identifier: GPL-3.0-or-later
// Sector-addressed synthetic media. Store only nonzero pages. No disk
// device, giant host file or contiguous 8 PB address space is needed.
#include "host.hpp"
#include <array>
#include <map>
struct Virtual:Disk{
    using Page=std::array<u8,4096>;
    std::map<u64,Page> pages;
    static constexpr u64 maximum=1ull<<53;
    Virtual():Disk(4096,4096){}
    Host media(){
        auto h=host();h.volume_bytes=maximum;
        h.read_at=[](void*ctx,u64 off,void*dst,u32 n){
            auto&d=*static_cast<Virtual*>(ctx);
            REQUIRE(!(off%4096)&&!(n%4096)&&off<=maximum&&n<=maximum-off);
            ++d.io.reads;
            for(u32 k=0;k<n;k+=4096){
                auto it=d.pages.find((off+k)/4096);
                if(it==d.pages.end())std::memset((u8*)dst+k,0,4096);
                else std::memcpy((u8*)dst+k,it->second.data(),4096);
            }
            return 0;
        };
        h.write_at=[](void*ctx,u64 off,const void*src,u32 n){
            auto&d=*static_cast<Virtual*>(ctx);
            REQUIRE(!(off%4096)&&!(n%4096)&&off<=maximum&&n<=maximum-off);
            ++d.io.writes;Page zero{};
            for(u32 k=0;k<n;k+=4096){
                const u8*p=(const u8*)src+k;
                u64 key=(off+k)/4096;
                if(!std::memcmp(p,zero.data(),4096))d.pages.erase(key);
                else std::memcpy(d.pages[key].data(),p,4096);
            }
            return 0;
        };
        return h;
    }
};
int main(int argc,char**argv){
    REQUIRE(argc==2);Driver d(argv[1],"ntfs");auto c=d.c;
    Virtual media;auto h=media.media();
    h.volume_bytes+=4096;
    REQUIRE(d.v->format(&h,1,"OVER",0)==IFS_FS_UNSUPPORTED&&!media.io.writes);
    REQUIRE(d.v->format(&h,1,"OVER",2097152)==IFS_FS_UNSUPPORTED&&!media.io.writes);
    for(u32 power:{48u,53u}){
        media.pages.clear();
        h.volume_bytes=1ull<<power;
        const u32 unit=power==48?65536:2097152;
        if(power==53){
            const auto before=media.io.writes;
            for(u32 early:{12u,30u})REQUIRE(d.v->format(&h,early,"LEGACY",0)==IFS_FS_UNSUPPORTED);
            REQUIRE(d.v->format(&h,1,"SMALL",65536)==IFS_FS_UNSUPPORTED&&media.io.writes==before);
        }
        OK(d.v->format(&h,1,"LARGE",0));REQUIRE(!media.allocated);
        REQUIRE(media.pages.at(0)==media.pages.at(h.volume_bytes/4096-1)&&media.pages.at(0)[13]==(power==48?16:247));
        Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
        OK(c->mount(&h,&v,&info));
        REQUIRE(info.total_bytes==h.volume_bytes-4096&&info.block_bytes==unit);
        OK(c->create(v,"/edge",IFS_FS_ENTRY_FILE));
        std::vector<u8> payload(unit+3,0x4d),result(payload.size());
        OK(c->write(v,"/edge",0,payload.data(),payload.size()));
        OK(c->unmount(v));REQUIRE(!media.allocated);
        OK(c->mount(&h,&v,&info));OK(c->read(v,"/edge",0,result.data(),result.size()));
        REQUIRE(result==payload);
        u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->unmount(v));REQUIRE(!media.allocated);
        std::printf("NTFS virtual %s, 4294967295 clusters, backup, create, write, remount and ownership PASS\n",power==48?"256 TB":"8 PB");
    }
}
