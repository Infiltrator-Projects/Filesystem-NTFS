// SPDX-License-Identifier: GPL-3.0-or-later
// Optional hosted regression for the first type-07 partition of dynamic VHDs.
// The image is never writable. All overlay sectors die with the test host.
#include "host.hpp"
#include <array>
#include <map>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>

struct Vhd final:Disk {
    int fd;
    u64 partition=0,sectors=0,block=0,table=0,length=0,total=0;
    std::map<u64,std::array<u8,512>> edits;
    static u32 big(const u8*p){
        return u32(p[0])<<24|u32(p[1])<<16|u32(p[2])<<8|p[3];
    }
    static u64 wide(const u8*p){return u64(big(p))<<32|big(p+4);}
    static u32 little(const u8*p){
        return u32(p[3])<<24|u32(p[2])<<16|u32(p[1])<<8|p[0];
    }
    void load(u64 off,void*p,u32 n)const{
        REQUIRE(off<=length&&n<=length-off&&pread(fd,p,n,off)==n);
    }
    static bool checksum(const u8*p,u32 size,u32 index){
        u32 sum=0;
        for(u32 j=0;j<size;j++)if(j<index||j>=index+4)sum+=p[j];
        return ~sum==big(p+index);
    }
    void get(u64 sector,u8*p)const{
        REQUIRE(sector<total);
        auto it=edits.find(sector);
        if(it!=edits.end()){std::memcpy(p,it->second.data(),512);return;}
        u8 x[4];load(table+4*(sector/block),x,4);
        u64 start=big(x);
        const auto within=sector%block;
        if(start!=0xffffffff){
            u8 flag;load(start*512+within/8,&flag,1);
            if(flag&(128u>>(within%8))){
                load((start+((block+4095)/4096)+within)*512,p,512);return;
            }
        }
        std::memset(p,0,512);
    }
    explicit Vhd(const char*name):Disk(512,512){
        fd=open(name,O_RDONLY|O_NOFOLLOW); REQUIRE(fd>=0);
        struct stat st{}; REQUIRE(!fstat(fd,&st)&&S_ISREG(st.st_mode)&&st.st_size>=2048);
        length=st.st_size;
        u8 x[1024];load(length-512,x,512);
        REQUIRE(!std::memcmp(x,"conectix",8)&&big(x+60)==3&&checksum(x,512,64));
        total=wide(x+48)/512;REQUIRE(total&&wide(x+48)%512==0);
        load(wide(x+16),x,1024);
        REQUIRE(!std::memcmp(x,"cxsparse",8)&&checksum(x,1024,36));
        block=big(x+32)/512;table=wide(x+16);
        REQUIRE(block&&!(block&(block-1))&&!(big(x+32)%512));
        const u64 entries=big(x+28);
        REQUIRE((total+block-1)/block<=entries&&table<=length&&entries*4<=length-table);
        get(0,x);partition=little(x+454);sectors=little(x+458);
        REQUIRE(x[510]==85&&x[511]==170&&x[450]==7&&partition&&sectors&&partition+sectors<=total);
    }
    ~Vhd(){close(fd);}
    void bounds(u64 off,u32 n)const{
        REQUIRE(n&&n<=limit&&!(off%512)&&!(n%512)&&off<=sectors*512&&n<=sectors*512-off);
    }
    Host runtime(bool ro){
        auto h=host(ro);h.volume_bytes=sectors*512;
        h.read_at=[](void*ctx,u64 off,void*p,u32 n){
            auto&t=*static_cast<Vhd*>(static_cast<Disk*>(ctx));t.bounds(off,n);
            for(u32 j=0;j<n;j+=512)t.get(t.partition+(off+j)/512,(u8*)p+j);
            return 0;
        };
        if(!ro)h.write_at=[](void*ctx,u64 off,const void*p,u32 n){
            auto&t=*static_cast<Vhd*>(static_cast<Disk*>(ctx));t.bounds(off,n);
            if(++t.io.writes==t.fail_write)return -1;
            for(u32 j=0;j<n;j+=512)
                std::memcpy(t.edits[t.partition+(off+j)/512].data(),(const u8*)p+j,512);
            return 0;
        };
        REQUIRE(ifs_fs_host_v2_valid(&h));return h;
    }
};
int main(int argc,char**argv){
    REQUIRE(argc==5);
    Driver d(argv[1],"ntfs");auto c=d.c;
    Vhd disk(argv[2]);auto ro=disk.runtime(true),rw=disk.runtime(false);
    u32 id=0;OK(c->probe(&ro,&id));REQUIRE(id==std::strtoul(argv[3],nullptr,10));
    Info info{sizeof(Info)};void*v=nullptr;
    if(!std::strcmp(argv[4],"guard")){
        for(auto h:{&ro,&rw}){
            REQUIRE(c->mount(h,&v,&info)==IFS_FS_UNSUPPORTED&&!v);
            REQUIRE(disk.edits.empty()&&!disk.allocated);
        }
        std::printf("NTFS %u guarded both mounts with no writes PASS\n",id);return 0;
    }
    const bool redo=!std::strcmp(argv[4],"recover");
    if(redo){
        REQUIRE(c->mount(&ro,&v,&info)==IFS_FS_BUSY&&!v&&disk.edits.empty());
        OK(c->mount(&rw,&v,&info));REQUIRE(disk.edits.empty());
        Entry locked{sizeof(Entry)};REQUIRE(c->stat(v,"/",&locked)==IFS_FS_BUSY);
        u64 fixed=0;OK(d.v->repair(v,0,&fixed));REQUIRE(fixed==1);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
        const auto expected=disk.edits;
        const auto writes=disk.io.writes,flushes=disk.io.flushes;
        REQUIRE(writes>=4&&flushes>=4);
        for(u64 step=1;step<=writes+flushes;step++){
            disk.edits.clear();OK(c->mount(&rw,&v,&info));
            if(step<=writes)disk.fail_write=disk.io.writes+step;
            else disk.fail_flush=disk.io.flushes+step-writes;
            REQUIRE(d.v->repair(v,0,&fixed)==IFS_FS_IO_ERROR&&!fixed);
            REQUIRE(c->unmount(v)==IFS_FS_IO_ERROR&&!disk.allocated);
            disk.fail_write=disk.fail_flush=0;
            OK(c->mount(&rw,&v,&info));OK(d.v->repair(v,0,&fixed));OK(c->unmount(v));
            REQUIRE(expected==disk.edits&&!disk.allocated);
        }
        std::printf("Recovered one committed size update, %llu cold interruptions PASS\n",
            (unsigned long long)(writes+flushes));
    }else REQUIRE(!std::strcmp(argv[4],"exchange"));
    auto meta=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    auto ads=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_STREAMS);
    REQUIRE(meta&&ads);
    auto mount=[&](Host&h){
        v=nullptr;OK(c->mount(&h,&v,&info));REQUIRE(v&&info.variant==id);
        Entry e{sizeof(Entry)};OK(c->stat(v,"/",&e));
    };
    auto finish=[&](){
        u64 issues=0;OK(d.v->check(v,0,&issues));REQUIRE(!issues);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    };
    const char*file="/ifs-archive-001",*next="/ifs-archive-002",*link="/ifs-archive-003";
    Entry entry{sizeof(Entry)};
    auto absent=[&](){for(auto p:{file,next,link})REQUIRE(c->stat(v,p,&entry)==IFS_FS_NOT_FOUND);};
    const auto recovered=disk.edits;
    mount(ro);absent();finish();REQUIRE(disk.edits==recovered);
    std::vector<u8> payload(32771),out(payload.size());
    for(u32 i=0;i<payload.size();i++)payload[i]=u8(i*43+17);
    u32 n=0;
    mount(rw);absent();
    OK(c->create(v,file,IFS_FS_ENTRY_FILE));
    OK(c->write(v,file,0,payload.data(),payload.size()));
    OK(ads->write(v,file,"marker",0,"echo",4,&n));REQUIRE(n==4);
    OK(meta->hardlink(v,file,link));OK(c->rename(v,file,next));finish();
    mount(ro);
    for(auto p:{next,link}){
        OK(c->stat(v,p,&entry));REQUIRE(entry.size_bytes==payload.size());
        OK(c->read(v,p,0,out.data(),out.size()));REQUIRE(out==payload);
        OK(ads->read(v,p,"marker",0,out.data(),4,&n));REQUIRE(n==4&&!std::memcmp(out.data(),"echo",4));
    }
    finish();mount(rw);
    OK(c->remove(v,next));OK(c->truncate(v,link,73));finish();
    mount(ro);OK(c->stat(v,link,&entry));REQUIRE(entry.size_bytes==73);
    OK(c->read(v,link,0,out.data(),73));REQUIRE(!std::memcmp(out.data(),payload.data(),73));
    finish();mount(rw);OK(c->remove(v,link));finish();mount(ro);absent();finish();
    REQUIRE(!disk.edits.empty()&&disk.io.flushes);
    std::printf("NTFS %u cold exchange and cleanup PASS, %zu overlay sectors\n",id,disk.edits.size());
}
