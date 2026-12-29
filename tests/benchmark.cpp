// SPDX-License-Identifier: GPL-3.0-or-later
// Matched, alternating runs. This measures CPU and host callback overhead.
// A simulated durable barrier has no device latency in the memory host.
#include "host.hpp"
static constexpr char file[]="/TEST.BIN";
constexpr char target[]="/MOVE.BIN",barrier[]="/HOLD.BIN";
// Build one shared input. Clone that exact fragmented image for both drivers.
static std::vector<u8> prepare(Driver& builder,Disk& disk){
    auto h=disk.host();void* vol=nullptr;Info info{};info.structure_bytes=sizeof info;
    OK(builder.v->format(&h,1,"Move",0));auto c=builder.c;
    OK(c->mount(&h,&vol,&info));
    OK(c->create(vol,target,IFS_FS_ENTRY_FILE));OK(c->create(vol,barrier,IFS_FS_ENTRY_FILE));
    u8 block[65536];
    for(int i=0;i<8;i++){
        std::memset(block,7+i,sizeof block);OK(c->write(vol,target,i*sizeof block,block,sizeof block));
        std::memset(block,104+i,sizeof block);OK(c->write(vol,barrier,i*sizeof block,block,sizeof block));
    }
    OK(c->unmount(vol));REQUIRE(!disk.allocated);
    return disk.image;
}
static void run(const std::vector<u8>& fixture,Driver& engine,Disk& disk,int round,const char* build){
    auto c=engine.c;auto v=engine.v;
    auto h=disk.host();
    std::fill(disk.image.begin(),disk.image.end(),0);
    auto report=[&](const char* task,int reps,u64 elapsed,Counts io){
        if(round)std::printf("%s,%s,%u,%d,%s,%d,%.3f,%lu,%lu,%lu,%lu\n",
            engine.api->format_id,build,disk.sector,round,task,reps,
            double(elapsed)/reps,io.reads,io.writes,io.bytes,io.flushes);
    };
    auto measure=[&](const char* task,int reps,auto work){
        disk.io={};
        auto start=tick(CLOCK_MONOTONIC);
        for(int i=0;i<reps;i++)work(i);
        auto elapsed=tick(CLOCK_MONOTONIC)-start;
        report(task,reps,elapsed,disk.io);
        return elapsed;
    };
    auto add=[](Counts a,Counts b){
        return Counts{a.reads+b.reads,a.writes+b.writes,a.bytes+b.bytes,a.flushes+b.flushes};
    };
    void* vol=nullptr;
    Info info{};info.structure_bytes=sizeof info;
    Entry entry{};entry.structure_bytes=sizeof entry;
    char name[256];entry.name=name;entry.name_capacity=sizeof name;
    u8 src[65536],dst[sizeof src];
    for(u32 i=0;i<sizeof src;i++)src[i]=u8(i*19+i/23+round);
    measure("format",1,[&](int){OK(v->format(&h,1,"Review",0));});
    measure("probe",128,[&](int){u32 variant=0;OK(c->probe(&h,&variant));REQUIRE(variant==1);});
    auto opening=measure("mount_rw",1,[&](int){OK(c->mount(&h,&vol,&info));});
    Counts open_io=disk.io;
    opening+=measure("create",1,[&](int){OK(c->create(vol,file,IFS_FS_ENTRY_FILE));});
    report("mount_create",1,opening,add(open_io,disk.io));
    measure("write_64k",1,[&](int){OK(c->write(vol,file,0,src,sizeof src));});
    OK(c->stat(vol,file,&entry)); REQUIRE(entry.size_bytes==sizeof src);
    OK(c->read(vol,file,0,dst,sizeof dst)); REQUIRE(!std::memcmp(src,dst,sizeof src));
    measure("stat",256,[&](int){OK(c->stat(vol,file,&entry));REQUIRE(entry.size_bytes==sizeof src);});
    measure("read_4k",256,[&](int i){u32 at=(i%16)*4096;OK(c->read(vol,file,at,dst+at,4096));});
    REQUIRE(!std::memcmp(src,dst,sizeof src));
    measure("overwrite_4k_stat",16,[&](int i){
        u32 at=i*4096;
        src[at]^=0x5a;src[at+4095]^=0x55;
        OK(c->write(vol,file,at,src+at,4096));OK(c->stat(vol,file,&entry));
    });
    measure("unmount",1,[&](int){OK(c->unmount(vol));});
    auto ro=disk.host(true);
    auto boot=measure("mount_ro",1,[&](int){OK(c->mount(&ro,&vol,&info));});
    std::memset(dst,0,sizeof dst);
    auto begin=tick(CLOCK_MONOTONIC);
    OK(c->read(vol,file,0,dst,sizeof dst));
    report("mount_read_64k",1,boot+(tick(CLOCK_MONOTONIC)-begin),disk.io);
    REQUIRE(!std::memcmp(src,dst,sizeof src));
    OK(c->unmount(vol));REQUIRE(!disk.allocated);

    disk.image=fixture;
    disk.io={};begin=tick(CLOCK_MONOTONIC);
    OK(c->mount(&h,&vol,&info));
    auto extent_count=[&]{
        u64 offset=0,end=0,first=0;u32 extent_count=0;
        for(;;){
            IfsFsExtentV2 runs[32]{};u32 count=0;
            int rc=engine.df->map(vol,target,first,runs,32,&count);
            if(rc==IFS_FS_END){REQUIRE(!count);break;}
            REQUIRE(!rc&&count&&count<=32);
            for(u32 j=0;j<count;j++){
                auto r=runs[j];REQUIRE(!r.flags&&r.logical_offset==offset&&r.length);
                if(!offset||r.physical_offset!=end)++extent_count;
                offset+=r.length;end=r.physical_offset+r.length;
                REQUIRE(offset<=8*sizeof src);
            }
            first+=count;
        }
        REQUIRE(offset==8*sizeof src);
        return extent_count;
    };
    REQUIRE(extent_count()>=2);
    void* plan=nullptr;u64 moved=0;
    auto prep=tick(CLOCK_MONOTONIC)-begin;auto prep_io=disk.io;
    auto move=measure("defrag_512k",1,[&](int){
        OK(engine.df->plan(vol,target,10,&plan));REQUIRE(plan);
        OK(engine.df->execute(vol,plan,&moved));REQUIRE(moved);
        OK(engine.df->verify(vol,plan));engine.df->release_plan(vol,plan);
    });
    begin=tick(CLOCK_MONOTONIC);
    OK(c->unmount(vol));
    report("defrag_session",1,prep+move+(tick(CLOCK_MONOTONIC)-begin),add(prep_io,disk.io));
    OK(c->mount(&ro,&vol,&info));
    REQUIRE(extent_count()==1);
    for(const char* path:{target,barrier})for(int i=0;i<8;i++){
        std::memset(dst,0,sizeof dst);std::memset(src,(path==target?7:104)+i,sizeof src);
        OK(c->read(vol,path,i*sizeof src,dst,sizeof dst));REQUIRE(!std::memcmp(src,dst,sizeof src));
    }
    OK(c->unmount(vol));REQUIRE(!disk.allocated);
}
static void exchange(Driver& first,Driver& second,Disk& disk){
    auto h=disk.host();void* vol=nullptr;
    Info info{};info.structure_bytes=sizeof info;
    std::fill(disk.image.begin(),disk.image.end(),0);
    OK(first.v->format(&h,1,"Pair",0));
    OK(first.c->mount(&h,&vol,&info));
    OK(first.c->create(vol,file,IFS_FS_ENTRY_FILE));
    u8 expected[8193],seen[sizeof expected];
    for(u32 i=0;i<sizeof expected;i++)expected[i]=u8(7*i+i/11);
    OK(first.c->write(vol,file,0,expected,sizeof expected));
    OK(first.c->unmount(vol));
    OK(second.c->mount(&h,&vol,&info));
    OK(second.c->read(vol,file,0,seen,sizeof seen));
    REQUIRE(!std::memcmp(expected,seen,sizeof seen));
    std::memset(expected+4093,0xd1,1031);
    OK(second.c->write(vol,file,4093,expected+4093,1031));
    OK(second.c->create(vol,"/OTHER.BIN",IFS_FS_ENTRY_FILE));
    OK(second.c->write(vol,"/OTHER.BIN",0,expected,512));
    OK(second.c->unmount(vol));
    auto ro=disk.host(true);
    OK(first.c->mount(&ro,&vol,&info));
    std::memset(seen,0,sizeof seen);
    OK(first.c->read(vol,file,0,seen,sizeof seen));
    REQUIRE(!std::memcmp(expected,seen,sizeof seen));
    std::memset(seen,0,sizeof seen);
    OK(first.c->read(vol,"/OTHER.BIN",0,seen,512));
    REQUIRE(!std::memcmp(expected,seen,512));
    OK(first.c->unmount(vol));REQUIRE(!disk.allocated);
}
int main(int argc,char** argv){
    REQUIRE(argc==4||argc==5);
    Driver previous(argv[1],argv[3]),candidate(argv[2],argv[3]);
    std::puts("format,version,sector,round,operation,repetitions,ns_per_operation,reads,writes,bytes_written,flushes");
    for(u32 s:{512u,4096u}){
        Disk disk(s);
        if(argc==5&&std::strcmp(argv[4],"exchange")==0){
            exchange(previous,candidate,disk);exchange(candidate,previous,disk);
            std::fprintf(stderr,"%s bidirectional edits %u PASS\n",argv[3],s);
            continue;
        }
        auto fixture=prepare(candidate,disk);
        if(argc==5){
            // With an earlier candidate, balance every ordering of all
            // three drivers, using the same fragmented fixture throughout.
            Driver initial(argv[4],argv[3]);
            Driver* drivers[]={&previous,&initial,&candidate};
            const char* tags[]={"release","initial","private"};
            constexpr int order[6][3]={{0,1,2},{1,2,0},{2,0,1},{2,1,0},{0,2,1},{1,0,2}};
            for(int i=0;i<=18;i++)for(int j:order[i%6])
                run(fixture,*drivers[j],disk,i,tags[j]);
            continue;
        }
        for(int i=0;i<=11;i++){
            if(i%2==0)run(fixture,previous,disk,i,"release");
            run(fixture,candidate,disk,i,"private");
            if(i%2!=0)run(fixture,previous,disk,i,"release");
        }
    }
}
