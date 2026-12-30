// SPDX-License-Identifier: GPL-3.0-or-later
// Build a valid large MFT and a directory in one batch for the fixture.
// All subsequent accesses and mutations use the actual released module.
#include "host.hpp"
#define SANITISE
#include "../src/volume.hpp"
static u32 count=32768,page=4096;
static void path_at(char*out,u32 n){
    std::snprintf(out,266,"/many/%0*u",page<2048?12:255,n);
}
static void populate(Disk&disk){
    auto h=disk.host();
    fs::Volume v(h);OK(v.open());OK(v.prepare_writer());
    fs::Node parent;OK(v.find("/many",parent));
    const u32 dir=parent.id;
    OK(v.grow_mft(count));
    fs::Volume::EditSet t;OK(t.prepare(v));
    fs::Volume::Keys keys;
    const auto when=fs::stamp(h);
    u32 slot=dir;
    for(u32 i=0;i<count;i++){
        ++slot;REQUIRE(slot<v.count&&!v.active(slot));
        char path[266];path_at(path,i);
        auto b=v.build_record(v.rec(slot),slot,1);
        OK(fs::attributes(b,when,32,257));
        OK(fs::file_name(b,fs::reference(v.rec(dir)),path+6,32,when,4,8,0));
        OK(b.local(fs::stream,&i,4));
        OK(v.insert(keys,fs::reference(b.r),fs::attr(b.r,fs::filename).value()));
        OK(v.save(slot,b.r));fs::mark(t.mft_bits.p,slot,true);
    }
    OK(t.add(v,dir));auto old=v.rec(dir);
    auto b=v.build_record(t.record(0),dir,fs::r16(old+16),3,1);
    OK(fs::visit(old,v.g.R,[&](fs::Attr a){return a.type()==fs::rootkey?fs::ok:b.copy(a);}));
    fs::Buffer pages;u32 blocks=0;
    v.directory_page=page;
    OK(v.index(b,keys,pages,blocks,true));REQUIRE(blocks>1);
    OK(v.stage_index(t,b,pages,blocks));
    if(count==32768)REQUIRE(blocks>4096&&fs::attr(b.r,fs::bits,"$I30").remote());
    OK(v.commit(t));
    std::printf("%u names over %u INDX pages of %u bytes\n",count,blocks,page);
}
static void exercise(char**argv,bool output){
    Disk disk(512,(count==32768?160ull:32ull)<<20);auto h=disk.host(),ro=disk.host(true);
    Driver d(argv[1],"ntfs");auto c=d.c;OK(d.v->format(&h,1,"LARGE",0));
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    OK(c->mount(&h,&v,&info));OK(c->create(v,"/many",IFS_FS_ENTRY_DIRECTORY));OK(c->unmount(v));
    populate(disk);REQUIRE(!disk.allocated);
    OK(c->mount(&h,&v,&info));
    char path[266];u32 value=0;
    for(auto i:{0u,count/2-1,count/2,count-1}){
        path_at(path,i);OK(c->read(v,path,0,&value,4));REQUIRE(value==i);
    }
    path_at(path,count/2);OK(c->rename(v,path,"/many/renamed"));
    path_at(path,0);OK(c->remove(v,path));
    OK(c->create(v,"/many/added",IFS_FS_ENTRY_FILE));
    OK(c->write(v,"/many/added",0,"present",7));OK(c->unmount(v));
    OK(c->mount(&ro,&v,&info));
    OK(c->read(v,"/many/renamed",0,&value,4));REQUIRE(value==count/2);
    char sample[7];OK(c->read(v,"/many/added",0,sample,7));REQUIRE(!std::memcmp(sample,"present",7));
    Entry entry{};entry.structure_bytes=sizeof entry;entry.name=path;entry.name_capacity=sizeof path;
    OK(c->directory_entry(v,"/many",count-1,&entry));REQUIRE(!std::strcmp(path,"renamed"));
    REQUIRE(c->directory_entry(v,"/many",count,&entry)==IFS_FS_END);
    u64 errors=0;OK(d.v->check(v,0,&errors));REQUIRE(!errors);OK(c->unmount(v));REQUIRE(!disk.allocated);
    {
        fs::Volume check(ro);OK(check.open());fs::Node folder;OK(check.find("/many",folder));
        auto root=check.logical_attr(folder.id,fs::rootkey,"$I30");
        REQUIRE(root&&!root.remote()&&fs::r32(root.value()+8)==page);
        REQUIRE(fs::r32(check.logical_attr(5,fs::rootkey,"$I30").value()+8)==4096);
    }
    REQUIRE(!disk.allocated);
    if(output){
        auto fp=std::fopen(argv[2],"wbx");REQUIRE(fp);
        REQUIRE(std::fwrite(disk.image.data(),1,disk.image.size(),fp)==disk.image.size()&&!std::fclose(fp));
    }
}
int main(int argc,char**argv){
    REQUIRE(argc==2||argc==3);
    exercise(argv,argc==3);
    count=384;
    for(page=512;page<=65536;page*=2)exercise(argv,false);
    std::puts("NTFS 32768-name index and 512 to 65536 byte pages, rename, unlink, create, write and cold remount PASS");
}
