// SPDX-License-Identifier: GPL-3.0-or-later
// Eight arguments: provider, ID, sector, input image, expected payload,
// path on the filesystem, new image path and second payload.
#include "host.hpp"
#include <sys/stat.h>
static std::vector<u8> load(const char* name){
    struct stat st{};
    REQUIRE(!lstat(name,&st)&&S_ISREG(st.st_mode)&&st.st_size>0&&st.st_size<=128*1024*1024);
    FILE* f=std::fopen(name,"rb");REQUIRE(f);
    std::vector<u8> data(st.st_size);
    REQUIRE(std::fread(data.data(),1,data.size(),f)==data.size()&&!std::fclose(f));
    return data;
}
int main(int argc,char**argv){
    REQUIRE(argc==9); Driver driver(argv[1],argv[2]); Disk disk(std::atoi(argv[3]),0);
    disk.image=load(argv[4]);auto original=load(argv[5]),other=load(argv[8]);
    auto c=driver.c;
    Info info{};info.structure_bytes=sizeof info;
    void* vol=nullptr;
    auto check=[&](const char*path,const std::vector<u8>& ref){
        Entry e{};e.structure_bytes=sizeof e;char name[256];e.name=name;e.name_capacity=sizeof name;
        OK(c->stat(vol,path,&e));REQUIRE(e.size_bytes==ref.size());
        std::vector<u8> data(ref.size()); OK(c->read(vol,path,0,data.data(),data.size()));REQUIRE(data==ref);
    };
    auto ro=disk.host(true);auto h=disk.host();
    OK(c->mount(&ro,&vol,&info));check(argv[6],original);OK(c->unmount(vol));REQUIRE(!disk.allocated);
    OK(c->mount(&h,&vol,&info));check(argv[6],original);
    auto streams=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_STREAMS);REQUIRE(streams);
    std::vector<u8> buffer(original.size());u32 got=0;
    OK(streams->read(vol,argv[6],"native",0,buffer.data(),buffer.size(),&got));
    REQUIRE(got==buffer.size()&&buffer==original);
    OK(streams->write(vol,argv[6],"Native",4094,other.data(),4101,&got));REQUIRE(got==4101);
    OK(driver.v->set_label(vol,"Returned"));
    OK(c->create(vol,"/RETURN.BIN",IFS_FS_ENTRY_FILE));
    OK(c->write(vol,"/RETURN.BIN",0,other.data(),other.size()));
    OK(streams->write(vol,"/RETURN.BIN","Reply",0,original.data(),original.size(),&got));
    REQUIRE(got==original.size());
    OK(streams->write(vol,"/RETURN.BIN","Tiny",0,"native-test",11,&got));
    REQUIRE(got==11);
    OK(c->write(vol,argv[6],4094,other.data(),4101));
    std::memcpy(original.data()+4094,other.data(),4101);
    void* plan=nullptr;u64 moved=0;
    OK(driver.df->plan(vol,"/RETURN.BIN",10,&plan));
    OK(driver.df->execute(vol,plan,&moved));REQUIRE(moved==original.size()+other.size()+11);
    OK(driver.df->verify(vol,plan));driver.df->release_plan(vol,plan);
    OK(c->unmount(vol));OK(c->mount(&ro,&vol,&info));
    check(argv[6],original);check("/RETURN.BIN",other);
    u64 errors=1;OK(driver.v->check(vol,0,&errors));REQUIRE(!errors);OK(c->unmount(vol));REQUIRE(!disk.allocated);
    auto out=std::fopen(argv[7],"wbx");REQUIRE(out);
    REQUIRE(std::fwrite(disk.image.data(),1,disk.image.size(),out)==disk.image.size()&&!std::fclose(out));
    std::printf("Common v2 %s %u cross-read, edit, create, check and remount PASS\n",argv[2],disk.sector);
}
