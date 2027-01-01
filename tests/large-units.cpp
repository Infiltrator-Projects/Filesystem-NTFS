// SPDX-License-Identifier: GPL-3.0-or-later
// The Windows job copies each exact partition into a disposable VHD.
#include "host.hpp"
#include "mirror-extended.hpp"
int main(int argc,char**argv){
    REQUIRE(argc==5||argc==6);Driver d(argv[1],"ntfs");
    const bool create=!std::strcmp(argv[2],"create"),native=!std::strcmp(argv[2],"native");
    REQUIRE((create&&argc==5)||native||(!std::strcmp(argv[2],"returned")&&argc==5));
    const u32 unit=std::atoi(argv[3]);REQUIRE(unit==4096||unit==8192||unit==65536||unit==131072||unit==2097152);
    Disk disk(512,128ull<<20);auto h=disk.host(),ro=disk.host(true);auto c=d.c;
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    if(create){
        OK(d.v->format(&h,1,"LARGE",unit));OK(c->mount(&h,&v,&info));
        OK(c->create(v,"/wide",IFS_FS_ENTRY_FILE));OK(c->write(v,"/wide",unit-2,"abcd",4));
        OK(c->unmount(v));
    }else{
        FILE*f=std::fopen(argv[4],"rb");REQUIRE(f);
        REQUIRE(std::fread(disk.image.data(),1,disk.image.size(),f)==disk.image.size()&&
                std::fgetc(f)==EOF&&!std::ferror(f)&&!std::fclose(f));
    }
    if(!create)extended_mirror(d,disk,unit);
    const char*path="/last-virtual-cluster";
    const u64 ceiling=u64(unit)*UINT32_MAX;
    // The native sparse file is opened in whole 64 KiB regions. Keep
    // testing the full driver limit separately, including its first overflow.
    const u64 exchange=ceiling&~u64(65535);
    u64 limit=create||native?ceiling:exchange;
    auto check=[&](const char*tail){
        Entry e{};e.structure_bytes=sizeof e;OK(c->stat(v,path,&e));REQUIRE(e.size_bytes==limit);
        char bytes[8];OK(c->read(v,path,0,bytes,8));REQUIRE(!std::memcmp(bytes,"start\0\0",8));
        for(u64 pos:{u64(unit),limit/2,limit-unit-8}){
            OK(c->read(v,path,pos,bytes,8));for(char x:bytes)REQUIRE(!x);
        }
        OK(c->read(v,path,limit-8,bytes,8));
        for(u32 i=0;i<(tail?5u:8u);i++)REQUIRE(!bytes[i]);
        if(tail)REQUIRE(!std::memcmp(bytes+5,tail,3));
        IfsFsExtentV2 map[16]{};u32 n=0;OK(d.df->map(v,path,0,map,16,&n));
        u64 length=0,occupied=0;
        for(u32 k=0;k<n;k++){
            REQUIRE(map[k].logical_offset==length);length+=map[k].length;
            if(!(map[k].flags&IFS_FS_EXTENT_HOLE))occupied+=map[k].length;
        }
        REQUIRE(length==limit&&occupied==(tail?2ull:1ull)*unit);
        u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
    };
    if(create||native){
        auto meta=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
        OK(c->mount(&h,&v,&info));
        OK(c->create(v,path,IFS_FS_ENTRY_FILE));
        IfsFsMetadataV2 m{};m.structure_bytes=sizeof m;m.mask=IFS_FS_METADATA_ATTRIBUTES;m.attributes=0x220;
        OK(meta->set(v,path,&m));OK(c->write(v,path,0,"start",5));
        OK(c->truncate(v,path,limit));OK(c->write(v,path,limit-3,"end",3));
        OK(c->unmount(v));OK(c->mount(&h,&v,&info));
        check("end");const u64 writes=disk.io.writes;
        REQUIRE(c->truncate(v,path,limit+1)==IFS_FS_NO_SPACE);
        REQUIRE(c->write(v,path,limit,"x",1)==IFS_FS_NO_SPACE&&disk.io.writes==writes);
        std::printf("Driver sparse ceiling %llu and no-write overflow PASS\n",(unsigned long long)ceiling);
        OK(c->truncate(v,path,5));
        limit=exchange;
        OK(c->truncate(v,path,limit));
        OK(c->unmount(v));OK(c->mount(&h,&v,&info));check(nullptr);
        OK(c->write(v,path,limit-3,"end",3));OK(c->unmount(v));
        if(create||argc==6){
            auto f=std::fopen(argv[argc-1],"wbx");REQUIRE(f);
            REQUIRE(std::fwrite(disk.image.data(),1,disk.image.size(),f)==disk.image.size()&&!std::fclose(f));
        }
    }
    if(create)extended_mirror(d,disk,unit);
    std::printf("Checking %s\n",argv[4]);
    OK(c->mount(&ro,&v,&info));REQUIRE(info.block_bytes==unit);
    check(create||native?"end":"END");
    std::printf("Sparse boundary %llu, terminal bytes, holes and cold map PASS\n",(unsigned long long)limit);
    const char*word=create?"abcd":"WXYZ";
    char data[5]{};OK(c->read(v,"/wide",unit-3,data,5));
    REQUIRE(!data[0]&&!std::memcmp(data+1,word,4));
    u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);OK(c->unmount(v));
    REQUIRE(!disk.allocated);std::printf("NTFS %s allocation unit %u PASS\n",argv[2],unit);
}
