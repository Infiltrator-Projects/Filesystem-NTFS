// SPDX-License-Identifier: GPL-3.0-or-later
// Test-only, single 128 MiB partition exchanged with the Windows job.
#include "sparse.hpp"
#include "encoding.hpp"
#include "listed.hpp"
#include "security.hpp"
#include "deep.hpp"
#include "replay.hpp"
int main(int argc,char**argv){
    REQUIRE(argc==4||argc==5||argc==6);
    Driver driver(argv[1],"ntfs");Disk disk(512,128ull<<20);
    auto c=driver.c;
    auto a=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_STREAMS);
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_METADATA);
    REQUIRE(a&&m&&m->hardlink);u32 count=0;
    Info info{};info.structure_bytes=sizeof info;void* v=nullptr;
    const char*path="/lab/proof.bin";
    if(!std::strcmp(argv[2],"create")){
        auto h=disk.host();OK(driver.v->format(&h,1,"COMMON",0));OK(c->mount(&h,&v,&info));
        OK(c->create(v,"/dir",IFS_FS_ENTRY_DIRECTORY));
        OK(c->create(v,"/dir/proof.bin",IFS_FS_ENTRY_FILE));
        OK(c->write(v,"/dir/proof.bin",0,"provider",8));
        OK(c->rename(v,"/dir","/lab"));
        OK(a->write(v,path,"test",0,"named",5,&count));REQUIRE(count==5);
        OK(c->create(v,"/lab/source",IFS_FS_ENTRY_FILE));
        OK(c->write(v,"/lab/source",0,"source",6));
        OK(m->hardlink(v,"/lab/source","/alias"));
        OK(c->unmount(v));
        auto f=std::fopen(argv[3],"wbx");REQUIRE(f);
        REQUIRE(std::fwrite(disk.image.data(),1,disk.image.size(),f)==disk.image.size()&&!std::fclose(f));
    }else{
        auto f=std::fopen(argv[3],"rb");REQUIRE(f);
        REQUIRE(std::fread(disk.image.data(),1,disk.image.size(),f)==disk.image.size()&&
                std::fgetc(f)==EOF&&!std::ferror(f)&&!std::fclose(f));
    }
    auto ro=disk.host(true);OK(c->mount(&ro,&v,&info));
    bool returned=!std::strcmp(argv[2],"returned");
    const char*main=returned?"windows!":"provider";
    char buf[16]{};
    OK(c->read(v,path,0,buf,8));REQUIRE(!std::memcmp(buf,main,8));
    OK(a->read(v,path,"test",0,buf,sizeof buf,&count));
    REQUIRE(count==5&&!std::memcmp(buf,returned?"reply":"named",5));
    IfsFsExtentV2 ext[128]{};u32 used=0;
    if(returned&&argc>=5)OK(driver.df->map(v,"/$LogFile",0,ext,128,&used));
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    if(returned&&argc>=5){
        auto rw=disk.host();
        // Both Windows volumes have an LFS restart pair. Reject a dirty
        // client or an inconsistent sequence without any media write.
        REQUIRE(used&&used<128&&ext[0].length>=8192);
        auto log=disk.image.data()+ext[0].physical_offset;
        auto journal=[&](){
            std::vector<u8> data;
            for(u32 i=0;i<used;++i){
                const auto&e=ext[i];
                REQUIRE(!e.flags&&e.logical_offset==data.size()&&e.physical_offset<disk.image.size()&&
                        e.length<=disk.image.size()-e.physical_offset);
                auto begin=disk.image.data()+e.physical_offset;
                data.insert(data.end(),begin,begin+e.length);
            }
            return data;
        };
        const auto saved=journal();REQUIRE(saved.size()==(2u<<20));
        for(int offset:{48+14,4096+510,4096+48+16,4096+48+64+8}){
            log[offset]^=2;
            REQUIRE(c->mount(&rw,&v,&info)!=0&&!v&&!disk.io.writes&&!disk.allocated);
            log[offset]^=2;
        }
        OK(c->mount(&rw,&v,&info));
        std::vector<u8> envelope;u32 size=0;
        Entry efs{};efs.structure_bytes=sizeof efs;
        int encrypted=c->stat(v,"/efs-native",&efs);
        if(!encrypted){
            REQUIRE(efs.attributes&0x4000);
            auto before=disk.io.writes;
            Entry folder{};folder.structure_bytes=sizeof folder;
            auto status=c->stat(v,"/efs-folder",&folder);
            if(!status){
                REQUIRE(folder.attributes&0x4000);
                REQUIRE(c->create(v,"/efs-folder/unprotected",IFS_FS_ENTRY_FILE)==IFS_FS_ACCESS);
                REQUIRE(c->stat(v,"/efs-folder/unprotected",&folder)==IFS_FS_NOT_FOUND);
                REQUIRE(before==disk.io.writes);
            }else REQUIRE(status==IFS_FS_NOT_FOUND);
            REQUIRE(c->read(v,"/efs-native",0,buf,8)==IFS_FS_ACCESS);
            REQUIRE(c->write(v,"/efs-native",0,"x",1)==IFS_FS_ACCESS&&disk.io.writes==before);
            REQUIRE(m->get_xattr(v,"/efs-native","system.ntfs_efsinfo",nullptr,0,&size)==IFS_FS_NO_SPACE);
            REQUIRE(size>=76&&size<=65536);envelope.resize(size);
            OK(m->get_xattr(v,"/efs-native","system.ntfs_efsinfo",envelope.data(),size,&size));
        }else REQUIRE(encrypted==IFS_FS_NOT_FOUND);
        OK(c->create(v,"/lab/test.txt",IFS_FS_ENTRY_FILE));
        OK(c->write(v,"/lab/test.txt",0,"native",6));
        OK(c->write(v,path,0,"updated!",8));
        OK(a->write(v,path,"test",0,"again",5,&count));REQUIRE(count==5);
        if(argc==6){
            const bool reparse=!std::strcmp(argv[5],"reparse");
            const bool listed=reparse||!std::strcmp(argv[5],"lists");
            if(reparse){
                access_control(driver,v,true);
                REQUIRE(m->readlink);
                const auto writes=disk.io.writes;
                char target[128];u32 size=0;
                OK(m->readlink(v,"/relative",target,sizeof target,&size));
                REQUIRE(size==13&&!std::strcmp(target,R"(lab\proof.bin)"));
                OK(m->readlink(v,"/junction",target,sizeof target,&size));
                REQUIRE(size==10&&!std::memcmp(target,R"(\??\)",4)&&
                    target[4]>='A'&&target[4]<='Z'&&!std::strcmp(target+5,R"(:\lab)"));
                REQUIRE(c->create(v,"/junction/invalid",IFS_FS_ENTRY_FILE)!=0);
                REQUIRE(c->write(v,"/relative",0,"bad",3)!=0&&c->truncate(v,"/junction",0)!=0);
                REQUIRE(disk.io.writes==writes);
                u8 point[1024];const char*key="system.ntfs_reparse_data";
                OK(m->get_xattr(v,"/junction",key,point,sizeof point,&size));
                OK(c->create(v,"/provider-junction",IFS_FS_ENTRY_DIRECTORY));
                REQUIRE(m->set_xattr(v,"/provider-junction",key,point,size-1,0)!=0);
                OK(m->set_xattr(v,"/provider-junction",key,point,size,0));
                OK(m->readlink(v,"/provider-junction",target,sizeof target,&size));
                REQUIRE(size==10&&!std::strcmp(target+5,R"(:\lab)"));
                OK(m->symlink(v,"/new-link","lab/proof.bin"));
                OK(m->readlink(v,"/new-link",target,sizeof target,&size));
                REQUIRE(!std::strcmp(target,"lab\\proof.bin"));
                OK(m->symlink(v,"/temporary","lab/proof.bin"));
                OK(c->rename(v,"/temporary","/renamed"));OK(c->remove(v,"/renamed"));
                std::puts("Read Windows relative symlink and junction, blocked writes through link stubs PASS");
            }
            const bool links=listed||!std::strcmp(argv[5],"links");
            if(listed){
                listed_streams(driver,v,true,false);
                deep_index(driver,v,true);
            }
            const bool sparse=links||!std::strcmp(argv[5],"compressed-and-sparse");
            if(links){
                OK(c->read(v,"/alias",0,buf,6));REQUIRE(!std::memcmp(buf,"native",6));
                OK(c->read(v,"/lab/source",0,buf,6));REQUIRE(!std::memcmp(buf,"native",6));
                OK(m->hardlink(v,"/alias","/lab/third"));
                OK(c->rename(v,"/lab/source","/lab/final"));
                OK(c->write(v,"/lab/third",0,"provider",8));
                OK(c->remove(v,"/alias"));
                exercise_encoding(driver,v,true);
                OK(c->read(v,"/lab/final",0,buf,8));REQUIRE(!std::memcmp(buf,"provider",8));
            }
            REQUIRE(sparse||!std::strcmp(argv[5],"compressed"));
            if(sparse)exercise_sparse(driver,v,"/lab/sparse");
            Entry entry{};entry.structure_bytes=sizeof entry;
            const char*packed="/lab/packed";
            OK(c->stat(v,packed,&entry));
            REQUIRE(entry.size_bytes==196608&&(entry.attributes&0x800));
            std::vector<u8> expected(196608),actual(expected.size());
            for(u32 j=0;j<expected.size();++j)expected[j]="abcdefgh"[j%8];
            OK(c->read(v,packed,0,actual.data(),actual.size()));REQUIRE(actual==expected);
            OK(c->write(v,packed,65532,"boundary!",9));
            std::memcpy(expected.data()+65532,"boundary!",9);
            void* plan=nullptr;u64 moved=0;
            OK(driver.df->plan(v,packed,10,&plan));
            OK(driver.df->execute(v,plan,&moved));REQUIRE(moved==expected.size());
            OK(driver.df->verify(v,plan));driver.df->release_plan(v,plan);
            OK(driver.c->read(v,packed,0,actual.data(),actual.size()));REQUIRE(actual==expected);
            OK(driver.df->plan(v,packed,0,&plan));
            OK(driver.df->execute(v,plan,&moved));REQUIRE(!moved);
            OK(driver.df->verify(v,plan));driver.df->release_plan(v,plan);
            OK(c->read(v,packed,0,actual.data(),actual.size()));REQUIRE(actual==expected);
        }
        u64 errors=1;OK(driver.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
        REQUIRE(journal()==saved);
        if(!envelope.empty()){
            OK(c->mount(&ro,&v,&info));
            std::vector<u8> after(envelope.size());
            OK(m->get_xattr(v,"/efs-native","system.ntfs_efsinfo",after.data(),after.size(),&size));
            REQUIRE(envelope==after);OK(c->unmount(v));
            std::puts("Windows EFS envelope preserved and access without credentials denied PASS");
        }
        if(argc==6&&!std::strcmp(argv[5],"reparse"))active_log(driver,disk);
        auto out=std::fopen(argv[4],"wbx");REQUIRE(out);
        REQUIRE(std::fwrite(disk.image.data(),1,disk.image.size(),out)==disk.image.size()&&!std::fclose(out));
    }
    std::printf("Verified %s data and named stream in %s\n",main,argv[3]);
}
