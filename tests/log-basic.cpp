// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"

static void exercise(Driver&d,u32 sector,bool external){
    Disk disk(sector,16u<<20);auto rw=disk.host(),logged=rw,ro=disk.host(true);
    logged.options_format_id="ntfs";logged.options_data="logresident";logged.options_bytes=11;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    auto c=d.c;void*v=nullptr;Info info{sizeof info};
    OK(d.v->format(&logged,1,"META",0));OK(c->mount(&rw,&v,&info));
    const auto file="/a/first",link="/b/second";
    OK(c->create(v,"/a",IFS_FS_ENTRY_DIRECTORY));OK(c->create(v,"/b",IFS_FS_ENTRY_DIRECTORY));
    OK(c->create(v,file,IFS_FS_ENTRY_FILE));
    std::vector<u8> bytes(external?16389:9,0x53),out(bytes.size());
    OK(c->write(v,file,0,bytes.data(),bytes.size()));OK(m->hardlink(v,file,link));
    IfsFsMetadataV2 before{sizeof before};OK(m->get(v,file,&before));
    auto after=before;
    after.mask=IFS_FS_METADATA_CREATED|IFS_FS_METADATA_MODIFIED|IFS_FS_METADATA_CHANGED|
               IFS_FS_METADATA_ACCESSED|IFS_FS_METADATA_ATTRIBUTES;
    after.created_ns=1700000000111111100LL;after.modified_ns=1701000000222222200LL;
    after.changed_ns=1702000000333333300LL;after.accessed_ns=1703000000444444400LL;
    after.attributes|=0x3106;
    OK(c->unmount(v));const auto prior=disk.image;
    auto verify=[&](const IfsFsMetadataV2&wanted){
        OK(c->mount(&ro,&v,&info));
        for(auto name:{file,link}){
            IfsFsMetadataV2 got{sizeof got};OK(m->get(v,name,&got));
            REQUIRE(got.attributes==wanted.attributes&&got.created_ns==wanted.created_ns&&
                got.accessed_ns==wanted.accessed_ns&&got.changed_ns==wanted.changed_ns&&
                got.modified_ns==wanted.modified_ns);
            OK(c->read(v,name,0,out.data(),out.size()));REQUIRE(out==bytes);
        }
        u64 issues=1;OK(d.v->check(v,0,&issues));REQUIRE(!issues);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    };
    OK(c->mount(&logged,&v,&info));disk.io={};
    OK(m->set(v,link,&after));const auto cost=disk.io;
    REQUIRE(cost.writes==11&&cost.flushes==9);
    OK(c->unmount(v));verify(after);
    for(bool flush:{true,false})for(u64 j=1;j<=(flush?cost.flushes:cost.writes);j++){
        disk.image=prior;OK(c->mount(&logged,&v,&info));disk.io={};
        (flush?disk.fail_flush:disk.fail_write)=j;
        REQUIRE(m->set(v,file,&after)==IFS_FS_IO_ERROR);
        REQUIRE(c->unmount(v)==IFS_FS_IO_ERROR&&!disk.allocated);
        disk.fail_flush=disk.fail_write=0;
        const bool committed=j>(flush?1u:2u),complete=flush&&j==cost.flushes;
        if(!committed)REQUIRE(disk.image==prior);
        if(committed&&!complete)REQUIRE(c->mount(&ro,&v,&info)==IFS_FS_BUSY&&!v);
        OK(c->mount(&rw,&v,&info));u64 done=99;OK(d.v->repair(v,0,&done));
        REQUIRE(bool(done)==(committed&&!complete));OK(c->unmount(v));
        verify(committed?after:before);
    }
    disk.image=prior;OK(c->mount(&logged,&v,&info));
    auto part=before;part.mask=IFS_FS_METADATA_ACCESSED;part.accessed_ns=123400;
    OK(m->set(v,link,&part));OK(c->unmount(v));verify(part);
    OK(c->mount(&logged,&v,&info));part.mask=IFS_FS_METADATA_ATTRIBUTES;part.attributes|=1;
    OK(m->set(v,file,&part));const auto writes=disk.io.writes;
    REQUIRE(m->set(v,link,&after)==IFS_FS_ACCESS&&disk.io.writes==writes);
    part.attributes&=~1u;OK(m->set(v,link,&part));OK(c->unmount(v));verify(part);
    std::printf("NTFS basic info sector %u external %d, two indexes, four timestamps, attributes and 20 interruptions PASS\n",sector,int(external));
}
int main(int argc,char**argv){
    REQUIRE(argc==2);Driver d(argv[1],"ntfs");
    for(u32 s:{512u,4096u})for(bool ext:{false,true})exercise(d,s,ext);
}
