// SPDX-License-Identifier: GPL-3.0-or-later
// Test-only, single 128 MiB partition exchanged with the Windows job.
#include "sparse.hpp"
#include "encoding.hpp"
#include "listed.hpp"
#include "security.hpp"
#include "deep.hpp"
#include "replay.hpp"
#include "log-write.hpp"
#include "log-eof.hpp"
#include "log-allocation.hpp"
#include "share-delete.hpp"
#include "delay-atime.hpp"
#include "resource-manager.hpp"
#include "native_metadata.hpp"
#include "shortnames.hpp"
#include "mirror.hpp"
#include "namespace.hpp"
#include "windows-names.hpp"
#include "point-edits.hpp"
#include "object-recovery.hpp"
#include "path-limit.hpp"
#include "boot-recovery.hpp"
#include "bad-clusters.hpp"
// Build a controlled FILE_NAME namespace pair inside a dedicated
// directory on the returned Windows volume. Start from ordinary hard
// links and change the name types in both FILE and resident $I30.
static void paired_names(Driver&d,Disk&disk){
    auto c=d.c;auto h=disk.host();
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
    const auto normal="/paired/Normal document.txt",dos="/paired/NORMAL~1.TXT";
    OK(c->mount(&h,&v,&info));
    OK(c->create(v,"/paired",IFS_FS_ENTRY_DIRECTORY));
    OK(c->create(v,normal,IFS_FS_ENTRY_FILE));OK(c->write(v,normal,0,"kept",4));
    OK(m->hardlink(v,normal,dos));OK(m->hardlink(v,normal,"/unrelated"));
    IfsFsExtentV2 table[128]{},one[8]{};u32 extents=0,used=0;
    OK(d.df->map(v,"/$MFT",0,table,128,&extents));
    OK(d.df->map(v,normal,0,one,8,&used));
    REQUIRE(used==1&&disk.image[64]==246);OK(c->unmount(v));
    auto get=[](const u8*p,u32 n=4){u64 x=0;std::memcpy(&x,p,n);return x;};
    auto file=disk.image.data()+one->physical_offset/1024*1024;
    auto fix=[&](u8*r,bool protect){
        REQUIRE(!std::memcmp(r,"FILE",4)&&get(r+6,2)==3);
        auto usa=r+get(r+4,2);
        for(int j=1;j<=2;j++){
            u8*slot=r+j*512-2;
            if(protect){std::memcpy(usa+j*2,slot,2);std::memcpy(slot,usa,2);}
            else{REQUIRE(!std::memcmp(slot,usa,2));std::memcpy(slot,usa+j*2,2);}
        }
    };
    u64 parent=0;
    auto change=[&](u8*fn){
        for(u32 j=0;j<2;j++){
            auto name=(j?dos:normal)+8;
            if(fn[64]!=std::strlen(name))continue;
            for(u32 i=0;i<fn[64];i++)REQUIRE(get(fn+66+2*i,2)==u8(name[i]));
            REQUIRE(!parent||parent==get(fn,6));parent=get(fn,6);
            fn[65]=j+1;return 1u<<j;
        }
        return 0u;
    };
    auto modify=[&](u8*r,bool index){
        fix(r,false);u32 mask=0;
        for(u32 p=get(r+20,2);p<1016&&get(r+p)!=UINT32_MAX;){
            auto a=r+p;auto len=get(a+4);REQUIRE(len>=24&&len<=1024-p);
            if(!index&&get(a)==0x30)mask|=change(a+get(a+20,2));
            if(index&&get(a)==0x90){
                auto root=a+get(a+20,2)+16;REQUIRE(!root[12]);
                for(u32 k=get(root);k+16<=get(root+4);){
                    auto entry=root+k;if(get(entry+12,2)&2)break;
                    mask|=change(entry+16);REQUIRE(get(entry+8,2)>=16);k+=get(entry+8,2);
                }
            }
            p+=len;
        }
        REQUIRE(mask==3);fix(r,true);
    };
    modify(file,false);
    u8*folder=nullptr;
    for(u32 k=0;k<extents;k++){
        auto&e=table[k];
        if(parent*1024>=e.logical_offset&&(parent+1)*1024<=e.logical_offset+e.length)
            folder=disk.image.data()+e.physical_offset+(parent*1024-e.logical_offset);
    }
    REQUIRE(folder);modify(folder,true);
    const auto base=disk.image;
    for(int test=0;test<4;test++){
        std::memcpy(disk.image.data(),base.data(),base.size());
        OK(c->mount(&h,&v,&info));char out[4];
        OK(c->read(v,dos,0,out,4));REQUIRE(!std::memcmp(out,"kept",4));
        if(test<2)OK(c->remove(v,test?dos:normal));
        else OK(c->rename(v,test==2?normal:dos,"/paired/result"));
        OK(c->unmount(v));OK(c->mount(&h,&v,&info));
        Entry e{};e.structure_bytes=sizeof e;
        REQUIRE(c->stat(v,normal,&e)==IFS_FS_NOT_FOUND&&c->stat(v,dos,&e)==IFS_FS_NOT_FOUND);
        if(test>=2)OK(c->write(v,"/paired/result",0,"done",4));
        OK(c->read(v,"/unrelated",0,out,4));REQUIRE(!std::memcmp(out,test>=2?"done":"kept",4));
        u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    std::puts("NTFS Win32 and DOS name pair, removal and rename through both aliases, retained hard link PASS");
}
// The Windows runner has written new long FILE records beside older
// records retained from 1.2 or 3.0. Exercise the two header layouts on
// a single mount, then return that exact partition for another CHKDSK.
static void migrated(Driver&driver,Disk&disk,const char*output){
    auto c=driver.c;auto h=disk.host();auto ro=disk.host(true);
    auto a=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_STREAMS);
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_METADATA);
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    OK(c->mount(&ro,&v,&info));const auto version=info.variant;
    REQUIRE(version==1||version==30);
    const auto first=version==1?16u:27u;
    IfsFsExtentV2 ext[128]{};u32 n=0;
    OK(driver.df->map(v,"/$MFT",0,ext,128,&n));
    REQUIRE(n&&ext[0].logical_offset==0&&ext[0].length>=40*1024&&disk.image[64]==246);
    const u64 mft=ext[0].physical_offset,initial_extent=ext[0].length;
    REQUIRE(mft<disk.image.size()&&initial_extent<=disk.image.size()-mft);
    OK(driver.df->map(v,"/$LogFile",0,ext,128,&n));
    REQUIRE(n&&ext[0].logical_offset==0&&ext[0].length>=8192);
    auto log=disk.image.data()+ext[0].physical_offset;
    REQUIRE(!std::memcmp(log,"RSTR",4));
    OK(c->unmount(v));
    mirror_repair(driver,disk,version);
    boot_repair(driver,disk,version);
    auto header=[&](u32 slot){return disk.image.data()+mft+1024*slot;};
    auto check_header=[&](u32 slot,u32 off){
        auto r=header(slot);REQUIRE(!std::memcmp(r,"FILE",4)&&r[4]==off&&!r[5]);
        for(u32 j=1;j<=2;j++)REQUIRE(!std::memcmp(r+off,r+j*512-2,2));
        if(off==48){u32 id=0;std::memcpy(&id,r+44,4);REQUIRE(id==slot);}
    };
    u32 modern=27;
    while(modern<40&&(header(modern)[4]!=48||!(header(modern)[22]&1)))++modern;
    REQUIRE(modern<40);
    check_header(first,42);check_header(first+1,42);check_header(modern,48);
    const auto before=disk.io.writes;
    if(version==1){
        // Server 2025 can keep the original NT 4.0 $BadClus encoding
        // during conversion. Only the signed -1 sentinel is a hole.
        auto bad=header(8);
        auto word=[](const u8*p){return u32(p[0])|(u32(p[1])<<8);};
        bool seen=false;
        for(u32 at=word(bad+20);at<1000&&bad[at]!=255;){
            auto a=bad+at;const u32 bytes=word(a+4);REQUIRE(bytes>=24&&bytes<=1024-at);
            if(a[0]==128&&a[8]&&a[9]==4){
                seen=true;const u32 off=word(a+32);REQUIRE(off+5<=bytes);
                auto pairs=a+off;
                if(pairs[0]==0x12&&pairs[3]==255&&pairs[4]==0){
                    pairs[3]=254;
                    REQUIRE(c->mount(&ro,&v,&info)!=0&&!v&&before==disk.io.writes);
                    REQUIRE(c->mount(&h,&v,&info)!=0&&!v&&before==disk.io.writes);
                    pairs[3]=255;
                }
            }
            at+=bytes;
        }
        REQUIRE(seen);
    }
    // A mismatched physical file number or an erased restart pair
    // must never confer write access to a mixture of FILE layouts.
    header(modern)[44]^=1;
    REQUIRE(c->mount(&h,&v,&info)!=0&&!v&&before==disk.io.writes);
    header(modern)[44]^=1;
    std::vector<u8> restart(log,log+8192);std::memset(log,255,8192);
    REQUIRE(c->mount(&h,&v,&info)!=0&&!v&&before==disk.io.writes);
    std::memcpy(log,restart.data(),8192);
    OK(c->mount(&h,&v,&info));
    REQUIRE(c->write(v,"/$Extend/$Quota",0,"x",1)!=0&&before==disk.io.writes);
    constexpr char key[]="system.ntfs_object_id";
    u8 original[64]{},assigned[64]{},observed[64]{};
    OK(m->get_xattr(v,"/alias",key,original,64,&n));REQUIRE(n==64);
    auto handles=(const IfsFsHandlesV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_HANDLES);
    char locator[42]="objectid:",native[6]{};
    for(u32 j=0;j<16;j++)std::snprintf(locator+9+2*j,3,"%02x",unsigned(original[j]));
    void*opened=nullptr;OK(handles->open(v,locator,IFS_FS_OPEN_READ,&opened));
    OK(handles->pread(v,opened,0,native,sizeof native,&n));
    REQUIRE(n==6&&!std::memcmp(native,"native",6));OK(handles->close(v,opened));
    OK(c->write(v,"/alias",0,"edited",6));
    OK(c->write(v,"/lab/proof.bin",0,"checked!",8));
    OK(a->write(v,"/lab/proof.bin","test",0,"mixed",5,&n));REQUIRE(n==5);
    OK(c->create(v,"/lab/new",IFS_FS_ENTRY_FILE));
    OK(c->write(v,"/lab/new",0,"joined",6));OK(m->hardlink(v,"/lab/new","/new-link"));
    for(u32 i=0;i<64;i++)assigned[i]=u8(i+1);
    OK(m->set_xattr(v,"/lab/new",key,assigned,64,0));
    OK(c->rename(v,"/alias","/renamed"));OK(driver.v->set_label(v,"UPGRADED"));
    OK(c->unmount(v));OK(c->mount(&h,&v,&info));
    for(unsigned j=0;j<55;j++){
        char name[36];std::snprintf(name,sizeof name,"/lab/f-%u",j);
        OK(c->create(v,name,IFS_FS_ENTRY_FILE));
    }
    OK(c->write(v,"/lab/f-54",0,"grown",5));
    constexpr char ensure[]="system.ntfs_object_id_ensure";
    OK(m->set_xattr(v,"/lab/f-54",ensure,nullptr,0,0));
    auto saved=disk.io.writes;OK(m->set_xattr(v,"/lab/f-54",ensure,nullptr,0,0));
    REQUIRE(saved==disk.io.writes);
    u64 ref=0;OK(m->get_xattr(v,"/lab/f-54","system.ntfs_file_reference",&ref,8,&n));
    REQUIRE(n==8);OK(c->create(v,"/lab/reference",IFS_FS_ENTRY_FILE));
    OK(c->write(v,"/lab/reference",0,&ref,8));
    OK(c->unmount(v));
    for(u32 slot:{0u,3u,5u,first,first+1,first+2})check_header(slot,42);
    check_header(modern,48);
    OK(c->mount(&ro,&v,&info));REQUIRE(info.variant==version);
    char data[16]{};
    for(const char*path:{"/renamed","/lab/source"}){
        OK(m->get_xattr(v,path,key,observed,64,&n));REQUIRE(n==64&&!std::memcmp(original,observed,64));
        OK(c->read(v,path,0,data,6));REQUIRE(!std::memcmp(data,"edited",6));
    }
    OK(c->read(v,"/lab/f-54",0,data,5));REQUIRE(!std::memcmp(data,"grown",5));
    OK(m->get_xattr(v,"/new-link",key,observed,64,&n));REQUIRE(n==64&&!std::memcmp(assigned,observed,64));
    OK(c->read(v,"/new-link",0,data,6));REQUIRE(!std::memcmp(data,"joined",6));
    OK(driver.df->map(v,"/new-link",0,ext,128,&n));REQUIRE(n==1&&ext[0].physical_offset>mft);
    const auto fresh=(ext[0].physical_offset-mft)/1024;
    REQUIRE(fresh>=27&&fresh<initial_extent/1024);check_header(fresh,48);
    OK(a->read(v,"/lab/proof.bin","test",0,data,sizeof data,&n));
    REQUIRE(n==5&&!std::memcmp(data,"mixed",5));
    u64 issues=1;OK(driver.v->check(v,0,&issues));REQUIRE(!issues);OK(c->unmount(v));REQUIRE(!disk.allocated);
    active_log(driver,disk,version);
    auto file=std::fopen(output,"wbx");REQUIRE(file);
    REQUIRE(std::fwrite(disk.image.data(),1,disk.image.size(),file)==disk.image.size()&&!std::fclose(file));
    std::printf("Windows variant %u mixed FILE preservation, links, named data, growth and cold remount PASS\n",version);
}
int main(int argc,char**argv){
    REQUIRE(argc==4||argc==5||argc==6);
    Driver driver(argv[1],"ntfs");DefectDisk disk(512,128ull<<20);
    auto c=driver.c;
    auto a=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_STREAMS);
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_METADATA);
    REQUIRE(a&&m&&m->hardlink);u32 count=0;
    Info info{};info.structure_bytes=sizeof info;void* v=nullptr;
    const char*path="/lab/proof.bin";
    if(!std::strcmp(argv[2],"create")){
        const u32 variant=argc==4?1:!std::strcmp(argv[4],"1.2")?12:!std::strcmp(argv[4],"3.0")?30:0;
        REQUIRE(variant);
        auto h=disk.host(),small=h;small.volume_bytes=96ull<<20;
        if(variant==1){
            small.options_format_id="ntfs";small.options_data="logresident";small.options_bytes=11;
        }
        OK(driver.v->format(&small,variant,"COMMON",0));OK(c->mount(&h,&v,&info));
        REQUIRE(info.variant==variant);
        OK(c->create(v,"/dir",IFS_FS_ENTRY_DIRECTORY));
        OK(c->create(v,"/dir/proof.bin",IFS_FS_ENTRY_FILE));
        OK(c->write(v,"/dir/proof.bin",0,"provider",8));
        OK(c->rename(v,"/dir","/lab"));
        OK(a->write(v,path,"test",0,"named",5,&count));REQUIRE(count==5);
        OK(c->create(v,"/lab/source",IFS_FS_ENTRY_FILE));
        OK(c->write(v,"/lab/source",0,"source",6));
        OK(m->hardlink(v,"/lab/source","/alias"));
        REQUIRE(info.total_bytes==small.volume_bytes-disk.sector);
        if(variant==12){
            // The NT 4 table is retained on NT 4 disks. Explicitly
            // migrate its sort weights before the Server 2025 upgrade.
            u64 migrated=0;OK(driver.v->repair(v,4,&migrated));REQUIRE(migrated==1);
            OK(driver.v->repair(v,4,&migrated));REQUIRE(!migrated);
            std::puts("NTFS 1.2 case table prepared for Windows upgrade");
        }
        const char*relocated="/lab/shrunk.txt";
        if(variant==1){
            // Prove this file actually occupied the discarded region.
            const u64 bytes=89ull<<20;
            OK(c->create(v,"/padding",IFS_FS_ENTRY_FILE));
            OK(c->create(v,relocated,IFS_FS_ENTRY_FILE));
            OK(m->set_xattr(v,"/padding","system.ntfs_allocation_size",&bytes,8,0));
            std::vector<u8> payload(32768,'S');
            OK(c->write(v,relocated,0,payload.data(),payload.size()));
            std::memset(payload.data(),'P',payload.size());
            OK(a->write(v,relocated,"proof",0,payload.data(),payload.size(),&count));
            REQUIRE(count==payload.size());
            IfsFsExtentV2 where[8]{};u32 n=0;
            OK(driver.df->map(v,relocated,0,where,8,&n));
            REQUIRE(n==1&&where[0].physical_offset>=88ull<<20);
            OK(c->remove(v,"/padding"));
        }
        OK(driver.v->resize(v,88ull<<20,0));
        if(variant==1){
            IfsFsExtentV2 where[8]{};u32 n=0;
            OK(driver.df->map(v,relocated,0,where,8,&n));
            REQUIRE(n==1&&where[0].physical_offset+where[0].length<88ull<<20);
            std::puts("NTFS user stream moved below 88 MB PASS");
        }
        OK(driver.v->resize(v,h.volume_bytes,0));
        OK(driver.v->query(v,&info));REQUIRE(info.total_bytes==h.volume_bytes-disk.sector);
        std::printf("NTFS %u populated partition resized 96 to 88 to 128 MB for Windows\n",variant);
        OK(c->unmount(v));
        // Present Windows with the actual updated sparse runs and allocation
        // map. Only the in-memory qualification host synthesises read errors.
        if(variant==1){
            exercise_defects(driver,disk,variant,false);
            OK(c->mount(&h,&v,&info));OK(c->create(v,"/bootstrap",IFS_FS_ENTRY_FILE));
            OK(c->write(v,"/bootstrap",0,"pending",7));OK(c->unmount(v));
            h.options_format_id="ntfs";h.options_data="logresident";h.options_bytes=11;
            OK(c->mount(&h,&v,&info));OK(c->write(v,"/bootstrap",0,"initial",7));
            OK(a->write(v,"/bootstrap","origin",0,"ntfs",4,&count));REQUIRE(count==4);
            OK(c->unmount(v));
            std::puts("Initial LFS 1.1 checkpoint and first two logged edits before Windows PASS");
        }
        auto f=std::fopen(argv[3],"wbx");REQUIRE(f);
        REQUIRE(std::fwrite(disk.image.data(),1,disk.image.size(),f)==disk.image.size()&&!std::fclose(f));
    }else{
        auto f=std::fopen(argv[3],"rb");REQUIRE(f);
        REQUIRE(std::fread(disk.image.data(),1,disk.image.size(),f)==disk.image.size()&&
                std::fgetc(f)==EOF&&!std::ferror(f)&&!std::fclose(f));
    }
    auto ro=disk.host(true);OK(c->mount(&ro,&v,&info));
    const bool mixed=!std::strcmp(argv[2],"migrated");
    bool returned=mixed||!std::strcmp(argv[2],"returned");
    const char*main=returned?"windows!":"provider";
    char buf[16]{};
    OK(c->read(v,path,0,buf,8));REQUIRE(!std::memcmp(buf,main,8));
    OK(a->read(v,path,"test",0,buf,sizeof buf,&count));
    REQUIRE(count==5&&!std::memcmp(buf,returned?"reply":"named",5));
    IfsFsExtentV2 ext[128]{};u32 used=0;
    if(returned&&!mixed&&std::strstr(argv[3],"provider-return.img")){
        std::vector<u8> expected(32768,'S'),result(expected.size());
        OK(c->read(v,"/lab/shrunk.txt",0,result.data(),result.size()));REQUIRE(result==expected);
        std::memset(expected.data(),'P',expected.size());
        OK(a->read(v,"/lab/shrunk.txt","proof",0,result.data(),result.size(),&count));
        REQUIRE(count==expected.size()&&result==expected);
        std::puts("Windows returned both relocated streams intact PASS");
    }
    if(returned&&(mixed||argc==4)){
        OK(c->read(v,"/alias",0,buf,6));REQUIRE(!std::memcmp(buf,"native",6));
        OK(c->read(v,"/lab/source",0,buf,6));REQUIRE(!std::memcmp(buf,"native",6));
        u64 issues=0;OK(driver.v->check(v,0,&issues));REQUIRE(!issues);
        std::printf("Returned %s has NTFS variant %u after Windows mount and edit PASS\n",argv[3],info.variant);
    }
    if(mixed){
        REQUIRE(argc==5);OK(c->unmount(v));migrated(driver,disk,argv[4]);return 0;
    }
    if(returned&&argc==6&&(!std::strcmp(argv[5],"reparse")||!std::strcmp(argv[5],"reparse-ea"))){
        auto handles=(const IfsFsHandlesV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_HANDLES);
        char actual[128];u32 size=0;
        OK(m->readlink(v,"/junction",actual,sizeof actual,&size));
        REQUIRE(size==10&&actual[4]>='A'&&actual[4]<='Z');
        OK(c->unmount(v));
        const auto writes=disk.io.writes;
        for(bool correct:{false,true}){
            auto bound=ro;char policy[]="followlinks=A";
            policy[12]=correct?actual[4]:(actual[4]=='A'?'B':'A');
            bound.options_format_id="ntfs";bound.options_data=policy;bound.options_bytes=sizeof policy-1;
            OK(c->mount(&bound,&v,&info));
            void*token=nullptr;
            const int status=handles->open(v,"/junction/proof.bin",IFS_FS_OPEN_READ,&token);
            if(correct){
                REQUIRE(!status&&token);
                OK(handles->pread(v,token,0,buf,8,&count));REQUIRE(count==8&&!std::memcmp(buf,"windows!",8));
                OK(handles->close(v,token));
                OK(handles->open_dir(v,"/junction",&token));OK(handles->close_dir(v,token));
                REQUIRE(handles->open(v,"/junction/proof.bin",IFS_FS_OPEN_READ|IFS_FS_OPEN_NOFOLLOW,&token)!=0&&!token);
            }else REQUIRE(status==IFS_FS_UNSUPPORTED&&!token);
            OK(c->unmount(v));REQUIRE(!disk.allocated&&disk.io.writes==writes);
        }
        std::puts("Windows junction read on bound drive and wrong-drive refusal PASS");
        OK(c->mount(&ro,&v,&info));
    }
    if(returned&&argc>=5)OK(driver.df->map(v,"/$LogFile",0,ext,128,&used));
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    if(returned&&argc>=5){
        Maintenance saved_manager;saved_manager.read(driver,disk);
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
            REQUIRE(c->mount(&ro,&v,&info)!=0&&!v&&!disk.io.writes&&!disk.allocated);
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
            const bool reparse=!std::strcmp(argv[5],"reparse")||!std::strcmp(argv[5],"reparse-ea");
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
                Entry policy{};policy.structure_bytes=sizeof policy;
                int check=c->stat(v,"/windows-packed",&policy);
                if(!check){
                    REQUIRE(policy.attributes&0x800);
                    OK(c->create(v,"/windows-packed/provider",IFS_FS_ENTRY_FILE));
                    OK(c->stat(v,"/windows-packed/provider",&policy));
                    REQUIRE(policy.attributes&0x800);
                    OK(c->write(v,"/windows-packed/provider",0,"inherited",9));
                }else REQUIRE(check==IFS_FS_NOT_FOUND); // Older exchange images.
                std::puts("NTFS directory compression inheritance, clear policy and rename PASS");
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
        if(argc==6&&(!std::strcmp(argv[5],"reparse")||!std::strcmp(argv[5],"reparse-ea"))){
            mirror_repair(driver,disk,1);
            lost_key(driver,disk);
            windows_names(driver,disk,1);
            point_edits(driver,disk);
            object_recovery(driver,disk,false,true);
            paired_names(driver,disk);
            active_log(driver,disk);
            log_write(driver,disk);
            log_eof(driver,disk);
            log_allocation(driver,disk);
            native_metadata(driver,disk,true,!std::strcmp(argv[5],"reparse-ea"));
            share_delete(driver,disk);
            link_ceiling(driver,disk);
            generated_names(driver,disk,1,true);
            drive_limit(driver,disk);
            delayed_time(driver,disk);
        }
        saved_manager.match(driver,disk);
        auto out=std::fopen(argv[4],"wbx");REQUIRE(out);
        REQUIRE(std::fwrite(disk.image.data(),1,disk.image.size(),out)==disk.image.size()&&!std::fclose(out));
    }
    std::printf("Verified %s data and named stream in %s\n",main,argv[3]);
}
