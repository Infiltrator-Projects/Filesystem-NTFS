// SPDX-License-Identifier: GPL-3.0-or-later
// CI-only in-memory host for the same driver sources. No raw devices,
// key files or Windows certificate handles are accessible to the module.
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include "filesystem_partition_v2.h"
using u8=uint8_t;
using u32=uint32_t;
using u64=uint64_t;
extern "C" const IfsFsModuleApiV2* infiltrator_filesystem_api_v2();
struct Fixture {
    u8*image;
    const u8*answer;
    u32 length;
    char scope[64];
};
#ifdef _WIN32
#define TEST_API extern "C" __declspec(dllexport)
#else
#define TEST_API extern "C"
#endif
// First call returns the public recipient metadata of the Windows test
// file. The next call creates a DIFFERENT file with a fresh AES key.
TEST_API int exercise(u8*image,u32 size,u8*answer,u32 length,int create){
    if(!image||size!=(128u<<20)||!answer||length>65536+32||length<128)return -100;
    Fixture f{image,answer,length,{}};
    IfsFsHostRuntimeV2 h{};h.abi_version=2;h.structure_bytes=sizeof h;h.context=&f;
    h.volume_bytes=size;h.logical_sector_bytes=h.physical_sector_bytes=512;
    h.maximum_transfer_bytes=1<<20;
    h.capabilities=IFS_FS_HOST_CLOCK|(create?(IFS_FS_HOST_EXCLUSIVE|IFS_FS_HOST_DURABLE):IFS_FS_HOST_READ_ONLY);
    h.monotonic_ns=[](void*){return u64(std::clock())*1000000000/CLOCKS_PER_SEC;};
    h.realtime_ns=[](void*){return u64(std::time(nullptr))*1000000000;};
    h.allocate=[](void*,size_t n){return std::malloc(n);};
    h.release=[](void*,void*p){std::free(p);};
    h.read_at=[](void*ctx,u64 off,void*p,u32 n){
        if(off>(128u<<20)||n>(128u<<20)-off)return -1;
        std::memcpy(p,static_cast<Fixture*>(ctx)->image+off,n);return 0;
    };
    if(create){
        h.write_at=[](void*ctx,u64 off,const void*p,u32 n){
            if(off>(128u<<20)||n>(128u<<20)-off)return -1;
            std::memcpy(static_cast<Fixture*>(ctx)->image+off,p,n);return 0;
        };
        h.flush=[](void*){return 0;};
        h.credential=[](void*ctx,const char*format,const char*scope,u32 purpose,void*out,u32 cap,u32*n){
            auto&f=*static_cast<Fixture*>(ctx);
            if(std::strcmp(format,"ntfs")||std::strncmp(scope,"efs-aes256/",11)||
               std::strlen(scope)!=44||f.length>cap)return -1;
            if(purpose==IFS_FS_CREDENTIAL_NEW&&!*f.scope)std::memcpy(f.scope,scope,45);
            else if(purpose!=IFS_FS_CREDENTIAL_AUTH||std::strcmp(scope,f.scope))return -1;
            std::memcpy(out,f.answer,f.length);*n=f.length;return 0;
        };
    }
    auto api=infiltrator_filesystem_api_v2();
    auto c=(const IfsFsCoreOpsV2*)ifs_fs_group_v2(api,IFS_FS_GROUP_CORE);
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(api,IFS_FS_GROUP_METADATA);
    auto streams=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(api,IFS_FS_GROUP_STREAMS);
    if(!c||!m||!streams)return -101;
    IfsFsVolumeInfoV2 info{};info.structure_bytes=sizeof info;void*v=nullptr;
#define CHECK(call) do {if((call)!=0)return -1000-__LINE__;} while(false)
    CHECK(c->mount(&h,&v,&info));
    if(!create){
        u32 bytes=0;CHECK(m->get_xattr(v,"/efs-native","system.ntfs_efsinfo",answer,length,&bytes));
        CHECK(c->unmount(v));return int(bytes);
    }
    const auto path=create==1?"/efs-new":create==4?"/efs-folder/nested/inherited":"/efs-policy/inherited";
    IfsFsMetadataV2 meta{};meta.structure_bytes=sizeof meta;
    if(create==2){
        CHECK(m->get(v,"/efs-folder",&meta));
        if(!(meta.attributes&0x4000))return -103;
        CHECK(c->create(v,"/efs-folder/nested",IFS_FS_ENTRY_DIRECTORY));
    }else if(create==3){
        CHECK(c->create(v,"/efs-policy",IFS_FS_ENTRY_DIRECTORY));
        CHECK(m->get(v,"/efs-policy",&meta));meta.mask=IFS_FS_METADATA_ATTRIBUTES;meta.attributes|=0x4000;
        CHECK(m->set(v,"/efs-policy",&meta));
    }
    if(create==2||create==3){
        if(!*f.scope)return -105;
        CHECK(c->unmount(v));return 0;
    }
    CHECK(c->create(v,path,IFS_FS_ENTRY_FILE));
    if(create!=1){
        CHECK(m->get(v,path,&meta));
        if(!(meta.attributes&0x4000)||!*f.scope)return -104;
        CHECK(c->unmount(v));CHECK(c->mount(&h,&v,&info));
    }
    u8 data[1041];for(u32 i=0;i<sizeof data;++i)data[i]=u8('A'+i%26);
    CHECK(c->write(v,path,0,data,sizeof data));
    if(create==1){
        // Make the source span multiple FILE records before conversion.
        for(unsigned j=0;j<40;j++){
            char key[]="side-00";key[5]+=j/10;key[6]+=j%10;
            u32 done=0;CHECK(streams->write(v,path,key,0,data+j,543,&done));
            if(done!=543)return -106;
        }
        CHECK(m->get(v,path,&meta));meta.mask=IFS_FS_METADATA_ATTRIBUTES;meta.attributes|=0x4000;
        CHECK(m->set(v,path,&meta));
    }
    CHECK(c->unmount(v));
    CHECK(c->mount(&h,&v,&info));CHECK(c->write(v,path,510,"boundary",8));
    if(create==1){
        u32 done=0;CHECK(streams->write(v,path,"side-39",509,"cross",5,&done));
        if(done!=5)return -107;
    }
    std::memcpy(data+510,"boundary",8);
    u8 verify[sizeof data];CHECK(c->read(v,path,0,verify,sizeof verify));
    if(std::memcmp(verify,data,sizeof data))return -102;
    CHECK(c->unmount(v));return 0;
#undef CHECK
}
