// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
// Compare raw native fields before and after the offline edits. Windows
// can assign a different set of MFT slots to each volume.
struct Maintenance {
    u8 root[56]{},txf[56]{},manager[16]{},config[8]{};
    void read(Driver&driver,Disk&disk){
        auto meta=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_METADATA);
        auto streams=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(driver.api,IFS_FS_GROUP_STREAMS);
        REQUIRE(meta&&streams);
        auto c=driver.c;Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
        auto rw=disk.host();auto writes=disk.io.writes;
        OK(c->mount(&rw,&v,&info));
        const char *tops="/$Extend/$RmMetadata/$TxfLog/$Tops";
        const char *repair="/$Extend/$RmMetadata/$Repair";
        const char *tx="/$Extend/$RmMetadata/$Txf";
        auto property=[&](const char*path,const char*key,u8*value,u32 n){
            u32 size=0;
            REQUIRE(meta->get_xattr(v,path,key,nullptr,0,&size)==IFS_FS_NO_SPACE&&size==n);
            OK(meta->get_xattr(v,path,key,value,n,&size));REQUIRE(size==n);
            REQUIRE(meta->set_xattr(v,path,key,value,n,0)!=0);
        };
        property("/","system.ntfs_txf_data",root,56);
        property(tx,"system.ntfs_txf_data",txf,56);
        property("/","system.ntfs_txf_manager",manager,16);
        property("/","system.ntfs_repair_config",config,8);
        u8 data[100]{};u32 got=0;
        OK(c->read(v,tops,0,data,sizeof data));REQUIRE(!std::memcmp(data+8,manager,16));
        OK(streams->read(v,repair,"$Config",0,data,8,&got));REQUIRE(got==8&&!std::memcmp(data,config,8));
        REQUIRE(c->write(v,tops,0,"x",1)!=0);
        REQUIRE(c->create(v,"/$Extend/$RmMetadata/$Txf/file",IFS_FS_ENTRY_FILE)!=0);
        REQUIRE(c->truncate(v,"/$Extend/$RmMetadata/$TxfLog/$TxfLog.blf",0)!=0);
        REQUIRE(c->rename(v,repair,"/moved")!=0);
        REQUIRE(streams->write(v,repair,"$Config",0,"x",1,&got)==IFS_FS_ACCESS&&!got);
        REQUIRE(c->remove(v,tops)!=0);
        REQUIRE(disk.io.writes==writes);OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    void match(Driver&driver,Disk&disk)const{
        Maintenance result;result.read(driver,disk);
        REQUIRE(!std::memcmp(root,result.root,56)&&!std::memcmp(txf,result.txf,56));
        REQUIRE(!std::memcmp(manager,result.manager,16)&&!std::memcmp(config,result.config,8));
        std::puts("Windows TxF records, TOPS manager GUID and native repair configuration preserved PASS");
    }
};
