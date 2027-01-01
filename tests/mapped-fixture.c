// SPDX-License-Identifier: GPL-3.0-or-later
// Test-only libntfs-3g oracle. The calling script creates an empty 64 MiB
// regular file in its private directory, formats it and creates /fixture.
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <errno.h>
#include <ntfs-3g/volume.h>
#include <ntfs-3g/inode.h>
#include <ntfs-3g/attrib.h>
#include <ntfs-3g/dir.h>
#define CHECK(expr) do{if(!(expr)){perror(#expr);return 1;}}while(0)
int main(int argc,char**argv){
    if(argc!=3)return 2;
    if(!strcmp(argv[2],"virtual")){
        struct stat st;
        CHECK(!lstat(argv[1],&st)&&S_ISREG(st.st_mode)&&st.st_size==(16<<20));
        ntfs_volume*vol=ntfs_mount(argv[1],NTFS_MNT_RDONLY);CHECK(vol);
        ntfs_inode*node=ntfs_pathname_to_inode(vol,NULL,"/virtual");CHECK(node);
        ntfs_attr*data=ntfs_attr_open(node,AT_DATA,AT_UNNAMED,0);
        const int64_t base=INT64_C(1)<<40;
        CHECK(data&&data->data_size==base+8192*2113+4);
        char buf[8];
        CHECK(ntfs_attr_pread(data,0,4,buf)==4&&!memcmp(buf,"head",4));
        CHECK(ntfs_attr_pread(data,base/2,8,buf)==8&&!memcmp(buf,(char[8]){0},8));
        CHECK(ntfs_attr_pread(data,base+123,4,buf)==4&&!memcmp(buf,"tail",4));
        for(uint32_t i=1;i<=2113;i++){
            uint32_t pair[2]={1,0};
            CHECK(ntfs_attr_pread(data,base+8192*i-4,8,pair)==8);
            CHECK(!pair[0]&&pair[1]==i);
        }
        ntfs_attr_close(data);CHECK(!ntfs_inode_close(node));CHECK(!ntfs_umount(vol,0));
        return 0;
    }
    int compressed=!strcmp(argv[2],"compressed");
    if(!compressed&&strcmp(argv[2],"sparse"))return 2;
    struct stat st;
    CHECK(!lstat(argv[1],&st)&&S_ISREG(st.st_mode)&&st.st_size==(64<<20));
    ntfs_volume*vol=ntfs_mount(argv[1],NTFS_MNT_NONE);CHECK(vol);
    if(compressed)NVolSetCompression(vol);
    ntfs_inode*node=ntfs_pathname_to_inode(vol,NULL,"/fixture");CHECK(node);
    if(compressed){
        node->flags|=FILE_ATTR_COMPRESSED;
        NInoFileNameSetDirty(node);ntfs_inode_mark_dirty(node);
    }
    ntfs_attr*data=ntfs_attr_open(node,AT_DATA,AT_UNNAMED,0);CHECK(data&&!data->data_size);
    if(compressed){
        char bytes[65536];size_t n;long at=0;
        while((n=fread(bytes,1,sizeof bytes,stdin))){
            for(size_t k=0;k<n;){
                long wrote=ntfs_attr_pwrite(data,at+k,n-k,bytes+k);
                CHECK(wrote>0);k+=wrote;
            }
            at+=n;
        }
        CHECK(!ferror(stdin)&&at>65540);
    }else{
        CHECK(ntfs_attr_pwrite(data,0,4,"head")==4);
        CHECK(ntfs_attr_pwrite(data,327676,4,"tail")==4);
    }
    CHECK(!ntfs_attr_pclose(data));ntfs_attr_close(data);
    CHECK(!ntfs_inode_close(node));CHECK(!ntfs_umount(vol,0));
    return 0;
}
