// SPDX-License-Identifier: GPL-3.0-or-later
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
#include <ntfs-3g/object_id.h>
#define CHECK(expr) do{if(!(expr)){perror(#expr);return 1;}}while(0)
int main(int argc,char**argv){
    if(argc!=3)return 2;
    struct stat st;
    CHECK(!lstat(argv[1],&st)&&S_ISREG(st.st_mode)&&st.st_size==(64<<20));
    int create=!strcmp(argv[2],"prepare");
    CHECK(create||!strcmp(argv[2],"verify"));
    ntfs_volume*vol=ntfs_mount(argv[1],create?NTFS_MNT_NONE:NTFS_MNT_RDONLY);CHECK(vol);
    unsigned char id[64],got[64];
    for(unsigned i=0;i<sizeof id;i++)id[i]=i+1;
    ntfs_inode*node=ntfs_pathname_to_inode(vol,NULL,"/fixture");CHECK(node);
    if(create){
        CHECK(!ntfs_set_ntfs_object_id(node,(const char*)id,64,0));
    }else{
        id[63]=0x81;
        CHECK(ntfs_get_ntfs_object_id(node,(char*)got,64)==64&&!memcmp(id,got,64));
    }
    CHECK(!ntfs_inode_close(node));
    if(!create)for(unsigned n=2;n<=61;n++){
        char path[24];snprintf(path,sizeof path,"/entry-%u",n);
        node=ntfs_pathname_to_inode(vol,NULL,path);CHECK(node);
        id[0]=n;
        CHECK(ntfs_get_ntfs_object_id(node,(char*)got,64)==64&&!memcmp(id,got,64));
        CHECK(!ntfs_inode_close(node));
    }
    CHECK(!ntfs_umount(vol,0));
    if(!create)puts("NTFS-3G verified 61 IDs and extended tracking data in a split $O index");
    return 0;
}
