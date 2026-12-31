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
#include <ntfs-3g/reparse.h>
#define CHECK(expr) do{if(!(expr)){perror(#expr);return 1;}}while(0)
int main(int argc,char**argv){
    const int verify=argc==3&&!strcmp(argv[2],"verify");
    if(argc!=2&&!verify)return 2;
    struct stat st;
    CHECK(!lstat(argv[1],&st)&&S_ISREG(st.st_mode)&&st.st_size==(64<<20));
    ntfs_volume*vol=ntfs_mount(argv[1],NTFS_MNT_NONE);CHECK(vol);
    ntfs_inode*node=ntfs_pathname_to_inode(vol,NULL,"/lx");CHECK(node);
    if(verify){
        char *target=ntfs_make_symlink(node,"/");
        CHECK(target&&!strcmp(target,"../folder/na\xc3\xafve/\xf0\x9f\x98\x80"));
        free(target);
        CHECK(!ntfs_inode_close(node));CHECK(!ntfs_umount(vol,0));
        puts("NTFS-3G decoded the provider LX target PASS");
        return 0;
    }
    const ntfschar path[]={'.','.','/','g','o','a','l',0};
    CHECK(!ntfs_reparse_set_wsl_symlink(node,path,sizeof path/sizeof path[0]-1));
    CHECK(!ntfs_inode_close(node));
    node=ntfs_pathname_to_inode(vol,NULL,"/fixture");CHECK(node);
    // Relative symbolic link with nonzero substitute offset and a
    // surrogate pair. Its display name is deliberately different.
    const unsigned char data[]={
        12,0,0,160,30,0,0,0, 6,0,12,0,0,0,4,0,1,0,0,0,
        'x',0,'y',0,0,0, 'a',0,'b',0,'c',0,'d',0,0x3d,0xd8,0,0xde};
    CHECK(!ntfs_set_ntfs_reparse_data(node,(const char*)data,sizeof data,0));
    CHECK(!ntfs_inode_close(node));CHECK(!ntfs_umount(vol,0));
    return 0;
}
