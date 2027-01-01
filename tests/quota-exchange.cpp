// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"
// Both returned images have resident version-2 indexes in FILE 24.
// Change a copy through the mapped MFT, including the sector trailers.
static void damage(u8*r,u32 owner,bool totals){
    auto get=[](const u8*p,u32 n=4){u32 x=0;std::memcpy(&x,p,n);return x;};
    auto put=[](u8*p,u64 x,u32 n=4){std::memcpy(p,&x,n);};
    REQUIRE(!std::memcmp(r,"FILE",4)&&get(r+6,2)==3&&get(r+4,2)<=506);
    auto usa=r+get(r+4,2);
    for(u32 k=1;k<=2;k++){
        REQUIRE(get(r+512*k-2,2)==get(usa,2));
        std::memcpy(r+512*k-2,usa+k*2,2);
    }
    u32 found=0,marked=0;
    for(auto a=r+get(r+20,2);a+8<=r+1024&&get(a)!=UINT32_MAX;a+=get(a+4)){
        REQUIRE(get(a+4)>=24&&get(a+4)<=u32(r+1024-a));
        if(get(a)!=0x90||a[9]!=2)continue;
        auto key=get(a+get(a+10,2));
        if(key!=(totals?0x00510024u:0x004f0024u))continue;
        auto index=a+get(a+20,2)+16;const auto end=get(index+4);
        REQUIRE(end<=get(a+16)-16);
        for(auto e=index+get(index);e+16<=index+end&&!(get(e+12,2)&2);e+=get(e+8,2)){
            const auto length=get(e+8,2),offset=get(e,2);
            REQUIRE(length>=24&&length<=u32(index+end-e)&&offset+get(e+2,2)<=length);
            REQUIRE(!(get(e+12,2)&1));
            if(totals){
                REQUIRE(get(e+2,2)>=48&&get(e+offset)==2);
                if(get(e+16)==1){put(e+offset+4,get(e+offset+4)|0x200);++marked;}
                if(get(e+16)==owner){put(e+offset+8,13,8);++found;}
            }else if(get(e+offset)==owner){
                std::memmove(e,e+length,index+end-e-length);
                std::memset(index+end-length,0,length);put(index+4,end-length);++found;break;
            }
        }
    }
    REQUIRE(found==1&&marked==u32(totals));
    for(u32 k=1;k<=2;k++){
        std::memcpy(usa+k*2,r+512*k-2,2);
        std::memcpy(r+512*k-2,usa,2);
    }
}
// On both volume origins, check the policy and the SID-specific quota
// written by Windows. Cold reopen with a different implementation each way.
int main(int argc,char**argv){
    REQUIRE(argc==4||argc==5);
    Driver d(argv[1],"ntfs");auto c=d.c;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    Disk disk(512,128ull<<20);auto h=disk.host();
    const bool create=!std::strcmp(argv[2],"create");
    if(create){REQUIRE(argc==4);OK(d.v->format(&h,1,"ACCOUNTING",0));}
    else{
        REQUIRE(argc==5&&!std::strcmp(argv[2],"returned"));
        auto f=std::fopen(argv[3],"rb");REQUIRE(f);
        REQUIRE(std::fread(disk.image.data(),1,disk.image.size(),f)==disk.image.size());
        REQUIRE(std::fgetc(f)==EOF&&!std::ferror(f)&&!std::fclose(f));
    }
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;OK(c->mount(&h,&v,&info));
    const auto control="system.ntfs_quota_control";
    u64 policy[6]={0,0,0,16777216,33554432,1},current[6]{};u32 n=0;
    if(create){
        OK(m->set_xattr(v,"/",control,policy,48,0));
        OK(c->create(v,"/from-provider.txt",IFS_FS_ENTRY_FILE));
        OK(c->write(v,"/from-provider.txt",0,"quota",5));
    }
    OK(m->get_xattr(v,"/",control,current,sizeof current,&n));REQUIRE(n==48&&(current[5]&3)==1);
    if(create)REQUIRE(!std::memcmp(policy,current,48));
    else{
        u64 fixed=1;const auto before=disk.io.writes;
        OK(d.v->repair(v,256,&fixed));REQUIRE(!fixed&&disk.io.writes==before);
        u8 list[8192]{};
        OK(m->get_xattr(v,"/","system.ntfs_quota",list,sizeof list,&n));
        const u32 bytes=n;
        u8 w[12]{};u64 used_win=0;u32 owner=0;
        OK(m->get_xattr(v,"/from-windows.txt","system.ntfs_quota_charge",w,sizeof w,&n));
        std::memcpy(&owner,w,4);std::memcpy(&used_win,w+4,8);
        REQUIRE(n==12&&owner>=256&&used_win==1024);
        IfsFsExtentV2 map[64]{};OK(d.df->map(v,"/$MFT",0,map,64,&n));
        u64 base=0;
        for(u32 k=0;k<n;k++)if(!map[k].logical_offset&&map[k].length>=25*1024)
            base=map[k].physical_offset;
        REQUIRE(base&&base<=disk.image.size()-25*1024);
        OK(c->unmount(v));
        {
            const auto saved=disk.image;
            for(u32 flag:{128u,256u}){
                std::memcpy(disk.image.data(),saved.data(),saved.size());
                damage(disk.image.data()+base+24*1024,owner,flag==256);
                OK(c->mount(&h,&v,&info));const auto initial=disk.io.writes;
                REQUIRE(d.v->repair(v,flag==128?256:128,&fixed)!=0&&!fixed&&disk.io.writes==initial);
                OK(d.v->repair(v,flag,&fixed));REQUIRE(fixed==(flag==256?2u:1u));
                OK(c->unmount(v));OK(c->mount(&h,&v,&info));
                u8 check[8192]{};
                OK(m->get_xattr(v,"/","system.ntfs_quota",check,sizeof check,&n));
                REQUIRE(n==bytes&&!std::memcmp(check,list,bytes));
                OK(d.v->repair(v,flag,&fixed));REQUIRE(!fixed);
                OK(c->unmount(v));
            }
        }
        std::printf("Windows owner map and stale charge recovered, 1024-byte resident charge, cold comparison PASS\n");
        OK(c->mount(&h,&v,&info));n=bytes;
        bool found=false;
        for(u32 j=0;j<n;){
            REQUIRE(n-j>=48);u64 soft,hard;u32 next;
            std::memcpy(&next,list+j,4);std::memcpy(&soft,list+j+24,8);std::memcpy(&hard,list+j+32,8);
            if(soft==5242880&&hard==10485760)found=true;
            if(!next)break;
            REQUIRE(next<=n-j&&next%8==0);j+=next;
        }
        REQUIRE(found);char input[6];OK(c->read(v,"/from-windows.txt",0,input,sizeof input));
        REQUIRE(!std::memcmp(input,"native",6));
        OK(c->create(v,"/from-linux.txt",IFS_FS_ENTRY_FILE));
        OK(c->write(v,"/from-linux.txt",0,"reopen",6));
        u8 charge[12];OK(m->get_xattr(v,"/from-linux.txt","system.ntfs_quota_charge",charge,sizeof charge,&n));
        u64 used;std::memcpy(&used,charge+4,8);REQUIRE(n==12&&used==1024);
        OK(d.v->repair(v,256,&fixed));REQUIRE(!fixed);
    }
    u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    auto f=std::fopen(argv[argc-1],"wbx");REQUIRE(f);
    REQUIRE(std::fwrite(disk.image.data(),1,disk.image.size(),f)==disk.image.size()&&!std::fclose(f));
    std::printf("NTFS owner quota exchange %s PASS\n",argv[3]);
}
