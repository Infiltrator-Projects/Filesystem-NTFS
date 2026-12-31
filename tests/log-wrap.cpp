// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"
int main(int argc,char**argv){
 REQUIRE(argc==2);Driver d(argv[1],"ntfs");auto c=d.c;
 auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
 const auto data="/dir/Long File Name.txt",alias="/dir/LONGFI~1.TXT";
 for(auto sector:{512u,4096u}){
   Disk disk(sector,32u<<20);auto h=disk.host(),ro=disk.host(true);
   h.options_format_id="ntfs";h.options_data="logresident";h.options_bytes=11;
   OK(d.v->format(&h,1,"Wrap",0));void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
   h.options_data="shortnames";h.options_bytes=10;
   OK(c->mount(&h,&v,&info));OK(c->create(v,"/dir",IFS_FS_ENTRY_DIRECTORY));
   OK(c->create(v,data,IFS_FS_ENTRY_FILE));OK(c->write(v,data,0,"12345678",8));
   u64 reservation=24576;OK(m->set_xattr(v,data,"system.ntfs_allocation_size",&reservation,8,0));
   OK(c->unmount(v));
   h.options_data="logresident,sharedelete,shortnames";h.options_bytes=std::strlen((const char*)h.options_data);
   h.capabilities&=~IFS_FS_HOST_CLOCK;h.monotonic_ns=h.realtime_ns=nullptr;
   for(u32 i=1;i<=1100;i++){
     const u32 size=(i%2)?16383:5;
     OK(c->mount(&h,&v,&info));OK(c->truncate(v,i%2?data:alias,size));OK(c->unmount(v));
     OK(c->mount(&ro,&v,&info));Entry e{};e.structure_bytes=sizeof e;
     for(auto name:{data,alias}){
       OK(c->stat(v,name,&e));REQUIRE(e.size_bytes==size);
       u8 buf[16384];OK(c->read(v,name,0,buf,size));
       const u32 valid=i==1?8:5;REQUIRE(!std::memcmp(buf,"12345678",valid));
       for(u32 k=valid;k<size;k++)REQUIRE(!buf[k]);
     }
     if(i%508==0||i==1100){u64 errors=9;OK(d.v->check(v,0,&errors));REQUIRE(!errors);}
     OK(c->unmount(v));REQUIRE(!disk.allocated);
   }
   std::printf("1100 clockless size commits through DOS and long names across two log wraps, %u sectors PASS\n",sector);
 }
}
