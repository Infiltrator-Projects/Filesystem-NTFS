// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"
// The Windows checkpoint can share a page with records retired by the
// restart pair. Put the same empty checkpoint at a sector crossing
// and at the last possible position on a page, including both tails.
static void positioned(Driver&d,u32 sector){
 auto c=d.c;Disk disk(sector,16u<<20);auto rw=disk.host(),ro=disk.host(true),h=rw;
 h.options_format_id="ntfs";h.options_data="logresident";h.options_bytes=11;
 OK(d.v->format(&h,1,"Position",0));void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
 OK(c->mount(&rw,&v,&info));OK(c->create(v,"/record",IFS_FS_ENTRY_FILE));
 OK(c->write(v,"/record",0,"previous",8));
 IfsFsExtentV2 log{};u32 n=0;OK(d.df->map(v,"/$LogFile",0,&log,1,&n));REQUIRE(n==1&&log.length>=7*4096);
 OK(c->unmount(v));
 auto get=[](const u8*p,u32 size=8){u64 x=0;std::memcpy(&x,p,size);return x;};
 auto put=[](u8*p,u64 x,u32 size=8){std::memcpy(p,&x,size);};
 auto fix=[&](u8*p,bool seal){
   auto usa=p+get(p+4,2);REQUIRE(get(p+6,2)==9);
   for(u32 j=1;j<=8;j++){
     auto t=p+512*j-2;
     if(seal){std::memcpy(usa+2*j,t,2);std::memcpy(t,usa,2);}
     else{REQUIRE(get(t,2)==get(usa,2));std::memcpy(t,usa+2*j,2);}
   }
 };
 auto original=disk.image;
 for(u32 within:{1520u,3936u}){
   disk.image=original;auto base=disk.image.data()+log.physical_offset;
   const auto client=get(base+48)+(within-168)/8,first=client-13;
   for(u32 j=0;j<5;j++){
     auto p=base+j*4096;fix(p,false);
     if(j<2){put(p+48,client);put(p+112,first);put(p+120,client);}
     else{
       auto a=p+within-104;std::memmove(a,p+64,264);std::memset(p+64,0x9b,within-168);
       if(j==4)put(p+8,client);
       put(p+32,client);put(p+24,within+160,2);
       put(a,first);put(a+104,client);put(a+160,first);put(a+256,first);
     }
     fix(p,true);
   }
   const auto saved=disk.image;
   for(bool flush:{false,true})for(u32 fail=1;fail<=9;fail++){
     disk.image=saved;OK(c->mount(&h,&v,&info));
     if(flush)disk.fail_flush=disk.io.flushes+fail;else disk.fail_write=disk.io.writes+fail;
     REQUIRE(c->write(v,"/record",0,"new data",8)==IFS_FS_IO_ERROR);
     REQUIRE(c->unmount(v)==IFS_FS_IO_ERROR);disk.fail_flush=disk.fail_write=0;
     const bool committed=fail>(flush?1u:2u);
     if(!committed)REQUIRE(saved==disk.image);
     OK(c->mount(&rw,&v,&info));u64 done=0;OK(d.v->repair(v,0,&done));
     REQUIRE(done==u64(committed&&!(flush&&fail==9)));OK(c->unmount(v));
     OK(c->mount(&ro,&v,&info));char bytes[8];OK(c->read(v,"/record",0,bytes,8));
     REQUIRE(!std::memcmp(bytes,committed?"new data":"previous",8));u64 errors=1;
     OK(d.v->check(v,0,&errors));REQUIRE(!errors);OK(c->unmount(v));REQUIRE(!disk.allocated);
   }
   // An inconsistent client LSN must be refused before any write.
   disk.image=saved;auto page=disk.image.data()+log.physical_offset+4*4096;
   fix(page,false);put(page+within+56,first-1);fix(page,true);
   const auto writes=disk.io.writes;
   OK(c->mount(&h,&v,&info));REQUIRE(c->write(v,"/record",0,"new data",8)==IFS_FS_UNSUPPORTED);
   OK(c->unmount(v));REQUIRE(writes==disk.io.writes&&!disk.allocated);
   std::printf("LFS 1.1 checkpoint offset %u sector %u: 18 interruptions and conflicting LSN PASS\n",within,sector);
 }
}
int main(int argc,char**argv){
 REQUIRE(argc==2);Driver d(argv[1],"ntfs");auto c=d.c;
 auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
 const auto data="/dir/Long File Name.txt",alias="/dir/LONGFI~1.TXT";
 for(auto sector:{512u,4096u}){
   positioned(d,sector);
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
