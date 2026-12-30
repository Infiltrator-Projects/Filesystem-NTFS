// SPDX-License-Identifier: GPL-3.0-or-later
// OpenSSL is a test oracle only. The fixture uses disposable credentials
// and a synthetic envelope to test host binding independently of Windows.
#include "host.hpp"
#include <algorithm>
#include <openssl/evp.h>
#include <openssl/rand.h>
static u8 credential[32+448];
static bool mismatch=false;
static char scope[64]{};
static int keys(void*,const char*format,const char*id,u32 purpose,void*out,u32 cap,u32*bytes){
    REQUIRE(!std::strcmp(format,"ntfs")&&!std::strncmp(id,"efs-aes256/",11));
    REQUIRE(std::strlen(id)==44&&cap>=sizeof credential);
    if(purpose==IFS_FS_CREDENTIAL_NEW){
        REQUIRE(!*scope);std::strcpy(scope,id);
    }else REQUIRE(purpose==IFS_FS_CREDENTIAL_AUTH&&!std::strcmp(scope,id));
    std::memcpy(out,credential,sizeof credential);
    if(mismatch)((u8*)out)[55]^=1;
    *bytes=sizeof credential;return 0;
}
static void put(u8*p,u32 n){std::memcpy(p,&n,4);}
static void init(){
    REQUIRE(RAND_bytes(credential,32)==1);*scope=0;
    auto h=credential+32;put(h,448);put(h+8,2);put(h+64,76);put(h+76,1);
    auto df=h+80;put(df,368);put(df+4,20);put(df+8,256);put(df+12,112);
    auto cred=df+20;put(cred,92);put(cred+8,3);put(cred+12,64);put(cred+16,28);
    put(cred+28,20);put(cred+32,20);
    REQUIRE(RAND_bytes(cred+48,20)==1&&RAND_bytes(df+112,256)==1);
}
static void independent(const Disk&d,const std::vector<u8>&input,u32 off){
    u64 iv[2]={0x5816657be9161312ULL+off,0x1989adbe44918961ULL+off};
    auto ctx=EVP_CIPHER_CTX_new();REQUIRE(ctx);
    u8 block[512]{},result[528];int length=0,last=0;
    std::memcpy(block,input.data()+off,std::min<size_t>(512,input.size()-off));
    REQUIRE(EVP_EncryptInit_ex(ctx,EVP_aes_256_cbc(),nullptr,credential,(const u8*)iv)==1);
    REQUIRE(EVP_CIPHER_CTX_set_padding(ctx,0)==1);
    REQUIRE(EVP_EncryptUpdate(ctx,result,&length,block,sizeof block)==1);
    REQUIRE(EVP_EncryptFinal_ex(ctx,result+length,&last)==1&&length+last==512);
    EVP_CIPHER_CTX_free(ctx);
    REQUIRE(std::search(d.image.begin(),d.image.end(),result,result+512)!=d.image.end());
    REQUIRE(std::search(d.image.begin(),d.image.end(),credential,credential+32)==d.image.end());
}
int main(int argc,char**argv){
    REQUIRE(argc==2);Driver drv(argv[1],"ntfs");
    auto c=drv.c;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(drv.api,IFS_FS_GROUP_METADATA);
    auto a=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(drv.api,IFS_FS_GROUP_STREAMS);
    for(u32 sector:{512,4096}){
        Disk d(sector);auto rw=d.host(),bare=d.host(),ro=d.host(true);rw.credential=keys;ro.credential=keys;
        void*v=nullptr;Info info{};info.structure_bytes=sizeof info;init();
        OK(drv.v->format(&rw,1,"FILES",0));OK(c->mount(&rw,&v,&info));
        const char*path="/document";OK(c->create(v,path,IFS_FS_ENTRY_FILE));
        std::vector<u8> value(4173),read(4173);u32 got=0;
        for(u32 j=0;j<value.size();j++)value[j]=u8(j*17+j/9);
        OK(c->write(v,path,0,value.data(),value.size()));
        OK(a->write(v,path,"text",0,"clear",5,&got));
        IfsFsMetadataV2 meta{};meta.structure_bytes=sizeof meta;
        OK(m->get(v,path,&meta));meta.mask=IFS_FS_METADATA_ATTRIBUTES;meta.attributes|=0x4000;
        OK(m->set(v,path,&meta));
        REQUIRE(std::search(d.image.begin(),d.image.end(),value.begin(),value.end())==d.image.end());
        for(u32 off:{0,512,4096})independent(d,value,off);
        OK(c->unmount(v));OK(c->mount(&bare,&v,&info));auto before=d.io.writes;
        REQUIRE(c->read(v,path,0,read.data(),1)==IFS_FS_ACCESS);
        REQUIRE(c->write(v,path,0,"x",1)==IFS_FS_ACCESS&&before==d.io.writes);
        // Defragment opaque clusters without requesting a plaintext
        // credential. Subsequent reads still require the original key.
        void*plan=nullptr;u64 moved=0;
        OK(drv.df->plan(v,path,10,&plan));OK(drv.df->execute(v,plan,&moved));
        REQUIRE(moved>=value.size());OK(drv.df->verify(v,plan));drv.df->release_plan(v,plan);
        REQUIRE(c->read(v,path,0,read.data(),1)==IFS_FS_ACCESS);before=d.io.writes;
        OK(c->unmount(v));OK(c->mount(&rw,&v,&info));mismatch=true;
        REQUIRE(c->truncate(v,path,12)==IFS_FS_ACCESS&&before==d.io.writes);mismatch=false;
        OK(c->read(v,path,0,read.data(),read.size()));REQUIRE(read==value);
        OK(c->write(v,path,509,"sector",6));std::memcpy(value.data()+509,"sector",6);
        OK(c->write(v,path,8191,"more",4));value.resize(8195);std::memcpy(value.data()+8191,"more",4);
        OK(a->write(v,path,"text",5,"ly",2,&got));
        OK(a->write(v,path,"new",0,"aa",2,&got));OK(a->remove(v,path,"new"));
        for(u32 off:{0,512,4096,7680,8192})independent(d,value,off);
        OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
        read.resize(value.size());OK(c->read(v,path,0,read.data(),read.size()));REQUIRE(read==value);
        char text[10]{};OK(a->read(v,path,"text",0,text,10,&got));REQUIRE(got==7&&!std::strcmp(text,"clearly"));
        u8 header[448];OK(m->get_xattr(v,path,"system.ntfs_efsinfo",header,448,&got));
        REQUIRE(got==448&&!std::memcmp(header,credential+32,448));
        OK(c->unmount(v));OK(c->mount(&rw,&v,&info));
        OK(c->truncate(v,path,557));meta.attributes&=~0x4000;OK(m->set(v,path,&meta));
        OK(c->unmount(v));OK(c->mount(&bare,&v,&info));
        OK(c->read(v,path,0,read.data(),557));REQUIRE(!std::memcmp(value.data(),read.data(),557));
        // Encrypting a directory must never turn creation into a
        // two-step create-then-convert operation.
        const char*child="/private/sub/file";
        OK(c->create(v,"/private",IFS_FS_ENTRY_DIRECTORY));
        OK(c->create(v,"/private/old",IFS_FS_ENTRY_FILE));
        OK(m->get(v,"/private",&meta));meta.mask=IFS_FS_METADATA_ATTRIBUTES;meta.attributes|=0x4000;
        before=d.io.writes;
        REQUIRE(m->set(v,"/private",&meta)==IFS_FS_ACCESS&&d.io.writes==before);
        OK(c->unmount(v));OK(c->mount(&rw,&v,&info));
        init();OK(m->set(v,"/private",&meta));
        u8 parent_credential[sizeof credential];char parent_scope[sizeof scope];
        std::memcpy(parent_credential,credential,sizeof credential);
        std::memcpy(parent_scope,scope,sizeof scope);
        OK(m->get(v,"/private/old",&meta));REQUIRE(!(meta.attributes&0x4000));
        init();OK(c->create(v,"/private/sub",IFS_FS_ENTRY_DIRECTORY));
        OK(m->get(v,"/private/sub",&meta));REQUIRE(meta.attributes&0x4000);
        OK(c->unmount(v));OK(c->mount(&bare,&v,&info));before=d.io.writes;
        REQUIRE(c->create(v,child,IFS_FS_ENTRY_FILE)==IFS_FS_ACCESS&&before==d.io.writes);
        Entry e{};e.structure_bytes=sizeof e;REQUIRE(c->stat(v,child,&e)==IFS_FS_NOT_FOUND);
        OK(c->unmount(v));OK(c->mount(&rw,&v,&info));
        init();OK(c->create(v,child,IFS_FS_ENTRY_FILE));
        OK(m->get(v,child,&meta));REQUIRE(meta.attributes&0x4000);
        OK(c->unmount(v));OK(c->mount(&rw,&v,&info));
        OK(c->write(v,child,0,value.data(),value.size()));
        independent(d,value,4096);
        OK(c->unmount(v));OK(c->mount(&rw,&v,&info));
        OK(c->read(v,child,0,read.data(),read.size()));REQUIRE(read==value);
        OK(m->get(v,"/private",&meta));meta.mask=IFS_FS_METADATA_ATTRIBUTES;meta.attributes&=~0x4000u;
        std::memcpy(credential,parent_credential,sizeof credential);
        std::memcpy(scope,parent_scope,sizeof scope);
        OK(m->set(v,"/private",&meta));
        OK(c->create(v,"/private/plain",IFS_FS_ENTRY_FILE));
        OK(m->get(v,"/private/plain",&meta));REQUIRE(!(meta.attributes&0x4000));
        OK(m->get(v,child,&meta));REQUIRE(meta.attributes&0x4000);
        OK(c->remove(v,child));OK(c->remove(v,"/private/sub"));
        std::printf("EFS directory inheritance, missing credentials, fresh file and policy removal %u PASS\n",sector);
        u64 errors=1;OK(drv.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->unmount(v));REQUIRE(!d.allocated);
        std::printf("AES-256 EFS sectors checked with OpenSSL, credential binding and stream round trip %u PASS\n",sector);
    }
}
