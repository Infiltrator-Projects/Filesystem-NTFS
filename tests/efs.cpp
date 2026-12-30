// SPDX-License-Identifier: GPL-3.0-or-later
// OpenSSL is a test oracle only. The fixture uses disposable credentials
// and a synthetic envelope to test host binding independently of Windows.
#include "host.hpp"
#include "historical.hpp"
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
static size_t independent(const Disk&d,const std::vector<u8>&input,u32 off){
    u64 iv[2]={0x5816657be9161312ULL+off,0x1989adbe44918961ULL+off};
    auto ctx=EVP_CIPHER_CTX_new();REQUIRE(ctx);
    u8 block[512]{},result[528];int length=0,last=0;
    std::memcpy(block,input.data()+off,std::min<size_t>(512,input.size()-off));
    REQUIRE(EVP_EncryptInit_ex(ctx,EVP_aes_256_cbc(),nullptr,credential,(const u8*)iv)==1);
    REQUIRE(EVP_CIPHER_CTX_set_padding(ctx,0)==1);
    REQUIRE(EVP_EncryptUpdate(ctx,result,&length,block,sizeof block)==1);
    REQUIRE(EVP_EncryptFinal_ex(ctx,result+length,&last)==1&&length+last==512);
    EVP_CIPHER_CTX_free(ctx);
    const auto where=std::search(d.image.begin(),d.image.end(),result,result+512);
    REQUIRE(where!=d.image.end());
    REQUIRE(std::search(d.image.begin(),d.image.end(),credential,credential+32)==d.image.end());
    return where-d.image.begin();
}
// Independent legacy import oracle. Build sectors only for the
// disposable fixture, using a fresh key and synthetic envelope.
static u8 response[48+448];
static u32 grant=0;
static int historic_key(void*,const char*format,const char*id,u32 purpose,void*out,u32 cap,u32*size){
    REQUIRE(!std::strcmp(format,"ntfs")&&!std::strcmp(id,scope));
    REQUIRE(purpose==IFS_FS_CREDENTIAL_AUTH&&cap>=sizeof response);
    if(grant){
        REQUIRE(cap>=sizeof response+4);
        std::memcpy(out,response,48);put((u8*)out+48,grant);
        std::memcpy((u8*)out+52,response+48,448);*size=sizeof response+4;
    }else{
        std::memcpy(out,response,sizeof response);*size=sizeof response;
    }
    return 0;
}
static void historic_sector(u8*dst,const u8*src,u32 off,bool desx){
    const u64 iv=0x169119629891ad13ULL+off;
    auto ctx=EVP_CIPHER_CTX_new();REQUIRE(ctx);
    const u8*key=response+16;
    if(!desx){
        REQUIRE(EVP_EncryptInit_ex(ctx,EVP_des_ede3_cbc(),nullptr,key,(const u8*)&iv)==1);
        REQUIRE(EVP_CIPHER_CTX_set_padding(ctx,0)==1);
        int n=0,tail=0;
        REQUIRE(EVP_EncryptUpdate(ctx,dst,&n,src,512)==1&&n==512);
        REQUIRE(EVP_EncryptFinal_ex(ctx,dst+n,&tail)==1&&!tail);
    }else{
        auto digest=[&](const char*salt,u8*md){
            u8 input[28];std::memcpy(input,key,16);std::memcpy(input+16,salt,12);
            unsigned n=0;
            REQUIRE(EVP_Digest(input,sizeof input,md,&n,EVP_md5(),nullptr)==1&&n==16);
        };
        u8 a[16],b[16],des[24]{};
        digest("Dan Simon  ",a);digest("Scott Field",b);
        for(u32 i=0;i<24;i++)des[i]=a[8*((i%8)/4)+i%4]^a[8*((i%8)/4)+i%4+4];
        // EDE with the same test key in all three positions implements
        // one DES permutation using OpenSSL's built-in provider.
        REQUIRE(EVP_DecryptInit_ex(ctx,EVP_des_ede3_ecb(),nullptr,des,nullptr)==1);
        REQUIRE(EVP_CIPHER_CTX_set_padding(ctx,0)==1);
        const u8*chain=(const u8*)&iv;
        for(u32 i=0;i<512;i+=8){
            u8 in[8];int n=0;
            for(u32 j=0;j<8;j++)in[j]=src[i+j]^chain[j]^b[8+j];
            REQUIRE(EVP_DecryptUpdate(ctx,dst+i,&n,in,8)==1&&n==8);
            for(u32 j=0;j<8;j++)dst[i+j]^=b[j];
            chain=dst+i;
        }
        int tail=0;REQUIRE(EVP_DecryptFinal_ex(ctx,dst+512,&tail)==1&&!tail);
    }
    EVP_CIPHER_CTX_free(ctx);
}
static void legacy_read(Driver&drv,u32 sector){
    Disk disk(sector,16ull<<20);auto h=disk.host();init();h.credential=keys;
    auto c=drv.c;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(drv.api,IFS_FS_GROUP_METADATA);
    void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
    OK(drv.v->format(&h,1,"IMPORT",0));OK(c->mount(&h,&v,&info));
    const auto file="/legacy";OK(c->create(v,file,IFS_FS_ENTRY_FILE));
    std::vector<u8> data(1536),read(1536);
    REQUIRE(RAND_bytes(data.data(),1487)==1);
    OK(c->write(v,file,0,data.data(),1487));
    IfsFsMetadataV2 meta{};meta.structure_bytes=sizeof meta;
    OK(m->get(v,file,&meta));meta.mask=IFS_FS_METADATA_ATTRIBUTES;meta.attributes|=0x4000;
    OK(m->set(v,file,&meta));OK(c->unmount(v));
    size_t at[3];
    for(u32 j=0;j<3;j++)at[j]=independent(disk,data,512*j);
    h.credential=historic_key;
    const auto baseline=disk.image;
    for(bool desx:{false,true}){
        disk.image=baseline;
        std::memset(response,0,sizeof response);
        put(response,desx?16:24);put(response+8,desx?0x6604:0x6603);
        REQUIRE(RAND_bytes(response+16,desx?16:24)==1);
        std::memcpy(response+48,credential+32,448);
        for(u32 j=0;j<3;j++)historic_sector(disk.image.data()+at[j],data.data()+j*512,j*512,desx);
        auto writes=disk.io.writes;
        OK(c->mount(&h,&v,&info));
        for(u32 index:{0u,8u,47u,159u}){
            response[index]^=1;
            REQUIRE(c->read(v,file,0,read.data(),1)==IFS_FS_ACCESS);
            response[index]^=1;
        }
        OK(c->read(v,file,0,read.data(),1487));
        REQUIRE(!std::memcmp(read.data(),data.data(),1487));
        OK(c->read(v,file,507,read.data(),980));
        REQUIRE(!std::memcmp(read.data(),data.data()+507,980));
        REQUIRE(c->write(v,file,0,"x",1)==IFS_FS_ACCESS);
        REQUIRE(c->truncate(v,file,40)==IFS_FS_ACCESS);
        OK(c->unmount(v));REQUIRE(writes==disk.io.writes&&!disk.allocated);
        const auto source=disk.image;
        // In the Windows 2000 layout bytes 44..47 belong to the update
        // sequence array. The host must still see the actual FILE ID.
        old_headers(disk,false);
        auto earlier=disk.host(true);earlier.credential=historic_key;
        OK(c->mount(&earlier,&v,&info));
        OK(c->read(v,file,507,read.data(),980));
        REQUIRE(!std::memcmp(read.data(),data.data()+507,980));
        OK(c->unmount(v));REQUIRE(writes==disk.io.writes&&!disk.allocated);
        // Exercise the same credential binding on a writable short
        // record and reread across a cipher sector boundary after reopen.
        grant=2;OK(c->mount(&h,&v,&info));
        OK(c->write(v,file,509,"earlier",7));OK(c->unmount(v));
        grant=0;OK(c->mount(&earlier,&v,&info));
        OK(c->read(v,file,507,read.data(),980));
        REQUIRE(!std::memcmp(read.data(),data.data()+507,2));
        REQUIRE(!std::memcmp(read.data()+2,"earlier",7));
        REQUIRE(!std::memcmp(read.data()+9,data.data()+516,971));
        OK(c->unmount(v));REQUIRE(!disk.allocated);
        disk.image=source;writes=disk.io.writes;
        // Existing import credentials are unchanged. An explicit
        // FILE_WRITE_DATA grant is bound to the same exact envelope.
        const auto a=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(drv.api,IFS_FS_GROUP_STREAMS);
        OK(c->mount(&h,&v,&info));
        for(u32 denied:{1u,3u,0xffffffffu}){
            grant=denied;
            REQUIRE(c->write(v,file,0,"x",1)==IFS_FS_ACCESS&&disk.io.writes==writes);
        }
        grant=2;
        for(u32 index:{0u,8u,47u,159u}){
            response[index]^=1;
            REQUIRE(c->write(v,file,0,"x",1)==IFS_FS_ACCESS&&disk.io.writes==writes);
            response[index]^=1;
        }
        std::vector<u8> expected=data;
        std::memcpy(expected.data()+509,"boundary",8);
        OK(c->write(v,file,509,"boundary",8));
        OK(c->truncate(v,file,1031));expected.resize(1031);
        OK(c->truncate(v,file,4113));expected.resize(4113,0);
        OK(c->write(v,file,4094,"updated",7));std::memcpy(expected.data()+4094,"updated",7);
        u32 actual=0;
        OK(a->write(v,file,"side",509,"original",8,&actual));REQUIRE(actual==8);
        OK(a->write(v,file,"side",510,"change",6,&actual));REQUIRE(actual==6);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
        // Independently verify all ciphertext at its mapped position,
        // including partial-sector padding after truncate and extension.
        auto auth=disk.host(true);auth.credential=historic_key;
        OK(c->mount(&auth,&v,&info));
        IfsFsExtentV2 ext[32]{};u32 extent_count=0;
        REQUIRE(drv.df->map(v,file,0,ext,32,&extent_count)==IFS_FS_UNSUPPORTED&&!extent_count);
        // The public map cannot describe ciphertext. Decode the FILE's
        // nonresident DATA run directly from this disposable MFT.
        OK(drv.df->map(v,"/$MFT",0,ext,32,&extent_count));REQUIRE(extent_count);
        const auto get=[](const u8*p,u32 n){u64 x=0;std::memcpy(&x,p,n);return x;};
        const auto ref=std::strtoull(scope+28,nullptr,16);
        const int code=int8_t(disk.image[64]);
        const u32 record_bytes=code<0?1u<<-code:code*info.block_bytes;
        const auto at_file=(ref&0xffffffffffffULL)*record_bytes;
        std::vector<u8> row(record_bytes);
        for(u32 k=0;k<extent_count;k++){
            const auto&e=ext[k];
            if(at_file<e.logical_offset||at_file+record_bytes>e.logical_offset+e.length)continue;
            std::memcpy(row.data(),disk.image.data()+e.physical_offset+(at_file-e.logical_offset),record_bytes);
        }
        auto r=row.data();REQUIRE(!std::memcmp(r,"FILE",4)&&get(r+16,2)==ref>>48);
        auto usa=r+get(r+4,2);
        for(u32 k=1;k<=record_bytes/512;k++){
            REQUIRE(get(r+512*k-2,2)==get(usa,2));
            std::memcpy(r+512*k-2,usa+2*k,2);
        }
        auto attr=r+get(r+20,2);
        while(get(attr,4)!=128){
            const auto length=get(attr+4,4);
            REQUIRE(length>=24&&length<=size_t(r+record_bytes-attr)-8);
            attr+=length;
        }
        REQUIRE(attr[8]&&!attr[9]&&get(attr+12,2)==0x4000&&get(attr+48,8)==expected.size());
        auto runs=attr+get(attr+32,2);
        u64 start_cluster=0,logical=0;extent_count=0;
        while(*runs){
            const u32 n=*runs&15,m=*runs>>4;++runs;
            REQUIRE(n&&m&&n<=8&&m<=8&&extent_count<32);
            auto length=get(runs,n)*info.block_bytes;
            const u64 sign=1ull<<(8*m-1);
            start_cluster+=(get(runs+n,m)^sign)-sign;
            auto&e=ext[extent_count++];e.logical_offset=logical;
            e.physical_offset=start_cluster*info.block_bytes;e.length=length;
            logical+=length;runs+=n+m;
        }
        REQUIRE(logical>=expected.size());
        read.resize(expected.size());
        OK(c->read(v,file,0,read.data(),read.size()));REQUIRE(read==expected);
        for(u32 j=0;j<expected.size();j+=512){
            u8 clear[512]{},ciphertext[512];
            std::memcpy(clear,expected.data()+j,std::min<size_t>(512,expected.size()-j));
            historic_sector(ciphertext,clear,j,desx);
            bool found=false;
            for(u32 k=0;k<extent_count;k++){
                if(j<ext[k].logical_offset||j-ext[k].logical_offset>=ext[k].length)continue;
                const auto addr=ext[k].physical_offset+(j-ext[k].logical_offset);
                REQUIRE(addr+512<=disk.image.size());
                REQUIRE(!std::memcmp(disk.image.data()+addr,ciphertext,512));found=true;
            }
            REQUIRE(found);
        }
        u8 envelope[448]{};
        OK(m->get_xattr(v,file,"system.ntfs_efsinfo",envelope,448,&actual));
        REQUIRE(actual==448&&!std::memcmp(envelope,response+48,448));
        OK(a->read(v,file,"side",0,read.data(),read.size(),&actual));REQUIRE(actual==517);
        for(int j=0;j<509;j++)REQUIRE(!read[j]);
        REQUIRE(!std::memcmp(read.data()+509,"ochangel",8));
        OK(c->unmount(v));OK(c->mount(&h,&v,&info));
        grant=0;writes=disk.io.writes;
        REQUIRE(a->remove(v,file,"side")==IFS_FS_ACCESS&&writes==disk.io.writes);
        grant=2;OK(a->remove(v,file,"side"));
        u64 errors=1;OK(drv.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
        grant=0;disk.image=source;writes=disk.io.writes;
        // An explicit credential-authorised conversion can import the
        // complete file without generating new legacy ciphertext.
        OK(c->mount(&h,&v,&info));meta.attributes&=~0x4000;
        response[159]^=1;REQUIRE(m->set(v,file,&meta)==IFS_FS_ACCESS&&disk.io.writes==writes);
        response[159]^=1;OK(m->set(v,file,&meta));OK(c->unmount(v));
        auto plain=disk.host(true);OK(c->mount(&plain,&v,&info));
        OK(c->read(v,file,0,read.data(),1487));REQUIRE(!std::memcmp(read.data(),data.data(),1487));
        u32 n=0;REQUIRE(m->get_xattr(v,file,"system.ntfs_efsinfo",nullptr,0,&n)==IFS_FS_NOT_FOUND);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
        std::printf("Authorised %s EFS import, credential-gated edits, independent ciphertext and conversion on %u-byte sectors PASS\n",desx?"DES-X":"3DES",sector);
    }
}
static void listed_efs(Driver&drv,u32 sector){
    Disk d(sector,32ull<<20);
    auto h=d.host(),ro=d.host(true),bare=d.host();
    h.credential=keys;ro.credential=keys;init();
    auto c=drv.c;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(drv.api,IFS_FS_GROUP_METADATA);
    auto a=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(drv.api,IFS_FS_GROUP_STREAMS);
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    OK(drv.v->format(&h,1,"MANY",0));OK(c->mount(&h,&v,&info));
    const char*file="/Annual statement",*alias="/ANNUAL~1";
    OK(c->create(v,file,IFS_FS_ENTRY_FILE));
    OK(m->set_xattr(v,file,"system.ntfs_dos_name",alias+1,8,0));
    OK(m->hardlink(v,file,"/other"));
    std::vector<u8> value(4700),read(value.size());
    REQUIRE(RAND_bytes(value.data(),value.size())==1);
    OK(c->write(v,file,0,value.data(),value.size()));
    char name[16];u32 got=0;
    for(int j=0;j<40;j++){
        std::snprintf(name,sizeof name,"side-%02d",j);
        OK(a->write(v,file,name,0,value.data()+j,543,&got));REQUIRE(got==543);
    }
    IfsFsMetadataV2 meta{};meta.structure_bytes=sizeof meta;
    OK(m->get(v,file,&meta));meta.mask=IFS_FS_METADATA_ATTRIBUTES;meta.attributes|=0x4000;
    OK(m->set(v,file,&meta));OK(c->unmount(v));
    for(u32 off:{0,512,4096})independent(d,value,off);
    REQUIRE(std::search(d.image.begin(),d.image.end(),value.begin(),value.begin()+512)==d.image.end());
    OK(c->mount(&bare,&v,&info));auto writes=d.io.writes;
    REQUIRE(a->read(v,file,"side-39",0,read.data(),4,&got)==IFS_FS_ACCESS);
    REQUIRE(a->remove(v,file,"side-39")==IFS_FS_ACCESS&&d.io.writes==writes);
    OK(c->unmount(v));OK(c->mount(&h,&v,&info));
    mismatch=true;REQUIRE(c->write(v,file,0,"x",1)==IFS_FS_ACCESS&&writes==d.io.writes);mismatch=false;
    OK(c->write(v,alias,511,"over",4));
    OK(a->write(v,"/other","side-39",509,"cross",5,&got));REQUIRE(got==5);
    OK(a->write(v,alias,"extra",0,"new",3,&got));REQUIRE(got==3);
    OK(a->remove(v,file,"side-20"));
    OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
    auto verify=[&](){
        OK(c->read(v,"/other",0,read.data(),read.size()));
        auto copy=value;std::memcpy(copy.data()+511,"over",4);REQUIRE(copy==read);
        for(int j=0;j<40;j++){
            std::snprintf(name,sizeof name,"side-%02d",j);
            int rc=a->read(v,alias,name,0,read.data(),read.size(),&got);
            if(j==20){REQUIRE(rc==IFS_FS_NOT_FOUND);continue;}
            OK(rc);REQUIRE(got==543);
            std::memcpy(copy.data(),value.data()+j,543);
            if(j==39)std::memcpy(copy.data()+509,"cross",5);
            REQUIRE(!std::memcmp(copy.data(),read.data(),543));
        }
        OK(a->read(v,file,"extra",0,read.data(),3,&got));REQUIRE(got==3&&!std::memcmp(read.data(),"new",3));
    };
    verify();OK(c->unmount(v));OK(c->mount(&h,&v,&info));
    meta.attributes&=~0x4000;OK(m->set(v,alias,&meta));OK(c->unmount(v));
    OK(c->mount(&bare,&v,&info));verify();
    u64 errors=1;OK(drv.v->check(v,0,&errors));REQUIRE(!errors);OK(c->unmount(v));REQUIRE(!d.allocated);
    std::printf("EFS conversion and edits across FILE extension records with 40 streams, aliases and hard links %u PASS\n",sector);
}
static void fragmented(Driver&drv,u32 sector){
    // Leave alternating occupied and free ranges on a small real
    // formatted volume. Neither the plain file nor its replacement
    // fits in any individual free range.
    Disk d(sector,16ull<<20);
    auto rw=d.host(),ro=d.host(true);rw.credential=keys;ro.credential=keys;init();
    auto c=drv.c;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(drv.api,IFS_FS_GROUP_METADATA);
    void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
    OK(drv.v->format(&rw,1,"SPANS",0));OK(c->mount(&rw,&v,&info));
    const u32 unit=info.block_bytes;
    const char*path="/spanned";OK(c->create(v,path,IFS_FS_ENTRY_FILE));
    for(char k='a';k<='p';k++){
        char name[]="/a";name[1]=k;
        OK(c->create(v,name,IFS_FS_ENTRY_FILE));OK(c->truncate(v,name,unit*36));
    }
    OK(c->create(v,"/bulk",IFS_FS_ENTRY_FILE));
    OK(drv.v->query(v,&info));REQUIRE(info.free_bytes>unit*12);
    OK(c->truncate(v,"/bulk",info.free_bytes-unit*10));
    for(char k='a';k<='p';k+=2){
        char name[]="/a";name[1]=k;OK(c->remove(v,name));
    }
    std::vector<u8> value(unit*88+17),read(value.size());
    for(u32 k=0;k<value.size();k++)value[k]=u8(k*5+k/91);
    OK(c->write(v,path,0,value.data(),value.size()));
    IfsFsExtentV2 extent[128]{};u32 n=0;
    OK(drv.df->map(v,path,0,extent,128,&n));REQUIRE(n>=3);
    IfsFsMetadataV2 meta{};meta.structure_bytes=sizeof meta;
    OK(m->get(v,path,&meta));meta.mask=IFS_FS_METADATA_ATTRIBUTES;meta.attributes|=0x4000;
    OK(m->set(v,path,&meta));
    independent(d,value,unit*45);independent(d,value,unit*88);
    OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
    OK(c->read(v,path,0,read.data(),read.size()));REQUIRE(value==read);
    OK(c->unmount(v));OK(c->mount(&rw,&v,&info));
    const auto off=36*unit-2;
    OK(c->write(v,path,off,"crossing",8));std::memcpy(value.data()+off,"crossing",8);
    meta.attributes&=~0x4000u;OK(m->set(v,path,&meta));
    OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
    OK(c->read(v,path,0,read.data(),read.size()));REQUIRE(value==read);
    u64 errors=1;OK(drv.v->check(v,0,&errors));REQUIRE(!errors);
    OK(c->unmount(v));REQUIRE(!d.allocated);
    std::printf("Fragmented NTFS DATA and EFS conversion with %u-byte sectors PASS\n",sector);
}
int main(int argc,char**argv){
    REQUIRE(argc==2);Driver drv(argv[1],"ntfs");
    auto c=drv.c;
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(drv.api,IFS_FS_GROUP_METADATA);
    auto a=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(drv.api,IFS_FS_GROUP_STREAMS);
    for(u32 sector:{512,4096}){
        legacy_read(drv,sector);listed_efs(drv,sector);
        fragmented(drv,sector);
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
