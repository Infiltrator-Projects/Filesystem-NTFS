// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "host.hpp"
static void generated_names(Driver&d,Disk&disk,u32 variant,bool exchange){
    auto c=d.c;auto h=disk.host(),ro=disk.host(true);
    const auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    const auto streams=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_STREAMS);
    if(!exchange)OK(d.v->format(&h,variant,"SHORT",0));
    auto mount=[&](const char*value){
        h.options_format_id="ntfs";h.options_data=value;h.options_bytes=std::strlen(value);
    };
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    mount("shortnames=000");REQUIRE(c->mount(&h,&v,&info)==IFS_FS_UNSUPPORTED&&!v);
    mount("shortnames");OK(c->mount(&h,&v,&info));
    const auto key="system.ntfs_dos_name";
    auto expect=[&](const char*path,const char*want){
        char buf[64]{};u32 n=0;
        OK(m->get_xattr(v,path,key,buf,sizeof buf,&n));
        if(std::strcmp(buf,want))std::fprintf(stderr,"%s got %s want %s\n",path,buf,want);
        REQUIRE(n==std::strlen(want)&&!std::strcmp(buf,want));
    };
    auto read=[&](const char*path,u8 x){
        u8 got=0;OK(c->read(v,path,0,&got,1));REQUIRE(got==x);
    };
    const char*folder="/Alias generation";OK(c->create(v,folder,IFS_FS_ENTRY_DIRECTORY));expect(folder,"ALIASG~1");
    auto name=[](u32 n,char*buf){std::snprintf(buf,96,"/Alias generation/Long File Name %u.txt",n);};
    char path[96];
    for(u32 i=1;i<=5;i++){
        name(i,path);OK(c->create(v,path,IFS_FS_ENTRY_FILE));
        u8 one='0'+i;OK(c->write(v,path,0,&one,1));
        char key_name[16];std::snprintf(key_name,sizeof key_name,"LONGFI~%u.TXT",i);
        expect(path,i==5?"LO1796~1.TXT":key_name);
    }
    name(5,path);OK(c->rename(v,path,"/Alias generation/Long File Name 5.txt"));
    OK(c->create(v,"/Alias generation/LO279A~1.TXT",IFS_FS_ENTRY_FILE));
    name(6,path);OK(c->create(v,path,IFS_FS_ENTRY_FILE));expect(path,"LO279A~2.TXT");
    OK(c->write(v,"/ALIASG~1/LO279A~2.TXT",0,"6",1));
    OK(c->create(v,"/Alias generation/alpha+beta.abcdef",IFS_FS_ENTRY_FILE));
    expect("/Alias generation/alpha+beta.abcdef","ALPHA_~1.ABC");
    OK(c->create(v,"/Alias generation/UPPER.TXT",IFS_FS_ENTRY_FILE));expect("/Alias generation/upper.txt","UPPER.TXT");
    OK(c->create(v,"/Alias generation/デスクトップ",IFS_FS_ENTRY_FILE));
    expect("/Alias generation/デスクトップ","9A16~1");
    u64 errors=0;OK(d.v->check(v,0,&errors));REQUIRE(!errors);OK(c->unmount(v));
    OK(c->mount(&ro,&v,&info));read("/ALIASG~1/LONGFI~1.TXT",'1');read("/ALIASG~1/LO1796~1.TXT",'5');
    read(path,'6');OK(c->unmount(v));REQUIRE(!disk.allocated);
    if(exchange)return;
    for(auto option:{"shortnames=437","shortnames=850"}){
        mount(option);OK(c->mount(&h,&v,&info));
        const auto doc="/Café number one.txt";
        OK(c->create(v,doc,IFS_FS_ENTRY_FILE));expect(doc,"CAFÉNU~1.TXT");
        OK(c->write(v,doc,0,"V",1));read("/CAFÉNU~1.TXT",'V');
        const char alias[]="écho.doc";
        OK(m->set_xattr(v,doc,key,alias,sizeof alias-1,0));expect(doc,"ÉCHO.DOC");
        read("/écho.doc",'V');
        const char unique[]="øresc.dat";
        const int result_code=m->set_xattr(v,doc,key,unique,sizeof unique-1,0);
        if(!std::strcmp(option,"shortnames=437")){
            REQUIRE(result_code==IFS_FS_INVALID);expect(doc,"ÉCHO.DOC");
        }else{
            OK(result_code);expect(doc,"ØRESC.DAT");read("/øresC.dat",'V');
        }
        const char bad[]={'a',0,'b'};
        REQUIRE(m->set_xattr(v,doc,key,bad,sizeof bad,0)==IFS_FS_INVALID);
        const char reset[]="caféNU~1.txt";
        OK(m->set_xattr(v,doc,key,reset,sizeof reset-1,0));read("/CAFÉNU~1.TXT",'V');
        const char*ea="system.ntfs_ea_update";
        u8 item[]={0,0,0,0,0,1,1,0,0x82,0,'e',0},result[32]{};
        OK(m->set_xattr(v,doc,ea,item,sizeof item,0));u32 n=0;
        OK(m->get_xattr(v,doc,"system.ntfs_ea",result,sizeof result,&n));
        REQUIRE(n==12&&result[8]==0x90&&result[10]=='e');
        item[8]=0x90;item[10]='a';
        OK(m->set_xattr(v,doc,ea,item,sizeof item,0));
        OK(m->get_xattr(v,doc,"system.ntfs_ea",result,sizeof result,&n));
        REQUIRE(n==12&&result[8]==0x90&&result[10]=='a');
        const auto copy="/Alias generation/Another document.txt";
        OK(m->hardlink(v,doc,copy));expect(copy,"ANOTHE~1.TXT");
        read("/ALIASG~1/ANOTHE~1.TXT",'V');
        const auto next="/Another name.txt";
        OK(c->rename(v,"/CAFÉNU~1.TXT",next));expect(next,"ANOTHE~1.TXT");
        OK(c->remove(v,"/ANOTHE~1.TXT"));read(copy,'V');OK(c->remove(v,copy));
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    mount("shortnames");OK(c->mount(&h,&v,&info));
    name(6,path);
    if(variant==1){
        u32 n=0;
        for(u32 i=0;i<40;i++){
            char stream[30];std::snprintf(stream,sizeof stream,"payload-%u",i);
            OK(streams->write(v,path,stream,0,&i,4,&n));REQUIRE(n==4);
        }
    }
    OK(c->rename(v,path,"/A generated name.tx"));expect("/A generated name.tx","AGENER~1.TX");read("/AGENER~1.TX",'6');
    OK(c->remove(v,"/AGENER~1.TX"));
    if(!exchange){
        OK(c->remove(v,"/ALIASG~1/LONGFI~2.TXT"));
        name(7,path);OK(c->create(v,path,IFS_FS_ENTRY_FILE));expect(path,"LONGFI~2.TXT");
    }
    OK(d.v->check(v,0,&errors));REQUIRE(!errors);OK(c->unmount(v));REQUIRE(!disk.allocated);
    std::printf("NTFS %u generated DOS collision tails, OEM names, EA matching and paired moves PASS\n",variant);
}
