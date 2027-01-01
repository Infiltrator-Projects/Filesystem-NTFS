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
    for(auto bad:{"shortnames=000","shortnames=0437","shortnames=125","shortnames=12520",
                  "shortnames=1259","shortnames=1125x","shortnames=1252,"}){
        mount(bad);REQUIRE(c->mount(&h,&v,&info)==IFS_FS_UNSUPPORTED&&!v);
    }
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
    // Check fixed OEM byte pairs through both the directory and EA paths.
    struct Example {const char*option,*alias,*upper;u8 lower_byte,upper_byte;};
    const Example samples[]={
        {"shortnames=720","بx.txt","بX.TXT",0xa0,0xa0},
        {"shortnames=864","ﺑx.txt","ﺑX.TXT",0xc8,0xc8},
        {"shortnames=874","กx.txt","กX.TXT",0xa1,0xa1},
        {"shortnames=1125","їx.txt","ЇX.TXT",0xf9,0xf8},
        {"shortnames=1250","čx.txt","ČX.TXT",0xe8,0xc8},
        {"shortnames=1251","жx.txt","ЖX.TXT",0xe6,0xc6},
        {"shortnames=1252","éx.txt","ÉX.TXT",0xe9,0xc9},
        {"shortnames=1253","αx.txt","ΑX.TXT",0xe1,0xc1},
        {"shortnames=1254","şx.txt","ŞX.TXT",0xfe,0xde},
        {"shortnames=1255","אx.txt","אX.TXT",0xe0,0xe0},
        {"shortnames=1256","بx.txt","بX.TXT",0xc8,0xc8},
        {"shortnames=1257","āx.txt","ĀX.TXT",0xe2,0xc2},
        {"shortnames=1258","đx.txt","ĐX.TXT",0xf0,0xd0},
        {"shortnames=737","αx.txt","ΑX.TXT",0x98,0x80},
        {"shortnames=775","äx.txt","ÄX.TXT",0x84,0x8e},
        {"shortnames=852","čx.txt","ČX.TXT",0x9f,0xac},
        {"shortnames=855","бx.txt","БX.TXT",0xa2,0xa3},
        {"shortnames=857","çx.txt","ÇX.TXT",0x87,0x80},
        {"shortnames=858","øx.txt","ØX.TXT",0x9b,0x9d},
        {"shortnames=860","ãx.txt","ÃX.TXT",0x84,0x8e},
        {"shortnames=861","ðx.txt","ÐX.TXT",0x8c,0x8b},
        {"shortnames=862","אx.txt","אX.TXT",0x80,0x80},
        {"shortnames=863","éx.txt","ÉX.TXT",0x82,0x90},
        {"shortnames=865","øx.txt","ØX.TXT",0x9b,0x9d},
        {"shortnames=866","жx.txt","ЖX.TXT",0xa6,0x86},
        {"shortnames=869","αx.txt","ΑX.TXT",0xd6,0xa4},
    };
    for(auto&x:samples){
        mount(x.option);OK(c->mount(&h,&v,&info));
        auto doc="/Annual report.txt";
        OK(c->create(v,doc,IFS_FS_ENTRY_FILE));
        OK(m->set_xattr(v,doc,key,x.alias,std::strlen(x.alias),0));expect(doc,x.upper);
        u8 ea[]={0,0,0,0,0,1,1,0,x.lower_byte,0,7,0},buf[16]{};u32 used=0;
        OK(m->set_xattr(v,doc,"system.ntfs_ea_update",ea,sizeof ea,0));
        OK(m->get_xattr(v,doc,"system.ntfs_ea",buf,sizeof buf,&used));
        REQUIRE(used==12&&buf[8]==x.upper_byte&&buf[10]==7);
        if(!std::strcmp(x.option,"shortnames=864")){
            auto writes=disk.io.writes;
            REQUIRE(m->set_xattr(v,doc,key,"%a",2,0)==IFS_FS_INVALID&&disk.io.writes==writes);
            OK(m->set_xattr(v,doc,key,"٪a",3,0));expect(doc,"٪A");
            OK(m->set_xattr(v,doc,key,x.alias,std::strlen(x.alias),0));
        }
        if(!std::strcmp(x.option,"shortnames=857")){
            ea[8]=0xd5;auto writes=disk.io.writes;
            REQUIRE(m->set_xattr(v,doc,"system.ntfs_ea_update",ea,sizeof ea,0)==IFS_FS_INVALID);
            REQUIRE(disk.io.writes==writes);
        }
        OK(c->unmount(v));OK(c->mount(&h,&v,&info));expect(doc,x.upper);
        OK(c->remove(v,doc));OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    // Double-byte pages count encoded bytes. A numeric collision tail
    // and a three-byte extension may never bisect a character.
    struct Multi {const char*option;u8 lead,alpha,lower,upper;};
    const Multi dbcs[]={
        {"shortnames=932",0x81,0x83,0xbf,0x9f},
        {"shortnames=936",0x81,0xa6,0xc1,0xa1},
        {"shortnames=949",0x81,0xa5,0xe1,0xc1},
        {"shortnames=950",0xa1,0xa3,0x5c,0x44}
    };
    for(auto x:dbcs){
        mount(x.option);OK(c->mount(&h,&v,&info));
        const char*doc="/中文日本 report.文ax";
        const char*other="/中文日本 revision.文ax";
        OK(c->create(v,doc,IFS_FS_ENTRY_FILE));expect(doc,"中文日~1.文A");
        OK(c->create(v,other,IFS_FS_ENTRY_FILE));expect(other,"中文日~2.文A");
        OK(c->write(v,"/中文日~1.文a",0,"D",1));
        auto writes=disk.io.writes;
        for(auto bad:{"中文日本A.B","中.中文"})
            REQUIRE(m->set_xattr(v,doc,key,bad,std::strlen(bad),0)==IFS_FS_INVALID);
        REQUIRE(disk.io.writes==writes);
        const char exact[]="日本中文.文a";
        OK(m->set_xattr(v,doc,key,exact,sizeof exact-1,0));expect(doc,"日本中文.文A");
        const char*update="system.ntfs_ea_update";
        u8 item[]={0,0,0,0,0,2,1,0,x.lead,0x61,0,1},buf[64]{};u32 used=0;
        OK(m->set_xattr(v,doc,update,item,sizeof item,0));
        item[9]=0x41;item[11]=2;OK(m->set_xattr(v,doc,update,item,sizeof item,0));
        OK(m->get_xattr(v,doc,"system.ntfs_ea",buf,sizeof buf,&used));
        REQUIRE(used==24&&buf[9]==0x61&&buf[21]==0x41);
        if(x.alpha!=0xa5){
            item[9]=0x5c;OK(m->set_xattr(v,doc,update,item,sizeof item,0));
        }
        writes=disk.io.writes;
        item[9]=0x20;REQUIRE(m->set_xattr(v,doc,update,item,sizeof item,0)==IFS_FS_INVALID);
        item[5]=1;item[9]=0;REQUIRE(m->set_xattr(v,doc,update,item,sizeof item,0)==IFS_FS_INVALID);
        REQUIRE(writes==disk.io.writes);
        item[5]=2;item[8]=x.alpha;item[9]=x.lower;
        OK(m->set_xattr(v,doc,update,item,sizeof item,0));
        OK(m->get_xattr(v,doc,"system.ntfs_ea",buf,sizeof buf,&used));
        REQUIRE(buf[used-4]==x.alpha&&buf[used-3]==x.upper);
        item[9]=x.upper;item[11]=3;
        OK(m->set_xattr(v,doc,update,item,sizeof item,0));
        OK(c->unmount(v));OK(c->mount(&h,&v,&info));
        read("/日本中文.文a",'D');expect(other,"中文日~2.文A");
        u32 again=0;OK(m->get_xattr(v,doc,"system.ntfs_ea",buf,sizeof buf,&again));
        REQUIRE(again==used&&buf[used-1]==3);
        OK(c->remove(v,doc));OK(c->remove(v,other));OK(c->unmount(v));REQUIRE(!disk.allocated);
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
