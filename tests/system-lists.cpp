// SPDX-License-Identifier: GPL-3.0-or-later
// Put a resident list in three system records and continue $Bitmap
// and $UpCase outside their bases, including the named $Info key.
#include "host.hpp"
static u64 get(const u8*p,u32 bytes=8){u64 x=0;std::memcpy(&x,p,bytes);return x;}
static void put(u8*p,u64 x,u32 bytes=8){std::memcpy(p,&x,bytes);}
static void fix(u8*r,bool protect){
    auto usa=r+get(r+4,2);
    if(protect)put(usa,11,2);
    for(u32 j=1;j<get(r+6,2);j++){
        auto p=r+512*j-2;
        if(protect){std::memcpy(usa+2*j,p,2);std::memcpy(p,usa,2);}
        else{REQUIRE(get(p,2)==get(usa,2));std::memcpy(p,usa+2*j,2);}
    }
}
static u8* list(Disk&disk,u32 rs,u32 id,u32 slot){
    auto image=disk.image.data(),mft=image+4*4096,r=mft+id*rs;
    fix(r,false);
    auto first=r+get(r+20,2),insert=first+get(first+4,4);
    auto stop=r+get(r+24,4);
    u32 bytes=24+(slot?32:0);
    auto length=[](u8*a){return (26+2*a[9]+7)&~7;};
    for(auto a=first;get(a,4)!=UINT32_MAX;a+=get(a+4,4)){
        REQUIRE(get(a+4,4)>=24&&a+get(a+4,4)<=stop);
        bytes+=length(a);
    }
    REQUIRE(stop+bytes<=r+rs);
    std::memmove(insert+bytes,insert,stop-insert);
    std::memset(insert,0,bytes);
    put(r+24,stop-r+bytes,4);
    put(insert,32,4);put(insert+4,bytes,4);put(insert+10,24,2);
    put(insert+14,get(r+40,2),2);put(r+40,get(r+40,2)+1,2);
    put(insert+16,bytes-24,4);put(insert+20,24,2);
    auto entry=insert+24;
    auto add=[&](u8*a,u64 low,u64 ref){
        put(entry,get(a,4),4);put(entry+4,length(a),2);
        entry[6]=a[9];entry[7]=26;put(entry+8,low);
        put(entry+16,ref);put(entry+24,get(a+14,2),2);
        if(a[9])std::memcpy(entry+26,a+get(a+10,2),2*a[9]);
        entry+=length(a);
    };
    const auto base=id|(get(r+16,2)<<48);
    u8*key=nullptr;
    for(auto a=first;get(a,4)!=UINT32_MAX;a+=get(a+4,4)){
        if(a==insert)continue;
        add(a,0,base);
        if(!slot||get(a,4)!=128||a[9])continue;
        const auto blocks=get(a+24)+1;
        const auto runs=a+get(a+32,2);
        auto width=runs[0]&15,delta=runs[0]>>4;
        REQUIRE(a[8]&&blocks>=2&&blocks<=128&&width&&delta&&get(runs+1,width)==blocks);
        const u64 lcn=get(runs+1+width,delta);
        auto ext=mft+slot*rs;
        fix(ext,false);
        auto head=get(ext+20,2),ref=slot|(get(ext+16,2)<<48);
        auto mask=image+8192;
        REQUIRE(!(mask[slot/8]&(1u<<(slot%8))));
        mask[slot/8]|=1u<<(slot%8);
        put(ext+18,0,2);put(ext+22,1,2);put(ext+24,head+80,4);
        put(ext+32,base);put(ext+40,1,2);
        auto part=ext+head;
        std::memset(part,0,rs-head);std::memcpy(part,a,40);
        put(part+4,72,4);put(part+14,0,2);put(part+16,1);
        put(part+32,64,2);part[64]=0x41;part[65]=blocks-1;
        put(part+66,lcn+1,4);put(part+72,UINT32_MAX,4);
        put(a+24,0);put(runs+1,1,width);
        key=entry;add(part,1,ref);
        fix(ext,true);
    }
    REQUIRE(entry==insert+bytes&&bool(slot)==bool(key));
    fix(r,true);return key;
}
int main(int argc,char**argv){
    REQUIRE(argc==2||argc==3);
    Driver d(argv[1],"ntfs");auto c=d.c;
    for(u32 sector:{512u,4096u})for(u32 version:{1u,30u}){
        const u32 rs=sector==512?1024:4096;
        Disk disk(sector,160ull<<20);
        auto h=disk.host(),ro=disk.host(true);
        OK(d.v->format(&h,version,"SYSTEM",0));
        list(disk,rs,4,0);
        auto map=list(disk,rs,6,28),up=list(disk,rs,10,29);
        Info info{};info.structure_bytes=sizeof info;
        void*v=nullptr;
        for(auto entry:{map,up})for(auto at:{8,16,22,24}){
            auto writes=disk.io.writes;
            entry[at]^=1;
            REQUIRE(c->mount(&ro,&v,&info)!=0&&!v);
            REQUIRE(c->mount(&h,&v,&info)!=0&&!v&&!disk.allocated&&disk.io.writes==writes);
            entry[at]^=1;
        }
        OK(c->mount(&h,&v,&info));
        u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->create(v,"/system-list",IFS_FS_ENTRY_FILE));
        OK(c->write(v,"/system-list",0,"verified",8));
        // Fullwidth letter A is folded by a late page of $UpCase.
        OK(c->create(v,"/\xef\xbd\x81",IFS_FS_ENTRY_FILE));
        std::vector<u8> content((1<<20)+7,0x37);
        OK(c->write(v,"/\xef\xbc\xa1",0,content.data(),content.size()));
        OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->unmount(v));
        OK(c->mount(&ro,&v,&info));OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        char data[8];OK(c->read(v,"/SYSTEM-LIST",0,data,8));
        REQUIRE(!std::memcmp(data,"verified",8));
        OK(c->read(v,"/\xef\xbd\x81",content.size()-8,data,8));
        REQUIRE(!std::memcmp(data,content.data(),8));
        OK(c->unmount(v));REQUIRE(!disk.allocated);
        if(argc==3){
            char path[1024];
            auto n=std::snprintf(path,sizeof path,"%s/list-%u-%u.img",argv[2],sector,version);
            REQUIRE(n>0&&n<int(sizeof path));
            FILE*f=std::fopen(path,"wb");REQUIRE(f);
            REQUIRE(std::fwrite(disk.image.data(),1,disk.image.size(),f)==disk.image.size()&&!std::fclose(f));
        }
        OK(c->mount(&h,&v,&info));OK(c->remove(v,"/\xef\xbc\xa1"));
        OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
        std::printf("NTFS variant %u sector %u system lists, 8 invalid keys, cold read and removal PASS\n",version,sector);
    }
}
