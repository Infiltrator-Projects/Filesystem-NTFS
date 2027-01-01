// SPDX-License-Identifier: GPL-3.0-or-later
// Put a resident list in four system records and continue $LogFile, $Bitmap
// and $UpCase outside their bases, including the named $Info key.
#include "host.hpp"
#include "log-write.hpp"
#include "bad-clusters.hpp"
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
    auto split=[&](u8*a){
        if(!slot)return false;
        if(id==5||id==11)return get(a,4)==160;
        return get(a,4)==128&&((id==8||id==9)?a[9]==4:!a[9]);
    };
    u32 bytes=24;
    auto length=[](u8*a){return (26+2*a[9]+7)&~7;};
    for(auto a=first;get(a,4)!=UINT32_MAX;a+=get(a+4,4)){
        REQUIRE(get(a+4,4)>=24&&a+get(a+4,4)<=stop);
        bytes+=length(a)*(split(a)?2:1);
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
        if(!split(a))continue;
        const auto blocks=get(a+24)+1;
        const auto runs=a+get(a+32,2);
        auto width=runs[0]&15,delta=runs[0]>>4;
        REQUIRE(a[8]&&blocks>=2&&blocks<=65536&&width&&(delta||id==8)&&get(runs+1,width)==blocks);
        const u64 lcn=get(runs+1+width,delta);
        auto ext=mft+slot*rs;
        fix(ext,false);
        auto head=get(ext+20,2),ref=slot|(get(ext+16,2)<<48);
        auto mask=image+8192;
        REQUIRE(!(mask[slot/8]&(1u<<(slot%8))));
        mask[slot/8]|=1u<<(slot%8);
        const u32 off=get(a+32,2),length2=off+8;
        put(ext+18,0,2);put(ext+22,1,2);put(ext+24,head+length2+8,4);
        put(ext+32,base);put(ext+40,1,2);
        auto part=ext+head;
        std::memset(part,0,rs-head);std::memcpy(part,a,40);
        REQUIRE(off>=64&&off<=96);
        std::memcpy(part+64,a+64,off-64);
        put(part+4,length2,4);put(part+14,0,2);put(part+16,1);
        const u32 count=blocks>128?2:1;
        part[off]=(delta?0x40:0)+count;put(part+off+1,blocks-1,count);
        u64 next=lcn+1;
        if(id==2){
            // Split the two restart pages across different physical runs.
            // Clear the old region so an accidental linear read is visible.
            auto bitmap=mft+6*rs;fix(bitmap,false);
            auto b=bitmap+get(bitmap+20,2);
            while(get(b,4)!=128){
                REQUIRE(get(b,4)!=UINT32_MAX&&get(b+4,4)>=24);
                b+=get(b+4,4);
            }
            REQUIRE(b[64]==0x11);
            auto map=image+4096*b[66];
            const u32 start=1024;
            REQUIRE(next>start+blocks);
            for(u32 j=0;j<blocks-1;j++){
                const u32 old=next+j,to=start+j;
                REQUIRE((map[old/8]&(1u<<(old%8)))&&!(map[to/8]&(1u<<(to%8))));
                map[old/8]&=~(1u<<(old%8));map[to/8]|=1u<<(to%8);
                std::memcpy(image+4096*to,image+4096*old,4096);
                std::memset(image+4096*old,0,4096);
            }
            fix(bitmap,true);next=start;
        }
        if(delta)put(part+off+1+count,next,4);
        put(part+length2,UINT32_MAX,4);
        put(a+24,0);put(runs+1,1,width);
        key=entry;add(part,1,ref);
        fix(ext,true);
    }
    REQUIRE(entry==insert+bytes&&bool(slot)==bool(key));
    fix(r,true);
    if(id<4)std::memcpy(image+get(image+56)*4096+id*rs,r,rs);
    return key;
}
// Relocate both system values above a new end, split the case table
// across FILEs and retain only the original list keys. A shrink must
// preserve the entire definition and case tables, including late pages.
static void system_tail(Driver&d,u32 sector,u32 version){
    constexpr u64 unit=4096,smaller=12u<<20;
    const u32 rs=sector==512?1024:4096;
    Disk disk(sector,16u<<20);auto h=disk.host(),ro=disk.host(true);
    auto c=d.c;
    OK(d.v->format(&h,version,"SYSTEM",0));
    auto mft=disk.image.data()+4*unit;
    auto data=[](u8*r){
        auto a=r+get(r+20,2);
        while(get(a,4)!=128||a[9]){
            REQUIRE(get(a,4)!=UINT32_MAX&&get(a+4,4)>=24);
            a+=get(a+4,4);
        }
        return a;
    };
    auto bitmap=mft+6*rs;fix(bitmap,false);
    auto b=data(bitmap);REQUIRE(b[64]==0x11);auto map=disk.image.data()+unit*b[66];
    u64 sizes[2]{};
    for(u32 id:{4u,10u}){
        auto r=mft+rs*id;fix(r,false);
        auto a=data(r);sizes[id==10]=get(a+48);const auto target=id==4?3584:3648;
        REQUIRE((a[64]&15)==1&&a[65]&&a[65]<=32);
        const auto start=get(a+66,a[64]>>4);
        for(u32 k=0;k<a[65];k++){
            const u32 was=start+k,to=target+k;
            REQUIRE((map[was/8]&(1u<<(was%8)))&&!(map[to/8]&(1u<<(to%8))));
            map[was/8]&=~(1u<<(was%8));map[to/8]|=1u<<(to%8);
            std::memcpy(disk.image.data()+unit*to,disk.image.data()+unit*was,unit);
            std::memset(disk.image.data()+unit*was,0,unit);
        }
        a[64]=0x21;put(a+66,target,2);a[68]=0;
        fix(r,true);
    }
    fix(bitmap,true);
    list(disk,rs,4,0);list(disk,rs,10,29);
    void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
    OK(c->mount(&h,&v,&info));
    OK(c->create(v,"/\xef\xbd\x81",IFS_FS_ENTRY_FILE));
    OK(c->write(v,"/\xef\xbd\x81",0,"case",4));
    OK(c->unmount(v));const auto backup=disk.image;
    auto check=[&](u64 bytes){
        ro.volume_bytes=bytes;OK(c->mount(&ro,&v,&info));
        char value[4];OK(c->read(v,"/\xef\xbc\xa1",0,value,4));REQUIRE(!std::memcmp(value,"case",4));
        for(auto path:{"/$AttrDef","/$UpCase"}){
            const bool up=path[2]=='U';
            std::vector<u8> content(sizes[up]);
            OK(c->read(v,path,0,content.data(),content.size()));
            REQUIRE(!std::memcmp(content.data(),backup.data()+(up?3648:3584)*unit,content.size()));
        }
        u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    };
    OK(c->mount(&h,&v,&info));disk.io={};OK(d.v->resize(v,smaller,0));
    auto io=disk.io;OK(c->unmount(v));check(smaller);
    for(bool write:{false,true})for(u64 j=1;j<=(write?io.writes:io.flushes);++j){
        disk.image=backup;OK(c->mount(&h,&v,&info));disk.io={};
        (write?disk.fail_write:disk.fail_flush)=j;
        REQUIRE(d.v->resize(v,smaller,0)==IFS_FS_IO_ERROR);
        disk.fail_write=disk.fail_flush=0;OK(c->unmount(v));check(h.volume_bytes);
    }
    std::printf("NTFS variant %u sector %u listed system shrink and %llu interruptions PASS\n",
                version,sector,(unsigned long long)(io.writes+io.flushes));
}
static void system_directory(Driver&d,u32 sector,u32 version){
    Disk disk(sector,16u<<20);auto h=disk.host(),ro=disk.host(true);auto c=d.c;
    const u32 rs=sector==512?1024:4096;
    OK(d.v->format(&h,version,"ROOT",0));void*v=nullptr;
    Info info{};info.structure_bytes=sizeof info;
    OK(c->mount(&h,&v,&info));
    char path[256];
    for(u32 i=0;i<16;i++){
        std::snprintf(path,sizeof path,"/entry-%0150u",i);
        OK(c->create(v,path,IFS_FS_ENTRY_FILE));OK(c->write(v,path,0,&i,4));
    }
    OK(c->unmount(v));
    auto key=list(disk,rs,5,62);
    REQUIRE(key[6]==4);
    auto writes=disk.io.writes;
    for(u32 pos:{8u,16u,22u,24u,26u}){
        key[pos]^=1;
        REQUIRE(c->mount(&h,&v,&info)!=0&&!v&&!disk.allocated&&disk.io.writes==writes);
        key[pos]^=1;
    }
    auto check=[&](bool after){
        OK(c->mount(&ro,&v,&info));
        u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        for(u32 i=0;i<16;i++){
            std::snprintf(path,sizeof path,"/entry-%0150u",i);
            u32 n=99;OK(c->read(v,after&&i==15?"/changed":path,0,&n,4));REQUIRE(n==i);
        }
        REQUIRE(bool(disk.image[8192+62/8]&(1u<<(62%8)))!=after);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    };
    check(false);const auto saved=disk.image;
    OK(c->mount(&h,&v,&info));disk.io={};
    OK(c->rename(v,path,"/changed"));const auto cost=disk.io;
    OK(c->unmount(v));check(true);
    for(bool write:{false,true})for(u64 k=1;k<=(write?cost.writes:cost.flushes);++k){
        disk.image=saved;OK(c->mount(&h,&v,&info));disk.io={};
        (write?disk.fail_write:disk.fail_flush)=k;
        REQUIRE(c->rename(v,path,"/changed")==IFS_FS_IO_ERROR);
        disk.fail_write=disk.fail_flush=0;
        const auto rc=c->unmount(v);REQUIRE(!rc||rc==IFS_FS_IO_ERROR);check(false);
    }
    std::printf("NTFS %u sector %u root directory extents, five invalid keys and %llu interrupted renames PASS\n",
                version,sector,(unsigned long long)(cost.writes+cost.flushes));
}
static void system_extents(Driver&d,u32 sector,u32 version){
    Disk disk(sector,16u<<20);auto h=disk.host(),ro=disk.host(true);
    const auto c=d.c;auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    const u32 rs=sector==512?1024:4096;
    OK(d.v->format(&h,version,"EXTENTS",0));
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    OK(c->mount(&h,&v,&info));OK(c->create(v,"/proof",IFS_FS_ENTRY_FILE));
    OK(c->write(v,"/proof",0,"extents",7));OK(c->unmount(v));
    u32 checks=0;
    for(u32 id:{7u,8u,9u,1u}){
        if(id==1&&sector==512)continue; // Only one cluster in the mirror.
        const auto key=list(disk,rs,id,id+27);
        for(u32 at:{8u,16u,22u,24u}){
            auto writes=disk.io.writes;
            key[at]^=1;
            REQUIRE(c->mount(&ro,&v,&info)!=0&&!v);
            REQUIRE(c->mount(&h,&v,&info)!=0&&!v&&!disk.allocated&&writes==disk.io.writes);
            key[at]^=1;++checks;
        }
        OK(c->mount(&ro,&v,&info));
        u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    OK(c->mount(&h,&v,&info));
    u8 sd[4096]{};u32 bytes=0;
    OK(m->get_acl(v,"/proof",sd,sizeof sd,&bytes));
    const u32 owner=get(sd+4,4);REQUIRE(owner&&owner+12<=bytes);
    const u32 last=owner+4+4*sd[owner+1];REQUIRE(last+4<=bytes);
    put(sd+last,9257,4);
    OK(c->unmount(v));const auto saved=disk.image;
    auto check=[&](bool changed){
        OK(c->mount(&ro,&v,&info));
        u8 actual[4096]{};u32 got=0;OK(m->get_acl(v,"/proof",actual,sizeof actual,&got));
        REQUIRE(got==bytes&&(get(actual+last,4)==9257)==changed);
        const auto mask=disk.image.data()+8192;
        REQUIRE(bool(mask[36/8]&(1u<<(36%8)))!=changed);
        for(u32 slot:{34u,35u})REQUIRE(mask[slot/8]&(1u<<(slot%8)));
        char value[7];OK(c->read(v,"/proof",0,value,7));REQUIRE(!std::memcmp(value,"extents",7));
        u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    };
    check(false);OK(c->mount(&h,&v,&info));disk.io={};
    OK(m->set_acl(v,"/proof",sd,bytes));const auto cost=disk.io;
    OK(c->unmount(v));check(true);
    for(bool write:{false,true})for(u64 k=1;k<=(write?cost.writes:cost.flushes);++k){
        disk.image=saved;OK(c->mount(&h,&v,&info));disk.io={};
        (write?disk.fail_write:disk.fail_flush)=k;
        REQUIRE(m->set_acl(v,"/proof",sd,bytes)==IFS_FS_IO_ERROR);
        disk.fail_write=disk.fail_flush=0;
        const auto rc=c->unmount(v);REQUIRE(!rc||rc==IFS_FS_IO_ERROR);check(false);
    }
    std::printf("NTFS %u sector %u system extents, %u invalid references and %llu interrupted security edits PASS\n",
        version,sector,checks,(unsigned long long)(cost.writes+cost.flushes));
}
int main(int argc,char**argv){
    REQUIRE(argc==2||argc==3);
    Driver d(argv[1],"ntfs");auto c=d.c;
    for(u32 sector:{512u,4096u})for(u32 version:{1u,30u}){
        const u32 rs=sector==512?1024:4096;
        system_directory(d,sector,version);
        system_extents(d,sector,version);
        system_tail(d,sector,version);
        {
            DefectDisk defects(sector,136ull<<20);auto init=defects.fixture();
            OK(d.v->format(&init,version,"SplitMap",0));
            list(defects,rs,3,0);list(defects,rs,6,28);list(defects,rs,8,0);
            exercise_defects(d,defects,version,true,true);
        }
        {
            Disk base(sector,16u<<20);auto host=base.host(),cold=base.host(true);
            OK(d.v->format(&host,version,"BASE",0));
            for(u32 id:{1u,3u,5u,7u,8u,9u,11u}){
                list(base,rs,id,0);
                Info details{};details.structure_bytes=sizeof details;void*v=nullptr;
                auto r=base.image.data()+4*4096+id*rs;
                auto first=r+get(r+20,2);
                auto key=first+get(first+4,4)+24;
                REQUIRE(get(key,4)==16&&key+26<r+510);
                for(u32 offset:{8u,16u,22u,24u}){
                    auto writes=base.io.writes;
                    key[offset]^=1;
                    REQUIRE(c->mount(&host,&v,&details)!=0&&!v);
                    REQUIRE(base.io.writes==writes&&!base.allocated);
                    key[offset]^=1;
                }
                OK(c->mount(&cold,&v,&details));OK(c->unmount(v));
            }
            Info details{};details.structure_bytes=sizeof details;void*v=nullptr;
            OK(c->mount(&host,&v,&details));
            OK(d.v->set_label(v,"SYSTEM LISTS"));
            OK(c->create(v,"/base-list",IFS_FS_ENTRY_FILE));
            OK(c->write(v,"/base-list",0,"alive",5));
            auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
            u64 limits[2]={8192,4096};
            const char*journal="system.ntfs_usn_journal";
            OK(m->set_xattr(v,"/",journal,limits,sizeof limits,0));
            OK(c->create(v,"/extra",IFS_FS_ENTRY_FILE));
            OK(m->set_xattr(v,"/",journal,nullptr,0,0));
            u8 sd[4096]{};u32 bytes=0;
            OK(m->get_acl(v,"/base-list",sd,sizeof sd,&bytes));
            const u32 owner=get(sd+4,4);REQUIRE(owner&&owner+12<=bytes);
            u32 last=owner+4+4*sd[owner+1];REQUIRE(last+4<=bytes);
            put(sd+last,9191,4);OK(m->set_acl(v,"/base-list",sd,bytes));
            u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
            OK(c->unmount(v));OK(c->mount(&cold,&v,&details));
            char text[5];OK(c->read(v,"/base-list",0,text,5));REQUIRE(!std::memcmp(text,"alive",5));
            OK(m->get_acl(v,"/base-list",sd,sizeof sd,&bytes));REQUIRE(get(sd+last,4)==9191);
            OK(d.v->check(v,0,&errors));REQUIRE(!errors);OK(c->unmount(v));
            OK(c->mount(&host,&v,&details));
            OK(d.v->resize(v,12u<<20,0));OK(c->unmount(v));cold.volume_bytes=12u<<20;
            OK(c->mount(&cold,&v,&details));OK(d.v->check(v,0,&errors));REQUIRE(!errors);
            OK(c->read(v,"/base-list",0,text,5));REQUIRE(!std::memcmp(text,"alive",5));
            OK(c->unmount(v));REQUIRE(!base.allocated);
            std::printf("NTFS %u sector %u seven base system lists, 28 refusals, label, journal, ACL and shrink PASS\n",version,sector);
        }
        if(version==1){
            Disk small(sector,16ull<<20);auto init=small.host();
            init.options_format_id="ntfs";init.options_data="logresident";init.options_bytes=11;
            OK(d.v->format(&init,version,"SplitLog",0));
            list(small,rs,2,27);
            log_write(d,small);
        }
        Disk disk(sector,160ull<<20);
        auto h=disk.host(),ro=disk.host(true);
        OK(d.v->format(&h,version,"SYSTEM",0));
        list(disk,rs,4,0);
        auto log=list(disk,rs,2,27);
        auto map=list(disk,rs,6,28),up=list(disk,rs,10,29);
        Info info{};info.structure_bytes=sizeof info;
        void*v=nullptr;
        for(auto entry:{log,map,up})for(auto at:{8,16,22,24}){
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
        std::printf("NTFS variant %u sector %u system lists, 12 invalid keys, cold read and removal PASS\n",version,sector);
    }
}
