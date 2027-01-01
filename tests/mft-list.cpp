// SPDX-License-Identifier: GPL-3.0-or-later
// Hand-build a two-segment $MFT on disposable formatter output. The
// first segment must contain its own extension record. The second
// carries the allocation bitmap and the records used for test files.
#include "host.hpp"
#define SANITISE
#include "../src/volume.hpp"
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
// Use real sparse data to leave only isolated free clusters. Grow
// the MFT in one batch that cannot use the previous 128-run buffer.
static void isolated(Driver&d,Disk&original,u32 gaps){
    Disk disk(original.sector,original.image.size());disk.image=original.image;
    auto c=d.c;auto h=disk.host(),ro=disk.host(true);
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
    OK(c->mount(&h,&v,&info));
    const u64 unit=4096;
    OK(c->create(v,"/split-space",IFS_FS_ENTRY_FILE));
    IfsFsMetadataV2 a{};a.structure_bytes=sizeof a;a.mask=IFS_FS_METADATA_ATTRIBUTES;a.attributes=0x220;
    OK(m->set(v,"/split-space",&a));
    const u32 total=gaps==192?424:3232;
    std::vector<u8> bytes(total*unit,0x5c),check(bytes.size());
    OK(c->write(v,"/split-space",0,bytes.data(),bytes.size()));
    for(u32 i=0;i<total;i+=2){
        u64 gap[]={i*unit,(i+1)*unit};
        OK(m->set_xattr(v,"/split-space","system.ntfs_zero_data",gap,sizeof gap,0));
        std::memset(bytes.data()+gap[0],0,unit);
    }
    for(u32 j=0;;j++){
        u64 largest=0;
        for(u64 pos=0;pos<disk.image.size()-unit;){
            IfsFsAllocationRangeV2 gap{};u32 n=0;
            OK(d.space->map(v,pos,&gap,1,&n));REQUIRE(n==1&&gap.length);
            if(gap.state==IFS_FS_SPACE_FREE&&largest<gap.length)largest=gap.length;
            pos+=gap.length;
        }
        if(largest<=unit)break;
        char name[32];REQUIRE(j<20);std::snprintf(name,sizeof name,"/reserve-%u",j);
        OK(c->create(v,name,IFS_FS_ENTRY_FILE));
        OK(m->set_xattr(v,name,"system.ntfs_allocation_size",&largest,8,0));
    }
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    Counts io{};auto before=disk.image;u32 original_count=0;bool listed=false;
    {
        fs::Volume vol(h);OK(vol.open());OK(vol.prepare_writer());
        original_count=vol.count;listed=vol.listed(0);
        const u64 old=vol.count*vol.g.R/unit;
        const auto writes=disk.io.writes;
        REQUIRE(vol.grow_mft((gaps==192?256:1800)*unit/vol.g.R)==fs::full&&disk.io.writes==writes);
        disk.io={};OK(vol.grow_mft(gaps*unit/vol.g.R));io=disk.io;OK(vol.check());
        u32 runs=0;
        OK(vol.file_runs(vol.logical_attr(0,fs::stream),[&](u64 vcn,u64,u64 n,bool hole){
            REQUIRE(!hole);
            if(vcn>=old){REQUIRE(n==1);++runs;}
            return fs::ok;
        }));
        REQUIRE(runs==gaps);
        if(gaps>192){
            auto span=vol.range(0);u32 parts=0;
            for(u32 j=0;j<span.count;j++){
                auto a=vol.member(span.at+j);
                if(a.type()==fs::stream&&vol.low(a)>=old)++parts;
            }
            REQUIRE(parts>1&&(disk.sector!=512||parts>3));
        }
    }
    OK(c->mount(&ro,&v,&info));u64 errors=1;
    OK(c->read(v,"/split-space",0,check.data(),check.size()));REQUIRE(check==bytes);
    OK(d.v->check(v,0,&errors));REQUIRE(!errors);
    OK(c->unmount(v));REQUIRE(!disk.allocated);
    u32 interrupted=0;
    if(gaps>192){
        REQUIRE(io.writes>gaps);
        // Each gap was private until the pointer switch. Test staging,
        // every publication write, partial transfers and every barrier.
        for(u32 mode:{0u,1u,2u}){
            auto host=h;
            if(mode==2)host.write_at=[](void*ctx,u64 off,const void*data,u32 size){
                auto&image=*static_cast<Disk*>(ctx);
                REQUIRE(image.valid(off,size));
                bool cut=++image.io.writes==image.fail_write;
                std::memcpy(image.image.data()+off,data,cut?size/2:size);return cut?-1:0;
            };
            for(u64 k=1;k<=(mode?io.writes:io.flushes);++k){
                if(mode&&k>2&&k<gaps&&k!=gaps/2)continue;
                disk.image=before;
                {
                    fs::Volume vol(host);OK(vol.open());OK(vol.prepare_writer());disk.io={};
                    (mode?disk.fail_write:disk.fail_flush)=k;
                    REQUIRE(vol.grow_mft(gaps*unit/vol.g.R)==fs::io);
                    disk.fail_write=disk.fail_flush=0;
                }
                {
                    fs::Volume fresh(ro);OK(fresh.open());REQUIRE(fresh.count==original_count);OK(fresh.check());
                }
                REQUIRE(!disk.allocated);++interrupted;
            }
        }
    }
    if(!listed){
        disk.image=before;u32 moved=0;
        {
            fs::Volume vol(h);OK(vol.open());OK(vol.prepare_writer());
            const u32 prefix=disk.sector==512?192:1216;
            OK(vol.grow_mft(prefix*unit/vol.g.R));
            const u32 free=vol.g.R-fs::r32(vol.rec(0)+24);
            std::printf("prefix sector %u free %u listed %u\n",disk.sector,free,vol.listed(0));
            REQUIRE(!vol.listed(0)&&free<80);
            OK(vol.grow_mft(128*unit/vol.g.R));OK(vol.check());
            REQUIRE(vol.listed(0));
            moved=vol.owner(vol.logical_attr(0,fs::bits));REQUIRE(moved>=12&&moved<original_count);
        }
        fs::Volume fresh(ro);OK(fresh.open());OK(fresh.check());
        REQUIRE(fresh.owner(fresh.logical_attr(0,fs::bits))==moved);
    }
    std::printf("NTFS %s MFT sector %u growth over %u independent gaps, %u interrupted changes and sparse data PASS\n",
                listed?"listed":"initial",disk.sector,gaps,interrupted);
}
int main(int argc,char**argv){
    const bool wide=argc>=3&&!std::strcmp(argv[2],"--wide");
    REQUIRE(argc==2||argc==3||(wide&&argc==4));
    Driver d(argv[1],"ntfs");auto c=d.c;
    for(u32 layout:{0u,1u,2u})for(u32 sector:{512u,4096u}){
        const bool crowded=layout!=0,external=layout==2;
        if(wide&&!crowded)continue;
        Disk disk(sector,(wide?384ull:128ull)<<20);auto h=disk.host(),ro=disk.host(true);
        OK(d.v->format(&h,1,"MFT",0));
        if(!layout)isolated(d,disk,1536);
        auto image=disk.image.data();
        const u32 rs=sector==512?1024:4096,cluster=4096;
        const u32 split=16*rs/cluster,blocks=64*rs/cluster;
        REQUIRE(image[13]*sector==cluster&&get(image+48)==4);
        auto m=image+4*cluster,mirror=image+get(image+56)*cluster;
        auto ext=m+12*rs;
        fix(m,false);fix(ext,false);
        auto stdinfo=m+get(m+20,2);
        auto name=stdinfo+get(stdinfo+4,4);
        auto data=name+get(name+4,4);
        auto mask=data+get(data+4,4);
        REQUIRE(get(stdinfo,4)==16&&get(name,4)==48&&get(data,4)==128&&get(mask,4)==176);
        REQUIRE(get(data+4,4)==72&&get(mask+4,4)==72&&data[64]==0x11&&data[65]==blocks);
        auto head=get(ext+20,2);
        const u64 base=get(m+16,2)<<48,ref=(get(ext+16,2)<<48)|12;
        std::memset(ext+head,0,rs-head);put(ext+32,base);put(ext+18,0,2);
        put(ext+24,head+152,4);put(ext+40,2,2);
        auto second=ext+head;std::memcpy(second,data,144);put(second+144,UINT32_MAX,4);
        put(second+14,0,2);put(second+16,split);std::memset(second+40,0,24);
        // Put the continuation on a non-adjacent run. Move the
        // corresponding $Bitmap claims and clear the original bytes.
        const u32 destination=1024;
        auto bitmap=m+6*rs;fix(bitmap,false);
        auto ba=bitmap+get(bitmap+20,2);
        while(get(ba,4)!=128){
            REQUIRE(get(ba,4)!=UINT32_MAX&&get(ba+4,4)>=24);
            ba+=get(ba+4,4);
        }
        auto pairs=ba+get(ba+32,2);REQUIRE(pairs[0]==0x11&&pairs[1]);
        auto map=image+pairs[2]*cluster;
        for(u32 k=0;k<blocks-split;k++){
            const u32 old=4+split+k,next=destination+k;
            REQUIRE((map[old/8]&(1u<<(old%8)))&&!(map[next/8]&(1u<<(next%8))));
            map[old/8]&=~(1u<<(old%8));map[next/8]|=1u<<(next%8);
            std::memcpy(image+next*cluster,image+old*cluster,cluster);
            std::memset(image+old*cluster,0,cluster);
        }
        fix(bitmap,true);
        second[64]=0x21;second[65]=blocks-split;put(second+66,destination,2);
        put(second+72+14,1,2);
        put(data+24,split-1);data[65]=split;
        const u32 bytes=24+5*32;
        std::memmove(name+bytes,name,mask-name);
        data+=bytes;mask+=bytes;
        std::memset(mask,0,m+rs-mask);put(mask,UINT32_MAX,4);put(m+24,mask+8-m,4);
        auto list=name;name+=bytes;std::memset(list,0,bytes);
        put(list,32,4);put(list+4,bytes,4);put(list+10,24,2);put(list+14,get(m+40,2),2);
        put(m+40,get(m+40,2)+1,2);put(list+16,bytes-24,4);put(list+20,24,2);
        auto entry=[&](u32 k,u8*a,u64 lo,u64 id){
            u8*p=list+24+32*k;put(p,get(a,4),4);put(p+4,32,2);p[7]=26;
            put(p+8,lo);put(p+16,id);put(p+24,get(a+14,2),2);
        };
        entry(0,stdinfo,0,base);entry(1,name,0,base);entry(2,data,0,base);
        entry(3,second,split,ref);entry(4,second+72,0,ref);
        void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
        u32 initial=64;
        if(crowded){
            // The previous padded-offset case was readable but failed
            // Windows CHKDSK. Keep it as a negative mount test.
            const u32 space=rs-head-80;
            std::vector<u8> saved(ext,ext+rs);
            std::memmove(second+space,second+72,80);
            std::memset(second+72,0,space-72);
            std::memcpy(second+space-8,second+64,8);std::memset(second+64,0,8);
            put(second+32,space-8,2);put(second+4,space,4);put(ext+24,rs,4);
            fix(m,true);fix(ext,true);std::memcpy(mirror,m,rs);
            const auto writes=disk.io.writes;
            REQUIRE(c->mount(&ro,&v,&info)==IFS_FS_UNSUPPORTED&&!v);
            REQUIRE(c->mount(&h,&v,&info)==IFS_FS_UNSUPPORTED&&!v&&disk.io.writes==writes);
            std::memcpy(ext,saved.data(),rs);fix(m,false);
            // Exhaust the actual mapping-pair area. Alternate two bands
            // of backing clusters so every delta needs two bytes. The
            // extension must fit a terminator but no additional run.
            const u32 bytes=space,runs=(bytes-65)/4;
            initial=((split+runs)*(cluster/rs)+63)&~63u;
            const u32 needed=initial*rs/cluster;
            std::memmove(second+bytes,second+72,80);
            std::memset(second+64,0,bytes-64);
            put(second+4,bytes,4);put(ext+24,rs,4);
            put(second+24,needed-1);
            for(u32 off:{40u,48u,56u})put(data+off,initial*rs);
            for(u32 off:{48u,56u})put(second+bytes+off,initial/8);
            std::vector<u8> original(image+destination*cluster,image+(destination+blocks-split)*cluster);
            std::memset(image+destination*cluster,0,original.size());
            for(u32 k=destination;k<destination+blocks-split;k++)map[k/8]&=~(1u<<(k%8));
            u32 prev=0;
            for(u32 k=0;k<runs;k++){
                const u32 at=destination+(k%2)*4096+k/2;
                const u32 length=(k+1==runs)?needed-split-k:1;
                REQUIRE(length&&length<128);
                auto run=second+64+4*k;
                run[0]=0x21;run[1]=length;put(run+2,at-prev,2);prev=at;
                for(u32 j=0;j<length;j++){
                    const u32 cluster_id=at+j;
                    REQUIRE(!(map[cluster_id/8]&(1u<<(cluster_id%8))));
                    map[cluster_id/8]|=1u<<(cluster_id%8);
                    auto slot=image+cluster_id*cluster;
                    if(k+j<blocks-split)std::memcpy(slot,original.data()+(k+j)*cluster,cluster);
                    else for(u32 t=0;t<cluster/rs;t++){
                        auto dest=slot+t*rs;
                        std::memcpy(dest,original.data()+original.size()-rs,rs);
                        put(dest+44,(split+k+j)*(cluster/rs)+t,4);
                    }
                }
            }
        }
        const u32 old_list=7000;
        auto keys=list+24;
        std::vector<u8> expected(keys,keys+160);
        if(external){
            // Hand-build a nonresident attribute list. No private
            // fixture fields, spare bytes or hidden reservations.
            REQUIRE(!(map[old_list/8]&(1u<<(old_list%8))));
            map[old_list/8]|=1u<<(old_list%8);
            std::memcpy(image+old_list*cluster,keys,160);
            keys=image+old_list*cluster;
            const u32 prior=get(list+14,2),size=get(m+24,4);
            std::memmove(list+72,name,m+size-name);
            std::memset(m+size-(bytes-72),0,bytes-72);
            data-=bytes-72;
            put(m+24,size-(bytes-72),4);std::memset(list,0,72);
            put(list,32,4);put(list+4,72,4);list[8]=1;put(list+10,64,2);
            put(list+14,prior,2);put(list+32,64,2);put(list+40,cluster);
            put(list+48,160);put(list+56,160);
            list[64]=0x21;list[65]=1;put(list+66,old_list,2);
        }
        fix(m,true);fix(ext,true);std::memcpy(mirror,m,rs);
        // A circular reference, stale sequence, invalid VCN, wrong base
        // or a freed extent slot must be rejected before any write.
        for(auto p:{keys+3*32+16,keys+3*32+22,second+16,ext+32,image+2*cluster+1}){
            auto writes=disk.io.writes;
            u8 flag=p==image+2*cluster+1?16:32;
            *p^=flag;
            REQUIRE(c->mount(&ro,&v,&info)!=0&&!v);
            REQUIRE(c->mount(&h,&v,&info)!=0&&!v&&writes==disk.io.writes&&!disk.allocated);
            *p^=flag;
        }
        if(wide){
            // The packed extension holds the bitmap as its last attribute.
            // There is space on the volume, but no room for another pair.
            const auto step=(260u<<20)/rs;
            for(u32 fault:{1u,2u,0u}){
                fs::Volume vol(h);OK(vol.open());OK(vol.prepare_writer());
                const auto old=vol.count;
                REQUIRE(old==initial);
                const std::vector<u8> saved(map,map+vol.bitmap.size);
                disk.io={};
                if(fault==1)disk.fail_write=1;
                if(fault==2)disk.fail_flush=1;
                const auto rc=vol.grow_mft(step);
                disk.fail_flush=disk.fail_write=0;
                if(fault){
                    REQUIRE(rc==IFS_FS_IO_ERROR&&vol.count==old&&disk.io.writes==1);
                    REQUIRE(!std::memcmp(map,saved.data(),saved.size()));
                }else{
                    OK(rc);REQUIRE(vol.count==old+step);
                    initial=vol.count;
                    REQUIRE(!(map[0]&4));
                    auto mb=vol.logical_attr(0,fs::bits);
                    REQUIRE(mb&&vol.owner(mb)==12&&mb.size()==initial/8);
                    u32 runs=0;
                    OK(vol.file_runs(mb,[&](u64 vcn,u64 lcn,u64 n,bool hole){
                        REQUIRE(!hole&&!vcn&&lcn>2&&n>1);++runs;return fs::ok;
                    }));
                    REQUIRE(runs==1);
                }
                OK(vol.check());
            }
            std::printf("NTFS %u layout %u packed bitmap replacement and two failed staging attempts PASS\n",sector,layout);
        }else if(external){isolated(d,disk,192);isolated(d,disk,1536);}
        if(crowded){
            // The bitmap is in the first extension. The volume holds
            // many more slots than the reader can allocate at once.
            REQUIRE(u64(initial)*rs>512*1024);
            auto limited=ro;
            limited.allocate=[](void*ctx,size_t size)->void*{
                if(size>512*1024)return nullptr;
                auto p=std::malloc(size);if(p)++static_cast<Disk*>(ctx)->allocated;
                return p;
            };
            const auto before=disk.io.writes;
            auto broken=limited;
            broken.read_at=[](void*ctx,u64 off,void*out,u32 n){
                auto&host=*static_cast<Disk*>(ctx);
                REQUIRE(host.valid(off,n)&&out);
                if(off==1024*4096)return -1;
                std::memcpy(out,host.image.data()+off,n);return 0;
            };
            REQUIRE(c->mount(&broken,&v,&info)==IFS_FS_IO_ERROR&&!v&&!disk.allocated);
            OK(c->mount(&limited,&v,&info));u64 problems=1;
            OK(d.v->check(v,0,&problems));REQUIRE(!problems);
            OK(c->unmount(v));REQUIRE(!disk.allocated&&before==disk.io.writes);
            std::printf("NTFS listed MFT sector %u, %u bytes and 512 KiB allocation limit PASS\n",sector,initial*rs);
        }
        if(wide){
            OK(c->mount(&h,&v,&info));OK(c->create(v,"/later",IFS_FS_ENTRY_FILE));
            OK(c->write(v,"/later",0,"proof",5));OK(c->unmount(v));
            OK(c->mount(&ro,&v,&info));char proof[5];
            OK(c->read(v,"/later",0,proof,5));REQUIRE(!std::memcmp(proof,"proof",5));
            u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
            OK(c->unmount(v));REQUIRE(!disk.allocated);
            if(argc==4){
                char path[1024];
                const int n=std::snprintf(path,sizeof path,"%s/wide-%u-%u.img",argv[3],layout,sector);
                REQUIRE(n>0&&n<int(sizeof path));
                auto f=std::fopen(path,"wbx");REQUIRE(f);
                REQUIRE(std::fwrite(image,1,disk.image.size(),f)==disk.image.size()&&!std::fclose(f));
            }
            continue;
        }
        OK(c->mount(&h,&v,&info));
        const char*path="/split-table";
        OK(c->create(v,path,IFS_FS_ENTRY_FILE));OK(c->write(v,path,0,"segmented",9));
        u64 errors=1;OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        IfsFsExtentV2 spans[4]{};u32 n=0;
        OK(d.df->map(v,path,0,spans,4,&n));REQUIRE(n==1&&spans[0].physical_offset>=u64(destination)*cluster);
        for(u32 j=0;j<initial-64;j++){
            char file[32];std::snprintf(file,sizeof file,"/fill-%04u",j);
            OK(c->create(v,file,IFS_FS_ENTRY_FILE));
        }
        // Cross two growth boundaries, including a larger mapping-pair
        // field in the same FILE as the allocation bitmap.
        for(u32 j=0;j<115;j++){
            char file[32];std::snprintf(file,sizeof file,"/expanded-%03u",j);
            if(external&&j==36){
                // The next creation needs another FILE segment. Fail
                // the barrier after staging its external list, before
                // either the original list or its map can be changed.
                const auto before=disk.io.writes;
                disk.fail_flush=disk.io.flushes+1;
                REQUIRE(c->create(v,file,IFS_FS_ENTRY_FILE)==IFS_FS_IO_ERROR);
                disk.fail_flush=0;
                REQUIRE(disk.io.writes==before+1&&(map[old_list/8]&(1u<<(old_list%8))));
                REQUIRE(!std::memcmp(keys,expected.data(),160));
                OK(c->unmount(v));OK(c->mount(&h,&v,&info));
                OK(d.v->check(v,0,&errors));REQUIRE(!errors);
                Entry e{};e.structure_bytes=sizeof e;
                REQUIRE(c->stat(v,file,&e)==IFS_FS_NOT_FOUND);
            }
            OK(c->create(v,file,IFS_FS_ENTRY_FILE));
            OK(c->write(v,file,0,file+1,12));
        }
        OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
        for(u32 j=0;j<115;j++){
            char file[32],data[12];std::snprintf(file,sizeof file,"/expanded-%03u",j);
            OK(c->read(v,file,0,data,12));REQUIRE(!std::memcmp(file+1,data,12));
        }
        // Inspect copies so fixup sequence numbers on disk never change.
        std::vector<u8> first_record(m,m+rs),last_record(ext,ext+rs);
        data=first_record.data()+(data-m)+(crowded&&!external?32:0);
        second=last_record.data()+(second-ext);
        fix(first_record.data(),false);fix(last_record.data(),false);
        REQUIRE(get(data+48)>=(initial+128)*rs&&get(data+56)==get(data+48)&&get(data+24)==split-1);
        REQUIRE(get(second+16)==split);
        if(external){
            auto moved=first_record.data()+(list-m);
            REQUIRE(moved[8]==1&&get(moved+48)==192&&get(moved+56)==192);
            REQUIRE(!(map[old_list/8]&(1u<<(old_list%8))));
            auto run=moved+get(moved+32,2);
            REQUIRE((run[0]&15)==1&&run[1]==1&&(run[0]>>4)<=2);
            const auto dest=get(run+2,run[0]>>4);
            REQUIRE(dest>0&&dest<disk.image.size()/cluster&&dest!=old_list);
            auto copy=image+dest*cluster;
            REQUIRE(!std::memcmp(copy,expected.data(),128)&&!std::memcmp(copy+160,expected.data()+128,32));
            REQUIRE(get(copy+128,4)==128&&(get(copy+144)&0xffffffffffffULL)==13);
            for(u32 j=192;j<cluster;j++)REQUIRE(!copy[j]);
        }
        if(crowded){
            std::vector<u8> added(m+13*rs,m+14*rs);fix(added.data(),false);
            auto extra=added.data()+get(added.data()+20,2);
            REQUIRE(get(added.data()+32)==base&&get(extra,4)==128);
            REQUIRE(get(second+24)+1==get(extra+16)&&get(extra+24)+1==get(data+40)/cluster);
        }else REQUIRE(get(second+24)+1==get(data+40)/cluster);
        auto bitmap_part=second+get(second+4,4);
        REQUIRE(get(bitmap_part,4)==176&&get(bitmap_part+14,2)==1&&get(bitmap_part+48)>=(initial+128)/8);
        char value[9];OK(c->read(v,path,0,value,9));REQUIRE(!std::memcmp(value,"segmented",9));
        OK(c->unmount(v));
        if(argc==3){
            char filename[1024];std::snprintf(filename,sizeof filename,"%s/mft-%s%u.img",argv[2],external?"external-":crowded?"full-":"",sector);
            FILE*f=std::fopen(filename,"wbx");REQUIRE(f);
            REQUIRE(std::fwrite(image,1,disk.image.size(),f)==disk.image.size()&&!std::fclose(f));
        }
        OK(c->mount(&h,&v,&info));OK(c->remove(v,path));
        OK(d.v->check(v,0,&errors));REQUIRE(!errors);OK(c->unmount(v));REQUIRE(!disk.allocated);
        std::printf("Listed MFT growth, external record bitmap, continuation writes and invalid references %u layout=%d PASS\n",sector,int(layout));
    }
}
