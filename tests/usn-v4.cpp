// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"
#define SANITISE
#include "../src/volume.hpp"
// The guest supplies a native V4 journal. Local fixtures additionally
// exercise a split range group, pagination and incomplete array handling.
static void check_ranges(Driver&d,u32 sector,const char*image){
    Disk disk(sector,image?128ull<<20:16ull<<20);auto rw=disk.host(),ro=disk.host(true);
    auto m=(const IfsFsMetadataOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_METADATA);
    auto c=d.c;void*v=nullptr;Info info{};info.structure_bytes=sizeof info;
    const char*control="system.ntfs_usn_journal";
    u64 journal[7]{};u32 used=0;u8 records[8200];
    auto read=[&](u64 cursor,u32 bytes){
        char key[80];std::snprintf(key,sizeof key,"system.ntfs_usn_records.%llu",(unsigned long long)cursor);
        return m->get_xattr(v,"/",key,records,bytes,&used);
    };
    if(image){
        auto f=std::fopen(image,"rb");REQUIRE(f);
        REQUIRE(std::fread(disk.image.data(),1,disk.image.size(),f)==disk.image.size());
        REQUIRE(std::fgetc(f)==EOF&&!std::ferror(f)&&!std::fclose(f));
    }else{
        OK(d.v->format(&rw,1,"Ranges",0));OK(c->mount(&rw,&v,&info));
        u64 limits[]={8u<<20,1u<<20};OK(m->set_xattr(v,"/",control,limits,16,0));
        OK(c->create(v,"/tracked",IFS_FS_ENTRY_FILE));
        for(unsigned i=0;i<8;i++)OK(c->write(v,"/tracked",0,&i,4));
        OK(c->unmount(v));
        fs::Volume fixture(rw);OK(fixture.open());
        u32 id=0;OK(fixture.locate_journal(id));fs::Volume::Journal j;OK(fixture.load_journal(id,j));
        REQUIRE(j.tail>=264&&j.tail<=4096);
        std::vector<u8> raw(j.tail);
        auto put=[&](u32 pos,u32 count,u32 left,u64 offset){
            auto p=raw.data()+pos;
            fs::w32(p,64+16*count);fs::w16(p+4,4);fs::w64(p+8,28);fs::w64(p+24,5);
            fs::w64(p+40,pos);fs::w32(p+48,1);fs::w32(p+56,left);
            fs::w16(p+60,count);fs::w16(p+62,16);
            for(u32 i=0;i<count;i++){
                fs::w64(p+64+16*i,offset+i*4063232);fs::w64(p+72+16*i,65536);
            }
        };
        put(0,2,1,131072);put(96,1,0,7340032);
        auto close=raw.data()+176;
        fs::w32(close,88);fs::w16(close+4,3);fs::w64(close+8,28);fs::w64(close+24,5);
        fs::w64(close+40,176);fs::w32(close+56,0x80000001);fs::w16(close+72,4);
        fs::w16(close+74,76);fs::w16(close+76,'o');fs::w16(close+78,'k');
        auto update=[&](){OK(fixture.transfer(j.data,0,raw.data(),raw.size(),true));};
        for(u32 field:{0u,40u,60u,62u,71u,79u}){
            raw[field]^=0x80;update();OK(c->mount(&ro,&v,&info));
            REQUIRE(read(0,sizeof records)==IFS_FS_CORRUPT);OK(c->unmount(v));raw[field]^=0x80;
        }
        update();OK(c->mount(&ro,&v,&info));
        REQUIRE(read(0,103)==IFS_FS_NO_SPACE&&used==104);
        OK(read(0,104));REQUIRE(used==104&&fs::r64(records)==96&&fs::r32(records+8+56)==1);
        OK(read(96,88));REQUIRE(used==88&&fs::r64(records)==176&&fs::r32(records+8+56)==0);
        OK(c->unmount(v));
    }
    const auto writes=disk.io.writes;
    OK(c->mount(&ro,&v,&info));OK(m->get_xattr(v,"/",control,journal,sizeof journal,&used));
    REQUIRE(used==56&&journal[1]<journal[2]);
    u64 cursor=journal[1];u32 groups=0,mask=0,current=0;u8 ref[16]{};bool closing=false;
    while(cursor<journal[2]){
        OK(read(cursor,sizeof records));
        auto next=fs::r64(records);REQUIRE(next>cursor&&next<=journal[2]);
        for(u32 pos=8;pos<used;){
            auto p=records+pos;
            REQUIRE(used-pos>=8);
            const u32 size=fs::r32(p);const u32 version=fs::r16(p+4);
            REQUIRE(size>=60&&size<=used-pos);
            if(closing){
                // The native NTFS stream can store a V2 close for a
                // 64-bit FILE reference. Compare all 128 bits on V3.
                REQUIRE(version==2||version==3);
                const u32 extra=version==3?16:0;
                REQUIRE(size>=60+extra&&(fs::r32(p+40+extra)&0x80000000));
                if(version==2)REQUIRE(fs::r64(ref)==fs::r64(p+8)&&!fs::r64(ref+8));
                else REQUIRE(!std::memcmp(ref,p+8,16));
                const auto name=image?"ranges.bin":"ok";
                const auto off=fs::r16(p+58+extra),length=fs::r16(p+56+extra);
                bool match=length==2*std::strlen(name)&&u32(off)+length<=size;
                for(u32 j=0;match&&j<length/2;j++)match=fs::r16(p+off+2*j)==u8(name[j]);
                if(match&&current==7){++groups;mask=current;}
                current=0;closing=false;
            }
            if(version==4){
                REQUIRE(size>=80);
                const u32 count=fs::r16(p+60),stride=fs::r16(p+62);
                REQUIRE(count&&stride>=16&&count<=(size-64)/stride);
                for(u32 k=0;k<count;k++){
                    auto pair=p+64+k*stride;const auto from=fs::r64(pair),len=fs::r64(pair+8);
                    u32 bit=1;
                    for(u64 target:{131072,4194304,7340032}){
                        if(from==target&&len==65536)current|=bit;
                        bit<<=1;
                    }
                }
                if(!fs::r32(p+56)){closing=true;std::memcpy(ref,p+8,16);}
            }
            pos+=size;
        }
        cursor=next;
    }
    REQUIRE(!closing&&groups&&mask==7);
    if(image)for(u64 target:{131072,4194304,7340032}){
        char value=0;OK(c->read(v,"/ranges.bin",target,&value,1));REQUIRE(value=='X');
    }
    OK(c->unmount(v));REQUIRE(!disk.allocated&&writes==disk.io.writes);
    std::printf("NTFS %s sector %u USN V4 range groups %u, three distinct 64 KiB extents and matching close PASS\n",image?"Windows":"fixture",sector,groups);
}
int main(int argc,char**argv){
    REQUIRE(argc==2||argc==3);Driver d(argv[1],"ntfs");
    if(argc==3)check_ranges(d,512,argv[2]);
    else for(u32 sector:{512u,4096u})check_ranges(d,sector,nullptr);
}
