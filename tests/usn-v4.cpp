// SPDX-License-Identifier: GPL-3.0-or-later
#include "host.hpp"
#define SANITISE
#include "../src/volume.hpp"
// The guest supplies a native V4 journal. Local fixtures additionally
// exercise a split range group, pagination and incomplete array handling.
static void check_ranges(Driver&d,u32 sector,const char*image,const char*output=nullptr,u64 unit=65536,bool native=false){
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
    u64 cursor=journal[1];u32 groups=0,mask=0,current=0;u8 ref[16]{};bool closing=false;u32 probe=0,probe_close=0,probe_start=0;bool crossed=false;
    while(cursor<journal[2]){
        OK(read(cursor,sizeof records));
        auto next=fs::r64(records);REQUIRE(next>cursor&&next<=journal[2]);
        for(u32 pos=8;pos<used;){
            auto p=records+pos;
            REQUIRE(used-pos>=8);
            const u32 size=fs::r32(p);const u32 version=fs::r16(p+4);
            REQUIRE(size>=60&&size<=used-pos);
            if(native&&version==2&&size>=78&&fs::r32(p+40)==3&&fs::r16(p+56)==18&&
               fs::r16(p+58)==60){
                bool same=true;
                for(u32 j=0;j<9;j++)same&=fs::r16(p+60+2*j)==u8("cross.bin"[j]);
                if(same)++probe_start;
            }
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
                if(crossed&&length==18&&u32(off)+length<=size){
                    bool same=true;
                    for(u32 j=0;j<9;j++)same&=fs::r16(p+off+2*j)==u8("cross.bin"[j]);
                    if(same)probe_close=fs::r32(p+40+extra)&7;
                }
                current=0;closing=false;crossed=false;
            }
            if(version==4){
                REQUIRE(size>=80);
                const u32 count=fs::r16(p+60),stride=fs::r16(p+62);
                REQUIRE(count&&stride>=16&&count<=(size-64)/stride);
                for(u32 k=0;k<count;k++){
                    auto pair=p+64+k*stride;const auto from=fs::r64(pair),len=fs::r64(pair+8);
                    if(native&&from==(8ull<<20)-unit&&len==2*unit){
                        probe=fs::r32(p+48)&7;crossed=true;
                    }
                    u32 bit=1;
                    for(u64 target:{131072,4194304,7340032}){
                        if(from==target/unit*unit&&len==unit)current|=bit;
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
    if(native){
        std::printf("Windows %llu-byte units crossing EOF V4 reason %u close %u\n",
                    (unsigned long long)unit,probe,probe_close);
        std::fflush(stdout);
        REQUIRE(probe_start==1&&probe==3&&probe_close==3);
    }
    if(image)for(u64 target:{131072,4194304,7340032}){
        char value=0;OK(c->read(v,"/ranges.bin",target,&value,1));REQUIRE(value=='X');
    }
    OK(c->unmount(v));REQUIRE(!disk.allocated&&writes==disk.io.writes);
    if(image){
        // Overwrite three bytes straddling the next tracking unit.
        const auto initial=disk.image;
        const u64 off=3*unit-1,begin=journal[2];
        OK(c->mount(&rw,&v,&info));
        const u64 eof=8ull<<20;
        REQUIRE(c->write(v,"/ranges.bin",eof+1,"x",1)==IFS_FS_UNSUPPORTED);
        REQUIRE(disk.io.writes==writes);
        auto before=disk.io;
        OK(c->write(v,"/ranges.bin",off,"abc",3));
        const u64 writes_used=disk.io.writes-before.writes;
        const u64 barriers=disk.io.flushes-before.flushes;
        OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
        char value[5]{};OK(c->read(v,"/ranges.bin",off-1,value,5));
        REQUIRE(!std::memcmp(value,"\0abc\0",5));
        OK(m->get_xattr(v,"/",control,journal,sizeof journal,&used));
        OK(read(begin,sizeof records));REQUIRE(used==248&&fs::r64(records)==journal[2]);
        auto first=records+8;auto detail=first+80;auto last=detail+80;
        REQUIRE(fs::r32(first)==80&&fs::r16(first+4)==2&&fs::r32(first+40)==1);
        REQUIRE(fs::r16(detail+4)==4&&fs::r32(detail)==80&&fs::r32(detail+48)==0x80000001);
        REQUIRE(fs::r64(detail+8)==fs::r64(first+8)&&!fs::r64(detail+16));
        REQUIRE(fs::r64(detail+24)==fs::r64(first+16)&&!fs::r64(detail+32));
        REQUIRE(!fs::r32(detail+56)&&fs::r16(detail+60)==1&&fs::r16(detail+62)==16);
        REQUIRE(fs::r64(detail+64)==2*unit&&fs::r64(detail+72)==2*unit);
        REQUIRE(fs::r16(last+4)==2&&fs::r32(last+40)==0x80000001&&fs::r64(last+8)==fs::r64(first+8));
        u64 file_usn=0,errors=1;
        OK(m->get_xattr(v,"/ranges.bin","system.ntfs_usn",&file_usn,8,&used));
        REQUIRE(used==8&&file_usn==fs::r64(last+24)&&file_usn+80==journal[2]);
        OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
        // Force a page crossing and a second cold mount. Every new
        // overwrite must retain the native policy stream and all earlier records.
        const auto boundary=journal[2];
        OK(c->mount(&rw,&v,&info));
        for(u32 n=0;n<18;n++)OK(c->write(v,"/ranges.bin",16*unit+n,"q",1));
        OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
        char repeated[18]{};OK(c->read(v,"/ranges.bin",16*unit,repeated,18));
        for(char c:repeated)REQUIRE(c=='q');
        OK(m->get_xattr(v,"/",control,journal,sizeof journal,&used));
        REQUIRE(journal[2]/4096>boundary/4096);
        OK(read(boundary,sizeof records));REQUIRE(used==8+18*240&&fs::r64(records)==journal[2]);
        for(u32 n=0;n<18;n++){
            auto extent=records+8+240*n+80;
            REQUIRE(fs::r16(extent+4)==4&&fs::r64(extent+64)==16*unit&&fs::r64(extent+72)==unit);
            REQUIRE((fs::r64(extent+40)%4096)+80<=4096);
        }
        OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
        // Append into a new pair of tracking units. Keep the exact
        // windows-generated journal prefix across a second cold mount.
        const auto extension_start=journal[2];
        std::vector<u8> append(unit+1,0x65),returned(append.size());append.back()=0x79;
        OK(c->mount(&rw,&v,&info));
        OK(c->write(v,"/ranges.bin",eof,append.data(),append.size()));
        OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
        OK(c->read(v,"/ranges.bin",eof,returned.data(),returned.size()));REQUIRE(append==returned);
        OK(m->get_xattr(v,"/",control,journal,sizeof journal,&used));
        OK(read(extension_start,sizeof records));REQUIRE(used==248&&fs::r64(records)==journal[2]);
        REQUIRE(fs::r32(first+40)==2&&fs::r16(detail+4)==4&&fs::r32(detail+48)==0x80000002);
        REQUIRE(fs::r64(detail+64)==eof&&fs::r64(detail+72)==2*unit);
        REQUIRE(fs::r64(detail+8)==fs::r64(first+8)&&fs::r64(detail+8)==fs::r64(last+8));
        REQUIRE(fs::r32(last+40)==0x80000002&&fs::r64(last+24)+80==journal[2]);
        OK(m->get_xattr(v,"/ranges.bin","system.ntfs_usn",&file_usn,8,&used));
        REQUIRE(file_usn==fs::r64(last+24));OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
        // Cross the old EOF with one write, spanning the last byte
        // of one unit and the first three bytes of the second unit.
        const u64 mixed=journal[2];
        OK(c->mount(&rw,&v,&info));
        OK(c->write(v,"/ranges.bin",eof+unit-1,"abcd",4));
        OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
        OK(c->read(v,"/ranges.bin",eof+unit-2,value,5));
        REQUIRE(!std::memcmp(value,"eabcd",5));
        OK(m->get_xattr(v,"/",control,journal,sizeof journal,&used));
        OK(read(mixed,sizeof records));REQUIRE(used==248&&fs::r64(records)==journal[2]);
        REQUIRE(fs::r32(first+40)==3&&fs::r16(detail+4)==4&&fs::r32(detail+48)==0x80000003);
        REQUIRE(fs::r64(detail+64)==eof&&fs::r64(detail+72)==2*unit);
        REQUIRE(fs::r64(detail+8)==fs::r64(first+8)&&fs::r64(detail+8)==fs::r64(last+8));
        REQUIRE(fs::r32(last+40)==0x80000003&&fs::r64(last+24)+80==journal[2]);
        OK(m->get_xattr(v,"/ranges.bin","system.ntfs_usn",&file_usn,8,&used));
        REQUIRE(file_usn==fs::r64(last+24));OK(d.v->check(v,0,&errors));REQUIRE(!errors);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
        if(output){
            auto out=std::fopen(output,"wb");REQUIRE(out);
            REQUIRE(std::fwrite(disk.image.data(),1,disk.image.size(),out)==disk.image.size());
            REQUIRE(!std::fclose(out));
        }
        // The host stays up and reports the failed operation. Include
        // partial writes, all metadata switches and every flush. Always
        // start and finish with a fresh lease on the same disk image.
        REQUIRE(writes_used>26&&barriers>=6);
        auto interrupt=[&](u64 index,bool barrier,bool torn){
            disk.image=initial;disk.io={};
            auto fault=disk.host();
            if(torn)fault.write_at=[](void*ctx,u64 at,const void*src,u32 size){
                auto&store=*static_cast<Disk*>(ctx);
                REQUIRE(store.valid(at,size)&&src);
                const bool fail=++store.io.writes==store.fail_write;
                std::memcpy(store.image.data()+at,src,fail?size/2:size);
                return fail?-1:0;
            };
            OK(c->mount(&fault,&v,&info));
            if(barrier)disk.fail_flush=disk.io.flushes+index;
            else disk.fail_write=disk.io.writes+index;
            REQUIRE(c->write(v,"/ranges.bin",off,"abc",3)==IFS_FS_IO_ERROR);
            disk.fail_write=disk.fail_flush=0;
            c->unmount(v);REQUIRE(!disk.allocated);
            OK(c->mount(&ro,&v,&info));
            OK(m->get_xattr(v,"/",control,journal,sizeof journal,&used));
            REQUIRE(journal[2]==begin);
            OK(c->read(v,"/ranges.bin",off,value,3));
            REQUIRE(!value[0]&&!value[1]&&!value[2]);
            OK(d.v->check(v,0,&errors));REQUIRE(!errors);
            OK(c->unmount(v));REQUIRE(!disk.allocated);
        };
        for(u64 i=1;i<=barriers;i++)interrupt(i,true,false);
        for(bool partial:{false,true}){
            interrupt(1,false,partial);interrupt(writes_used/2,false,partial);
            for(u64 j=0;j<24;j++)interrupt(writes_used-j,false,partial);
        }
        for(u64 write_start:{eof,eof-1}){
            disk.image=initial;disk.io={};OK(c->mount(&rw,&v,&info));disk.io={};
            OK(c->write(v,"/ranges.bin",write_start,append.data(),append.size()));
            const auto cost=disk.io;OK(c->unmount(v));
            for(bool flush:{true,false})for(u64 at=1;at<=(flush?cost.flushes:cost.writes);at++){
                disk.image=initial;disk.io={};OK(c->mount(&rw,&v,&info));disk.io={};
                (flush?disk.fail_flush:disk.fail_write)=at;
                REQUIRE(c->write(v,"/ranges.bin",write_start,append.data(),append.size())==IFS_FS_IO_ERROR);
                disk.fail_flush=disk.fail_write=0;c->unmount(v);REQUIRE(!disk.allocated);
                OK(c->mount(&ro,&v,&info));
                Entry e{};e.structure_bytes=sizeof e;OK(c->stat(v,"/ranges.bin",&e));REQUIRE(e.size_bytes==eof);
                char end=1;OK(c->read(v,"/ranges.bin",eof-1,&end,1));REQUIRE(!end);
                OK(m->get_xattr(v,"/",control,journal,sizeof journal,&used));REQUIRE(journal[2]==begin);
                OK(d.v->check(v,0,&errors));REQUIRE(!errors);OK(c->unmount(v));REQUIRE(!disk.allocated);
            }
            std::printf("USN V4 %s extension, %llu bytes and %llu interruptions PASS\n",
                        write_start==eof?"pure":"mixed",(unsigned long long)append.size(),
                        (unsigned long long)(cost.writes+cost.flushes));
        }
        // A second fault during rollback cannot be reported as a clean
        // mount. Preserve the dirty state until an independent recovery.
        disk.image=initial;disk.io={};
        auto repeated_fault=disk.host();
        repeated_fault.flush=[](void*ctx){
            auto&store=*static_cast<Disk*>(ctx);
            if(++store.io.flushes!=store.fail_flush)return 0;
            store.fail_write=store.io.writes+1;return -1;
        };
        OK(c->mount(&repeated_fault,&v,&info));disk.fail_flush=disk.io.flushes+2;
        REQUIRE(c->write(v,"/ranges.bin",off,"abc",3)==IFS_FS_IO_ERROR);
        REQUIRE(disk.fail_write&&disk.io.writes==disk.fail_write);
        disk.fail_flush=disk.fail_write=0;REQUIRE(c->unmount(v)!=0&&!disk.allocated);
        REQUIRE(c->mount(&ro,&v,&info)!=0&&!v&&!disk.allocated);
        std::printf("Windows range journal overwrite, cold read, %u returned errors and double failure PASS\n",
            unsigned(barriers+52));
    }
    std::printf("NTFS %s sector %u USN V4 range groups %u, three distinct native extents and matching close PASS\n",image?"Windows":"fixture",sector,groups);
}
int main(int argc,char**argv){
    REQUIRE(argc>=2&&argc<=5);Driver d(argv[1],"ntfs");
    if(argc==5){
        REQUIRE(!std::strcmp(argv[4],"65536")||!std::strcmp(argv[4],"262144"));
        check_ranges(d,512,argv[2],argv[3],std::atoi(argv[4]),true);
    }else if(argc>=3)check_ranges(d,512,argv[2],argc==4?argv[3]:nullptr);
    else for(u32 sector:{512u,4096u})check_ranges(d,sector,nullptr);
}
