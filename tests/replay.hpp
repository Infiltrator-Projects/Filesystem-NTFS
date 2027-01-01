// SPDX-License-Identifier: GPL-3.0-or-later
// Place one controlled transaction after a genuine Windows 1.1
// checkpoint on the disposable test volume. Use the actual FILE and
// $MFT extents and retain the recovered volume for native CHKDSK.
#pragma once
#include "host.hpp"
#include "log-write.hpp"
static void active_log(Driver&d,Disk&disk,u32 migrated=0){
    auto c=d.c;auto rw=disk.host(),ro=disk.host(true);
    Info info{};info.structure_bytes=sizeof info;void*v=nullptr;
    OK(c->mount(&rw,&v,&info));
    const char*name=migrated==30?"/lab/proof.bin":migrated?"/lab/new":"/replayed";
    if(!migrated)OK(c->create(v,name,IFS_FS_ENTRY_FILE));
    OK(c->write(v,name,0,"previous",8));
    const char*peer="/parallel";
    OK(c->create(v,peer,IFS_FS_ENTRY_FILE));OK(c->write(v,peer,0,"starting",8));
    auto streams=(const IfsFsStreamsOpsV2*)ifs_fs_group_v2(d.api,IFS_FS_GROUP_STREAMS);
    REQUIRE(streams);
    std::vector<u8> bulk(5003,'x');u32 written=0;
    OK(streams->write(v,peer,"bulk",0,bulk.data(),bulk.size(),&written));REQUIRE(written==bulk.size());
    IfsFsExtentV2 log[128]{},mft[128]{},record[8]{},other[8]{};
    u32 logs=0,extents=0,files=0,peers=0;
    OK(d.df->map(v,peer,0,other,8,&peers));REQUIRE(peers==1);
    OK(d.df->map(v,"/$LogFile",0,log,128,&logs));
    OK(d.df->map(v,"/$MFT",0,mft,128,&extents));
    OK(d.df->map(v,name,0,record,8,&files));OK(c->unmount(v));
    REQUIRE(files==1&&logs&&extents&&disk.image[64]==246&&disk.image[13]==8);
    auto get=[](const u8*p,int bytes=8){u64 x=0;std::memcpy(&x,p,bytes);return x;};
    auto put=[](u8*p,u64 value,int bytes=8){std::memcpy(p,&value,bytes);};
    auto fix=[&](u8*p,bool protect){
        u8*usa=p+get(p+4,2);
        for(u32 j=1;j<get(p+6,2);j++){
            auto dst=p+512*j-2;
            if(protect){std::memcpy(usa+2*j,dst,2);std::memcpy(dst,usa,2);}
            else {REQUIRE(get(dst,2)==get(usa,2));std::memcpy(dst,usa+2*j,2);}
        }
    };
    auto locate=[&](u64 off){
        for(u32 j=0;j<logs;j++)if(log[j].logical_offset<=off&&off+4096<=log[j].logical_offset+log[j].length)
            return disk.image.data()+log[j].physical_offset+(off-log[j].logical_offset);
        std::abort();
    };
    auto slot=record[0].physical_offset/1024*1024;
    u64 relative=0;
    for(u32 k=0;k<extents;k++)if(mft[k].physical_offset<=slot&&slot<mft[k].physical_offset+mft[k].length)
        relative=mft[k].logical_offset+slot-mft[k].physical_offset;
    REQUIRE(relative>=27*1024);
    auto file=disk.image.data()+slot;auto data=record[0].physical_offset-slot;
    if(migrated)REQUIRE(get(file+4,2)==(migrated==30?42u:48u));
    u32 attr=get(file+20,2);
    while(attr<1000&&get(file+attr,4)!=0x80){
        auto size=get(file+attr+4,4);REQUIRE(size>=24);attr+=size;
    }
    REQUIRE(attr<1000&&data==attr+get(file+attr+20,2)&&!std::memcmp(file+data,"previous",8));
    auto head=locate(0);u64 checkpoint=get(head+48);const u64 mask=UINT64_MAX>>get(head+64,4);
    // Windows sometimes appends the empty checkpoint to a used page.
    // Commit through the actual writer from that layout before injecting
    // the fixed-offset fault cases into its new checkpoint.
    if(((checkpoint&mask)*8)%4096!=168){
        auto logged=rw;logged.options_format_id="ntfs";logged.options_data="logresident";logged.options_bytes=11;
        OK(c->mount(&logged,&v,&info));
        OK(c->write(v,peer,0,"position",8));OK(c->unmount(v));
        OK(c->mount(&ro,&v,&info));char verify[8];OK(c->read(v,peer,0,verify,8));
        REQUIRE(!std::memcmp(verify,"position",8));OK(c->unmount(v));
        REQUIRE(get(head+48)>checkpoint);checkpoint=get(head+48);
        OK(c->mount(&logged,&v,&info));
        OK(c->write(v,peer,0,"starting",8));OK(c->unmount(v));
        REQUIRE(get(head+48)>checkpoint);checkpoint=get(head+48);
        std::puts("LFS 1.1 Windows mid-page checkpoint, append and cold read PASS");
    }
    const u64 base=(checkpoint&mask)*8-168;REQUIRE(!(base%4096));
    auto page=locate(base);
    REQUIRE(get(page+24,2)==328&&get(page+168)==checkpoint);
    const auto prior=disk.image;
    // A controlled 2.0 layout, using the Windows checkpoint payload.
    // Exercise the second bank, a disagreement and a newer tail.
    for(int trial=0;trial<7;trial++){
        std::memcpy(disk.image.data(),prior.data(),prior.size());
        const u64 block=34*4096;
        const u64 seq=(checkpoint|mask)+1+(block+64)/8;
        const u64 tip=seq+13;
        auto target=locate(block);
        std::memcpy(target,prior.data()+(page-disk.image.data()),4096);
        fix(target,false);put(target+8,tip);put(target+32,tip);
        put(target+64,seq);put(target+168,tip);put(target+224,seq);put(target+320,seq);
        fix(target,true);
        for(u32 j=2;j<34;j++)std::memset(locate(4096*j),0xff,4096);
        for(u32 j:{2u,33u}){
            auto tail=locate(4096*j);std::memcpy(tail,target,4096);
            fix(tail,false);put(tail+60,block,4);
            if(j==33&&trial==0)put(tail+32,tip+1);
            if(j==33&&trial==1)tail[288]^=1;
            if(j==33&&trial==2)put(tail+60,block-4096,4);
            fix(tail,true);
        }
        for(u32 j=0;j<2;j++){
            auto p=locate(j*4096);fix(p,false);
            put(p+26,0,2);put(p+28,2,2);put(p+48,tip);
            put(p+112,seq);put(p+120,tip);
            if(trial==3&&j)put(p+26,1,2);
            fix(p,true);
        }
        const auto writes=disk.io.writes;
        if(trial==4)std::memset(target,0xff,4096); // Tail copies alone are insufficient.
        if(trial==5)put(target+60,block,4); // Tail header in a primary slot.
        if(trial<6)REQUIRE(c->mount(&rw,&v,&info)!=0&&!v);
        else{OK(c->mount(&rw,&v,&info));OK(c->unmount(v));}
        REQUIRE(writes==disk.io.writes&&!disk.allocated);
        // Exercise the same foreground commit and all interrupted states
        // with the 2.0 ring and tail-bank layout before restoring 1.1.
        if(!migrated&&trial==6)log_write(d,disk);
    }
    std::puts("Controlled clean LFS 2.0 checkpoint and both tail banks PASS");
    for(int trial=0;trial<(migrated?10:9);trial++){
        std::memcpy(disk.image.data(),prior.data(),prior.size());fix(page,false);
        const u64 begin=checkpoint+20,update=begin+16,last=update+13;
        auto frame=[&](u32 off,u64 seq,u64 prev,u32 size,u32 op){
            auto p=page+off;std::memset(p,0,size+48);put(p,seq);put(p+8,prev);
            put(p+24,size,4);put(p+28,get(head+132,2),2);put(p+32,1,4);put(p+36,24,4);
            auto q=p+48;put(q,op,2);put(q+4,40,2);put(q+12,24,2);put(q+32,UINT64_MAX);
            return q;
        };
        auto open=frame(328,begin,0,80,28);
        put(open+6,40,2);put(open+8,80,2);put(open+40,UINT32_MAX,4);put(open+48,0x80,4);
        put(open+56,get(disk.image.data()+mft[0].physical_offset+16,2)<<48);
        auto val=frame(456,update,begin,56,7);
        put(val+2,7,2);put(val+6,8,2);put(val+8,48,2);put(val+10,8,2);put(val+14,1,2);
        put(val+16,attr,2);put(val+18,data-attr,2);put(val+20,(relative%4096)/512,2);
        put(val+22,2,2);put(val+24,relative/4096);put(val+32,slot/4096);
        std::memcpy(val+40,"verifiedprevious",16);
        const bool undo=trial==3||trial==6;
        auto si=get(file+20,2);
        auto times=si+get(file+si+20,2);
        if(trial==5){
            put(val-8,2,2);put(val+8,40,2);std::memcpy(val+40,"previous",8);
        }else if(trial==6)put(val-8,4,2);
        else if(trial==7||trial==8){
            REQUIRE(get(file+si,4)==16);
            put(val+16,si,2);put(val+18,times-si+(trial==8?32:0),2);
            put(val+40,get(file+times)+10000000);put(val+48,get(file+times+(trial==8?32:0)));
        }
        if(!undo){
            auto finish=frame(560,last,update,40,27);
            put(finish+2,1,2);put(finish+8,40,2);
        }else{
            fix(file,false);std::memcpy(file+data,"verified",8);put(file+8,update);fix(file,true);
        }
        if(trial==0)val[32]^=1; // Wrong physical run.
        if(trial==1)val[48]^=1; // Before image does not match.
        auto tip=undo?update:last;
        put(page+8,tip);put(page+32,tip);put(page+24,undo?560:648,2);fix(page,true);
        if(trial==2)page[510]^=1; // Torn page.
        for(u32 j=0;j<2;j++){
            auto copy=locate(j*4096);fix(copy,false);
            put(copy+48,tip);put(copy+62,0,2);put(copy+80,undo?56:40,4);fix(copy,true);
        }
        auto writes=disk.io.writes;
        // On the rollback fixture the on-disk FILE already contains
        // uncommitted bytes. The volume bit is clear. Refuse to expose it.
        REQUIRE(c->mount(&ro,&v,&info)==IFS_FS_BUSY&&!v&&!disk.allocated&&writes==disk.io.writes);
        if(trial<3||trial==8){REQUIRE(c->mount(&rw,&v,&info)!=0&&!v&&writes==disk.io.writes&&!disk.allocated);continue;}
        if(migrated&&trial==9){
            const auto interrupted=disk.image;
            for(u32 barrier=1;barrier<=6;barrier++){
                std::memcpy(disk.image.data(),interrupted.data(),interrupted.size());
                OK(c->mount(&rw,&v,&info));
                disk.fail_flush=disk.io.flushes+barrier;
                u64 done=0;REQUIRE(d.v->repair(v,0,&done)!=0);
                REQUIRE(c->unmount(v)!=0&&!disk.allocated);disk.fail_flush=0;
                OK(c->mount(&rw,&v,&info));OK(d.v->repair(v,0,&done));
                REQUIRE(done==u64(barrier!=6));OK(c->unmount(v));
                OK(c->mount(&ro,&v,&info));char value[8];OK(c->read(v,name,0,value,8));
                REQUIRE(!std::memcmp(value,"verified",8)&&info.variant==migrated);
                REQUIRE(get(file+4,2)==(migrated==30?42u:48u));
                OK(c->unmount(v));REQUIRE(!disk.allocated);
            }
            std::printf("LFS 1.1 mixed FILE update, undo and six interrupted recoveries version %u PASS\n",migrated);
            return;
        }
        OK(c->mount(&rw,&v,&info));REQUIRE(writes==disk.io.writes);
        REQUIRE(c->truncate(v,name,4)==IFS_FS_BUSY&&writes==disk.io.writes);
        u64 repaired=0;OK(d.v->repair(v,0,&repaired));REQUIRE(repaired==1);
        writes=disk.io.writes;OK(d.df->recover(v,0,&repaired));REQUIRE(!repaired&&disk.io.writes==writes);
        OK(c->unmount(v));OK(c->mount(&ro,&v,&info));char actual[8];
        OK(c->read(v,name,0,actual,8));
        if(trial==5||trial==6)REQUIRE(!get((const u8*)actual));
        else if(trial==7){
            REQUIRE(get(file+times)==get(prior.data()+slot+times)+10000000);
            REQUIRE(!std::memcmp(actual,"previous",8));
        }else REQUIRE(!std::memcmp(actual,undo?"previous":"verified",8));
        OK(c->unmount(v));OK(c->mount(&rw,&v,&info));OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    std::puts("LFS 1.1 Windows checkpoint, timestamps, zero buffers, undo, redo, torn log and remount PASS");
    // Two transactions change the same bytes. Issue the second page
    // both adjacent to the first and across the circular log boundary.
    // Observe the original FILE, its intermediate and its final image.
    for(bool banked:{true,false})for(u32 trial=0;trial<(banked?40u:18u);trial++){
        std::memcpy(disk.image.data(),prior.data(),prior.size());
        const bool long_run=trial==(banked?39u:17u);
        const bool odd=long_run&&!banked;
        const u64 size=odd?1536*1024:get(head+72);
        const u32 shift=3+__builtin_clzll(size);
        const u64 mask=UINT64_MAX>>shift;
        if(odd){
            // A page-aligned 1.5 MiB log in the original 2 MiB allocation.
            // Update both FILE records and both restart pages. The LSN
            // field width changes, the physical allocation does not.
            for(u64 lcn:{get(disk.image.data()+48),get(disk.image.data()+56)}){
                REQUIRE(lcn<disk.image.size()/4096);
                auto r=disk.image.data()+4096*lcn+2048;fix(r,false);
                REQUIRE(!std::memcmp(r,"FILE",4));u32 off=get(r+20,2);
                while(off<960&&get(r+off,4)!=0x80){
                    const auto len=get(r+off+4,4);REQUIRE(len>=24&&len<=1024-off);off+=len;
                }
                REQUIRE(off<=960&&r[off+8]&&get(r+off+40)>=size);
                put(r+off+48,size);put(r+off+56,size);fix(r,true);
            }
            for(u32 k=0;k<2;k++){
                auto r=locate(k*4096);fix(r,false);
                put(r+64,shift,4);put(r+72,size);fix(r,true);
            }
        }
        const bool split=trial>=9,wrap=trial>=4&&trial!=13,undo=trial==3||trial==5||trial==14;
        const u64 ring=(banked?34:4)*4096;
        const u64 block=wrap?size-4096:ring,next=wrap?ring:block+4096;
        if(banked)for(u32 j=2;j<34;j++)std::memset(locate(4096*j),0xff,4096);
        auto a=locate(block),b=locate(next);
        auto original=prior.data()+(page-disk.image.data());
        std::memcpy(a,original,4096);std::memcpy(b,original,4096);
        fix(a,false);fix(b,false);std::memset(a+328,0,4096-328);std::memset(b+64,0,4096-64);
        const u64 sequence=(checkpoint|mask)+1;
        const u64 first=sequence+(block+64)/8;
        const u64 second=sequence+(wrap?mask+1:0)+(next+64)/8;
        put(a+64,first);put(a+168,first+13);put(a+224,first);put(a+320,first);
        auto transaction=[&](u8*pt,u64 lsn,const char*newvalue,const char*oldvalue,bool done){
            auto frame=[&](u32 offset,u32 size,u32 op,u64 prev){
                u8*p=pt+offset;put(p,lsn+offset/8);put(p+8,prev);
                put(p+24,size,4);put(p+28,get(head+132,2),2);
                put(p+32,1,4);put(p+36,24,4);
                auto q=p+48;put(q,op,2);put(q+4,40,2);put(q+12,24,2);put(q+32,UINT64_MAX);
                return q;
            };
            auto opened=frame(0,80,28,0);
            put(opened+6,40,2);put(opened+8,80,2);put(opened+40,UINT32_MAX,4);put(opened+48,0x80,4);
            put(opened+56,get(disk.image.data()+mft[0].physical_offset+16,2)<<48);
            auto edit=frame(128,56,7,lsn);
            put(edit+2,7,2);put(edit+6,8,2);put(edit+8,48,2);put(edit+10,8,2);put(edit+14,1,2);
            put(edit+16,attr,2);put(edit+18,data-attr,2);put(edit+20,(relative%4096)/512,2);
            put(edit+22,2,2);put(edit+24,relative/4096);put(edit+32,slot/4096);
            std::memcpy(edit+40,newvalue,8);std::memcpy(edit+48,oldvalue,8);
            if(done){
                auto finish=frame(232,40,27,lsn+16);
                put(finish+2,1,2);put(finish+8,40,2);
            }
        };
        if(long_run){
            // An eighty-page circular run with 640 independent slot
            // lifetimes. In 2.0 use all sixteen pairs, erasing the
            // primary at the start of the run and every fifth page.
            REQUIRE(size>=ring+82*4096);
            u64 last=0;
            for(u32 j=0;j<80;j++){
                const u64 offset=j?ring+(j-1)*4096:block;
                const u64 seq=sequence+(j?mask+1:0)+(offset+64)/8;
                auto q=locate(offset);
                std::memcpy(q,original,4096);fix(q,false);
                const auto at=j?64u:328u;
                std::memset(q+at,0,4096-at);
                if(!j){put(q+64,seq);put(q+168,seq+13);put(q+224,seq);put(q+320,seq);}
                for(u32 k=0;k<8;k++){
                    const u32 pos=at+320*k;
                    const auto lsn=seq+(pos-64)/8;
                    transaction(q+pos,lsn,j==79&&k==7?"verified":"external",
                                j||k?"external":"previous",true);
                    last=lsn+29;
                }
                put(q+8,last);put(q+32,last);put(q+24,at+320*8,2);
                put(q+20,1,2);put(q+22,1,2);fix(q,true);
                if(banked&&!(j%5)){
                    for(u32 bank:{2u,18u}){
                        auto mirror=locate((bank+j/5)*4096);
                        std::memcpy(mirror,q,4096);fix(mirror,false);
                        put(mirror+60,offset,4);fix(mirror,true);
                    }
                    std::memset(q,0,4096);
                }
            }
            for(u32 j=0;j<2;j++){
                auto copy=locate(j*4096);fix(copy,false);auto r=copy+48;
                if(banked){put(copy+26,0,2);put(copy+28,2,2);}
                put(r,last);put(r+14,0,2);put(r+32,40,4);put(r+64,first);put(r+72,first+13);
                fix(copy,true);
            }
            const auto writes=disk.io.writes;
            REQUIRE(c->mount(&ro,&v,&info)==IFS_FS_BUSY&&!v);
            OK(c->mount(&rw,&v,&info));REQUIRE(disk.io.writes==writes);
            u64 repairs=0;OK(d.v->repair(v,0,&repairs));REQUIRE(repairs==1);
            OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
            char data[8];OK(c->read(v,name,0,data,8));REQUIRE(!std::memcmp(data,"verified",8));
            OK(c->unmount(v));REQUIRE(!disk.allocated);
            std::printf("LFS %s eighty pages and 640 updates across wrap on %llu KiB PASS\n",banked?"2.0":"1.1",(unsigned long long)(size/1024));
            continue;
        }
        transaction(a+328,first+33,"external","previous",true);
        transaction(b+64,second,"verified","external",!undo);
        u64 tip=second+(undo?16:29),applied=second+16;
        put(a+8,first+62);put(a+32,first+62);put(a+24,648,2);
        put(b+8,tip);put(b+32,tip);put(b+24,undo?296:384,2);
        put(a+20,2,2);put(a+22,1,2);put(b+20,2,2);put(b+22,2,2);
        if(split){
            // Fill one page with valid transactions, leaving the
            // final update's before and after bytes on the next page.
            std::memset(a+328,0,4096-328);std::memset(b+64,0,4096-64);
            u32 at=328;
            for(int j=0;j<10;j++){
                const u64 seq=first+(at-64)/8;
                transaction(a+at,seq,"external",j?"external":"previous",true);
                if(j<4){
                    auto done=a+at+232;
                    std::memcpy(done+88,done,88);put(done+48,26,2);
                    put(done+88,seq+40);put(done+96,seq+29);
                    at+=88;
                }
                at+=320;
            }
            REQUIRE(at==3880);
            u8 last[320]{};u64 open=first+(at-64)/8;
            transaction(last,open,"verified","external",!undo);
            put(last+128+40,1,2);applied=open+16;
            std::memcpy(a+at,last,216);std::memcpy(b+64,last+216,16);
            if(!undo){
                std::memcpy(b+80,last+232,88);put(b+80,second+2);
            }
            tip=undo?applied:second+2;
            put(a+8,applied);put(a+32,open);put(a+24,4008,2);
            put(b+8,tip);put(b+32,tip);put(b+24,undo?80:168,2);
            if(trial==9)put(a+4008+40,0,2);
            if(trial==10)put(b+24,72,2);
            if(trial==11)b[72]^=1;
        }
        if(trial==0)b[192+48+48]^=1; // Broken chain of before-images.
        if(trial==1)put(b+22,1,2); // Missing second page in the group.
        if(trial==2)put(b+192+8,first+49); // Cross-transaction pointer.
        fix(a,true);fix(b,true);
        if(banked){
            // Leave an identical copy in both banks, with the logical
            // page address in the v2 header. Test the *last* slot too.
            for(u32 k:{2u,18u,33u}){
                auto copy=locate(k*4096);
                std::memcpy(copy,b,4096);fix(copy,false);put(copy+60,next,4);
                if(k==33){
                    if(trial==17)put(copy+60,next+4096,4);
                    if(trial==18)put(copy+8,tip+1);
                    if(trial==19)copy[73]^=1;
                }
                fix(copy,true);
                if(k==33&&trial==20)copy[510]^=1;
            }
        }
        if(trial>=21){
            // Only slots 17 and 33 form the matching final pair. Trial 12
            // still rejects a third, unpaired active copy of the same tip.
            for(u32 k:{2u,18u})std::memset(locate(k*4096),0xff,4096);
            auto left=locate(17*4096),right=locate(33*4096);
            std::memcpy(left,right,4096);
            if(trial>=30){
                // The checkpoint page contains the first part of a
                // split update. Supply its own independent bank pair.
                for(u32 k:{16u,32u}){
                    auto copy=locate(k*4096);
                    std::memcpy(copy,a,4096);fix(copy,false);
                    put(copy+60,block,4);fix(copy,true);
                }
                if(trial==30||trial==32)std::memset(a,0xff,4096);
                else {a[1534]^=1;a[1300]^=1;}
                if(trial==33)locate(32*4096)[1300]^=1;
                if(trial==34)std::memset(locate(16*4096),0,4096);
                if(trial==35)a[520]^=1;
                if(trial==36){
                    for(u32 k:{16u,32u})locate(k*4096)[224]^=1;
                }
                if(trial==37){
                    std::memcpy(locate(15*4096),locate(16*4096),4096);
                    std::memset(locate(16*4096),0xff,4096);
                }
            }
            if(trial==21||trial==32)std::memset(b,0xff,4096);
            else if(trial==22)std::memset(b,0,4096);
            else if(trial!=30){b[510]^=1;b[400]^=1;}
            if(trial==24)std::memset(left,0xff,4096);
            if(trial==25)right[73]^=1;
            if(trial==26)b[520]^=1; // Conflict in an intact sector.
            if(trial==27)right[1022]^=1;
            if(trial==28){
                std::memcpy(locate(16*4096),left,4096);
                std::memset(left,0xff,4096);
            }
        }
        if(trial==4)a[510]^=1;
        if(trial==12)b[510]^=1;
        if(undo||trial==6||trial==7||trial==15){
            fix(file,false);std::memcpy(file+data,trial==6?"external":"verified",8);
            put(file+8,trial==6?first+49:applied);fix(file,true);
        }
        for(u32 j=0;j<2;j++){
            auto copy=locate(j*4096);fix(copy,false);auto r=copy+48;
            if(banked){put(copy+26,0,2);put(copy+28,2,2);}
            put(r,tip);put(r+14,0,2);put(r+32,undo?56:40,4);put(r+64,first);put(r+72,first+13);
            fix(copy,true);
        }
        auto writes=disk.io.writes;
        REQUIRE(c->mount(&ro,&v,&info)==IFS_FS_BUSY&&!v&&!disk.allocated&&writes==disk.io.writes);
        if(trial<3||trial==4||(split&&trial<=12)||(trial>=17&&trial<=20)||(trial>=24&&trial<=28)||(trial>=33&&trial<=37)){
            REQUIRE(c->mount(&rw,&v,&info)!=0&&!v&&!disk.allocated&&writes==disk.io.writes);
            continue;
        }
        OK(c->mount(&rw,&v,&info));REQUIRE(writes==disk.io.writes);
        u64 repaired=0;
        if(trial==6){
            b[192+48+40]^=1;
            REQUIRE(d.v->repair(v,0,&repaired)!=0&&writes==disk.io.writes);
            b[192+48+40]^=1;OK(c->unmount(v));OK(c->mount(&rw,&v,&info));
        }
        if(trial==29){
            // Relocating both surviving copies after mount invalidates
            // the proof even if the reconstructed payload is unchanged.
            for(u32 j:{17u,33u}){
                std::memcpy(locate((j-1)*4096),locate(j*4096),4096);
                std::memset(locate(j*4096),0xff,4096);
            }
            REQUIRE(d.v->repair(v,0,&repaired)!=0&&disk.io.writes==writes);
            OK(c->unmount(v));OK(c->mount(&rw,&v,&info));
        }
        if(trial==38){
            // Both pairs still describe their pages, but the host has
            // supplied a different pair after planning. Refuse all I/O.
            for(u32 j:{16u,32u}){
                std::memcpy(locate((j-1)*4096),locate(j*4096),4096);
                std::memset(locate(j*4096),0xff,4096);
            }
            REQUIRE(d.v->repair(v,0,&repaired)!=0&&disk.io.writes==writes);
            OK(c->unmount(v));OK(c->mount(&rw,&v,&info));
        }
        if(banked&&(trial==16||trial==23||trial==31)){
            const auto pending=disk.image;
            OK(c->unmount(v));
            const u32 barriers=trial==31?8:trial==23?7:6;
            for(u32 barrier=1;barrier<=barriers;barrier++){
                std::memcpy(disk.image.data(),pending.data(),pending.size());
                OK(c->mount(&rw,&v,&info));
                disk.fail_flush=disk.io.flushes+barrier;
                REQUIRE(d.v->repair(v,0,&repaired)!=0);
                REQUIRE(c->unmount(v)!=0&&!disk.allocated);disk.fail_flush=0;
                auto count=disk.io.writes;
                OK(c->mount(&rw,&v,&info));REQUIRE(disk.io.writes==count);
                OK(d.v->repair(v,0,&repaired));REQUIRE(repaired==(barrier==barriers?0u:1u));
                OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
                char data[8];OK(c->read(v,name,0,data,8));REQUIRE(!std::memcmp(data,"verified",8));
                OK(c->unmount(v));REQUIRE(!disk.allocated);
                auto at=next+4096;
                REQUIRE(get(locate(at)+60,4)==0&&get(locate(at)+8)==get(head+48));
                for(u32 k:{2u,18u}){
                    auto tail=locate(k*4096);
                    REQUIRE(get(tail+60,4)==at&&get(tail+8)==get(head+48));
                }
            }
            std::memcpy(disk.image.data(),pending.data(),pending.size());
            OK(c->mount(&rw,&v,&info));
        }
        OK(d.v->repair(v,0,&repaired));REQUIRE(repaired==1);
        writes=disk.io.writes;OK(d.df->recover(v,0,&repaired));REQUIRE(!repaired&&disk.io.writes==writes);
        OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
        char actual[8];OK(c->read(v,name,0,actual,8));REQUIRE(!std::memcmp(actual,undo?"external":"verified",8));
        OK(c->unmount(v));OK(c->mount(&rw,&v,&info));OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    std::puts("LFS 1.1 and 2.0 active read-only mounts denied before replay, clean remounts verified PASS");
    std::puts("LFS 2.0 mirrored checkpoint and final pages, conflicting pairs and eight cold restart barriers PASS");
    std::puts("LFS 1.1 and controlled 2.0 split records, circular wrap, overlapping transactions, partial commit and changed media PASS");
    // Two table slots are active at once. A missing commit in one
    // slot must not roll back a different slot's completed update.
    const auto slot_b=other[0].physical_offset/1024*1024;
    const auto data_b=other[0].physical_offset-slot_b;
    auto file_b=disk.image.data()+slot_b;
    u64 rel_b=0;
    for(u32 k=0;k<extents;k++)if(mft[k].physical_offset<=slot_b&&slot_b<mft[k].physical_offset+mft[k].length)
        rel_b=mft[k].logical_offset+slot_b-mft[k].physical_offset;
    REQUIRE(rel_b>=27*1024&&rel_b!=relative&&data_b==data);
    for(int trial=0;trial<15;trial++){
        const bool mixed=trial>=8&&trial<14;
        std::memcpy(disk.image.data(),prior.data(),prior.size());fix(page,false);
        u32 pos=328;
        u64 prev[2]{},edit_lsn[2]{};
        auto frame=[&](int t,u32 op,u32 length){
            const u64 seq=checkpoint+20+(pos-328)/8;
            auto p=page+pos;pos+=48+length;
            std::memset(p,0,48+length);put(p,seq);put(p+8,prev[t]);prev[t]=seq;
            put(p+24,length,4);put(p+28,get(head+132,2),2);put(p+32,1,4);
            put(p+36,24+40*t,4);
            auto q=p+48;put(q,op,2);put(q+4,40,2);put(q+12,24+40*t,2);put(q+32,UINT64_MAX);
            return q;
        };
        for(int t=0;t<2;t++){
            auto o=frame(t,28,80);
            put(o+6,40,2);put(o+8,80,2);put(o+40,UINT32_MAX,4);put(o+48,128,4);
            put(o+56,get(disk.image.data()+mft[0].physical_offset+16,2)<<48);
        }
        for(int t=0;t<2;t++){
            auto q=frame(t,7,56);edit_lsn[t]=prev[t];
            const auto address=t&&!mixed?rel_b:relative;
            put(q+2,7,2);put(q+6,8,2);put(q+8,48,2);put(q+10,8,2);put(q+14,1,2);
            put(q+16,attr,2);put(q+18,data-attr,2);put(q+20,(address%4096)/512,2);
            put(q+22,2,2);put(q+24,address/4096);put(q+32,(t&&!mixed?slot_b:slot)/4096);
            std::memcpy(q+40,t?"finishedstarting":"verifiedprevious",16);
            if(mixed){
                // The first transaction is incomplete. Its four bytes
                // must roll back while the second transaction survives.
                put(q+6,4,2);put(q+10,4,2);
                put(q+18,data-attr+(t&&trial!=12?4:0),2);
                std::memcpy(q+40,t?"done":"edit",4);
                std::memcpy(q+48,t?(trial==12?"edit":"ious"):"prev",4);
                if(trial==9||trial==10||trial==11){
                    fix(file,false);put(file+8,prev[t]);
                    if(t)std::memcpy(file+data+4,"done",4);
                    else if(trial!=10)std::memcpy(file+data,trial==9?"edit":"xxxx",4);
                    fix(file,true);
                }
            }
            if(t&&trial==0)put(q-48+8,prev[0]);
            if(t&&trial==1)put(q-48+16,prev[0]);
            if(t&&trial==2)put(q-48+36,32,4);
            if(t&&trial==3)put(q+12,24,2);
            if(trial==4||trial==5){
                auto fp=t?file_b:file;fix(fp,false);
                std::memcpy(fp+data,q+40,8);put(fp+8,prev[t]);fix(fp,true);
            }
        }
        auto finish=[&](int t,u32 op){
            auto q=frame(t,op,40);put(q+2,1,2);put(q+8,40,2);
        };
        if(trial!=4&&!mixed)finish(0,26);
        if(trial!=5)finish(1,27);
        if(trial!=4&&trial!=6&&!mixed)finish(0,27);
        const auto tip=std::max(prev[0],prev[1]);
        REQUIRE(tip>edit_lsn[1]);
        put(page+8,tip);put(page+32,tip);put(page+24,pos,2);fix(page,true);
        for(int j=0;j<2;j++){
            auto copy=locate(4096*j);fix(copy,false);
            put(copy+48,tip);put(copy+62,0,2);put(copy+80,40,4);fix(copy,true);
        }
        auto writes=disk.io.writes;
        if(trial<4||trial==11||trial==12){
            REQUIRE(c->mount(&rw,&v,&info)!=0&&!v&&!disk.allocated&&writes==disk.io.writes);
            continue;
        }
        OK(c->mount(&rw,&v,&info));REQUIRE(writes==disk.io.writes);
        u64 repaired=0;
        if(trial==13){
            disk.fail_flush=disk.io.flushes+1;
            REQUIRE(d.v->repair(v,0,&repaired)!=0&&!repaired);disk.fail_flush=0;
            REQUIRE(c->unmount(v)!=0&&!disk.allocated);
            OK(c->mount(&rw,&v,&info));
        }
        OK(d.v->repair(v,0,&repaired));REQUIRE(repaired==(mixed?1u:2u));
        OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
        char actual[8];OK(c->read(v,name,0,actual,8));
        REQUIRE(!std::memcmp(actual,mixed?"prevdone":trial==4?"previous":"verified",8));
        OK(c->read(v,peer,0,actual,8));
        REQUIRE(!std::memcmp(actual,(trial==5||mixed)?"starting":"finished",8));
        OK(c->unmount(v));OK(c->mount(&rw,&v,&info));
        writes=disk.io.writes;OK(d.df->recover(v,0,&repaired));REQUIRE(!repaired&&disk.io.writes==writes);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    std::puts("Interleaved LFS 1.1 slots, independent same-FILE undo, cold retry and overlap rejection PASS");
    // Use the fresh checkpoint from the preceding repair. Create a
    // named value, shift it by appending to the main stream, then
    // update it using its new offset. Exercise undo at different LSNs.
    const auto checkpointed=disk.image;
    const auto txbase=get(head+48);
    auto records=locate((txbase&mask)*8-168);
    const u32 next=attr+get(file+attr+4,4);
    REQUIRE(get(file+next,4)==UINT32_MAX&&next==data+8);
    const u32 remote=attr+get(file_b+attr+4,4);
    REQUIRE(get(file_b+remote,4)==128&&file_b[remote+8]&&get(file_b+remote+48)==bulk.size());
    for(int trial=0;trial<=15;trial++){
        std::memcpy(disk.image.data(),checkpointed.data(),checkpointed.size());
        fix(records,false);
        u32 at=328,len=0;
        u64 prev=0,undo=0;
        auto frame=[&](u32 op,u32 size){
            auto p=records+at;
            REQUIRE(at+48+size<=4096);
            std::memset(p,0,48+size);
            put(p,txbase+(at-168)/8);put(p+8,prev);prev=get(p);
            put(p+24,size,4);put(p+28,get(head+132,2),2);put(p+32,1,4);put(p+36,24,4);
            auto q=p+48;put(q,op,2);put(q+4,40,2);put(q+12,24,2);put(q+32,UINT64_MAX);
            at+=48+size;len=size;return q;
        };
        auto opened=frame(28,80);put(opened+6,40,2);put(opened+8,80,2);
        put(opened+40,UINT32_MAX,4);put(opened+48,128,4);
        put(opened+56,get(disk.image.data()+mft[0].physical_offset+16,2)<<48);
        auto edit=[&](u32 op,u32 off,u32 start,const void*to,u32 n,const void*from,u32 m){
            const u32 back=40+((n+7)&~7u);
            auto q=frame(op,back+((m+7)&~7u));
            put(q-32,undo);undo=prev;
            put(q+2,op==7?7:11-op,2);put(q+6,n,2);put(q+8,back,2);put(q+10,m,2);
            put(q+14,1,2);put(q+16,off,2);put(q+18,start,2);put(q+20,(relative%4096)/512,2);
            put(q+22,2,2);put(q+24,relative/4096);put(q+32,slot/4096);
            if(n)std::memcpy(q+40,to,n);
            if(m)std::memcpy(q+back,from,m);
            return q;
        };
        u8 named[40]{};
        put(named,128,4);put(named+4,40,4);named[9]=4;named[10]=24;
        put(named+14,get(file+40,2),2);put(named+16,4,4);named[20]=32;
        for(u32 j=0;j<4;j++)named[24+2*j]="more"[j];
        std::memcpy(named+32,"head",4);
        auto add=edit(5,next,0,named,40,nullptr,0);
        const u64 added=prev;
        auto append=edit(7,attr,data-attr+8,"-and-expanded",13,nullptr,0);
        const auto extended=prev;
        auto rename_value=edit(7,next+16,32,"stream",6,"head",4);
        if(trial==0)add[40]=16; // Reject non-stream creation.
        if(trial==1)put(add+40+14,get(file+attr+14,2),2); // Duplicate instance.
        if(trial==2)put(append+18,data-attr+7,2); // Missing suffix.
        if(trial==3)put(rename_value+16,next,2); // Stale offset.
        if(trial==4)rename_value[48]^=1; // Wrong prior bytes.
        if(trial==5)put(append+18,1,2); // Attribute header.
        if(trial==6||trial==7||trial==8){
            // Model a flushed prefix, without a commit.
            fix(file,false);
            const u32 shift=trial==6?0:16;
            std::memmove(file+next+40+shift,file+next,8);
            std::memcpy(file+next+shift,named,40);
            put(file+40,get(named+14,2)+1,2);put(file+24,next+shift+48,4);
            if(shift){
                std::memcpy(file+next,"-and-expanded",13);
                std::memset(file+next+13,0,3);
                put(file+attr+4,data-attr+24,4);put(file+attr+16,21,4);
            }
            if(trial==8){
                put(file+next+shift+16,6,4);std::memcpy(file+next+shift+32,"stream",6);
            }
            put(file+8,trial==6?added:trial==7?extended:prev);fix(file,true);
        }else{
            if(trial==9||trial==10){
                put(named+16,6,4);std::memcpy(named+32,"stream",6);
                edit(6,next+16,0,nullptr,0,named,40);
                if(trial==9)edit(7,attr,data-attr,nullptr,0,"verified-and-expanded",21);
                else edit(7,attr,data-attr+3,"y",1,"ified-and-expanded",18);
            }
            if(trial==11){
                auto q=edit(7,attr,data-attr+21,nullptr,0,nullptr,0);
                put(q+6,1024,2);put(q-8,2,2); // No space in the FILE.
            }
            if(trial==9||trial>=12){
                u8 from[24],to[24];
                put(from,get(file_b+remote+40));put(from+8,bulk.size());put(from+16,bulk.size());
                put(to,get(from));put(to+8,trial==9?2048:bulk.size());put(to+16,trial==9?2048:6087);
                if(trial==12)put(from+16,5002);
                if(trial==13)put(to+16,get(from)+1);
                if(trial==14)put(to+8,5500);
                auto sizes=edit(11,remote,0,to,24,from,24);
                put(sizes+2,11,2);put(sizes+20,(rel_b%4096)/512,2);
                put(sizes+24,rel_b/4096);put(sizes+32,slot_b/4096);
            }
            auto done=frame(27,40);put(done+2,1,2);put(done+8,40,2);
        }
        put(records+8,prev);put(records+32,prev);put(records+24,at,2);fix(records,true);
        for(u32 j=0;j<2;j++){
            auto cp=locate(j*4096);fix(cp,false);
            put(cp+48,prev);put(cp+62,0,2);put(cp+80,len,4);fix(cp,true);
        }
        auto writes=disk.io.writes;
        if(trial<=5||(trial>=11&&trial<15)){
            REQUIRE(c->mount(&rw,&v,&info)!=0&&!v&&!disk.allocated&&writes==disk.io.writes);
            continue;
        }
        if(trial==15){
            const auto active=disk.image;
            for(u32 barrier=1;barrier<=6;barrier++){
                std::memcpy(disk.image.data(),active.data(),active.size());
                OK(c->mount(&rw,&v,&info));
                disk.fail_flush=disk.io.flushes+barrier;
                u64 done=0;REQUIRE(d.v->repair(v,0,&done)!=0);
                REQUIRE(c->unmount(v)!=0&&!disk.allocated);disk.fail_flush=0;
                writes=disk.io.writes;
                if(barrier==4){
                    // A different newer tail must never be mistaken
                    // for a checkpoint written by this recovery.
                    auto tail=locate(8192);tail[400]^=1;
                    REQUIRE(c->mount(&rw,&v,&info)!=0&&!v&&writes==disk.io.writes);
                    tail[400]^=1;
                }
                if(barrier==5){
                    head[4096+48+40]^=1;
                    REQUIRE(c->mount(&rw,&v,&info)!=0&&!v&&writes==disk.io.writes);
                    head[4096+48+40]^=1;
                }
                OK(c->mount(&rw,&v,&info));REQUIRE(writes==disk.io.writes);
                OK(d.v->repair(v,0,&done));REQUIRE(done==(barrier!=6?2u:0u));
                if(barrier>=2)REQUIRE(disk.io.writes-writes==6-barrier);
                OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
                char readback[22]{};OK(c->read(v,name,0,readback,21));
                REQUIRE(!std::strcmp(readback,"verified-and-expanded"));
                OK(c->unmount(v));REQUIRE(!disk.allocated);
            }
            std::memcpy(disk.image.data(),active.data(),active.size());writes=disk.io.writes;
            std::puts("LFS cold restart after each of six flush failures and foreign checkpoint rejection PASS");
        }
        OK(c->mount(&rw,&v,&info));REQUIRE(writes==disk.io.writes);
        u64 repaired=0;OK(d.v->repair(v,0,&repaired));REQUIRE(repaired==(trial==9||trial==15?2u:1u));
        OK(c->unmount(v));OK(c->mount(&ro,&v,&info));
        const char*expected=trial<=8?"verified":trial==9?"":trial==10?"very":"verified-and-expanded";
        Entry e{};e.structure_bytes=sizeof e;OK(c->stat(v,name,&e));
        REQUIRE(e.size_bytes==std::strlen(expected));
        char actual[32]{};if(e.size_bytes)OK(c->read(v,name,0,actual,e.size_bytes));
        REQUIRE(!std::strcmp(actual,expected));
        u32 got=0;int status=streams->read(v,name,"more",0,actual,sizeof actual,&got);
        if(trial==15)REQUIRE(!status&&got==6&&!std::memcmp(actual,"stream",6));
        else REQUIRE(status==IFS_FS_NOT_FOUND);
        std::vector<u8> check(8192,0xcc);
        OK(streams->read(v,peer,"bulk",0,check.data(),check.size(),&got));
        REQUIRE(got==(trial==9?2048:trial==15?6087:bulk.size()));
        for(u32 k=0;k<got;k++)REQUIRE(check[k]==(k<bulk.size()?'x':0));
        OK(c->unmount(v));OK(c->mount(&rw,&v,&info));writes=disk.io.writes;
        OK(d.v->repair(v,0,&repaired));REQUIRE(!repaired&&writes==disk.io.writes);
        OK(c->unmount(v));REQUIRE(!disk.allocated);
    }
    std::puts("LFS resident create, shift, delete, grow, truncate, undo and nonresident EOF with zero extension PASS");
}
