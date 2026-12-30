    // SPDX-License-Identifier: GPL-3.0-or-later
    // NT 3.1 LFS 1.0. Its second size field is the valid data length,
    // whereas the FILE header stores that length after the file size.
    // Accept only a committed SetNewAttributeSizes on an otherwise
    // unchanged unnamed stream. The checkpoint must describe exactly
    // one dirty MFT page, no live transactions and no later activity.
    static bool filled10(const u8*p,u32 n,u8 b=0){
        for(u32 i=0;i<n;i++)if(p[i]!=b)return false;
        return true;
    }
    static bool table10(const u8*t,u32 size,u32 stride){
        if(size<24||r16(t)!=stride||!r16(t+2)||size!=24u+stride*r16(t+2)||
           r32(t+4)>r16(t+2)||r32(t+8)||r32(t+12)!=UINT32_MAX)return false;
        // Check the free chain as well as the allocation count. In this
        // generation used entries form a prefix of each table.
        const u32 free=24+stride*r32(t+4);
        if(r32(t+16)!=(free==size?0:free)||r32(t+20)!=(free==size?0:size-stride))return false;
        for(u32 at=24;at<size;at+=stride)
            if(r32(t+at)!=(at<free?UINT32_MAX:at+stride==size?0:at+stride))return false;
        return true;
    }
    int plan10(Attr log,const u8*pages){
        if(!nt4||original_revision!=ntfs11||g.C!=512||g.R!=1024||
           log.size()>32*MiB||log.size()<8*4096)return unsupported;
        const auto head0=pages+48,head1=head0+4096;
        const bool closed0=!r16(head0+10),closed1=!r16(head1+10);
        for(u32 j=0;j<2;j++){
            auto r=pages+48+j*4096;
            if(r64(r-40)!=log.size()||!r64(r)||r16(r+8)!=1||
               r32(r+16)!=3u+__builtin_clzll(log.size())||r32(r+20)||r64(r+24)!=log.size()||
               r32(r+32)!=64||r16(r+36)!=40||r16(r+38)!=48||
               !r64(r+40)||r64(r+40)>=r64(r)||r64(r+48)!=r64(r)||r32(r+56)!=UINT32_MAX||
               r32(r+60)||r32(r+68)!=8||!same(r+72,"N\0T\0F\0S\0",8))return unsupported;
            if(!r16(r+10)){
                if(r16(r+12)!=65535||r16(r+14))return unsupported;
            }else if(r16(r+10)!=65535||r16(r+12)||r16(r+14)!=1)return unsupported;
        }
        const bool complete=closed0&&closed1,split=closed0!=closed1;
        const auto latest=split?(closed1?head0:head1):(r64(head0)>r64(head1)?head0:head1);
        const auto other=latest==head0?head1:head0;
        const u32 shift=r32(latest+16);
        const u64 mask=UINT64_MAX>>shift,last=r64(latest),cycle=last&~mask;
        const u64 end=(last&mask)*8;
        if(!cycle||end<5*4096||end+112>log.size()||end%4096<48||end%4096>4096-112)
            return unsupported;
        const u32 at=end&~4095u;
        if(!complete&&at+8192>log.size())return unsupported;
        if(complete&&!same(head0,head1,200))return unsupported;
        Buffer local,scratch;auto&saved=(!readonly(h)&&!complete)?log_plan.source:local;
        TRY(saved.alloc(h,log.size(),false));
        TRY(transfer(log,0,saved.p,saved.size));
        TRY(scratch.alloc(h,5*4096,false));
        for(u32 i=0;i<8192;i+=4096){
            memcpy(scratch.p,saved.p+i,4096);TRY(restore(scratch.p,4096,"RSTR"));
            if(!same(scratch.p,pages+i,4096))return corrupt;
        }
        // Unwrapped ring only. In LFS 1.0 the first two RCRD pages
        // are normal data, not the pair of tail copies used by 1.1.
        bool appended=false;
        for(u32 i=8192;i<saved.size;i+=4096){
            if(cancelled(h))return busy;
            const auto raw=saved.p+i;
            if(i>at&&filled10(raw,4096,255))continue;
            if(i>at&&(complete||i!=at+4096))return unsupported;
            auto p=scratch.p+(i>=at-12288?(i-(at-12288)):0);
            memcpy(p,raw,4096);
            if(!same(p,"RCRD",4)||r16(p+4)!=30)return unsupported;
            TRY(restore(p,4096,"RCRD"));
            const u64 lsn=r64(p+8);
            if((lsn&~mask)!=cycle||(i<=at&&lsn>last))return unsupported;
            if(i>=at-12288&&((lsn&mask)*8/4096!=i/4096||r32(p+16)!=1||r32(p+20)!=0x10001))
                return unsupported;
            appended|=i>at;
        }
        auto final=scratch.p+12288;
        const auto cp=final+end%4096;
        if(r64(final+8)!=last||r64(cp)!=last||r64(cp+8)||r64(cp+16)||r64(cp+24)!=64||
           r64(cp+32)!=2||r64(cp+40)||r64(cp+48)||
           !filled10(cp+112,4096-end%4096-112,255))return unsupported;
        if(complete){
            if(end%4096!=48||r64(cp+56)!=r64(latest+40)||!filled10(cp+64,48))return unsupported;
            return ok;
        }
        const u32 base=at-8192;
        auto prev=scratch.p,page=prev+4096,tables=page+4096;
        const auto prior=r64(prev+8);
        const u32 off=(prior&mask)*8%4096;
        if(off<48||off>4096-112||r64(prev+off)!=prior||r64(prev+off+24)!=64||
           r64(prev+off+32)!=2||!filled10(prev+off+112,4096-off-112,255))return unsupported;
        if(!split&&(prior!=r64(other)||!same(latest+8,other+8,32)||
                    !same(latest+56,other+56,144)))return unsupported;
        const auto op=page+48,done=op+144;
        const auto target=r16(op+60);
        const u64 start=cycle+(base+48)/8;
        if(r64(latest+40)!=start||r64(page+8)!=start+18||r64(cp+56)!=start+18||
           r64(op)!=start||r64(op+8)||r64(op+16)||r64(op+24)!=96||
           r32(op+32)!=1||!r32(op+36)||r64(op+40)||r16(op+48)!=11||r16(op+50)!=11||
           r16(op+52)!=48||r16(op+54)!=24||r16(op+56)!=72||r16(op+58)!=24||
           r16(op+62)!=2||r16(op+66)||r32(op+68))return unsupported;
        if(r64(done)!=start+18||r64(done+8)!=start||r64(done+16)||r64(done+24)!=40||
           r32(done+32)!=1||r32(done+36)!=r32(op+36)||r64(done+40)||
           r16(done+48)!=27||r16(done+50)!=1||r16(done+52)!=40||r16(done+54)||
           r16(done+56)!=40||r16(done+58)!=8||r16(done+60)!=target||
           !filled10(done+62,18)||!filled10(done+88,4096-280,255))return unsupported;
        // Resolve each dump by its checkpoint LSN and exact frame length.
        const u32 open=r32(cp+96),names=r32(cp+100),dirty_bytes=r32(cp+104);
        if(open>4096-224||names>4096-224-open||dirty_bytes>4096-248||
           (open|names|dirty_bytes)%8||r64(cp+88)||r32(cp+108)||
           end%4096!=136+dirty_bytes)return unsupported;
        const auto ot=tables+48,nt=ot+88+open,dt=final+48;
        const u64 first=cycle+(base+4096+48)/8,second=first+(88+open)/8,third=first+512;
        auto dump=[&](const u8*p,u32 kind,u32 bytes,u64 lsn,u64 prior_lsn){
            return r64(p)==lsn&&r64(p+8)==prior_lsn&&r64(p+16)==prior_lsn&&
                   r64(p+24)==40+bytes&&r32(p+32)==1&&r32(p+36)==r32(op+36)&&!r64(p+40)&&
                   r16(p+48)==kind&&!r16(p+50)&&r16(p+52)==40&&r16(p+54)==bytes&&
                   r16(p+56)==40+bytes&&!r16(p+58)&&r16(p+60)==target&&filled10(p+62,18);
        };
        if(r64(cp+64)!=first||r64(cp+72)!=second||r64(cp+80)!=third||
           r64(tables+8)!=second||!dump(ot,29,open,first,0)||!dump(nt,30,names,second,first)||
           !dump(dt,31,dirty_bytes,third,second)||!filled10(nt+88+names,4096-224-open-names,255))
            return unsupported;
        const auto entries=ot+88,dirty_table=dt+88;
        if(!table10(entries,open,44)||!table10(dirty_table,dirty_bytes,100)||
           r32(dirty_table+4)!=1||target<24||(target-24)%44||target+44u>open)return unsupported;
        const auto mft=entries+target,row=dirty_table+24;
        if(r32(mft)!=UINT32_MAX||r64(mft+8)!=reference(rec(0))||r32(mft+28)!=stream||
           r64(mft+32)||r32(row+4)!=target||r32(row+8)!=4096||r32(row+12)!=8||
           r32(row+16)||r64(row+28)!=start)return unsupported;
        for(u32 i=0;i<names;){
            if(names-i<4)return unsupported;
            auto s=nt+88+i;u32 index=r16(s),length=r16(s+2);
            if(!index){if(!filled10(s,names-i))return unsupported;break;}
            if(index<24||index==target||(index-24)%44||index+44>open||
               r32(entries+index)!=UINT32_MAX||!length||length%2||length+6>names-i||
               r16(s+4+length))return unsupported;
            i+=length+6;
        }
        const u64 vcn=r64(op+72),group=r64(row+20);
        if(vcn%2||group%8||vcn/2>=count||vcn<group||vcn-group>6||
           group+8>attr(rec(0),stream).size()/512)return unsupported;
        for(u32 i=0;i<8;i++){
            u64 pos=0;TRY(physical((group+i)*512,pos));
            if(r64(row+36+8*i)!=pos/512)return corrupt;
            if(group+i>=vcn&&group+i<vcn+2&&r64(op+80+8*(group+i-vcn))!=pos/512)return corrupt;
        }
        const u32 slot=vcn/2;
        if(!user_record(slot)||!active(slot)||r16(rec(slot)+22)!=1||r64(rec(slot)+32))return unsupported;
        auto file10=rec(slot);const auto data=attr(file10,stream);
        if(!data||r16(op+64)>=g.R||data.p!=file10+r16(op+64)||!data.remote()||r16(data.p+12)||
           r64(data.p+16)||attr(file10,0x20))return unsupported;
        const auto redo=op+96,undo=op+120;
        const u64 before=r64(undo+8),after=r64(redo+8);
        if(r64(redo)!=r64(data.p+40)||r64(undo)!=r64(redo)||r64(redo+16)!=data.size()||
           r64(undo+16)!=data.size()||after>data.size()||after<=before)return unsupported;
        const bool applied=r64(file10+8)==start&&data.initial()==after;
        if(!applied&&(data.initial()!=before||r64(file10+8)>=start||appended))return corrupt;
        if(split&&!appended)return corrupt;
        if(readonly(h))return busy;
        auto&plan=log_plan;plan.version10=true;plan.base=base;plan.count=1;plan.next_page=at+4096;
        plan.resume=(applied?1:0)|(appended?2:0)|(split?4:0);
        plan.first=latest==head0?0:4096;
        TRY(plan.images.alloc(h,g.R+4,false));w32(plan.images.p,slot);
        auto image=plan.images.p+4;memcpy(image,file10,g.R);
        w64(image+8,start);w64(image+r16(op+64)+56,after);
        // Append an empty restart record on an unused page. Keep every
        // earlier log record until both restart pages are durable.
        TRY(plan.proof.alloc(h,12288,false));
        auto next=plan.proof.p+8192;const u64 lsn=cycle+(at+4096+48)/8;
        memcpy(next,final,48);w16(next+30,0);w64(next+8,lsn);
        memset(next+48,0,112);memset(next+160,255,4096-160);
        w64(next+48,lsn);w32(next+72,64);w32(next+80,2);w64(next+104,last);protect(next);
        if(appended&&!same(next,saved.p+at+4096,4096))return corrupt;
        for(u32 i=0;i<8192;i+=4096){
            auto p=plan.proof.p+i;memcpy(p,pages+i,4096);auto r=p+48;
            memcpy(r,latest,200);w64(r,lsn);w16(r+10,0);w16(r+12,65535);w16(r+14,0);
            w64(r+40,last);w64(r+48,lsn);
            if(split&&i!=plan.first&&!same(r,other,200))return corrupt;
            protect(p);
            if(split&&i!=plan.first)memcpy(p,saved.p+i,4096);
        }
        log_active=dirty=true;return ok;
    }
    int replay10(u64&number){
        auto&plan=log_plan;const auto log=attr(rec(2),stream);
        Buffer verify10;TRY(verify10.alloc(h,4096,false));
        auto write10=[&](u32 pos,u8*p){
            TRY(transfer(log,pos,p,4096,true));TRY(flush());
            TRY(transfer(log,pos,verify10.p,4096));
            return same(p,verify10.p,4096)?ok:io;
        };
        if(cancelled(h))return busy;
        failed=true;const auto slot=r32(plan.images.p);
        if(!(plan.resume&1))TRY(save(slot,plan.images.p+4));
        TRY(flush());
        TRY(transfer(attr(rec(0),stream),u64(slot)*g.R,verify10.p,g.R));
        TRY(decode_file(verify10.p,g.R,slot));
        if(!same(verify10.p,rec(slot),g.R))return io;
        if(!(plan.resume&2))TRY(write10(plan.next_page,plan.proof.p+8192));
        const u32 newer=plan.first,older=4096-newer;
        if(!(plan.resume&4))TRY(write10(older,plan.proof.p+older));
        TRY(write10(newer,plan.proof.p+newer));
        TRY(checkpoint_log(log));TRY(check());
        number=1;dirty=failed=log_active=false;plan.images.reset();plan.source.reset();
        plan.proof.reset();plan.version10=false;return ok;
    }
