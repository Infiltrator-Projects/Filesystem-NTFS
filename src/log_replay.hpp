    // LFS 1.1 offline recovery after an empty checkpoint. Follow a
    // bounded chain of complete records, including a circular wrap.
    // Check all updates and ownership before issuing any write.
    struct ReplayPlan {
        Buffer source,images;
        u32 count=0,next_page=0;
        u64 first=0;
    } log_plan;
    bool log_active=false;
    int prepare_log(Attr log,const u8*restart){
        auto&plan=log_plan;
        const u64 current=r64(restart),client=r64(restart+72);
        const u32 shift=r32(restart+16);
        if(shift<3||shift>=64||!power(log.size())||current<=client||client<13)return unsupported;
        const u64 mask=UINT64_MAX>>shift;
        const u64 off=(client&mask)*8;
        if(off%4096!=168||off<4*4096||off>=log.size())return unsupported;
        const u32 base=off-168;
        // Every physical page after the reserved restart and tail copies
        // begins at offset 64. A wrap advances the sequence field, whose
        // width comes from the two validated restart copies.
        constexpr u32 max_pages=64;
        struct Page {u32 physical;u64 first;};
        Page pages[max_pages+1]{};
        pages[0]={base,client-13};
        auto advance=[&](Page here,Page&next){
            if(here.physical+4096==log.size()){
                const auto seq=(here.first|mask);
                if(seq==UINT64_MAX)return unsupported;
                next={16384,(seq+1)+((16384+64)/8)};
            }else next={here.physical+4096,here.first+512};
            if(next.first<=here.first||((next.first&mask)*8)!=next.physical+64u||
               next.physical==base)return unsupported;
            return ok;
        };
        u32 total=0;
        for(;;){
            if(total==max_pages)return unsupported;
            TRY(advance(pages[total],pages[total+1]));
            ++total;
            if(current<pages[total].first)break;
        }
        const u64 tail_units=current-pages[total-1].first;
        const u32 final_len=r32(restart+32);
        if(tail_units>=504||final_len<40||final_len>2*g.R+128)return corrupt;
        // The restart LSN points to the beginning of the final record.
        // Its payload may continue across the end of the circular log.
        u64 tail=tail_units*8+48+align(final_len,8);
        while(tail>4032){
            if(total==max_pages)return unsupported;
            TRY(advance(pages[total],pages[total+1]));
            ++total;tail-=4032;
        }
        const u32 bytes=4096*total;
        TRY(plan.source.alloc(h,8192+bytes,false));
        TRY(transfer(log,0,plan.source.p,8192));
        Buffer decoded;TRY(decoded.alloc(h,bytes,false));
        auto p=decoded.p;
        u32 positions=0,group=0;
        for(u32 j=0;j<total;j++){
            if(cancelled(h))return busy;
            auto raw=plan.source.p+8192+j*4096;
            TRY(transfer(log,pages[j].physical,raw,4096));
            auto q=p+4096*j;memcpy(q,raw,4096);
            TRY(restore(q,4096,"RCRD"));
            u32 end=r16(q+24),span=r16(q+20),part=r16(q+22);
            if(!positions){group=span;positions=1;}
            if(!group||group!=span||positions!=part||span>total-j+part-1)return corrupt;
            positions=part==span?0:part+1;
            if(r16(q+4)!=40||(r32(q+16)&~3u)||end>4096||end%8||
               r64(q+32)>r64(q+8)||r64(q+8)>current)return corrupt;
            if(r32(q+16)&1){
                if(end<(j?64u:328u))return corrupt;
            }else if(!j||end>64||r64(q+32))return corrupt;
        }
        if(positions||r64(p+bytes-4096+8)!=current||
           r64(p+bytes-4096+32)!=current)return corrupt;
        const auto start=client-13;
        if(r64(restart+64)!=start||r64(p+64)!=start||r32(p+88)!=56||r32(p+96)!=1||
           r16(p+112)||r64(p+168)!=client||r32(p+192)!=112||r32(p+200)!=2||
           r64(p+216)!=1||r64(p+224)!=start||r64(p+320)!=start)return unsupported;
        for(u32 j=232;j<280;j+=8)if(r64(p+j))return unsupported;
        // A tail page can be newer than either restart area. Do not
        // replay a stale transaction or overlook a later page write.
        Buffer scan;TRY(scan.alloc(h,4096,false));
        for(u64 i=8192;i<log.size();i+=4096){
            if(cancelled(h))return busy;
            bool active_page=false;
            for(u32 j=0;j<total;j++)if(i==pages[j].physical){active_page=true;break;}
            if(active_page)continue;
            TRY(transfer(log,i,scan.p,4096));auto q=scan.p;
            if(!same(q,"RCRD",4)){
                if(r32(q)&&r32(q)!=UINT32_MAX)return unsupported;
                continue;
            }
            // Windows can leave a duplicate of the original checkpoint
            // outside the current run. Only accept the exact fixed-up copy.
            if(i>=16384&&r64(q+8)==r64(q+32)&&
               ((r64(q+8)==client&&r16(q+24)==328)||(r64(q+8)==start&&r16(q+24)==168))){
                TRY(restore(q,4096,"RCRD"));
                if(!same(q+64,p+64,r16(q+24)-64))return corrupt;
                continue;
            }
            if(r64(q+32)>current||(i>=16384&&r64(q+8)>=start))return unsupported;
            if(r64(q+32)>=start){
                if(i>=16384)return corrupt;
                u32 k=0;while(k<total&&r64(q+8)!=pages[k].physical)++k;
                if(k==total)return corrupt;
                TRY(restore(q,4096,"RCRD"));
                auto original=p+4096*k;const u32 end=r16(q+24);
                if(end<64||end>r16(original+24)||r64(q+32)>r64(original+32)||
                   (r64(q+32)==r64(original+32)&&end!=r16(original+24))||
                   !same(q+64,original+64,end-64))return corrupt;
            }
        }
        // Slots are offsets into the native transaction table. A slot
        // can be reused after ForgetTransaction. Keep the old history
        // until all FILE records have been validated.
        struct Transaction {
            u64 previous,undo;
            u32 slot,target;
            bool committed,forgotten;
        };
        struct Update {u32 id,offset,n;const u8*after,*before;u64 lsn;Transaction*tx;};
        constexpr u32 capacity=512;
        Buffer history,transactions;
        TRY(history.alloc(h,capacity*sizeof(Update)));
        TRY(transactions.alloc(h,capacity*sizeof(Transaction)));
        auto changes=(Update*)history.p;
        auto slots=(Transaction*)transactions.p;
        u32 n=0,used_slots=0;
        Buffer stitched,zero;
        u32 page=0,at=328;
        u64 completed=client;
        while(page<total){
            p=decoded.p+page*4096;
            const u32 end=r16(p+24);
            if(!(r32(p+16)&1)||at>end)return corrupt;
            if(at==end){
                if(r64(p+32)!=completed)return corrupt;
                if(r64(p+8)==completed){++page;at=64;continue;}
            }
            if(at>4096-48)return corrupt;
            auto frame=p+at;const u64 lsn=r64(frame);const u32 length=r32(frame+24);
            if(lsn!=pages[page].first+(at-64)/8||length<40||length>2*g.R+128||
               r32(frame+32)!=1||r16(frame+28)!=r16(restart+84)||r16(frame+30)||
               (r16(frame+40)&~7u)||lsn>current||lsn<=completed)return corrupt;
            const u32 amount=48+align(length,8);
            const bool split=amount>4096-at;
            if(split!=bool(r16(frame+40)&1))return corrupt;
            if(split){
                // Skip the header and update sequence array of each
                // continuation page. The last complete record on the
                // first page must end at the start of this one.
                if(at!=end||r64(p+8)!=lsn||r64(p+32)!=completed)return corrupt;
                if(!stitched.p)TRY(stitched.alloc(h,bytes,false));
                auto joined=stitched.p+page*4096+at;
                u32 copied=4096-at;memcpy(joined,frame,copied);
                while(copied<amount){
                    if(++page>=total)return corrupt;
                    p=decoded.p+page*4096;
                    if(r16(p+22)<=1||r64(p+8)<lsn)return corrupt;
                    const u32 take=min(amount-copied,4032);
                    memcpy(joined+copied,p+64,take);
                    copied+=take;at=64+take;
                    if(copied<amount&&((r32(p+16)&1)||r64(p+8)!=lsn))return corrupt;
                }
                frame=joined;
            }else at+=amount;
            if(!(r32(p+16)&1)||at>r16(p+24)||r64(p+32)<lsn||
               (at==r16(p+24)&&r64(p+32)!=lsn)||(lsn==current&&length!=final_len))return corrupt;
            auto op=frame+48;
            const u32 transaction=r32(frame+36);
            if(transaction<24||(transaction-24)%40)return corrupt;
            Transaction*tx=nullptr;
            for(u32 i=used_slots;i-->0;){
                if(slots[i].slot==transaction&&!slots[i].forgotten){tx=slots+i;break;}
            }
            if(!tx){
                if(used_slots==capacity||r16(op)!=28)return unsupported;
                tx=slots+used_slots++;tx->slot=transaction;
            }
            if(r64(frame+8)!=tx->previous)return corrupt;
            u32 redo=r16(op+4),newlen=r16(op+6),back=r16(op+8),oldlen=r16(op+10);
            const u32 operation=r16(op);
            const bool zr=r16(frame+40)&2,zu=r16(frame+40)&4;
            if(redo%8||back%8||redo>length||back>length||
               (!zr&&(redo<40||newlen>length-redo))||(!zu&&oldlen>length-back))return corrupt;
            if(operation==28){
                if(zr||tx->previous||newlen!=40||oldlen||r16(op+2)||r16(op+14)||r64(frame+16))return unsupported;
                auto opened=op+redo;
                if(r32(opened)!=UINT32_MAX||r32(opened+8)!=stream||r64(opened+16)!=reference(rec(0))||
                   r32(opened+12)||r64(opened+32))return unsupported;
                tx->target=r16(op+12);if(tx->target<24||(tx->target-24)%40)return corrupt;
            }else if(operation==7){
                if(!tx->target||tx->committed||n>=capacity||r16(op+2)!=7||r16(op+12)!=tx->target||
                   r16(op+14)!=1||!newlen||oldlen!=newlen||(!zu&&back<40)||
                   (!zr&&!zu&&back<redo+newlen)||
                   r64(frame+16)!=tx->undo||g.R>g.C)return unsupported;
                const u64 vcn=r64(op+24),within=u64(r16(op+20))*512;
                if(vcn>=g.clusters||within%g.R||within+g.R>g.C)return corrupt;
                const u64 pos=vcn*g.C+within,id=pos/g.R;
                if(id<27||!active(id)||r16(rec(id)+22)!=1)return unsupported;
                const u64 ref=r64(rec(id)+32);
                const u64 base_id=ref?(ref&0xffffffffffffULL):id;
                if(base_id<27||!active(base_id)||r16(rec(base_id)+22)!=1||
                   (ref&&(reference(rec(base_id))!=ref||!listed(base_id))))return unsupported;
                u64 lcn=0;TRY(physical(pos,lcn));
                if(lcn/g.C!=r64(op+32))return corrupt;
                auto info=attr(rec(base_id),standard);
                if(!info||info.remote()||info.size()<36||r32(info.value()+32)&0x4400)return unsupported;
                Attr a{};TRY(visit(rec(id),g.R,[&](Attr x){
                    if(u32(x.p-rec(id))==r16(op+16))a=x;
                    return ok;
                }));
                if(!a||a.remote()||r16(a.p+12))return unsupported;
                const u32 begin=r16(op+18),value=r16(a.p+20);
                // STANDARD_INFORMATION contains four FILETIMEs before
                // the file attributes. Never treat user flags or ACL
                // references as timestamp data.
                if(a.type()!=stream&&(a.type()!=standard||a.p!=info.p||
                   begin+newlen>value+32))return unsupported;
                if(begin<value||begin+newlen>value+a.size())return corrupt;
                const u32 offset=r16(op+16)+begin;
                // LFS may omit a zero-valued buffer while retaining its
                // length. Its contents still participate in history checks.
                if((zr||zu)&&!zero.p)TRY(zero.alloc(h,g.R));
                changes[n++]={u32(id),offset,newlen,zr?zero.p:op+redo,zu?zero.p:op+back,lsn,tx};
                tx->undo=lsn;
            }else if(operation==26||operation==27){
                if(!tx->undo||newlen||oldlen||r16(op+14)||r64(frame+16)||
                   (operation==26&&tx->committed))return unsupported;
                tx->committed=true;
                tx->forgotten=operation==27;
            }else return unsupported;
            completed=tx->previous=lsn;
        }
        if(completed!=current)return corrupt;
        if(!n)return unsupported;
        for(u32 j=0;j<used_slots;j++)if(!slots[j].undo)return unsupported;
        TRY(plan.images.alloc(h,u64(n)*(g.R+4)));plan.count=0;
        // Anchor each FILE at its own on-disk LSN. Walk the applied
        // prefix backwards, checking each after-image, to reconstruct
        // the original. Then verify every before-image in time order.
        // This allows overlapping writes and partially persisted files.
        for(u32 j=0;j<n;j++){
            const auto id=changes[j].id;
            u32 slot=0;
            while(slot<plan.count&&r32(plan.images.p+slot*(g.R+4))!=id)++slot;
            if(slot<plan.count)continue;
            auto dst=plan.images.p+slot*(g.R+4);
            ++plan.count;w32(dst,id);dst+=4;memcpy(dst,rec(id),g.R);
            const u64 seen=r64(dst+8);
            if(seen>current)return unsupported;
            bool anchored=seen<=start;
            for(u32 k=n;k-->j;){
                const auto&op=changes[k];
                if(op.id!=id||op.lsn>seen)continue;
                if(op.lsn==seen)anchored=true;
                if(!same(dst+op.offset,op.after,op.n))return corrupt;
                memcpy(dst+op.offset,op.before,op.n);
            }
            if(!anchored)return unsupported;
            // A committed update after an outstanding one on the same
            // FILE would require compensation records to make a second
            // interrupted replay unambiguous. Do not guess at its LSN.
            u64 final_lsn=min(seen,start);
            bool pending=false;
            for(u32 k=j;k<n;k++){
                const auto&op=changes[k];
                if(op.id!=id)continue;
                if(!same(dst+op.offset,op.before,op.n))return corrupt;
                memcpy(dst+op.offset,op.after,op.n);
                if(!op.tx->committed)pending=true;
                else if(pending)return unsupported;
                else final_lsn=op.lsn;
            }
            for(u32 k=n;k-->j;){
                const auto&op=changes[k];
                if(op.id==id&&!op.tx->committed)memcpy(dst+op.offset,op.before,op.n);
            }
            w64(dst+8,final_lsn);
        }
        plan.next_page=pages[total].physical;plan.first=pages[total].first;
        if((plan.first&mask)*8!=plan.next_page+64u)return corrupt;
        return ok;
    }
    int replay_log(u64&number){
        auto&plan=log_plan;
        if(!plan.count||!plan.source.p)return corrupt;
        auto log=attr(rec(2),stream);
        Buffer next,heads;TRY(next.alloc(h,4096));TRY(heads.alloc(h,8192,false));
        memcpy(heads.p,plan.source.p,8192);
        auto p=next.p;memcpy(p,plan.source.p+8192,4096);TRY(restore(p,4096,"RCRD"));
        // Reuse the OS's empty checkpoint template, with a fresh LSN,
        // after the transaction. Preserve the previous page until durable.
        memset(p+328,0,4096-328);
        const u64 checkpoint=plan.first+13;
        w64(p+8,checkpoint);w64(p+32,checkpoint);w16(p+20,1);w16(p+22,1);w16(p+24,328);
        w64(p+64,plan.first);w64(p+168,checkpoint);w64(p+224,plan.first);w64(p+320,plan.first);
        for(u32 j=0;j<2;j++){
            auto head=heads.p+4096*j;TRY(restore(head,4096,"RSTR"));
            auto r=head+48;
            w64(r,checkpoint);w16(r+14,2);w32(r+32,112);
            w64(r+64,plan.first);w64(r+72,checkpoint);protect(head);
        }
        if(cancelled(h))return busy;
        failed=true;
        for(u32 j=0;j<plan.count;j++){
            auto item=plan.images.p+(g.R+4)*j;TRY(save(r32(item),item+4));
        }
        TRY(flush());
        auto write_page=[&](u32 at,u8*page){
            Buffer verify;TRY(verify.alloc(h,4096,false));
            TRY(transfer(log,at,page,4096,true));TRY(flush());
            TRY(transfer(log,at,verify.p,4096));
            return same(verify.p,page,4096)?ok:io;
        };
        protect(p);TRY(write_page(plan.next_page,p));
        TRY(restore(p,4096,"RCRD"));w64(p+8,plan.next_page);protect(p);
        TRY(write_page(8192,p));TRY(write_page(12288,p));
        TRY(write_page(4096,heads.p+4096));TRY(write_page(0,heads.p));
        TRY(checkpoint_log(log));TRY(check());
        number=plan.count;dirty=failed=log_active=false;plan.images.reset();plan.source.reset();
        return ok;
    }
