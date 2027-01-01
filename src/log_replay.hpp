    // LFS 1.1 and 2.0 offline recovery after an empty checkpoint. Follow a
    // bounded chain of complete records, including a circular wrap.
    // Check all updates and ownership before issuing any write.
    struct ReplayPlan {
        Buffer source,images,proof,repairs;
        // At most sixteen logical pages can have two matching copies.
        // Store each destination and its protected page as one unit.
        static constexpr u32 stride=4+4096;
        u32 damaged=0;
        const u8*checkpoint()const{
            return damaged&&r32(repairs.p)==base?repairs.p+4:source.p+8192;
        }
        u32 base=0,prefix=0;
        u32 count=0,next_page=0,resume=0;
        u64 first=0;
        bool banked=false,version10=false,activating=false;
        u32 data_start()const{return (banked?34u:4u)*4096;}
        u32 second_tail()const{return (banked?18u:3u)*4096;}
        void make_tail(u8*p,u32 physical)const{
            if(banked)w32(p+60,physical);
            else w64(p+8,physical);
        }
    } log_plan;
    bool log_active=false;
    static void finish_page(u8*p,u64 first,u32 prefix=0){
        // Start the successor with only the verified empty checkpoint.
        // Any records preceding it on the Windows page are retired.
        if(prefix)memmove(p+64,p+64+prefix,264);
        memset(p+328,0,4096-328);
        w64(p+8,first+13);w64(p+32,first+13);w16(p+20,1);w16(p+22,1);w16(p+24,328);
        w64(p+64,first);w64(p+168,first+13);w64(p+224,first);w64(p+320,first);
    }
    static void finish_restart(u8*r,u64 first){
        w64(r,first+13);w16(r+14,2);w32(r+32,112);
        w64(r+64,first);w64(r+72,first+13);
    }
    // Reconstruct an active page only from unique corresponding slots
    // in both LFS 2.0 banks. Preserve both banks for a second comparison
    // before repair. The normal record parser still validates the entire
    // checkpoint, group, split records, transaction chains and final LSN.
    int restore_log_page(Attr log,const u8*raw,u8*decoded,u32 at,u64 start,u64 current){
        auto&plan=log_plan;
        const bool blank=!r32(raw)||r32(raw)==UINT32_MAX;
        if(blank){
            for(u32 j=4;j<4096;j+=4)if(r32(raw+j)!=r32(raw))return corrupt;
        }else if(!same(raw,"RCRD",4)||r16(raw+4)!=40||r16(raw+6)!=9||
                 r64(raw+8)<start||r64(raw+8)>current||r32(raw+60))return corrupt;
        if(plan.damaged>=16)return corrupt;
        if(!plan.proof.p){
            TRY(plan.proof.alloc(h,32*4096,false));
            TRY(transfer(log,8192,plan.proof.p,plan.proof.size));
            TRY(plan.repairs.alloc(h,16*ReplayPlan::stride,false));
        }
        Buffer scratch;TRY(scratch.alloc(h,4096,false));
        u32 slots[2]={0,0};
        for(u32 i=0;i<32;i++){
            if(cancelled(h))return busy;
            const auto stored=plan.proof.p+i*4096;
            if(!same(stored,"RCRD",4)||r64(stored+8)<start||r32(stored+60)!=at)continue;
            if(slots[i/16]||r16(stored+4)!=40||r64(stored+8)>current)return corrupt;
            slots[i/16]=1+i%16;
            auto q=scratch.p;memcpy(q,stored,4096);
            TRY(restore(q,4096,"RCRD"));
            if(i<16)memcpy(decoded,q,4096);
            else if(!slots[0]||!same(decoded,q,40)||!same(decoded+58,q+58,4096-58))return corrupt;
        }
        if(!slots[0]||slots[0]!=slots[1])return corrupt;
        w32(decoded+60,0);
        if(!blank){
            if(!same(raw,decoded,40)||!same(raw+58,decoded+58,6))return corrupt;
            for(u32 j=0;j<8;j++){
                const u32 tail=(j+1)*512-2,start=j?j*512:64;
                if(r16(raw+tail)!=r16(raw+40))continue;
                if(!same(raw+start,decoded+start,tail-start)||
                    r16(raw+42+2*j)!=r16(decoded+tail))return corrupt;
            }
            w16(decoded+40,r16(raw+40));
        }
        auto entry=plan.repairs.p+plan.damaged*ReplayPlan::stride;
        w32(entry,at);memcpy(entry+4,decoded,4096);protect(entry+4);++plan.damaged;
        // Derive the next checkpoint from the exact generation which
        // would be read back on a restart after this individual page.
        memcpy(decoded,entry+4,4096);return restore(decoded,4096,"RCRD");
    }
    // The ordinary stream reader synthesises zeros beyond valid data.
    // It cannot establish that physical storage is safe to expose.
    int valid_interval(Attr a,u64 start,u64 stop,bool clear)const{
        if(start>=stop||stop>a.size()||stop>h.volume_bytes||!a.remote()||
           a.p[9]||r16(a.p+12)||r64(a.p+16))return corrupt;
        Buffer page;TRY(page.alloc(h,65536,clear));
        u64 done=0;
        TRY(a.runs(g.clusters,nt4,[&](u64 vcn,u64 lcn,u64 count,bool hole){
            if(hole||!lcn)return corrupt;
            const u64 base=vcn*g.C,end=min(stop,base+count*g.C);
            for(u64 pos=max(base,start);pos<end;){
                if(cancelled(h))return busy;
                const u32 length=min(page.size,end-pos);
                const u64 physical=lcn*g.C+(pos-base);
                if(clear)TRY(write(physical,page.p,length));
                else{
                    TRY(read(physical,page.p,length));
                    for(u32 j=0;j<length;j++)if(page.p[j])return corrupt;
                }
                done+=length;pos+=length;
            }
            return ok;
        }));
        return done==stop-start?ok:corrupt;
    }
    int prepare_log(Attr log,const u8*restart,bool banked,const u8*staged=nullptr,bool activating=false){
        auto&plan=log_plan;
        plan.banked=banked;plan.activating=activating;
        const auto ring=plan.data_start();
        const u64 current=r64(restart),client=r64(restart+72);
        const u32 shift=r32(restart+16);
        if(shift<3||shift>=64||current<=client||client<13)return unsupported;
        const u64 mask=UINT64_MAX>>shift;
        const u64 off=(client&mask)*8;
        const u32 within=off%4096;
        if(within<168||within>4096-160||(banked&&within!=168)||off<ring||off>=log.size())return unsupported;
        const u32 base=off-within;plan.base=base;
        const u32 prefix=within-168;plan.prefix=prefix;
        // Every physical page after the reserved restart and tail copies
        // begins at offset 64. A wrap advances the sequence field, whose
        // width comes from the two validated restart copies.
        // Size the walk from the validated, page-aligned log. There
        // must be room for a successor checkpoint outside the live run.
        const u32 max_pages=(log.size()-ring)/4096;
        struct Page {u32 physical;u64 first;};
        Buffer positions_buf;TRY(positions_buf.alloc(h,(max_pages+1)*sizeof(Page)));
        auto pages=(Page*)positions_buf.p;
        pages[0]={base,client-13-prefix/8};
        auto advance=[&](Page here,Page&next){
            if(here.physical+4096==log.size()){
                const auto seq=(here.first|mask);
                if(seq==UINT64_MAX)return unsupported;
                next={ring,(seq+1)+((ring+64)/8)};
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
        if((activating||staged)&&(total!=2||final_len!=40))return unsupported;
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
            if(staged&&j==1){
                // No unrecognised newer page may be overwritten.
                if(same(raw,"RCRD",4)){
                    if(r64(raw+8)>=client||r64(raw+32)>=client)return busy;
                }else if(r32(raw)&&r32(raw)!=UINT32_MAX)return unsupported;
                memcpy(raw,staged,4096);
            }
            auto q=p+4096*j;memcpy(q,raw,4096);
            if(restore(q,4096,"RCRD")){
                if(staged||activating||!banked||!same(restart,restart+4096,224))return corrupt;
                TRY(restore_log_page(log,raw,q,pages[j].physical,client-13,current));
            }
            u32 end=r16(q+24),span=r16(q+20),part=r16(q+22);
            if(!positions){group=span;positions=1;}
            if(!group||group!=span||positions!=part||span>total-j+part-1)return corrupt;
            positions=part==span?0:part+1;
            if((banked&&r32(q+60))||r16(q+4)!=40||(r32(q+16)&~3u)||end>4096||end%8||
               r64(q+32)>r64(q+8)||r64(q+8)>current)return corrupt;
            if(r32(q+16)&1){
                if(end<(j?64u:328u+prefix))return corrupt;
            }else if(!j||end>64||r64(q+32))return corrupt;
        }
        if(positions||r64(p+bytes-4096+8)!=current||
           r64(p+bytes-4096+32)!=current)return corrupt;
        if((activating||staged)&&(r64(p+8)!=client||r64(p+32)!=client||
           r16(p+24)!=328+prefix||r16(p+20)!=1||r16(p+4096+20)!=1))return corrupt;
        const auto start=client-13;
        const auto cp=p+prefix;
        if(r64(restart+64)!=start||r64(cp+64)!=start||r32(cp+88)!=56||r32(cp+96)!=1||
           r16(cp+112)||r64(cp+168)!=client||r32(cp+192)!=112||r32(cp+200)!=2||
           r64(cp+216)!=1||r64(cp+224)!=start||r64(cp+320)!=start)return unsupported;
        for(u32 j=232;j<280;j+=8)if(r64(cp+j))return unsupported;
        // An earlier repair may have stopped between durable writes.
        // Derive the exact replacement page and tail copies from the
        // verified source, including both update sequence generations.
        const auto first=pages[total].first;
        if(first>UINT64_MAX-13)return unsupported;
        const bool split_restart=!same(restart,restart+4096,224);
        if(split_restart){
            u8 expected[224];memcpy(expected,restart,224);finish_restart(expected,first);
            if(!same(expected,restart+4096,224))return unsupported;
        }
        Buffer replacement;TRY(replacement.alloc(h,8192,false));
        auto expected=replacement.p,tail_copy=expected+4096;
        memcpy(expected,p,4096);finish_page(expected,first,prefix);protect(expected);
        memcpy(tail_copy,expected,4096);TRY(restore(tail_copy,4096,"RCRD"));
        plan.make_tail(tail_copy,pages[total].physical);protect(tail_copy);
        plan.resume=0;
        // A tail page can be newer than either restart area. Do not
        // replay a stale transaction or overlook a later page write.
        Buffer scan;TRY(scan.alloc(h,4096,false));
        for(u64 i=8192;i<log.size();i+=4096){
            if(cancelled(h))return busy;
            if(i>=ring){
                const u64 distance=i>=base?i-base:log.size()-base+i-ring;
                if(distance<bytes)continue;
            }
            TRY(transfer(log,i,scan.p,4096));auto q=scan.p;
            if(!same(q,"RCRD",4)){
                if(r32(q)&&r32(q)!=UINT32_MAX)return unsupported;
                continue;
            }
            if((staged||activating)&&r64(q+32)>client)return unsupported;
            if(r64(q+32)==first+13){
                const u32 part=i==pages[total].physical?1:i==8192?2:i==plan.second_tail()?4:0;
                if(!part||!same(q,part==1?expected:tail_copy,4096))return corrupt;
                plan.resume|=part;
                continue;
            }
            // Windows can leave a duplicate of the original checkpoint
            // outside the current run. Only accept the exact fixed-up copy.
            if(i>=ring&&r64(q+8)==r64(q+32)&&
               ((r64(q+8)==client&&r16(q+24)==328+prefix)||(r64(q+8)==start&&r16(q+24)==168+prefix))){
                TRY(restore(q,4096,"RCRD"));
                if(!same(q+64,p+64,r16(q+24)-64))return corrupt;
                continue;
            }
            if(r64(q+32)>current||(i>=ring&&r64(q+8)>=start))return unsupported;
            if(banked&&i<ring){
                // In 2.0 the page LSN is retained. Every tail in
                // either bank must be old or match the live history.
                TRY(restore(q,4096,"RCRD"));
                if(r16(q+4)!=40||r64(q+32)>r64(q+8)||r64(q+8)>current||
                   r32(q+60)<ring||r32(q+60)>=log.size()||r32(q+60)%4096)return corrupt;
                if(r64(q+8)>=start&&r64(q+32)<start){
                    // A large record can occupy this entire middle
                    // page without ending here. No completed LSN or
                    // prefix is available to compare. Require the full
                    // decoded continuation, including the group position,
                    // to match its physical primary. Ignore only the USA
                    // and the bank's separate destination address.
                    u32 k=0;while(k<total&&r32(q+60)!=pages[k].physical)++k;
                    if(!k||k+1>=total||r64(q+32)||(r32(q+16)&1))return corrupt;
                    const auto original=p+4096*k;
                    if(!same(q,original,40)||!same(q+58,original+58,2)||
                       !same(q+64,original+64,4096-64))return corrupt;
                    continue;
                }
            }
            // A split frame may start on this page and finish on the
            // next. Its last-start LSN can exceed its last-complete LSN.
            if(r64(q+32)>=start){
                if(i>=ring)return corrupt;
                const auto target=banked?r32(q+60):r64(q+8);
                u32 k=0;while(k<total&&target!=pages[k].physical)++k;
                if(k==total)return corrupt;
                if(!banked)TRY(restore(q,4096,"RCRD"));
                auto original=p+4096*k;const u32 end=r16(q+24);
                if(banked&&r64(q+8)>r64(original+8))return unsupported;
                if(banked&&r64(q+8)!=r64(q+32)){
                    if(!same(q,original,40)||!same(q+58,original+58,2)||
                       !same(q+64,original+64,4096-64))return corrupt;
                }
                if(end<64||end>r16(original+24)||r64(q+32)>r64(original+32)||
                   (r64(q+32)==r64(original+32)&&end!=r16(original+24))||
                   !same(q+64,original+64,end-64))return corrupt;
            }
        }
        if((plan.resume!=0&&plan.resume!=1&&plan.resume!=3&&plan.resume!=7)||
           (split_restart&&plan.resume!=7))return corrupt;
        if(plan.damaged&&plan.resume)return corrupt;
        if(split_restart)plan.resume|=8;
        // Slots are offsets into the native transaction table. A slot
        // can be reused after ForgetTransaction. Keep the old history
        // until all FILE records have been validated.
        struct Transaction {
            u64 previous,undo;
            u32 slot,target;
            bool committed,forgotten;
        };
        struct Update {
            u32 id,kind,offset,within,newlen,oldlen;
            const u8*after,*before;
            u64 lsn;
            Transaction*tx;
            u32 previous,next;
        };
        // Every record has a 48-byte LFS header and at least 40 bytes
        // of NTFS client data. Size the tables from that physical bound.
        const u32 capacity=bytes/88,table_size=capacity*2+1;
        Buffer history,transactions,lookup,last_change;
        TRY(history.alloc(h,capacity*sizeof(Update)));
        TRY(transactions.alloc(h,capacity*sizeof(Transaction)));
        TRY(lookup.alloc(h,table_size*sizeof(u32)));
        TRY(last_change.alloc(h,u64(count)*sizeof(u32)));
        auto buckets=(u32*)lookup.p,last=(u32*)last_change.p;
        u32 touched=0;
        auto changes=(Update*)history.p;
        auto slots=(Transaction*)transactions.p;
        u32 n=0,used_slots=0;bool directory_update=false;
        Buffer stitched,zero;
        u32 page=0,at=328+prefix;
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
            u32 hash=((transaction-24)/40)%table_size;
            while(buckets[hash]&&slots[buckets[hash]-1].slot!=transaction)
                if(++hash==table_size)hash=0;
            Transaction*tx=buckets[hash]?slots+buckets[hash]-1:nullptr;
            if(!tx||tx->forgotten){
                if(used_slots==capacity||r16(op)!=28)return unsupported;
                tx=slots+used_slots++;tx->slot=transaction;buckets[hash]=used_slots;
            }
            if(r64(frame+8)!=tx->previous)return corrupt;
            u32 redo=r16(op+4),newlen=r16(op+6),back=r16(op+8),oldlen=r16(op+10);
            const u32 operation=r16(op);
            if(staged||activating){
                const bool change=operation==5||operation==6||operation==7||operation==11||operation==19;
                if(transaction!=24||(lsn==current?operation!=27:completed==client?operation!=28:!change))
                    return unsupported;
            }
            const bool zr=r16(frame+40)&2,zu=r16(frame+40)&4;
            if(redo%8||back%8||redo>length||back>length||
               (!zr&&newlen&&(redo<40||newlen>length-redo))||(!zu&&oldlen>length-back))return corrupt;
            if(operation==28){
                if(zr||tx->previous||newlen!=40||oldlen||r16(op+2)||r16(op+14)||r64(frame+16))return unsupported;
                auto opened=op+redo;
                if(r32(opened)!=UINT32_MAX||r32(opened+8)!=stream||r64(opened+16)!=reference(rec(0))||
                   r32(opened+12)||r64(opened+32))return unsupported;
                tx->target=r16(op+12);if(tx->target<24||(tx->target-24)%40)return corrupt;
            }else if(operation==5||operation==6||operation==7||operation==11||operation==19){
                if(!tx->target||tx->committed||n>=capacity||r16(op+12)!=tx->target||
                   r16(op+14)!=1||(!newlen&&!oldlen)||newlen>g.R||oldlen>g.R||
                   (!zu&&oldlen&&back<40)||(!zr&&!zu&&oldlen&&newlen&&back<redo+newlen)||
                   r64(frame+16)!=tx->undo||g.R>g.C)return unsupported;
                const bool parent=operation==19;
                if(parent){
                    if(zr||zu||r16(op+2)!=19||newlen!=56||oldlen!=56)return unsupported;
                    directory_update=true;
                }else if(operation==7){
                    if(r16(op+2)!=7)return unsupported;
                }else if(operation==11){
                    if(zr||zu||r16(op+18)||r16(op+2)!=11||newlen!=24||oldlen!=24)return unsupported;
                }else if(zr||zu||r16(op+18)||r16(op+2)!=11-operation||
                         (operation==5?oldlen:newlen))return unsupported;
                const u64 vcn=r64(op+24),within=u64(r16(op+20))*512;
                if(vcn>=g.clusters||within%g.R||within+g.R>g.C)return corrupt;
                const u64 pos=vcn*g.C+within,id=pos/g.R;
                if(id<27||!active(id)||r16(rec(id)+22)!=(parent?3:1))return unsupported;
                if(short_files||mixed_files){
                    // A short header stores USA words at byte 44. The
                    // decoded record number must come from this MFT slot.
                    // Never replay a change that shifts its attributes.
                    if(operation!=7||newlen!=oldlen||r64(rec(id)+32)||listed(id)||
                       r32(rec(id)+44)!=id||r16(rec(id)+4)!=(short_record(id)?42:48))return unsupported;
                }
                const u64 ref=r64(rec(id)+32);
                const u64 base_id=ref?(ref&0xffffffffffffULL):id;
                if(base_id<27||!active(base_id)||!user_record(base_id)||r16(rec(base_id)+22)!=(parent?3:1)||
                   (ref&&(reference(rec(base_id))!=ref||!listed(base_id))))return unsupported;
                u64 lcn=0;TRY(physical(pos,lcn));
                if(lcn/g.C!=r64(op+32))return corrupt;
                auto info=attr(rec(base_id),standard);
                if(!info||info.remote()||info.size()<36||r32(info.value()+32)&0x4400)return unsupported;
                // Earlier size changes can shift the target. Resolve the
                // attribute against the image at this LSN, never by an
                // offset into the current on-disk record.
                if(operation!=7&&(ref||listed(id)||r32(info.value()+32)&0xa00))return unsupported;
                if((zr||zu)&&!zero.p)TRY(zero.alloc(h,g.R));
                // One-based links keep replay linear even when many
                // distinct FILEs have interleaved update histories.
                if(last[id])changes[last[id]-1].next=n+1;
                else ++touched;
                changes[n]={u32(id),operation,r16(op+16),r16(op+18),newlen,oldlen,
                            zr?zero.p:op+redo,zu?zero.p:op+back,lsn,tx,last[id],0};
                last[id]=++n;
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
        if(!n||((staged||activating)&&((n>2&&!directory_update)||used_slots!=1||!slots[0].forgotten)))
            return unsupported;
        if((staged||activating)&&!directory_update)
            for(u32 j=0;j<n;j++)if(changes[j].kind==11)return unsupported;
        // A logged metadata or EOF change is a closed, single-transaction set.
        // All link names and index offsets must be proven from the live
        // MFT. A basic-information change and a size change have
        // different allowed spans. Require a single complete family.
        // No directory address or namespace bytes are supplied by redo.
        if(directory_update){
            if(used_slots!=1||!slots[0].forgotten||!slots[0].committed||tracking||
               journal_slot||short_files||mixed_files||n<3||n>20)return unsupported;
            const auto&write=changes[0];const u32 id=write.id;
            auto r=rec(id);auto data=attr(r,stream),si=attr(r,standard);
            if(!data||r16(data.p+12)||listed(id)||r64(r+32)||
               !si||si.remote()||si.size()<36)return unsupported;
            const bool basic=write.offset==u32(si.p-r);
            u64 length=0,allocation=0;
            u32 delta=0;
            if(basic){
                if(write.kind!=7||write.within!=r16(si.p+20)||write.newlen!=36||write.oldlen!=36)
                    return unsupported;
                const auto flags=r32(write.before+32);
                delta=flags^r32(write.after+32);
                if((flags&0x4e00u)||(delta&~0x3127u)||
                   ((flags&1)&&(delta!=1||!same(write.before,write.after,32))))return unsupported;
            }else if(write.offset!=u32(data.p-r)||(r32(si.value()+32)&0xa01))return unsupported;
            else if(data.remote()){
                if(write.kind!=11||data.p[9]||r64(data.p+16))return unsupported;
                const auto before=write.before,after=write.after;
                length=r64(after+16);allocation=r64(data.p+40);
                if(!allocation||allocation!=r64(before)||allocation!=r64(after)||
                   length>allocation||r64(before+8)>r64(before+16)||r64(before+16)>allocation)
                    return corrupt;
                if(length==r64(before+16)){
                    if(r64(after+8)<=r64(before+8)||r64(after+8)>length)return corrupt;
                    // Only the writer's private proposal may precede the
                    // durable zero pass. Every cold replay checks it again.
                    if(!staged)TRY(valid_interval(data,r64(before+8),r64(after+8),false));
                }else if(r64(after+8)!=min(length,r64(before+8)))return corrupt;
            }else{
                if(write.kind!=7||write.within<r16(data.p+20)||write.newlen==write.oldlen)
                    return unsupported;
                length=write.within-r16(data.p+20)+write.newlen;
                if(length>g.R)return corrupt;
                allocation=align(length,8);
            }
            u32 step=1;const u8*times=nullptr;
            if(!basic&&changes[step].id==id&&changes[step].offset==u32(si.p-r)){
                const auto&edit=changes[step++];
                if(edit.kind!=7||edit.within!=u32(r16(si.p+20))+8||
                   edit.newlen!=16||edit.oldlen!=16)return corrupt;
                times=edit.after;
            }
            u32 links=0;
            TRY(visit(r,g.R,[&](Attr fn){
                if(fn.type()!=filename)return ok;
                u32 parent;Attr root{};const u8*entry=nullptr;
                TRY(log_name_index(id,fn,parent,root,entry));
                auto require=[&](u32 kind,u32 slot,Attr a,u32 within){
                    if(step>=n)return corrupt;
                    const auto&edit=changes[step++];
                    if(edit.kind!=kind||edit.id!=slot||edit.offset!=u32(a.p-rec(slot))||
                       edit.within!=within||edit.newlen!=56||edit.oldlen!=56)return corrupt;
                    const auto old=edit.before,after=edit.after;
                    if(basic){
                        if(!same(after,write.after,32)||!same(after+32,old+32,16)||
                           r32(after+48)!=((r32(old+48)&~delta)|(r32(write.after+32)&delta))||
                           !same(after+52,old+52,4))return corrupt;
                        return ok;
                    }
                    if(!same(after,old,8)||!same(after+24,old+24,8)||!same(after+48,old+48,8)||
                       !same(after+8,times?times:old+8,16)||r64(after+32)!=allocation||
                       r64(after+40)!=length)return corrupt;
                    return ok;
                };
                TRY(require(7,id,fn,r16(fn.p+20)+8));
                TRY(require(19,parent,root,entry-root.p));
                ++links;return ok;
            }));
            if(!links||links!=r16(r+18)||step!=n)return corrupt;
        }
        for(u32 j=0;j<used_slots;j++)if(!slots[j].undo)return unsupported;
        TRY(plan.images.alloc(h,u64(touched)*(g.R+4)));plan.count=0;
        // Each operation is reversible on a scratch FILE image. Check
        // the full input span before changing lengths or moving a tail.
        auto apply=[&](u8*r,const Update&op,bool forward)->int{
            const u32 from=forward?op.oldlen:op.newlen,to=forward?op.newlen:op.oldlen;
            const u8*before=forward?op.before:op.after,*after=forward?op.after:op.before;
            const u32 off=op.offset,used=r32(r+24);
            Attr a{};
            u32 end=r16(r+20);
            TRY(visit(r,g.R,[&](Attr item){
                if(u32(item.p-r)==off)a=item;
                end=(item.p-r)+r32(item.p+4);
                return ok;
            }));
            if(op.kind==19){
                if(!directory_update||!a||a.type()!=rootkey||a.remote()||
                   op.within+80>r32(a.p+4)||!same(a.p+op.within+24,before,56))return corrupt;
                memcpy(a.p+op.within+24,after,56);return ok;
            }
            if(op.kind==11){
                // LOG_NEW_ATTRIBUTE_SIZES orders the fields as allocation,
                // valid data, EOF. The nonresident header stores EOF first.
                // Do not expose previously uninitialised disk contents.
                if(!a||!a.remote()||a.type()!=stream||r16(a.p+12)||r64(a.p+16)||
                   r64(op.after)!=r64(op.before)||
                   (r64(op.after+8)>r64(op.before+8)&&(!directory_update||&op!=changes)))return unsupported;
                const u64 allocation=r64(a.p+40);
                if(allocation!=r64(before)||allocation%g.C||allocation/g.C!=r64(a.p+24)+1||
                   r64(before+8)!=a.initial()||r64(before+16)!=a.size()||a.size()>allocation||
                   r64(after+8)>r64(after+16)||r64(after+16)>allocation)return corrupt;
                TRY(a.runs(g.clusters,nt4,[](u64,u64,u64,bool hole){return hole?corrupt:ok;}));
                w64(a.p+48,r64(after+16));w64(a.p+56,r64(after+8));
                return ok;
            }
            if(op.kind!=7){
                // CreateAttribute/DeleteAttribute for an unindexed,
                // resident named DATA stream in one base FILE. No
                // allocation, list entries or hard links may change.
                const auto raw=from?before:after;
                const u32 bytes=from?from:to;
                if(bytes<32||bytes%8||(!a&&off!=end)||r32(raw)!=stream||
                   r32(raw+4)!=bytes||raw[8]||!raw[9]||r16(raw+10)!=24||
                   r16(raw+12)||r16(raw+22)||r16(raw+14)==65535)return unsupported;
                const u32 value=r16(raw+20);
                if(value!=align(24+raw[9]*2,8)||value>bytes||
                   r32(raw+16)>bytes-value||align(value+r32(raw+16),8)!=bytes)return corrupt;
                char name[768];TRY(decode(raw+24,raw[9],name,sizeof name));
                StreamKey key;TRY(stream_key(name,key));
                if(key.units!=raw[9]||!same(raw+24,key.name,key.units*2))return corrupt;
                if(from){
                    if(!a||r32(a.p+4)!=bytes||!same(a.p,raw,bytes))return corrupt;
                    memmove(r+off,r+off+bytes,used-off-bytes);
                    memset(r+used-bytes,0,bytes);
                }else{
                    if(bytes>g.R-used)return corrupt;
                    TRY(visit(r,g.R,[&](Attr other){
                        if(r16(other.p+14)==r16(raw+14))return corrupt;
                        const int order=other.type()==stream?compare_stream(other,key):
                                        other.type()<stream?-1:1;
                        if(!order||(other.p<r+off)!=(order<0))return corrupt;
                        return ok;
                    }));
                    memmove(r+off+bytes,r+off,used-off);
                    memcpy(r+off,raw,bytes);
                    // Attribute instance numbers are monotonic on undo.
                    if(r16(r+40)<=r16(raw+14))w16(r+40,r16(raw+14)+1);
                }
                w32(r+24,used-from+to);
                return visit(r,g.R,[](Attr){return ok;});
            }
            if(!a||a.remote()||r16(a.p+12))return unsupported;
            const u32 begin=op.within,value=r16(a.p+20);
            if(a.type()!=stream&&!(directory_update&&a.type()==filename)){
                const bool basic=directory_update && (&op==changes) && begin==value && to==36;
                if(a.type()!=standard||r64(r+32)||from!=to||begin+to>value+(basic?36u:32u))return unsupported;
            }
            if(begin<value||begin+from>value+a.size()||
               !same(a.p+begin,before,from))return corrupt;
            if(from!=to){
                // Unequal lengths describe the complete suffix, including
                // append and truncate. Preserve subsequent attributes,
                // their instance IDs and the FILE end marker.
                const u32 was=r32(a.p+4),now=align(begin+to,8);
                if(begin+from!=value+a.size()||was!=align(begin+from,8)||
                   now>g.R-used+was)return corrupt;
                memmove(a.p+now,a.p+was,used-off-was);
                if(now<was)memset(r+used-(was-now),0,was-now);
                memset(a.p+begin+to,0,now-begin-to);
                w32(r+24,used-was+now);w32(a.p+4,now);w32(a.p+16,begin+to-value);
            }
            if(to)memcpy(a.p+begin,after,to);
            return ok;
        };
        // Anchor each FILE at its own on-disk LSN. Walk the applied
        // prefix backwards, checking each after-image, to reconstruct
        // the original. Then verify every before-image in time order.
        // This allows overlapping writes and partially persisted files.
        Buffer spans;
        for(u32 j=0;j<n;j++){
            if(changes[j].previous)continue;
            if(cancelled(h))return busy;
            const auto id=changes[j].id;
            auto dst=plan.images.p+u64(plan.count++)*(g.R+4);
            w32(dst,id);dst+=4;
            const u64 seen=r64(rec(id)+8);
            if(seen>current)return unsupported;
            u64 final_lsn=min(seen,start);
            bool pending=false,mixed=false;
            for(u32 k=j+1;k;k=changes[k-1].next){
                const auto&op=changes[k-1];
                if(!op.tx->committed)pending=true;
                else {mixed|=pending;final_lsn=op.lsn;}
            }
            // Interleaved winners and losers on one FILE can be replayed
            // independently only when every update is fixed-width and
            // their byte ranges are disjoint. An attribute shift or
            // overlap would require native compensation records.
            if(mixed){
                TRY(spans.alloc(h,g.R));
                for(u32 k=j+1;k;k=changes[k-1].next){
                    const auto&op=changes[k-1];const u32 off=op.offset+op.within;
                    if(op.kind!=7||op.oldlen!=op.newlen||off+op.newlen>g.R)return unsupported;
                    const u8 owner=op.tx->committed?1:2;
                    for(u32 i=off;i<off+op.newlen;i++){
                        if(spans.p[i]&&spans.p[i]!=owner)return unsupported;
                        spans.p[i]=owner;
                    }
                }
            }
            auto rewind=[&](bool winners_only){
                memcpy(dst,rec(id),g.R);
                bool anchored=seen<=start;
                for(u32 k=last[id];k;k=changes[k-1].previous){
                    const auto&op=changes[k-1];
                    if(op.lsn>seen||(winners_only&&!op.tx->committed))continue;
                    if(op.lsn==seen)anchored=true;
                    TRY(apply(dst,op,false));
                }
                return anchored?ok:unsupported;
            };
            // A previous repair may have written the final FILE but
            // stopped before checkpointing. Accept this alternative
            // only at the winner's LSN and only on exact reproduction.
            int rc=rewind(false);
            const bool already=mixed&&seen==final_lsn&&rc==corrupt;
            if(already)TRY(rewind(true));
            else if(rc)return rc;
            for(u32 k=j+1;k;k=changes[k-1].next)TRY(apply(dst,changes[k-1],true));
            for(u32 k=last[id];k;k=changes[k-1].previous){
                const auto&op=changes[k-1];
                if(!op.tx->committed)TRY(apply(dst,op,false));
            }
            TRY(visit(dst,g.R,[](Attr){return ok;}));
            w64(dst+8,final_lsn);
            if((already||plan.resume)&&!same(dst,rec(id),g.R))return corrupt;
        }
        if(plan.count!=touched)return corrupt;
        plan.next_page=pages[total].physical;plan.first=pages[total].first;
        if((plan.first&mask)*8!=plan.next_page+64u)return corrupt;
        return ok;
    }
#include "log_v10.hpp"
    int replay_log(u64&number){
        if(log_plan.version10)return replay10(number);
        auto&plan=log_plan;
        if(!plan.count||!plan.source.p)return corrupt;
        auto log=attr(rec(2),stream);
        Buffer next,heads;TRY(next.alloc(h,4096));TRY(heads.alloc(h,8192,false));
        memcpy(heads.p,plan.source.p,8192);
        auto p=next.p;memcpy(p,plan.checkpoint(),4096);TRY(restore(p,4096,"RCRD"));
        // Reuse the OS's empty checkpoint template, with a fresh LSN,
        // after the transaction. Preserve the previous page until durable.
        finish_page(p,plan.first,plan.prefix);
        for(u32 j=0;j<2;j++){
            auto head=heads.p+4096*j;TRY(restore(head,4096,"RSTR"));
            finish_restart(head+48,plan.first);protect(head);
        }
        if(cancelled(h))return busy;
        auto write_page=[&](u32 at,u8*page){
            Buffer verify;TRY(verify.alloc(h,4096,false));
            TRY(transfer(log,at,page,4096,true));TRY(flush());
            TRY(transfer(log,at,verify.p,4096));
            return same(verify.p,page,4096)?ok:io;
        };
        failed=true;
        // If the second restart was made durable first, complete the
        // activation before touching a FILE or publishing a checkpoint.
        if(plan.activating){
            Buffer active;TRY(active.alloc(h,8192,false));
            memcpy(active.p,plan.source.p,8192);
            TRY(restore(active.p,4096,"RSTR"));TRY(restore(active.p+4096,4096,"RSTR"));
            memcpy(active.p+48,active.p+4096+48,224);protect(active.p);
            TRY(write_page(0,active.p));
            // Derive the final primary from this new USA generation.
            memcpy(heads.p,active.p,4096);TRY(restore(heads.p,4096,"RSTR"));
            finish_restart(heads.p+48,plan.first);protect(heads.p);
        }
        // Each primary must be durable and re-read before touching any
        // FILE or overwriting either bank with the new checkpoint.
        for(u32 j=0;j<plan.damaged;j++){
            auto entry=plan.repairs.p+j*ReplayPlan::stride;
            TRY(write_page(r32(entry),entry+4));
        }
        if(!plan.resume){
            for(u32 j=0;j<plan.count;j++){
                auto item=plan.images.p+u64(g.R+4)*j;TRY(save(r32(item),item+4));
            }
        }
        TRY(flush());
        protect(p);
        if(!(plan.resume&1))TRY(write_page(plan.next_page,p));
        TRY(restore(p,4096,"RCRD"));plan.make_tail(p,plan.next_page);protect(p);
        if(!(plan.resume&2))TRY(write_page(8192,p));
        if(!(plan.resume&4))TRY(write_page(plan.second_tail(),p));
        if(!(plan.resume&8))TRY(write_page(4096,heads.p+4096));
        TRY(write_page(0,heads.p));
        TRY(checkpoint_log(log));TRY(check());
        number=plan.count;dirty=failed=log_active=false;plan.images.reset();plan.source.reset();
        plan.proof.reset();plan.repairs.reset();plan.damaged=0;plan.activating=false;
        return ok;
    }
