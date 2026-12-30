    // LFS 1.1 offline recovery for a packed transaction after an empty
    // checkpoint. Reject an incomplete history, outstanding restart tables,
    // circular wrap or any operation outside the validated record subset.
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
        if(off%4096!=168||off<4*4096||off+8192>log.size()||current-client>490)return unsupported;
        const u32 base=off-168;
        TRY(plan.source.alloc(h,3*4096,false));
        TRY(transfer(log,0,plan.source.p,8192));
        TRY(transfer(log,base,plan.source.p+8192,4096));
        Buffer decoded;TRY(decoded.alloc(h,4096,false));
        auto p=decoded.p;memcpy(p,plan.source.p+8192,4096);
        TRY(restore(p,4096,"RCRD"));
        const u32 end=r16(p+24);
        if(r16(p+4)!=40||r64(p+8)!=current||!(r32(p+16)&1)||r16(p+20)!=1||
           r16(p+22)!=1||end>4096||end<=328||r64(p+32)!=current)return corrupt;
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
            if(i==base)continue;
            TRY(transfer(log,i,scan.p,4096));auto q=scan.p;
            if(!same(q,"RCRD",4)){
                if(r32(q)&&r32(q)!=UINT32_MAX)return unsupported;
                continue;
            }
            if(r64(q+32)>current||(i>=16384&&r64(q+8)>current))return unsupported;
            if(r64(q+32)==current){
                if(i>=16384||r64(q+8)!=base)return corrupt;
                TRY(restore(q,4096,"RCRD"));
                if(!same(q+64,p+64,end-64))return corrupt;
            }
        }
        struct Update {u32 id,offset,n;const u8*after,*before;u64 lsn;};
        Update changes[48]{};u32 n=0,transaction=0,target=0;
        bool committed=false,finished=false;
        u64 previous=0,undo=0;
        for(u32 at=328;at<end;){
            if(end-at<88||finished)return corrupt;
            auto frame=p+at;auto op=frame+48;
            u64 lsn=r64(frame);u32 length=r32(frame+24);
            if(lsn!=start+(at-64)/8||length<40||length>end-at-48||r32(frame+32)!=1||
               r16(frame+28)!=r16(restart+84)||r16(frame+30)||(r16(frame+40)&~6u))return corrupt;
            if(!transaction)transaction=r32(frame+36);
            if(transaction<24||transaction%8||r32(frame+36)!=transaction||
               r64(frame+8)!=previous)return unsupported;
            u32 redo=r16(op+4),newlen=r16(op+6),back=r16(op+8),oldlen=r16(op+10);
            if(redo<40||redo%8||redo>length||newlen>length-redo||
               back%8||back>length||oldlen>length-back)return corrupt;
            const u32 operation=r16(op);
            if(operation==28){
                if(previous||target||newlen!=40||oldlen||r16(op+2)||r16(op+14)||r64(frame+16))return unsupported;
                auto opened=op+redo;
                if(r32(opened)!=UINT32_MAX||r32(opened+8)!=stream||r64(opened+16)!=reference(rec(0))||
                   r32(opened+12)||r64(opened+32))return unsupported;
                target=r16(op+12);if(target<24||(target-24)%40)return corrupt;
            }else if(operation==7){
                if(!target||committed||n>=48||r16(op+2)!=7||r16(op+12)!=target||
                   r16(op+14)!=1||!newlen||oldlen!=newlen||back<redo+newlen||
                   r64(frame+16)!=undo||g.R>g.C)return unsupported;
                const u64 vcn=r64(op+24),within=u64(r16(op+20))*512;
                if(vcn>=g.clusters||within%g.R||within+g.R>g.C)return corrupt;
                const u64 pos=vcn*g.C+within,id=pos/g.R;
                if(id<27||!active(id)||listed(id)||r64(rec(id)+32)||r16(rec(id)+22)!=1)return unsupported;
                u64 lcn=0;TRY(physical(pos,lcn));
                if(lcn/g.C!=r64(op+32))return corrupt;
                auto info=attr(rec(id),standard);
                if(!info||info.remote()||info.size()<36||r32(info.value()+32)&0x4400)return unsupported;
                Attr a{};TRY(visit(rec(id),g.R,[&](Attr x){
                    if(u32(x.p-rec(id))==r16(op+16))a=x;
                    return ok;
                }));
                if(!a||a.remote()||a.type()!=stream||r16(a.p+12))return unsupported;
                const u32 begin=r16(op+18),value=r16(a.p+20);
                if(begin<value||begin+newlen>value+a.size())return corrupt;
                const u32 offset=r16(op+16)+begin;
                for(u32 j=0;j<n;j++)if(changes[j].id==id&&offset<changes[j].offset+changes[j].n&&
                       changes[j].offset<offset+newlen)return unsupported;
                changes[n++]={u32(id),offset,newlen,op+redo,op+back,lsn};undo=lsn;
            }else if(operation==26||operation==27){
                if(!n||newlen||oldlen||r16(op+14)||r64(frame+16)||(operation==26&&committed))return unsupported;
                committed=true;finished=operation==27;
            }else return unsupported;
            at+=48+align(length,8);
            if(at>end||(at==end&&(lsn!=current||length!=r32(restart+32))))return corrupt;
            previous=lsn;
        }
        if(!n||!target||previous!=current)return unsupported;
        TRY(plan.images.alloc(h,u64(n)*(g.R+4)));plan.count=0;
        for(u32 j=0;j<n;j++){
            const auto&change=changes[j];const u32 id=change.id;
            auto disk=rec(id);const u64 seen=r64(disk+8);
            if(seen>current)return unsupported;
            const bool applied=seen>=change.lsn;
            if(!same(disk+change.offset,applied?change.after:change.before,change.n))return corrupt;
            u32 slot=0;
            while(slot<plan.count&&r32(plan.images.p+slot*(g.R+4))!=id)++slot;
            auto dst=plan.images.p+slot*(g.R+4);
            if(slot==plan.count){++plan.count;w32(dst,id);memcpy(dst+4,disk,g.R);}
            memcpy(dst+4+change.offset,committed?change.after:change.before,change.n);
            w64(dst+12,committed?change.lsn:min(seen,start));
        }
        plan.next_page=base+4096;plan.first=start+512;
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
        w64(p+8,checkpoint);w64(p+32,checkpoint);w16(p+24,328);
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
