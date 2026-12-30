    // SPDX-License-Identifier: GPL-3.0-or-later
    // An NTFS 3.0 mount can leave an active 1.1 client even though the
    // final checkpoint records no outstanding redo or undo. Prove the
    // whole interval between the two restart records. A checkpoint LSN
    // by itself says nothing about writes which followed it.
    int metadata_checkpoint(Attr log,const u8*pair){
        if(nt4||!short_files||log.size()>256*MiB)return unsupported;
        auto before=pair,after=pair+4096;
        if(r64(before)>r64(after)){auto t=after;after=before;before=t;}
        const u64 prev=r64(before),last=r64(after);
        if(last<=prev||r64(after+48)!=prev||r32(before+32)!=104||r32(after+32)!=104||
           !same(before+8,after+8,40)||!same(before+64,after+64,144))return unsupported;
        const u32 shift=r32(after+16);
        if(shift<3||shift>=64)return corrupt;
        const u64 mask=UINT64_MAX>>shift;
        const u64 lo=(prev&mask)*8,hi=(last&mask)*8;
        const u64 base=lo&~u64(4095);
        const u32 start=lo%4096,end=hi%4096;
        if(((last^prev)&~mask)||base<16384||hi>=log.size()||hi-end!=base+4096||
           start<64||start>4096-152-48||end<64||end>4096-152)return unsupported;
        Buffer scratch;TRY(scratch.alloc(h,3*4096,false));
        auto first=scratch.p,old=first+4096,tail=old+4096;
        TRY(transfer(log,base,first,4096));TRY(transfer(log,8192,old,8192));
        for(u32 i=0;i<3;i++){
            auto p=first+i*4096;
            TRY(restore(p,4096,"RCRD"));
            if(r16(p+4)!=40||r32(p+16)!=1||r16(p+20)!=1||r16(p+22)!=1)return unsupported;
        }
        if(r64(old+8)!=base){auto t=old;old=tail;tail=t;}
        if(r64(old+8)!=base||r64(tail+8)!=base+4096||r64(old+32)!=prev||
           r64(first+32)!=prev||r64(tail+32)!=last||r16(old+24)!=start+152||
           r16(first+24)!=start+152||r16(tail+24)!=end+152||
           !same(old+64,first+64,start+152-64))return unsupported;
        const u16 seq=r16(after+68);
        auto checkpoint=[&](const u8*q,u64 number){
            return r64(q)==number&&!r64(q+8)&&!r64(q+16)&&r32(q+24)==104&&
                r16(q+28)==seq&&!r16(q+30)&&r32(q+32)==2&&!r32(q+36)&&!r16(q+40)&&!r64(q+48);
        };
        const auto a=first+start,b=tail+end;
        if(!checkpoint(a,prev)||!checkpoint(b,last)||r64(a+56)>prev||r64(b+56)!=prev||
           r64(b+80)||r64(b+88)||r64(b+104))return unsupported;
        // The only intervening records admitted here are the open
        // attribute dump and its UTF-16 name table. Reassemble a split
        // dump, skipping the continuation page's header and fixups.
        const u32 from=start+152,split=4096-from;
        if(split>=4096||end<64+88)return unsupported;
        const u32 bytes=split+end-64;
        Buffer records;TRY(records.alloc(h,bytes,false));
        memcpy(records.p,first+from,split);memcpy(records.p+split,tail+64,end-64);
        const u32 tables=r32(b+96),names=r32(b+100);
        if(tables<24||tables>bytes||names<4||names>bytes)return corrupt;
        const u32 second=88+align(tables,8);
        if(second<split||second+88+align(names,8)!=bytes)return unsupported;
        const u64 one=prev+19,two=last-(88+align(names,8))/8;
        if(r64(first+8)!=one||r64(b+64)!=one||r64(b+72)!=two)return unsupported;
        auto dump=[&](const u8*q,u64 lsn,u64 link,u32 length,u16 op,bool crosses){
            return r64(q)==lsn&&r64(q+8)==link&&r64(q+16)==link&&r32(q+24)==40+align(length,8)&&
                r16(q+28)==seq&&!r16(q+30)&&r32(q+32)==1&&r32(q+36)&&r16(q+40)==crosses&&
                r16(q+48)==op&&!r16(q+50)&&r16(q+52)==40&&r16(q+54)==length&&
                r16(q+56)==40+align(length,8)&&!r16(q+58)&&!r16(q+62);
        };
        const auto q=records.p,y=q+second;
        if(!dump(q,one,0,tables,29,second>split)||!dump(y,two,one,names,30,false)||
           r32(q+36)!=r32(y+36))return unsupported;
        auto table=q+88;const u32 stride=r16(table),slots=r16(table+2);
        if(stride!=44||24+stride*slots!=tables)return unsupported;
        u32 allocated=0;
        for(u32 i=24;i<tables;i+=stride)if(r32(table+i)==UINT32_MAX)++allocated;
        if(allocated!=r16(table+4))return corrupt;
        auto strings=y+88;
        for(u32 k=0;;){
            if(names-k<4)return corrupt;
            const u32 slot=r16(strings+k),n=r16(strings+k+2);
            if(!slot){if(n||k+4!=names)return corrupt;break;}
            if(slot<24||slot>=tables||(slot-24)%stride||r32(table+slot)!=UINT32_MAX||
               !n||n%2||n+6>names-k||r16(strings+k+4+n))return corrupt;
            k+=n+6;
        }
        // No newer active page or torn sector may be hidden by a stale
        // restart or either tail. No log page is rewritten on this path.
        Buffer scan;TRY(scan.alloc(h,65536,false));
        for(u64 i=16384;i<log.size();i+=scan.size){
            if(cancelled(h))return busy;
            const u32 n=min(log.size()-i,scan.size);TRY(transfer(log,i,scan.p,n));
            for(u32 j=0;j<n;j+=4096){
                auto p=scan.p+j;TRY(restore(p,4096,"RCRD"));
                if(i+j==base){if(!same(first,p,4096))return corrupt;continue;}
                if(r16(p+4)!=40||r64(p+8)>prev||r64(p+32)>r64(p+8))return unsupported;
            }
        }
        return ok;
    }
