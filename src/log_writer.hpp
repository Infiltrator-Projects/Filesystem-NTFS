    // SPDX-License-Identifier: GPL-3.0-or-later
    // Append to the page immediately following a closed LFS checkpoint.
    // Keep that checkpoint and its restart client intact until the redo
    // and undo images are durable. Nothing is stored outside $LogFile.
    int log_resident(u32 id,Attr a,u64 offset,const void*data,u32 bytes){
        if(!a||a.remote()||a.type()!=stream||r16(a.p+12)||offset>a.size()||
           bytes>a.size()-offset||id<27||r16(rec(id)+22)!=1||nt4||
           g.R>g.C||g.C>4096||journal_slot||dirty||log_active)return unsupported;
        if(!bytes)return ok;
        TRY(load_through(count));
        auto si=attr(rec(id),standard);
        if(!si||si.remote()||si.size()<36||r32(si.value()+32)&0x4401)return unsupported;
        const auto log=attr(rec(2),stream);
        if(!log||!log.remote()||log.initial()!=log.size()||r16(log.p+12)||
           log.size()>256*MiB||log.size()<65536||log.size()%4096)return unsupported;
        Buffer heads,block,prior;
        TRY(heads.alloc(h,8192,false));TRY(block.alloc(h,4096));TRY(prior.alloc(h,4096,false));
        TRY(transfer(log,0,heads.p,8192));
        if(!same(heads.p,"RSTR",4)||r16(heads.p+24)!=48||r16(heads.p+70)!=64||
           r64(heads.p+8)||r16(heads.p+62)!=2||r16(heads.p+4096+62)!=2)return unsupported;
        TRY(checkpoint_log(log));
        for(u32 j=0;j<2;j++)TRY(restore(heads.p+4096*j,4096,"RSTR"));
        auto restart=heads.p+48;
        const bool banked=r16(heads.p+28)==2;
        if(banked&&(short_files||mixed_files))return unsupported;
        const u32 ring=(banked?34u:4u)*4096;
        const u64 client=r64(restart);
        if(r32(restart+16)>=64||client<13||r64(restart+64)!=client-13||
           r64(restart+72)!=client||r32(restart+32)!=112||
           log.size()<ring+3*4096||!same(restart,restart+4096,224))return unsupported;
        const u64 mask=UINT64_MAX>>r32(restart+16),pos=8*(client&mask);
        if(pos%4096!=168||pos<ring||pos>=log.size())return unsupported;
        const u32 base=pos-168;
        const bool wrap=base+4096==log.size();
        const u32 target=wrap?ring:base+4096;
        const u64 first=wrap?(client|mask)+1+(ring+64)/8:client-13+512;
        if(first<=client||first>UINT64_MAX-512||(first&mask)*8!=target+64)return unsupported;
        auto p=block.p;
        memcpy(p,"RCRD",4);w16(p+4,40);w16(p+6,9);w32(p+16,1);w16(p+20,1);w16(p+22,1);
        TRY(transfer(log,target,prior.p,4096));
        if(same(prior.p,"RCRD",4)&&r16(prior.p+4)==40)w16(p+40,r16(prior.p+40));
        u32 at=64;u64 previous=0,undo=0;
        auto frame=[&](u32 op,u32 size){
            auto f=p+at;const auto lsn=first+(at-64)/8;
            w64(f,lsn);w64(f+8,previous);w32(f+24,size);
            w16(f+28,r16(restart+84));w32(f+32,1);w32(f+36,24);
            auto q=f+48;w16(q,op);w16(q+4,40);w16(q+8,40);w16(q+12,24);w64(q+32,UINT64_MAX);
            at+=48+align(size,8);previous=lsn;return q;
        };
        // OpenNonresidentAttribute identifies the unnamed $MFT stream.
        auto opened=frame(28,80);
        w16(opened+6,40);w16(opened+8,80);w32(opened+40,UINT32_MAX);
        w32(opened+48,stream);w64(opened+56,reference(rec(0)));w64(opened+64,first);
        auto update=[&](Attr value,u32 start,const void*after,u32 n){
            const u32 slot=owner(value);
            if(slot>=count||slot<27||slot<mirror_live_slots()||r64(rec(slot)+8)>client||
               start>value.size()||n>value.size()-start)return unsupported;
            const u32 size=40+2*align(n,8);
            if(size+48+88>4096-at)return full;
            const u64 logical=u64(slot)*g.R;u64 address;TRY(physical(logical,address));
            Buffer live;TRY(live.alloc(h,g.R,false));
            TRY(transfer(attr(rec(0),stream),logical,live.p,g.R));
            TRY(decode_file(live.p,g.R,slot));
            if(!same(live.p,rec(slot),g.R))return corrupt;
            auto q=frame(7,size);
            w64(q-32,undo);undo=previous;
            w16(q+2,7);w16(q+6,n);w16(q+8,40+align(n,8));w16(q+10,n);
            w16(q+14,1);w16(q+16,value.p-rec(slot));w16(q+18,r16(value.p+20)+start);
            w16(q+20,(logical%g.C)/512);w16(q+22,g.R/512);
            w64(q+24,logical/g.C);w64(q+32,address/g.C);
            memcpy(q+40,after,n);memcpy(q+40+align(n,8),value.value()+start,n);
            return ok;
        };
        TRY(update(a,offset,data,bytes));
        if(h.realtime_ns){
            const u64 now=stamp(h);u8 times[16];w64(times,now);w64(times+8,now);
            TRY(update(si,8,times,16));
        }
        auto finish=frame(27,40);w16(finish+2,1);
        w64(p+8,previous);w64(p+32,previous);w16(p+24,at);protect(p);
        for(u32 j=0;j<2;j++){
            auto r=restart+4096*j;w64(r,previous);w16(r+14,0);w32(r+32,40);
        }
        // Parse our own proposed history against the actual MFT, tail
        // banks, predecessor and the rest of the ring before writing.
        TRY(prepare_log(log,restart,banked,p));
        if(log_plan.resume||log_plan.damaged||!log_plan.count)return corrupt;
        for(u32 j=0;j<2;j++)protect(heads.p+4096*j);
        Buffer check;TRY(check.alloc(h,8192,false));
        TRY(transfer(log,0,check.p,8192));
        if(!same(check.p,log_plan.source.p,8192))return corrupt;
        TRY(transfer(log,target,check.p,4096));
        if(!same(check.p,prior.p,4096))return corrupt;
        auto publish_page=[&](u32 where,u8*raw){
            TRY(transfer(log,where,raw,4096,true));TRY(flush());
            TRY(transfer(log,where,check.p,4096));
            return same(check.p,raw,4096)?ok:io;
        };
        if(cancelled(h))return busy;
        failed=true;
        const int staged=publish_page(target,p);
        if(staged){
            // No restart has moved. A returned failure can be rolled back
            // without discarding an acknowledged transaction.
            TRY(publish_page(target,prior.p));return staged;
        }
        const int activation=publish_page(4096,heads.p+4096);
        if(activation){
            // Never undo a commit when the return status is ambiguous.
            // Only an unchanged pair proves that no restart was advanced.
            TRY(transfer(log,0,check.p,8192));
            if(same(check.p,log_plan.source.p,8192))TRY(publish_page(target,prior.p));
            return activation;
        }
        TRY(publish_page(0,heads.p));
        TRY(checkpoint_log(log));
        if(!log_active||!dirty||log_plan.activating)return corrupt;
        u64 done=0;return recover(done);
    }
