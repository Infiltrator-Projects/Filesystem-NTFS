    // SPDX-License-Identifier: GPL-3.0-or-later
    // Initialise the LFS 1.1 restart pair and first empty NTFS
    // checkpoint before the formatter makes either boot sector live.
    // The first sequence is one. There is no preceding transaction,
    // open attribute list, dirty page table or previous checkpoint.
    int initial_log(u64 start,u32 size,u32 cluster){
        constexpr u32 page=4096,base=4*page;
        const u32 shift=3+__builtin_clzll(size);
        const u64 first=(1ull<<(64-shift))+(base+64)/8;
        Buffer raw;TRY(raw.alloc(h,2*page));
        auto header=raw.p,p=header+page;
        memcpy(header,"RSTR",4);w16(header+4,30);w16(header+6,9);
        w32(header+16,page);w32(header+20,page);w16(header+24,48);
        w16(header+26,1);w16(header+28,1);
        auto area=header+48;
        w16(area+8,1);w16(area+10,UINT16_MAX);w32(area+16,shift);
        w16(area+20,224);w16(area+22,64);w64(area+24,size);
        w16(area+36,48);w16(area+38,64);w32(area+40,1);
        w32(area+80,UINT32_MAX);w32(area+92,8);memcpy(area+96,"N\0T\0F\0S\0",8);
        finish_restart(area,first);protect(header);
        memcpy(p,"RCRD",4);w16(p+4,40);w16(p+6,9);w32(p+16,3);
        w32(p+88,56);w32(p+96,1);w32(p+100,24);
        w32(p+192,112);w32(p+200,2);w32(p+216,1);w32(p+296,cluster);
        finish_page(p,first);protect(p);
        auto put=[&](u32 at,u8*data){
            if(cancelled(h))return busy;
            TRY(write(start+at,data,page));return verify(start+at,data,page);
        };
        TRY(put(base,p));TRY(restore(p,page,"RCRD"));w64(p+8,base);protect(p);
        TRY(put(2*page,p));TRY(put(3*page,p));TRY(flush());
        TRY(put(page,header));return put(0,header);
    }
    // Locate the exact directory key by parent, full file reference,
    // namespace and native name. A folded lookup cannot distinguish
    // aliases. Only an in-record leaf can use UpdateFileNameRoot.
    int log_name_index(u32 id,Attr fn,u32&parent,Attr&root,const u8*&entry)const{
        if(!valid_name(fn)||r16(fn.p+12))return unsupported;
        auto value=fn.value();const u64 key=r64(value),index=key&0xffffffffffffULL;
        if(index<27||!active(index)||!user_record(index)||listed(index)||
           r16(rec(index)+22)!=3||r64(rec(index)+32)||reference(rec(index))!=key)
            return unsupported;
        parent=index;root=attr(rec(parent),rootkey,"$I30");
        if(!root||root.remote()||root.size()<32||r16(root.p+12)||root.value()[28]||
           attr(rec(parent),indexdata,"$I30"))return unsupported;
        entry=nullptr;
        TRY(entries(parent,[&](u32 child,const u8*k){
            if(child!=id||r64(k)!=key||k[64]!=value[64]||
               !same(k+64,value+64,fn.size()-64))return ok;
            if(entry||r16(k-4))return corrupt;
            entry=k-16;return ok;
        }));
        return entry?ok:corrupt;
    }
    struct LogChange {
        u32 op,slot,attr_offset,within;
        const void*after;
        u32 bytes;
        const void*before;
        u32 original;
    };
    // Append to the page immediately following a closed LFS checkpoint.
    // Keep that checkpoint and its restart client intact until the redo
    // and undo images are durable. Nothing is stored outside $LogFile.
    int log_stream_change(u32 id,Attr a,u64 offset,const void*data,u32 bytes,
                     const StreamKey*key=nullptr,bool remove=false,bool resize=false,u64 valid=0,const u8*basic=nullptr){
        if(id<27||!user_record(id)||r16(rec(id)+22)!=1||nt4||
           g.R>g.C||g.C>4096||journal_slot||dirty||log_active)return unsupported;
        if(a&&(a.type()!=stream||r16(a.p+12)))return unsupported;
        if(!key&&(!a||remove))return unsupported;
        const bool external=a&&a.remote();
        if(basic){
            if(!a||tracking||short_files||mixed_files||listed(id)||r64(rec(id)+32))return unsupported;
        }else if(external){
            if(!resize||key||bytes||remove||a.p[9]||r64(a.p+16)||offset>r64(a.p+40))
                return unsupported;
        }else if(offset>g.R||bytes>g.R-offset)return unsupported;
        if(!basic&&a&&!remove&&!resize&&!bytes)return ok;
        if(valid&&(!external||!resize||offset!=a.size()||valid<=a.initial()||valid>offset))return invalid;
        if(resize&&!valid&&offset==a.size())return ok;
        const bool eof=!key&&(resize||offset+bytes>a.size());
        TRY(load_through(count));
        auto si=attr(rec(id),standard);
        if(!si||si.remote()||si.size()<36||r32(si.value()+32)&(basic?0x4e00u:0x4401u))return unsupported;
        LogChange change{};Buffer payload;u8 sizes[48]{};
        if(basic){
            change={7,id,u32(si.p-rec(id)),r16(si.p+20),basic,36,si.value(),36};
        }else if(!a||remove||eof||offset+bytes>a.size()){
            // Size changes must fit the base record and must not bypass
            // a list, active quota tracking or compression policy.
            if(tracking||short_files||mixed_files||listed(id)||r32(si.value()+32)&0xa00)
                return unsupported;
            auto file=rec(id);
            const u32 slack=g.R-r32(file+24);
            if(external){
                // SetNewAttributeSizes changes neither the run list nor
                // the bitmap. A longer EOF exposes zeros until a data
                // writer explicitly extends the valid byte range.
                const u64 allocation=r64(a.p+40);
                if(!allocation||allocation%g.C||r64(a.p+24)+1!=allocation/g.C||
                   a.initial()>a.size()||a.size()>allocation)return corrupt;
                w64(sizes,allocation);w64(sizes+8,valid?valid:min(offset,a.initial()));w64(sizes+16,offset);
                w64(sizes+24,allocation);w64(sizes+32,a.initial());w64(sizes+40,a.size());
                change={11,id,u32(a.p-file),0,sizes,24,sizes+24,24};
            }else if(remove){
                if(!a||!a.p[9])return missing;
                change={6,id,u32(a.p-file),0,nullptr,0,a.p,r32(a.p+4)};
            }else if(!a){
                const u32 value=align(24+key->units*2,8),size=align(value+offset+bytes,8);
                if(size>slack||r16(file+40)==UINT16_MAX)return full;
                u32 insert=r32(file+24)-8;
                TRY(visit(file,g.R,[&](Attr item){
                    if(item.type()>stream||(item.type()==stream&&compare_stream(item,*key)>0))
                        insert=min(insert,u32(item.p-file));
                    return ok;
                }));
                TRY(payload.alloc(h,size));auto raw=payload.p;
                w32(raw,stream);w32(raw+4,size);raw[9]=key->units;w16(raw+10,24);
                w16(raw+14,r16(file+40));w32(raw+16,offset+bytes);w16(raw+20,value);
                memcpy(raw+24,key->name,key->units*2);
                if(bytes)memcpy(raw+value+offset,data,bytes);
                change={5,id,insert,0,raw,size,nullptr,0};
            }else{
                const u32 value=r16(a.p+20),old=a.size(),begin=min(offset,old);
                if(align(value+offset+bytes,8)>r32(a.p+4)+slack)return full;
                const u32 length=offset+bytes-begin;
                if(length)TRY(payload.alloc(h,length));
                if(bytes)memcpy(payload.p+offset-begin,data,bytes);
                change={7,id,u32(a.p-file),value+begin,payload.p,length,a.value()+begin,old-begin};
            }
        }else{
            const auto slot=owner(a);
            change={7,slot,u32(a.p-rec(slot)),u32(r16(a.p+20)+offset),data,bytes,a.value()+offset,bytes};
        }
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
        const u32 within=pos%4096;
        if(within<168||within>4096-160||(banked&&within!=168)||pos<ring||pos>=log.size())return unsupported;
        const u32 base=pos-within;
        const bool wrap=base+4096==log.size();
        const u32 target=wrap?ring:base+4096;
        const u64 first=wrap?(client|mask)+1+(ring+64)/8:client-(within-64)/8+512;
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
        auto update=[&](const LogChange&op){
            const auto slot=op.slot;
            if(slot>=count||slot<27||slot<mirror_live_slots()||r64(rec(slot)+8)>client)return unsupported;
            const u32 back=40+align(op.bytes,8),size=back+align(op.original,8);
            if(size+48+88>4096-at)return full;
            const u64 logical=u64(slot)*g.R;u64 address;TRY(physical(logical,address));
            Buffer live;TRY(live.alloc(h,g.R,false));
            TRY(transfer(attr(rec(0),stream),logical,live.p,g.R));
            TRY(decode_file(live.p,g.R,slot));
            if(!same(live.p,rec(slot),g.R))return corrupt;
            auto q=frame(op.op,size);
            w64(q-32,undo);undo=previous;
            w16(q+2,op.op==5||op.op==6?11-op.op:op.op);w16(q+6,op.bytes);w16(q+8,back);w16(q+10,op.original);
            w16(q+14,1);w16(q+16,op.attr_offset);w16(q+18,op.within);
            w16(q+20,(logical%g.C)/512);w16(q+22,g.R/512);
            w64(q+24,logical/g.C);w64(q+32,address/g.C);
            if(op.bytes)memcpy(q+40,op.after,op.bytes);
            if(op.original)memcpy(q+back,op.before,op.original);
            return ok;
        };
        TRY(update(change));
        u8 times[16]{};
        if(!basic&&h.realtime_ns){
            const u64 now=stamp(h);w64(times,now);w64(times+8,now);
            const LogChange stamp_edit{7,id,u32(si.p-rec(id)),u32(r16(si.p+20)+8),
                                       times,16,si.value()+8,16};
            TRY(update(stamp_edit));
        }
        if(eof||basic){
            const u64 length=offset+bytes,allocated_size=external?r64(a.p+40):align(length,8);
            u32 links=0;
            TRY(visit(rec(id),g.R,[&](Attr fn){
                if(fn.type()!=filename)return ok;
                u32 parent;Attr root{};const u8*entry=nullptr;
                TRY(log_name_index(id,fn,parent,root,entry));
                auto duplicate=[&](u32 op,u32 slot,Attr a,u32 within,const u8*old){
                    u8 fresh[56];memcpy(fresh,old,56);
                    if(basic){
                        // Refresh only timestamps and mutable file flags.
                        // Each index retains its own size and EA cache.
                        memcpy(fresh,basic,32);
                        const auto delta=r32(si.value()+32)^r32(basic+32);
                        w32(fresh+48,(r32(old+48)&~delta)|(r32(basic+32)&delta));
                    }else{
                        if(h.realtime_ns)memcpy(fresh+8,times,sizeof times);
                        w64(fresh+32,allocated_size);w64(fresh+40,length);
                    }
                    return update({op,slot,u32(a.p-rec(slot)),within,fresh,56,old,56});
                };
                TRY(duplicate(7,id,fn,r16(fn.p+20)+8,fn.value()+8));
                TRY(duplicate(19,parent,root,entry-root.p,entry+24));
                ++links;return ok;
            }));
            if(!links||links!=r16(rec(id)+18))return corrupt;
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
        if(valid){
            // The original valid length still hides this interval. Flush
            // and reread the physical bytes before publishing any LSN.
            TRY(valid_interval(a,a.initial(),valid,true));TRY(flush());
            TRY(valid_interval(a,a.initial(),valid,false));
            if(cancelled(h))return busy;
        }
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
