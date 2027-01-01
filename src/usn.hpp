    // SPDX-License-Identifier: GPL-3.0-or-later
    // $Extend/$UsnJrnl. The v2 record's USN is its byte offset in $J.
    // Keep old logical offsets when trimming. The unused prefix is sparse.
    // Disk header: fs/ntfs/usnjrnl.h. Records: Microsoft USN_RECORD_V2.
    static constexpr char usn_control[]="system.ntfs_usn_journal";
    static constexpr char usn_cursor[]="system.ntfs_usn_records.";
    u32 journal_slot=0;
    struct Journal {
        Attr data,maximum,info;
        u64 limit=0,delta=0,serial=0,low=0,tail=0;
    };
    int locate_journal(u32&slot)const{
        slot=0;
        if(nt4)return ok;
        u32 found=0;int rc=lookup(11,"$UsnJrnl",found);
        if(rc==missing)return ok;
        if(rc)return rc;
        if(found<first_user||r16(rec(found)+22)&2||r64(rec(found)+32))return corrupt;
        slot=found;return ok;
    }
    int load_journal(u32 slot,Journal&j)const{
        if(!slot)return missing;
        j.data=logical_attr(slot,stream,"$J");
        j.maximum=logical_attr(slot,stream,"$Max");
        j.info=logical_attr(slot,stream,"$Info");
        if(!j.data||!j.maximum||!j.data.remote()||!j.data.sparse()||
           j.maximum.size()<32||j.maximum.initial()<32||r16(j.maximum.p+12))return unsupported;
        u8 raw[32];TRY(transfer(j.maximum,0,raw,32));
        j.limit=r64(raw);j.delta=r64(raw+8);j.serial=r64(raw+16);
        j.low=r64(raw+24);j.tail=j.data.size();
        if(!j.limit||!j.delta||j.delta>INT64_MAX||j.limit>INT64_MAX||
           j.tail>INT64_MAX||j.low>j.tail||j.low%8||j.tail%8)return corrupt;
        // Windows may leave LowestValidUsn behind the first allocated block.
        bool first=true;
        TRY(file_runs(j.data,[&](u64 v,u64,u64 n,bool hole){
            if(first&&hole)j.low=max(j.low,min(j.tail,(v+n)*g.C));
            if(!hole)first=false;
            return ok;
        }));
        return ok;
    }
    int journal_query(const Node&n,const char*key,void*out,u32 cap,u32*size)const{
        if(nt4)return unsupported;
        if(equal(key,"system.ntfs_usn")){
            auto si=logical_attr(n.id,standard);
            if(!si||si.remote()||si.size()<72)return missing;
            *size=8;if(cap<8)return full;
            memcpy(out,si.value()+64,8);return ok;
        }
        if(n.id!=5)return invalid;
        u32 id;TRY(locate_journal(id));Journal j;TRY(load_journal(id,j));
        auto dst=(u8*)out;
        if(equal(key,usn_control)){
            // USN_JOURNAL_DATA_V0
            *size=56;if(cap<*size)return full;
            w64(dst,j.serial);w64(dst+8,j.low);w64(dst+16,j.tail);
            u8 raw[8];TRY(transfer(j.maximum,24,raw,8));w64(dst+24,r64(raw));
            w64(dst+32,INT64_MAX);w64(dst+40,j.limit);w64(dst+48,j.delta);
            return ok;
        }
        // A caller passes a decimal cursor and receives a continuation USN
        // followed by whole records only. Do not scan for signatures in data.
        auto suffix=key+sizeof(usn_cursor)-1;
        if(!*suffix)return invalid;
        u64 at=0;
        for(;*suffix;suffix++){
            if(*suffix<'0'||*suffix>'9'||at>(u64(INT64_MAX)-(*suffix-'0'))/10)return invalid;
            at=at*10+(*suffix-'0');
        }
        if(at%8||at>j.tail)return invalid;
        if(at<j.low)return missing;
        *size=8;if(cap<8)return full;
        u32 used=8;
        while(at<j.tail){
            if(cancelled(h))return busy;
            u8 header[76]{};
            const auto left=min(4096-at%4096,j.tail-at);
            TRY(transfer(j.data,at,header,min(left,sizeof header)));
            u32 bytes=r32(header);
            if(!bytes){
                Buffer pad;TRY(pad.alloc(h,left,false));TRY(transfer(j.data,at,pad.p,left));
                for(u32 k=0;k<left;k++)if(pad.p[k])return corrupt;
                at+=left;continue;
            }
            const auto version=r16(header+4);
            if(bytes>left||bytes%8)return corrupt;
            if(version==4){
                // V4 stores two 128-bit references followed by the USN
                // and a variable extent array. It has no filename field.
                if(bytes<64||r64(header+40)!=at)return corrupt;
                const u32 count=r16(header+60),stride=r16(header+62);
                if(!count||stride<16||count>(bytes-64)/stride)return corrupt;
                if(r16(header+6)==0&&(stride!=16||64+count*stride!=bytes))return corrupt;
                Buffer record;TRY(record.alloc(h,bytes,false));
                TRY(transfer(j.data,at,record.p,bytes));
                for(u32 i=0;i<count;i++){
                    const auto pair=record.p+64+i*stride;
                    const u64 off=r64(pair),length=r64(pair+8);
                    if(off>INT64_MAX||!length||length>u64(INT64_MAX)-off)return corrupt;
                }
            }else{
                if(version!=2&&version!=3)return unsupported;
                const u32 extra=version==3?16:0;
                if(bytes<60+extra||r64(header+24+extra)!=at)return corrupt;
                const u32 len=r16(header+56+extra),off=r16(header+58+extra);
                if(off<60+extra||off%2||len%2||off>bytes||len>bytes-off)return corrupt;
            }
            if(bytes>cap-used){
                if(used==8){*size=8+bytes;return full;}
                break;
            }
            TRY(transfer(j.data,at,dst+used,bytes));used+=bytes;at+=bytes;
        }
        w64(dst,at);*size=used;return ok;
    }
    // Mutating a journal requires a single base FILE with the standard
    // stream pair. Never discard unknown header extensions or named streams.
    int editable_journal(u32 id,const Journal&j,bool ranges=false)const{
        if(listed(id)||r16(rec(id)+18)!=1||j.maximum.remote()||j.maximum.size()!=32||
           j.data.initial()!=j.tail||ceildiv(j.tail,g.C)>UINT32_MAX)return unsupported;
        // Only the Windows JI revision and range policies exercised by
        // the exchange fixture are writable. Keep all 40 bytes intact.
        if(j.info){
            if(!ranges||j.info.remote()||j.info.size()!=40||r16(j.info.p+12))return unsupported;
            auto p=j.info.value();
            const u64 threshold=r64(p+8),unit=r64(p+16);
            if(r32(p)!=0x0002494a||r32(p+4)!=1||r64(p+24)||r64(p+32)||
               !((unit==65536&&threshold==1048576)||(unit==262144&&threshold==2097152)))
                return unsupported;
        }else if(ranges)return unsupported;
        u32 seen=0;
        TRY(visit(rec(id),g.R,[&](Attr a){
            if(a.type()!=stream)return ok;
            if(a.p==j.info.p)return ok;
            if(a.p==j.maximum.p||a.p==j.data.p||
               (!a.p[9]&&!a.remote()&&!a.size())){++seen;return ok;}
            return unsupported;
        }));
        return seen>=2&&seen<=3?ok:corrupt;
    }
    int stage_journal(EditSet&t,u32 id,Journal&j,const u8*add,u32 bytes){
        const bool fresh=!j.data;
        const u64 tail=j.tail+bytes,unit=max(g.C,4096);
        if(ceildiv(tail,g.C)>UINT32_MAX)return full;
        const u64 step=align(j.delta,unit);
        if(tail-j.low>j.limit&&tail-j.low-j.limit>=step)
            j.low+=((tail-j.low-j.limit)/step)*step;
        const u64 start=(j.low/unit)*unit/g.C;
        const u64 keep=bytes?j.tail/g.C:ceildiv(j.tail,g.C);
        if(start>keep)return full;
        Spans spans;TRY(spans.init(h));TRY(spans.append(0,start));
        if(!fresh){
            TRY(file_runs(j.data,[&](u64 v,u64 at,u64 n,bool hole){
                const u64 lo=max(start,v),hi=min(keep,v+n);
                if(!hole){
                    for(u64 k=0;k<n;k++)if(v+k<start||v+k>=keep)mark(t.retired.p,at+k,true);
                }
                if(lo<hi)TRY(spans.append(hole?0:at+lo-v,hi-lo));
                return ok;
            }));
        }
        // Copy only the partial final cluster. Unchanged complete clusters
        // retain their old LCNs. Publish the new mapping with the file edit.
        if(bytes){
            u64 first=keep*g.C,blocks=ceildiv(tail-first,g.C);
            Buffer body;TRY(body.alloc(h,blocks*g.C));
            if(j.tail>first)TRY(transfer(j.data,first,body.p,j.tail-first));
            memcpy(body.p+j.tail-first,add,bytes);
            Spans extra;TRY(extra.init(h));TRY(allocate_runs(t.map.p,blocks,extra));
            u64 done=0;
            for(u32 k=0;k<extra.count;k++){
                auto run=extra.list[k];TRY(spans.append(run.at,run.count));
                if(cancelled(h))return busy;
                TRY(write(run.at*g.C,body.p+done,run.count*g.C));
                done+=run.count*g.C;
            }
        }
        TRY(t.reserve_parent(*this,2));TRY(t.add(*this,id));
        auto old=rec(id);auto seq=r16(old+16);
        auto encode_layout=[&](const Spans&layout){
            auto b=build_record(t.record(t.n-1),id,seq?seq:1,fresh?5:r16(old+22));
            if(fresh){
                const auto when=stamp(h);
                // A named child of $Extend has the FILE extension flag.
                // A fresh journal starts with $J and $Max.
                TRY(attributes(b,when,0x206,257));
                TRY(file_name(b,reference(rec(11)),"$UsnJrnl",6,when,0,0,0));
            }else{
                TRY(visit(old,g.R,[&](Attr a){
                    return a.type()<stream||(a.type()==stream&&!a.p[9])||a.p==j.info.p?b.copy(a):ok;
                }));
            }
            TRY(b.remote(stream,tail,g.C,layout.list,layout.count,"$J",false,0x8000,4));
            u8 raw[32];w64(raw,j.limit);w64(raw+8,j.delta);w64(raw+16,j.serial);w64(raw+24,j.low);
            TRY(b.local(stream,raw,sizeof raw,"$Max"));
            if(!fresh)return visit(old,g.R,[&](Attr a){return a.type()>stream?b.copy(a):ok;});
            return ok;
        };
        const int layout=encode_layout(spans);
        if(layout==full&&!fresh){
            // An otherwise valid $J can exactly fill its base FILE.
            // Find a small allocated interval whose replacement saves
            // enough mapping bytes. Never fill a hole or change a USN.
            // Reserve and encode the proposed result before copying.
            for(u32 width=2;spans.count>=2;){
                u32 first=0;u64 least=UINT64_MAX,blocks=0;u32 consecutive=0;
                for(u32 k=0;k<spans.count;k++){
                    if(!spans.list[k].at){blocks=0;consecutive=0;continue;}
                    blocks+=spans.list[k].count;
                    if(++consecutive>width){blocks-=spans.list[k-width].count;--consecutive;}
                    if(consecutive==width&&blocks<least){least=blocks;first=k+1-width;}
                }
                if(least==UINT64_MAX)return full;
                const auto target=take(t.map.p,least);
                if(!target)return full;
                Spans trial;TRY(trial.init(h));
                for(u32 k=0;k<spans.count;k++){
                    if(k==first)TRY(trial.append(target,least));
                    if(k<first||k>=first+width)TRY(trial.append(spans.list[k].at,spans.list[k].count));
                }
                const auto rc=encode_layout(trial);
                if(rc==ok){
                    Buffer scratch;TRY(scratch.alloc(h,g.C,false));u64 out=target;
                    for(u32 k=first;k<first+width;k++){
                        const auto run=spans.list[k];
                        for(u64 n=0;n<run.count;n++,out++){
                            if(cancelled(h))return busy;
                            TRY(read((run.at+n)*g.C,scratch.p,g.C));
                            if(k+1==spans.count&&n+1==run.count&&tail%g.C)
                                memset(scratch.p+tail%g.C,0,g.C-tail%g.C);
                            TRY(write(out*g.C,scratch.p,g.C));
                            TRY(verify(out*g.C,scratch.p,g.C));
                            mark(t.retired.p,run.at+n,true);
                        }
                    }
                    t.undo_metadata=true;
                    return ok;
                }
                if(rc!=full)return rc;
                for(u64 i=0;i<least;i++)mark(t.map.p,target+i,false);
                if(width>=spans.count)return full;
                width=min(spans.count,u64(width)*2);
            }
            return full;
        }
        if(layout||!fresh)return layout;
        mark(t.mft_bits.p,id,true);
        return parent_edit(t,11,id,t.record(t.n-1),true);
    }
    int configure_journal(const Node&root,const void*data,u32 bytes){
        if(nt4)return unsupported;
        if(root.id!=5||(bytes!=16&&bytes!=0))return invalid;
        const auto raw=(const u8*)data;
        if(bytes&&(!raw||r64(raw)<max(g.C,4096)||r64(raw)>INT64_MAX||
           !r64(raw+8)||r64(raw+8)>r64(raw)))return invalid;
        TRY(prepare_writer());u32 id=journal_slot;
        Journal j;
        if(id){TRY(load_journal(id,j));TRY(editable_journal(id,j));}
        if(!bytes){
            if(!id)return missing;
            // On deletion reset each applicable STANDARD_INFORMATION USN.
            // Never let a recreated journal inherit the old file counters.
            u32 reset=0;
            auto needs_reset=[&](u32 k){
                if(!active(k)||k==id||r64(rec(k)+32))return false;
                auto si=attr(rec(k),standard);
                return si&&!si.remote()&&si.size()>=72&&r64(si.value()+64);
            };
            for(u32 k=0;k<count;k++)if(needs_reset(k))++reset;
            EditSet t;TRY(t.prepare(*this,2+reset));TRY(t.add(*this,id));
            TRY(retire(j.data,t.retired.p));TRY(parent_edit(t,11,id,nullptr,true));
            u16 seq=r16(rec(id)+16);
            build_record(t.record(0),id,seq==65535?1:seq+1,0,0);
            mark(t.mft_bits.p,id,false);
            const u32 staged=t.n;
            for(u32 k=0;k<count;k++)if(needs_reset(k)){
                if(cancelled(h))return busy;
                u32 pos=0;while(pos<staged&&t.id(pos)!=k)++pos;
                if(pos==staged){
                    pos=t.n;TRY(t.add(*this,k));memcpy(t.record(pos),rec(k),g.R);
                }
                auto si=attr(t.record(pos),standard);
                if(!si||si.remote()||si.size()<72)return corrupt;
                w64(si.value()+64,0);
            }
            TRY(commit(t,false,true));
            if(reserved_ref(id))mark(reserved_refs.p,id,false);
            journal_slot=0;return ok;
        }
        if(!id){
            if(logical_attr(11,reparse))return unsupported;
            for(id=first_user;id<count&&active(id);id++){}
            if(id==count)TRY(grow_mft());
            TRY(load_through(id+1));
            TRY(ifs_fs_host_random_bytes_v2(&h,&j.serial,8));
            if(!j.serial)j.serial=stamp(h);
        }
        j.limit=r64(raw);j.delta=r64(raw+8);
        EditSet t;TRY(t.prepare(*this,2));
        TRY(stage_journal(t,id,j,nullptr,0));TRY(commit(t,false,true));
        journal_slot=id;return ok;
    }
    struct UsnScope {
        u32&target;u32 previous;
        UsnScope(u32&value,u32 next):target(value),previous(value){target=next;}
        ~UsnScope(){target=previous;}
    };
    u32 usn_reason=0x800;
    int journal_edit(EditSet&t){
        if(!journal_slot||!t.n)return ok;
        if(t.has(journal_slot))return denied;
        // $Secure or another catalog can be staged before the base file.
        u32 index=0;
        for(;index<t.n;index++){
            const u32 slot=t.id(index);
            if(slot<first_user||!user_record(slot))continue;
            if(!r64((bit(t.mft_bits.p,slot)?t.record(index):rec(slot))+32))break;
        }
        if(index==t.n)return ok;
        const auto id=t.id(index);
        auto before=rec(id),after=t.record(index);
        const bool created=!active(id),removed=!bit(t.mft_bits.p,id);
        if(r64((removed?before:after)+32))return unsupported;
        const bool ranged=t.range_bytes!=0;
        if(ranged&&(index||created||removed||usn_reason!=1))return unsupported;
        Journal j;TRY(load_journal(journal_slot,j));TRY(editable_journal(journal_slot,j,ranged));
        auto si=attr(removed?before:after,standard);
        if(!si||si.remote()||si.size()<72)return unsupported;
        // A replacement can require four maximal V2 names and padding
        // to the next journal page. Build all of them before publishing.
        u8 block[4096]{};u32 used=0;
        auto event=[&](Attr a,u32 reason,const u8*subject,Attr identity,bool live){
            if(!valid_name(a))return unsupported;
            auto name=a.value();const u32 bytes=name[64]*2,span=align(60+bytes,8);
            const u32 left=4096-(j.tail+used)%4096;
            if(left<span)used+=left;
            if(used+span>sizeof block)return full;
            auto p=block+used;
            w32(p,span);w16(p+4,2);
            w64(p+8,reference(subject));w64(p+16,r64(name));
            w64(p+24,j.tail+used);w64(p+32,stamp(h));w32(p+40,reason);
            w32(p+48,r32(identity.value()+52));
            w32(p+52,r32(identity.value()+32)|((r16(subject+22)&2)?16:0));
            w16(p+56,bytes);w16(p+58,60);memcpy(p+60,name+66,bytes);
            if(live)w64(identity.value()+64,j.tail+used);
            used+=span;return ok;
        };
        auto emit=[&](Attr a,u32 reason){
            return event(a,reason,removed?before:after,si,!removed);
        };
        Attr oldname,newname,first;
        // Use the changed link for rename and hard-link events, even if
        // its FILE_NAME was moved to a continuation during this edit.
        auto new_names=[&](auto fn){
            for(u32 k=0;k<t.n;k++)if(bit(t.mft_bits.p,t.id(k))&&
                (t.id(k)==id||r64(t.record(k)+32)==reference(after))){
                TRY(visit(t.record(k),g.R,[&](Attr a){
                    if(a.type()!=filename)return ok;
                    if(!valid_name(a))return corrupt;
                    return a.value()[65]==2?ok:fn(a);
                }));
            }
            return ok;
        };
        auto match=[](Attr a,Attr b){
            return r64(a.value())==r64(b.value())&&a.value()[64]==b.value()[64]&&
                   same(a.value()+66,b.value()+66,2*a.value()[64]);
        };
        if(!removed)TRY(new_names([&](Attr a){
            if(!first)first=a;
            bool known=false;
            if(!created)TRY(logical_visit(id,[&](Attr b){
                if(b.type()==filename&&valid_name(b)&&match(a,b))known=true;
                return ok;
            }));
            if(!known)newname=a;
            return ok;
        }));
        if(!created)TRY(logical_visit(id,[&](Attr a){
            if(a.type()!=filename)return ok;
            if(!valid_name(a))return corrupt;
            if(a.value()[65]==2)return ok;
            if(!first)first=a;
            bool known=false;
            if(!removed)TRY(new_names([&](Attr b){if(match(a,b))known=true;return ok;}));
            if(!known)oldname=a;
            return ok;
        }));
        if(t.displaced_id!=UINT32_MAX){
            // On both native and provider volumes MoveFileEx first
            // records the displaced name, then the old and new source
            // names and a separate close. Each FILE owns its own USN.
            const u32 victim=t.displaced_id;
            if(created||removed||usn_reason!=0x1000||!oldname||!newname||
               victim==id||!active(victim)||!t.displaced_name)return corrupt;
            u32 k=0;while(k<t.n&&t.id(k)!=victim)++k;
            if(k==t.n)return corrupt;
            const bool live=bit(t.mft_bits.p,victim);
            auto subject=live?t.record(k):rec(victim);
            auto identity=attr(subject,standard);
            if(!identity||identity.remote()||identity.size()<72)return unsupported;
            TRY(event(t.displaced_name,live?0x80010000:0x80000200,subject,identity,live));
            TRY(emit(oldname,0x1000));TRY(emit(newname,0x2000));TRY(emit(newname,0x80002000));
        }else if(created)TRY(emit(newname,0x80000100));
        else if(removed)TRY(emit(oldname,0x80000200));
        else if(usn_reason==0x1000&&oldname&&newname){
            TRY(emit(oldname,0x1000));TRY(emit(newname,0x80002000));
        }else{
            u32 reason=usn_reason;
            if(reason==1){
                auto prior=logical_attr(id,stream),next=attr(after,stream);
                if(prior&&next&&prior.size()!=next.size())reason=prior.size()<next.size()?2:4;
            }
            auto link=newname?newname:oldname?oldname:first;
            if(ranged){
                if((reason!=1&&reason!=2)||!link)return unsupported;
                if(reason==2){
                    const auto prior=logical_attr(id,stream),next=attr(after,stream);
                    if(!prior||!next||!next.remote()||next.initial()!=next.size()||
                       next.size()<=prior.size()||r16(next.p+12))return corrupt;
                    const u64 unit=r64(j.info.value()+16);
                    const auto boundary=prior.size()/unit*unit;
                    if(t.range_start>boundary||(!t.range_mixed&&t.range_start!=boundary)||
                       t.range_start+t.range_bytes!=align(next.size(),unit))return corrupt;
                    // Windows reports both OVERWRITE and EXTEND for one
                    // request crossing EOF, including the closing pair.
                    if(t.range_mixed)reason|=1;
                }
                // Native NTFS writes a V2 reason, a V4 range and a V2
                // close. The USN for each is its own offset in $J.
                TRY(emit(link,reason));
                constexpr u32 span=80;
                const u32 left=4096-(j.tail+used)%4096;
                if(left<span)used+=left;
                if(used+span>sizeof block)return full;
                auto p=block+used;
                w32(p,span);w16(p+4,4);
                w64(p+8,reference(after));w64(p+24,r64(link.value()));
                w64(p+40,j.tail+used);w32(p+48,reason|0x80000000u);
                w16(p+60,1);w16(p+62,16);
                w64(p+64,t.range_start);w64(p+72,t.range_bytes);
                used+=span;
            }
            TRY(emit(link,reason|0x80000000u));
        }
        return stage_journal(t,journal_slot,j,block,used);
    }
