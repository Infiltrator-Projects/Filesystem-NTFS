    // Repack physical attributes in logical order. The FILE sequence and
    // instance that go into each list entry are those of the destination.
    // The attribute list is never a member of its own list.
    template<class Fn>int physical_visit(u32 id,Fn fn)const{
        auto span=range(id);
        if(!span.count)return visit(rec(id),g.R,fn);
        for(u32 j=0;j<span.count;j++)TRY(fn(member(span.at+j)));
        return ok;
    }
    int rebind(){
        ranges.reset();segments.reset();
        int rc=bind_lists();
        if(rc)failed=true;
        return rc;
    }
    static u32 list_slot(Attr a){return align(26+2*a.p[9],8);}
    // Supply an ordered array of live attributes. Retire discarded payloads
    // separately so a moved run is never marked free.
    int repack_file(EditSet&t,u32 id,Attr*items,u32 n,u16 links,bool&grow){
        u8*old=rec(id);const u64 ref=reference(old);
        if(!n||items[0].type()!=standard||items[0].remote())return corrupt;
        u32 bytes=0;u64 packed=0;bool split=false;
        for(u32 j=0;j<n;j++){
            Attr a=items[j];
            if(!a||a.type()==attrlist||bytes>256*1024-list_slot(a))return full;
            bytes+=list_slot(a);packed+=r32(a.p+4);split|=low(a)!=0;
        }
        TRY(t.add(*this,id));
        auto b=build_record(t.record(t.n-1),id,r16(old+16),r16(old+22),links);
        const bool external=split||packed+r32(b.r+24)>g.R;
        Buffer data;u64 at=0;
        if(external){
            TRY(data.alloc(h,align(bytes,g.C)));
            at=take(t.map.p,data.size/g.C);if(!at)return full;
        }
        TRY(retire(attr(old,attrlist),t.retired.p));
        u32 reuse=first_user,free=first_user,cursor=0;
        auto next_extent=[&](){
            while(reuse<count&&(!active(reuse)||r64(rec(reuse)+32)!=ref))++reuse;
            u32 slot;
            if(reuse<count)slot=reuse++;
            else{
                while(free<count&&(bit(t.mft_bits.p,free)||t.has(free)))++free;
                if(free==count){grow=true;return full;}
                slot=free++;TRY(load_through(slot+1));mark(t.mft_bits.p,slot,true);
            }
            TRY(t.add(*this,slot));const u16 seq=r16(rec(slot)+16);
            b=build_record(t.record(t.n-1),slot,seq?seq:1,1,0);
            w64(b.r+32,ref);return ok;
        };
        for(u32 j=0;j<n;j++){
            Attr a=items[j];
            if(external&&j==1)TRY(b.extent(attrlist,bytes,g.C,at));
            if((low(a)&&a.type()==stream&&a.named("")&&attr(b.r,stream))||
               r32(b.r+24)+r32(a.p+4)>g.R){
                if(!external||!j)return full;
                TRY(next_extent());
            }
            if(external){
                auto p=data.p+cursor;
                w32(p,a.type());w16(p+4,list_slot(a));p[6]=a.p[9];p[7]=26;
                w64(p+8,low(a));w64(p+16,reference(b.r));w16(p+24,b.next);
                if(p[6])memcpy(p+26,a.p+r16(a.p+10),p[6]*2);
                cursor+=list_slot(a);
            }
            TRY(b.copy(a));
        }
        for(;reuse<count;reuse++)if(active(reuse)&&r64(rec(reuse)+32)==ref){
            TRY(t.add(*this,reuse));const u16 seq=r16(rec(reuse)+16);
            build_record(t.record(t.n-1),reuse,seq==65535?1:seq+1,0,0);
            mark(t.mft_bits.p,reuse,false);
        }
        if(external){
            TRY(write(at*g.C,data.p,data.size));
            TRY(verify(at*g.C,data.p,data.size));
        }
        return ok;
    }
    // Replace only the directory's $I30 triplet. Preserve every
    // alternate data stream, EA and utility attribute in list order.
    int parent_list(EditSet&t,u32 id,Keys&keys){
        if(!user_record(id)||t.has(id))return unsupported;
        u32 count=0;
        TRY(physical_visit(id,[&](Attr){++count;return ok;}));
        TRY(t.reserve_parent(*this,count+5));
        Buffer index_record,pages,ordered;
        TRY(index_record.alloc(h,g.R));TRY(ordered.alloc(h,u64(count+3)*sizeof(Attr)));
        auto b=build_record(index_record.p,0,1);
        u32 blocks=0;
        TRY(index(b,keys,pages,blocks,keys.used>3));
        // The directory index carries the native inheritance flags.
        auto old_index=logical_attr(id,rootkey,"$I30");
        if(!old_index)return corrupt;
        w16(attr(b.r,rootkey,"$I30").p+12,r16(old_index.p+12));
        if(blocks)TRY(stage_index(t,b,pages,blocks));
        auto items=(Attr*)ordered.p;u32 used=0;
        auto section=[&](bool before){
            return physical_visit(id,[&](Attr a){
                if(a.type()>=rootkey&&a.type()<=bits){
                    if(!a.named("$I30"))return unsupported;
                    if(before&&!low(a))TRY(retire(a,t.retired.p));
                }else if((a.type()<rootkey)==before)items[used++]=a;
                return ok;
            });
        };
        TRY(section(true));
        TRY(visit(b.r,g.R,[&](Attr a){items[used++]=a;return ok;}));
        TRY(section(false));
        bool grow=false;
        int rc=repack_file(t,id,items,used,r16(rec(id)+18),grow);
        if(rc){parent_needs_slots=grow;return rc;}
        t.repacked_parent=true;return ok;
    }
    // A sparse stream may need multiple FILE records. Restart the LCN
    // delta at each boundary. The first extent owns all size fields.
    int split_sparse(const Spans&runs,u64 size,const char*name,u16 shift,Buffer&storage,u32&parts){
        u8 utf[510];u32 units;TRY(encode(name,utf,255,units));
        const u32 header=align(48+2*(g.R/512+1),8)+8+align(72+2*units,8);
        if(header+18>g.R)return full;
        // Seventeen bytes suffice even for a full-width length and delta.
        // Each continuation requires at least one 32-byte list slot.
        // Limit the pessimistic staging estimate to representable slots.
        const u32 capacity=min(256*1024/32,max(1,ceildiv(runs.count,(g.R-header-1)/17)));
        TRY(storage.alloc(h,u64(capacity)*g.R,false));
        u64 vcn=0,live=0;u32 at=0;parts=0;
        do{
            if(cancelled(h))return busy;
            if(parts==capacity)return full;
            auto p=storage.p+u64(parts)*g.R;
            auto emit=[&](u32 n){
                auto b=build_record(p,0,1);
                return b.remote(stream,0,g.C,runs.list+at,n,name,false,0x8000,shift);
            };
            u32 fit=runs.count-at;
            if(emit(fit)){
                u32 lo=0,hi=fit;
                while(lo+1<hi){
                    u32 mid=(lo+hi)/2;
                    if(emit(mid))hi=mid;else lo=mid;
                }
                if(!lo)return full;
                fit=lo;TRY(emit(fit));
            }
            auto value=p+r16(p+20);w64(value+16,vcn);
            for(u32 j=0;j<fit;j++){
                auto run=runs.list[at++];
                vcn+=run.count;
                if(run.at)live+=run.count;
            }
            w64(value+24,vcn-1);w64(value+40,0);w64(value+64,0);
            ++parts;
        }while(at<runs.count);
        if(vcn!=ceildiv(size,g.C)||live>g.clusters)return corrupt;
        auto first=storage.p+r16(storage.p+20);
        w64(first+40,vcn*g.C);w64(first+48,size);w64(first+56,size);w64(first+64,live*g.C);
        return ok;
    }
    // A single item may have multiple physical VCN segments. Preserve
    // unrelated segments verbatim. Replacement runlists start at VCN 0.
    int expand_stream(u32 id,const char*name,const Change&ch,bool remove){
        StreamKey key{};
        if(*name)TRY(stream_key(name,key));
        for(;;){
            if(cancelled(h))return busy;
            Attr previous{};u32 count_items=0;
            TRY(physical_visit(id,[&](Attr a){
                if(a.type()==stream&&!low(a)&&a.p[9]==key.units&&
                   (!key.units||!compare_stream(a,key)))previous=a;
                ++count_items;return ok;
            }));
            if(!previous&&(remove||!*name))return missing;
            char original[768]{};
            if(previous&&*name)TRY(decode(previous.p+r16(previous.p+10),previous.p[9],original,sizeof original));
            const u32 links=r16(rec(id)+18);
            EditSet t;TRY(t.prepare(*this,2*count_items+links+4));
            Buffer value,order;TRY(value.alloc(h,g.R));
            Buffer split;u32 parts=1;
            auto tmp=build_record(value.p,0,1);
            Attr fresh{};
            const u64 size=ch.new_size(previous?previous.size():0);
            if(remove)TRY(retire(previous,t.retired.p));
            else if(previous&&previous.sparse()){
                Spans runs;
                TRY(sparse_payload(t,tmp,previous,size,ch,original,&runs));
                TRY(split_sparse(runs,size,original,r16(previous.p+34),split,parts));
                fresh={split.p+r16(split.p+20)};
                TRY(t.reserve_parent(*this,2*count_items+links+4+parts));
            }else{
                const int encoding=!previous&&(r32(attr(rec(id),standard).value()+32)&0x800)?1:-1;
                TRY(payload(t,tmp,previous,size,ch,previous?original:name,0,encoding));
                fresh={tmp.r+r16(tmp.r+20)};
            }
            TRY(order.alloc(h,u64(count_items+parts)*sizeof(Attr)));
            auto attrs=(Attr*)order.p;u32 n=0;
            bool inserted=remove;
            TRY(physical_visit(id,[&](Attr a){
                if(!inserted&&(previous?a.p==previous.p:
                    a.type()>stream||(a.type()==stream&&a.p[9]&&compare_stream(a,key)>0))){
                    attrs[n++]=fresh;
                    for(u32 j=1;j<parts;j++){
                        auto piece=split.p+u64(j)*g.R;
                        attrs[n++]={piece+r16(piece+20)};
                    }
                    inserted=true;
                }
                if(previous&&same_key(a,previous))return ok;
                attrs[n++]=a;return ok;
            }));
            if(!inserted)attrs[n++]=fresh;
            bool grow=false;int rc=repack_file(t,id,attrs,n,links,grow);
            if(grow){TRY(grow_mft());continue;}
            if(rc)return rc;
            auto time=stamp(h);auto si=attr(t.record(0),standard).value();
            w64(si+8,time);w64(si+16,time);
            if(!*name){
                const u32 records_changed=t.n;
                for(u32 j=0;j<records_changed;j++)if(bit(t.mft_bits.p,t.id(j))){
                    TRY(visit(t.record(j),g.R,[&](Attr a){
                        if(a.type()!=filename)return ok;
                        if(!valid_name(a))return corrupt;
                        auto fn=a.value();w64(fn+16,time);w64(fn+24,time);w64(fn+48,size);
                        w64(fn+40,fresh.remote()?r64(fresh.p+(fresh.mapped()?64:40)):align(size,8));
                        return ok;
                    }));
                }
                for(u32 j=0;j<records_changed;j++)if(bit(t.mft_bits.p,t.id(j)))
                    TRY(refresh_names(t,id,t.record(j)));
            }
            TRY(commit(t));return rebind();
        }
    }
    int free_file_set(EditSet&t,u32 id){
        const auto ref=reference(rec(id));
        TRY(logical_visit(id,[&](Attr a){return retire(a,t.retired.p);}));
        TRY(retire(attr(rec(id),attrlist),t.retired.p));
        for(u32 j=scan_start();j<count;j++)if(j==id||(active(j)&&r64(rec(j)+32)==ref)){
            TRY(t.add(*this,j));const u16 seq=r16(rec(j)+16);
            build_record(t.record(t.n-1),j,seq==65535?1:seq+1,0,0);
            mark(t.mft_bits.p,j,false);
        }
        return ok;
    }
    int change_names(const Change&ch,u32 id,Attr selected,Attr partner,u32 parent,u32 dest,
                     const char*name,const ShortName&generated,u32 discard,Attr displaced,Attr alias){
        const u16 links=r16(rec(id)+18);
        const bool add=ch.op==Edit::hardlink,remove=ch.op==Edit::unlink;
        const u16 remaining=links+add-remove-u32(bool(partner))+u32(generated.paired());
        if(remaining>1024)return denied;
        EditSet t;u32 members=0,victims=0;
        TRY(physical_visit(id,[&](Attr){++members;return ok;}));
        if(discard!=UINT32_MAX){
            if(add||remove||!displaced||discard==id)return corrupt;
            TRY(physical_visit(discard,[&](Attr){++victims;return ok;}));
            t.displaced_id=discard;t.displaced_name=displaced;
            t.undo_metadata=true;
        }
        TRY(t.prepare(*this,2*(members+victims)+5));
        if(!remaining){
            TRY(forget_object(t,id));
            TRY(parent_edit(t,parent,id,nullptr));
            TRY(free_file_set(t,id));
        }else{
            Buffer storage,entry;TRY(storage.alloc(h,(members+2)*sizeof(Attr)));TRY(entry.alloc(h,g.R));
            auto tmp=build_record(entry.p,0,1);
            u32 n=0;auto order=(Attr*)storage.p;
            const auto when=stamp(h);
            TRY(physical_visit(id,[&](Attr a){
                if(a.p==partner.p)return ok;
                if(a.p!=selected.p||add)order[n++]=a;
                if(a.p!=selected.p||remove)return ok;
                u8 raw[576];memcpy(raw,a.value(),66);u32 units;
                TRY(encode(name,raw+66,255,units));w64(raw,reference(rec(dest)));
                w64(raw+24,when);raw[64]=units;raw[65]=generated.space;
                TRY(tmp.local(filename,raw,66+units*2));order[n++]=attr(tmp.r,filename);
                if(generated.paired()){
                    auto dos=tmp.r+r32(tmp.r+24)-8;
                    TRY(generated.append(tmp,raw));order[n++]={dos};
                }
                return ok;
            }));
            bool grow=false;int rc=repack_file(t,id,order,n,remaining,grow);
            if(grow){TRY(grow_mft());return change(ch);}
            if(rc)return rc;
            w64(attr(t.record(0),standard).value()+16,when);
            if(discard!=UINT32_MAX){
                // Keep both chains bound until the new lists, parent
                // indexes and allocation bits have committed together.
                const auto taken=1u+u32(bool(alias));
                const u32 refs=r16(rec(discard)+18);
                if(taken>refs)return corrupt;
                if(taken==refs){
                    TRY(forget_object(t,discard));
                    TRY(free_file_set(t,discard));
                }
                else{
                    Buffer keep;TRY(keep.alloc(h,u64(victims)*sizeof(Attr)));
                    auto values=(Attr*)keep.p;u32 left=0;
                    TRY(physical_visit(discard,[&](Attr a){
                        if(a.p!=displaced.p&&a.p!=alias.p)values[left++]=a;
                        return ok;
                    }));
                    if(left+taken!=victims)return corrupt;
                    const u32 slot=t.n;
                    rc=repack_file(t,discard,values,left,refs-taken,grow);
                    if(grow){TRY(grow_mft());return change(ch);}
                    if(rc)return rc;
                    w64(attr(t.record(slot),standard).value()+16,when);
                }
            }
            if(!add)TRY(parent_edit(t,parent,id,t.record(0),false,parent==dest?discard:UINT32_MAX,displaced,alias));
            if(add||dest!=parent)TRY(parent_edit(t,dest,id,t.record(0),false,discard,displaced,alias));
        }
        TRY(commit(t));return rebind();
    }
