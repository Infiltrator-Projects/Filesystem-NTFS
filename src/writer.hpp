    // A synchronous range overwrite puts new file and journal contents
    // in unowned clusters. During the metadata switch only, remember the
    // previous sectors so a returned I/O error can be undone while this
    // exclusive host is still present. Nothing here survives power loss.
    struct RangeUndo {
        struct Entry {
            static void* operator new(size_t,void*p)noexcept{return p;}
            Entry*prior;u64 at;u32 bytes;
            u8*data(){return (u8*)(this+1);}
        };
        const Media&media;
        Entry*last=nullptr;
        explicit RangeUndo(const Media&m):media(m){}
        ~RangeUndo(){
            while(last){
                auto item=last;last=item->prior;
                media.h.release(media.h.context,item);
            }
        }
        RangeUndo(const RangeUndo&)=delete;
        RangeUndo&operator=(const RangeUndo&)=delete;
        int capture(u64 at,u32 bytes){
            const auto&host=media.h;
            const u32 sector=host.logical_sector_bytes;
            if(at>host.volume_bytes||bytes>host.volume_bytes-at)return invalid;
            const auto first=at-at%sector;
            const auto span=align(at-first+bytes,sector);
            if(!span||span>UINT32_MAX||span>host.volume_bytes-first)return unsupported;
            auto storage=host.allocate(host.context,sizeof(Entry)+span);
            if(!storage)return nomem;
            auto item=new(storage)Entry{last,first,u32(span)};
            int rc=media.read(first,item->data(),item->bytes);
            if(rc){host.release(host.context,item);return rc;}
            last=item;return ok;
        }
        int restore()const{
            // Flush in reverse order, including overlapping sectors, so
            // overlapping writes restore the original sector contents.
            // A second I/O failure stops the rollback immediately.
            for(auto item=last;item;item=item->prior){
                TRY(media.write(item->at,item->data(),item->bytes));
                TRY(media.flush());
                TRY(media.verify(item->at,item->data(),item->bytes));
            }
            return ok;
        }
    };
    RangeUndo*range_undo=nullptr;
    int write(u64 at,const void*src,u32 size)const{
        if(range_undo&&size)TRY(range_undo->capture(at,size));
        return Media::write(at,src,size);
    }
    int save(u32 i,u8*record){
        if(i>=count||r16(record+4)!=(short_record(i)?42:48))return corrupt;
        Buffer disk;TRY(disk.alloc(h,g.R,false));memcpy(disk.p,record,g.R);
        // Use the preceding update sequence even if this record was rebuilt.
        const u32 before=r16(rec(i)+4);
        if(before>=8&&before<=508)w16(disk.p+r16(disk.p+4),r16(rec(i)+before));
        protect(disk.p);
        TRY(transfer(attr(rec(0),stream),u64(i)*g.R,disk.p,g.R,true));
        if(i<mirror_live_slots())TRY(write(g.mirror*g.C+u64(i)*g.R,disk.p,g.R));
        TRY(decode_file(disk.p,g.R,i));
        memcpy(rec(i),disk.p,g.R);return ok;
    }
    int set_dirty(bool value){
        Attr a=attr(rec(3),volinfo);
        w16(a.value()+10,(r16(a.value()+10)&~1u)|u16(value));TRY(save(3,rec(3)));return flush();
    }
    int store_map(u8*map){
        TRY(transfer(attr(rec(6),stream),0,map,bitmap.size,true));
        memcpy(bitmap.p,map,bitmap.size);return ok;
    }
    struct EditSet {
        Buffer map,retired,changes,mft_bits,parents;
        // A range belongs to the first staged FILE in this edit only.
        u64 range_start=0,range_bytes=0;
        bool range_mixed=false;
        u32 displaced_id=UINT32_MAX;
        Attr displaced_name{};
        bool repacked_parent=false,undo_metadata=false;
        u32 new_sd=0;u8 new_owner[68]{};
        u32 n=0,stride=0,highest=0;
        // Keep all parental indexes of the same file in one transaction.
        // A single allocation keeps earlier record pointers stable.
        int prepare(const Volume&v,u32 capacity=1){
            TRY(map.alloc(v.h,v.bitmap.size,false));memcpy(map.p,v.bitmap.p,map.size);
            TRY(retired.alloc(v.h,map.size));TRY(mft_bits.alloc(v.h,v.used.size,false));
            memcpy(mft_bits.p,v.used.p,v.used.size);
            stride=v.g.R+8;return changes.alloc(v.h,u64(capacity)*stride);
        }
        // Keep caller-held pointers to the child's records stable
        // while adding a parent with an external attribute list.
        int reserve_parent(const Volume&v,u32 count){
            u64 want=u64(n+count)*stride;
            if(want<=changes.size+parents.size)return ok;
            Buffer more;TRY(more.alloc(v.h,want-changes.size));
            if(parents.size)memcpy(more.p,parents.p,parents.size);
            parents.reset();parents.owner=&v.h;parents.p=more.p;parents.size=more.size;
            more.p=nullptr;return ok;
        }
        u8*slot(u32 j)const{
            const u64 offset=u64(j)*stride;
            return offset<changes.size?changes.p+offset:parents.p+(offset-changes.size);
        }
        u32 id(u32 j)const{return r32(slot(j));}
        u8*record(u32 j)const{return slot(j)+8;}
        bool has(u32 i)const{
            if(i>highest)return false;
            for(u32 j=0;j<n;j++)if(id(j)==i)return true;
            return false;
        }
        int add(Volume&v,u32 i){
            if(i>=v.count||has(i))return corrupt;
            if(u64(n+1)*stride>changes.size+parents.size)return full;
            highest=max(highest,i);w32(slot(n++),i);return ok;
        }
    };
    // A rebuilt system index owns fresh pages. Retire its superseded
    // continuation FILEs together with the base and its new list. Reserve
    // capacity before any builder retains an address into the edit.
    int fold_system(EditSet&t,u32 id,bool replace_sds=false){
        if(!listed(id)||!has_system_tail(id))return ok;
        if(id!=5&&id!=11&&id!=9)return unsupported;
        const auto span=range(id);u32 count_parts=0;
        for(u32 j=0;j<span.count;j++){
            auto a=member(span.at+j);if(!low(a))continue;
            if(!system_tail(id,a)||(!replace_sds&&a.type()==stream))return unsupported;
            ++count_parts;
        }
        const u32 spare=(t.changes.size+t.parents.size)/t.stride-t.n;
        TRY(t.reserve_parent(*this,count_parts+max(1,spare)));
        for(u32 j=0;j<span.count;j++){
            auto a=member(span.at+j);if(!low(a))continue;
            const u32 slot=owner(a);
            if(!bit(t.mft_bits.p,slot)){
                if(!t.has(slot))return corrupt;
                continue;
            }
            TRY(t.add(*this,slot));const u16 seq=r16(rec(slot)+16);
            build_record(t.record(t.n-1),slot,seq==65535?1:seq+1,0,0);
            mark(t.mft_bits.p,slot,false);
        }
        t.undo_metadata=true;
        return ok;
    }
    // A list may index attributes held entirely in their base
    // FILE. Rebuilding that FILE assigns new instance numbers. Generate
    // the list from those final instances, then put it after STANDARD.
    int system_list(Builder&b,u32 id,EditSet*t=nullptr){
        if(!listed(id))return ok;
        if(id!=3&&id!=5&&id!=9&&id!=11)return unsupported;
        const auto first=attr(b.r,standard);
        if(!first||first.p!=b.r+r16(b.r+20)||attr(b.r,attrlist))return corrupt;
        const u32 used=r32(b.r+24);
        u32 bytes=0;
        TRY(visit(b.r,g.R,[&](Attr a){bytes+=list_slot(a);return low(a)?unsupported:ok;}));
        if(t)TRY(retire(attr(rec(id),attrlist),t->retired.p));
        Buffer image;TRY(image.alloc(h,bytes));
        auto p=image.p;
        TRY(visit(b.r,g.R,[&](Attr a){
            w32(p,a.type());w16(p+4,list_slot(a));p[6]=a.p[9];p[7]=26;
            w64(p+16,reference(b.r));w16(p+24,r16(a.p+14));
            if(p[6])memcpy(p+26,a.p+r16(a.p+10),p[6]*2);
            p+=list_slot(a);return ok;
        }));
        if(used+24+bytes<=g.R)TRY(b.local(attrlist,image.p,bytes));
        else if(t)TRY(stage_bytes(*t,b,attrlist,"",image.p,bytes));
        else return full;
        // Move the newly encoded attribute ahead of the names. The
        // FILE references and instance numbers are already final.
        const u32 n=r32(b.r+24)-used;
        Buffer saved;TRY(saved.alloc(h,n,false));memcpy(saved.p,b.r+used-8,n);
        auto at=first.p+r32(first.p+4);
        memmove(at+n,at,b.r+used-8-at);memcpy(at,saved.p,n);return ok;
    }
    u64 take(u8*map,u64 count,u64 gap=0)const{
        if(!count||count+gap>g.clusters)return 0;
        const u64 needed=count+gap;
        for(u64 first=1;first<=g.clusters-needed;){
            u64 n=0;while(n<needed&&!bit(map,first+n))++n;
            if(n==needed){
                for(u64 j=0;j<n;j++)mark(map,first+j,true);
                return first;
            }
            first+=n+1;
        }
        return 0;
    }
    int retire(Attr a,u8*released,u64 skip=0)const{
        if(!a||!a.remote())return ok;
        return file_runs(a,[&](u64 v,u64 l,u64 n,bool hole){
            if(hole)return a.mapped()?ok:unsupported;
            for(u64 j=0;j<n;j++)if(v+j>=skip)mark(released,l+j,true);
            return ok;
        });
    }
    int commit(EditSet&t,bool erase=false,bool control=false){
        if(!control){TRY(quota_edit(t));TRY(journal_edit(t));}
        if(cancelled(h))return busy;
        TRY(flush());failed=true;
        if(t.range_bytes||t.undo_metadata){
            RangeUndo undo(*this);
            range_undo=&undo;
            int rc=publish_metadata(t,erase);
            range_undo=nullptr;
            if(rc){
                // The in-memory view can be stale even on a full restore.
                // Return the failure and require a fresh mount.
                if(undo.restore())return io;
                return rc;
            }
        }else TRY(publish_metadata(t,erase));
        failed=false;recount();return t.repacked_parent?rebind():ok;
    }
    int publish_metadata(EditSet&t,bool erase){
        TRY(set_dirty(true));
        TRY(store_map(t.map.p));TRY(flush());
        for(u32 i=0;i<t.n;i++)TRY(save(t.id(i),t.record(i)));
        if(!same(used.p,t.mft_bits.p,used.size)){
            TRY(transfer(logical_attr(0,bits),0,t.mft_bits.p,used.size,true));
            memcpy(used.p,t.mft_bits.p,used.size);
        }
        TRY(flush());
        if(erase){
            // A conversion to EFS must not release its previous plain
            // clusters until the new metadata is durable and the old
            // allocation has been cleared.
            Buffer zero;TRY(zero.alloc(h,g.C));
            for(u64 i=1;i<g.clusters;i++)if(bit(t.retired.p,i))
                TRY(write(i*g.C,zero.p,g.C));
            TRY(flush());
        }
        for(size_t i=0;i<t.map.size;i++)t.map.p[i]&=~t.retired.p[i];
        TRY(store_map(t.map.p));TRY(flush());return set_dirty(false);
    }
    int parent_edit(EditSet&t,u32 parent,u32 omit,u8*replacement,bool system=false,u32 discard=UINT32_MAX,Attr displaced={},Attr alias={}){
        if(parent!=5&&!user_record(parent)&&!(system&&parent==11&&!nt4))return denied;
        if(!nt4&&logical_attr(parent,reparse))return unsupported;
        if(!(r16(rec(parent)+22)&2))return invalid;
        Keys keys;
        TRY(keys.buf.alloc(h,min(4096,u64(count)+2)*sizeof(Key),false));
        TRY(entries(parent,[&](u32 child,const u8*fn){
            if(child==omit)return ok;
            if(child==discard){
                // Omit just the selected link. Other names of this
                // same destination FILE may be in this very index.
                auto matches=[&](Attr a){
                    return a&&fn[65]==a.value()[65]&&fn[64]==a.value()[64]&&
                        same(fn+66,a.value()+66,2u*fn[64]);
                };
                if(matches(displaced)||matches(alias))return ok;
            }
            return insert(keys,reference(rec(child)),fn);
        }));
        if(replacement){
            // Reinsert every remaining name in this parent, even when
            // two or more directory entries share one FILE reference.
            const u64 base=r64(replacement+32)?r64(replacement+32):reference(replacement);
            auto names=[&](Attr a){
                if(a.type()!=filename)return ok;
                if(!valid_name(a))return corrupt;
                if(r64(a.value())!=reference(rec(parent)))return ok;
                return insert(keys,base,a.value());
            };
            TRY(visit(replacement,g.R,names));
            for(u32 j=0;j<t.n;j++){
                auto other=t.record(j);
                if(other!=replacement&&(r64(other+32)==base||reference(other)==base))
                    TRY(visit(other,g.R,names));
            }
        }
        auto old=rec(parent);
        bool split=listed(parent)&&user_record(parent);
        if(!split&&user_record(parent))TRY(visit(old,g.R,[&](Attr a){
            if(a.type()==stream)split=true;
            return ok;
        }));
        // Each directory stores its own index geometry. Restore the
        // default for the next edit, including a cross-directory move.
        auto old_index=logical_attr(parent,rootkey,"$I30");
        if(!old_index||old_index.remote()||old_index.size()<32)return corrupt;
        RestorePage restore_page{directory_page,directory_page};
        directory_page=r32(old_index.value()+8);
        if(!power(directory_page)||directory_page<512||directory_page>65536)return corrupt;
        if(split)return parent_list(t,parent,keys);
        if(parent==5||parent==11)TRY(fold_system(t,parent));
        TRY(t.add(*this,parent));
        auto b=build_record(t.record(t.n-1),parent,r16(old+16),r16(old+22),r16(old+18));
        TRY(visit(old,g.R,[&](Attr a){
            if(a.type()==attrlist)return ok;
            if(a.named("$I30")&&(a.type()==rootkey||a.type()==indexdata||a.type()==bits))return retire(a,t.retired.p);
            if(a.type()>=rootkey&&a.type()<=bits)return unsupported;
            return a.type()>bits?ok:b.copy(a);
        }));
        Buffer pages;u32 blocks;
        TRY(index(b,keys,pages,blocks,parent==5));
        // The directory index carries the native inheritance flags.
        w16(attr(b.r,rootkey,"$I30").p+12,r16(old_index.p+12));
        if(blocks)TRY(stage_index(t,b,pages,blocks));
        // Native Windows roots can carry a $TXF_DATA utility stream
        // after $I30. Keep later attributes in their original sort order.
        TRY(visit(old,g.R,[&](Attr a){
            return a.type()>bits?b.copy(a):ok;
        }));
        if(listed(parent))t.repacked_parent=true;
        return system_list(b,parent,&t);
    }
#include "pack.hpp"
    // Page VCNs describe the logical byte stream. Stage physical runs
    // in that same order, including a padded final cluster on large media.
    int stage_bitmap(EditSet&t,Builder&b,u32 blocks,const char*name){
        Buffer buf;TRY(make_index_map(buf,blocks));
        if(buf.size<=g.R/3&&!b.local(bits,buf.p,buf.size,name))return ok;
        return stage_bytes(t,b,bits,name,buf.p,buf.size);
    }
    int stage_index(EditSet&t,Builder&b,const Buffer&pages,u32 blocks){
        if(!blocks||pages.size!=align(u64(blocks)*directory_page,g.C))return corrupt;
        Spans runs;TRY(runs.init(h));
        TRY(allocate_runs(t.map.p,pages.size/g.C,runs));
        TRY(b.remote(indexdata,u64(blocks)*directory_page,g.C,runs.list,runs.count,"$I30"));
        TRY(stage_bitmap(t,b,blocks,"$I30"));
        u64 pos=0;
        for(u32 k=0;k<runs.count;k++){
            if(cancelled(h))return busy;
            const auto &run=runs.list[k];
            const u64 offset=run.at*g.C,size=run.count*g.C;
            if(!run.at||size>pages.size-pos)return corrupt;
            TRY(write(offset,pages.p+pos,size));TRY(verify(offset,pages.p+pos,size));
            pos+=size;
        }
        return pos==pages.size?ok:corrupt;
    }
    // Preserve complete prefix runs. Replace the modified suffix in free
    // clusters, including explicit zeroes on extension and in tail slack.
    int payload(EditSet&t,Builder&b,Attr old,u64 bytes,const Change&ch,
                const char*name="",u32 trailing=0,int encoding=-1){
        if(old&&r16(old.p+12)&&!old.mapped())return unsupported;
        if(encoding<0)encoding=old?r16(old.p+12):0;
        if(bytes>h.volume_bytes&&encoding!=0x8000)return invalid;
        if(encoding==0x8000){
            if(!old)return unsupported;
            if(old.sparse())return sparse_payload(t,b,old,bytes,ch,name);
            if(bytes!=old.size()||ch.count)return invalid;
            return make_sparse(t,b,old,name);
        }
        if(encoding==1)return compressed_payload(t,b,old,bytes,ch,name);
        if(encoding)return unsupported;
        const bool reserve=ch.op==Edit::reserve;
        const u64 keep=old?min(old.size(),bytes):0;
        const bool dense=old&&old.remote()&&!old.mapped();
        if(dense&&ch.op==Edit::zero)return zero_dense(t,b,old,ch,name);
        const u64 existing=dense?r64(old.p+40):0;
        const bool held=dense&&existing>align(old.size(),g.C)&&bytes>=old.size();
        const u64 space=reserve?ch.offset:held?max(bytes,existing):bytes;
        if(space>h.volume_bytes)return full;
        Buffer buf;TRY(buf.alloc(h,max(g.C,g.R)));
        auto fill=[&](u64 off,u32 n){
            memset(buf.p,0,n);
            if(off<keep)TRY(transfer(old,off,buf.p,min(keep-off,n)));
            ch.apply(buf.p,off,off+n);
            return ok;
        };
        u8 utf[510];u32 units;TRY(encode(name,utf,255,units));
        if(space==bytes&&bytes<=g.R && r32(b.r+24)+align(24+2*units,8)+align(bytes,8)+trailing<=g.R){
            TRY(fill(0,bytes));TRY(retire(old,t.retired.p));return b.local(stream,buf.p,bytes,name);
        }
        if(!space)return full;
        const u64 blocks=ceildiv(space,g.C);
        // Reservation does not publish bytes past EOF. Retain the existing
        // mappings, even when the old valid-data length was shorter.
        // A later extension can reuse the hidden suffix without a second
        // allocation. Zero the gap and final slack before publishing it.
        const bool reuse=held&&!reserve&&ch.offset>=old.size()&&old.initial()==old.size();
        const u64 prefix=!dense?0:reserve?min(blocks,existing/g.C):min(min(ch.offset,keep),old.initial())/g.C;
        const u64 retain=reuse?min(blocks,existing/g.C):prefix;
        Spans runs;TRY(runs.init(h));
        if(retain){
            TRY(file_runs(old,[&](u64 v,u64 l,u64 blocks,bool hole){
                if(hole)return unsupported;
                return v<retain?runs.append(l,min(blocks,retain-v)):ok;
            }));
        }
        TRY(retire(old,t.retired.p,retain));
        TRY(allocate_runs(t.map.p,blocks-retain,runs));
        auto fresh=b.r+r32(b.r+24)-8;
        TRY(b.remote(stream,bytes,g.C,runs.list,runs.count,name));
        if(reserve)w64(fresh+56,min(bytes,old.initial()));
        u64 logical=0;
        for(u32 r=0;r<runs.count;r++){
            const auto&run=runs.list[r];
            const u64 skip=logical<prefix?min(prefix-logical,run.count):0;
            for(u64 k=skip;k<run.count;k++){
                if(cancelled(h))return busy;
                const auto start=(logical+k)*g.C,pos=(run.at+k)*g.C;
                if(reuse&&logical+k<retain){
                    const auto lo=max(start,old.size()),hi=min(start+g.C,bytes);
                    if(lo>=hi)continue;
                    TRY(fill(start,g.C));
                    TRY(write(pos+lo-start,buf.p+(lo-start),hi-lo));
                    TRY(verify(pos+lo-start,buf.p+(lo-start),hi-lo));
                }else{
                    TRY(fill(start,g.C));TRY(write(pos,buf.p,g.C));
                    if(reserve)TRY(verify(pos,buf.p,g.C));
                }
            }
            logical+=run.count;
        }
        return ok;
    }
    int editable_name(const char*name)const{
        if(!*name||name[0]=='$')return invalid;
        if(creation.posix_names){
            if(equal(name,".")||equal(name,".."))return invalid;
            u8 raw[510];u32 units;return encode(name,raw,255,units);
        }
        if(name[len(name)-1]==' '||name[len(name)-1]=='.')return invalid;
        for(auto*p=name;*p;p++){
            if(u8(*p)<32)return invalid;
            for(const char*s=":*?\"<>|\\";*s;s++)if(*p==*s)return invalid;
        }
        u8 dummy[510];u32 units;
        return encode(name,dummy,255,units);
    }
    // A fixed-length write cannot change allocation. Audit the entire runlist
    // before entering the dirty state. Data writes themselves are not atomic.
    int overwrite(u32 i,Attr data,const Change&ch,u64 when){
        TRY(file_runs(data,[](u64,u64,u64,bool hole){return hole?unsupported:ok;}));
        if(cancelled(h))return busy;
        failed=true;TRY(set_dirty(true));
        TRY(transfer(data,ch.offset,const_cast<void*>(ch.data),ch.count,true));
        if(h.realtime_ns){
            auto si=attr(rec(i),standard).value();
            w64(si+8,when);w64(si+16,when);TRY(save(i,rec(i)));
        }
        TRY(flush());TRY(set_dirty(false));failed=false;return ok;
    }
    // Fixed-size writes keep list entries, instance IDs and VCNs stable.
    // A resident stream can live in a different FILE from its timestamps.
    int listed_write(u32 id,Attr a,const Change&ch){
        if(!a||r16(a.p+12)||ch.op!=Edit::write||ch.offset>a.initial()||
           ch.count>a.initial()-ch.offset)return unsupported;
        if(!ch.count)return ok;
        const u64 when=stamp(h);
        if(a.remote())return overwrite(id,a,ch,when);
        const auto actual=owner(a);
        if(cancelled(h))return busy;
        failed=true;TRY(set_dirty(true));
        memcpy(a.value()+ch.offset,ch.data,ch.count);
        if(h.realtime_ns){
            auto si=attr(rec(id),standard).value();
            w64(si+8,when);w64(si+16,when);
        }
        TRY(save(actual,rec(actual)));
        if(actual!=id&&h.realtime_ns)TRY(save(id,rec(id)));
        TRY(flush());TRY(set_dirty(false));failed=false;return ok;
    }
    int check_destination(u32 parent,const char*name)const{
        if(!nt4&&reserved_ref(parent))return denied;
        u8 x[510]{};u32 n;TRY(encode(name,x,255,n));
        if((creation.win32_names||creation.page)&&device_stem(x,n))return invalid;
        if(parent!=5)return ok;
        constexpr char reserved[]="hiberfil.sys";
        u8 y[sizeof(reserved)*2];u32 m;
        TRY(encode(reserved,y,sizeof reserved,m));
        return compare(x,n,y,m)==0?denied:ok;
    }
    static bool valid_name(Attr a){
        return a&&!a.remote()&&a.size()>=68&&a.size()==66+2u*a.value()[64]&&a.value()[65]<=3;
    }
    // Resolve the actual link by both parent and indexed name. A DOS
    // alias is not a separate user-created link.
    int select_name(u32 id,u32 parent,const char*name,Attr&selected)const{
        u8 utf[510];u32 units;TRY(encode(name,utf,255,units));
        auto p=rec(id);u32 links=0;
        Attr fallback{};bool ambiguous=false;
        TRY(logical_visit(id,[&](Attr a){
            if(a.type()!=filename)return ok;
            if(!valid_name(a))return corrupt;
            const auto fn=a.value();
            const u64 key=r64(fn),index=key&0xffffffffffffULL;
            if(!active(index)||reference(rec(index))!=key||!(r16(rec(index)+22)&2))return corrupt;
            ++links;
            if(index!=parent||fn[64]!=units)return ok;
            if(same(fn+66,utf,2*units)){
                if(selected)return corrupt;
                selected=a;
            }else if(!exact_required(parent,id,fn)&&!compare(fn+66,units,utf,units)){
                if(fallback)ambiguous=true;
                fallback=a;
            }
            return ok;
        }));
        if(!selected){
            if(ambiguous)return unsupported;
            selected=fallback;
        }
        if(!selected||links!=r16(p+18))return corrupt;
        return ok;
    }
    // A Win32 and a DOS FILE_NAME in the same parent can describe one
    // link. Verify both sides against the parent index before removing
    // either. Multiple possible partners cannot safely be paired by case
    // conversion, timestamp or a guessed short-name suffix.
    int alias_partner(u32 id,u32 parent,Attr selected,Attr&partner)const{
        const auto kind=selected.value()[65];
        if(kind!=1&&kind!=2)return ok;
        u32 normal=0,dos=0;
        TRY(logical_visit(id,[&](Attr a){
            if(a.type()!=filename||r64(a.value())!=reference(rec(parent)))return ok;
            if(a.value()[65]==1)++normal;
            if(a.value()[65]==2)++dos;
            if(a.value()[65]==3-kind)partner=a;
            return ok;
        }));
        if(!dos&&kind==1)return ok;
        if(normal!=1||dos!=1||!partner)return unsupported;
        u32 matched=0;
        TRY(entries(parent,[&](u32 child,const u8*fn){
            if(child!=id||(fn[65]!=1&&fn[65]!=2))return ok;
            const auto item=fn[65]==kind?selected:partner;
            const u32 tag=1u<<fn[65];
            if((matched&tag)||r64(fn)!=reference(rec(parent))||
               fn[64]!=item.value()[64]||!same(fn+66,item.value()+66,2*fn[64]))return corrupt;
            matched|=tag;return ok;
        }));
        return matched==6?ok:corrupt;
    }
    int refresh_names(EditSet&t,u32 id,u8*record){
        return visit(record,g.R,[&](Attr a){
            if(a.type()!=filename)return ok;
            if(!valid_name(a))return corrupt;
            const u64 index=r64(a.value())&0xffffffffffffULL;
            if(!active(index)||reference(rec(index))!=r64(a.value()))return corrupt;
            if(t.has(index))return id==index?corrupt:ok;
            return parent_edit(t,index,id,record);
        });
    }
    bool parent_needs_slots=false;
    int change(const Change&ch,u64 open_ref=0){
        UsnScope reason(usn_reason,ch.op==Edit::rename?0x1000:
            (ch.op==Edit::hardlink||ch.op==Edit::unlink)?0x10000:
            ch.op==Edit::reserve?0x800:1);
        for(;;){
            parent_needs_slots=false;
            int rc=change_once(ch,open_ref);
            if(rc!=full||!parent_needs_slots||failed)return rc;
            // Discard the unswitched plan before MFT growth invalidates
            // its record pointers. Then resolve both parents afresh.
            if(cancelled(h))return busy;
            TRY(grow_mft());
        }
    }
    int change_once(const Change&ch,u64 open_ref){
        u32 parent,i;char name[768];
        if(open_ref){
            if(ch.op!=Edit::write&&ch.op!=Edit::shrink&&ch.op!=Edit::unlink)return invalid;
            TRY(reference_name(open_ref,parent,name));
        }else TRY(resolve(ch.path,parent,name));
        TRY(editable_name(name));TRY(prepare_writer());
        int status=lookup(parent,name,i);
        if(open_ref&&!status&&reference(rec(i))!=open_ref)return missing;
        if(!open_ref&&!status){
            if(delete_pending(i))return busy;
            if((ch.op==Edit::rename||ch.op==Edit::unlink)&&conflicts(i,4))return busy;
            if((ch.op==Edit::write||ch.op==Edit::shrink||ch.op==Edit::reserve||ch.op==Edit::zero)
                &&conflicts(i,2))return busy;
        }
        bool inherit_efs=false,inherit_compression=false;
        if(ch.op==Edit::create){
            if(nt4&&ch.to)return unsupported;
            TRY(check_destination(parent,name));
            if(!status)return exists;
            if(status!=missing)return status;
            if(ch.offset!=dir&&ch.offset!=file)return unsupported;
            auto parent_info=attr(rec(parent),standard);
            if(!parent_info||parent_info.remote()||parent_info.size()<36)return corrupt;
            const u32 parent_flags=r32(parent_info.value()+32);
            inherit_efs=parent_flags&encrypted;
            inherit_compression=!ch.to&&(parent_flags&0x800);
            if(inherit_compression){
                auto index=logical_attr(parent,rootkey,"$I30");
                if(g.C>4096||!index||index.remote()||r16(index.p+12)!=1)return unsupported;
            }
            if(inherit_efs){
                if(ch.to||(parent_flags&0xe00))return unsupported;
                if(h.structure_bytes<IFS_FS_HOST_V2_CREDENTIAL_BYTES||!h.credential)return denied;
                if(!EfsCipher::available())return unsupported;
            }
            // Keep the reserved system records for the mounted revision.
            for(i=first_user;i<count&&active(i);i++){}
            if(i==count){TRY(grow_mft());}
            TRY(load_through(i+1));
        }else{
            if(status)return status;
            if(!user_record(i)||!r16(rec(i)+18)||r64(rec(i)+32))return unsupported;
            Attr si=attr(rec(i),standard);
            if(!si||si.remote()||si.size()<36)return corrupt;
            if(r32(si.value()+32)&1)return unsupported;
            if(creation.resident_log&&(ch.op==Edit::write||ch.op==Edit::shrink))
                return log_stream_change(i,logical_attr(i,stream),ch.offset,ch.data,ch.count,
                                    nullptr,false,ch.op==Edit::shrink);
            if(r32(si.value()+32)&encrypted){
                if(ch.op==Edit::write||ch.op==Edit::shrink){
                    auto a=logical_attr(i,stream);if(!a)return corrupt;
                    return edit_efs(i,ch,false,true,a);
                }
                if((r16(rec(i)+22)&2)&&(ch.op!=Edit::unlink&&ch.op!=Edit::rename))return unsupported;
            }
            if(r32(si.value()+32)&0x400){
                if(ch.op!=Edit::unlink&&ch.op!=Edit::rename)return unsupported;
                if(listed(i)||r16(rec(i)+18)!=1)return unsupported;
                Buffer raw;TRY(current_point(i,raw));
            }else if(!nt4&&attr(rec(i),reparse))return corrupt;
            if(ch.op==Edit::reserve||ch.op==Edit::zero){
                if(r16(rec(i)+22)&2)return invalid;
                Attr value=logical_attr(i,stream);
                if(!value||(r32(si.value()+32)&encrypted))return unsupported;
                if(ch.op==Edit::reserve){
                    if(r16(value.p+12))return unsupported;
                    if(ch.offset>h.volume_bytes)return full;
                    if(value.remote()&&ch.offset>=value.size()&&align(ch.offset,g.C)==r64(value.p+40))return ok;
                }else if(ch.offset>=value.initial()||ch.offset==ch.until)return ok;
            }
            if(listed(i)&&(ch.op==Edit::write||ch.op==Edit::shrink||ch.op==Edit::reserve||ch.op==Edit::zero)){
                if(r16(rec(i)+22)&2)return unsupported;
                Attr a=logical_attr(i,stream);if(!a)return unsupported;
                if(!journal_slot&&ch.op==Edit::write&&!r16(a.p+12)&&ch.offset+ch.count<=a.initial())
                    return listed_write(i,a,ch);
                return expand_stream(i,"",ch,false);
            }
        }
        const bool creating=ch.op==Edit::create;
        const bool directory=creating?ch.offset==dir:bool(r16(rec(i)+22)&2);
        const bool link=ch.op==Edit::hardlink;
        const u32 links=creating?1:r16(rec(i)+18);
        if(link&&(directory||links>=1024))return denied;
        if(!creating&&links>1024)return corrupt;
        Attr selected,partner;
        if(!creating)TRY(select_name(i,parent,name,selected));
        if(ch.op==Edit::rename||ch.op==Edit::unlink)
            TRY(alias_partner(i,parent,selected,partner));
        const u32 pair=partner?1:0;
        if(!creating&&directory&&links!=1+pair)return unsupported;
        if(ch.op==Edit::unlink&&!open_ref&&creation.share_delete&&handles){
            const auto ref=reference(rec(i));
            for(auto f=*handles;f;f=f->next)if(f->ref==ref){
                if(directory||f->directory)return busy;
                // Removing a different hard link is immediately safe.
                // A paired DOS alias belongs to the same directory link.
                if(links==1+pair){
                    for(auto other=*handles;other;other=other->next)
                        if(other->ref==ref)other->pending=true;
                    return ok;
                }
                break;
            }
        }
        u32 dest_parent=parent,discard=UINT32_MAX,retained=0;
        Attr displaced{},alias{};
        if(ch.op==Edit::rename||link){
            TRY(resolve(ch.to,dest_parent,name,directory?i:0));TRY(editable_name(name));
            TRY(check_destination(dest_parent,name));
            u32 other;int rc=lookup(dest_parent,name,other);
            if(!rc&&other!=i&&!link&&creation.rename_replace){
                // Keep a multiply linked target alive under its other
                // names. Only final retirement requires a closed FILE.
                if(directory||creation.page||!user_record(other)||
                   (!nt4&&logical_attr(i,reparse)))return unsupported;
                auto victim=rec(other);
                if(r64(victim+32)||!r16(victim+18)||r16(victim+18)>1024||r16(victim+22)!=1||
                   (!nt4&&logical_attr(other,reparse)))return unsupported;
                auto si=attr(victim,standard);
                if(!si||si.remote()||si.size()<36||!logical_attr(other,stream))return corrupt;
                if(r32(si.value()+32)&(encrypted|0x407))return denied;
                TRY(select_name(other,dest_parent,name,displaced));
                if(displaced.value()[65]==2)return unsupported;
                TRY(alias_partner(other,dest_parent,displaced,alias));
                retained=r16(victim+18)-1-u32(bool(alias));
                if(delete_pending(other)||conflicts(other,4))return busy;
                if(handles&&(!retained||!creation.share_delete))
                    for(auto f=*handles;f;f=f->next)if(f->ref==reference(victim))return busy;
                discard=other;
            }else if(!rc){
                if(link||i!=other||dest_parent!=parent)return exists;
                Attr existing;TRY(select_name(i,dest_parent,name,existing));
                if(existing.p!=selected.p)return exists;
                if(equal(ch.path,ch.to))return ok;
            }else if(rc!=missing)return rc;
        }
        if(directory&&!creating&&ch.op!=Edit::rename){
            if(ch.op!=Edit::unlink)return invalid;
            TRY(entries(i,[](u32,const u8*){return busy;}));
        }
        auto p=rec(i);
        ShortName generated;
        if(creating||link||ch.op==Edit::rename)
            TRY(generate_short(dest_parent,name,i,creating,link,selected,partner,generated));
        if(!creating&&(listed(i)||(discard!=UINT32_MAX&&(listed(discard)||tracking||journal_slot||
           (!nt4&&logical_attr(discard,object_id))))||(link&&r32(p+24)+align(90+2*len(name),8)+
            (generated.paired()?120:0)>g.R)))
            return change_names(ch,i,selected,partner,parent,dest_parent,name,generated,discard,displaced,alias);
        const u16 sequence=r16(p+16)?r16(p+16):1;
        const u64 when=stamp(h);
        if(ch.op==Edit::write){
            auto a=attr(p,stream);
            if(!a||(r16(a.p+12)&&!a.mapped()))return unsupported;
            if(!ch.count)return ok;
            if(!journal_slot&&a.remote()&&!r16(a.p+12)&&a.initial()==a.size()&&ch.offset+ch.count<=a.size())
                return overwrite(i,a,ch,when);
        }
        EditSet t;TRY(t.prepare(*this,3+links+u32(creating)));TRY(t.add(*this,i));
        if(journal_slot&&ch.op==Edit::write&&logical_attr(journal_slot,stream,"$Info")){
            Journal j;TRY(load_journal(journal_slot,j));TRY(editable_journal(journal_slot,j,true));
            auto a=attr(p,stream);
            if(!a||!a.remote()||r16(a.p+12)||a.initial()!=a.size()||a.size()<r64(j.info.value()+8)||
               ch.offset>a.size()||ch.count>INT64_MAX-ch.offset||links!=1)
                return unsupported;
            // The range starts at the first touched unit even when the
            // same request changes the end of the stream.
            const u64 unit=r64(j.info.value()+16);
            const u64 end=align(ch.offset+ch.count,unit);
            if(end>INT64_MAX||end<=ch.offset)return unsupported;
            t.range_start=(ch.offset/unit)*unit;t.range_bytes=end-t.range_start;
            t.range_mixed=ch.offset<a.size()&&ch.count>a.size()-ch.offset;
        }
        if(ch.op==Edit::unlink&&links==1+pair){
            TRY(forget_object(t,i));
            if(auto rp=attr(p,reparse);rp&&!nt4){
                u8 tag[4];TRY(transfer(rp,0,tag,4));
                TRY(reparse_key(t,reference(p),r32(tag),true));
            }
            TRY(visit(p,g.R,[&](Attr a){return retire(a,t.retired.p);}));
            TRY(parent_edit(t,parent,i,nullptr));
            build_record(t.record(0),i,sequence==65535?1:sequence+1,0,0);
            mark(t.mft_bits.p,i,false);
            return commit(t);
        }
        const u16 remaining=links+u32(link)-u32(ch.op==Edit::unlink)-pair+u32(generated.paired());
        if(remaining>1024)return denied;
        auto b=build_record(t.record(0),i,sequence,creating?(directory?3:1):r16(p+22),remaining);
        u32 child_sid=257;
        if(creating){
            // Bind the fresh wrapped key to the new FILE sequence before
            // creating any name. There is no intermediate plain file.
            Buffer envelope;
            if(inherit_efs){
                EfsCipher temporary;
                TRY(efs_key(i,true,temporary,&envelope,reference(b.r)));
            }
            Buffer descriptor;u32 length=0;
            TRY(inherit_security(t,parent,directory,child_sid,descriptor,length));
            const u32 flags=(ch.to?0x420u:0x20u)|(inherit_efs?encrypted:0u)|(inherit_compression?0x800u:0u);
            TRY(attributes(b,when,flags,child_sid));
            if(directory&&sensitive(parent)){
                auto info=attr(b.r,standard);
                if(!info||info.remote()||info.size()!=72)return unsupported;
                w32(info.value()+40,1);
            }
            // Publish the two names in the same FILE and parent edit.
            TRY(file_name(b,reference(rec(parent)),name,directory?0x10000000|flags:flags,when,0,0,generated.space));
            if(generated.paired())TRY(generated.append(b,attr(b.r,filename).value()));
            if(nt4){
                // NT 4 stores the actual descriptor between FILE_NAME
                // and DATA/INDEX_ROOT. Never introduce a shared SID.
                if(r32(b.r+24)+24+align(length,8)+128<=g.R)
                    TRY(b.local(security,descriptor.p,length));
                else TRY(stage_bytes(t,b,security,"",descriptor.p,length));
            }
            if(directory){
                Keys empty;Buffer buf;u32 blocks;TRY(index(b,empty,buf,blocks,false));
                if(inherit_efs||inherit_compression)
                    w16(attr(b.r,rootkey,"$I30").p+12,inherit_efs?encrypted:1);
            }else if(inherit_efs){
                TRY(b.remote(stream,0,g.C,nullptr,0));
                w16(attr(b.r,stream).p+12,encrypted);
            }else{
                TRY(b.local(stream,nullptr,0));
                if(inherit_compression)w16(attr(b.r,stream).p+12,1);
            }
            if(inherit_efs)TRY(stage_bytes(t,b,utility,"$EFS",envelope.p,envelope.size));
            if(ch.to)TRY(new_link(t,b,ch.to,directory));
            mark(t.mft_bits.p,i,true);
        }else if(ch.op==Edit::rename||link||ch.op==Edit::unlink){
            TRY(visit(p,g.R,[&](Attr a){
                if(a.p==partner.p)return ok;
                if(a.p!=selected.p)return b.copy(a);
                if(ch.op==Edit::unlink)return ok;
                if(link)TRY(b.copy(a));
                u8 raw[576];memcpy(raw,a.value(),66);u32 units;
                TRY(encode(name,raw+66,255,units));
                w64(raw,reference(rec(dest_parent)));w64(raw+24,when);
                raw[64]=units;raw[65]=generated.space;
                TRY(b.local(filename,raw,66+units*2));
                return generated.paired()?generated.append(b,raw):ok;
            }));
            w64(attr(b.r,standard).value()+16,when);
            if(discard!=UINT32_MAX){
                auto victim=rec(discard);
                const auto old_sequence=r16(victim+16);
                TRY(t.add(*this,discard));
                if(retained){
                    auto kept=build_record(t.record(t.n-1),discard,old_sequence,1,retained);
                    TRY(visit(victim,g.R,[&](Attr a){
                        if(a.p==displaced.p||a.p==alias.p)return ok;
                        return kept.copy(a);
                    }));
                    w64(attr(kept.r,standard).value()+16,when);
                }else{
                    TRY(visit(victim,g.R,[&](Attr a){return retire(a,t.retired.p);}));
                    build_record(t.record(t.n-1),discard,old_sequence==65535?1:old_sequence+1,0,0);
                    mark(t.mft_bits.p,discard,false);
                }
                t.undo_metadata=true;
            }
            if(!link)TRY(parent_edit(t,parent,i,b.r,false,parent==dest_parent?discard:UINT32_MAX,displaced,alias));
            if(link||dest_parent!=parent)TRY(parent_edit(t,dest_parent,i,b.r,false,discard,displaced,alias));
            return commit(t);
        }else{
            Attr old=attr(p,stream);
            if(!old||(r16(old.p+12)&&!old.mapped()))return unsupported;
            const u64 bytes=ch.new_size(old.size());
            if(bytes>h.volume_bytes&&!old.sparse())return invalid;
            if(ch.op==Edit::shrink&&bytes==old.size())return ok;
            unsigned names=0,streams=0;
            const int built=visit(p,g.R,[&](Attr a){
                if(a.type()==filename){
                    if(!valid_name(a))return corrupt;
                    ++names;
                }
                if(a.type()==stream&&a.named("")){
                    if(++streams>1)return corrupt;
                    auto trailing=r32(p+24)-8-((a.p-p)+r32(a.p+4));
                    return payload(t,b,old,bytes,ch,"",trailing);
                }
                return b.copy(a);
            });
            if(built==full&&old.sparse()&&ceildiv(bytes,g.C)<=UINT32_MAX)
                return expand_stream(i,"",ch,false);
            if(built)return built;
            if(names!=links||streams!=1)return corrupt;
            auto si=attr(b.r,standard).value();auto fresh=attr(b.r,stream);
            w64(si+8,when);w64(si+16,when);
            TRY(visit(b.r,g.R,[&](Attr a){
                if(a.type()!=filename)return ok;
                auto fn=a.value();
                w64(fn+16,when);w64(fn+24,when);w64(fn+48,bytes);
                w64(fn+40,fresh.remote()?r64(fresh.p+(fresh.mapped()?64:40)):align(bytes,8));
                return ok;
            }));
        }
        TRY(refresh_names(t,i,b.r));
        TRY(commit(t));
        if(creating&&!nt4)inherited[directory]={reference(rec(parent)),child_sid};
        return ok;
    }
    // Grow the last segment in place. List keys describe the *first*
    // VCN of a segment and its instance, so both must stay unchanged.
    // Work in a separate decoded table until all offsets are rebound.
    int extend_mft_value(Volume&next,Attr first,u64 bytes,u8*map,u32&last_id)const{
        if(!first||!first.remote()||r16(first.p+12)||low(first)||
           first.initial()!=first.size()||bytes<first.size())return unsupported;
        Attr last=first;
        auto span=range(0);
        for(u32 j=0;j<span.count;++j){
            auto part=member(span.at+j);
            if(same_key(first,part))last=part;
        }
        last_id=owner(last);
        auto find=[&](Attr a){
            // An earlier expansion can have moved the bitmap inside a FILE.
            return attr(next.rec(owner(a)),a.type());
        };
        auto base=find(first),tail=find(last);
        if(!base||!tail||low(tail)!=low(last)||r16(tail.p+14)!=r16(last.p+14))return corrupt;
        u64 limit=r64(last.p+24)+1;
        if(limit*g.C!=r64(first.p+40))return corrupt;
        const u64 required=ceildiv(bytes,g.C);
        if(required>limit){
            u64 previous=0,end=0;
            TRY(last.runs(g.clusters,nt4,[&](u64,u64 at,u64 n,bool hole){
                if(hole)return corrupt;
                previous=at;end=at+n;return ok;
            }));
            u32 pos=r16(last.p+32);
            // runs() validated the old mapping and its terminator.
            while(last.p[pos])pos+=1+(last.p[pos]&15)+(last.p[pos]>>4);
            auto r=next.rec(last_id);
            const u32 length=r32(r+24),old=r32(tail.p+4);
            if(length>g.R||pos>=old)return corrupt;
            const u32 capacity=old+((g.R-length)&~7u);
            Buffer pairs;TRY(pairs.alloc(h,capacity));
            memcpy(pairs.p,tail.p,pos);
            while(limit<required){
                if(cancelled(h))return busy;
                u64 n=required-limit,at=0;
                // Prefer adjacent free space. Fall back to several runs
                // when no single free extent can hold the new records.
                if(end&&end<g.clusters&&n<=g.clusters-end){
                    u64 k=0;while(k<n&&!bit(map,end+k))++k;
                    if(k==n){
                        at=end;for(k=0;k<n;k++)mark(map,end+k,true);
                    }
                }
                while(!at&&n){at=take(map,n);if(!at)n/=2;}
                if(!at)return full;
                const u64 diff=at-previous;
                u32 w=1,k=1;
                while(w<8&&n>>(8*w-1))++w;
                while(k<8&&int64_t(diff)>>(8*k-1)!=(int64_t(diff)<0?-1:0))++k;
                if(pos+2+w+k>capacity)return full;
                pairs.p[pos++]=w|(k<<4);
                put(pairs.p+pos,n,w);pos+=w;
                put(pairs.p+pos,diff,k);pos+=k;
                previous=at;end=at+n;limit+=n;
            }
            u32 size=max(old,align(pos+1,8));
            if(size>capacity)return full;
            if(size>old){
                memmove(tail.p+size,tail.p+old,length-(tail.p-r)-old);
                w32(r+24,length+size-old);
            }
            memcpy(tail.p,pairs.p,size);w32(tail.p+4,size);w64(tail.p+24,limit-1);
            w64(base.p+40,limit*g.C);
        }
        w64(base.p+48,bytes);w64(base.p+56,bytes);
        return ok;
    }
    // Allocate only from the old mapped prefix. A continuation
    // must never be required to locate its own record.
    struct ListChange {Buffer data,retired,extra_keys;u64 at=0;u32 parts=0,moved_mask=0;};
    int mft_slot(Volume&next,u32&candidate,u32&tail)const{
        tail=0;
        // Prefer the native reserve, then an unallocated old FILE.
        // Never borrow an active file or a slot in the new suffix.
        while(candidate<count){
            const u32 id=candidate++;
            if(id>=16&&id<first_user)continue;
            if(!active(id)){
                if(id<first_user||reserved_ref(id))continue;
                mark(next.used.p,id,true);tail=id;break;
            }
            if(id>=16)continue;
            auto r=rec(id);
            if(r64(r+32)||r16(r+18)||r16(r+22)!=1||!r16(r+16))continue;
            bool empty=true;
            TRY(visit(r,g.R,[&](Attr a){
                if(a.remote()||a.p[9]||(a.type()!=standard&&a.type()!=security&&
                   (a.type()!=stream||a.size())))empty=false;
                return ok;
            }));
            if(empty){tail=id;break;}
        }
        return tail?ok:full;
    }
    // Build the initial list from the actual attribute instances. If
    // the base is packed, move its bitmap to a proved prefix slot. Keep
    // STANDARD_INFORMATION and the start of DATA in the base FILE.
    int first_mft_list(Volume&next,Buffer&keys,u32&candidate,ListChange&change)const{
        auto r=next.rec(0);
        auto si=attr(r,standard),data=attr(r,stream),mask=attr(r,bits);
        if(!si||si.p!=r+r16(r+20)||!data||r16(data.p+32)!=64||
           !mask||!mask.remote()||mask.p[9]||r16(mask.p+32)!=64)return unsupported;
        const u16 instance=r16(r+40);
        u32 n=0;
        TRY(visit(r,g.R,[&](Attr a){
            if(low(a)||r16(a.p+14)==instance)return unsupported;
            n+=list_slot(a);return ok;
        }));
        if(n>256*1024-32)return full;
        TRY(keys.alloc(h,n));
        u32 bytes=r32(r+24);
        if(g.R-bytes<80){
            TRY(mft_slot(next,candidate,change.moved_mask));
            const auto id=change.moved_mask;
            const u16 seq=r16(rec(id)+16);
            auto ext=build_record(next.rec(id),id,seq?seq:1,1,0);
            w64(ext.r+32,reference(r));
            TRY(ext.copy(mask));
        }
        auto key=keys.p;
        TRY(visit(r,g.R,[&](Attr a){
            const bool moved=a.p==mask.p&&change.moved_mask;
            auto target=moved?next.rec(change.moved_mask):r;
            w32(key,a.type());w16(key+4,list_slot(a));key[6]=a.p[9];key[7]=26;
            w64(key+16,reference(target));w16(key+24,moved?0:r16(a.p+14));
            if(key[6])memcpy(key+26,a.p+r16(a.p+10),2*key[6]);
            key+=list_slot(a);return ok;
        }));
        if(change.moved_mask){
            const u32 length=r32(mask.p+4);
            memmove(mask.p,mask.p+length,r+bytes-(mask.p+length));
            bytes-=length;memset(r+bytes,0,length);
        }
        if(bytes+24>g.R)return full;
        // Reserve an empty resident header. The common path below can
        // expand it or substitute a non-resident list before binding.
        auto pos=si.p+r32(si.p+4);
        memmove(pos+24,pos,r+bytes-pos);
        memset(pos,0,24);w32(pos,attrlist);w32(pos+4,24);w16(pos+10,24);
        w16(pos+14,instance);w16(pos+20,24);w16(r+40,instance+1);w32(r+24,bytes+24);
        return ok;
    }
    int append_mft_segment(Volume&next,u64 bytes,u8*map,u32&tail,ListChange&change)const{
        auto list=attr(next.rec(0),attrlist);
        Buffer keys;u32 candidate=12;
        if(!list){
            if(listed(0))return corrupt;
            TRY(first_mft_list(next,keys,candidate,change));
            list=attr(next.rec(0),attrlist);
            if(!list)return corrupt;
        }else{
            if(!listed(0)||list.size()%8||list.size()>256*1024-32)return full;
            TRY(load(list,keys,256*1024));
        }
        auto table=attr(rec(0),stream);
        const u64 old=r64(table.p+40)/g.C,required=ceildiv(bytes,g.C);
        if(required<=old)return full;
        u32 insert=0;
        for(u32 pos=0;pos<keys.size;){
            auto key=keys.p+pos;
            if(keys.size-pos<32||r16(key+4)<32||r16(key+4)>keys.size-pos)return corrupt;
            pos+=r16(key+4);
            if(r32(key)==stream&&!key[6])insert=pos;
        }
        if(!insert)return corrupt;
        // Stage every continuation in the prefix already covered by the
        // old table. In particular, the new space must never map itself.
        memcpy(map,bitmap.p,bitmap.size);
        Spans runs;TRY(runs.init(h));TRY(allocate_runs(map,required-old,runs));
        const u32 available=(256*1024-keys.size)/32;
        TRY(change.extra_keys.alloc(h,32*min(available,runs.count)));
        u32 offset=0;u64 vcn=old;
        while(offset<runs.count){
            if(cancelled(h))return busy;
            if(change.parts>=available)return full;
            TRY(mft_slot(next,candidate,tail));
            const u16 seq=r16(rec(tail)+16);
            auto build=[&](u32 n){
                auto extra=build_record(next.rec(tail),tail,seq?seq:1,1,0);
                w64(extra.r+32,reference(rec(0)));
                return extra.remote(stream,0,g.C,runs.list+offset,n);
            };
            // Restart the signed LCN delta at each FILE boundary. Ask
            // the encoder for a maximal prefix including its terminator.
            u32 lo=0,hi=min(runs.count-offset,g.R/3);
            while(lo<hi){
                const u32 mid=lo+(hi-lo+1)/2;
                const int status=build(mid);
                if(!status)lo=mid;
                else if(status==full)hi=mid-1;
                else return status;
            }
            if(!lo)return full;
            TRY(build(lo));
            auto part=attr(next.rec(tail),stream);
            const u64 end=vcn+r64(part.p+24)+1;
            if(end<=vcn||end>required)return corrupt;
            w64(part.p+16,vcn);w64(part.p+24,end-1);w64(part.p+40,0);
            auto entry=change.extra_keys.p+32*change.parts++;
            w32(entry,stream);w16(entry+4,32);entry[7]=26;
            w64(entry+8,vcn);w64(entry+16,reference(next.rec(tail)));w16(entry+24,r16(part.p+14));
            offset+=lo;vcn=end;
        }
        if(!change.parts||vcn!=required)return corrupt;
        auto r=next.rec(0);
        const u32 added=change.parts*32,size=r32(r+24),prior=r32(list.p+4),newbytes=keys.size+added;
        u8*key=nullptr;
        if(!list.remote()&&newbytes-list.size()<=g.R-size){
            const u32 grow=newbytes-list.size();
            auto value=list.value();
            if(value+list.size()>r+size)return corrupt;
            memmove(value+newbytes,value+list.size(),r+size-(value+list.size()));
            memcpy(value,keys.p,insert);
            memcpy(value+insert+added,keys.p+insert,keys.size-insert);
            key=value+insert;
            w32(list.p+4,prior+grow);w32(list.p+16,newbytes);w32(r+24,size+grow);
        }else{
            // Stage a fresh extent. The old list must remain usable
            // throughout the data, bitmap and continuation writes.
            if(list.p+prior>r+size)return corrupt;
            TRY(change.data.alloc(h,newbytes));
            memcpy(change.data.p,keys.p,insert);
            memcpy(change.data.p+insert+added,keys.p+insert,keys.size-insert);
            key=change.data.p+insert;
            if(list.remote()){
                TRY(change.retired.alloc(h,bitmap.size));
                TRY(retire(attr(rec(0),attrlist),change.retired.p));
            }
            change.at=take(map,ceildiv(newbytes,g.C));
            if(!change.at)return full;
            Buffer scratch;TRY(scratch.alloc(h,g.R));
            auto temp=build_record(scratch.p,0,1);
            TRY(temp.extent(attrlist,newbytes,g.C,change.at));
            auto replacement=attr(temp.r,attrlist);
            const u32 length=r32(replacement.p+4);
            if(length>g.R-size+prior)return full;
            w16(replacement.p+14,r16(list.p+14));
            memmove(list.p+length,list.p+prior,r+size-(list.p+prior));
            memcpy(list.p,replacement.p,length);
            w32(r+24,size-prior+length);
            if(length<prior)memset(r+size-prior+length,0,prior-length);
        }
        memcpy(key,change.extra_keys.p,added);
        auto updated=attr(r,stream);
        w64(updated.p+40,required*g.C);w64(updated.p+48,bytes);w64(updated.p+56,bytes);
        return ok;
    }
    // The record bitmap may share a completely packed extension with
    // an MFT data runlist. Preserve its instance, list key and FILE.
    // If an additional mapping will not fit, use one replacement run
    // and retain the original allocation until the switch is durable.
    int grow_record_map(Volume&next,Attr slots,u64 bytes,u8*map,
                        u32&tail,ListChange&change,u64&replacement)const{
        const auto id=owner(slots);
        const bool can_move=listed(0)&&id>=12&&slots.remote()&&!low(slots)&&
            !r16(slots.p+12)&&r16(slots.p+32)==64&&slots.size()==slots.initial()&&
            bytes>r64(slots.p+40)&&(r64(slots.p+24)+1)*g.C==r64(slots.p+40);
        Buffer prior;
        if(can_move){
            TRY(prior.alloc(h,bitmap.size,false));memcpy(prior.p,map,bitmap.size);
        }
        const int rc=extend_mft_value(next,slots,bytes,map,tail);
        if(!can_move||rc!=full)return rc;
        if(tail!=id)return full;
        memcpy(map,prior.p,bitmap.size);
        auto target=attr(next.rec(id),bits);
        if(!target||!target.remote()||r16(target.p+14)!=r16(slots.p+14)||
           low(target)||r16(target.p+32)!=64||r32(target.p+4)<72)return corrupt;
        const u64 units=ceildiv(bytes,g.C);
        if(cancelled(h))return busy;
        const u64 at=take(map,units);
        if(!at)return full;
        u32 w=1,k=1;
        while(w<8&&(units>>(8*w-1)))++w;
        while(k<8&&(at>>(8*k-1)))++k;
        if(66+w+k>r32(target.p+4))return full;
        if(!change.retired.p)TRY(change.retired.alloc(h,bitmap.size));
        TRY(retire(slots,change.retired.p));
        auto pairs=target.p+64;memset(pairs,0,r32(target.p+4)-64);
        pairs[0]=w|(k<<4);put(pairs+1,units,w);put(pairs+1+w,at,k);
        w64(target.p+24,units-1);w64(target.p+40,units*g.C);
        w64(target.p+48,bytes);w64(target.p+56,bytes);
        replacement=at;
        return ok;
    }
    int grow_mft(u32 additional=64){
        auto table=logical_attr(0,stream),slots=logical_attr(0,bits);
        const u64 ceiling=(min(g.bytes,UINT32_MAX)/g.R)&~63ull;
        if(count>=ceiling||!table||!slots)return full;
        TRY(load_through(count));
        const u32 new_count=min(ceiling,align(u64(count)+additional,64));
        const u64 bytes=u64(new_count)*g.R,mask=max(used.size,ceildiv(new_count,8));
        Volume next(h);next.g=g;next.count=next.loaded=new_count;
        next.original_revision=original_revision;next.middle_boot=middle_boot;next.directory_page=directory_page;
        next.short_files=short_files;next.mixed_files=mixed_files;next.nt4=nt4;next.first_user=first_user;
        Buffer map;TRY(map.alloc(h,bitmap.size,false));memcpy(map.p,bitmap.p,map.size);
        TRY(next.records.alloc(h,bytes));TRY(next.used.alloc(h,mask));
        memcpy(next.records.p,records.p,records.size);memcpy(next.used.p,used.p,used.size);
        for(u32 j=count;j<new_count;j++){
            if(next.active(j))return corrupt;
            auto empty=build_record(next.rec(j),j,1,0,0);protect(empty.r);
        }
        u32 tail=0,mask_tail=0;ListChange change;
        const int rc=extend_mft_value(next,table,bytes,map.p,tail);
        if(rc==full)TRY(append_mft_segment(next,bytes,map.p,tail,change));
        else if(rc)return rc;
        u64 replacement=0;
        if(change.moved_mask){
            auto moved=attr(next.rec(change.moved_mask),bits);
            TRY(next.extend_mft_value(next,moved,mask,map.p,mask_tail));
        }else TRY(grow_record_map(next,slots,mask,map.p,mask_tail,change,replacement));
        TRY(next.bind_lists(&change.data));
        auto data=next.logical_attr(0,stream),mb=next.logical_attr(0,bits);
        const Attr values[]={data,mb};
        for(Attr a:values){
            if(!a||!a.remote())return corrupt;
            u64 count=0;
            TRY(next.file_runs(a,[&](u64 v,u64,u64 n,bool hole){
                if(v!=count||hole)return corrupt;
                count+=n;return ok;
            }));
            if(count*g.C!=r64(a.p+40)||a.size()>count*g.C)return corrupt;
        }
        if(cancelled(h))return busy;
        // Initialise the entire extent, including the last cluster's
        // unused suffix. Check through the *new* mapping before commit.
        if(replacement){
            Buffer staged;TRY(staged.alloc(h,align(mask,g.C)));
            memcpy(staged.p,next.used.p,mask);
            TRY(write(replacement*g.C,staged.p,staged.size));TRY(flush());
            TRY(verify(replacement*g.C,staged.p,staged.size));
        }
        if(change.data.p){
            Buffer staged,readback;
            TRY(staged.alloc(h,align(change.data.size,g.C)));
            memcpy(staged.p,change.data.p,change.data.size);
            TRY(write(change.at*g.C,staged.p,staged.size));TRY(flush());
            TRY(next.load(attr(next.rec(0),attrlist),readback,256*1024));
            if(readback.size!=change.data.size||!same(readback.p,change.data.p,readback.size))return io;
        }
        // Write only previously unused space until all new FILEs are durable.
        TRY(next.transfer(data,records.size,next.rec(count),bytes-records.size,true));
        const u64 mirrored=min(new_count,mirror_live_slots())*g.R;
        if(mirrored>records.size)
            TRY(write(g.mirror*g.C+records.size,next.rec(count),mirrored-records.size));
        TRY(flush());failed=true;
        // Keep the published prefix and bitmap reversible until the
        // new base FILE and mirror have both been committed.
        RangeUndo undo(*this);
        range_undo=next.range_undo=&undo;
        auto publish=[&](){
            TRY(set_dirty(true));TRY(store_map(map.p));TRY(flush());
            if(!replacement)TRY(next.transfer(mb,0,next.used.p,mask,true));
            // The old prefix always maps its own extension records. Publish
            // each changed extension once, before increasing the base size.
            for(u32 j=0;j<change.parts;j++){
                const u32 id=r32(change.extra_keys.p+j*32+16);
                TRY(next.save(id,next.rec(id)));
            }
            const u32 changed[]={change.parts?0u:tail,owner(slots),mask_tail};
            for(u32 k=0;k<3;k++){
                const u32 id=changed[k];
                if(!id||same(next.rec(id),rec(id),g.R))continue;
                bool earlier=false;for(u32 i=0;i<k;i++)earlier|=changed[i]==id;
                if(!earlier)TRY(next.save(id,next.rec(id)));
            }
            TRY(flush());TRY(next.save(0,next.rec(0)));TRY(flush());
            if(change.retired.p){
                for(u32 j=0;j<map.size;j++)map.p[j]&=~change.retired.p[j];
                TRY(store_map(map.p));TRY(flush());
            }
            TRY(set_dirty(false));return ok;
        };
        const int status=publish();
        range_undo=next.range_undo=nullptr;
        if(status){
            if(undo.restore())return io;
            return status;
        }
        memcpy(next.rec(3),rec(3),g.R);
        auto adopt=[&](Buffer&to,Buffer&from){
            to.reset();to.owner=&h;to.p=from.p;to.size=from.size;from.p=nullptr;
        };
        adopt(records,next.records);adopt(used,next.used);
        adopt(ranges,next.ranges);adopt(segments,next.segments);
        count=loaded=new_count;failed=false;recount();return ok;
    }
