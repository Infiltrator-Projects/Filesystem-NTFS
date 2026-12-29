    int save(u32 i,u8*record){
        Buffer disk;TRY(disk.alloc(h,g.R,false));memcpy(disk.p,record,g.R);
        // Use the preceding update sequence even if this record was rebuilt.
        const u32 before=r16(rec(i)+4);
        if(before>=8&&before<=508)w16(disk.p+r16(disk.p+4),r16(rec(i)+before));
        protect(disk.p);
        TRY(transfer(attr(rec(0),stream),u64(i)*g.R,disk.p,g.R,true));
        if(i<mirror_slots())TRY(write(g.mirror*g.C+u64(i)*g.R,disk.p,g.R));
        TRY(restore(disk.p,g.R,"FILE"));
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
        Buffer map,retired,table[3],mft_bits;
        u32 ids[3]{},n=0;
        int prepare(const Volume&v){
            TRY(map.alloc(v.h,v.bitmap.size,false));memcpy(map.p,v.bitmap.p,map.size);
            TRY(retired.alloc(v.h,map.size));TRY(mft_bits.alloc(v.h,v.used.size,false));
            memcpy(mft_bits.p,v.used.p,v.used.size);return ok;
        }
        int add(Volume&v,u32 i){
            if(n>=3||i>=v.count)return invalid;
            ids[n]=i;return table[n++].alloc(v.h,v.g.R);
        }
    };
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
        return a.runs(g.clusters,[&](u64 v,u64 l,u64 n,bool hole){
            if(hole)return a.mapped()?ok:unsupported;
            for(u64 j=0;j<n;j++)if(v+j>=skip)mark(released,l+j,true);
            return ok;
        });
    }
    int commit(EditSet&t){
        if(cancelled(h))return busy;
        TRY(flush());failed=true;TRY(set_dirty(true));
        TRY(store_map(t.map.p));TRY(flush());
        for(u32 i=0;i<t.n;i++)TRY(save(t.ids[i],t.table[i].p));
        if(!same(used.p,t.mft_bits.p,used.size)){
            TRY(transfer(attr(rec(0),bits),0,t.mft_bits.p,used.size,true));
            memcpy(used.p,t.mft_bits.p,used.size);
        }
        TRY(flush());
        for(size_t i=0;i<t.map.size;i++)t.map.p[i]&=~t.retired.p[i];
        TRY(store_map(t.map.p));TRY(flush());TRY(set_dirty(false));
        failed=false;recount();return ok;
    }
    int parent_edit(EditSet&t,u32 parent,u32 omit,u8*replacement){
        if(parent!=5&&parent<27)return denied;
        if(!(r16(rec(parent)+22)&2))return invalid;
        Keys keys;
        TRY(keys.buf.alloc(h,min(4096,u64(count)+2)*sizeof(Key),false));
        TRY(entries(parent,[&](u32 child,const u8*fn){
            if(child==omit)return ok;
            return insert(keys,reference(rec(child)),fn);
        }));
        if(replacement){
            Attr name=attr(replacement,filename);
            if(!name||name.remote()||name.size()<66||name.size()!=66+name.value()[64]*2u)return corrupt;
            TRY(insert(keys,reference(replacement),name.value()));
        }
        auto old=rec(parent);
        TRY(t.add(*this,parent));
        Builder b(t.table[t.n-1].p,g.R,parent,r16(old+16),r16(old+22),r16(old+18));
        TRY(visit(old,g.R,[&](Attr a){
            if(a.named("$I30")&&(a.type()==rootkey||a.type()==indexdata||a.type()==bits))return retire(a,t.retired.p);
            if(a.type()>rootkey)return unsupported;
            return b.copy(a);
        }));
        Buffer pages;u32 blocks;
        TRY(index(b,keys,pages,blocks,parent==5));
        if(blocks){
            const u32 at=take(t.map.p,pages.size/g.C);if(!at)return full;
            TRY(index_extents(b,at,blocks));
            TRY(write(u64(at)*g.C,pages.p,pages.size));TRY(verify(u64(at)*g.C,pages.p,pages.size));
        }
        return ok;
    }
#include "pack.hpp"
    // Preserve complete prefix runs. Replace the modified suffix in free
    // clusters, including explicit zeroes on extension and in tail slack.
    int payload(EditSet&t,Builder&b,Attr old,u64 bytes,const Change&ch,
                const char*name="",u32 trailing=0){
        if(bytes>h.volume_bytes)return invalid;
        if(old&&old.sparse())return sparse_payload(t,b,old,bytes,ch,name);
        if(old&&r16(old.p+12)==1)return compressed_payload(t,b,old,bytes,ch,name);
        const u64 keep=old?min(old.size(),bytes):0;
        Buffer buf;TRY(buf.alloc(h,max(g.C,g.R)));
        auto fill=[&](u64 off,u32 n){
            memset(buf.p,0,n);
            if(off<keep)TRY(transfer(old,off,buf.p,min(keep-off,n)));
            const u64 lo=max(off,ch.offset),hi=min(off+n,ch.offset+ch.count);
            if(lo<hi)memcpy(buf.p+(lo-off),(const u8*)ch.data+(lo-ch.offset),hi-lo);
            return ok;
        };
        u8 utf[510];u32 units;TRY(encode(name,utf,255,units));
        if(bytes<=g.R && r32(b.r+24)+align(24+2*units,8)+align(bytes,8)+trailing<=g.R){
            TRY(fill(0,bytes));TRY(retire(old,t.retired.p));return b.local(stream,buf.p,bytes,name);
        }
        if(!bytes)return full;
        const u64 prefix=old&&old.remote()?min(ch.offset,keep)/g.C:0;
        Buffer storage;TRY(storage.alloc(h,2048*sizeof(Run)));auto runs=(Run*)storage.p;
        u32 num=0;
        auto append=[&](u64 at,u64 blocks){
            if(!blocks)return ok;
            if(num&&runs[num-1].at+runs[num-1].count==at)runs[num-1].count+=blocks;
            else {if(num>=2048)return full;runs[num++]={at,blocks};}
            return ok;
        };
        if(old&&old.remote()){
            if(old.initial()!=old.size()||r16(old.p+12))return unsupported;
            TRY(old.runs(g.clusters,[&](u64 v,u64 l,u64 blocks,bool hole){
                if(hole)return unsupported;
                return v<prefix?append(l,min(blocks,prefix-v)):ok;
            }));
        }
        TRY(retire(old,t.retired.p,prefix));
        const u64 need=ceildiv(bytes,g.C)-prefix;
        if(need){
            u64 at=take(t.map.p,need);if(!at)return full;
            TRY(append(at,need));
            for(u64 i=0;i<need;i++){
                if(cancelled(h))return busy;
                TRY(fill((prefix+i)*g.C,g.C));TRY(write((at+i)*g.C,buf.p,g.C));
            }
        }
        return b.remote(stream,bytes,g.C,runs,num,name);
    }
    int editable_name(const char*name)const{
        if(!*name||name[0]=='$'||name[len(name)-1]==' '||name[len(name)-1]=='.')return invalid;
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
        TRY(data.runs(g.clusters,[](u64,u64,u64,bool hole){return hole?unsupported:ok;}));
        if(cancelled(h))return busy;
        failed=true;TRY(set_dirty(true));
        TRY(transfer(data,ch.offset,const_cast<void*>(ch.data),ch.count,true));
        if(h.realtime_ns){
            auto si=attr(rec(i),standard).value();
            w64(si+8,when);w64(si+16,when);TRY(save(i,rec(i)));
        }
        TRY(flush());TRY(set_dirty(false));failed=false;return ok;
    }
    int check_destination(u32 parent,const char*name)const{
        if(parent!=5)return ok;
        constexpr char reserved[]="hiberfil.sys";
        u8 x[510],y[sizeof(reserved)*2];u32 n,m;
        TRY(encode(name,x,255,n));TRY(encode(reserved,y,sizeof reserved,m));
        return compare(x,n,y,m)==0?denied:ok;
    }
    int change(const Change&ch){
        u32 parent,i;char name[768];
        TRY(resolve(ch.path,parent,name));TRY(editable_name(name));
        TRY(prepare_writer());
        int status=lookup(parent,name,i);
        if(ch.op==Edit::create){
            TRY(check_destination(parent,name));
            if(!status)return exists;
            if(status!=missing)return status;
            if(ch.offset!=dir&&ch.offset!=file)return unsupported;
            // NTFS reserves file numbers 0..23. 24..26 are $Extend files.
            for(i=27;i<count&&active(i);i++){}
            if(i==count){TRY(grow_mft());}
            TRY(load_through(i+1));
        }else{
            if(status)return status;
            if(i<27||r16(rec(i)+18)!=1||r64(rec(i)+32))return unsupported;
            Attr si=attr(rec(i),standard);
            if(!si||si.remote()||si.size()<36)return corrupt;
            if(r32(si.value()+32)&0x4401)return unsupported;
        }
        const bool creating=ch.op==Edit::create;
        const bool directory=creating?ch.offset==dir:bool(r16(rec(i)+22)&2);
        u32 dest_parent=parent;
        if(ch.op==Edit::rename){
            TRY(resolve(ch.to,dest_parent,name,directory?i:0));TRY(editable_name(name));
            TRY(check_destination(dest_parent,name));
            u32 other;int rc=lookup(dest_parent,name,other);
            if(!rc&&i!=other)return exists;
            if(rc&&rc!=missing)return rc;
            if(!rc&&equal(ch.path,ch.to))return ok;
        }
        if(directory&&!creating&&ch.op!=Edit::rename){
            if(ch.op!=Edit::unlink)return invalid;
            TRY(entries(i,[](u32,const u8*){return busy;}));
        }
        auto p=rec(i);
        const u16 sequence=r16(p+16)?r16(p+16):1;
        const u64 when=stamp(h);
        if(ch.op==Edit::write){
            auto a=attr(p,stream);
            if(!a||(r16(a.p+12)&&!a.mapped()))return unsupported;
            if(!ch.count)return ok;
            if(a.remote()&&!r16(a.p+12)&&a.initial()==a.size()&&ch.offset+ch.count<=a.size())
                return overwrite(i,a,ch,when);
        }
        EditSet t;TRY(t.prepare(*this));TRY(t.add(*this,i));
        if(ch.op==Edit::unlink){
            TRY(visit(p,g.R,[&](Attr a){return retire(a,t.retired.p);}));
            TRY(parent_edit(t,parent,i,nullptr));
            Builder empty(t.table[0].p,g.R,i,sequence==65535?1:sequence+1,0,0);
            mark(t.mft_bits.p,i,false);
            return commit(t);
        }
        Builder b(t.table[0].p,g.R,i,sequence,directory?3:1);
        if(creating){
            TRY(attributes(b,when,0x20,257));
            // One long name with no paired DOS alias uses namespace 0.
            // Keep the same namespace in FILE_NAME and the parent index.
            TRY(file_name(b,reference(rec(parent)),name,directory?0x10000020:0x20,when,0,0,0));
            if(directory){
                Keys empty;Buffer buf;u32 blocks;TRY(index(b,empty,buf,blocks,false));
            }else TRY(b.local(stream,nullptr,0));
            mark(t.mft_bits.p,i,true);
        }else if(ch.op==Edit::rename){
            // Keep every time, flag and stream. A directory's children refer
            // to its stable FILE reference, not its name in its old parent.
            u32 names=0;
            TRY(visit(p,g.R,[&](Attr a){
                if(a.type()!=filename)return b.copy(a);
                if(++names>1||a.remote()||a.size()<66||a.size()!=66+2u*a.value()[64]||
                   r64(a.value())!=reference(rec(parent)))return unsupported;
                u8 raw[576];memcpy(raw,a.value(),66);u32 units;
                TRY(encode(name,raw+66,255,units));
                w64(raw,reference(rec(dest_parent)));w64(raw+24,when);
                raw[64]=units;raw[65]=0;
                return b.local(filename,raw,66+units*2);
            }));
            if(names!=1)return unsupported;
            w64(attr(b.r,standard).value()+16,when);
        }else{
            Attr old=attr(p,stream);
            if(!old||(r16(old.p+12)&&!old.mapped()))return unsupported;
            const u64 bytes=ch.op==Edit::write?max(old.size(),ch.offset+ch.count):
                ch.offset;
            if(bytes>h.volume_bytes)return invalid;
            if(ch.op==Edit::shrink&&bytes==old.size())return ok;
            unsigned names=0,streams=0;
            TRY(visit(p,g.R,[&](Attr a){
                if(a.type()==filename){
                    if(++names>1||a.remote()||a.size()<66)return unsupported;
                }
                if(a.type()==stream&&a.named("")){
                    if(++streams>1)return corrupt;
                    auto trailing=r32(p+24)-8-((a.p-p)+r32(a.p+4));
                    return payload(t,b,old,bytes,ch,"",trailing);
                }
                return b.copy(a);
            }));
            if(names!=1||streams!=1)return unsupported;
            auto si=attr(b.r,standard).value(),fn=attr(b.r,filename).value();
            auto fresh=attr(b.r,stream);
            w64(si+8,when);w64(fn+16,when);
            w64(si+16,when);w64(fn+24,when);w64(fn+48,bytes);
            w64(fn+40,fresh.remote()?r64(fresh.p+(fresh.mapped()?64:40)):align(bytes,8));
        }
        TRY(parent_edit(t,parent,i,parent==dest_parent?b.r:nullptr));
        if(dest_parent!=parent)TRY(parent_edit(t,dest_parent,i,b.r));
        return commit(t);
    }
    int grow_mft(){
        // Extend the native MFT using a separate extent. The first run
        // and the boot sector stay in place. No bitmap bit is published for
        // a new record until that record has been initialised.
        auto table=attr(rec(0),stream),slots=attr(rec(0),bits);
        if(!table.remote()||!slots.remote()||count>=65536)return full;
        const u32 new_count=align(count+64,64);
        const u64 bytes=u64(new_count)*g.R,mask=new_count/8;
        if(mask>r64(slots.p+40))return full;
        Buffer fresh,newbits,map,first;
        TRY(fresh.alloc(h,bytes));TRY(newbits.alloc(h,mask));TRY(map.alloc(h,bitmap.size,false));
        TRY(first.alloc(h,g.R));memcpy(map.p,bitmap.p,map.size);
        memcpy(fresh.p,records.p,records.size);memcpy(newbits.p,used.p,min(mask,used.size));
        Run runs[96];u32 k=0;
        TRY(table.runs(g.clusters,[&](u64,u64 at,u64 n,bool hole){
            if(hole||k>=95)return unsupported;
            runs[k++]={at,n};return ok;
        }));
        u64 old_clusters=r64(table.p+24)+1;
        if(old_clusters<ceildiv(bytes,g.C)){
            const u64 extra=ceildiv(bytes,g.C)-old_clusters;
            u64 at=take(map.p,extra);if(!at)return full;
            runs[k++]={at,extra};
        }
        Builder b(first.p,g.R,0,r16(rec(0)+16));
        TRY(visit(rec(0),g.R,[&](Attr a){
            if(a.p==table.p)return b.remote(stream,bytes,g.C,runs,k);
            return b.copy(a);
        }));
        auto data=attr(b.r,stream),mb=attr(b.r,bits);
        w64(mb.p+48,mask);w64(mb.p+56,mask);
        for(u32 j=count;j<new_count;j++){
            Builder empty(fresh.p+j*g.R,g.R,j,1,0,0);protect(empty.r);
        }
        TRY(transfer(data,records.size,fresh.p+records.size,bytes-records.size,true));
        const u64 mirrored=min(new_count,mirror_slots())*g.R;
        if(mirrored>records.size)
            TRY(write(g.mirror*g.C+records.size,fresh.p+records.size,mirrored-records.size));
        TRY(flush());failed=true;TRY(set_dirty(true));TRY(store_map(map.p));TRY(flush());
        TRY(transfer(mb,0,newbits.p,mask,true));TRY(save(0,b.r));TRY(flush());
        TRY(set_dirty(false));memcpy(fresh.p,records.p,records.size);
        records.reset();records.p=fresh.p;records.size=bytes;fresh.p=nullptr;
        used.reset();used.p=newbits.p;used.size=mask;newbits.p=nullptr;
        count=loaded=new_count;failed=false;recount();return ok;
    }
