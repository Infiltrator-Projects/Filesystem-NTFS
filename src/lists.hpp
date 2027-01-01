    // One compact table in native list order. Store offsets into the
    // decoded MFT, never pointers that would dangle after MFT growth.
    struct Range {u32 at,count;};
    Buffer ranges,segments;
    Range range(u32 id)const{
        return id<ranges.size/sizeof(Range)?((Range*)ranges.p)[id]:Range{};
    }
    Attr member(u32 pos)const{return {records.p+((u32*)segments.p)[pos]};}
    bool listed(u32 id)const{return range(id).count!=0;}
    u32 owner(Attr a)const{return u32((a.p-records.p)/g.R);}
    static u64 low(Attr a){return a.remote()?r64(a.p+16):0;}
    static bool same_key(Attr a,Attr b){
        return a.type()==b.type()&&a.p[9]==b.p[9]&&(!a.p[9]||
            same(a.p+r16(a.p+10),b.p+r16(b.p+10),2*a.p[9]));
    }
    // Server 2003 can retain the compressed-directory inheritance
    // flag on a continuation of a plain $I30 allocation. Such a page
    // has no compression unit or holes. Do not relax stream matching.
    bool directory_continuation(Attr a)const{
        return !nt4&&a.type()==indexdata&&a.named("$I30")&&low(a)&&
               r16(a.p+12)==1&&!r16(a.p+34)&&
               !a.runs(g.clusters,nt4,[](u64,u64,u64,bool hole){return hole?corrupt:ok;});
    }
    template<class Fn>int logical_visit(u32 id,Fn fn)const{
        auto span=range(id);
        if(!span.count)return visit(rec(id),g.R,fn);
        for(u32 j=0;j<span.count;j++){
            auto a=member(span.at+j);
            if(!low(a))TRY(fn(a));
        }
        return ok;
    }
    Attr logical_attr(u32 id,u32 type,const char*name="")const{
        if(!listed(id))return attr(rec(id),type,name);
        Attr result{};
        logical_visit(id,[&](Attr a){
            if(a.type()!=type||!a.named(name))return ok;
            result=a;return end;
        });
        return result;
    }
    template<class Fn>int file_runs(Attr a,Fn fn)const{
        if(!a.remote()||low(a))return corrupt;
        // Most values occupy one record. This path also handles temporary
        // records used during format and MFT bootstrap.
        if(r64(a.p+40)<=(r64(a.p+24)+1)*g.C){
            const bool retained=converted_bootstrap&&uintptr_t(a.p)-uintptr_t(records.p)<records.size&&
                preserved_bad(owner(a),a);
            return a.runs(g.clusters,nt4||retained,fn);
        }
        if(!segments.p||uintptr_t(a.p)-uintptr_t(records.p)>=records.size)return corrupt;
        const auto id=owner(a);
        auto ref=r64(rec(id)+32);
        auto span=range(ref?u32(ref):id);
        u32 j=0;
        while(j<span.count&&member(span.at+j).p!=a.p)++j;
        if(j==span.count)return corrupt;
        do{
            auto part=member(span.at+j++);
            TRY(part.runs(g.clusters,nt4,fn));
        }while(j<span.count&&low(member(span.at+j)));
        return ok;
    }
    static bool split_system(u32 i){return i==1||i==2||i==4||i==6||i==7||i==10;}
    bool system_tail(u32 i,Attr a)const{
        if(!a.remote()||!low(a))return false;
        if(split_system(i))return a.type()==stream&&!a.p[9];
        if(i==8)return a.type()==stream&&a.named("$Bad");
        if(i==9&&a.type()==stream)return a.named("$SDS");
        if(a.type()!=indexdata&&a.type()!=bits)return false;
        if(i==5||i==11)return a.named("$I30");
        return i==9&&(a.named("$SII")||a.named("$SDH"));
    }
    bool has_system_tail(u32 i)const{
        const auto span=range(i);
        for(u32 j=0;j<span.count;j++)if(low(member(span.at+j)))return true;
        return false;
    }
    int bind_lists(const Buffer*staged=nullptr){
        u64 bytes=0;bool has_extent=false;
        for(u32 i=0;i<loaded;i++)if(active(i)){
            auto a=attr(rec(i),attrlist);
            if(i<16){
                const u64 base=r64(rec(i)+32);
                if(base&&(i<12||base!=(u64(r16(rec(0)+16))<<48)))return unsupported;
                if(i&&a){
                    if(nt4||i>11||(i==3&&a.remote()))return unsupported;
                    if(split_system(i)){
                        auto value=attr(rec(i),stream);
                        if(!value||!value.remote()||low(value)||!value.size()||
                           value.initial()!=value.size()||r16(value.p+12))return unsupported;
                    }
                }
            }
            if(a)bytes+=a.size();
            has_extent|=r64(rec(i)+32)!=0;
        }
        if(!bytes)return has_extent?corrupt:ok;
        if(bytes>256*MiB)return unsupported;
        TRY(ranges.alloc(h,u64(loaded)*sizeof(Range)));
        TRY(segments.alloc(h,bytes/32*sizeof(u32),false));
        Buffer seen;TRY(seen.alloc(h,ceildiv(records.size,64)));
        u32 cursor=0;
        for(u32 i=0;i<loaded;i++)if(active(i)){
            Attr list=attr(rec(i),attrlist);if(!list)continue;
            if(cancelled(h))return busy;
            if(!attr(rec(i),standard))return corrupt;
            Buffer disk;
            // Check the new MFT list in memory before publishing it.
            // Other lists are always read from their on-disk extents.
            const bool pending=!i&&staged&&staged->p;
            if(!pending)TRY(load(list,disk,256*1024));
            const auto&data=pending?*staged:disk;
            if(data.size!=list.size()||data.size>256*1024)return corrupt;
            auto&group=((Range*)ranges.p)[i];group.at=cursor;
            const u32 first_extension=i==0?12:i<16?27:16;
            Attr first{},prev{};
            auto complete=[&](){
                if(!first||!first.remote())return true;
                const u64 capacity=(r64(prev.p+24)+1)*g.C;
                return r64(first.p+40)==capacity&&first.size()<=capacity;
            };
            for(u32 pos=0;pos<data.size;){
                if(data.size-pos<32)return corrupt;
                auto key=data.p+pos;
                const u32 len=r16(key+4),units=key[6],off=key[7];
                if(len<32||len%8||len>data.size-pos||r32(key)==attrlist||
                   (units&&(off<26||off%2||off+2*units>len)))return corrupt;
                const u64 ref=r64(key+16),target=ref&0xffffffffffffULL;
                if((target!=i&&target<first_extension)||
                   !active(target)||r16(rec(target)+16)!=r16(key+22))return corrupt;
                if(target!=i&&r64(rec(target)+32)!=((u64(r16(rec(i)+16))<<48)|i))return corrupt;
                Attr a{};
                TRY(visit(rec(target),g.R,[&](Attr part){
                    if(r16(part.p+14)!=r16(key+24))return ok;
                    if(a)return corrupt;
                    a=part;return ok;
                }));
                if(!a||a.type()!=r32(key)||a.p[9]!=units||low(a)!=r64(key+8)||
                   (units&&!same(a.p+r16(a.p+10),key+off,2*units)))return corrupt;
                if(a.type()==standard&&target!=i)return corrupt;
                if(i&&i<16){
                    if(target!=i||low(a)){
                        if(target==i||!system_tail(i,a)||r16(rec(target)+18)||
                           r16(rec(target)+22)!=1)return unsupported;
                    }
                    // Never interpret an index page, the mirror or the
                    // boot stream as sparse. Only $Bad may contain holes.
                    if(i==8&&a.type()==stream&&a.named("$Bad")){
                        if(!a.remote()||(r16(a.p+12)&&!a.sparse())||
                           (!low(a)&&(a.size()!=g.clusters*g.C||r64(a.p+40)!=a.size())))return corrupt;
                        TRY(a.runs(g.clusters,false,[](u64 v,u64 l,u64,bool hole){
                            return hole||(v&&l==v)?ok:corrupt;
                        }));
                    }else if((a.type()==stream&&!units&&i!=3&&i!=8)||
                             (i==9&&a.type()==stream&&a.named("$SDS"))||
                             ((a.type()==indexdata||a.type()==bits)&&a.remote())){
                        if(!a.remote()||(r16(a.p+12)&&!directory_continuation(a)))return unsupported;
                        TRY(a.runs(g.clusters,false,[&](u64 v,u64 l,u64,bool hole){
                            if(hole)return corrupt;
                            if(i==1&&l!=g.mirror+v)return corrupt;
                            if(i==7&&l!=v)return corrupt;
                            return ok;
                        }));
                    }
                }
                const u32 address=u32(a.p-records.p);
                if(bit(seen.p,address/8))return corrupt;
                mark(seen.p,address/8,true);
                if(prev&&prev.type()>a.type())return corrupt;
                if(low(a)){
                    if(!prev||!prev.remote()||!same_key(prev,a)||
                       r64(prev.p+24)+1!=low(a))return corrupt;
                    if(r16(first.p+12)!=r16(a.p+12)&&
                       (r16(first.p+12)||!directory_continuation(a)))return corrupt;
                }else{
                    if(!complete())return corrupt;
                    first=a;
                }
                if(cursor>=segments.size/sizeof(u32))return corrupt;
                ((u32*)segments.p)[cursor++]=address;
                ++group.count;prev=a;pos+=len;
            }
            if(!group.count||!complete())return corrupt;
        }
        // Every physical attribute except the list itself must have one
        // matching entry. An orphan extent must never enter the allocator.
        for(u32 i=0;i<loaded;i++)if(active(i)&&(listed(i)||r64(rec(i)+32))){
            bool represented=false;
            TRY(visit(rec(i),g.R,[&](Attr a){
                if(a.type()==attrlist)return ok;
                if(!bit(seen.p,(a.p-records.p)/8))return corrupt;
                represented=true;return ok;
            }));
            if(!represented)return corrupt;
        }
        // The case table itself may span records. Validate the complete
        // chain and ownership before using it to collate named streams.
        TRY(load_case());
        for(u32 i=0;i<loaded;i++){
            auto span=range(i);
            for(u32 j=1;j<span.count;j++){
                auto prev=member(span.at+j-1),a=member(span.at+j);
                if(low(a)||prev.type()!=a.type()||a.type()==filename)continue;
                const auto x=prev.p[9]?prev.p+r16(prev.p+10):prev.p;
                const auto y=a.p[9]?a.p+r16(a.p+10):a.p;
                if(compare(x,prev.p[9],y,a.p[9])>=0)return corrupt;
            }
        }
        return ok;
    }
