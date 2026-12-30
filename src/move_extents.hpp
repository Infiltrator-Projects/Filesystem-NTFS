// SPDX-License-Identifier: GPL-3.0-or-later
    // Reserve a single physical run per logical stream, even when
    // multiple FILE extensions carry its mapping pairs. Sparse runs
    // and compression-unit holes take no physical destination space.
    int place_extents(u32 id,u32 policy,Move*plan){
        auto span=range(id);const u32 end=span.at+span.count;
        for(u32 at=span.at;at<end;){
            const u32 begin=at;
            auto a=member(at++);
            while(at<end&&low(member(at)))++at;
            if(!a.remote()||(a.type()!=stream&&!(a.type()==indexdata&&a.named("$I30"))))continue;
            if(cancelled(h))return busy;
            bool fragmented=false;
            u64 next=0,total=0;u32 last=begin;
            for(u32 i=begin;i<at;i++){
                auto part=member(i);
                if(!part.remote()||!same_key(part,a))return corrupt;
                TRY(part.runs(g.clusters,nt4,[&](u64,u64 l,u64 length,bool hole){
                    if(hole)return a.mapped()?ok:corrupt;
                    if(next&&next!=l)fragmented=true;
                    plan[i].n+=length;total+=length;next=l+length;last=i;return ok;
                }));
            }
            const u32 gap=policy&&a.type()==stream?ceildiv(total,10):0;
            if(!total||(!gap&&!fragmented)){
                for(u32 i=begin;i<at;i++)plan[i].n=0;
                continue;
            }
            if(total>g.clusters)return corrupt;
            u64 dst=take(placement.p,total,gap);if(!dst)return full;
            for(u32 i=begin;i<at;i++){
                plan[i].at=dst;dst+=plan[i].n;
            }
            plan[last].gap=gap;
        }
        return ok;
    }
    // Keep the native attribute length, ID, VCN range, stream flags,
    // uninitialised tail and extension offsets intact. Mapping-pair
    // deltas start from zero independently in each physical extent.
    int remap_extent(Attr a,const Move&m,u8*out)const{
        if(!a.remote())return corrupt;
        Spans spans;TRY(spans.init(h));u32 next=m.at;
        TRY(a.runs(g.clusters,nt4,[&](u64,u64,u64 n,bool hole){
            if(hole&&!a.mapped())return corrupt;
            TRY(spans.append(hole?0:next,n));
            if(!hole)next+=n;
            return ok;
        }));
        if(next!=m.at+m.n)return corrupt;
        u32 offset=r16(a.p+32),limit=r32(a.p+4);
        if(offset>=limit)return corrupt;
        memset(out+offset,0,limit-offset);
        u64 prior=0;
        for(u32 i=0;i<spans.count;i++){
            const Run&run=spans.list[i];
            u32 length=1,delta=0;
            while(length<8&&run.count>>(length*8-1))++length;
            if(run.at){
                delta=1;
                if(run.at<prior)return corrupt;
                while(delta<8&&(run.at-prior)>>(delta*8-1))++delta;
            }
            if(1+length+delta>=limit-offset)return full;
            out[offset++]=length|(delta<<4);
            put(out+offset,run.count,length);offset+=length;
            if(delta){put(out+offset,run.at-prior,delta);offset+=delta;prior=run.at;}
        }
        return Attr{out}.runs(g.clusters,nt4,[](u64,u64,u64,bool){return ok;});
    }
