    // Encode one independent 4 KiB LZNT1 dictionary. Keep the most
    // recent offset of each triplet. A collision can only cost space.
    static u32 chunk_encode(const u8*src,u8*output,u16*last){
        memset(last,255,4096*sizeof(u16));
        u32 dst=2,pos=0;
        while(pos<4096&&dst<4098){
            u32 tags=dst++;output[tags]=0;
            for(u32 j=0;j<8&&pos<4096&&dst<4098;j++){
                u32 back=0,count=0,shift=12;
                if(pos+2<4096){
                    u32 key=(src[pos]*251u+src[pos+1]*31u+src[pos+2])&4095;
                    u32 prev=last[key];last[key]=pos;
                    if(prev<pos){
                        back=pos-prev;
                        for(u32 n=pos-1;n>=16;n>>=1)--shift;
                        const u32 limit=min(4096-pos,(1u<<shift)+2);
                        while(count<limit&&src[pos+count]==src[prev+count])++count;
                    }
                }
                if(count>=3){
                    output[tags]|=1u<<j;w16(output+dst,((back-1)<<shift)|(count-3));
                    dst+=2;pos+=count;
                }else output[dst++]=src[pos++];
            }
        }
        if(dst>=4098){w16(output,0x3fff);memcpy(output+2,src,4096);return 4098;}
        w16(output,0xb000|(dst-3));return dst;
    }
    // All nonresident DATA with holes uses the same signed LCN deltas.
    // Keep holes apart from adjacent physical runs, including LCN 1.
    struct Spans {
        Buffer storage;Run*list=nullptr;u32 count=0;
        int init(const Host&host){
            TRY(storage.alloc(host,2048*sizeof(Run),false));
            list=(Run*)storage.p;return ok;
        }
        int append(u64 at,u64 n){
            if(!n)return ok;
            if(count){
                auto&prev=list[count-1];
                if((!at&&!prev.at)||(at&&prev.at&&prev.at+prev.count==at)){
                    prev.count+=n;return ok;
                }
            }
            if(count==2048)return full;
            list[count++]={at,n};return ok;
        }
    };
    // Prefer one contiguous extent. If no gap is large enough, fill
    // the request from separate runs on the private allocation map.
    // The caller validates that the mapping pairs fit before publishing.
    int allocate_runs(u8*map,u64 blocks,Spans&spans)const{
        if(!blocks)return ok;
        if(auto at=take(map,blocks))return spans.append(at,blocks);
        for(u64 pos=1;pos<g.clusters&&blocks;){
            if(cancelled(h))return busy;
            while(pos<g.clusters&&bit(map,pos))++pos;
            const auto at=pos;
            while(pos<g.clusters&&pos-at<blocks&&!bit(map,pos)){
                mark(map,pos,true);++pos;
            }
            TRY(spans.append(at,pos-at));blocks-=pos-at;
        }
        return blocks?full:ok;
    }
    // Conversion is a full read of the logical stream. Only complete
    // zero clusters become holes, including a zero-padded final cluster.
    int make_sparse(EditSet&t,Builder&b,Attr old,const char*name){
        Buffer buf;TRY(buf.alloc(h,g.C,false));
        Spans spans;TRY(spans.init(h));
        u64 next=1;
        for(u64 start=0;start<old.size();start+=g.C){
            if(cancelled(h))return busy;
            memset(buf.p,0,g.C);
            TRY(transfer(old,start,buf.p,min(g.C,old.size()-start)));
            u32 j=0;while(j<g.C&&!buf.p[j])++j;
            if(j==g.C){TRY(spans.append(0,1));continue;}
            while(next<g.clusters&&bit(t.map.p,next))++next;
            if(next>=g.clusters)return full;
            const auto lcn=next++;mark(t.map.p,lcn,true);
            TRY(write(lcn*g.C,buf.p,g.C));TRY(verify(lcn*g.C,buf.p,g.C));
            TRY(spans.append(lcn,1));
        }
        TRY(retire(old,t.retired.p));
        return b.remote(stream,old.size(),g.C,spans.list,spans.count,name,false,0x8000);
    }
    // Retain unchanged initialized clusters and build a fresh run for
    // each changed range. Never promote stale uninitialized bytes to data.
    int sparse_payload(EditSet&t,Builder&b,Attr old,u64 bytes,const Change&ch,const char*name){
        if(!old.remote()||r16(old.p+32)<72||
           (r16(old.p+34)&&r16(old.p+34)!=4))return unsupported;
        const u64 total=ceildiv(bytes,g.C),keep=min(old.initial(),bytes);
        if(total>g.clusters)return full;
        Spans spans;TRY(spans.init(h));
        Buffer data;TRY(data.alloc(h,g.C,false));
        const u64 first=ch.count?ch.offset/g.C:total;
        const u64 past=ch.count?ceildiv(ch.offset+ch.count,g.C):total;
        auto range=[&](u64 v,u64 l,u64 length,bool hole){
            const u64 end=v+length,stop=min(end,total);
            if(!hole&&!l)return corrupt;
            for(u64 pos=v;pos<end;){
                if(cancelled(h))return busy;
                const u64 from=l+pos-v;
                if(pos>=stop){
                    if(!hole)for(u64 k=pos;k<end;k++)mark(t.retired.p,l+k-v,true);
                    break;
                }
                const bool write_here=pos>=first&&pos<past;
                const u64 next=min(stop,pos<first?first:write_here?past:stop);
                const u64 offset=pos*g.C;
                if(!write_here&&(hole||offset>=keep)){
                    TRY(spans.append(0,next-pos));
                    if(!hole)for(u64 k=pos;k<next;k++)mark(t.retired.p,l+k-v,true);
                    pos=next;continue;
                }
                if(!write_here&&pos<keep/g.C){
                    const u64 n=min(next,keep/g.C)-pos;
                    TRY(spans.append(from,n));pos+=n;continue;
                }
                const u64 n=write_here?next-pos:1;
                const u64 at=take(t.map.p,n);if(!at)return full;
                TRY(spans.append(at,n));
                for(u64 k=0;k<n;k++){
                    const u64 start=offset+k*g.C;
                    const u64 lo=max(start,ch.offset),hi=min(start+g.C,ch.offset+ch.count);
                    if(cancelled(h))return busy;
                    memset(data.p,0,g.C);
                    if(!hole){
                        if(start<keep&&(lo>start||hi<min(keep,start+g.C)))
                            TRY(read((from+k)*g.C,data.p,min(g.C,keep-start)));
                        mark(t.retired.p,from+k,true);
                    }
                    if(hi>lo)memcpy(data.p+(lo-start),(const u8*)ch.data+(lo-ch.offset),hi-lo);
                    TRY(write((at+k)*g.C,data.p,g.C));TRY(verify((at+k)*g.C,data.p,g.C));
                }
                pos+=n;
            }
            return ok;
        };
        TRY(old.runs(g.clusters,nt4,range));
        const u64 prev=r64(old.p+24)+1;
        if(total>prev)TRY(range(prev,0,total-prev,true));
        return b.remote(stream,bytes,g.C,spans.list,spans.count,name,false,0x8000,r16(old.p+34));
    }
    // Re-encode the stream in native units, staging all new clusters
    // before replacing the FILE record. Sparse suffixes consume no LCNs.
    int compressed_payload(EditSet&t,Builder&b,Attr old,u64 bytes,const Change&ch,const char*name){
        if(g.C>4096)return unsupported;
        const u32 unit=16*g.C;
        if(ceildiv(bytes,unit)*16>g.clusters)return full;
        Buffer plain,packed,last;
        TRY(plain.alloc(h,unit));TRY(packed.alloc(h,unit+64));
        TRY(last.alloc(h,8192,false));Spans spans;TRY(spans.init(h));
        for(u64 start=0;start<bytes;start+=unit){
            if(cancelled(h))return busy;
            memset(plain.p,0,unit);
            const auto end=min(start+unit,bytes),keep=old?min(old.size(),end):0;
            if(keep>start)TRY(transfer(old,start,plain.p,keep-start));
            const u64 lo=max(start,ch.offset),hi=min(end,ch.offset+ch.count);
            if(lo<hi)memcpy(plain.p+(lo-start),(const u8*)ch.data+(lo-ch.offset),hi-lo);
            u32 first=0;while(first<unit&&!plain.p[first])++first;
            if(first==unit){TRY(spans.append(0,16));continue;}
            u32 size=0;
            for(u32 j=0;j<unit;j+=4096)
                size+=chunk_encode(plain.p+j,packed.p+size,(u16*)last.p);
            const u32 n=min(16,ceildiv(size,g.C));
            const u32 at=take(t.map.p,n);if(!at)return full;
            if(n<16)memset(packed.p+size,0,g.C*n-size);
            auto src=n==16?plain.p:packed.p;
            TRY(write(u64(at)*g.C,src,g.C*n));TRY(verify(u64(at)*g.C,src,g.C*n));
            TRY(spans.append(at,n));TRY(spans.append(0,16-n));
        }
        TRY(retire(old,t.retired.p));
        return b.remote(stream,bytes,g.C,spans.list,spans.count,name,false,1);
    }
