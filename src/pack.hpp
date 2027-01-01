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
            TRY(storage.alloc(host,64*sizeof(Run),false));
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
            // Grow only for a distinct mapping. Keep the old array alive
            // until the entire replacement has been allocated and copied.
            if(count==storage.size/sizeof(Run)){
                if(count>UINT32_MAX/2||storage.size>SIZE_MAX/2)return full;
                const auto&host=*storage.owner;
                if(cancelled(host))return busy;
                auto next=(u8*)host.allocate(host.context,storage.size*2);
                if(!next)return nomem;
                memcpy(next,list,storage.size);
                host.release(host.context,storage.p);
                storage.p=next;storage.size*=2;list=(Run*)next;
            }
            list[count++]={at,n};return ok;
        }
    };
    // Prefer one contiguous extent. If no gap is large enough, fill
    // the request from separate runs on the private allocation map.
    // The caller validates that the mapping pairs fit before publishing.
    template<class Put>int allocate_runs(u8*map,u64 blocks,Spans&spans,Put put)const{
        if(!blocks)return ok;
        if(auto at=take(map,blocks)){
            TRY(spans.append(at,blocks));return put(at,blocks,0);
        }
        const u64 wanted=blocks;
        for(u64 pos=1;pos<g.clusters&&blocks;){
            if(cancelled(h))return busy;
            while(pos<g.clusters&&bit(map,pos))++pos;
            const auto at=pos;
            while(pos<g.clusters&&pos-at<blocks&&!bit(map,pos)){
                mark(map,pos,true);++pos;
            }
            if(pos==at)break;
            TRY(spans.append(at,pos-at));
            TRY(put(at,pos-at,wanted-blocks));blocks-=pos-at;
        }
        return blocks?full:ok;
    }
    int allocate_runs(u8*map,u64 blocks,Spans&spans)const{
        return allocate_runs(map,blocks,spans,[](u64,u64,u64){return ok;});
    }
    // FSCTL_SET_ZERO_DATA on a dense stream keeps its native allocation.
    // Stage only the initialized clusters overlapping the requested bytes.
    // Leave unrelated runs, including reservations past EOF, in place.
    int zero_dense(EditSet&t,Builder&b,Attr old,const Change&ch,const char*name){
        const u64 first=ch.offset/g.C,past=ceildiv(min(ch.until,old.initial()),g.C);
        if(first>=past||old.size()>r64(old.p+40)||r64(old.p+40)%g.C)return corrupt;
        Buffer buf;TRY(buf.alloc(h,g.C));
        Spans runs;TRY(runs.init(h));
        u64 cursor=0,free=1;
        TRY(file_runs(old,[&](u64 v,u64 l,u64 blocks,bool hole){
            if(hole||!l||v!=cursor)return corrupt;
            cursor+=blocks;
            if(v>=past||cursor<=first)return runs.append(l,blocks);
            if(v<first)TRY(runs.append(l,first-v));
            for(u64 at=max(v,first);at<min(cursor,past);at++){
                if(cancelled(h))return busy;
                while(free<g.clusters&&bit(t.map.p,free))++free;
                if(free>=g.clusters)return full;
                const u64 start=at*g.C;
                const auto n=min(g.C,old.initial()-start);
                memset(buf.p,0,g.C);
                if(start<ch.offset||start+n>ch.until){
                    TRY(read((l+at-v)*g.C,buf.p,n));ch.apply(buf.p,start,start+n);
                }
                TRY(write(free*g.C,buf.p,g.C));TRY(verify(free*g.C,buf.p,g.C));
                mark(t.map.p,free,true);mark(t.retired.p,l+at-v,true);
                TRY(runs.append(free++,1));
            }
            if(cursor>past)TRY(runs.append(l+past-v,cursor-past));
            return ok;
        }));
        if(cursor!=r64(old.p+40)/g.C)return corrupt;
        auto value=b.r+r32(b.r+24)-8;
        TRY(b.remote(stream,old.size(),g.C,runs.list,runs.count,name));
        w64(value+56,old.initial());return ok;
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
    int sparse_payload(EditSet&t,Builder&b,Attr old,u64 bytes,const Change&ch,const char*name,Spans*result=nullptr){
        if(!old.remote()||r16(old.p+32)<72||
           (r16(old.p+34)&&r16(old.p+34)!=4))return unsupported;
        const u64 total=ceildiv(bytes,g.C),keep=min(old.initial(),bytes);
        if(total>UINT32_MAX)return full;
        Spans local;Spans&spans=result?*result:local;TRY(spans.init(h));
        Buffer data;TRY(data.alloc(h,g.C,false));
        const bool zero=ch.op==Edit::zero;
        const u64 first=ch.count||zero?ch.offset/g.C:total;
        const u64 past=ch.count||zero?ceildiv(min(ch.end_byte(),bytes),g.C):total;
        u64 prev=0;
        auto range=[&](u64 v,u64 l,u64 length,bool hole){
            if(v!=prev)return corrupt;
            prev+=length;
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
                u64 next=min(stop,pos<first?first:write_here?past:stop);
                const u64 offset=pos*g.C;
                if(write_here&&zero){
                    const auto boundary=ch.until>=bytes?total:ch.until/g.C;
                    if(hole||offset>=keep||(offset>=ch.offset&&pos<boundary)){
                        if(!hole&&offset<keep)next=min(next,boundary);
                        TRY(spans.append(0,next-pos));
                        if(!hole)for(u64 k=pos;k<next;k++)mark(t.retired.p,l+k-v,true);
                        pos=next;continue;
                    }
                    next=pos+1;
                }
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
                TRY(allocate_runs(t.map.p,n,spans,[&](u64 at,u64 length,u64 skip){
                    for(u64 part=0;part<length;part++){
                        const u64 k=skip+part;
                        const u64 start=offset+k*g.C;
                        const u64 lo=max(start,ch.offset),hi=min(start+g.C,ch.end_byte());
                        if(cancelled(h))return busy;
                        memset(data.p,0,g.C);
                        if(!hole){
                            if(start<keep&&(lo>start||hi<min(keep,start+g.C)))
                                TRY(read((from+k)*g.C,data.p,min(g.C,keep-start)));
                            mark(t.retired.p,from+k,true);
                        }
                        ch.apply(data.p,start,start+g.C);
                        TRY(write((at+part)*g.C,data.p,g.C));TRY(verify((at+part)*g.C,data.p,g.C));
                    }
                    return ok;
                }));
                pos+=n;
            }
            return ok;
        };
        TRY(file_runs(old,range));
        if(prev*g.C!=r64(old.p+40))return corrupt;
        if(total>prev)TRY(range(prev,0,total-prev,true));
        if(result)return ok;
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
            ch.apply(plain.p,start,end);
            u32 first=0;while(first<unit&&!plain.p[first])++first;
            if(first==unit){TRY(spans.append(0,16));continue;}
            u32 size=0;
            for(u32 j=0;j<unit;j+=4096)
                size+=chunk_encode(plain.p+j,packed.p+size,(u16*)last.p);
            const u32 n=min(16,ceildiv(size,g.C));
            if(n<16)memset(packed.p+size,0,g.C*n-size);
            auto src=n==16?plain.p:packed.p;
            // A unit has one logical stored prefix, potentially several
            // physical extents. Its only hole is the final padding.
            TRY(allocate_runs(t.map.p,n,spans,[&](u64 at,u64 length,u64 skip){
                TRY(write(at*g.C,src+skip*g.C,g.C*length));
                return verify(at*g.C,src+skip*g.C,g.C*length);
            }));
            TRY(spans.append(0,16-n));
        }
        TRY(retire(old,t.retired.p));
        return b.remote(stream,bytes,g.C,spans.list,spans.count,name,false,1);
    }
