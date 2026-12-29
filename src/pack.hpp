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
    // Re-encode the stream in native units, staging all new clusters
    // before replacing the FILE record. Sparse suffixes consume no LCNs.
    int compressed_payload(EditSet&t,Builder&b,Attr old,u64 bytes,const Change&ch,const char*name){
        if(g.C>4096||!old||r16(old.p+12)!=1||
           (old.remote()&&r16(old.p+34)!=4))return unsupported;
        const u32 unit=16*g.C;
        if(ceildiv(bytes,unit)*16>g.clusters)return full;
        Buffer plain,packed,last,storage;
        TRY(plain.alloc(h,unit));TRY(packed.alloc(h,unit+64));
        TRY(last.alloc(h,8192,false));TRY(storage.alloc(h,2048*sizeof(Run)));
        auto runs=(Run*)storage.p;u32 used_runs=0;
        auto append=[&](u64 lcn,u64 n){
            if(!n)return ok;
            if(used_runs){
                auto&prev=runs[used_runs-1];
                if((!lcn&&!prev.at)||(lcn&&prev.at&&prev.at+prev.count==lcn)){
                    prev.count+=n;return ok;
                }
            }
            if(used_runs==2048)return full;
            runs[used_runs++]={lcn,n};return ok;
        };
        for(u64 start=0;start<bytes;start+=unit){
            if(cancelled(h))return busy;
            memset(plain.p,0,unit);
            const auto end=min(start+unit,bytes),keep=min(old.size(),end);
            if(keep>start)TRY(transfer(old,start,plain.p,keep-start));
            const u64 lo=max(start,ch.offset),hi=min(end,ch.offset+ch.count);
            if(lo<hi)memcpy(plain.p+(lo-start),(const u8*)ch.data+(lo-ch.offset),hi-lo);
            u32 first=0;while(first<unit&&!plain.p[first])++first;
            if(first==unit){TRY(append(0,16));continue;}
            u32 size=0;
            for(u32 j=0;j<unit;j+=4096)
                size+=chunk_encode(plain.p+j,packed.p+size,(u16*)last.p);
            const u32 n=min(16,ceildiv(size,g.C));
            const u32 at=take(t.map.p,n);if(!at)return full;
            if(n<16)memset(packed.p+size,0,g.C*n-size);
            auto src=n==16?plain.p:packed.p;
            TRY(write(u64(at)*g.C,src,g.C*n));TRY(verify(u64(at)*g.C,src,g.C*n));
            TRY(append(at,n));TRY(append(0,16-n));
        }
        TRY(retire(old,t.retired.p));
        return b.remote(stream,bytes,g.C,runs,used_runs,name,false,1);
    }
