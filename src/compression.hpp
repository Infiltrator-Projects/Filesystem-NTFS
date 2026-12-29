    // LZNT1 resets the dictionary at each 4 KiB chunk. Displacement
    // precision grows as more history becomes available in that chunk.
    static int decompress(const u8*input,u32 length,u8*out,u32 capacity){
        u32 cursor=0,base=0;
        memset(out,0,capacity);
        while(cursor+2<=length&&base<capacity){
            const u16 head=r16(input+cursor);cursor+=2;
            if(!head)return ok;
            const u32 end=cursor+(head&4095u)+1;
            if((head&0x7000)!=0x3000||end>length||capacity-base<4096)return corrupt;
            u8*chunk=out+base;
            if(!(head&0x8000)){
                if(end-cursor!=4096)return corrupt;
                memcpy(chunk,input+cursor,4096);cursor=end;
            }else{
                u32 pos=0;
                while(cursor<end){
                    const u8 tag=input[cursor++];
                    for(u32 bit=0;bit<8&&cursor<end;bit++){
                        if(pos>=4096)return corrupt;
                        if(!(tag&(1u<<bit))){chunk[pos++]=input[cursor++];continue;}
                        if(!pos||end-cursor<2)return corrupt;
                        const u16 code=r16(input+cursor);cursor+=2;
                        unsigned shift=12;
                        for(u32 written=pos-1;written>=16;written>>=1)--shift;
                        const u32 back=(code>>shift)+1,count=(code&((1u<<shift)-1))+3;
                        if(back>pos||count>4096-pos)return corrupt;
                        // Overlap is intentional for repeated strings.
                        for(u32 j=0;j<count;j++){chunk[pos]=chunk[pos-back];++pos;}
                    }
                }
            }
            base+=4096;
        }
        return ok;
    }
    int compressed_read(Attr a,u64 pos,void*data,u64 length)const{
        if(a.type()!=stream||g.C>4096||r16(a.p+34)!=4||
           r16(a.p+32)<72||r16(a.p+12)!=1)return unsupported;
        const u32 unit=g.C*16;
        const u64 stop=min(pos+length,a.initial());
        auto out=(u8*)data;
        memset(out,0,length);
        if(pos>=stop)return ok;
        Buffer packed,plain;TRY(packed.alloc(h,unit,false));TRY(plain.alloc(h,unit,false));
        for(u64 start=pos/unit*unit;start<stop;start+=unit){
            const u64 first=start/g.C;
            u32 live=0,covered=0;bool padding=false;
            TRY(a.runs(g.clusters,[&](u64 v,u64 block,u64 count,bool hole){
                const u64 lo=max(first,v),hi=min(first+16,v+count);
                if(lo>=hi)return ok;
                covered+=hi-lo;
                if(hole){padding=true;return ok;}
                if(padding)return corrupt;
                const u64 lcn=block+lo-v;
                for(u64 j=0;j<hi-lo;j++)if(!bit(bitmap.p,lcn+j))return corrupt;
                TRY(read(lcn*g.C,packed.p+live*g.C,(hi-lo)*g.C));live+=hi-lo;return ok;
            }));
            if(covered!=16)return corrupt;
            if(!live)continue;
            const u8*source=packed.p;
            if(live!=16){
                TRY(decompress(packed.p,live*g.C,plain.p,unit));source=plain.p;
            }
            const u64 lo=max(start,pos),hi=min(start+unit,stop);
            memcpy(out+(lo-pos),source+(lo-start),hi-lo);
        }
        return ok;
    }
