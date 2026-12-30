    // SPDX-License-Identifier: GPL-3.0-or-later
    // All offsets are relative to the host partition. The byte target
    // includes the secondary boot sector, unlike the BPB sector count.
    // No persistent private header is required.
    struct SizeChange {
        struct Part {
            Attr file{};u64 offset=0;
            Buffer before,after;
        } parts[16];
        Volume&v;
        u64 mirror;u32 used=0;
        explicit SizeChange(Volume&source):v(source),mirror(v.g.mirror){}
        int stage(Attr file,u64 pos,const u8*next,u32 length){
            if(used==sizeof(parts)/sizeof(*parts))return full;
            auto&p=parts[used++];p.file=file;p.offset=pos;
            TRY(p.before.alloc(v.h,length,false));
            if(file)TRY(v.transfer(file,pos,p.before.p,length));
            else TRY(v.read(pos,p.before.p,length));
            if(next){
                TRY(p.after.alloc(v.h,length,false));
                memcpy(p.after.p,next,length);
            }
            return ok;
        }
        int file_record(u32 id,u8*decoded){
            if(decoded)protect(decoded);
            TRY(stage(attr(v.rec(0),stream),u64(id)*v.g.R,decoded,v.g.R));
            if(id<v.mirror_live_slots())TRY(stage({},mirror*v.g.C+u64(id)*v.g.R,decoded,v.g.R));
            return ok;
        }
        int put_part(Part&p,Buffer&data){
            return p.file?v.transfer(p.file,p.offset,data.p,data.size,true):
                          v.write(p.offset,data.p,data.size);
        }
        // Keep the dirty indication until both copies of the boot sector,
        // both system FILEs, the directory cache and their mirrors agree.
        int commit(){
            TRY(v.set_dirty(true));
            for(u32 i=0;i<used;i++){
                auto&p=parts[i];if(!p.after.p)continue;
                TRY(put_part(p,p.after));
                // The alternate is the penultimate staged update.
                if(i+2==used){TRY(v.flush());TRY(v.verify(p.offset,p.after.p,p.after.size));}
            }
            TRY(v.flush());v.g.mirror=mirror;
            TRY(v.set_dirty(false));return v.check();
        }
        int undo(){
            // Restore the original dirty flag and its update sequence last.
            // A second I/O failure leaves the session closed to writes.
            for(u32 j=used;j-->0;){
                if(j==1)TRY(v.flush());
                TRY(put_part(parts[j],parts[j].before));
            }
            return v.flush();
        }
    };
    // Rewrite only the mapping-pair suffix. Preserve attribute instance
    // numbers, file references, flags, optional fields and neighbours.
    int size_pairs(u8*record,Attr a,const Run*runs,u32 count,u64 bytes,u64 initialized){
        u8 pairs[4096];u32 n=0;u64 previous=0,blocks=0,physical=0;
        for(u32 i=0;i<count;i++){
            const auto r=runs[i];if(!r.count||n>sizeof(pairs)-18)return full;
            u32 w=1,k=0;
            while(w<8&&(r.count>>(8*w-1)))++w;
            const auto target=r.at?r.at:UINT64_MAX;
            const auto delta=target-previous;
            if(r.at||nt4){
                k=1;while(k<8&&(int64_t(delta)>>(8*k-1))!=(int64_t(delta)<0?-1:0))++k;
                previous=target;if(r.at)physical+=r.count;
            }
            pairs[n++]=w|(k<<4);put(pairs+n,r.count,w);n+=w;
            put(pairs+n,delta,k);n+=k;blocks+=r.count;
        }
        pairs[n++]=0;
        const u32 at=a.p-record,off=r16(a.p+32),was=r32(a.p+4),need=align(off+n,8);
        const u32 used_bytes=r32(record+24);
        if(at+was>used_bytes||need>g.R-(used_bytes-was))return full;
        memmove(a.p+need,a.p+was,used_bytes-at-was);
        if(need<was)memset(record+used_bytes-was+need,0,was-need);
        w32(record+24,used_bytes-was+need);w32(a.p+4,need);
        w64(a.p+24,blocks-1);w64(a.p+40,blocks*g.C);w64(a.p+48,bytes);w64(a.p+56,initialized);
        if(a.sparse()){if(off<72)return corrupt;w64(a.p+64,physical*g.C);}
        memset(a.p+off,0,need-off);memcpy(a.p+off,pairs,n);return ok;
    }
    // Bad clusters are pinned to their own VCNs. Never move a defect,
    // forget one in a truncated tail, or turn an untested hole into data.
    int size_bad(u8*record,u64 target){
        auto bad=attr(record,stream,"$Bad");
        if(!bad||!bad.remote()||r64(bad.p+16)||bad.size()!=g.clusters*g.C||
           (r16(bad.p+12)&&!bad.sparse()))return unsupported;
        Buffer storage;TRY(storage.alloc(h,(g.R+1)*sizeof(Run)));
        auto*r=(Run*)storage.p;u32 n=0;
        TRY(bad.runs(g.clusters,nt4||preserved_bad(8,bad),[&](u64 start,u64 pos,u64 length,bool hole){
            if(!hole&&(start!=pos||!pos||start+length>target))return denied;
            if(start>=target)return ok;
            r[n++]={hole?0:pos,min(length,target-start)};return ok;
        }));
        if(r64(bad.p+24)+1!=g.clusters||!n)return corrupt;
        if(target>g.clusters){
            if(!r[n-1].at)r[n-1].count+=target-g.clusters;
            else r[n++]={0,target-g.clusters};
        }
        return size_pairs(record,bad,r,n,target*g.C,min(bad.initial(),target*g.C));
    }
    // Search both leaves and separator keys for the cached FILE_NAME.
    // Only the page holding the system entry can change.
    int size_index(SizeChange&edit,u8*header,u32 bytes,Attr nodes,u32 block,
                   u32 depth,u32&budget,u64 length,u32&matches,bool&changed){
        if(!budget||depth>12||bytes<16)return corrupt;
        --budget;u32 pos=r32(header),limit=r32(header+4);
        if(pos<16||pos%8||limit>bytes||pos>limit||r32(header+8)>bytes)return corrupt;
        while(limit-pos>=16){
            u8*p=header+pos;u32 n=r16(p+8),key=r16(p+10),flags=r16(p+12);
            if(n<16||n%8||n>limit-pos||flags>3||16+key+8*(flags&1)>n)return corrupt;
            if(flags&1){
                if(!nodes||!nodes.remote())return corrupt;
                const u64 vcn=r64(p+n-8),stride=g.C<=block?g.C:512;
                if(vcn>=nodes.size()/stride||vcn*stride%block)return corrupt;
                Buffer page;TRY(page.alloc(h,block,false));
                TRY(transfer(nodes,vcn*stride,page.p,block));TRY(restore(page.p,block,"INDX"));
                if(r64(page.p+16)!=vcn)return corrupt;
                bool update=false;
                TRY(size_index(edit,page.p+24,block-24,nodes,block,depth+1,budget,length,matches,update));
                if(update){protect(page.p);TRY(edit.stage(nodes,vcn*stride,page.p,block));}
            }
            if(flags&2)return ok;
            if(key<66||key!=66+2u*p[80])return corrupt;
            if((r64(p)&0xffffffffffffULL)==6){
                if(r64(p)!=reference(rec(6))||++matches!=1)return corrupt;
                if(r64(p+56)||r64(p+64)){
                    w64(p+56,align(length,g.C));w64(p+64,length);changed=true;
                }
            }
            pos+=n;
        }
        return corrupt;
    }
    int resize_volume(Volume&live,u64 bytes){
        if(!fits(bytes,g.sector)||g.bytes>h.volume_bytes-g.sector)return invalid;
        const u64 end=bytes-g.sector,target=end/g.C;
        if(!target||target>UINT32_MAX||target<=g.mft)return unsupported;
        if(live.g.bytes!=g.bytes||live.g.C!=g.C||live.g.R!=g.R||live.g.mft!=g.mft||
           live.g.mirror!=g.mirror||live.bitmap.size!=bitmap.size||
           !same(live.bitmap.p,bitmap.p,bitmap.size))return busy;
        for(u32 i=0;i<=8;i++){
            if(!active(i)||!live.active(i)||!same(rec(i),live.rec(i),g.R))return busy;
            if(listed(i)&&i!=0)return unsupported;
        }
        TRY(prepare_writer());
        Buffer boot,other;TRY(boot.alloc(h,g.sector,false));TRY(other.alloc(h,g.sector,false));
        TRY(read(0,boot.p,g.sector));TRY(read(g.bytes,other.p,g.sector));
        if(!same(boot.p,other.p,g.sector))return corrupt;
        if(r32(boot.p+80))return unsupported;
        if(end==g.bytes)return ok;
        auto data=attr(rec(7),stream);
        if(!data||!data.remote()||data.initial()<g.sector||r16(data.p+12))return corrupt;
        TRY(data.runs(g.clusters,nt4,[&](u64 vcn,u64 lcn,u64,bool hole){
            return hole||(!vcn&&lcn)?corrupt:ok;
        }));
        const auto map=attr(rec(6),stream);
        if(r64(map.p+16)||r16(map.p+12)||map.initial()!=map.size())return unsupported;
        const u64 length=align(ceildiv(target,8),8),units=ceildiv(length,g.C);
        Buffer remaining,next;
        TRY(remaining.alloc(h,bitmap.size,false));memcpy(remaining.p,bitmap.p,bitmap.size);
        // The old map, mirror and log remain live until the switch. Only
        // retire runs that will actually be replaced. All other owners
        // in the tail, including user data and bad clusters, block shrink.
        auto retire=[&](Attr file){
            return file.runs(g.clusters,nt4,[&](u64,u64 pos,u64 blocks,bool hole){
                if(hole||!pos)return corrupt;
                for(u64 j=0;j<blocks;j++)mark(remaining.p,pos+j,false);
                return ok;
            });
        };
        TRY(retire(map));
        struct SystemCopy {Attr data{};u64 to=0,blocks=0;Buffer record;};
        SystemCopy copy[2];
        for(u32 id=1;id<=2;id++){
            auto&part=copy[id-1];part.data=attr(rec(id),stream);
            if(!part.data||!part.data.remote()||r16(part.data.p+12)||r64(part.data.p+16))return unsupported;
            bool relocate=false;
            TRY(part.data.runs(g.clusters,nt4,[&](u64,u64 lcn,u64 blocks,bool hole){
                if(hole||!lcn)return corrupt;
                if(lcn+blocks>target)relocate=true;
                return ok;
            }));
            if(relocate){
                if(part.data.initial()!=part.data.size()||
                   r64(part.data.p+40)!=align(part.data.size(),g.C))return unsupported;
                part.blocks=ceildiv(part.data.size(),g.C);TRY(retire(part.data));
            }
        }
        for(u64 j=target;j<g.clusters;j++)if(bit(remaining.p,j))return denied;
        TRY(next.alloc(h,align(length,g.C)));
        const u64 keep=min(target,g.clusters);memcpy(next.p,remaining.p,ceildiv(keep,8));
        for(u64 j=keep;j<align(keep,8);j++)mark(next.p,j,false);
        for(u64 j=target;j<8*length;j++)mark(next.p,j,true);
        // Allocate each replacement in a disjoint, previously free run.
        // Preserve the old alternate until after the commit.
        auto reserve=[&](u64 blocks,u64&start){
            u64 run=0;
            for(u64 j=1;j<target;j++){
                if(bit(next.p,j)||(j<g.clusters&&bit(bitmap.p,j))||j==g.bytes/g.C)run=0;
                else if(++run==blocks){
                    start=j+1-blocks;
                    for(u64 k=0;k<blocks;k++)mark(next.p,start+k,true);
                    return ok;
                }
            }
            return full;
        };
        for(u32 id=2;id;id--){
            auto&part=copy[id-1];if(!part.blocks)continue;
            TRY(reserve(part.blocks,part.to));TRY(part.record.alloc(h,g.R,false));
            memcpy(part.record.p,rec(id),g.R);const Run destination{part.to,part.blocks};
            TRY(size_pairs(part.record.p,attr(part.record.p,stream),&destination,1,
                           part.data.size(),part.data.initial()));
        }
        u64 start=0;TRY(reserve(units,start));
        Buffer root,bitmap_file,bad_file;
        TRY(root.alloc(h,g.R,false));TRY(bitmap_file.alloc(h,g.R,false));TRY(bad_file.alloc(h,g.R,false));
        memcpy(root.p,rec(5),g.R);memcpy(bitmap_file.p,rec(6),g.R);memcpy(bad_file.p,rec(8),g.R);
        TRY(size_bad(bad_file.p,target));
        const Run where{start,units};
        TRY(size_pairs(bitmap_file.p,attr(bitmap_file.p,stream),&where,1,length,length));
        auto name=attr(bitmap_file.p,filename);
        if(!name||name.remote()||name.size()<66)return corrupt;
        if(r64(name.value()+40)||r64(name.value()+48)){
            w64(name.value()+40,units*g.C);w64(name.value()+48,length);
        }
        auto top=attr(root.p,rootkey,"$I30");if(!top||top.remote()||top.size()<32)return corrupt;
        const auto block=r32(top.value()+8);if(!power(block)||block<512||block>65536)return unsupported;
        SizeChange edit(*this);TRY(edit.file_record(3,nullptr));
        if(copy[0].blocks){
            edit.mirror=copy[0].to;w64(boot.p+56,edit.mirror);
        }
        for(u32 id=1;id<=2;id++)if(copy[id-1].blocks)TRY(edit.file_record(id,copy[id-1].record.p));
        bool changed=false;u32 budget=walk_budget(attr(rec(5),indexdata,"$I30"),block),matches=0;
        TRY(size_index(edit,top.value()+16,top.size()-16,attr(rec(5),indexdata,"$I30"),
                       block,0,budget,length,matches,changed));
        if(matches!=1)return corrupt;
        if(changed)TRY(edit.file_record(5,root.p));
        TRY(edit.file_record(6,bitmap_file.p));TRY(edit.file_record(8,bad_file.p));
        w64(boot.p+40,end/g.sector);
        TRY(edit.stage({},end,boot.p,g.sector));TRY(edit.stage({},0,boot.p,g.sector));
        if(cancelled(h))return busy;
        for(auto&part:copy)if(part.blocks){
            const u64 capacity=part.blocks*g.C;
            Buffer data_copy;TRY(data_copy.alloc(h,min(1*MiB,capacity)));
            for(u64 pos=0;pos<capacity;pos+=data_copy.size){
                if(cancelled(h))return busy;
                const u64 n=min(data_copy.size,capacity-pos);
                const u64 size=part.data.size();
                if(pos+n>size)memset(data_copy.p,0,n);
                if(pos<size)TRY(transfer(part.data,pos,data_copy.p,min(n,size-pos)));
                TRY(write(part.to*g.C+pos,data_copy.p,n));TRY(verify(part.to*g.C+pos,data_copy.p,n));
            }
        }
        TRY(write(start*g.C,next.p,next.size));TRY(flush());TRY(verify(start*g.C,next.p,next.size));
        TRY(verify(0,other.p,g.sector));TRY(verify(g.bytes,other.p,g.sector));
        if(cancelled(h))return busy;
        const int rc=edit.commit();
        if(rc){
            if(edit.undo())live.failed=true;
            return rc;
        }
        live.failed=true;return ok;
    }
