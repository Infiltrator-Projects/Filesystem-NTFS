    // SPDX-License-Identifier: GPL-3.0-or-later
    // Provider-specific volume flag 2. Only inspect unallocated clusters.
    // A failed bulk transfer must be reproduced at a sector address. A
    // transport failure with no reproducible location aborts the operation.
    int scan_free(Buffer&found,u64&number)const{
        Buffer data;TRY(data.alloc(h,256*1024,false));TRY(found.alloc(h,bitmap.size));
        number=0;
        for(u64 i=0;i<g.clusters;){
            if(cancelled(h))return busy;
            u64 base,limit;TRY(bitmap_view(i,base,limit));
            if(windowed&&i==base)memset(found.p,0,found.size);
            if(bit(bitmap.p,i-base)){++i;continue;}
            const u64 first=i++;
            while(i<limit&&(i-first+1)*g.C<=data.size&&!bit(bitmap.p,i-base))++i;
            for(u64 pos=first*g.C;pos<i*g.C;){
                const u32 bytes=min(i*g.C-pos,data.size);
                int rc=read(pos,data.p,bytes);
                if(rc==io){
                    bool reproduced=false;
                    for(u64 at=pos;at<pos+bytes;at+=g.sector){
                        if(cancelled(h))return busy;
                        rc=read(at,data.p,g.sector);
                        if(!rc)continue;
                        if(rc!=io)return rc;
                        if(read(at,data.p,g.sector)!=io)return io;
                        // Confirm that the host still responds away from
                        // the defect. Never reserve a whole failed device.
                        TRY(read(0,data.p,g.sector));
                        const u64 cluster=at/g.C;
                        if(!cluster)return corrupt;
                        if(!bit(found.p,cluster-base)){mark(found.p,cluster-base,true);++number;}
                        reproduced=true;
                    }
                    if(!reproduced)return io;
                }else if(rc)return rc;
                pos+=bytes;
            }
        }
        return ok;
    }
    int verify_free_view(const Volume&live)const{
        if(g.bytes!=live.g.bytes||g.C!=live.g.C||g.sector!=live.g.sector||
           g.R!=live.g.R||g.mft!=live.g.mft||g.mirror!=live.g.mirror||
           windowed!=live.windowed||bitmap.size!=live.bitmap.size||g.clusters!=live.g.clusters)return busy;
        for(u64 at=0;at<g.clusters;){
            u64 base,end,other,stop;
            TRY(bitmap_view(at,base,end));TRY(live.bitmap_view(at,other,stop));
            if(base!=other||stop!=end||!same(bitmap.p,live.bitmap.p,ceildiv(end-base,8)))return busy;
            at=end;
        }
        for(u32 id=0;id<=8;id++){
            if(!active(id)||!live.active(id)||!same(rec(id),live.rec(id),g.R))return busy;
            // A bitmap can live in several FILEs. Compare each complete
            // continuation, even if its new run contains identical bits.
            const auto a=range(id),b=live.range(id);
            if(a.count!=b.count)return busy;
            for(u32 j=0;j<a.count;j++){
                const auto x=member(a.at+j),y=live.member(b.at+j);
                const u32 slot=owner(x);
                if(slot!=live.owner(y)||x.p-rec(slot)!=y.p-live.rec(slot)||
                   (slot!=id&&!same(rec(slot),live.rec(slot),g.R)))return busy;
            }
        }
        return ok;
    }
    int pin_defects(Volume&live,u64&number){
        TRY(verify_free_view(live));TRY(prepare_writer());
        const auto map=attr(rec(6),stream);
        if(r16(map.p+12)||map.initial()!=map.size())return unsupported;
        Buffer first,second;u64 n=0,again=0;
        TRY(scan_free(first,n));if(!n)return ok;
        TRY(scan_free(second,again));
        if(n!=again||!same(first.p,second.p,first.size))return io;
        second.reset();
        Buffer record,storage;TRY(record.alloc(h,g.R,false));
        memcpy(record.p,rec(8),g.R);
        const auto bad=attr(record.p,stream,"$Bad");
        if(!bad||!bad.remote()||r64(bad.p+16)||r64(bad.p+24)+1!=g.clusters||
           bad.size()!=g.clusters*g.C||(r16(bad.p+12)&&!bad.sparse()))return unsupported;
        // A listed $BadClus keeps its offsets and instances. Do not
        // shift following attributes whose offsets another view retains.
        if(listed(8)&&bad.p+r32(bad.p+4)+8!=record.p+r32(record.p+24))return unsupported;
        // Keep all previously allocated bad runs. New bad runs have
        // identical virtual and physical cluster numbers.
        TRY(storage.alloc(h,g.R*sizeof(Run),false));
        auto runs=(Run*)storage.p;u32 used_runs=0;
        auto append=[&](u64 start,u64 length,bool hole){
            if(used_runs){
                Run&last=runs[used_runs-1];
                if((hole&&!last.at)||(!hole&&last.at&&last.at+last.count==start)){
                    last.count+=length;return ok;
                }
            }
            if(used_runs>=g.R)return full;
            runs[used_runs++]={hole?0:start,length};return ok;
        };
        u64 added=0;
        TRY(bad.runs(g.clusters,nt4||preserved_bad(8,bad),[&](u64 vcn,u64 lcn,u64 len,bool hole){
            if(!hole)return lcn&&lcn==vcn?append(lcn,len,false):corrupt;
            const u64 stop=vcn+len;
            while(vcn<stop){
                if(cancelled(h))return busy;
                const bool defect=bit(first.p,vcn);
                const u64 start=vcn++;
                while(vcn<stop&&bit(first.p,vcn)==defect){
                    if(!(vcn%65536)&&cancelled(h))return busy;
                    ++vcn;
                }
                TRY(append(start,vcn-start,!defect));
                if(defect)added+=vcn-start;
            }
            return ok;
        }));
        if(added!=n)return corrupt;
        TRY(size_pairs(record.p,bad,runs,used_runs,bad.size(),bad.initial()));
        for(u64 j=0;j<bitmap.size;++j)first.p[j]|=bitmap.p[j];
        // Reopen after scanning. A change in allocation or the system
        // files invalidates the entire proposal before the first write.
        Volume fresh(h);TRY(fresh.open());TRY(fresh.available());TRY(fresh.verify_free_view(*this));
        TRY(fresh.prepare_writer());
        SizeChange undo(*this);TRY(undo.file_record(3,nullptr));
        TRY(undo.stage(map,0,nullptr,bitmap.size));TRY(undo.file_record(8,nullptr));
        if(cancelled(h))return busy;
        auto publish=[&](){
            TRY(set_dirty(true));
            TRY(store_map(first.p));TRY(flush());
            TRY(save(8,record.p));TRY(flush());
            TRY(set_dirty(false));return check();
        };
        const int rc=publish();
        if(rc){
            if(undo.undo())live.failed=true;
            return rc;
        }
        memcpy(live.rec(3),rec(3),g.R);memcpy(live.rec(8),rec(8),g.R);
        memcpy(live.bitmap.p,bitmap.p,bitmap.size);live.recount();
        number=n;return ok;
    }
