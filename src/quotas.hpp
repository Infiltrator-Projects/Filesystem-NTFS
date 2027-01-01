    // SPDX-License-Identifier: GPL-3.0-or-later
    // NTFS 3.x owner IDs are local to the volume. $O maps an owner SID
    // to the key of the version-2 quota control entry in $Q.
    static constexpr char quota_policy[]="system.ntfs_quota_control";
    static constexpr char quota_rows[]="system.ntfs_quota";
    static constexpr char quota_file[]="system.ntfs_quota_charge";
    static constexpr u32 track=0x10,enforce=0x20,requested=0x40;
    u32 quota_slot=0;
    bool tracking=false;
    struct Quotas {
        Catalog owners{"$O",0x11,0},rows{"$Q",0x10,1};
        u8*find(u32 id)const{
            u32 lo=0,hi=rows.used;
            while(lo<hi){
                u32 mid=lo+(hi-lo)/2;
                auto p=rows.data()[mid].bytes;
                if(r32(p+16)==id)return p+20;
                if(r32(p+16)<id)lo=mid+1;else hi=mid;
            }
            return nullptr;
        }
        u32 owner(const u8*sid,u32 bytes)const{
            if(!bytes||bytes>68)return 0;
            EntryKey key{};w16(key.bytes+10,bytes);memcpy(key.bytes+16,sid,bytes);
            u32 lo=0,hi=owners.used;
            while(lo<hi){
                auto mid=lo+(hi-lo)/2;
                const auto p=owners.data()[mid].bytes;
                const auto order=owners.compare_key(p,key.bytes);
                if(!order)return r32(p+16+bytes);
                if(order<0)lo=mid+1;else hi=mid;
            }
            return 0;
        }
        int ensure(const Host&h,const u8*sid,u32 bytes,u32&id){
            if(!bytes||sid_size(sid,bytes)!=bytes)return invalid;
            id=owner(sid,bytes);if(id)return ok;
            u32 last=r32(rows.data()[rows.used-1].bytes+16);
            if(last>=UINT32_MAX-1)return full;
            id=max(256,last+1);
            EntryKey map{},record{};auto a=map.bytes,b=record.bytes;
            w16(a,16+bytes);w16(a+2,4);w16(a+8,align(20+bytes,8));w16(a+10,bytes);
            memcpy(a+16,sid,bytes);w32(a+16+bytes,id);
            w16(b,20);w16(b+2,48+bytes);w16(b+8,align(68+bytes,8));w16(b+10,4);w32(b+16,id);
            w32(b+20,2);w32(b+24,1);w64(b+36,stamp(h));
            memcpy(b+44,find(1)+24,16);memcpy(b+68,sid,bytes);
            TRY(owners.change(h,map));return rows.change(h,record,false,true);
        }
    };
    int read_quotas(u32 slot,Quotas&q,bool proof=false)const{
        if(!slot)return missing;
        TRY(read_catalog(slot,q.rows,proof));TRY(read_catalog(slot,q.owners,proof));
        if(q.rows.used!=q.owners.used+1||!q.find(1))return corrupt;
        for(u32 i=0;i<q.rows.used;i++){
            auto p=q.rows.data()[i].bytes;
            const auto id=r32(p+16);
            if(r32(p+20)!=2)return unsupported;
            if(id==1){if(r16(p+2)!=48)return unsupported;continue;}
            if(id<256||r16(p+2)<=48||q.owner(p+68,r16(p+2)-48)!=id)return corrupt;
        }
        return ok;
    }
    // An explicit offline repair may retire paired version-2 owners.
    // A zero charge alone is insufficient. Even an empty live file
    // can still refer to a deleted owner, as can a system record.
    int finish_quota_deletes(Volume&live,u64&number){
        if(nt4||mixed_files)return unsupported;
        TRY(prepare_writer());
        if(!quota_slot)return unsupported;
        if(count!=live.count||g.R!=live.g.R||g.C!=live.g.C||g.mft!=live.g.mft||
           g.bytes!=live.g.bytes||used.size!=live.used.size||bitmap.size!=live.bitmap.size||
           !same(used.p,live.used.p,used.size)||!same(bitmap.p,live.bitmap.p,bitmap.size))return corrupt;
        Quotas q;TRY(read_quotas(quota_slot,q,true));
        auto defaults=q.find(1);
        const u32 state=r32(defaults+4);
        if(state&~0x9f1u)return unsupported;
        u32 remove=0;
        for(u32 j=1;j<q.rows.used;j++){
            auto p=q.rows.data()[j].bytes;
            u32 flags=r32(p+24);
            if(flags&~7u)return unsupported;
            if(!(flags&4))continue;
            // Never retire the built-in administrators row or a charged ID.
            if(r32(p+16)<=256||r64(p+28))return unsupported;
            ++remove;
        }
        if(bool(state&0x800)!=bool(remove))return corrupt;
        if(!remove)return ok;
        if(!tracking)return unsupported;
        for(u32 j=0;j<loaded;j++){
            if(cancelled(h))return busy;
            if(!active(j))continue;
            if(j>=live.loaded||!same(rec(j),live.rec(j),g.R))return corrupt;
            if(r64(rec(j)+32))continue;
            auto si=logical_attr(j,standard);
            if(!si||si.remote()||si.size()<72){
                if(user_record(j)||(si&&(si.remote()||si.size()!=48)))return unsupported;
                continue;
            }
            auto id=r32(si.value()+48);
            if(!id){
                if(user_record(j))return unsupported;
                continue;
            }
            auto owner=q.find(id);
            if(!owner||id<256||(r32(owner+4)&4))return corrupt;
        }
        // Compact the SID map while the original numeric lookup remains
        // intact. Keep unrelated owner limits, timestamps and usage exact.
        u32 kept=0;
        for(u32 j=0;j<q.owners.used;j++){
            auto p=q.owners.data()[j].bytes;
            auto row=q.find(r32(p+16+r16(p+10)));
            if(!row)return corrupt;
            if(!(r32(row+4)&4))q.owners.data()[kept++]=q.owners.data()[j];
        }
        if(kept+remove!=q.owners.used)return corrupt;
        q.owners.used=kept;kept=1;
        for(u32 j=1;j<q.rows.used;j++)
            if(!(r32(q.rows.data()[j].bytes+24)&4))q.rows.data()[kept++]=q.rows.data()[j];
        if(kept+remove!=q.rows.used)return corrupt;
        q.rows.used=kept;w32(defaults+4,state&~0x800u);
        EditSet t;TRY(t.prepare(*this));
        Catalog*index[]={&q.owners,&q.rows};
        RangeUndo undo(*this);range_undo=&undo;
        auto apply=[&](){
            TRY(stage_catalogs(t,quota_slot,index,2));
            TRY(commit(t,false,true));
            Volume fresh(h);TRY(fresh.open());TRY(fresh.available());TRY(fresh.check());
            Quotas after;TRY(fresh.read_quotas(quota_slot,after,true));
            auto matches=[](const Catalog&a,const Catalog&b){
                return a.used==b.used&&same(a.storage.p,b.storage.p,u64(a.used)*sizeof(EntryKey));
            };
            return matches(q.owners,after.owners)&&matches(q.rows,after.rows)?ok:corrupt;
        };
        const int rc=apply();range_undo=nullptr;
        if(rc){
            if(undo.restore()){live.failed=true;return io;}
            return rc;
        }
        memcpy(live.bitmap.p,bitmap.p,bitmap.size);
        memcpy(live.rec(3),rec(3),g.R);memcpy(live.rec(quota_slot),rec(quota_slot),g.R);
        live.write_ready=false;live.recount();number=remove;return ok;
    }
    int locate_quota(){
        quota_slot=0;tracking=false;
        if(nt4)return ok;
        u32 slot=0;int rc=lookup(11,"$Quota",slot);
        if(rc==missing)return ok;
        if(rc)return rc;
        if(slot<16||slot==journal_slot)return corrupt;
        quota_slot=slot;
        Catalog rows("$Q",0x10,1);TRY(read_catalog(slot,rows));
        if(!rows.used||r32(rows.data()[0].bytes+16)!=1)return corrupt;
        const u32 flags=r32(rows.data()[0].bytes+24);
        tracking=(flags&(track|enforce))!=0;
        return ok;
    }
    int quota_query(const Node&n,const char*key,void*out,u32 cap,u32*size)const{
        if(nt4)return unsupported;
        if(equal(key,quota_file)){
            if(!user_record(n.id))return denied;
            auto si=logical_attr(n.id,standard);
            if(!si||si.remote()||si.size()<72)return unsupported;
            *size=12;if(cap<12)return full;
            memcpy(out,si.value()+48,4);memcpy((u8*)out+4,si.value()+56,8);return ok;
        }
        if(n.id!=5)return invalid;
        u32 slot=0;TRY(lookup(11,"$Quota",slot));Quotas q;TRY(read_quotas(slot,q));
        auto d=(u8*)out;
        if(equal(key,quota_policy)){
            // FILE_FS_CONTROL_INFORMATION, including its trailing padding.
            *size=48;if(cap<*size)return full;
            auto row=q.find(1);auto flags=r32(row+4);
            memset(d,0,48);memcpy(d+24,row+24,16);
            w32(d+40,(flags&enforce?2:flags&track?1:0)|((flags&0x180)>>3));return ok;
        }
        // FILE_QUOTA_INFORMATION records. Each NextEntryOffset is aligned
        // to eight bytes. SID length never includes padding.
        u64 required=0;
        for(u32 k=1;k<q.rows.used;k++)required+=align(40+r16(q.rows.data()[k].bytes+2)-48,8);
        if(required>UINT32_MAX)return unsupported;
        *size=required;if(cap<required)return full;
        for(u32 k=1;k<q.rows.used;k++){
            auto p=q.rows.data()[k].bytes;u32 bytes=r16(p+2)-48;
            const u32 span=align(40+bytes,8);memset(d,0,span);
            if(k+1<q.rows.used)w32(d,span);
            w32(d+4,bytes);memcpy(d+8,p+36,8);memcpy(d+16,p+28,8);
            memcpy(d+24,(r32(p+24)&1?q.find(1):p+20)+24,16);
            memcpy(d+40,p+68,bytes);d+=span;
        }
        return ok;
    }
    // Charge the logical lengths of DATA streams once per base FILE.
    // Compression, link count, run count and allocated capacity are irrelevant.
    int quota_assign(EditSet&t,Quotas&q,u32 slot,u8*record,bool check_limit){
        auto si=attr(record,standard);
        if(!si||si.remote()||si.size()<72)return unsupported;
        if(r64(record+32))return corrupt;
        const u32 key=r32(si.value()+52);
        Buffer raw;const u8*sid=nullptr;u32 bytes=0;
        if(t.new_sd&&key==t.new_sd){
            sid=t.new_owner;bytes=sid_size(sid,sizeof t.new_owner);
        }else{
            if(!key)return unsupported;
            TRY(shared_security(key,raw));
            auto sd=raw.p+20;u32 offset=r32(sd+4);
            if(!offset||offset>raw.size-20)return unsupported;
            sid=sd+offset;bytes=sid_size(sid,raw.size-20-offset);
        }
        if(!bytes)return unsupported;
        u32 owner;TRY(q.ensure(h,sid,bytes,owner));
        auto row=q.find(owner);if(!row)return corrupt;
        u64 charge=0;
        auto inspect=[&](Attr a){
            if(a.type()==stream&&!low(a)){
                if(a.size()>INT64_MAX-charge)return full;
                charge+=a.size();
            }
            return ok;
        };
        TRY(visit(record,g.R,inspect));
        if(attr(record,attrlist)){
            // Count retained and newly staged extension records, once each.
            for(u32 i=first_user;i<count;i++)if(i!=slot&&bit(t.mft_bits.p,i)){
                auto p=rec(i);
                for(u32 k=0;k<t.n;k++)if(t.id(k)==i){p=t.record(k);break;}
                if(r64(p+32)==reference(record))TRY(visit(p,g.R,inspect));
            }
        }
        auto previous=r64(row+8);
        if(previous>INT64_MAX-charge)return full;
        auto defaults=q.find(1);
        const auto limit=r64((r32(row+4)&1?defaults:row)+32);
        if(check_limit&&(r32(defaults+4)&enforce)&&limit!=UINT64_MAX&&
           previous+charge>limit&&charge>check_prior_charge(slot,owner))return full;
        w64(row+8,previous+charge);
        w32(si.value()+48,owner);w64(si.value()+56,charge);return ok;
    }
    u64 check_prior_charge(u32 slot,u32 owner)const{
        if(!active(slot))return 0;
        auto si=attr(rec(slot),standard);
        return si&&!si.remote()&&si.size()>=72&&r32(si.value()+48)==owner?r64(si.value()+56):0;
    }
    int publish_quotas(EditSet&t,Quotas&q){
        const auto when=stamp(h);
        for(u32 i=1;i<q.rows.used;i++){
            auto row=q.rows.data()[i].bytes+20;
            auto flags=r32(row+4);
            auto defaults=q.find(1);
            if(flags&1)memcpy(row+24,defaults+24,16);
            const auto threshold=r64(row+24),hard=r64(row+32),used=r64(row+8);
            const bool over=hard!=UINT64_MAX&&used>=hard;
            w32(row+4,(flags&~2u)|(over?2u:0u));
            if(threshold==UINT64_MAX||used<threshold)w64(row+40,0);
            else if(!r64(row+40))w64(row+40,when);
        }
        TRY(t.reserve_parent(*this,1));
        Catalog*indexes[]={&q.owners,&q.rows};
        return stage_catalogs(t,quota_slot,indexes,2);
    }
    int quota_edit(EditSet&t){
        if(!tracking||!t.n)return ok;
        if(mixed_files)return unsupported;
        Quotas q;TRY(read_quotas(quota_slot,q));
        if(r32(q.find(1)+4)&0xe00)return unsupported;
        bool changed=false;
        for(u32 i=0;i<t.n;i++){
            const auto slot=t.id(i);
            if(slot<first_user||slot==journal_slot||slot==quota_slot)continue;
            auto after=t.record(i);const bool alive=bit(t.mft_bits.p,slot);
            if(active(slot)&&!r64(rec(slot)+32)){
                auto prior=attr(rec(slot),standard);
                if(!prior||prior.remote()||prior.size()<72)return unsupported;
                const auto owner=r32(prior.value()+48);
                auto row=q.find(owner);const auto charge=r64(prior.value()+56);
                if(!row||r64(row+8)<charge)return corrupt;
                w64(row+8,r64(row+8)-charge);changed=true;
            }
            if(alive&&!r64(after+32)){
                TRY(quota_assign(t,q,slot,after,true));changed=true;
            }
        }
        return changed?publish_quotas(t,q):ok;
    }
    int configure_quota(const Node&n,const char*key,const void*data,u32 bytes){
        if(nt4)return unsupported;
        if(n.id!=5||!data)return invalid;
        const bool policy=equal(key,quota_policy);
        const auto raw=(const u8*)data;
        if(policy?bytes!=48:bytes<48)return invalid;
        const u64 soft=r64(raw+24),hard=r64(raw+32);
        if((soft!=UINT64_MAX&&soft>INT64_MAX)||(hard!=UINT64_MAX&&hard>INT64_MAX)||
           (soft!=UINT64_MAX&&hard!=UINT64_MAX&&soft>hard))return invalid;
        TRY(prepare_writer());
        if(mixed_files)return unsupported;
        Quotas q;TRY(read_quotas(quota_slot,q));
        if(r32(q.find(1)+4)&0xc00)return unsupported;
        u32 id=1;
        if(policy){
            if(r64(raw)||r64(raw+8)||r64(raw+16)||r32(raw+44))return invalid;
            const auto flags=r32(raw+40);
            if((flags&~0x33u)||(flags&3)==3)return invalid;
            auto row=q.find(1);
            w32(row+4,((flags&3)?track|requested:0)|((flags&3)==2?enforce:0)|((flags&0x30)<<3));
        }else{
            const auto length=r32(raw+4);
            if(r32(raw)||length!=bytes-40||sid_size(raw+40,length)!=length)return invalid;
            TRY(q.ensure(h,raw+40,length,id));
            w32(q.find(id)+4,r32(q.find(id)+4)&~1u);
        }
        auto row=q.find(id);
        w64(row+16,stamp(h));w64(row+24,soft);w64(row+32,hard);
        const bool enabled=(r32(q.find(1)+4)&track)!=0;
        EditSet t;
        if(policy){
            u32 live=0;
            for(u32 i=first_user;i<count;i++)
                if(active(i)&&user_record(i)&&!r64(rec(i)+32))++live;
            TRY(t.prepare(*this,live+1));
            for(u32 k=1;k<q.rows.used;k++)w64(q.rows.data()[k].bytes+28,0);
            for(u32 i=first_user;i<count;i++){
                if(cancelled(h))return busy;
                if(!active(i)||!user_record(i)||r64(rec(i)+32))continue;
                TRY(t.add(*this,i));auto p=t.record(t.n-1);memcpy(p,rec(i),g.R);
                if(enabled)TRY(quota_assign(t,q,i,p,false));
                else{
                    auto si=attr(p,standard);
                    if(!si||si.remote()||si.size()<72)return unsupported;
                    w32(si.value()+48,0);w64(si.value()+56,0);
                }
            }
        }else TRY(t.prepare(*this));
        TRY(publish_quotas(t,q));TRY(commit(t,false,true));tracking=enabled;return ok;
    }
