    // SPDX-License-Identifier: GPL-3.0-or-later
    // Explicit offline preparation for a later Windows mount. This
    // changes only $UpCase, never the volume revision or a FILE name.
    // A change to the weight of even one stored character would require
    // rebuilding indexes and checking for collisions. Refuse that case.
    int upgrade_case(Volume&live,u64&number){
        if(!nt4||middle_boot||original_revision!=ntfs12||mixed_files||listed(10)||
           !active(10)||!live.active(10)||!live.nt4||live.middle_boot)return unsupported;
        TRY(verify_free_view(live));TRY(prepare_writer());TRY(load_case());TRY(live.load_case());
        const auto up=attr(rec(10),stream);
        constexpr u32 bytes=131072;
        if(!up||!up.remote()||up.size()!=bytes||up.initial()!=bytes||r16(up.p+12)||
           !same(live.rec(10),rec(10),g.R)||!same(uppercase.p,live.uppercase.p,bytes))return corrupt;
        TRY(up.runs(g.clusters,nt4,[](u64,u64,u64,bool hole){return hole?corrupt:ok;}));
        Buffer target,prior;TRY(target.alloc(h,bytes,false));TRY(prior.alloc(h,bytes,false));
        modern_case(target.p);
        if(same(target.p,uppercase.p,bytes))return ok;
        memcpy(prior.p,target.p,bytes);historical_case(prior.p);
        if(!same(prior.p,uppercase.p,bytes))return unsupported;
        auto unchanged=[&](const u8*p,u32 n){
            for(u32 i=0;i<n;i++){
                const u32 off=2*r16(p+2*i);
                if(r16(target.p+off)!=r16(prior.p+off))return unsupported;
            }
            return ok;
        };
        for(u32 i=0;i<count;i++)if(active(i)){
            if(cancelled(h))return busy;
            TRY(visit(rec(i),g.R,[&](Attr a){
                if(a.p[9])TRY(unchanged(a.p+r16(a.p+10),a.p[9]));
                if(a.type()==filename){
                    if(!valid_name(a))return corrupt;
                    TRY(unchanged(a.value()+66,a.value()[64]));
                }
                if(a.type()==rootkey&&!a.named("$I30"))return unsupported;
                return ok;
            }));
            if((r16(rec(i)+22)&2)&&!r64(rec(i)+32))
                TRY(entries(i,[&](u32,const u8*key){return unchanged(key+66,key[64]);}));
        }
        // Retain both original copies of $Volume and all original data
        // until the replacement has been durably written and reread.
        SizeChange saved(*this);TRY(saved.file_record(3,nullptr));
        TRY(saved.stage(up,0,nullptr,bytes));
        if(!same(saved.parts[saved.used-1].before.p,prior.p,bytes))return busy;
        if(cancelled(h))return busy;
        auto apply=[&](){
            TRY(set_dirty(true));TRY(transfer(up,0,target.p,bytes,true));TRY(flush());
            TRY(transfer(up,0,prior.p,bytes));if(!same(prior.p,target.p,bytes))return io;
            TRY(set_dirty(false));return check();
        };
        const int rc=apply();
        if(rc){
            if(saved.undo())live.failed=true;
            return rc;
        }
        memcpy(live.rec(3),rec(3),g.R);memcpy(live.uppercase.p,target.p,bytes);
        number=1;return ok;
    }
