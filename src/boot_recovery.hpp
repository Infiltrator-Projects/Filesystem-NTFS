    // SPDX-License-Identifier: GPL-3.0-or-later
    // Inspect only the last logical sector of the selected partition.
    // An alternate left behind by an older format is never sufficient.
    struct BootRepair {
        Buffer before,alternate;
    } boot_repair;
    int alternate_geometry(int reason){
        const auto s=h.logical_sector_bytes;
        if((reason!=corrupt&&reason!=unsupported)||readonly(h)||!fits(h.volume_bytes,s))return reason;
        auto&b=boot_repair;
        TRY(b.before.alloc(h,s,false));TRY(b.alternate.alloc(h,s,false));
        TRY(read(0,b.before.p,s));TRY(read(h.volume_bytes-s,b.alternate.p,s));
        if(!same(b.before.p+3,"NTFS    ",8)||decode_geometry(h,b.alternate.p,g)||
           g.bytes!=h.volume_bytes-s)return reason;
        Geometry old;
        if(decode_geometry(h,b.before.p,old)!=reason)return corrupt;
        // Permit just one invalid field. Never reconcile plausible but
        // different volumes, boot programs, serials or partition offsets.
        struct Field {u32 start,length;};
        constexpr Field fields[]={{11,2},{13,1},{40,8},{48,8},{56,8},{64,1},{510,2}};
        for(const auto f:fields){
            u32 end=f.start+f.length;
            if(same(b.before.p,b.alternate.p,f.start)&&same(b.before.p+end,b.alternate.p+end,s-end))return ok;
        }
        return reason;
    }
    int prove_boot(){
        if(dirty||log_active||backup.damaged||!active(7)||listed(7)||r64(rec(7)+32))return corrupt;
        const auto data=attr(rec(7),stream);
        if(!data||!data.remote()||r16(data.p+12)||data.initial()<g.sector||data.size()<g.sector)return corrupt;
        TRY(data.runs(g.clusters,[&](u64 vcn,u64 lcn,u64 n,bool hole){
            return hole||!n||(!vcn&&lcn)?corrupt:ok;
        }));
        u64 physical_zero=0;TRY(physical(0,physical_zero));
        if(physical_zero!=g.mft*g.C)return corrupt;
        TRY(load_through(count));TRY(audit(false,true));
        if(dirty||log_active)return corrupt;
        if(!nt4){
            u32 slot;Catalog ids("$O",0x13,4);
            TRY(object_table(ids,slot));
        }
        dirty=true;return ok;
    }
    int restore_boot(const Volume&fresh,u64&number){
        auto&b=boot_repair;
        const auto&observed=fresh.boot_repair;
        if(!observed.before.p||fresh.g.sector!=g.sector||used.size!=fresh.used.size||
           !same(used.p,fresh.used.p,used.size)||!same(b.before.p,observed.before.p,g.sector)||
           !same(b.alternate.p,observed.alternate.p,g.sector))return corrupt;
        TRY(verify(g.bytes,b.alternate.p,g.sector));TRY(verify(0,b.before.p,g.sector));
        if(cancelled(h))return busy;
        failed=true;
        TRY(write(0,b.alternate.p,g.sector));TRY(flush());
        TRY(verify(0,b.alternate.p,g.sector));TRY(check());
        b.before.reset();b.alternate.reset();
        dirty=failed=false;number=1;return ok;
    }
