    // SPDX-License-Identifier: GPL-3.0-or-later
    // Inspect only the last logical sector of the selected partition.
    // An alternate left behind by an older format is never sufficient.
    struct BootRepair {
        Buffer before,alternate;
    } boot_repair;
    static bool zero_boot(const u8*p,u32 s){
        for(u32 i=0;i<s;i++)if(p[i])return false;
        return true;
    }
    static bool boot_field(const u8*one,const u8*other,u32 s){
        struct Field {u32 start,length;};
        constexpr Field fields[]={{11,2},{13,1},{40,8},{48,8},{56,8},{64,1},{510,2}};
        for(const auto f:fields){
            const u32 end=f.start+f.length;
            if(same(one,other,f.start)&&same(one+end,other+end,s-end))return true;
        }
        return false;
    }
    int alternate_geometry(int reason){
        const auto s=h.logical_sector_bytes;
        if((reason!=corrupt&&reason!=unsupported&&reason!=missing)||readonly(h)||!fits(h.volume_bytes,s))return reason;
        auto&b=boot_repair;
        TRY(b.before.alloc(h,s,false));TRY(b.alternate.alloc(h,s,false));
        TRY(read(0,b.before.p,s));TRY(read(h.volume_bytes-s,b.alternate.p,s));
        if(decode_geometry(h,b.alternate.p,g)||
           g.bytes!=h.volume_bytes-s)return reason;
        if(reason==missing)return zero_boot(b.before.p,s)?ok:reason;
        Geometry old;
        if(decode_geometry(h,b.before.p,old)!=reason)return corrupt;
        // Permit just one invalid field. Never reconcile plausible but
        // different volumes, boot programs, serials or partition offsets.
        return boot_field(b.before.p,b.alternate.p,s)?ok:reason;
    }
    // Only an explicit repair may recreate a lost secondary. Reject a
    // complete but different BPB, conflicting serial or unrelated payload.
    int repair_secondary(u64&number){
        TRY(check());
        const u32 s=g.sector;
        if(h.volume_bytes-s!=g.bytes)return ok;
        Buffer primary,other;TRY(primary.alloc(h,s,false));TRY(other.alloc(h,s,false));
        TRY(read(0,primary.p,s));TRY(read(g.bytes,other.p,s));
        if(same(primary.p,other.p,s))return ok;
        Geometry alternative;
        if(!decode_geometry(h,other.p,alternative)||
           (!zero_boot(other.p,s)&&!boot_field(primary.p,other.p,s)))return corrupt;
        Volume fresh(h);TRY(fresh.open());
        if(fresh.g.bytes!=g.bytes||fresh.g.C!=g.C||fresh.g.R!=g.R||fresh.g.mft!=g.mft||
           fresh.g.mirror!=g.mirror||fresh.bitmap.size!=bitmap.size||
           !same(fresh.bitmap.p,bitmap.p,bitmap.size))return corrupt;
        TRY(fresh.prove_boot());
        TRY(verify(0,primary.p,s));TRY(verify(g.bytes,other.p,s));
        if(cancelled(h))return busy;
        failed=true;
        TRY(write(g.bytes,primary.p,s));TRY(flush());TRY(verify(g.bytes,primary.p,s));
        TRY(check());failed=false;number=1;return ok;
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
