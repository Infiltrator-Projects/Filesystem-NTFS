    // SPDX-License-Identifier: GPL-3.0-or-later
    // Pre-NT4 data volumes can account for the backup within $Boot.
    // An alternate left behind by an older format is never sufficient.
    struct BootRepair {
        Buffer before,alternate;
        u64 position=0;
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
        TRY(read(0,b.before.p,s));
        const u64 end=h.volume_bytes-s,mid=h.volume_bytes/s/2*s;
        Buffer middle;TRY(middle.alloc(h,s,false));
        TRY(read(end,b.alternate.p,s));TRY(read(mid,middle.p,s));
        Geometry old_mid;
        const bool last=!decode_geometry(h,b.alternate.p,g)&&g.bytes==end;
        const bool centre=!decode_geometry(h,middle.p,old_mid)&&old_mid.bytes==h.volume_bytes&&
            old_mid.C==512&&old_mid.mirror==mid/s+1;
        if(last==centre)return reason;
        b.position=last?end:mid;
        if(centre){g=old_mid;memcpy(b.alternate.p,middle.p,s);}
        if(reason==missing)return zero_boot(b.before.p,s)?ok:reason;
        Geometry old;
        if(decode_geometry(h,b.before.p,old)!=reason)return corrupt;
        // Permit just one invalid field. Never reconcile plausible but
        // different volumes, boot programs, serials or partition offsets.
        return boot_field(b.before.p,b.alternate.p,s)?ok:reason;
    }
    // The midpoint may be ordinary file data. Even an intact BPB
    // there cannot authorize an edit. Prove the exact mapping from the
    // live $Boot record, including the run immediately before the mirror.
    int secondary_position(u64&pos)const{
        if(g.bytes==h.volume_bytes-g.sector){pos=g.bytes;return ok;}
        if(!nt4||!middle_boot||!active(7)||listed(7))return unsupported;
        const auto boot=attr(rec(7),stream);
        if(!boot||!boot.remote()||r16(boot.p+12)||boot.size()!=17*512||
           boot.initial()!=boot.size()||r64(boot.p+16)||r64(boot.p+24)!=16)return corrupt;
        u32 portions=0;
        TRY(boot.runs(g.clusters,nt4,[&](u64 vcn,u64 lcn,u64 n,bool hole){
            if(hole)return corrupt;
            if(!portions&&vcn==0&&lcn==0&&n==16){++portions;return ok;}
            if(portions==1&&vcn==16&&lcn==g.clusters/2&&n==1){++portions;return ok;}
            return corrupt;
        }));
        if(portions!=2)return corrupt;
        pos=g.clusters/2*g.C;return ok;
    }
    // Only an explicit repair may recreate a lost secondary. Reject a
    // complete but different BPB, conflicting serial or unrelated payload.
    int repair_secondary(u64&number){
        TRY(check());
        const u32 s=g.sector;
        if(h.volume_bytes-s!=g.bytes&&!middle_boot)return ok;
        u64 pos=0;TRY(secondary_position(pos));
        Buffer primary,other;TRY(primary.alloc(h,s,false));TRY(other.alloc(h,s,false));
        TRY(read(0,primary.p,s));TRY(read(pos,other.p,s));
        if(same(primary.p,other.p,s))return ok;
        Geometry alternative;
        if(!decode_geometry(h,other.p,alternative)||
           (!zero_boot(other.p,s)&&!boot_field(primary.p,other.p,s)))return corrupt;
        Volume fresh(h);TRY(fresh.open());
        if(fresh.g.bytes!=g.bytes||fresh.g.C!=g.C||fresh.g.R!=g.R||fresh.g.mft!=g.mft||
           fresh.g.mirror!=g.mirror||fresh.bitmap.size!=bitmap.size||
           !same(fresh.bitmap.p,bitmap.p,bitmap.size))return corrupt;
        TRY(fresh.prove_boot());
        TRY(verify(0,primary.p,s));TRY(verify(pos,other.p,s));
        if(cancelled(h))return busy;
        failed=true;
        TRY(write(pos,primary.p,s));TRY(flush());TRY(verify(pos,primary.p,s));
        TRY(check());failed=false;number=1;return ok;
    }
    int prove_boot(){
        if(dirty||log_active||backup.damaged||!active(7)||listed(7)||r64(rec(7)+32))return corrupt;
        u64 actual=0;TRY(secondary_position(actual));
        if(boot_repair.before.p&&actual!=boot_repair.position)return corrupt;
        const auto data=attr(rec(7),stream);
        if(!data||!data.remote()||r16(data.p+12)||data.initial()<g.sector||data.size()<g.sector)return corrupt;
        TRY(data.runs(g.clusters,nt4,[&](u64 vcn,u64 lcn,u64 n,bool hole){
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
        if(!observed.before.p||observed.position!=b.position||fresh.g.sector!=g.sector||used.size!=fresh.used.size||
           !same(used.p,fresh.used.p,used.size)||!same(b.before.p,observed.before.p,g.sector)||
           !same(b.alternate.p,observed.alternate.p,g.sector))return corrupt;
        TRY(verify(b.position,b.alternate.p,g.sector));TRY(verify(0,b.before.p,g.sector));
        if(cancelled(h))return busy;
        failed=true;
        TRY(write(0,b.alternate.p,g.sector));TRY(flush());
        TRY(verify(0,b.alternate.p,g.sector));TRY(check());
        b.before.reset();b.alternate.reset();
        dirty=failed=false;number=1;return ok;
    }
