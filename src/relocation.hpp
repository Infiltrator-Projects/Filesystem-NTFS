    // Rebuild physical ownership using every nonresident attribute. Never
    // infer that an unseen cluster is free or repair a dirty flag alone.
    Buffer recovered;
    u64 surplus=0;
    bool write_ready=false;
    // NTFS mirrors at least four FILE records or a complete cluster.
    // Check its physical run against the boot record before updating it.
    u32 mirror_slots()const{return max(4,g.C/g.R);}
    // Windows maintains the system records within the first cluster.
    // Additional space in a large 3.1 mirror contains unused FILE slots.
    // Do not install live user files there. A later Windows edit would
    // leave their copies stale even after a successful clean dismount.
    // NTFS-3G may populate the remaining records as well. If the
    // original mirror contains active copies, maintain that convention.
    u32 mirror_live_slots()const{
        return short_files||backup.full_cluster?mirror_slots():min(16,mirror_slots());
    }
    struct MirrorPlan {
        Buffer before,after;
        u32 damaged=0;
        bool full_cluster=false;
    } backup,primary;
    // Limit recovery to the mandatory system prefix, even if a third
    // party has filled the rest of a large mirror with live records.
    u32 recovery_slots()const{return min(16,mirror_slots());}
    static bool lost_signature(const u8*p){
        return !r32(p)||r32(p)==UINT32_MAX||same(p,"BAAD",4);
    }
    // Only a uniform erased prefix can extend past the signature.
    // The record body and every protected trailer must agree. Longer
    // losses also need an independent root reference.
    static bool erased_prefix(const u8*p,u32 n){
        if(*p&&*p!=255)return false;
        for(u32 i=1;i<n;i++)if(p[i]!=*p)return false;
        return true;
    }
    // An erased update sequence array can be reconstructed only from
    // an intact second FILE. Match every protected sector trailer, not
    // just the array length or the first sector. Require precise bounds.
    bool lost_array(const u8*before,const u8*source)const{
        const u32 off=r16(source+4),count=r16(source+6),end=off+2*count;
        if((off!=42&&off!=48)||count!=1+g.R/512||end>=510||
           r16(source+20)!=align(end,8)||!same(source,"FILE",4))return false;
        const auto seq=r16(source+off);
        if(!seq||seq==0xffff||!same(before+end,source+end,g.R-end))return false;
        if(!erased_prefix(before,end)&&
           (!same(before,source,off)||!erased_prefix(before+off,2*count)))return false;
        for(u32 j=510;j<g.R;j+=512)if(r16(before+j)!=seq)return false;
        return true;
    }
    // Recover one wholly erased first sector only on a 512-byte host.
    // No part of an erased record may act as its own witness. Preserve
    // at least one full sector, with the expected update sequence, and
    // require a separate root index reference in corroborate_headers.
    bool lost_first_sector(const u8*before,const u8*source)const{
        if(g.sector!=512||g.R<1024||!erased_prefix(before,512)||
           !same(source,"FILE",4)||!same(before+512,source+512,g.R-512))return false;
        const u32 off=r16(source+4),count=r16(source+6);
        if((off!=42&&off!=48)||count!=g.R/512+1||r16(source+20)!=align(off+2*count,8))return false;
        const u32 seq=r16(source+off);
        if(!seq||seq==0xffff)return false;
        for(u32 j=510;j<g.R;j+=512)if(r16(source+j)!=seq)return false;
        return true;
    }
    int compatible_copy(const u8*before,const u8*source)const{
        if(lost_array(before,source)||lost_first_sector(before,source))return ok;
        if(lost_signature(before)){
            if(!same(source,"FILE",4))return corrupt;
            for(u32 n=4;n<=16;n*=2)
                if((n==4||erased_prefix(before,n))&&same(before+n,source+n,g.R-n))return ok;
            // Only entire groups of fields. A surviving sequence that
            // disagrees with the copy is not evidence of header loss.
            const u32 usa=r16(source+4);
            if(usa!=42&&usa!=48)return corrupt;
            for(u32 n=24;n<=usa;n+=8)
                if(erased_prefix(before,n)&&same(before+n,source+n,g.R-n))return ok;
            if(usa==42&&erased_prefix(before,usa)&&same(before+usa,source+usa,g.R-usa))return ok;
            return corrupt;
        }
        if(!same(before,source,510))return corrupt;
        for(u32 at=512;at<g.R;at+=512){
            if(same(before+at,source+at,510))continue;
            const u8 fill=before[at];
            if(fill&&fill!=255)return corrupt;
            for(u32 j=1;j<512;j++)if(before[at+j]!=fill)return corrupt;
        }
        return ok;
    }
    int open_record(u8*p,u32 slot,bool maintenance){
        if(!maintenance||readonly(h)||slot>=recovery_slots()||g.R<g.sector||g.R>4096)return validate(p,slot);
        const auto off=r16(p+4);
        const bool prefix=erased_prefix(p,8);
        if(!prefix&&((off!=42&&off!=48)||r16(p+6)!=1+g.R/512))return validate(p,slot);
        bool torn=false;
        if(!prefix)for(u32 end=512;end<=g.R;end+=512)if(r16(p+end-2)!=r16(p+off))torn=true;
        if(!torn&&!lost_signature(p))return validate(p,slot);
        if(boot_repair.before.p)return corrupt;
        // FILE zero must be validated before its mapping pairs are used.
        // Recheck the physical location after the full MFT has been bound.
        auto&plan=primary;
        if(!plan.before.p){
            const u32 region=recovery_slots()*g.R;
            TRY(plan.before.alloc(h,region,false));TRY(plan.after.alloc(h,region,false));
            TRY(read(g.mft*g.C,plan.before.p,plan.before.size));
            memcpy(plan.after.p,plan.before.p,plan.before.size);
        }
        auto prev=plan.before.p+slot*g.R,next=plan.after.p+slot*g.R;
        if(!same(p,prev,g.R))return corrupt;
        if(same(prev,next,g.R)){
            TRY(read(g.mirror*g.C+slot*g.R,next,g.R));
            TRY(compatible_copy(prev,next));++plan.damaged;
        }
        memcpy(p,next,g.R);return validate(p,slot);
    }
    // After binding the complete table, corroborate each lost sequence
    // with one exact root index key. entries() verifies the on-disk
    // 48-bit file number and 16-bit sequence before the callback.
    int corroborate_headers(const MirrorPlan&plan)const{
        for(u32 i=0;i<plan.before.size/g.R;i++){
            const auto prev=plan.before.p+u64(i)*g.R,next=plan.after.p+u64(i)*g.R;
            if(same(prev,next,g.R))continue;
            if(!lost_array(prev,next)&&!lost_first_sector(prev,next)&&
               (!lost_signature(prev)||same(prev+16,next+16,g.R-16)))continue;
            if(i>=recovery_slots()||i>=12||i==5||!active(i)||r64(rec(i)+32)||
               !r16(rec(i)+16)||r16(rec(i)+18)!=1||r16(next+16)!=r16(rec(i)+16))return corrupt;
            const auto name=logical_attr(i,filename);
            if(!valid_name(name)||r64(name.value())!=reference(rec(5)))return corrupt;
            u32 matches=0;
            TRY(entries(5,[&](u32 id,const u8*k){
                if(id!=i)return ok;
                if(r64(k)!=reference(rec(5))||k[64]!=name.value()[64]||
                   !same(k+64,name.value()+64,2+2u*k[64]))return corrupt;
                ++matches;return ok;
            }));
            if(matches!=1)return corrupt;
        }
        return ok;
    }
    int prove_primary(){
        if(dirty||log_active||backup.damaged||boot_repair.before.p)return corrupt;
        for(u64 at=0;at<primary.before.size;at+=g.sector){
            u64 pos=0;TRY(physical(at,pos));
            if(pos!=g.mft*g.C+at)return corrupt;
        }
        TRY(verify(g.mft*g.C,primary.before.p,primary.before.size));
        TRY(verify(g.mirror*g.C,primary.after.p,primary.after.size));
        TRY(corroborate_headers(primary));
        // Validate the repaired view with all ownership maps and native
        // restart records before making it eligible for explicit repair.
        TRY(load_through(count));TRY(audit(false,true));
        if(dirty||log_active)return corrupt;
        if(!nt4){
            u32 slot;Catalog ids("$O",0x13,4);
            TRY(object_table(ids,slot));TRY(check_points());
        }
        dirty=true;return ok;
    }
    // Trust only a validated primary. For a lost leading sector require
    // the surviving sectors and independent system-file reference.
    // An intact but divergent record is never a torn-sector repair.
    int stage_copy(MirrorPlan&plan,const Buffer&raw,u32 i,u8*scratch)const{
        if(g.R<g.sector||g.R>4096)return unsupported;
        if(!plan.damaged){
            TRY(plan.before.alloc(h,raw.size,false));TRY(plan.after.alloc(h,raw.size,false));
            memcpy(plan.before.p,raw.p,raw.size);memcpy(plan.after.p,raw.p,raw.size);
        }
        auto source=plan.after.p+i*g.R;
        auto before=plan.before.p+i*g.R;
        TRY(transfer(attr(rec(0),stream),u64(i)*g.R,source,g.R));
        memcpy(scratch,source,g.R);TRY(decode_file(scratch,g.R,i));
        if(!same(scratch,rec(i),g.R))return corrupt;
        TRY(compatible_copy(before,source));
        ++plan.damaged;return ok;
    }
    // For relocation recovery publish the exact clean successor to the
    // mirror first. An interrupted update is recognisable only if all
    // protected bytes agree, including the next update sequence, every
    // trailer, the file reference and the complete original attributes.
    bool prepared_clean=false;
    int clean_successor(Buffer&out)const{
        TRY(out.alloc(h,g.R,false));memcpy(out.p,rec(3),g.R);
        auto state=attr(out.p,volinfo);
        if(!state||state.remote()||state.size()<12||!(r16(state.value()+10)&1))return corrupt;
        w16(state.value()+10,r16(state.value()+10)&~1u);
        protect(out.p);return ok;
    }
    int mirrors(MirrorPlan*plan=nullptr,bool*prepared=nullptr)const{
        const auto mirror=attr(rec(1),stream);
        const u32 bytes=mirror_slots()*g.R;
        if(!mirror||!mirror.remote()||mirror.size()!=bytes||mirror.initial()!=bytes||
           r16(mirror.p+12))return corrupt;
        u64 seen=0;
        TRY(file_runs(mirror,[&](u64 v,u64 l,u64 n,bool hole){
            if(hole||v!=seen||l!=g.mirror+v)return corrupt;
            seen+=n;return ok;
        }));
        if(seen!=ceildiv(bytes,g.C))return corrupt;
        Buffer copy,scratch;TRY(copy.alloc(h,bytes,false));
        TRY(read(g.mirror*g.C,copy.p,copy.size));
        if(plan)TRY(scratch.alloc(h,g.R,false));
        for(u32 i=0;i<min(count,mirror_slots());i++){
            if(!active(i))continue;
            auto p=copy.p+i*g.R;
            if(prepared&&i==3){
                Buffer next;TRY(clean_successor(next));
                if(same(p,next.p,g.R)){*prepared=true;continue;}
            }
            if(plan){memcpy(scratch.p,p,g.R);p=scratch.p;}
            if(decode_file(p,g.R,i)){
                if(!plan)return corrupt;
                TRY(stage_copy(*plan,copy,i,p));
                if(i>=16)plan->full_cluster=true;
                continue;
            }
            if(same(p,rec(i),g.R)){
                if(plan&&i>=16&&(r16(p+22)&1u))plan->full_cluster=true;
            }else{
                // Windows reserves an entire cluster for the mirror.
                // On large-cluster media, entries beyond the first
                // system records can still be unused FILE templates.
                // They cannot establish the contents of a live record.
                if(i<mirror_live_slots()||r16(p+22)||r16(p+18)||r64(p+8)||
                   r64(p+32)||r32(p+44)!=i||r16(p+4)!=48)return corrupt;
                TRY(visit(p,g.R,[](Attr a){return a.remote()?corrupt:ok;}));
            }
        }
        return ok;
    }
    int restore_copy(MirrorPlan&plan,const MirrorPlan&observed,u64 pos,u64&number){
        if(!plan.damaged||plan.damaged!=observed.damaged||
           plan.before.size!=observed.before.size||plan.after.size!=observed.after.size||
           !same(plan.before.p,observed.before.p,plan.before.size)||
           !same(plan.after.p,observed.after.p,plan.after.size))return corrupt;
        if(&plan==&primary)TRY(verify(g.mirror*g.C,plan.after.p,plan.after.size));
        TRY(verify(pos,plan.before.p,plan.before.size));
        failed=true;
        for(u32 j=0;j<plan.before.size;j+=g.sector){
            auto old=plan.before.p+j,next=plan.after.p+j;
            if(same(old,next,g.sector))continue;
            if(cancelled(h))return busy;
            TRY(verify(pos+j,old,g.sector));
            const int rc=write(pos+j,next,g.sector);
            if(rc){
                // A host can return failure after changing a prefix.
                // Restore just this attempted sector. Earlier repaired
                // sectors remain independently verifiable after reopen.
                TRY(write(pos+j,old,g.sector));TRY(flush());TRY(verify(pos+j,old,g.sector));
                return rc;
            }
        }
        TRY(flush());TRY(verify(pos,plan.after.p,plan.after.size));TRY(check());
        number=plan.damaged;plan.damaged=0;plan.before.reset();plan.after.reset();
        dirty=failed=false;return ok;
    }
    // LFS 2.0 reserves two banks of sixteen tail copies. The original
    // page address is a 32-bit field at offset 60 in a tail RCRD.
    // Accept only a complete clean client restart in this layout.
    int clean_log2(Attr log,const u8*r){
        constexpr u32 first=34*4096;
        if(log.size()<first+4096||r16(r+14)!=2||r32(r+16)>=64)return unsupported;
        const u64 lsn=r64(r),mask=UINT64_MAX>>r32(r+16);
        const u64 offset=(lsn&mask)*8;
        const u32 at=offset%4096,length=r32(r+32);
        if(offset<first||offset>=log.size()||at<64||at>4096-48||
           length<64||length>4096-at-48)return unsupported;
        const u64 base=offset-at;
        Buffer page,record;TRY(page.alloc(h,4096,false));
        for(u32 k=0;k<=32;k++){
            if(cancelled(h))return busy;
            const u64 pos=k?(k+1)*4096:base;
            TRY(transfer(log,pos,page.p,4096));
            auto p=page.p;
            if(!same(p,"RCRD",4)){
                if(!k||(r32(p)&&r32(p)!=UINT32_MAX))return corrupt;
                continue;
            }
            TRY(restore(p,4096,"RCRD"));
            if(r16(p+4)!=40||r64(p+32)>r64(p+8)||r64(p+8)>lsn)return unsupported;
            if(k&&(r32(p+60)<first||r32(p+60)>=log.size()||r32(p+60)%4096))return corrupt;
            if(r64(p+32)!=lsn){
                if(!k||r64(p+8)==lsn)return corrupt;
                continue;
            }
            if(r32(p+60)!=(k?base:0)||!(r32(p+16)&1)||r64(p+8)!=lsn||
               r16(p+24)!=at+48+align(length,8))return corrupt;
            const auto q=p+at;
            if(r64(q)!=lsn||r32(q+24)!=length||r16(q+28)!=r16(r+84)||
               r16(q+30)||r32(q+32)!=2||r16(q+40))return corrupt;
            if(!record.p){
                TRY(record.alloc(h,48+length,false));memcpy(record.p,q,48+length);
            }else if(!same(record.p,q,48+length))return corrupt;
        }
        return record.p?ok:unsupported;
    }
#include "checkpoint.hpp"
    // Early RSTR layouts keep the single client at offset 40 (1.0)
    // or 48 (1.1). The 64-byte client offset and clean bit became
    // conventional later. A free-list entry, no in-use client, matching
    // copies and an empty native checkpoint are independent evidence.
    int early_restart(Attr log,const u8*pages){
        const bool first=!r16(pages+26);
        if(r16(pages+28)!=1||r16(pages+26)>1||(!short_files&&!mixed_files))return unsupported;
        const u32 offset=first?40:48;
        const bool active_pair=!first&&r16(pages+48+10)==0xffff&&r16(pages+48+12)==0;
        for(u32 i=0;i<2;i++){
            auto r=pages+i*4096+48;
            if(!r64(r)||r16(r+8)!=1||r32(r+16)!=3u+__builtin_clzll(log.size())||
               r16(r+20)!=offset+160||r16(r+22)!=offset||r64(r+24)!=log.size()||
               r16(r+36)!=48||r16(r+38)!=(first?48:64))return corrupt;
            auto client=r+offset;
            if(r64(client)>r64(r)||r64(client+8)!=r64(r)||r16(client+16)!=0xffff||
               r16(client+18)!=0xffff||r32(client+28)!=8||!same(client+32,"N\0T\0F\0S\0",8))return corrupt;
            if(active_pair){
                if(r16(r+10)!=0xffff||r16(r+12)||r16(r+14))return unsupported;
            }else if(r16(r+10)||r16(r+12)!=0xffff||r16(r+14)>1)return unsupported;
        }
        auto r=pages+48;
        if(active_pair)return metadata_checkpoint(log,r);
        if(!same(r,r+4096,160+offset))return unsupported;
        const auto lsn=r64(r);const auto shift=r32(r+16);
        const u64 pos=(lsn&(UINT64_MAX>>shift))*8;
        const u32 at=pos%4096,size=r32(r+32);
        if(pos<4*4096||pos>=log.size()||at<r16(r+38)||size<64||size>4096-48||
           at>4096-48-size)return corrupt;
        Buffer page;TRY(page.alloc(h,4096,false));TRY(transfer(log,pos-at,page.p,4096));
        TRY(restore(page.p,4096,"RCRD"));
        const auto row=page.p+at;
        if(r64(page.p+8)!=lsn||r64(row)!=lsn||r64(row+8)||r64(row+16)||
           r32(row+24)!=size||r16(row+30)||r32(row+32)!=2||r32(row+36)||
           r16(row+40)||r64(row+56)>lsn)return corrupt;
        for(u32 n=16;n<64;n+=8)if(r64(row+48+n))return unsupported;
        return ok;
    }
    // For an active LFS client gather a read-only recovery plan first.
    int checkpoint_log(Attr log){
        if(log.size()<65536||log.size()%4096)return unsupported;
        Buffer pages;TRY(pages.alloc(h,8192,false));TRY(transfer(log,0,pages.p,8192));
        for(u32 i=0;i<2;i++){
            u8*p=pages.p+i*4096;
            TRY(restore(p,4096,"RSTR"));
            if(r16(p+4)!=30||(r64(p+8)&&(r16(p+26)||r16(p+28)!=1))||r32(p+16)!=4096||r32(p+20)!=4096||
               r16(p+24)!=48||!same(p+26,pages.p+26,4))return unsupported;
        }
        if(r64(pages.p+8)||r64(pages.p+4104))return plan10(log,pages.p);
        if(r16(pages.p+48+22)<64)return early_restart(log,pages.p);
        for(u32 i=0;i<2;i++){
            const auto p=pages.p+i*4096;
            if(!((r16(p+28)==1&&r16(p+26)==1)||(r16(p+28)==2&&!r16(p+26))))return unsupported;
            const u8*r=p+48;
            if(!r64(r)||r16(r+8)!=1||r16(r+10)!=0xffff||r16(r+12)!=0||
               (r16(r+14)!=2&&r16(r+14)!=0)||r32(r+16)!=3u+__builtin_clzll(log.size())||
               r16(r+20)!=224||r16(r+22)!=64||r64(r+24)!=log.size()||
               r16(r+36)!=48||r16(r+38)!=64)return unsupported;
            const u8*client=r+64;
            if(r64(client)>r64(r)||(r16(r+14)==2&&r64(client+8)!=r64(r))||
               r16(client+16)!=0xffff||r16(client+18)!=0xffff||
               r32(client+28)!=8||!same(client+32,"N\0T\0F\0S\0",8))return unsupported;
        }
        auto r=pages.p+48;
        const bool banked=r16(pages.p+28)==2;
        const bool activating=r16(r+14)==2&&r16(r+4096+14)==0;
        if(activating){
            // Prove the exact transition from a clean checkpoint. The
            // client, oldest LSN and every other restart field must agree.
            if(r64(r)<13||r64(r+4096)<=r64(r)||r32(r+4096+32)!=40)return unsupported;
            u8 prior[224];memcpy(prior,r+4096,224);
            finish_restart(prior,r64(r)-13);
            if(!same(prior,r,224)||r64(r+4096+72)!=r64(r)||r64(r+4096+64)!=r64(r)-13)
                return unsupported;
            memcpy(r,r+4096,224);
        }else if(r16(r+14)==2){
            if(!same(r,r+4096,224))return unsupported;
            return banked?clean_log2(log,r):ok;
        }
        // Only an exclusive, durable host may plan and apply recovery.
        // Check both restart pages before returning this status.
        if(readonly(h))return busy;
        // NT 4 uses a different client layout. Restrict 3.x volumes
        // containing short headers to LFS 1.1 and fixed resident edits.
        if(nt4||((short_files||mixed_files)&&banked))return unsupported;
        // Only the specific mixed restart pair proved by prepare_log
        // can be resumed. Never elect a winner by LSN alone.
        if(r16(r+4096+14)!=2&&!same(r,r+4096,224))return unsupported;
        if(r16(attr(rec(3),volinfo).value()+10)&1)return unsupported;
        TRY(prepare_log(log,r,banked,nullptr,activating));log_active=true;dirty=true;return ok;
    }
    int check_log(u64 limit){
        Attr log=attr(rec(2),stream);
        if(!log||!log.remote()||!log.size()||(!readonly(h)&&log.size()>256*MiB)||
           log.initial()!=log.size()||r16(log.p+12))return unsupported;
        limit=min(limit,log.size());
        Buffer chunk;TRY(chunk.alloc(h,min(16384,limit),false));
        for(u64 i=0;i<limit;i+=chunk.size){
            if(cancelled(h))return busy;
            const u32 n=min(limit-i,chunk.size);
            TRY(transfer(log,i,chunk.p,n));
            if(!i&&n>=4&&same(chunk.p,"RSTR",4)){
                if(dirty&&!log_active)return unsupported;
                return checkpoint_log(log);
            }
            if(!i&&(mixed_files||(r16(attr(rec(3),volinfo).value()+10)&0x80)))return unsupported;
            // SSE2 is baseline amd64. Unaligned loads are confined to
            // complete vectors. All remaining bytes are checked separately.
            using Pair=u64 __attribute__((vector_size(16)));
            Pair a={UINT64_MAX,UINT64_MAX},b=a;
            u32 k=0;
            for(;k+32<=n;k+=32){
                Pair x,y;__builtin_memcpy(&x,chunk.p+k,16);__builtin_memcpy(&y,chunk.p+k+16,16);
                a&=x;b&=y;
            }
            if((a[0]&a[1]&b[0]&b[1])!=UINT64_MAX)return unsupported;
            for(;k<n;k++)if(chunk.p[k]!=255)return unsupported;
        }
        return ok;
    }
    // A clean mount is initially a reader. No mutating operation, including
    // growth and relocation, may issue a write before the first full audit.
    // Cache success only for the lifetime of this exclusive lease.
    int prepare_writer(){
        if(readonly(h))return denied;
        if(!write_ready){
            TRY(audit(false,true));TRY(check_names());
            if(!nt4)TRY(check_points());
            TRY(locate_journal(journal_slot));TRY(locate_quota());write_ready=true;
        }
        return ok;
    }
    int audit(bool recoverable,bool mutation){
        if(backup.damaged)TRY(verify(g.mirror*g.C,backup.before.p,backup.before.size));
        else{
            const bool retry=recoverable&&mutation&&dirty&&!readonly(h)&&!log_active&&
                             !primary.damaged&&!boot_repair.before.p;
            if(retry)prepared_clean=false;
            TRY(mirrors(nullptr,retry?&prepared_clean:nullptr));
        }
        if(mutation){
            u32 file_id;
            int hiber=lookup(5,"hiberfil.sys",file_id);
            if(hiber!=missing)return hiber==ok?denied:hiber;
            if(!log_active)TRY(check_log(256*MiB));
            if(log_active){
                if(prepared_clean)return corrupt;
                if(!recoverable)return busy;
                recoverable=false; // Require exact ownership, never infer allocation during redo.
            }
        }
        Buffer owned,eligible;TRY(owned.alloc(h,bitmap.size));
        if(recoverable)TRY(eligible.alloc(h,bitmap.size));
        if(recoverable&&windowed)return denied;
        surplus=0;
        // Compare ownership against every window, including unused bits
        // in a partial final byte only up to the declared cluster count.
        for(u64 at=0;at<g.clusters;){
            u64 base,limit;TRY(bitmap_view(at,base,limit));
            if(at)memset(owned.p,0,owned.size);
            for(u32 i=0;i<loaded;i++)if(active(i)){
                TRY(visit(rec(i),g.R,[&](Attr a){
                    if(!a.remote())return ok;
                    if(r16(a.p+12)&encrypted){
                        if(r16(a.p+12)!=encrypted||a.type()!=stream)return unsupported;
                        const auto ref=r64(rec(i)+32);
                        const u32 base=ref?u32(ref):i;
                        auto si=attr(rec(base),standard);
                        if(!si||si.remote()||si.size()<36||!(r32(si.value()+32)&encrypted)||
                           !logical_attr(base,utility,"$EFS"))return corrupt;
                    }
                    if((r16(a.p+12)&0xff)&&(a.type()!=stream||r16(a.p+12)!=1)&&
                       !directory_continuation(a))return unsupported;
                    const bool can_move=user_record(i)&&(!r64(rec(i)+32)||user_record(u32(r64(rec(i)+32))))&&(!r16(a.p+12)||a.mapped()||r16(a.p+12)==encrypted)&&
                        (a.type()==stream||(a.type()==indexdata&&a.named("$I30")));
                    return a.runs(g.clusters,nt4||preserved_bad(i,a),[&](u64,u64 l,u64 n,bool hole){
                        if(hole)return ok;
                        const auto stop=min(limit,l+n);
                        for(u64 j=max(base,l);j<stop;j++){
                            const u64 k=j-base;
                            if(!bit(bitmap.p,k)||bit(owned.p,k))return corrupt;
                            mark(owned.p,k,true);
                            if(can_move&&recoverable)mark(eligible.p,k,true);
                        }
                        return ok;
                    });
                }));
            }
            if(!recoverable){
                const auto n=limit-base;
                if(!same(owned.p,bitmap.p,n/8))return corrupt;
                for(u64 k=n&~u64(7);k<n;k++)if(bit(owned.p,k)!=bit(bitmap.p,k))return corrupt;
            }
            at=limit;
        }
        if(!recoverable)return ok;
        for(u64 i=0;i<g.clusters;i++)if(bit(owned.p,i)!=bit(bitmap.p,i))++surplus;
        // When the primary still carries its dirty bit but every map
        // already agrees, only a matching, advanced mirror is evidence
        // of a final write still due. An isolated dirty bit is insufficient.
        if(!surplus&&prepared_clean&&!log_active)return ok;
        if(!surplus||surplus>262144)return unsupported;
        // Link surplus clusters by a cheap content fingerprint. The final
        // test always compares every byte and consumes each live copy once.
        struct Match {u32 cluster,next;u64 tag;};
        const u32 buckets=65536;
        Buffer links,heads,live,extra;
        TRY(links.alloc(h,surplus*sizeof(Match)));TRY(heads.alloc(h,4*buckets));
        TRY(live.alloc(h,g.C,false));TRY(extra.alloc(h,g.C,false));
        auto list=(Match*)links.p;auto first=(u32*)heads.p;
        auto tag=[&](u8*p){u64 t=0;for(u32 k=0;k<g.C;k+=8)t=t*65599+r64(p+k);return t^(t>>32);};
        u32 n=0;
        for(u32 i=0;i<g.clusters;i++)if(bit(bitmap.p,i)&&!bit(owned.p,i)){
            TRY(read(u64(i)*g.C,extra.p,g.C));const u64 value=tag(extra.p);
            auto&head=first[value%buckets];list[n]={i,head,value};head=++n;
        }
        u32 left=n;
        auto consume=[&](){
            const u64 value=tag(live.p);
            auto link=&first[value%buckets];
            while(*link){
                auto&m=list[*link-1];
                if(m.tag==value){
                    TRY(read(u64(m.cluster)*g.C,extra.p,g.C));
                    if(same(live.p,extra.p,g.C)){*link=m.next;--left;break;}
                }
                link=&m.next;
            }
            return ok;
        };
        for(u32 i=0;left&&i<g.clusters;i++)if(bit(eligible.p,i)){
            TRY(read(u64(i)*g.C,live.p,g.C));TRY(consume());
        }
        // Before the FILE switch a materialised value still has its only
        // live copy in the MFT. The staged cluster must match all its
        // bytes including zero-filled slack. Consume each such value once.
        for(u32 i=scan_start();left&&i<count;i++)if(active(i)&&user_record(i)){
            TRY(visit(rec(i),g.R,[&](Attr a){
                if(!left||a.type()!=stream||a.remote()||!a.size()||a.size()>g.C||r16(a.p+12))return ok;
                memset(live.p,0,g.C);memcpy(live.p,a.value(),a.size());return consume();
            }));
        }
        if(left)return corrupt;
        TRY(recovered.alloc(h,bitmap.size,false));memcpy(recovered.p,bitmap.p,bitmap.size);
        for(u32 i=0;i<n;i++)mark(recovered.p,list[i].cluster,false);
        return ok;
    }
    int check(){
        Host ro=h;ro.capabilities=(h.capabilities&~(IFS_FS_HOST_DURABLE|IFS_FS_HOST_DISCARD))|IFS_FS_HOST_READ_ONLY;
        ro.write_at=nullptr;ro.flush=nullptr;ro.discard=nullptr;
        Volume fresh(ro);TRY(fresh.open());TRY(fresh.audit(false,false));TRY(fresh.check_names());
        if(!fresh.nt4){
            u32 slot;Catalog ids("$O",0x13,4);
            TRY(fresh.object_table(ids,slot));TRY(fresh.check_points());
        }
        return ok;
    }
    int recover(u64&number,bool explicit_repair=false){
        if(primary.damaged&&!explicit_repair)return unsupported;
        Volume fresh(h);TRY(fresh.open(boot_repair.before.p||primary.damaged));
        if(!fresh.dirty||fresh.log_active!=log_active||fresh.records.size!=records.size||
           !same(fresh.records.p,records.p,records.size)||fresh.bitmap.size!=bitmap.size||
           !same(fresh.bitmap.p,bitmap.p,bitmap.size))return corrupt;
        if(cancelled(h))return busy;
        if(boot_repair.before.p)return restore_boot(fresh,number);
        if(backup.damaged||fresh.backup.damaged||primary.damaged||fresh.primary.damaged){
            if(g.mirror!=fresh.g.mirror||g.C!=fresh.g.C||g.R!=fresh.g.R||g.mft!=fresh.g.mft||
               g.bytes!=fresh.g.bytes||used.size!=fresh.used.size||!same(used.p,fresh.used.p,used.size))
                return corrupt;
            if(primary.damaged||fresh.primary.damaged)
                return restore_copy(primary,fresh.primary,g.mft*g.C,number);
            return restore_copy(backup,fresh.backup,g.mirror*g.C,number);
        }
        if(log_active){
            if(log_plan.version10!=fresh.log_plan.version10||
               log_plan.resume!=fresh.log_plan.resume||log_plan.source.size!=fresh.log_plan.source.size||
               !same(log_plan.source.p,fresh.log_plan.source.p,log_plan.source.size))return corrupt;
            const auto&other=fresh.log_plan;
            if(log_plan.damaged!=other.damaged||log_plan.base!=other.base||
               (log_plan.damaged&&!same(log_plan.repairs.p,other.repairs.p,
                                        log_plan.damaged*ReplayPlan::stride))||
               log_plan.proof.size!=other.proof.size||
               (log_plan.proof.size&&!same(log_plan.proof.p,other.proof.p,other.proof.size)))return corrupt;
            return replay_log(number);
        }
        if(prepared_clean!=fresh.prepared_clean||fresh.surplus!=surplus||
           (!fresh.surplus&&!prepared_clean)||g.mirror!=fresh.g.mirror||
           g.C!=fresh.g.C||g.R!=fresh.g.R||g.mft!=fresh.g.mft||
           g.bytes!=fresh.g.bytes||used.size!=fresh.used.size||
           !same(used.p,fresh.used.p,used.size))return corrupt;
        if(recovered.size!=fresh.recovered.size||
           (recovered.size&&!same(fresh.recovered.p,recovered.p,recovered.size)))return corrupt;
        if(prepared_clean&&!explicit_repair)return unsupported;
        if(range_undo)return busy;
        TRY(fresh.check_names());
        if(!fresh.nt4){
            u32 slot;Catalog ids("$O",0x13,4);
            TRY(fresh.object_table(ids,slot));TRY(fresh.check_points());
        }
        Buffer next;TRY(clean_successor(next));
        const u64 target=g.mirror*g.C+3ull*g.R;
        failed=true;
        // Keep the primary dirty until both the expected mirror and
        // the allocation map have reached stable storage.
        RangeUndo undo(*this);
        auto apply=[&](){
            if(!prepared_clean){TRY(write(target,next.p,g.R));TRY(flush());}
            TRY(verify(target,next.p,g.R));
            if(fresh.surplus){TRY(store_map(fresh.recovered.p));TRY(flush());}
            TRY(transfer(attr(rec(0),stream),3ull*g.R,next.p,g.R,true));TRY(flush());
            TRY(decode_file(next.p,g.R,3));memcpy(rec(3),next.p,g.R);
            recount();return check();
        };
        range_undo=&undo;
        const int rc=apply();
        range_undo=nullptr;
        if(rc){
            if(undo.restore())return io;
            return rc;
        }
        number=fresh.surplus?fresh.surplus:1;
        prepared_clean=dirty=failed=false;return ok;
    }
    // The ordinal within the FILE record survives a resident/nonresident
    // conversion. Native attribute instance numbers need not be consecutive.
    struct Move {u32 i,ordinal,at,n,gap;};
#include "move_extents.hpp"
    Attr payload_for(const Move&m)const{
        auto r=rec(m.i),p=r+r16(r+20);
        for(u32 j=0;j<m.ordinal;j++){
            if(r32(p)==UINT32_MAX)return {};
            p+=r32(p+4);
        }
        return r32(p)==UINT32_MAX?Attr{}:Attr{p};
    }
    Buffer jobs,placement;u32 pending=0,changed=0;
    void clear_plan(){jobs.reset();placement.reset();pending=changed=0;}
    // Preserve the VCN ranges of sparse holes and compressed unit tails.
    // Only the stored clusters consume a destination LCN. No dictionary
    // is changed and interleaved raw, compressed and empty units survive.
    int relocate_packed(Builder&b,Attr a,const Move&m,const char*name)const{
        Spans spans;TRY(spans.init(h));u32 next=m.at;
        TRY(a.runs(g.clusters,nt4,[&](u64,u64,u64 length,bool hole){
            TRY(spans.append(hole?0:next,length));
            if(!hole)next+=length;
            return ok;
        }));
        if(next!=m.at+m.n)return corrupt;
        return b.remote(stream,a.size(),g.C,spans.list,spans.count,name,false,r16(a.p+12),r16(a.p+34));
    }
    // Rebuild each record once even when several streams move together.
    // Building a full preview during planning prevents an overfull FILE
    // record from being discovered after staging the replacement clusters.
    int moved_record(u32&cursor,u8*out)const{
        const auto list=(const Move*)jobs.p;
        const u32 first=cursor,i=list[first].i;
        auto r=rec(i);
        if(listed(i)||r64(r+32)||logical_attr(i,utility,"$EFS")){
            // The attribute list refers to exact instance IDs, VCNs
            // and extension FILE sequences. Only mapping pairs change.
            memcpy(out,r,g.R);u32 ordinal=0;
            TRY(visit(r,g.R,[&](Attr a){
                const auto pos=ordinal++;
                if(cursor>=pending||list[cursor].i!=i||list[cursor].ordinal!=pos)return ok;
                TRY(remap_extent(a,list[cursor++],out+(a.p-r)));
                return ok;
            }));
            if(cursor==first||(cursor<pending&&list[cursor].i==i))return corrupt;
            return ok;
        }
        auto b=build_record(out,i,r16(r+16),r16(r+22),r16(r+18));
        u32 ordinal=0;
        TRY(visit(r,g.R,[&](Attr a){
            const u32 pos=ordinal++;
            if(cursor>=pending||list[cursor].i!=i||list[cursor].ordinal!=pos)return b.copy(a);
            const auto&m=list[cursor++];
            char name[768]{};
            if(a.p[9])TRY(decode(a.p+r16(a.p+10),a.p[9],name,sizeof name));
            if(a.mapped())return relocate_packed(b,a,m,name);
            TRY(b.extent(a.type(),a.size(),g.C,m.at,name));
            if(a.type()==stream&&!a.p[9]&&!a.remote()){
                auto fn=attr(b.r,filename);
                if(!fn||fn.remote()||fn.size()<66)return corrupt;
                w64(fn.value()+40,g.C);
            }
            return ok;
        }));
        if(cursor==first||(cursor<pending&&list[cursor].i==i))return corrupt;
        return ok;
    }
    int plan(const Node&target,u32 policy){
        if(target.id!=5&&((target.type!=file&&target.type!=dir)||!user_record(target.id)))return unsupported;
        if(g.clusters>UINT32_MAX)return unsupported;
        if(readonly(h))TRY(audit(false,false));
        else TRY(prepare_writer());
        auto file_id=[&](u32 i){const u64 ref=r64(rec(i)+32);return ref?u32(ref):i;};
        auto selected=[&](u32 i){
            return active(i)&&user_record(file_id(i))&&(target.id==5||target.id==file_id(i));
        };
        auto movable=[](Attr a){return a.type()==stream||(a.type()==indexdata&&a.named("$I30"));};
        u32 slots=0;
        for(u32 i=scan_start();i<count;i++)if(selected(i)){
            TRY(visit(rec(i),g.R,[&](Attr a){if(movable(a)&&(a.size()||a.remote()))++slots;return ok;}));
        }
        if(!slots)return ok;
        TRY(jobs.alloc(h,u64(slots)*sizeof(Move)));
        if(windowed){
            // An explicit relocation plan still needs random access.
            TRY(load(attr(rec(6),stream),placement,512*MiB));
        }else{
            TRY(placement.alloc(h,bitmap.size,false));memcpy(placement.p,bitmap.p,bitmap.size);
        }
        Buffer preview,extents;TRY(preview.alloc(h,g.R));
        if(segments.p){
            TRY(extents.alloc(h,segments.size/4*sizeof(Move)));
            for(u32 id=scan_start();id<count;id++)if(selected(id)&&listed(id))
                TRY(place_extents(id,policy,(Move*)extents.p));
        }
        for(u32 i=scan_start();i<count;i++)if(selected(i)){
            if(cancelled(h))return busy;
            const auto base=file_id(i);
            if(!nt4&&logical_attr(base,reparse)){
                if(target.id!=5)return unsupported;
                continue;
            }
            const auto group=range(base);
            u32 ordinal=0,start=pending;
            TRY(visit(rec(i),g.R,[&](Attr a){
                Move m{i,ordinal++};
                if(!movable(a))return ok;
                if(group.count){
                    if(!a.remote())return ok;
                    for(u32 k=group.at;k<group.at+group.count;k++)if(member(k).p==a.p){
                        const auto&part=((Move*)extents.p)[k];
                        if(part.n)((Move*)jobs.p)[pending++]={i,m.ordinal,part.at,part.n,part.gap};
                        return ok;
                    }
                    return corrupt;
                }
                if(!a.size())return ok;
                if(r16(a.p+12)==encrypted){
                    if(!a.remote()||!logical_attr(base,utility,"$EFS"))return unsupported;
                    bool broken=false;u64 next=0;
                    TRY(a.runs(g.clusters,nt4,[&](u64,u64 l,u64 n,bool hole){
                        if(hole)return corrupt;
                        if(next&&l!=next)broken=true;
                        m.n+=n;next=l+n;return ok;
                    }));
                    if(!m.n||(!policy&&!broken))return ok;
                    if(policy)m.gap=ceildiv(m.n,10);
                    m.at=take(placement.p,m.n,m.gap);if(!m.at)return full;
                    ((Move*)jobs.p)[pending++]=m;return ok;
                }
                const bool compressed=r16(a.p+12)==1;
                if((r16(a.p+12)&&!a.mapped())||a.initial()!=a.size())return unsupported;
                const bool index=a.type()==indexdata;
                if(a.size()>g.bytes&&!a.sparse())return corrupt;
                m.n=ceildiv(a.size(),g.C);
                m.gap=policy&&!index?ceildiv(m.n,10):0;
                if(a.mapped()){
                    if(index||!a.remote()||r16(a.p+32)<72||
                       (compressed&&(g.C>4096||r16(a.p+34)!=4))||
                       (!compressed&&r16(a.p+34)&&r16(a.p+34)!=4))return unsupported;
                    const u64 virtual_size=(r64(a.p+24)+1)*g.C;
                    if(r64(a.p+40)!=virtual_size||
                       (compressed&&virtual_size!=align(a.size(),16*g.C)))return unsupported;
                    u32 next=0,live=0;
                    bool gap=false,fragmented=false;
                    TRY(a.runs(g.clusters,nt4,[&](u64 v,u64 l,u64 n,bool hole){
                        if(hole){gap=true;return ok;}
                        if(compressed&&gap&&v%16)return corrupt;
                        if(next&&l!=next)fragmented=true;
                        gap=false;next=l+n;live+=n;
                        return ok;
                    }));
                    if(u64(live)*g.C!=r64(a.p+64))return corrupt;
                    if(policy)m.gap=ceildiv(live,10);
                    if(!live||(!m.gap&&!fragmented))return ok;
                    m.n=live;
                }else if(a.remote()){
                    if(r64(a.p+40)!=align(a.size(),g.C))return unsupported;
                    u32 runs=0;
                    TRY(a.runs(g.clusters,nt4,[&](u64,u64,u64,bool hole){++runs;return hole?unsupported:ok;}));
                    if(!m.gap&&runs<2)return ok;
                }else{
                    if(index||a.size()>g.C)return unsupported;
                    const u32 off=(a.value()-rec(i))%512;
                    if(!policy&&off+a.size()<=510)return ok;
                }
                m.at=take(placement.p,m.n,m.gap);if(!m.at)return full;
                ((Move*)jobs.p)[pending++]=m;
                return ok;
            }));
            if(start!=pending){TRY(moved_record(start,preview.p));++changed;}
        }
        return ok;
    }
    int execute(u64&bytes){
        if(!pending)return ok;
        TRY(prepare_writer());
        Buffer reserved,final,copies,data,proof;
        TRY(reserved.alloc(h,bitmap.size,false));memcpy(reserved.p,bitmap.p,bitmap.size);
        TRY(final.alloc(h,bitmap.size,false));memcpy(final.p,bitmap.p,bitmap.size);
        const u32 batch=max(g.C,min(h.maximum_transfer_bytes,65536)/g.C*g.C);
        TRY(copies.alloc(h,u64(changed)*g.R));TRY(data.alloc(h,batch,false));
        TRY(proof.alloc(h,batch,false));
        u32 cursor=0;
        for(u32 recno=0;recno<changed;recno++){
            if(cursor>=pending)return corrupt;
            TRY(moved_record(cursor,copies.p+u64(recno)*g.R));
        }
        if(cursor!=pending)return corrupt;
        for(u32 j=0;j<pending;j++){
            const auto&m=((Move*)jobs.p)[j];Attr a=payload_for(m);
            if(!a)return corrupt;
            if(!a.remote()){
                if(m.n!=1||bit(reserved.p,m.at))return corrupt;
                memset(data.p,0,g.C);memcpy(data.p,a.value(),a.size());
                TRY(write(u64(m.at)*g.C,data.p,g.C));TRY(verify(u64(m.at)*g.C,data.p,g.C));
                mark(reserved.p,m.at,true);mark(final.p,m.at,true);
                bytes+=a.size();continue;
            }
            u32 physical=0;
            TRY(a.runs(g.clusters,nt4,[&](u64,u64 l,u64 n,bool hole){
                if(hole)return a.mapped()?ok:unsupported;
                if(physical+n>m.n)return corrupt;
                for(u64 k=0;k<n;){
                    if(cancelled(h))return busy;
                    const u64 dst=m.at+physical+k;
                    const u32 blocks=min(n-k,batch/g.C),length=blocks*g.C;
                    for(u32 q=0;q<blocks;q++)if(bit(reserved.p,dst+q))return corrupt;
                    TRY(read((l+k)*g.C,data.p,length));
                    TRY(write(dst*g.C,data.p,length));
                    TRY(read(dst*g.C,proof.p,length));
                    if(!same(data.p,proof.p,length))return io;
                    for(u32 q=0;q<blocks;q++){
                        mark(reserved.p,dst+q,true);mark(final.p,dst+q,true);
                        mark(final.p,l+k+q,false);
                    }
                    k+=blocks;
                }
                physical+=n;return ok;
            }));
            if(physical!=m.n)return corrupt;
            if(!low(a))bytes+=a.size();
        }
        TRY(flush());if(cancelled(h))return busy;
        // The dirty mirror and reservation constitute one durable stage.
        // A reader must refuse the interval until the old runs are retired.
        failed=true;
        auto flags=attr(rec(3),volinfo).value()+10;w16(flags,r16(flags)|1);TRY(save(3,rec(3)));
        TRY(store_map(reserved.p));TRY(flush());
        for(u32 j=0;j<changed;j++)TRY(save(r32(copies.p+u64(j)*g.R+44),copies.p+u64(j)*g.R));
        TRY(flush());TRY(store_map(final.p));TRY(flush());TRY(set_dirty(false));
        failed=false;recount();return ok;
    }
    int verify_plan(){
        TRY(check());
        for(u32 j=0;j<pending;j++){
            auto&m=((Move*)jobs.p)[j];auto a=payload_for(m);if(!a||!a.remote())return corrupt;
            u32 physical=0;
            TRY(a.runs(g.clusters,nt4,[&](u64,u64 l,u64 n,bool hole){
                if(hole)return a.mapped()?ok:corrupt;
                if(l!=m.at+physical||physical+n>m.n)return corrupt;
                physical+=n;return ok;
            }));
            if(physical!=m.n)return corrupt;
            for(u32 k=0;k<m.gap;k++)if(bit(bitmap.p,m.at+m.n+k))return corrupt;
        }
        return ok;
    }
