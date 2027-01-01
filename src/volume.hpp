// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include "records.hpp"
#include "efs_cipher.hpp"
#include "efs_legacy.hpp"
namespace fs {
struct OpenFile {
    static void* operator new(size_t,void*storage) noexcept{return storage;}
    OpenFile*next;uintptr_t token;u64 ref;
    u32 flags,position;bool directory,pending=false;u64 access_ns=0;
    u8 access=0,sharing=7;
};
struct Volume : Session {
    using Session::Session;
    // The mount owns the token chain across MFT growth and resize.
    // A pending request is volatile. No orphan is written to disk.
    OpenFile**handles=nullptr;
    // A new open has two obligations. Every existing lease must
    // admit its access and it must admit every existing lease's access.
    // Compare full FILE references so aliases cannot evade either test.
    bool conflicts(u32 id,u32 access,u32 sharing=7)const{
        if(!creation.share_modes||!handles)return false;
        const auto ref=reference(rec(id));
        for(auto f=*handles;f;f=f->next)if(f->ref==ref&&
            ((access&~f->sharing)||(f->access&~sharing)))return true;
        return false;
    }
    bool delete_pending(u32 id)const{
        if(!handles||!*handles||!creation.share_delete)return false;
        const auto ref=reference(rec(id));
        for(auto f=*handles;f;f=f->next)if(f->ref==ref&&f->pending)return true;
        return false;
    }
    static constexpr char id[]="ntfs";
    // The existing format selector 1 remains NTFS 3.1. Explicit
    // historical selectors are provider choices, never disk markers.
    static constexpr u32 ntfs10=10,ntfs11=11,ntfs12=12,ntfs30=30,ntfs31=1;
    u32 original_revision=ntfs12;
    bool middle_boot=false,converted_bootstrap=false;
    // Windows can change $Volume to 3.1 and leave the old mapping
    // pairs of $BadClus in place. Other 3.x streams stay strict.
    bool preserved_bad(u32 slot,Attr a)const{
        return converted_bootstrap&&slot==8&&a.type()==stream&&a.named("$Bad")&&
               a.remote()&&!r16(a.p+12)&&!r64(a.p+16)&&r64(a.p+24)+1==g.clusters&&
               a.size()==g.clusters*g.C;
    }
    u32 directory_page=4096;
    struct RestorePage {u32&value;u32 saved;~RestorePage(){value=saved;}};
    static bool early(u32 version){return version>=ntfs10&&version<=ntfs12;}
    static bool format_version(u32 v){return v==ntfs11||v==ntfs12||v==ntfs30||v==ntfs31;}
    static constexpr Profile defaults{sizeof(Profile),IFS_FS_FORMAT_ACCEPTS_LABEL,1,1,0,
        IFS_FS_LAYOUT_BLOCKED_GROWTH,8*MiB,64*MiB,u64(1)<<53,0};
    static bool fits(u64 bytes,u32 sector){
        return power(sector)&&sector>=512&&sector<=4096&&bytes%sector==0&&
               bytes>=defaults.minimum_bytes&&bytes<=defaults.maximum_bytes;
    }
    struct Geometry {u32 sector=0,C=0,R=0;u64 clusters=0,mft=0,mirror=0,bytes=0;};
    Geometry g{};
    bool short_files=false,nt4=false,mixed_files=false;
    u32 first_user=27;
    // Windows can upgrade the volume without rewriting existing FILEs.
    // Keep each allocated record's own layout. Fresh records on a mixed
    // volume use the longer header that Windows now writes.
    bool short_record(u32 slot)const{
        return mixed_files?(active(slot)&&r16(rec(slot)+4)==42):short_files;
    }
    // NT 4 files in slots 16..23 survive conversion. Keep the modern
    // allocation floor and never offer these slots for reuse. Records
    // 24..26 remain protected even when an older user record is editable.
    u32 scan_start()const{return mixed_files?16:first_user;}
    bool user_record(u32 slot)const{
        if(slot>=count)return false;
        if(slot>=first_user){
            if(slot==journal_slot||reserved_ref(slot))return false;
            if(!nt4&&slot<loaded&&active(slot)&&r64(rec(slot)+32)){
                const u32 base=u32(r64(rec(slot)+32));
                if(base<16||reserved_ref(base))return false;
            }
            if(!nt4&&slot<loaded&&active(slot)&&!r64(rec(slot)+32)){
                auto name=logical_attr(slot,filename);
                if(valid_name(name)&&(r64(name.value())&0xffffffffffffULL)==11)return false;
            }
            return true;
        }
        if(!mixed_files||slot<16||slot>=24||!active(slot)||!short_record(slot))return false;
        const auto p=rec(slot);
        if((r16(p+22)&~3u)||!r16(p+18)||r64(p+32))return false;
        const auto name=logical_attr(slot,filename);
        if(!valid_name(name))return false;
        const auto key=r64(name.value()),parent=key&u64(0xffffffffffff);
        if(parent!=5&&(parent<16||(parent>=24&&parent<27)))return false;
        return parent!=slot&&active(parent)&&reference(rec(parent))==key&&(r16(rec(parent)+22)&2);
    }
    Builder build_record(u8*p,u32 slot,u16 sequence,u16 flags=1,u16 links=1)const{
        return Builder(p,g.R,slot,sequence,flags,links,short_record(slot),nt4);
    }
    Buffer records,used,bitmap;
    mutable Buffer uppercase;
    // Writers keep a full bitmap for staging. A read-only lease keeps
    // one aligned window, published only after a successful transfer.
    bool windowed=false;
    mutable u64 bitmap_base=UINT64_MAX;
    u32 count=0,loaded=0;
    // Skip trailing unused FILE slots on open. Keep every active record and
    // read each reused slot, including its native sequence, before changing it.
    int load_through(u32 slots){
        if(slots<=loaded)return ok;
        if(slots>count||!loaded||u64(slots)*g.R>records.size)return corrupt;
        TRY(transfer(attr(rec(0),stream),u64(loaded)*g.R,rec(loaded),u64(slots-loaded)*g.R));
        loaded=slots;return ok;
    }
    u8*rec(u32 n)const{return records.p+size_t(n)*g.R;}
    bool active(u64 i)const{return i<count&&i/8<used.size&&bit(used.p,i);}
    static int geometry(const Host&h,Geometry&out){
        if(h.volume_bytes<512)return missing;
        u8 b[512];TRY(ifs_fs_host_read_bytes_v2(&h,0,b,512));
        return decode_geometry(h,b,out);
    }
    static int decode_geometry(const Host&h,const u8*b,Geometry&out){
        if(!same(b+3,"NTFS    ",8))return missing;
        const u32 s=r16(b+11);
        // Large allocation units encode log2(sectors per cluster)
        // as a negative byte. 0x80 retains its original literal value.
        const u32 sectors_per=b[13]<=128?b[13]:b[13]>=244?(1u<<(256-b[13])):0;
        if(r16(b+510)!=0xaa55||!power(s)||s<512||s>4096||!sectors_per||!power(sectors_per)||
           r16(b+14)||b[16]||r16(b+17)||r16(b+19)||r16(b+22)||r32(b+32))return corrupt;
        if(s!=h.logical_sector_bytes)return unsupported;
        const u32 cluster=s*sectors_per;const u64 sectors=r64(b+40);
        const int exponent=int8_t(b[64]);
        if(cluster>2*MiB||exponent==0||exponent< -16||!sectors||sectors>h.volume_bytes/s)return corrupt;
        const u32 rs=exponent<0?1u<<(-exponent):cluster*exponent;
        const u64 n=sectors/sectors_per,m=r64(b+48),mirror=r64(b+56);
        if(!power(rs)||rs<512||rs>65536||!m||m>=n||!mirror||mirror>=n||mirror==m)return corrupt;
        out={s,cluster,rs,n,m,mirror,sectors*s};
        return ok;
    }
    static int probe(const Host&h,u32&variant){
        Geometry layout;TRY(geometry(h,layout));
        // The BPB identifies the family. A valid short $Volume copy in
        // the fixed mirror can refine it without loading the whole MFT.
        // Retain geometry-only recognition for damaged or blank mirrors.
        const u64 base=layout.mirror*layout.C;
        u32 detected=ntfs31;
        if(layout.R>=1024&&layout.R<=4096&&layout.bytes-base>=4*layout.R){
            u8 record[4096];
            TRY(ifs_fs_host_read_bytes_v2(&h,base+3*layout.R,record,layout.R));
            if(r16(record+4)==42&&!decode_file(record,layout.R,3)&&r16(record+22)==1){
                u32 version=0;
                const int rc=visit(record,layout.R,[&](Attr a){
                    if(a.type()!=volinfo||!a.named(""))return ok;
                    if(a.remote()||a.size()<12||version)return corrupt;
                    version=10u*a.value()[8]+a.value()[9];
                    if(a.value()[9]>9)return corrupt;
                    return ok;
                });
                if(!rc&&(early(version)||version==ntfs30))detected=version;
            }
        }
        variant=detected;return ok;
    }
#include "lists.hpp"
#include "compression.hpp"
    int transfer(Attr a,u64 pos,void*p,u64 n,bool writing=false)const{
        if(!a||pos>a.size()||n>a.size()-pos)return corrupt;
        if(r16(a.p+12)&0x4000)return unsupported;
        if(r16(a.p+12)&0xff){
            if(writing||a.type()!=stream||(r16(a.p+12)&0xff)!=1)return unsupported;
            if(a.remote())return compressed_read(a,pos,p,n);
        }
        if(!a.remote()){
            if(writing)return unsupported;
            memcpy(p,a.value()+pos,n);return ok;
        }
        auto dst=(u8*)p;
        u64 done=0;
        TRY(file_runs(a,[&](u64 v,u64 block,u64 units,bool hole){
            const u64 start=v*g.C,lo=max(pos,start),hi=min(pos+n,start+units*g.C);
            if(hi<=lo)return ok;
            u64 chunk=hi-lo;
            if(chunk>UINT32_MAX)return unsupported;
            if(writing&&hole)return unsupported;
            const u64 at=block*g.C+(lo-start);
            if(writing)TRY(write(at,dst+done,chunk));
            else{
                u64 live=hole||lo>=a.initial()?0:min(chunk,a.initial()-lo);
                if(live)TRY(read(at,dst+done,live));
                if(live<chunk)memset(dst+done+live,0,chunk-live);
            }
            done+=chunk;return ok;
        }));
        return done==n?ok:corrupt;
    }
    int load(Attr a,Buffer&buf,u64 limit)const{
        if(!a||!a.size()||a.size()>limit)return unsupported;
        TRY(buf.alloc(h,a.size(),false));return transfer(a,0,buf.p,a.size());
    }
    int validate(u8*p,u32 slot)const{
        TRY(decode_file(p,g.R,slot));
        if(!(r16(p+22)&1))return corrupt;
        u32 seen=0;
        bool segmented=r64(p+32)!=0;
        return visit(p,g.R,[&](Attr a){
            // Several FILE_NAME aliases are legal. System attributes and the
            // unnamed data stream may only appear once in this record.
            if(a.named("")&&(a.type()==standard||a.type()==stream||a.type()==volinfo||
                a.type()==volname||a.type()==bits||a.type()==reparse||a.type()==ea_info||a.type()==ea_data)){
                u32 mask=1u<<(a.type()/16);
                if(seen&mask)return corrupt;
                seen|=mask;
            }
            if(a.type()==attrlist){
                if(segmented||a.p[9]||r16(a.p+12)||!a.size()||a.size()!=a.initial()||
                   (a.remote()&&r64(a.p+16)))return corrupt;
                if(a.size()>256*1024)return unsupported;
                segmented=true;
            }
            if(a.remote()){
                // An empty external attribute (for example $Repair) can
                // have highest VCN -1. Require a genuinely empty runlist.
                if(r64(a.p+24)==UINT64_MAX){
                    if(r64(a.p+16)||r64(a.p+40)||a.size()||a.initial()||
                       a.p[r16(a.p+32)])return corrupt;
                    return ok;
                }
                if(r64(a.p+24)>=a.vcn_limit(g.clusters))return corrupt;
                if((!segmented||a.type()==attrlist)&&
                   (r64(a.p+16)||a.size()>(r64(a.p+24)+1)*g.C))return corrupt;
                const bool retained=r16(p+4)==42&&preserved_bad(slot,a);
                return a.runs(g.clusters,nt4||retained,[&](u64 v,u64 l,u64,bool hole){
                    return retained&&!hole&&(!l||v!=l)?corrupt:ok;
                });
            }
            return ok;
        });
    }
    // Only the decoded prefix uses 32-bit byte offsets. On larger
    // read-only tables retain the bitmap through the last addressable
    // FILE. Prove the remaining live bits are clear in 64 KiB windows.
    // Partial final bytes contain padding, not additional record slots.
    bool wide_table()const{return u64(count)*g.R>UINT32_MAX;}
    int start_wide_map(Attr a){
        if(!readonly(h)||!a.remote()||r16(a.p+12)||a.initial()!=a.size()||
           a.size()<ceildiv(count,8)||a.size()>512*MiB)return corrupt;
        loaded=UINT32_MAX/g.R;
        return used.alloc(h,ceildiv(loaded,8),false);
    }
    int wide_map_run(u64 offset,u64 at,u64 bytes,Buffer&window){
        const u64 end=min(offset+bytes,ceildiv(count,8));
        if(offset<used.size){
            const u64 part=min(used.size,end)-offset;
            TRY(read(at,used.p+offset,part));
            // The final byte also contains the first unaddressable slot.
            if(offset+part==used.size&&loaded%8&&(used.p[used.size-1]>>(loaded%8)))return unsupported;
            offset+=part;at+=part;
        }
        while(offset<end){
            if(cancelled(h))return busy;
            if(!window.p)TRY(window.alloc(h,64*1024,false));
            const u64 step=min(end-offset,window.size);
            TRY(read(at,window.p,step));
            if(set_bits(window.p,min(step*8,count-offset*8)))return unsupported;
            at+=step;offset+=step;
        }
        return ok;
    }
    // Read a listed $MFT without trusting an as-yet-unread FILE. A
    // continuation record must itself lie in the already mapped prefix.
    // Keep raw FILEs untouched until the allocation bitmap is available.
    // bind_lists() then checks every reference, including inactive slots,
    // against the same fully decoded table used for ordinary operations.
    int bootstrap_mft(u8*first,Attr list){
        if(!r16(first+16)||r16(first+22)!=1)return corrupt;
        Buffer keys,scratch,window;TRY(load(list,keys,256*1024));TRY(scratch.alloc(h,g.R,false));
        // Resolve continuations using only extents proved by earlier
        // keys. On a read-only lease fetch each required prefix once.
        // The bitmap may itself be in a continuation, so it cannot be
        // trusted to decide the final length until this walk finishes.
        const bool compact=readonly(h);
        const u64 bytes=u64(count)*g.R;
        Spans spans;
        if(compact)TRY(spans.init(h));
        u32 current=0;
        u64 mapped=0,mask=0,base=0;
        auto prefix=[&](u64 need)->int{
            if(need>mapped||need>bytes)return corrupt;
            // List entries store byte offsets into the materialised prefix.
            // Never narrow an offset or I/O length from a distant continuation.
            if(need>UINT32_MAX)return unsupported;
            if(!compact||need<=records.size)return ok;
            Buffer next;TRY(next.alloc(h,need,false));
            u64 copied=records.size;
            if(copied)memcpy(next.p,records.p,copied);
            while(copied<need){
                if(cancelled(h))return busy;
                if(current>=spans.count)return corrupt;
                const auto run=spans.list[current];
                const u64 end=base+run.count*g.C;
                if(copied<base||copied>end)return corrupt;
                if(copied==end){base=end;++current;continue;}
                const u64 n=min(need,end)-copied;
                TRY(read(run.at*g.C+(copied-base),next.p+copied,n));
                copied+=n;
            }
            records.reset();records.p=next.p;records.owner=&h;
            records.size=next.size;next.p=nullptr;
            return ok;
        };
        for(u32 pos=0;pos<keys.size;){
            if(cancelled(h))return busy;
            if(keys.size-pos<32)return corrupt;
            auto key=keys.p+pos;const u32 len=r16(key+4),type=r32(key);
            if(len<32||len%8||len>keys.size-pos)return corrupt;
            pos+=len;
            if((type!=stream&&type!=bits)||key[6])continue;
            auto target=r64(key+16)&0xffffffffffffULL;
            auto r=first;
            if(target){
                if(target<12||target>=count||target>=mapped/g.R)return corrupt;
                TRY(prefix((target+1)*g.R));
                r=scratch.p;memcpy(r,rec(target),g.R);TRY(validate(r,target));
                if(r64(r+32)!=(u64(r16(first+16))<<48)||r16(r+22)!=1)return corrupt;
            }
            if(r16(r+16)!=r16(key+22))return corrupt;
            Attr part{};
            TRY(visit(r,g.R,[&](Attr item){
                if(r16(item.p+14)!=r16(key+24))return ok;
                if(part)return corrupt;
                part=item;return ok;
            }));
            if(!part||part.type()!=type||!part.named("")||!part.remote()||
               r16(part.p+12)||low(part)!=r64(key+8))return corrupt;
            // Unnamed, uncompressed MFT data. Windows may read an
            // artificially padded runlist that CHKDSK nevertheless rejects.
            if(type==stream&&r16(part.p+32)!=64)return unsupported;
            if(type==stream&&!mapped&&(target||part.p!=attr(first,stream).p||
               part.initial()!=bytes))return corrupt;
            if(type==bits&&!mask){
                if(used.p||part.size()<ceildiv(count,8)||part.initial()!=part.size())return corrupt;
                if(wide_table())TRY(start_wide_map(part));
                else{
                    if(part.size()>MiB)return corrupt;
                    TRY(used.alloc(h,part.size(),false));
                }
            }
            auto&dst=type==stream?records:used;
            auto&offset=type==stream?mapped:mask;
            TRY(part.runs(g.clusters,nt4,[&](u64 v,u64 block,u64 n,bool hole){
                if(hole||v*g.C!=offset||(type==stream&&!offset&&block!=g.mft))return corrupt;
                if(type==stream&&compact){
                    if(!block)return corrupt;
                    TRY(spans.append(block,n));
                }else if(type==bits&&wide_table()){
                    if(!block)return corrupt;
                    TRY(wide_map_run(offset,block*g.C,n*g.C,window));
                }else if(offset<dst.size){
                    const u64 size=min(dst.size-offset,n*g.C);
                    TRY(read(block*g.C,dst.p+offset,size));
                }
                offset+=n*g.C;return ok;
            }));
        }
        if(mapped<bytes||!used.p||mask<ceildiv(count,8)||mask<used.size||!active(0))return corrupt;
        if(compact){
            while(loaded>16&&!active(loaded-1))--loaded;
            TRY(prefix(u64(loaded)*g.R));
        }
        return ok;
    }
    int open(bool maintenance=false){
        const int rc=geometry(h,g);
        if(rc){
            if(!maintenance)return rc;
            TRY(alternate_geometry(rc));
        }
        Buffer first;TRY(first.alloc(h,g.R,false));TRY(read(g.mft*g.C,first.p,g.R));
        TRY(open_record(first.p,0,maintenance));
        if(r64(first.p+32))return corrupt;
        Attr table=attr(first.p,stream),in_use=attr(first.p,bits),list=attr(first.p,attrlist);
        if(!table||!table.remote()||table.size()%g.R||table.size()<16*g.R)return corrupt;
        // FILE numbers still fit the host index. Only read-only mounts
        // can skip a proven inactive suffix. Writers need all slots.
        if(table.size()>g.bytes)return corrupt;
        if(table.size()/g.R>UINT32_MAX||(!readonly(h)&&table.size()>UINT32_MAX))return unsupported;
        count=table.size()/g.R;loaded=count;
        if(list){
            if(!readonly(h))TRY(records.alloc(h,table.size(),false));
            TRY(bootstrap_mft(first.p,list));
        }else{
            if(!in_use||in_use.size()<ceildiv(count,8))return corrupt;
            if(wide_table()){
                if(table.initial()!=table.size()||r16(table.p+12))return corrupt;
                TRY(start_wide_map(in_use));
                Buffer window;u64 next=0;
                TRY(in_use.runs(g.clusters,nt4,[&](u64 v,u64 block,u64 n,bool hole){
                    if(hole||!block||v*g.C!=next)return corrupt;
                    TRY(wide_map_run(next,block*g.C,n*g.C,window));
                    next+=n*g.C;return ok;
                }));
                if(next<in_use.size())return corrupt;
            }else TRY(load(in_use,used,MiB));
            while(loaded>16&&!active(loaded-1))--loaded;
            const u64 bytes=u64(loaded)*g.R;
            if(bytes>UINT32_MAX)return unsupported;
            TRY(records.alloc(h,readonly(h)?bytes:table.size(),false));
            TRY(transfer(table,0,records.p,bytes));
        }
        for(u32 i=0;i<loaded;++i){
            if(active(i)){
                TRY(open_record(rec(i),i,maintenance));
                // The first possible compressed or $Bad run follows
                // $Volume. Only a short-header conversion may retain $Bad.
                if(i==3){
                    auto v=attr(rec(i),volinfo);
                    if(!v||v.remote()||v.size()<12)return corrupt;
                    nt4=v.value()[8]==1&&v.value()[9]<=2;
                    if(nt4)original_revision=10+v.value()[9];
                    converted_bootstrap=v.value()[8]==3&&v.value()[9]==1&&
                        r16(rec(0)+4)==42&&r16(rec(3)+4)==42;
                }
            }
            else if(i<11)return corrupt;
        }
        if(!same(rec(0),first.p,g.R))return corrupt;
        TRY(bind_lists());
        Attr v=attr(rec(3),volinfo),l=attr(rec(3),volname);
        if(!v||v.remote()||v.size()<12)return corrupt;
        if(l){
            if(l.remote()||l.size()>256||l.size()%2)return corrupt;
            TRY(decode(l.value(),l.size()/2,label,sizeof(label)));
        }
        const auto major=v.value()[8],minor=v.value()[9];
        if(nt4!=(major==1&&minor<=2))return corrupt;
        if(!nt4&&(major!=3||minor>1))return unsupported;
        // Record 11 became $Extend with NTFS 3.0. NT 4.0 uses
        // per-file descriptors and the old, shorter FILE headers.
        if(!nt4&&!active(11))return corrupt;
        TRY(reserve_metadata());
        if(nt4&&(r16(rec(0)+4)!=42||r16(rec(3)+4)!=42))return unsupported;
        short_files=nt4||minor==0;
        if(nt4||!readonly(h)){
            auto root=logical_attr(5,rootkey,"$I30");
            if(!root||root.remote()||root.size()<32)return corrupt;
            const u32 page=r32(root.value()+8);
            if(!power(page)||page<512||page>65536)return corrupt;
            directory_page=page;
        }
        if(nt4){
            middle_boot=g.bytes==h.volume_bytes&&g.C==512&&g.sector==512&&g.mirror==g.clusters/2+1;
        }
        // Earlier volumes have no $Extend children. Protect them on
        // partially converted volumes that still have the new catalogue.
        first_user=nt4&&!attr(rec(9),stream,"$SDS")?16:27;
        // A cold read-only audit must traverse retained NT 4 directories
        // in slots 16..23 too. Otherwise a modern child appears detached.
        if(readonly(h)&&converted_bootstrap){
            for(u32 i=0;i<loaded;i++)if(active(i)&&r16(rec(i)+4)==48){mixed_files=true;break;}
        }
        if(!readonly(h)){
            bool earlier=false,later=false;
            for(u32 i=0;i<loaded;i++)if(active(i)){
                const u16 header=r16(rec(i)+4);
                if(header==42)earlier=true;
                else if(header==48)later=true;
                else return unsupported;
                if(nt4){
                    auto si=attr(rec(i),standard);
                    if(si&&(si.remote()||si.size()!=48||(r32(si.value()+32)&0x4600)))return unsupported;
                }
            }
            if(earlier&&g.R<1024)return unsupported;
            mixed_files=earlier&&later;
            if(mixed_files){
                // Only the upgrade layout corroborated by the original
                // system files, modern catalogues and a validated checkpoint.
                if(nt4||r16(rec(0)+4)!=42||r16(rec(3)+4)!=42||
                   !attr(rec(9),stream,"$SDS")||!(r16(rec(11)+22)&2))return unsupported;
                for(u32 i=0;i<loaded;i++)if(active(i)){
                    if(r32(rec(i)+44)!=i)return corrupt;
                    if(i>=16&&i<24&&!user_record(i))return unsupported;
                }
            }else if(earlier!=short_files)return unsupported;
        }
        const u16 flags=r16(v.value()+10);
        // Preserve bit 7 on volumes returned by Windows. The writer
        // requires a validated restart pair before normal writes.
        if(flags&~0x81u)return unsupported;
        dirty=flags&1;
        // With the volume dirty bit set, only the duplicate-cluster
        // recovery proof with an empty native log is supported. An LFS
        // restart or an unexplained allocation still fails in audit().
        if(dirty&&readonly(h))return unsupported;
        const Attr allocation=attr(rec(6),stream);
        if(!allocation||!allocation.remote()||allocation.size()<ceildiv(g.clusters,8))return corrupt;
        if(r16(allocation.p+12)||allocation.initial()!=allocation.size())return unsupported;
        windowed=readonly(h)&&allocation.size()>256*1024;
        if(windowed)TRY(bitmap.alloc(h,64*1024,false));
        else TRY(load(allocation,bitmap,512*MiB));
        Attr up=attr(rec(10),stream);
        if(!up||up.size()!=131072||up.initial()!=up.size())return unsupported;
        info={sizeof(Info),nt4?original_revision:short_files?ntfs30:ntfs31,255,g.C,g.bytes,0};
        if(windowed){
            u64 free=g.clusters;
            for(u64 base=0; base<g.clusters;){
                u64 start,stop;TRY(bitmap_view(base,start,stop));
                free-=set_bits(bitmap.p,stop-start);base=stop;
            }
            info.free_bytes=free*g.C;
        }else recount();
        // A clean volume bit can coexist with a pending LFS undo. Never
        // expose the uncommitted FILE image to Boot or another reader.
        if(readonly(h))TRY(check_log(8192));
        if(!readonly(h)){
            if(g.R>4096||g.clusters>UINT32_MAX||
               !logical_attr(0,bits)||!logical_attr(0,bits).remote())return unsupported;
            // A log restart requiring replay locks the lease even if the
            // independent volume dirty bit is clear.
            if(!dirty){TRY(mirrors(&backup));TRY(check_log(8192));}
            if(primary.damaged)return prove_primary();
            if(boot_repair.before.p)return prove_boot();
            if(backup.damaged){
                if(dirty||log_active)return corrupt;
                TRY(corroborate_headers(backup));
                TRY(load_through(count));TRY(audit(false,true));
                if(dirty||log_active)return corrupt;
                dirty=true;
            }else if(dirty){TRY(load_through(count));TRY(audit(true,true));}
        }
        return ok;
    }
    void recount(){
        info.free_bytes=(g.clusters-set_bits(bitmap.p,g.clusters))*g.C;
    }
    int bitmap_view(u64 cluster,u64&base,u64&end)const{
        if(cluster>=g.clusters||!bitmap.size)return corrupt;
        base=0;end=g.clusters;
        if(!windowed)return ok;
        if(cancelled(h))return busy;
        const auto span=u64(bitmap.size)*8;
        base=cluster-cluster%span;end=min(g.clusters,base+span);
        if(bitmap_base!=base){
            bitmap_base=UINT64_MAX;
            TRY(transfer(attr(rec(6),stream),base/8,bitmap.p,ceildiv(end-base,8)));
            bitmap_base=base;
        }
        return ok;
    }
    int allocated_range(u64 cluster,u64 blocks)const{
        if(cluster>=g.clusters||blocks>g.clusters-cluster)return corrupt;
        const u64 stop=cluster+blocks;
        while(cluster<stop){
            u64 base,limit;TRY(bitmap_view(cluster,base,limit));
            const auto next=min(stop,limit);
            while(cluster<next&&cluster%8){
                if(!bit(bitmap.p,cluster-base))return corrupt;
                ++cluster;
            }
            if(cluster<next){
                if(set_bits(bitmap.p+(cluster-base)/8,next-cluster)!=next-cluster)return corrupt;
                cluster=next;
            }
        }
        return ok;
    }
    int region(u64 at,u64&stop,u32&type)const{
        u64 cluster=at/g.C;
        if(cluster>=g.clusters){stop=h.volume_bytes;type=IFS_FS_SPACE_RESERVED;return ok;}
        u64 base,limit;TRY(bitmap_view(cluster,base,limit));
        const bool owned=bit(bitmap.p,cluster-base);
        for(;;){
            while(cluster<limit){
                if(!(cluster%64)&&limit-cluster>=64&&
                   r64(bitmap.p+(cluster-base)/8)==(owned?UINT64_MAX:0)){cluster+=64;continue;}
                if(bit(bitmap.p,cluster-base)!=owned)break;
                ++cluster;
            }
            if(cluster<limit||limit==g.clusters)break;
            TRY(bitmap_view(cluster,base,limit));
        }
        stop=cluster*g.C;type=owned?IFS_FS_SPACE_ALLOCATED:IFS_FS_SPACE_FREE;
        return ok;
    }
    int load_case()const{
        if(uppercase.p)return ok;
        auto up=attr(rec(10),stream);
        if(!up||up.size()!=131072||up.initial()!=up.size()||r16(up.p+12))return unsupported;
        int rc=load(up,uppercase,131072);
        if(rc)uppercase.reset();
        return rc;
    }
    int compare(const u8*x,u32 nx,const u8*y,u32 ny)const{
        for(unsigned i=0;i<min(nx,ny);i++){
            u16 a=r16(uppercase.p+2*r16(x+2*i)),b=r16(uppercase.p+2*r16(y+2*i));
            if(a!=b)return a<b?-1:1;
        }
        return int(nx)-int(ny);
    }
    int node(u32 i,const char*name,Node&out)const{
        if(!active(i))return missing;
        if(r64(rec(i)+32))return corrupt;
        auto p=rec(i);Attr si=attr(p,standard);
        if(!si||si.remote()||si.size()<36)return corrupt;
        out.id=i;out.attrs=r32(si.value()+32);
        out.type=(r16(p+22)&2)?dir:file;
        if(out.attrs&0x400)out.type=IFS_FS_ENTRY_LINK;
        Attr a=logical_attr(i,stream);out.size=a?a.size():0;
        memcpy(out.name,name,len(name)+1);return ok;
    }
    // A directory is a native B-tree. Branch separator keys are entries
    // in their own right. Each child is visited before its separator.
    template<class Fn>int walk(u8*index,u32 bytes,Attr nodes,u32 block,u32 depth,u32&budget,Fn&fn,u8*pending=nullptr)const{
        if(depth>12||!budget||bytes<16)return corrupt;
        --budget;
        u32 pos=r32(index),limit=r32(index+4);
        if(pos<16||pos%8||limit>bytes||pos>limit||r32(index+8)>bytes)return corrupt;
        while(limit-pos>=16){
            u8*p=index+pos;u32 n=r16(p+8),key=r16(p+10),flags=r16(p+12);
            if(n<16||n%8||n>limit-pos||flags>3||16+key+8*(flags&1)>n)return corrupt;
            if(flags&1){
                if(!nodes||!nodes.remote()||!block)return corrupt;
                const u64 child=r64(p+n-8),stride=g.C<=block?g.C:512;
                if(child>=nodes.size()/stride||child*stride%block)return corrupt;
                if(pending){
                    const u64 number=child*stride/block;
                    if(!bit(pending,number))return corrupt;
                    mark(pending,number,false);
                }
                Buffer buf;TRY(buf.alloc(h,block,false));TRY(transfer(nodes,child*stride,buf.p,block));
                TRY(restore(buf.p,block,"INDX"));if(r64(buf.p+16)!=child)return corrupt;
                TRY(walk(buf.p+24,block-24,nodes,block,depth+1,budget,fn,pending));
            }
            if(flags&2)return ok;
            TRY(fn(p,n-8*(flags&1),key));
            pos+=n;
        }
        return corrupt;
    }
    u32 walk_budget(Attr nodes,u32 block)const{
        // The resident root and at most the number of INDX pages
        // actually addressable in this allocation.
        return 1+u32(min(UINT32_MAX-1,nodes?min(nodes.size(),h.volume_bytes)/block:0));
    }
    template<class Fn>int entries(u32 index,Fn fn)const{
        if(!active(index)||!(r16(rec(index)+22)&2))return invalid;
        Attr root=logical_attr(index,rootkey,"$I30");if(!root||root.remote()||root.size()<32)return corrupt;
        auto p=root.value();const u32 b=r32(p+8);
        if(r32(p)!=filename||!power(b)||b<512||b>65536)return corrupt;
        auto a=logical_attr(index,indexdata,"$I30");u32 left=walk_budget(a,b);
        auto entry=[&](u8*item,u32,u32 key){
            if(key<66||key!=66+2u*item[80]||!item[80])return corrupt;
            const u64 number=r64(item)&0xffffffffffffULL;
            if(!active(number)||r64(rec(number)+32)||r16(rec(number)+16)!=r16(item+6))return corrupt;
            return fn(u32(number),item+16);
        };
        return walk(p+16,root.size()-16,a,b,0,left,entry);
    }
    // Windows 3.1 volumes store the per-directory case policy in
    // STANDARD_INFORMATION at offset 40. Do not interpret the older
    // version fields on volumes or files using historical layouts.
    static constexpr char case_key[]="system.ntfs_case_sensitive";
    Attr case_information(u32 id)const{
        if(short_files||mixed_files||id>=loaded||!active(id)||!(r16(rec(id)+22)&2))return {};
        auto a=logical_attr(id,standard);
        if(!a||a.remote()||a.size()!=72||r32(a.value()+36)||(r32(a.value()+40)&~1u))return {};
        return a;
    }
    bool sensitive(u32 parent)const{
        auto a=case_information(parent);
        return a&&r32(a.value()+40)==1;
    }
    // NTFS directory collation compares the volume's uppercase weights
    // first, breaking POSIX ties with the original UTF-16 code units.
    int filename_order(const u8*a,const u8*b)const{
        const int order=compare(a+66,a[64],b+66,b[64]);
        if(order)return order;
        if((a[65]||b[65])&&(r64(a)!=r64(b)||!sensitive(u32(r64(a)))))return 0;
        for(u32 j=0;j<a[64];j++){
            const u16 x=r16(a+66+2*j),y=r16(b+66+2*j);
            if(x!=y)return x<y?-1:1;
        }
        return 0;
    }
    bool exact_required(u32 parent,u32 id,const u8*k)const{
        return sensitive(parent)||(creation.posix_names&&user_record(id)&&k[65]==0);
    }
    int lookup(u32 parent,const char*name,u32&found)const{
        TRY(load_case());
        u8 utf[510];u32 n;TRY(encode(name,utf,255,n));found=UINT32_MAX;
        u32 fallback=UINT32_MAX;bool ambiguous=false;
        TRY(entries(parent,[&](u32 id,const u8*k){
            if(k[64]!=n)return ok;
            if(same(k+66,utf,2*n)){
                if(found!=UINT32_MAX)return corrupt;
                found=id;
            }else if(!exact_required(parent,id,k)&&!compare(k+66,n,utf,n)){
                if(fallback!=UINT32_MAX)ambiguous=true;
                fallback=id;
            }
            return ok;
        }));
        if(found!=UINT32_MAX)return ok;
        if(ambiguous)return unsupported;
        found=fallback;return found==UINT32_MAX?missing:ok;
    }
    int resolve(const char*path,u32&parent,char*name,u32 avoid=0)const{
        if(!path||path[0]!='/'||!path[1])return invalid;
        parent=5;
        u32 length=0;
        while(*path){
            TRY(component(path,name));
            if(creation.win32_names){
                u8 utf[510];u32 units=0;TRY(encode(name,utf,255,units));
                length+=1+units;
                if(length>creation.path_units)return invalid;
            }
            if(!*path)return ok;
            u32 i;TRY(lookup(parent,name,i));if(i==avoid)return invalid;
            if(!(r16(rec(i)+22)&2))return invalid;
            // A junction or a directory symlink has its own FILE record.
            // Never descend into its stub or redirect a write elsewhere.
            if(!nt4&&logical_attr(i,reparse))return unsupported;
            parent=i;
        }
        return invalid;
    }
    int find(const char*path,Node&n)const{
        if(path&&equal(path,"/"))return node(5,"/",n);
        char name[768];u32 parent,i;TRY(resolve(path,parent,name));TRY(lookup(parent,name,i));
        if(delete_pending(i))return busy;
        return node(i,name,n);
    }
    // Return the native substitute name. Preserve NT prefixes, separators
    // and relative paths. A print name is optional and can differ from it.
    int link_target(const Node&n,char*out,u32 cap,u32*size)const{
        if(n.type!=IFS_FS_ENTRY_LINK)return invalid;
        Attr a=logical_attr(n.id,reparse);
        if(!a||a.size()<8||a.size()>16384||a.initial()!=a.size())return corrupt;
        if(r16(a.p+12))return unsupported;
        Buffer raw;TRY(load(a,raw,16384));
        return decode_link(raw.p,raw.size,r16(rec(n.id)+22)&2,out,cap,size);
    }
    static constexpr u32 lx_tag=0xa000001d;
    static constexpr const char*lx_key="system.ntfs_lx_symlink";
    // MS-FSCC LX SYMLINK_REPARSE_DATA_BUFFER. A version-2 target is
    // length-delimited UTF-8, with Linux separators and no trailing NUL.
    static int lx_target(const u8*data,u32 bytes,bool directory){
        if(directory||bytes<=12||bytes>16384||r16(data+4)!=bytes-8)return corrupt;
        if(r32(data+8)!=2)return unsupported;
        auto p=data+12,end=data+bytes;
        while(p<end){
            u32 scalar;
            if(utf8_scalar(p,end,scalar))return corrupt;
        }
        return ok;
    }
    int decode_link(const u8*data,u32 total,bool directory,char*out,u32 cap,u32*size)const{
        if(!data||total<8||total>16384)return invalid;
        const u32 tag=r32(data),length=r16(data+4);
        if(tag==lx_tag){
            TRY(lx_target(data,total,directory));
            const u32 bytes=total-12;
            if(cap<=bytes)return full;
            memcpy(out,data+12,bytes);out[bytes]=0;*size=bytes;return ok;
        }
        const bool symbolic=tag==0xa000000c;
        if(!symbolic&&tag!=0xa0000003)return unsupported;
        if(length+8!=total||(!symbolic&&!directory))return corrupt;
        const u32 header=symbolic?12:8;
        if(length<header)return corrupt;
        if(symbolic&&(r32(data+16)&~1u))return unsupported;
        const u32 space=length-header;
        const u32 off=r16(data+8),bytes=r16(data+10);
        const u32 pos=r16(data+12),display=r16(data+14);
        if(!bytes||((off|bytes|pos|display|space)&1)||off+bytes>space||pos+display>space)return corrupt;
        Buffer target;TRY(target.alloc(h,3*max(bytes,display)/2+1,false));
        const auto names=data+8+header;
        if(display)TRY(decode(names+pos,display/2,(char*)target.p,target.size));
        TRY(decode(names+off,bytes/2,(char*)target.p,target.size));
        return text(out,cap,size,(char*)target.p);
    }
#include "readlinks.hpp"
    int list(const Node&parent,u32 index,Node&n)const{
        if(parent.type!=dir)return invalid;
        u32 k=0;int status=entries(parent.id,[&](u32 i,const u8*fn){
            if(i<16||fn[65]==2||k++!=index)return ok;
            char name[768];TRY(decode(fn+66,fn[64],name,sizeof(name)));
            TRY(node(i,name,n));return end;
        });
        return status==end?ok:status?status:end;
    }
    int data(const Node&n,u64 at,void*p,u32 size)const{
        auto a=logical_attr(n.id,stream);
        if(n.attrs&encrypted)return read_efs(n.id,a,at,p,size);
        return transfer(a,at,p,size);
    }
    int physical(u64 offset,u64&address)const{
        bool found=false;
        TRY(file_runs(attr(rec(0),stream),[&](u64 v,u64 l,u64 count,bool hole){
            if(!hole&&offset/g.C>=v&&offset/g.C-v<count){address=l*g.C+offset-v*g.C;found=true;}
            return ok;
        }));
        return found?ok:corrupt;
    }
    int map(const Node&n,Page&page)const{
        if(n.type!=file)return unsupported;
        Attr a=logical_attr(n.id,stream);
        if(!a)return missing;
        if(r16(a.p+12)&0x4001)return unsupported;
        if(a.remote()){
            return file_runs(a,[&](u64 v,u64 l,u64 blocks,bool hole){
                const u64 begin=v*g.C,stop=min(a.size(),begin+blocks*g.C);
                if(stop<=begin)return ok;
                if(!hole&&begin<a.initial()){
                    TRY(allocated_range(l,blocks));
                    page.add(begin,l*g.C,min(stop,a.initial())-begin);
                }
                const u64 zero=hole?begin:max(begin,a.initial());
                if(stop>zero)page.add(zero,0,stop-zero,true);
                return ok;
            });
        }
        const u32 id=owner(a);const u8*r=rec(id);
        // The last two bytes of a 512-byte stride live in the USA on disk.
        for(u32 i=0;i<a.size();){
            const u32 off=u32(a.value()-r)+i,slot=off%512;
            const u32 pos=slot<510?off:r16(r+4)+2*(off/512+1)+slot-510;
            const u32 take=min(a.size()-i,min((slot<510?510:512)-slot,g.C-pos%g.C));
            u64 at=0;TRY(physical(u64(id)*g.R+pos,at));page.add(i,at,take);i+=take;
        }
        return ok;
    }
#include "index.hpp"
#include "format.hpp"
#include "shortnames.hpp"
#include "writer.hpp"
#include "resize.hpp"
#include "defects.hpp"
#include "case_upgrade.hpp"
#include "usn.hpp"
#include "streams.hpp"
#include "expansion.hpp"
#include "catalogs.hpp"
#include "quotas.hpp"
#include "object_id.hpp"
#include "native_metadata.hpp"
#include "legacy_attrs.hpp"
#include "security.hpp"
#include "efs.hpp"
#include "log_replay.hpp"
#include "log_writer.hpp"
#include "resource_manager.hpp"
#include "boot_recovery.hpp"
#include "namespace.hpp"
#include "relocation.hpp"
};
}
