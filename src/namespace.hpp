    // SPDX-License-Identifier: GPL-3.0-or-later
    // A FILE_NAME is a link, not an inode. Track each native attribute
    // by its location in the decoded MFT, including continuation records.
    // Cached size and time fields can legitimately lag the link target.
    struct LostKey {u32 parent=0,child=0;Attr name{};};
    int check_names(LostKey*lost=nullptr)const{
        Buffer seen,dirs,pending;
        TRY(seen.alloc(h,ceildiv(u64(loaded)*g.R,64)));
        TRY(dirs.alloc(h,ceildiv(loaded,8)));
        TRY(pending.alloc(h,u64(loaded)*4,false));
        auto queue=(u32*)pending.p;u32 tail=1;
        queue[0]=5;mark(dirs.p,5,true);
        for(u32 head=0;head<tail;head++){
            if(cancelled(h))return busy;
            const u32 parent=queue[head];
            TRY(entries(parent,[&](u32 child,const u8*key){
                if(!user_record(child))return ok;
                if(child>=loaded||r64(key)!=reference(rec(parent))||key[65]>3)return corrupt;
                Attr match{};
                TRY(logical_visit(child,[&](Attr a){
                    if(a.type()!=filename)return ok;
                    if(!valid_name(a))return corrupt;
                    auto p=a.value();
                    if(r64(p)==r64(key)&&p[64]==key[64]&&same(p+65,key+65,1+2*key[64])){
                        if(match)return corrupt;
                        match=a;
                    }
                    return ok;
                }));
                if(!match)return corrupt;
                const auto pos=(match.p-records.p)/8;
                if(bit(seen.p,pos))return corrupt;
                mark(seen.p,pos,true);
                if((r16(rec(child)+22)&2)&&!bit(dirs.p,child)){
                    if(tail==loaded)return corrupt;
                    mark(dirs.p,child,true);queue[tail++]=child;
                }
                return ok;
            }));
        }
        for(u32 i=scan_start();i<loaded;i++)if(active(i)&&!r64(rec(i)+32)&&user_record(i)){
            if(cancelled(h))return busy;
            u32 links=0;
            TRY(logical_visit(i,[&](Attr a){
                if(a.type()!=filename)return ok;
                if(!valid_name(a))return corrupt;
                ++links;
                if(bit(seen.p,(a.p-records.p)/8))return ok;
                const u64 ref=r64(a.value()),parent=ref&0xffffffffffffULL;
                if(!lost||lost->name||parent>=loaded||!bit(dirs.p,parent)||
                   ref!=reference(rec(parent))||(r16(rec(i)+22)&2))return corrupt;
                *lost={u32(parent),i,a};return ok;
            }));
            if(links!=r16(rec(i)+18)||!links)return corrupt;
        }
        return ok;
    }
#include "leaf-repair.hpp"
    // The explicit repair leaves the FILE_NAME, all other attributes,
    // directory allocation, quota charges and child data in place. Only
    // a validated leaf with space for the lost key is eligible.
    int restore_key(Volume&mounted,u64&fixed,u32 operation){
        if(count!=mounted.count||g.R!=mounted.g.R||g.C!=mounted.g.C||
           g.mft!=mounted.g.mft||g.bytes!=mounted.g.bytes||used.size!=mounted.used.size||
           !same(used.p,mounted.used.p,used.size)||bitmap.size!=mounted.bitmap.size||
           !same(bitmap.p,mounted.bitmap.p,bitmap.size))return corrupt;
        for(u32 i=0;i<loaded;i++)if(active(i)&&!same(rec(i),mounted.rec(i),g.R))return corrupt;
        TRY(audit(false,true));TRY(load_case());
        if(operation!=8&&nt4)return unsupported;
        if(operation==32){
            TRY(check_names());TRY(check_points());
            return restore_object(mounted,fixed);
        }
        if(!nt4){
            u32 slot;Catalog ids("$O",0x13,4);TRY(object_table(ids,slot));
            if(operation==16){
                TRY(check_names());
                u32 missing_point=0;TRY(check_points(&missing_point));
                if(!missing_point)return ok;
                return restore_point(mounted,fixed,missing_point);
            }
            TRY(check_points());
        }
        LostKey lost;TRY(check_names(&lost));
        if(!lost.name)return ok;
        const u32 parent=lost.parent,child=lost.child;
        const auto fn=lost.name.value();
        if((parent!=5&&(parent<mirror_slots()||!user_record(parent)))||listed(parent)||listed(child)||
           fn[65]==2||r16(lost.name.p+12)||
           (!nt4&&(logical_attr(parent,reparse)||logical_attr(child,reparse))))return unsupported;
        // Other hard links must have a live index entry (check_names).
        // Never guess which long name owns a paired DOS entry.
        if(r16(rec(child)+18)>1)TRY(visit(rec(child),g.R,[&](Attr a){
            return a.type()==filename&&a.value()[65]==2?unsupported:ok;
        }));
        char name[768];TRY(decode(fn+66,fn[64],name,sizeof name));
        if(equal(name,".")||equal(name,".."))return corrupt;
        for(auto p=name;*p;p++)if(*p=='/'||*p=='\\')return corrupt;
        u32 existing=0;const int rc=lookup(parent,name,existing);
        if(rc!=missing)return rc?rc:corrupt;
        auto root=attr(rec(parent),rootkey,"$I30");
        if(!root||root.remote()||root.size()<48||r16(root.p+12)||
           r32(root.value()+4)!=1)return unsupported;
        if(root.value()[28]||logical_attr(parent,indexdata,"$I30")||logical_attr(parent,bits,"$I30"))
            return restore_leaf(mounted,fixed,lost,root);
        if(parent==5)return unsupported;
        auto index=root.value()+16;
        const u32 size=r32(index+4),used_bytes=r32(rec(parent)+24);
        if(size!=root.size()-16||size!=r32(index+8)||r32(index)!=16||
           root.size()+r16(root.p+20)!=r32(root.p+4)||used_bytes>g.R)return unsupported;
        const u32 extra=align(16+lost.name.size(),8);
        if(extra>g.R-used_bytes)return full;
        u32 insert_at=0,at=16;const u8*prev=nullptr;
        while(at+16<=size){
            const auto item=index+at;
            if(r16(item+12))break;
            auto key=item+16;
            if(prev&&filename_order(prev,key)>=0)return corrupt;
            if(!insert_at&&filename_order(fn,key)<0)insert_at=at;
            prev=key;at+=r16(item+8);
        }
        if(at+16!=size||r16(index+at+12)!=2||r16(index+at+8)!=16)return corrupt;
        if(!insert_at)insert_at=at;
        Buffer item;TRY(item.alloc(h,extra));
        w64(item.p,reference(rec(child)));w16(item.p+8,extra);w16(item.p+10,lost.name.size());
        memcpy(item.p+16,fn,lost.name.size());
        return insert_key(mounted,fixed,parent,root,index+insert_at,item.p,extra);
    }
    // Only a missing key can be reconstructed. A stale tag, an old
    // reference, multiple omissions or a split index are not evidence
    // for replacing an existing association.
    int restore_point(Volume&mounted,u64&fixed,u32 child){
        u32 id;TRY(lookup(11,"$Reparse",id));
        if(id<mirror_slots()||listed(id)||listed(child))return unsupported;
        Buffer raw;TRY(current_point(child,raw));
        const u32 tag=r32(raw.p);u32 names=0,points=0;
        TRY(visit(rec(child),g.R,[&](Attr a){
            if(a.type()==filename){
                if(!valid_name(a)||!(r32(a.value()+56)&0x400)||r32(a.value()+60)!=tag)return corrupt;
                ++names;
            }
            if(a.type()==reparse&&(!a.named("")||points++))return corrupt;
            return ok;
        }));
        if(points!=1||!names||names!=r16(rec(child)+18))return corrupt;
        EntryKey key{};auto q=key.bytes;
        w16(q,28);w16(q+8,32);w16(q+10,12);w32(q+16,tag);w64(q+20,reference(rec(child)));
        auto root=attr(rec(id),rootkey,"$R");
        if(!root||root.remote()||root.size()<48||r16(root.p+12)||
           r32(root.value()+4)!=0x13||root.value()[28]>1)return unsupported;
        const bool pages=bool(logical_attr(id,indexdata,"$R"));
        if(pages!=bool(logical_attr(id,bits,"$R"))||pages!=bool(root.value()[28]))return corrupt;
        if(pages||r32(rec(id)+24)>g.R-32){
            if(mixed_files)return unsupported;
            TRY(locate_journal(journal_slot));TRY(locate_quota());
            Catalog table("$R",0x13,3);TRY(read_catalog(id,table,true));
            TRY(table.change(h,key));
            Catalog*indexes[]={&table};
            return repair_catalogs(mounted,fixed,id,indexes,1,1);
        }
        auto index=root.value()+16;
        const u32 size=r32(index+4);
        if(size!=root.size()-16||size!=r32(index+8)||r32(index)!=16||
           root.size()+r16(root.p+20)!=r32(root.p+4))return unsupported;
        Catalog order("$R",0x13,3);u32 pos=16;
        while(size-pos>=32){
            auto item=index+pos;
            if(r16(item+12)||r16(item+8)!=32||r16(item+10)!=12)return corrupt;
            const int cmp=order.compare_key(item,q);
            if(!cmp)return corrupt;
            if(cmp>0)break;
            pos+=32;
        }
        if(size-pos<16||r16(index+size-4)!=2||r16(index+size-8)!=16)return corrupt;
        return insert_key(mounted,fixed,id,root,index+pos,q,32);
    }
    // $ObjId supplies all 16 bytes of a missing identity plus the exact
    // FILE sequence. Its 48 tracking bytes remain in the original index.
    // There is no inverse operation when those tracking bytes are lost.
    int restore_object(Volume&mounted,u64&fixed){
        u32 catalog=0;Catalog ids("$O",0x13,4);const u8*evidence=nullptr;
        TRY(object_table(ids,catalog,&evidence));
        if(!evidence)return ok;
        const u32 id=u32(r64(evidence+32));
        if(id<mirror_slots()||id==catalog)return corrupt;
        auto r=rec(id);
        const u16 instance=r16(r+40);
        if(instance==UINT16_MAX)return unsupported;
        u8*at=nullptr;u32 previous=0;
        TRY(visit(r,g.R,[&](Attr a){
            if(a.type()<previous||a.type()==object_id||r16(a.p+14)==instance)return corrupt;
            previous=a.type();
            if(!at&&previous>object_id)at=a.p;
            return ok;
        }));
        if(!at||!attr(r,standard)||!attr(r,filename))return unsupported;
        u8 addition[40]{};
        w32(addition,object_id);w32(addition+4,sizeof addition);
        w16(addition+10,24);w16(addition+14,instance);
        w32(addition+16,16);w16(addition+20,24);memcpy(addition+24,evidence+16,16);
        return insert_resident(mounted,fixed,id,at,addition,sizeof addition,[&](){
            w16(r+40,instance+1);
            Catalog verified("$O",0x13,4);
            const u8*missing_id=nullptr;
            TRY(object_table(verified,catalog,&missing_id));
            if(missing_id||ids.used!=verified.used||
               !same(ids.data(),verified.data(),u64(ids.used)*sizeof(EntryKey)))return corrupt;
            // The FILE holding the index root and mapping pairs must
            // still match the same volume snapshot used for the proof.
            Buffer current;TRY(current.alloc(h,g.R,false));
            TRY(transfer(logical_attr(0,stream),u64(catalog)*g.R,current.p,g.R));
            TRY(validate(current.p,catalog));
            return same(current.p,rec(catalog),g.R)?ok:corrupt;
        });
    }
    // All three repairs publish one contiguous, verified FILE.
    int insert_key(Volume&mounted,u64&fixed,u32 parent,Attr root,u8*entry,const u8*data,u32 extra){
        auto index=root.value()+16;
        const u32 size=r32(index+4);
        return insert_resident(mounted,fixed,parent,entry,data,extra,[&](){
            w32(index+4,size+extra);w32(index+8,size+extra);
            w32(root.p+4,r32(root.p+4)+extra);w32(root.p+16,root.size()+extra);
            return ok;
        });
    }
    template<class Finish>int insert_resident(Volume&mounted,u64&fixed,u32 parent,u8*entry,
                                              const u8*data,u32 extra,Finish finish){
        const u32 used_bytes=r32(rec(parent)+24);
        if(used_bytes>g.R||extra>g.R-used_bytes)return full;
        const u64 offset=u64(parent)*g.R;
        u64 start=0;TRY(physical(offset,start));
        if(start%g.sector||g.R%g.sector)return unsupported;
        for(u32 j=g.sector;j<g.R;j+=g.sector){
            u64 next=0;TRY(physical(offset+j,next));if(next!=start+j)return unsupported;
        }
        Buffer before,encoded;TRY(before.alloc(h,g.R,false));TRY(encoded.alloc(h,g.R,false));
        TRY(read(start,before.p,g.R));memcpy(encoded.p,before.p,g.R);
        TRY(validate(encoded.p,parent));if(!same(encoded.p,rec(parent),g.R))return corrupt;
        const u32 pos=entry-rec(parent);
        if(pos>used_bytes)return corrupt;
        memmove(entry+extra,entry,used_bytes-pos);memcpy(entry,data,extra);
        w32(rec(parent)+24,used_bytes+extra);TRY(finish());
        TRY(check_names());if(!nt4)TRY(check_points());
        memcpy(encoded.p,rec(parent),g.R);protect(encoded.p);
        memcpy(rec(parent),encoded.p,g.R);TRY(validate(rec(parent),parent));
        TRY(verify(start,before.p,g.R));if(cancelled(h))return busy;
        mounted.failed=true;
        TRY(write(start,encoded.p,g.R));TRY(flush());TRY(verify(start,encoded.p,g.R));
        TRY(check());
        memcpy(mounted.rec(parent),rec(parent),g.R);mounted.write_ready=false;
        mounted.failed=false;fixed=1;return ok;
    }
