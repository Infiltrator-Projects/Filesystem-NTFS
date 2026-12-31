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
    // The explicit repair leaves the FILE_NAME, all other attributes,
    // directory allocation, quota charges and child data in place. Only
    // an unsplit, ordered resident leaf with space for the lost key fits.
    int restore_key(Volume&mounted,u64&fixed){
        if(count!=mounted.count||g.R!=mounted.g.R||g.C!=mounted.g.C||
           g.mft!=mounted.g.mft||g.bytes!=mounted.g.bytes||used.size!=mounted.used.size||
           !same(used.p,mounted.used.p,used.size)||bitmap.size!=mounted.bitmap.size||
           !same(bitmap.p,mounted.bitmap.p,bitmap.size))return corrupt;
        for(u32 i=0;i<loaded;i++)if(active(i)&&!same(rec(i),mounted.rec(i),g.R))return corrupt;
        TRY(audit(false,true));TRY(load_case());
        if(!nt4){u32 slot;Catalog ids("$O",0x13,4);TRY(object_table(ids,slot));TRY(check_points());}
        LostKey lost;TRY(check_names(&lost));
        if(!lost.name)return ok;
        const u32 parent=lost.parent,child=lost.child;
        const auto fn=lost.name.value();
        if(parent<mirror_slots()||!user_record(parent)||listed(parent)||listed(child)||
           r16(rec(child)+18)!=1||fn[65]==2||r16(lost.name.p+12)||
           logical_attr(parent,indexdata,"$I30")||logical_attr(parent,bits,"$I30")||
           (!nt4&&(logical_attr(parent,reparse)||logical_attr(child,reparse))))return unsupported;
        char name[768];TRY(decode(fn+66,fn[64],name,sizeof name));
        if(equal(name,".")||equal(name,".."))return corrupt;
        for(auto p=name;*p;p++)if(*p=='/'||*p=='\\')return corrupt;
        u32 existing=0;const int rc=lookup(parent,name,existing);
        if(rc!=missing)return rc?rc:corrupt;
        auto root=attr(rec(parent),rootkey,"$I30");
        if(!root||root.remote()||root.size()<48||r16(root.p+12)||
           r32(root.value()+4)!=1||root.value()[28])return unsupported;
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
            if(prev&&compare(prev+66,prev[64],key+66,key[64])>=0)return corrupt;
            if(!insert_at&&compare(fn+66,fn[64],key+66,key[64])<0)insert_at=at;
            prev=key;at+=r16(item+8);
        }
        if(at+16!=size||r16(index+at+12)!=2||r16(index+at+8)!=16)return corrupt;
        if(!insert_at)insert_at=at;
        const u64 offset=u64(parent)*g.R;
        u64 start=0;TRY(physical(offset,start));
        if(start%g.sector||g.R%g.sector)return unsupported;
        for(u32 j=g.sector;j<g.R;j+=g.sector){
            u64 next=0;TRY(physical(offset+j,next));if(next!=start+j)return unsupported;
        }
        Buffer before,encoded;TRY(before.alloc(h,g.R,false));TRY(encoded.alloc(h,g.R,false));
        TRY(read(start,before.p,g.R));memcpy(encoded.p,before.p,g.R);
        TRY(validate(encoded.p,parent));if(!same(encoded.p,rec(parent),g.R))return corrupt;
        auto entry=index+insert_at;const u32 pos=entry-rec(parent);
        if(pos>used_bytes)return corrupt;
        memmove(entry+extra,entry,used_bytes-pos);memset(entry,0,extra);
        w64(entry,reference(rec(child)));w16(entry+8,extra);w16(entry+10,lost.name.size());
        memcpy(entry+16,fn,lost.name.size());
        w32(index+4,size+extra);w32(index+8,size+extra);
        w32(root.p+4,r32(root.p+4)+extra);w32(root.p+16,root.size()+extra);
        w32(rec(parent)+24,used_bytes+extra);
        TRY(check_names());
        memcpy(encoded.p,rec(parent),g.R);protect(encoded.p);
        memcpy(rec(parent),encoded.p,g.R);TRY(validate(rec(parent),parent));
        TRY(verify(start,before.p,g.R));if(cancelled(h))return busy;
        mounted.failed=true;
        TRY(write(start,encoded.p,g.R));TRY(flush());TRY(verify(start,encoded.p,g.R));
        TRY(check());
        memcpy(mounted.rec(parent),rec(parent),g.R);mounted.write_ready=false;
        mounted.failed=false;fixed=1;return ok;
    }
