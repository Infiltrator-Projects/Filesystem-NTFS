    // SPDX-License-Identifier: GPL-3.0-or-later
    // Reconstruct a single missing FILE_NAME in an existing $I30 leaf.
    // Retain all branch keys, allocation maps, FILEs and unrelated pages.
    int restore_leaf(Volume&mounted,u64&fixed,const LostKey&lost,Attr root){
        const auto parent=lost.parent;
        auto pages=attr(rec(parent),indexdata,"$I30"),map=attr(rec(parent),bits,"$I30");
        const u32 block=r32(root.value()+8),stride=g.C<=block?g.C:512;
        if(!pages||!map||!pages.remote()||!pages.size()||pages.size()>g.bytes||
           !power(block)||block<g.sector||block>65536||root.value()[12]!=block/stride||
           pages.size()%block||pages.initial()!=pages.size()||map.size()<ceildiv(pages.size()/block,8)||
           map.initial()!=map.size()||r16(pages.p+12)||r16(map.p+12)||root.value()[28]!=1)
            return unsupported;
        TRY(file_runs(pages,[](u64,u64,u64,bool hole){return hole?corrupt:ok;}));
        const auto name=lost.name.value();
        const u32 extra=align(16+lost.name.size(),8);
        Buffer before,encoded;
        u64 offset=0;
        auto plan=[&](bool repeat)->int{
            Buffer pending;TRY(load(map,pending,align(ceildiv(g.bytes/block,8),8)));
            u32 height=0;bool selected=false;
            // Bound every key between its adjacent ancestor separators.
            // Include the rightmost (terminator) child of each branch.
            auto visit_page=[&](auto&self,const u8*index,u32 bytes,u32 depth,u64 pos,
                                const u8*left,const u8*right)->int{
                if(cancelled(h))return busy;
                if(depth>12||bytes<32||index[12]>1)return corrupt;
                const bool branch=index[12]!=0;
                const u32 limit=r32(index+4),capacity=r32(index+8);
                u32 at=r32(index),insert_at=0;
                if(at<16||at%8||at>limit||limit>capacity||capacity!=bytes)return corrupt;
                if(!branch){
                    if(!depth||(height&&height!=depth))return corrupt;
                    height=depth;
                }
                const bool target=!branch&&(!left||filename_order(left,name)<0)&&
                                  (!right||filename_order(name,right)<0);
                const auto first=at;const u8*previous=left;
                while(limit-at>=16){
                    const auto p=index+at;
                    const u32 len=r16(p+8),key=r16(p+10),flags=r16(p+12);
                    const bool last=flags&2;
                    if(flags>3||bool(flags&1)!=branch||len>limit-at||
                       len!=align(16+key,8)+(branch?8:0))return corrupt;
                    auto upper=right;
                    if(last){
                        if(key||at+len!=limit)return corrupt;
                    }else{
                        if(key<68||key!=66+2u*p[80]||p[81]>3||r64(p+16)!=reference(rec(parent)))return corrupt;
                        upper=p+16;
                        if((previous&&filename_order(previous,upper)>=0)||
                           (right&&filename_order(upper,right)>=0)||!filename_order(name,upper))return corrupt;
                        if(target&&!insert_at&&filename_order(name,upper)<0)insert_at=at;
                    }
                    if(branch){
                        const u64 vcn=r64(p+len-8);
                        if(vcn>=pages.size()/stride||vcn*stride%block)return corrupt;
                        const auto page=vcn*stride/block;
                        if(!bit(pending.p,page))return corrupt;
                        mark(pending.p,page,false);
                        Buffer child;TRY(child.alloc(h,block,false));
                        TRY(transfer(pages,vcn*stride,child.p,block));
                        TRY(restore(child.p,block,"INDX"));
                        if(r64(child.p+16)!=vcn||r16(child.p+4)!=40||
                           r32(child.p+24)<16+2u*r16(child.p+6))return corrupt;
                        TRY(self(self,child.p+24,block-24,depth+1,vcn*stride,previous,upper));
                    }
                    if(last){
                        if(!target)return ok;
                        if(selected||at==first)return corrupt;
                        if(extra>capacity-limit)return full;
                        selected=true;
                        if(!insert_at)insert_at=at;
                        Buffer raw;TRY(raw.alloc(h,block,false));
                        TRY(transfer(pages,pos,raw.p,block));
                        if(repeat)return pos==offset&&same(before.p,raw.p,block)?ok:corrupt;
                        offset=pos;
                        TRY(before.alloc(h,block,false));memcpy(before.p,raw.p,block);
                        TRY(restore(raw.p,block,"INDX"));
                        if(!same(raw.p,index-24,block))return corrupt;
                        TRY(encoded.alloc(h,block,false));memcpy(encoded.p,raw.p,block);
                        auto q=encoded.p+24+insert_at;
                        memmove(q+extra,q,limit-insert_at);memset(q,0,extra);
                        w64(q,reference(rec(lost.child)));w16(q+8,extra);w16(q+10,lost.name.size());
                        memcpy(q+16,name,lost.name.size());w32(encoded.p+28,limit+extra);
                        protect(encoded.p);return ok;
                    }
                    previous=upper;at+=len;
                }
                return corrupt;
            };
            TRY(visit_page(visit_page,root.value()+16,root.size()-16,0,0,nullptr,nullptr));
            if(!selected||set_bits(pending.p,pending.size*8))return corrupt;
            return ok;
        };
        TRY(plan(false));
        // The INDX block can cross mapping pairs. Re-read through the
        // same validated, fully allocated mapping before and after I/O.
        if(offset%g.sector||g.C%g.sector)return unsupported;
        Buffer readback;TRY(readback.alloc(h,block,false));
        auto compare_page=[&](const u8*expected){
            TRY(transfer(pages,offset,readback.p,block));
            return same(readback.p,expected,block)?ok:io;
        };
        LostKey check_key;TRY(check_names(&check_key));
        if(check_key.name.p!=lost.name.p||check_key.parent!=parent||check_key.child!=lost.child)return corrupt;
        Buffer current;TRY(current.alloc(h,g.R,false));
        for(unsigned which=0;which<2;which++){
            const u32 id=which?lost.child:parent;
            TRY(transfer(attr(rec(0),stream),u64(id)*g.R,current.p,g.R));
            TRY(validate(current.p,id));if(!same(current.p,rec(id),g.R))return corrupt;
        }
        TRY(plan(true));TRY(compare_page(before.p));
        if(cancelled(h))return busy;
        mounted.failed=true;
        auto publish=[&](u8*value){
            TRY(transfer(pages,offset,value,block,true));TRY(flush());return compare_page(value);
        };
        int rc=publish(encoded.p);
        if(!rc)rc=check();
        if(rc){
            if(!publish(before.p))mounted.failed=false;
            return rc;
        }
        mounted.write_ready=false;mounted.failed=false;fixed=1;return ok;
    }
