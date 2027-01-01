    // The native $Reparse and $Secure indexes use arrays of little-endian
    // ULONGs as keys. Child pointers are layout, never part of a saved key.
    struct EntryKey {
        u8 bytes[136];
        u32 slot()const{return r16(bytes+8);}
        void emit(u8*p)const{memcpy(p,bytes,slot());}
    };
    struct Catalog {
        u32 page_size=0;
        const char*name;u32 rule,words,used=0,blocks=0;
        Buffer storage,pages;
        Catalog(const char*s,u32 r,u32 n):name(s),rule(r),words(n){}
        EntryKey*data()const{return (EntryKey*)storage.p;}
        int compare_key(const u8*a,const u8*b)const{
            if(rule==0x11){
                const u32 na=r16(a+10),nb=r16(b+10);
                for(u32 j=0;j<min(na,nb);j++)if(a[16+j]!=b[16+j])return a[16+j]<b[16+j]?-1:1;
                return int(na)-int(nb);
            }
            for(u32 j=0;j<words;j++){
                const u32 x=r32(a+16+4*j),y=r32(b+16+4*j);
                if(x!=y)return x<y?-1:1;
            }
            return 0;
        }
        int change(const Host&h,const EntryKey&item,bool remove=false,bool ordered=false){
            u32 pos=used;
            if(ordered){
                if(used&&compare_key(data()[used-1].bytes,item.bytes)>=0)return corrupt;
            }else while(pos&&compare_key(data()[pos-1].bytes,item.bytes)>0)--pos;
            bool matched=pos&&compare_key(data()[pos-1].bytes,item.bytes)==0;
            if(remove){
                if(!matched)return corrupt;
                for(u32 i=pos;i<used;i++)data()[i-1]=data()[i];
                --used;return ok;
            }
            if(matched)return corrupt;
            if(used==storage.size/sizeof(EntryKey)){
                if(used>=min(UINT32_MAX-1,h.volume_bytes/16))return full;
                Buffer next;TRY(next.alloc(h,min(UINT32_MAX-1,max(16,2ull*used))*sizeof(EntryKey),false));
                if(used)memcpy(next.p,storage.p,storage.size);
                storage.reset();storage.owner=&h;storage.p=next.p;storage.size=next.size;next.p=nullptr;
            }
            for(u32 i=used;i>pos;--i)data()[i]=data()[i-1];
            data()[pos]=item;++used;return ok;
        }
    };
    int read_catalog(u32 id,Catalog&table,bool proof=false)const{
        if(!active(id)||(listed(id)&&id!=9)||r64(rec(id)+32))return unsupported;
        Attr root=attr(rec(id),rootkey,table.name),pages=attr(rec(id),indexdata,table.name);
        if(!root||root.remote()||root.size()<48)return corrupt;
        auto p=root.value();const u32 block=r32(p+8);
        if(r32(p)||r32(p+4)!=table.rule||!power(block)||block<512||block>65536)return unsupported;
        // Before using an external index as repair evidence, prove
        // that every live INDX page is reachable exactly once.
        Buffer pending;
        if(proof){
            const Attr map=attr(rec(id),bits,table.name);
            if(bool(map)!=bool(pages))return corrupt;
            if(pages){
                if(!pages.remote()||pages.size()%block||pages.size()>g.bytes||
                   pages.initial()!=pages.size()||map.size()<ceildiv(pages.size()/block,8)||
                   map.initial()!=map.size()||r16(pages.p+12)||r16(map.p+12))return corrupt;
                TRY(load(map,pending,align(ceildiv(g.bytes/block,8),8)));
            }
        }
        table.page_size=block;
        u32 left=walk_budget(pages,block);
        auto entry=[&](u8*item,u32 n,u32 key){
            const bool sid=table.rule==0x11,quota=table.rule==0x10&&equal(table.name,"$Q");
            u32 value=table.rule==0x13?(table.words==4?56:0):20;
            if(quota)value=r16(item+2);
            if(sid)value=4;
            if((!sid&&key!=4*table.words)||n>sizeof(EntryKey)||n!=align(16+key+value,8)||
               r16(item)!=16+key||r16(item+2)!=value)return corrupt;
            if(sid&&(!key||sid_size(item+16,key)!=key))return corrupt;
            if(quota&&(value<48||(value>48&&sid_size(item+68,value-48)!=value-48)))return corrupt;
            EntryKey saved{};memcpy(saved.bytes,item,n);
            w16(saved.bytes+8,n);w16(saved.bytes+12,0);
            return table.change(h,saved,false,true);
        };
        TRY(walk(p+16,root.size()-16,pages,block,0,left,entry,pending.p));
        if(pending.p&&set_bits(pending.p,pending.size*8))return corrupt;
        return ok;
    }
    // Rebuild all roots before their allocations and then the bitmaps.
    // File and index changes share the volume's single reservation map.
    int stage_catalogs(EditSet&t,u32 id,Catalog**tables,u32 nt,Buffer*descriptors=nullptr){
        if(id==9)TRY(fold_system(t,id,descriptors!=nullptr));
        auto old=rec(id);TRY(t.add(*this,id));
        auto b=build_record(t.record(t.n-1),id,r16(old+16),r16(old+22),r16(old+18));
        TRY(visit(old,g.R,[&](Attr a){
            if(a.type()==attrlist)return ok;
            if(descriptors&&a.type()==stream&&a.named("$SDS")){
                TRY(retire(a,t.retired.p));return stage_bytes(t,b,stream,"$SDS",descriptors->p,descriptors->size);
            }
            if(a.type()<rootkey)return b.copy(a);
            if(a.type()>bits)return ok;
            for(u32 j=0;j<nt;j++)if(a.named(tables[j]->name))return retire(a,t.retired.p);
            return unsupported;
        }));
        u64 size=r32(b.r+24);
        for(u32 j=0;j<nt;j++){
            auto&cat=*tables[j];size+=80;
            for(u32 k=0;k<cat.used;k++)size+=cat.data()[k].slot();
        }
        for(u32 j=0;j<nt;j++){
            auto&cat=*tables[j];
            RestorePage restore_page{directory_page,directory_page};
            if(!cat.page_size)cat.page_size=directory_page;
            directory_page=cat.page_size;
            TRY(pack_index(b,cat,cat.pages,cat.blocks,size>g.R,cat.name,0,cat.rule));
        }
        for(u32 j=0;j<nt;j++){
            auto&cat=*tables[j];if(!cat.blocks)continue;
            TRY(stage_bytes(t,b,indexdata,cat.name,cat.pages.p,u64(cat.page_size)*cat.blocks));
        }
        for(u32 j=0;j<nt;j++){
            auto&cat=*tables[j];if(!cat.blocks)continue;
            TRY(stage_bitmap(t,b,cat.blocks,cat.name));
        }
        TRY(visit(old,g.R,[&](Attr a){return a.type()>bits?b.copy(a):ok;}));
        if(listed(id))t.repacked_parent=true;
        return system_list(b,id,&t);
    }
    // A repair may change the shape of an entire system index. Keep
    // the old pages live until the new set is published. Re-open the
    // volume and compare every key and value before releasing the undo log.
    int repair_catalogs(Volume&live,u64&number,u32 id,Catalog**tables,u32 n,u32 changed){
        EditSet t;TRY(t.prepare(*this));
        RangeUndo undo(*this);range_undo=&undo;
        auto apply=[&](){
            TRY(stage_catalogs(t,id,tables,n));TRY(commit(t,false,true));
            Volume fresh(h);TRY(fresh.open());TRY(fresh.available());TRY(fresh.check());
            if(n==2){Quotas checked;TRY(fresh.read_quotas(id,checked,true));}
            for(u32 i=0;i<n;i++){
                const auto&expected=*tables[i];
                Catalog after(expected.name,expected.rule,expected.words);
                TRY(fresh.read_catalog(id,after,true));
                if(after.used!=expected.used||
                   !same(after.storage.p,expected.storage.p,u64(after.used)*sizeof(EntryKey)))return corrupt;
            }
            return ok;
        };
        const int rc=apply();range_undo=nullptr;
        if(rc){
            if(undo.restore()){live.failed=true;return io;}
            return rc;
        }
        memcpy(live.bitmap.p,bitmap.p,bitmap.size);
        memcpy(live.rec(3),rec(3),g.R);memcpy(live.rec(id),rec(id),g.R);
        live.write_ready=false;live.recount();number=changed;return ok;
    }
    int stage_bytes(EditSet&t,Builder&b,u32 type,const char*name,const u8*p,u64 bytes){
        const auto n=ceildiv(bytes,g.C);
        if(n>g.clusters||n>UINT32_MAX)return full;
        Spans spans;TRY(spans.init(h));
        TRY(allocate_runs(t.map.p,n,spans));
        TRY(b.remote(type,bytes,g.C,spans.list,spans.count,name));
        Buffer block;TRY(block.alloc(h,g.C));
        u64 k=0;
        for(u32 r=0;r<spans.count;r++)for(u64 j=0;j<spans.list[r].count;j++,k++){
            u64 at=spans.list[r].at+j;
            if(cancelled(h))return busy;
            const u32 len=min(g.C,bytes-k*g.C);
            memcpy(block.p,p+k*g.C,len);
            if(len<g.C)memset(block.p+len,0,g.C-len);
            TRY(write(at*g.C,block.p,g.C));TRY(verify(at*g.C,block.p,g.C));
        }
        return ok;
    }
    // Check the tag and file reference without following links or
    // interpreting the payload of a third-party reparse point.
    int check_points(u32*lost=nullptr)const{
        Buffer seen;TRY(seen.alloc(h,ceildiv(loaded,8)));
        u32 slot;const int rc=lookup(11,"$Reparse",slot);
        if(rc!=ok&&rc!=missing)return rc;
        if(rc==ok){
            Catalog table("$R",0x13,3);TRY(read_catalog(slot,table));
            for(u32 j=0;j<table.used;j++){
                if(cancelled(h))return busy;
                const auto key=table.data()[j].bytes+16;
                const u64 ref=r64(key+4),id=ref&0xffffffffffffULL;
                if(id>=loaded||!active(id)||reference(rec(id))!=ref||
                   r64(rec(id)+32)||bit(seen.p,id))return corrupt;
                auto a=logical_attr(id,reparse);
                if(!a||a.size()<8||a.size()>16384||a.initial()!=a.size())return corrupt;
                u8 header[8];TRY(transfer(a,0,header,sizeof header));
                if(r32(header)!=r32(key))return corrupt;
                mark(seen.p,id,true);
            }
        }
        for(u32 i=scan_start();i<loaded;i++)if(active(i)&&!r64(rec(i)+32)&&user_record(i)){
            if(cancelled(h))return busy;
            const auto si=attr(rec(i),standard);
            if(!si||si.remote()||si.size()<36)return corrupt;
            const bool flagged=(r32(si.value()+32)&0x400)!=0;
            if(flagged!=bool(logical_attr(i,reparse)))return corrupt;
            if(flagged!=bit(seen.p,i)){
                if(!flagged||!lost||*lost||rc==missing)return corrupt;
                *lost=i;
            }
        }
        return ok;
    }
    int reparse_key(EditSet&t,u64 ref,u32 tag,bool remove){
        u32 id;TRY(lookup(11,"$Reparse",id));
        Catalog table("$R",0x13,3);TRY(read_catalog(id,table));
        EntryKey key{};auto p=key.bytes;
        w16(p,28);w16(p+8,32);w16(p+10,12);w32(p+16,tag);w64(p+20,ref);
        TRY(table.change(h,key,remove));Catalog*indexes[]={&table};
        return stage_catalogs(t,id,indexes,1);
    }
    int new_link(EditSet&t,Builder&b,const char*target,bool junction){
        if(!target||!*target)return invalid;
        const u32 tag=junction?0xa0000003:0xa000000c;
        const bool native=target[0]=='\\'&&target[1]=='?'&&target[2]=='?'&&target[3]=='\\';
        const bool drive=((target[0]>='A'&&target[0]<='Z')||(target[0]>='a'&&target[0]<='z'))&&
            target[1]==':'&&(target[2]=='\\'||target[2]=='/');
        const bool relative=!native&&!drive;
        if((junction&&relative)||(relative&&(*target=='/'||*target=='\\'||target[1]==':')))return invalid;
        Buffer raw;TRY(raw.alloc(h,16384));
        auto p=raw.p;const u32 offset=junction?16:20;
        auto sub=p+offset;u32 chars=0;
        if(drive)for(u32 i=0;i<4;i++)w16(sub+2*i,"\\??\\"[i]);
        TRY(encode(target,sub+(drive?8:0),4000,chars));if(drive)chars+=4;
        if(!relative&&chars<=4)return invalid;
        for(u32 j=0;j<chars;j++)if(r16(sub+2*j)=='/')w16(sub+2*j,'\\');
        const u32 bytes=2*chars,shown=relative?bytes:bytes-8;
        const u32 total=offset+bytes+shown+4;
        w32(p,tag);w16(p+4,total-8);w16(p+10,bytes);w16(p+12,bytes+2);w16(p+14,shown);
        if(!junction)w32(p+16,relative?1:0);
        memcpy(sub+bytes+2,sub+bytes-shown,shown);
        w32(attr(b.r,filename).value()+60,tag);
        if(b.local(reparse,p,total))TRY(stage_bytes(t,b,reparse,"",p,total));
        return reparse_key(t,reference(b.r),tag,false);
    }
    // Windows uses the eight-byte header for symlinks and junctions.
    // Third-party metadata uses REPARSE_GUID_DATA_BUFFER instead. Limit
    // opaque support to ordinary low-word IDs with no name-surrogate bit.
    // Preserve the owner's GUID and never interpret or follow its data.
    static bool point_guid(u32 tag){return tag>2&&tag<=0xffff;}
    int validate_point(const u8*data,u32 bytes,bool directory,bool remove=false)const{
        if(!data||bytes<8||bytes>16384)return invalid;
        const u32 tag=r32(data);
        const bool opaque=point_guid(tag);
        if(!opaque&&tag!=0xa0000003&&tag!=0xa000000c&&tag!=lx_tag)return unsupported;
        const u32 head=opaque?24:8;
        if(bytes<head||bytes-head!=r16(data+4))return corrupt;
        if(remove&&(bytes!=head||r16(data+6)))return invalid;
        if(opaque){
            bool nonzero=false;
            for(u32 j=8;j<24;j++)nonzero|=data[j]!=0;
            return nonzero&&!directory?ok:invalid;
        }
        if(remove)return ok;
        if(tag==lx_tag)return lx_target(data,bytes,directory);
        Buffer name;TRY(name.alloc(h,24577));u32 size=0;
        TRY(decode_link(data,bytes,directory,(char*)name.p,name.size,&size));
        if(tag==0xa0000003&&(size<5||!same(name.p,"\\??\\",4)))return invalid;
        return ok;
    }
    int current_point(u32 id,Buffer&raw)const{
        const auto a=attr(rec(id),reparse);
        if(!a||a.size()<8||a.size()>16384||a.initial()!=a.size()||r16(a.p+12))return corrupt;
        TRY(load(a,raw,16384));
        return validate_point(raw.p,raw.size,r16(rec(id)+22)&2);
    }
    int set_lx_link(const Node&n,const void*target,u32 bytes){
        if(!target||!bytes||bytes>16384-12)return invalid;
        Buffer value;TRY(value.alloc(h,12+bytes));
        w32(value.p,lx_tag);w16(value.p+4,bytes+4);w32(value.p+8,2);
        memcpy(value.p+12,target,bytes);
        return attach_link(n,value.p,value.size);
    }
    // NTFS-3G inode.c updates the directory index copy of FILE_NAME.
    // The copy inside the FILE can still have its pre-link zero tag.
    // Accept that specific case only with an exact, live parent entry.
    int point_name(u32 id,Attr name,u32 tag)const{
        if(!valid_name(name))return corrupt;
        auto fn=name.value();
        const u32 stored=r32(fn+60);
        if(stored==tag)return ok;
        if(stored||r32(fn+56)&0x400)return corrupt;
        const u64 parent=r64(fn)&0xffffffffffffULL;
        if(!active(parent)||reference(rec(parent))!=r64(fn))return corrupt;
        bool found=false;
        TRY(entries(u32(parent),[&](u32 child,const u8*key){
            if(child!=id)return ok;
            if(found||r64(key)!=r64(fn)||key[64]!=fn[64]||
               !same(key+65,fn+65,1+2*fn[64])||
               !(r32(key+56)&0x400)||r32(key+60)!=tag)return corrupt;
            found=true;return ok;
        }));
        return found?ok:corrupt;
    }
    int attach_link(const Node&n,const u8*data,u32 bytes,bool remove=false){
        if(nt4)return unsupported;
        if(logical_attr(n.id,ea_info)||logical_attr(n.id,ea_data))return unsupported;
        if(!user_record(n.id)||n.attrs&0x4001||listed(n.id)||r16(rec(n.id)+18)!=1)return denied;
        const bool directory=r16(rec(n.id)+22)&2,replace=n.attrs&0x400;
        if(!directory&&((!replace&&n.type!=file)||n.size))return invalid;
        if(handles)for(auto f=*handles;f;f=f->next)if(f->ref==reference(rec(n.id)))return busy;
        TRY(validate_point(data,bytes,directory,remove));
        const u32 tag=r32(data);
        auto old=rec(n.id);
        if(remove&&!replace)return missing;
        if(directory)TRY(entries(n.id,[](u32,const u8*){return busy;}));
        TRY(prepare_writer());
        Buffer prior;
        if(replace){
            TRY(current_point(n.id,prior));
            if(tag!=r32(prior.p)||(point_guid(tag)&&!same(data+8,prior.p+8,16)))return denied;
            TRY(point_name(n.id,attr(old,filename),tag));
            // Replacement keeps the same $R key. Prove the association
            // before retiring a single block of the old value.
            u32 slot;TRY(lookup(11,"$Reparse",slot));
            Catalog index("$R",0x13,3);TRY(read_catalog(slot,index));
            u32 found=0;
            for(u32 i=0;i<index.used;i++){
                const auto key=index.data()[i].bytes+16;
                if(r64(key+4)!=reference(old))continue;
                if(r32(key)!=tag||found++)return corrupt;
            }
            if(!found)return corrupt;
            if(!remove&&prior.size==bytes&&same(prior.p,data,bytes))return ok;
        }
        EditSet t;TRY(t.prepare(*this,3));TRY(t.add(*this,n.id));
        auto b=build_record(t.record(0),n.id,r16(old+16),r16(old+22),1);
        bool seen=false;
        TRY(visit(old,g.R,[&](Attr a){
            if(a.type()==reparse){
                if(!replace||seen||a.p[9])return corrupt;
                seen=true;return retire(a,t.retired.p);
            }
            return a.type()<reparse?b.copy(a):ok;
        }));
        if(seen!=replace)return corrupt;
        auto fn=attr(b.r,filename);
        if(!valid_name(fn))return corrupt;
        const u32 flags=remove?0:0x400;
        w32(fn.value()+56,(r32(fn.value()+56)&~0x400u)|flags);w32(fn.value()+60,remove?0:tag);
        auto si=attr(b.r,standard).value();w32(si+32,(n.attrs&~0x400u)|flags);w64(si+16,stamp(h));
        if(!remove&&b.local(reparse,data,bytes))TRY(stage_bytes(t,b,reparse,"",data,bytes));
        TRY(visit(old,g.R,[&](Attr a){return a.type()>reparse?b.copy(a):ok;}));
        if(!replace||remove)TRY(reparse_key(t,reference(b.r),tag,remove));
        TRY(refresh_names(t,n.id,b.r));return commit(t);
    }
