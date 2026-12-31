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
    int read_catalog(u32 id,Catalog&table)const{
        if(!active(id)||listed(id)||r64(rec(id)+32))return unsupported;
        Attr root=attr(rec(id),rootkey,table.name),pages=attr(rec(id),indexdata,table.name);
        if(!root||root.remote()||root.size()<48)return corrupt;
        auto p=root.value();const u32 block=r32(p+8);
        if(r32(p)||r32(p+4)!=table.rule||!power(block)||block<512||block>65536)return unsupported;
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
        return walk(p+16,root.size()-16,pages,block,0,left,entry);
    }
    // Rebuild all roots before their allocations and then the bitmaps.
    // File and index changes share the volume's single reservation map.
    int stage_catalogs(EditSet&t,u32 id,Catalog**tables,u32 nt,Buffer*descriptors=nullptr){
        auto old=rec(id);TRY(t.add(*this,id));
        auto b=build_record(t.record(t.n-1),id,r16(old+16),r16(old+22),r16(old+18));
        TRY(visit(old,g.R,[&](Attr a){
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
        return visit(old,g.R,[&](Attr a){return a.type()>bits?b.copy(a):ok;});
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
    int attach_link(const Node&n,const u8*data,u32 bytes){
        if(nt4)return unsupported;
        if(logical_attr(n.id,ea_info)||logical_attr(n.id,ea_data))return unsupported;
        if(!user_record(n.id)||n.attrs&0x4401||listed(n.id)||r16(rec(n.id)+18)!=1)return denied;
        const bool directory=n.type==dir;
        if(!directory&&(n.type!=file||n.size))return invalid;
        Buffer name;TRY(name.alloc(h,24577));u32 size=0;
        TRY(decode_link(data,bytes,directory,(char*)name.p,name.size,&size));
        const u32 tag=r32(data);
        if(tag==0xa0000003&&(size<5||!same(name.p,"\\??\\",4)))return invalid;
        if(directory)TRY(entries(n.id,[](u32,const u8*){return busy;}));
        TRY(prepare_writer());
        EditSet t;TRY(t.prepare(*this,3));TRY(t.add(*this,n.id));
        auto old=rec(n.id);
        auto b=build_record(t.record(0),n.id,r16(old+16),r16(old+22),1);
        TRY(visit(old,g.R,[&](Attr a){
            if(a.type()==reparse)return exists;
            return a.type()<reparse?b.copy(a):ok;
        }));
        auto fn=attr(b.r,filename);
        if(!valid_name(fn))return corrupt;
        w32(fn.value()+56,r32(fn.value()+56)|0x400);w32(fn.value()+60,tag);
        auto si=attr(b.r,standard).value();w32(si+32,n.attrs|0x400);w64(si+16,stamp(h));
        if(b.local(reparse,data,bytes))TRY(stage_bytes(t,b,reparse,"",data,bytes));
        TRY(visit(old,g.R,[&](Attr a){return a.type()>reparse?b.copy(a):ok;}));
        TRY(reparse_key(t,reference(b.r),tag,false));TRY(refresh_names(t,n.id,b.r));
        return commit(t);
    }
