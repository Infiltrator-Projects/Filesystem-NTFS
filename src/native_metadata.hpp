// SPDX-License-Identifier: GPL-3.0-or-later
// Included in Volume. An alias belongs to a directory entry, not to all
// the hard links of the file. Resolve the pair again after any MFT growth.
    int set_directory_case(const Node&n,u32 value){
        if(value>1||n.type!=dir)return invalid;
        if(!user_record(n.id)||(n.attrs&0x401))return denied;
        auto info=case_information(n.id);
        if(!info||listed(n.id)||creation.resident_log)return unsupported;
        if(r32(info.value()+40)==value)return ok;
        TRY(prepare_writer());
        // Never change the interpretation of an existing set of names.
        TRY(entries(n.id,[](u32,const u8*){return busy;}));
        EditSet t;TRY(t.prepare(*this));TRY(t.add(*this,n.id));
        auto p=t.record(0);memcpy(p,rec(n.id),g.R);
        auto si=attr(p,standard);if(!si||si.remote()||si.size()!=72)return corrupt;
        w32(si.value()+40,value);w64(si.value()+16,stamp(h));
        t.undo_metadata=true;
        UsnScope reason(usn_reason,0x8000);
        return commit(t);
    }
    int name_pair(const char*path,u32 id,u32&parent,Attr&primary,Attr&dos)const{
        char key[768];TRY(resolve(path,parent,key));
        TRY(select_name(id,parent,key,primary));
        TRY(alias_partner(id,parent,primary,dos));
        if(primary.value()[65]==2){
            Attr a=primary;primary=dos;dos=a;
        }
        return ok;
    }
    int read_alias(const char*path,u32 id,void*out,u32 cap,u32*size)const{
        if(id==5)return missing;
        Attr primary,dos;u32 parent;
        TRY(name_pair(path,id,parent,primary,dos));
        if(!dos&&primary.value()[65]!=3)return missing;
        auto fn=dos?dos.value():primary.value();
        if(fn[64]>12)return corrupt;
        char name[37];TRY(decode(fn+66,fn[64],name,sizeof name));
        *size=len(name);if(cap<*size)return full;
        memcpy(out,name,*size);return ok;
    }
    // Without an OEM code page the portable subset is printable ASCII.
    // Imported aliases still round-trip through the UTF-16 reader.
    int dos_spelling(const u8*src,u32 bytes,char*name)const{
        if(!bytes||bytes>36)return invalid;
        char text[37]{};
        for(u32 j=0;j<bytes;j++){
            if(!src[j])return invalid;
            text[j]=char(src[j]);
        }
        u8 utf[24];u32 n;TRY(encode(text,utf,12,n));TRY(load_case());
        const auto table=oem_table(creation.page);
        u32 dot=n,stem=0,extension=0;
        for(u32 i=0;i<n;i++){
            const auto c=r16(utf+2*i);
            if(c<33||c==127||!oem_width(table,c))return invalid;
            for(auto p="\"*+,/:;<=>?[\\]|";*p;p++)if(c==u8(*p))return invalid;
            if(c=='.'){
                if(dot!=n||i+1==n||n-i>4)return invalid;
                dot=i;
            }
            const auto up=r16(uppercase.p+2*c);
            const u32 width=oem_width(table,up);
            if(!width)return invalid;
            if(i<dot)stem+=width;
            else if(i>dot)extension+=width;
            if(stem>8||extension>3)return invalid;
            w16(utf+2*i,up);
        }
        TRY(decode(utf,n,name,37));
        if(!dot||dot>8)return invalid;
        if(dot==3&&(same(name,"CON",3)||same(name,"AUX",3)||same(name,"NUL",3)||same(name,"PRN",3)))return invalid;
        if(dot==4&&(same(name,"COM",3)||same(name,"LPT",3))&&name[3]>='1'&&name[3]<='9')return invalid;
        return ok;
    }
    int mutable_metadata(u32 id){
        if(!user_record(id)||!active(id)||!r16(rec(id)+18)||r64(rec(id)+32))return unsupported;
        auto si=attr(rec(id),standard);
        if(!si||si.remote()||si.size()<36)return corrupt;
        if(r32(si.value()+32)&1)return denied;
        return prepare_writer();
    }
    int write_alias(const char*path,u32 id,const u8*src,u32 bytes){
        char name[37]{};u8 utf[24];u32 units=0;
        if(bytes){
            TRY(dos_spelling(src,bytes,name));TRY(editable_name(name));
            TRY(encode(name,utf,12,units));
        }
        TRY(mutable_metadata(id));
        for(;;){
            if(cancelled(h))return busy;
            Attr primary,dos;u32 parent;
            TRY(name_pair(path,id,parent,primary,dos));
            auto fn=primary.value();
            bool combined=false;
            if(!bytes){
                if(!dos&&fn[65]!=3)return missing;
            }else{
                TRY(check_destination(parent,name));
                u32 other;int rc=lookup(parent,name,other);
                if(rc==ok){
                    if(other!=id)return exists;
                    Attr found;TRY(select_name(id,parent,name,found));
                    if(found.p==dos.p)return ok;
                    if(found.p!=primary.p)return exists;
                    // A combined spelling has to be legal in both namespaces.
                    if(fn[64]!=units||!same(fn+66,utf,units*2))return invalid;
                    if(fn[65]==3)return ok;
                    combined=true;
                }else if(rc!=missing)return rc;
            }
            const bool separate=bytes&&!combined;
            const u32 links=r16(rec(id)+18)+u32(separate)-u32(bool(dos));
            if(!links||links>1024)return full;
            u32 members=0;
            TRY(physical_visit(id,[&](Attr a){
                ++members;
                if(a.type()!=filename||a.p==primary.p||a.p==dos.p)return ok;
                if(!valid_name(a))return corrupt;
                if(separate&&r64(a.value())==r64(fn)&&(a.value()[65]==1||a.value()[65]==2))
                    return unsupported;
                return ok;
            }));
            EditSet t;TRY(t.prepare(*this,2*members+8));
            Buffer store,tmp;TRY(store.alloc(h,(members+1)*sizeof(Attr)));TRY(tmp.alloc(h,1024));
            Builder b(tmp.p,1024,0,1);
            TRY(b.copy(primary));auto replacement=attr(b.r,filename);
            replacement.value()[65]=combined?3:separate?1:0;
            Attr alias;
            if(separate){
                u8 raw[90];memcpy(raw,fn,66);raw[64]=units;raw[65]=2;
                memcpy(raw+66,utf,2*units);
                alias.p=b.r+r32(b.r+24)-8;
                TRY(b.local(filename,raw,66+2*units));
            }
            auto items=(Attr*)store.p;u32 n=0;
            TRY(physical_visit(id,[&](Attr a){
                if(a.p==dos.p)return ok;
                if(a.p==primary.p){
                    items[n++]=replacement;
                    if(separate)items[n++]=alias;
                }else items[n++]=a;
                return ok;
            }));
            bool grow=false;int rc=repack_file(t,id,items,n,links,grow);
            if(grow){TRY(grow_mft());continue;}
            if(rc)return rc;
            w64(attr(t.record(0),standard).value()+16,stamp(h));
            parent_needs_slots=false;rc=parent_edit(t,parent,id,t.record(0));
            if(rc==full&&parent_needs_slots){TRY(grow_mft());continue;}
            if(rc)return rc;
            TRY(commit(t));return rebind();
        }
    }
    // $EA is a sequence of FILE_FULL_EA_INFORMATION entries. The on-disk
    // length includes alignment. The size in a FILE_NAME does not.
    static constexpr u32 ea_limit=65536;
    u8 ea_fold(u8 c)const{
        if(c<128)return c>='a'&&c<='z'?c-32:c;
        const auto table=oem_table(creation.page);if(!table)return c;
        const auto up=oem_byte(table,r16(uppercase.p+2*table[c-128]));
        return up?up:c;
    }
    // Walk validated OEM characters as units. A trail byte can look
    // like a lower-case ASCII letter, punctuation or a path separator.
    u16 ea_character(const u8*name,u32 length,u32&pos)const{
        const u8 first=name[pos++];
        const auto db=double_page(creation.page);
        if(!db||first<128||oem_table(creation.page)[first-128])return ea_fold(first);
        if(pos==length)return 0;
        const u16 pair=(u16(first)<<8)|name[pos++];
        if(!included(db->pairs,pair-0x8000))return 0;
        u32 lo=0,hi=db->count;
        while(lo<hi){
            const u32 mid=(lo+hi)/2;
            if(db->fold[mid].pair<pair)lo=mid+1;else hi=mid;
        }
        if(lo<db->count){
            const auto&f=db->fold[lo];
            if(f.pair==pair&&r16(uppercase.p+2*f.lower)==f.upper)return f.capital;
        }
        return pair;
    }
    bool same_ea_name(const u8*a,const u8*b)const{
        if(a[5]!=b[5])return false;
        for(u32 i=0,j=0;i<a[5];){
            if(ea_character(a+8,a[5],i)!=ea_character(b+8,b[5],j)||i!=j)return false;
        }
        return true;
    }
    int ea_summary(const u8*raw,u32 bytes,u8*info)const{
        const auto table=oem_table(creation.page);
        if(table)TRY(load_case());
        if(!raw||!bytes||bytes>ea_limit)return invalid;
        u32 packed=0,need=0;
        for(u32 off=0;off<bytes;){
            auto p=raw+off;const u32 left=bytes-off;
            if(left<10||(p[4]&0x7f)||!p[5])return invalid;
            u32 n=p[5],length=9+n+r16(p+6),span=align(length,4);
            if(length>left||p[8+n]||(!r32(p)&&left!=span&&left!=length)||
                (r32(p)&&(span>left||r32(p)!=span)))return invalid;
            for(u32 j=0;j<n;){
                const auto c=ea_character(p+8,n,j);
                if(c<32||(c>=128&&c<256&&table&&!table[c-128]))return invalid;
                for(auto bad="\"*+,/:;<=>?[\\]|";*bad;bad++)if(c==u8(*bad))return invalid;
            }
            for(u32 pos=0;pos<off;pos+=r32(raw+pos))
                if(same_ea_name(p,raw+pos))return invalid;
            packed+=length-4;need+=p[4]>>7;
            off+=r32(p)?span:left;
        }
        if(packed>65535)return invalid;
        w16(info,packed);w16(info+2,need);w32(info+4,bytes);
        return ok;
    }
    int load_eas(u32 id,Buffer&raw)const{
        Attr info=logical_attr(id,ea_info),data=logical_attr(id,ea_data);
        if(!info&&!data)return missing;
        if(!info||!data||info.remote()||info.size()!=8||r16(info.p+12)||r16(data.p+12)||
           data.size()!=data.initial()||data.size()!=r32(info.value()+4)||
           !data.size()||data.size()>ea_limit)return corrupt;
        TRY(load(data,raw,ea_limit));
        u8 check[8];
        if(ea_summary(raw.p,raw.size,check)||!same(check,info.value(),8))return corrupt;
        return ok;
    }
    int read_eas(u32 id,void*out,u32 cap,u32*size)const{
        Buffer data;TRY(load_eas(id,data));
        *size=data.size;if(cap<*size)return full;
        memcpy(out,data.p,*size);return ok;
    }
    // Apply a FILE_FULL_EA_INFORMATION batch in memory. A zero-length
    // value removes one name. Validate the final size before retiring data.
    int update_eas(u32 id,const u8*raw,u32 bytes){
        u8 info[8];TRY(ea_summary(raw,bytes,info));TRY(mutable_metadata(id));
        if(logical_attr(id,reparse))return unsupported;
        Buffer old,merged;
        const int state=load_eas(id,old);if(state!=ok&&state!=missing)return state;
        TRY(merged.alloc(h,ea_limit));
        u32 used=0;
        auto step=[](const u8*p,u32 left){return r32(p)?r32(p):left;};
        auto append=[&](const u8*p,bool uppercase){
            const u32 size=9+p[5]+r16(p+6),span=align(size,4);
            if(span>ea_limit-used)return full;
            auto dst=merged.p+used;memcpy(dst,p,size);w32(dst,span);
            if(uppercase)for(u32 j=0;j<p[5];){
                const auto code=ea_character(p+8,p[5],j);
                if(code>255)dst[8+j-2]=u8(code>>8);
                dst[8+j-1]=u8(code);
            }
            used+=span;return ok;
        };
        // With no selected OEM page, only ASCII keys can be matched safely.
        const bool ascii_only=!oem_table(creation.page);
        for(u32 off=0;off<bytes;off+=step(raw+off,bytes-off)){
            auto p=raw+off;
            for(u32 k=0;k<p[5];k++)if(ascii_only&&p[8+k]>=128)return unsupported;
        }
        for(u32 off=0;off<old.size;off+=step(old.p+off,old.size-off)){
            if(cancelled(h))return busy;
            auto p=old.p+off;
            for(u32 k=0;k<p[5];k++)if(ascii_only&&p[8+k]>=128)return unsupported;
            bool changed=false;
            for(u32 j=0;j<bytes;j+=step(raw+j,bytes-j))
                if(same_ea_name(p,raw+j)){changed=true;break;}
            if(!changed)TRY(append(p,false));
        }
        for(u32 off=0;off<bytes;off+=step(raw+off,bytes-off))
            if(r16(raw+off+6))TRY(append(raw+off,true));
        if(!used&&state==missing)return ok;
        return write_eas(id,merged.p,used);
    }
    int write_eas(u32 id,const u8*raw,u32 bytes){
        u8 summary[8]{};
        if(bytes)TRY(ea_summary(raw,bytes,summary));
        TRY(mutable_metadata(id));
        // The reparse tag occupies the same duplicated-information field.
        if(logical_attr(id,reparse))return unsupported;
        Buffer old;int state=load_eas(id,old);
        if(state!=ok&&state!=missing)return state;
        if(!bytes&&state==missing)return missing;
        if(bytes&&old.size==bytes&&same(raw,old.p,bytes))return ok;
        for(;;){
            if(cancelled(h))return busy;
            u32 members=0;
            TRY(physical_visit(id,[&](Attr a){
                if((a.type()==ea_info||a.type()==ea_data)&&a.p[9])return corrupt;
                ++members;return ok;
            }));
            EditSet t;TRY(t.prepare(*this,2*members+2*r16(rec(id)+18)+10));
            Buffer store,tmp;TRY(store.alloc(h,(members+2)*sizeof(Attr)));
            TRY(tmp.alloc(h,g.R));
            auto items=(Attr*)store.p;u32 n=0;
            Builder b(tmp.p,g.R,0,1);
            TRY(retire(logical_attr(id,ea_data),t.retired.p));
            TRY(physical_visit(id,[&](Attr a){
                if(a.type()<ea_info)items[n++]=a;
                return ok;
            }));
            if(bytes){
                TRY(b.local(ea_info,summary,sizeof summary));
                if(bytes>g.R/3)TRY(stage_bytes(t,b,ea_data,"",raw,bytes));
                else TRY(b.local(ea_data,raw,bytes));
                items[n++]=attr(b.r,ea_info);items[n++]=attr(b.r,ea_data);
            }
            TRY(physical_visit(id,[&](Attr a){
                if(a.type()>ea_data)items[n++]=a;
                return ok;
            }));
            bool grow=false;
            int rc=repack_file(t,id,items,n,r16(rec(id)+18),grow);
            if(grow){TRY(grow_mft());continue;}
            if(rc)return rc;
            const u64 when=stamp(h);w64(attr(t.record(0),standard).value()+16,when);
            const u32 files=t.n;
            for(u32 j=0;j<files;j++)if(bit(t.mft_bits.p,t.id(j))){
                TRY(visit(t.record(j),g.R,[&](Attr a){
                    if(a.type()!=filename)return ok;
                    if(!valid_name(a))return corrupt;
                    w32(a.value()+60,r16(summary));w64(a.value()+24,when);return ok;
                }));
            }
            parent_needs_slots=false;
            for(u32 j=0;j<files&&!rc;j++)if(bit(t.mft_bits.p,t.id(j)))
                rc=refresh_names(t,id,t.record(j));
            if(rc==full&&parent_needs_slots){TRY(grow_mft());continue;}
            if(rc)return rc;
            TRY(commit(t));return rebind();
        }
    }
