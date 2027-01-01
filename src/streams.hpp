    // Native streams are named DATA attributes, separate from file names.
    // Compare UTF-16 via this volume's UpCase table, including on lookup.
    struct StreamKey {u8 name[510];u32 units=0;};
    int stream_key(const char*name,StreamKey&key)const{
        if(!name||!*name)return invalid;
        for(const char*p=name;*p;p++)
            if(*p==':'||*p=='/'||*p=='\\')return invalid;
        TRY(encode(name,key.name,255,key.units));return load_case();
    }
    int compare_stream(Attr a,const StreamKey&key)const{
        return compare(a.p+r16(a.p+10),a.p[9],key.name,key.units);
    }
    int stream_find(const Node&n,const StreamKey&key,Attr&found)const{
        if(n.type!=file&&n.type!=dir)return unsupported;
        found={};
        TRY(logical_visit(n.id,[&](Attr a){
            if(a.type()==stream&&a.p[9]&&!compare_stream(a,key)){
                if(found)return corrupt;
                found=a;
            }
            return ok;
        }));
        return found?ok:missing;
    }
    int stream_name(const Node&n,u32 index,char*out,u32 cap,u32*size)const{
        if(n.type!=file&&n.type!=dir)return unsupported;
        u32 pos=0;
        int rc=logical_visit(n.id,[&](Attr a){
            if(a.type()!=stream||!a.p[9]||pos++!=index)return ok;
            char name[768];TRY(decode(a.p+r16(a.p+10),a.p[9],name,sizeof name));
            TRY(text(out,cap,size,name));return end;
        });
        return rc==end?ok:rc?rc:end;
    }
    int stream_read(const Node&n,const char*name,u64 off,void*out,u32 count,u32*got)const{
        StreamKey key;TRY(stream_key(name,key));
        Attr a;TRY(stream_find(n,key,a));
        if(off>a.size())return invalid;
        u32 size=min(count,a.size()-off);
        if(size){
            if(n.attrs&encrypted)TRY(read_efs(n.id,a,off,out,size));
            else TRY(transfer(a,off,out,size));
        }
        *got=size;return ok;
    }
    int stream_edit(const Node&n,const char*name,u64 off,const void*data,u32 count,bool remove){
        if(!user_record(n.id)||n.attrs&0x401||r64(rec(n.id)+32))return denied;
        StreamKey key;TRY(stream_key(name,key));
        Attr old;int rc=stream_find(n,key,old);
        if(rc&&(rc!=missing||remove))return rc;
        if(creation.resident_log){
            TRY(prepare_writer());
            return log_stream_change(n.id,old,off,data,count,&key,remove);
        }
        UsnScope reason(usn_reason,remove?0x40:(!old||off+count>old.size())?0x20:0x10);
        if(n.attrs&encrypted)
            return edit_efs(n.id,{Edit::write,nullptr,nullptr,off,data,count},false,true,old,name,remove);
        if(listed(n.id)){
            TRY(prepare_writer());
            const Change change{Edit::write,nullptr,nullptr,off,data,count};
            if(!journal_slot&&old&&!remove&&!r16(old.p+12)&&off+count<=old.initial())
                return listed_write(n.id,old,change);
            return expand_stream(n.id,name,change,remove);
        }
        if(old&&((r16(old.p+12)&&!old.mapped())||(!old.mapped()&&old.initial()!=old.size())))return unsupported;
        if(old&&!remove&&!count)return ok;
        TRY(prepare_writer());
        auto p=rec(n.id);auto when=stamp(h);
        Change change{Edit::write,nullptr,nullptr,off,data,count};
        if(!journal_slot&&!remove&&old&&old.remote()&&!old.mapped()&&off+count<=old.size())
            return overwrite(n.id,old,change,when);
        EditSet t;TRY(t.prepare(*this));TRY(t.add(*this,n.id));
        auto b=build_record(t.record(0),n.id,r16(p+16),r16(p+22),r16(p+18));
        bool done=false;
        auto insert_stream=[&](u32 remaining){
            done=true;
            if(remove)return retire(old,t.retired.p);
            char original[768];
            if(old)TRY(decode(old.p+r16(old.p+10),old.p[9],original,sizeof original));
            const int encoding=!old&&(n.attrs&0x800)?1:-1;
            return payload(t,b,old,max(old?old.size():0,off+count),change,old?original:name,remaining,encoding);
        };
        rc=visit(p,g.R,[&](Attr a){
            const u32 remaining=r32(p+24)-8-(a.p-p);
            if(a.p==old.p)return insert_stream(remaining-r32(a.p+4));
            if(!done&&!old&&(a.type()>stream||
               (a.type()==stream&&a.p[9]&&compare_stream(a,key)>0)))TRY(insert_stream(remaining));
            return b.copy(a);
        });
        if(!rc&&!done)rc=insert_stream(0);
        if(rc==full&&!remove)return expand_stream(n.id,name,change,false);
        if(rc)return rc;
        auto si=attr(b.r,standard).value();w64(si+8,when);w64(si+16,when);
        return commit(t);
    }
    int set_label(const char*name){
        u8 value[256];u32 units;TRY(encode(name,value,128,units));
        TRY(prepare_writer());
        if(equal(name,label))return ok;
        auto p=rec(3);Buffer image;TRY(image.alloc(h,g.R));
        auto b=build_record(image.p,3,r16(p+16),r16(p+22),r16(p+18));
        bool added=false;
        TRY(visit(p,g.R,[&](Attr a){
            if(a.type()==attrlist)return ok;
            if(!added&&a.type()>=volname){
                TRY(b.local(volname,value,units*2));added=true;
            }
            if(a.type()==volname)return a.named("")?ok:unsupported;
            return b.copy(a);
        }));
        TRY(system_list(b,3));
        auto info=attr(image.p,volinfo);
        if(!info||!added)return corrupt;
        if(cancelled(h))return busy;
        // Record 3 is itself the dirty marker. Keep the bit set while
        // updating the name in both copies, then clear it after the flush.
        w16(info.value()+10,r16(info.value()+10)|1);
        failed=true;TRY(set_dirty(true));TRY(save(3,image.p));TRY(flush());
        TRY(set_dirty(false));memcpy(label,name,len(name)+1);failed=false;
        return listed(3)?rebind():ok;
    }
    static constexpr u32 time_masks[]={IFS_FS_METADATA_CREATED,IFS_FS_METADATA_MODIFIED,
                                       IFS_FS_METADATA_CHANGED,IFS_FS_METADATA_ACCESSED};
    static constexpr u64 epoch=116444736000000000ULL;
    int get_meta(const Node&n,Meta&m)const{
        auto si=attr(rec(n.id),standard).value();
        m={sizeof m,IFS_FS_METADATA_ATTRIBUTES};m.attributes=n.attrs;
        int64_t*values[]={&m.created_ns,&m.modified_ns,&m.changed_ns,&m.accessed_ns};
        for(u32 i=0;i<4;i++){
            u64 ticks=r64(si+8*i);
            if(ticks<epoch-INT64_MAX/100||ticks>epoch+INT64_MAX/100)continue;
            *values[i]=(int64_t(ticks)-int64_t(epoch))*100;m.mask|=time_masks[i];
        }
        return ok;
    }
    // Handle reads coalesce per FILE reference. Resolve it again at
    // publication so that renames cannot redirect a delayed update.
    void discard_access(u64 ref){
        if(handles)for(auto f=*handles;f;f=f->next)if(f->ref==ref)f->access_ns=0;
    }
    int save_access(u64 ref){
        if(!creation.delay_atime||!handles||readonly(h))return ok;
        u64 latest=0;
        for(auto f=*handles;f;f=f->next)if(f->ref==ref)latest=max(latest,f->access_ns);
        if(!latest)return ok;
        TRY(available());
        if(plan_id||cancelled(h))return busy;
        Node n;TRY(live_node(ref,n));
        if(user_record(n.id)&&!delete_pending(n.id)&&!listed(n.id)&&
           n.type==file&&!(n.attrs&(0x401|encrypted))){
            Meta value{};TRY(get_meta(n,value));
            if((value.mask&IFS_FS_METADATA_ACCESSED)&&value.accessed_ns<int64_t(latest)){
                value.mask=IFS_FS_METADATA_ACCESSED;value.accessed_ns=latest;
                TRY(set_meta(n,value));
            }
        }
        discard_access(ref);return ok;
    }
    int set_meta(const Node&n,const Meta&m){
        if(!user_record(n.id)||(n.attrs&0x400))return denied;
        if(nt4&&(m.mask&IFS_FS_METADATA_ATTRIBUTES)&&((m.attributes^n.attrs)&0x6600))return unsupported;
        const bool policy=m.mask==IFS_FS_METADATA_ATTRIBUTES&&(m.attributes^n.attrs)==encrypted;
        if(policy&&n.type==file)return edit_efs(n.id,{Edit::write,nullptr},true,m.attributes&encrypted);
        if(policy){
            // A directory policy affects future children only. Do not
            // reinterpret an encrypted value or convert existing streams.
            if(n.type!=dir||(n.attrs&0xe01))return unsupported;
            auto idx=logical_attr(n.id,rootkey,"$I30");
            if(!idx||idx.remote()||r16(idx.p+12)!=(n.attrs&encrypted))return unsupported;
            if(bool(logical_attr(n.id,utility,"$EFS"))!=bool(n.attrs&encrypted))return corrupt;
            TRY(logical_visit(n.id,[](Attr a){
                return a.type()==stream||(a.type()>=utility&&!a.named("$EFS"))?unsupported:ok;
            }));
        }else if(n.attrs&encrypted)return denied;
        if(listed(n.id))return unsupported;
        if(!m.mask||(m.mask&~(IFS_FS_METADATA_CREATED|IFS_FS_METADATA_MODIFIED|
             IFS_FS_METADATA_ACCESSED|IFS_FS_METADATA_CHANGED|IFS_FS_METADATA_ATTRIBUTES)))return unsupported;
        const int64_t*values[]={&m.created_ns,&m.modified_ns,&m.changed_ns,&m.accessed_ns};
        for(u32 i=0;i<4;i++)if((m.mask&time_masks[i])&&*values[i]%100)return invalid;
        auto p=rec(n.id);
        const u32 flags=(m.mask&IFS_FS_METADATA_ATTRIBUTES)?m.attributes:n.attrs;
        const u32 delta=flags^n.attrs;
        // Temporary and offline are file metadata, independent of DATA
        // encoding. Keep legacy and directory policy unchanged.
        if((delta&0x1100u)&&(nt4||n.type!=file))return unsupported;
        if(!policy&&(delta&~0x3b27u))return unsupported;
        if((n.attrs&1)&&(delta!=1||m.mask!=IFS_FS_METADATA_ATTRIBUTES))return denied;
        const bool compression_policy=n.type==dir&&(delta&0x800);
        if(compression_policy){
            if((delta&0x200)||(flags&0x4200))return unsupported;
            auto idx=logical_attr(n.id,rootkey,"$I30");
            if(!idx||idx.remote()||r16(idx.p+12)!=bool(n.attrs&0x800))return unsupported;
        }else if((delta&0xa00)&&n.type!=file)return unsupported;
        if((flags&0xa00)==0xa00)return invalid;
        if((delta&flags&0x800)&&g.C>4096)return unsupported;
        if(!delta&&m.mask==IFS_FS_METADATA_ATTRIBUTES)return ok;
        const u32 links=r16(p+18);
        if(!links||links>g.R/88||r64(p+32))return unsupported;
        TRY(prepare_writer());
        if(creation.resident_log&&n.type==file&&!policy&&!(delta&0xa00)){
            auto si=attr(p,standard);
            if(!si||si.remote()||si.size()<36)return corrupt;
            u8 basic[36];memcpy(basic,si.value(),32);w32(basic+32,flags);
            for(u32 i=0;i<4;i++)if(m.mask&time_masks[i])w64(basic+8*i,epoch+*values[i]/100);
            if(same(basic,si.value(),36))return ok;
            return log_stream_change(n.id,attr(p,stream),0,nullptr,0,nullptr,false,false,0,basic);
        }
        EditSet t;TRY(t.prepare(*this,links+1));TRY(t.add(*this,n.id));
        auto b=build_record(t.record(0),n.id,r16(p+16),r16(p+22),links);
        Buffer envelope;
        if(policy){
            EfsCipher temporary;
            TRY(efs_key(n.id,flags&encrypted,temporary,&envelope));
        }
        // Compression belongs to the file and applies to all its DATA
        // streams. Sparseness can belong to one stream independently.
        const Change preserve{Edit::write,nullptr,nullptr,0,nullptr,0};
        TRY(visit(p,g.R,[&](Attr a){
            if(policy&&a.type()==utility&&a.named("$EFS"))return retire(a,t.retired.p);
            if(compression_policy||a.type()!=stream||!(delta&0xa00))return b.copy(a);
            const bool primary=!a.p[9];
            int encoding=(flags&0x800)?1:((flags&0x200)&&primary)?0x8000:0;
            if(!primary&&a.sparse()&&(flags&0x200))encoding=0x8000;
            if(r16(a.p+12)==encoding)return b.copy(a);
            char name[768]{};
            if(!primary)TRY(decode(a.p+r16(a.p+10),a.p[9],name,sizeof name));
            const u32 tail=r32(p+24)-8-((a.p-p)+r32(a.p+4));
            return payload(t,b,a,a.size(),preserve,name,tail,encoding);
        }));
        if(policy){
            w16(attr(b.r,rootkey,"$I30").p+12,flags&encrypted);
            if(flags&encrypted)TRY(stage_bytes(t,b,utility,"$EFS",envelope.p,envelope.size));
        }
        auto si=attr(b.r,standard).value();
        if(compression_policy)w16(attr(b.r,rootkey,"$I30").p+12,bool(flags&0x800));
        w32(si+32,flags);if(policy||compression_policy)w64(si+16,stamp(h));
        for(u32 i=0;i<4;i++)if(m.mask&time_masks[i])w64(si+8*i,epoch+*values[i]/100);
        Attr main=attr(b.r,stream);
        if(n.type==file&&!main)return corrupt;
        u32 names=0;
        TRY(visit(b.r,g.R,[&](Attr a){
            if(a.type()!=filename)return ok;
            if(!valid_name(a))return corrupt;
            auto fn=a.value();++names;
            for(u32 i=0;i<4;i++)if(m.mask&time_masks[i])w64(fn+8+8*i,r64(si+8*i));
            w32(fn+56,(r32(fn+56)&~delta)|(flags&delta));
            if(n.type==file&&(delta&0xa00)){
                w64(fn+40,main.remote()?r64(main.p+(main.mapped()?64:40)):align(main.size(),8));
                w64(fn+48,main.size());
            }
            return ok;
        }));
        if(names!=links)return corrupt;
        TRY(refresh_names(t,n.id,b.r));
        return commit(t);
    }
