    // NTFS 3.x stores the 16-byte identity in the FILE and the 48 bytes
    // of tracking data after the sequence-qualified reference in $ObjId.
    // Type 0x40 has a different meaning on 1.2. Never interpret it there.
    static constexpr u32 object_id=0x40;
    int object_table(Catalog&table,u32&catalog,const u8**absent=nullptr)const{
        if(absent)*absent=nullptr;
        if(nt4)return unsupported;
        TRY(lookup(11,"$ObjId",catalog));
        TRY(read_catalog(catalog,table,absent!=nullptr));
        // Check both directions before changing a shared index. A stale
        // FILE sequence must not cause a newly reused slot to lose its ID.
        const u32 slots=readonly(h)?loaded:count;
        Buffer seen;TRY(seen.alloc(h,ceildiv(slots,8)));
        for(u32 j=0;j<table.used;j++){
            const auto p=table.data()[j].bytes;
            const auto ref=r64(p+32),slot=ref&u64(0xffffffffffff);
            if(!active(slot)||r64(rec(slot)+32)||reference(rec(slot))!=ref||bit(seen.p,slot))return corrupt;
            auto a=logical_attr(slot,object_id);
            if(!a){
                // Only explicit recovery may tolerate a single omission.
                // The index must still identify this exact live sequence.
                if(!absent||*absent||!user_record(slot)||listed(slot)||!r16(rec(slot)+18))return corrupt;
                *absent=p;
            }else if(a.remote()||a.size()!=16||r16(a.p+12)||!same(p+16,a.value(),16))return corrupt;
            mark(seen.p,slot,true);
        }
        for(u32 i=scan_start();i<slots;i++)if(active(i)&&user_record(i)&&!r64(rec(i)+32)){
            bool found=false;
            TRY(logical_visit(i,[&](Attr a){
                if(a.type()!=object_id)return ok;
                if(found||!a.named("")||!bit(seen.p,i))return corrupt;
                found=true;return ok;
            }));
        }
        return ok;
    }
    int read_object(u32 id,bool extended,void*out,u32 cap,u32*size)const{
        if(nt4)return unsupported;
        if(!logical_attr(id,object_id))return missing;
        u32 catalog;Catalog table("$O",0x13,4);TRY(object_table(table,catalog));
        for(u32 j=0;j<table.used;j++){
            auto p=table.data()[j].bytes;
            if(r64(p+32)!=reference(rec(id)))continue;
            *size=extended?48:64;if(cap<*size)return full;
            auto dst=(u8*)out;
            if(!extended){memcpy(dst,p+16,16);dst+=16;}
            memcpy(dst,p+40,48);return ok;
        }
        return corrupt;
    }
    // All hard links share one identity. Remove the entry only when
    // dropping the last name, including the last pair of DOS/Win32 names.
    int forget_object(EditSet&t,u32 id){
        if(nt4||!logical_attr(id,object_id))return ok;
        u32 catalog;Catalog table("$O",0x13,4);TRY(object_table(table,catalog));
        EntryKey key{};memcpy(key.bytes+16,logical_attr(id,object_id).value(),16);
        TRY(table.change(h,key,true));
        Catalog*indexes[]={&table};return stage_catalogs(t,catalog,indexes,1);
    }
    int write_object(const Node&n,const u8*data,u32 bytes,bool extended){
        if(nt4)return unsupported;
        if(extended?bytes!=48:(bytes&&bytes!=64))return invalid;
        const u32 id=n.id;
        if(!user_record(id)||(n.attrs&1))return denied;
        TRY(prepare_writer());
        const auto old=logical_attr(id,object_id);
        if(extended||!bytes){if(!old)return missing;}
        else if(old)return exists;
        u32 catalog;Catalog table("$O",0x13,4);TRY(object_table(table,catalog));
        const auto ref=reference(rec(id));
        Catalog*indexes[]={&table};
        EditSet t;
        if(extended){
            for(u32 j=0;j<table.used;j++){
                auto p=table.data()[j].bytes;
                if(r64(p+32)!=ref)continue;
                if(same(p+40,data,48))return ok;
                memcpy(p+40,data,48);
                TRY(t.prepare(*this));TRY(stage_catalogs(t,catalog,indexes,1));
                return commit(t);
            }
            return corrupt;
        }
        EntryKey key{};auto p=key.bytes;
        w16(p,32);w16(p+2,56);w16(p+8,88);w16(p+10,16);
        memcpy(p+16,bytes?data:old.value(),16);w64(p+32,ref);
        if(bytes)memcpy(p+40,data+16,48);
        if(bytes)for(u32 j=0;j<table.used;j++)if(!table.compare_key(table.data()[j].bytes,p))return exists;
        TRY(table.change(h,key,!bytes));
        // Reuse the ordinary attribute-list packer. This retains the
        // instance/reference rules on both sides of a FILE split.
        u32 members=0;TRY(physical_visit(id,[&](Attr){++members;return ok;}));
        Buffer ordered,scratch;TRY(ordered.alloc(h,(members+1)*sizeof(Attr)));
        TRY(scratch.alloc(h,g.R));
        auto temp=build_record(scratch.p,id,1);
        if(bytes)TRY(temp.local(object_id,data,16));
        auto items=(Attr*)ordered.p;
        u32 used=0;bool insert=bytes!=0;
        TRY(physical_visit(id,[&](Attr a){
            if(a.type()==object_id)return ok;
            if(insert&&a.type()>object_id){items[used++]=attr(temp.r,object_id);insert=false;}
            items[used++]=a;return ok;
        }));
        if(insert)items[used++]=attr(temp.r,object_id);
        TRY(t.prepare(*this,2*members+6));bool grow=false;
        int rc=repack_file(t,id,items,used,r16(rec(id)+18),grow);
        if(grow){TRY(grow_mft());return write_object(n,data,bytes,extended);}
        if(rc)return rc;
        TRY(stage_catalogs(t,catalog,indexes,1));TRY(commit(t));return rebind();
    }

    // An explicit ensure request never changes an existing identity. Read
    // the ordinary 64-byte property to obtain the result, including any
    // tracking data already supplied by the Windows host.
    int ensure_object(const Node&n){
        if(nt4)return unsupported;
        if(!user_record(n.id))return denied;
        if(logical_attr(n.id,object_id)){
            u8 current[64];u32 used=0;
            return read_object(n.id,false,current,sizeof current,&used);
        }
        TRY(mutable_metadata(n.id));
        u8 data[64]{};
        // MS-FSCC FILE_OBJECTID_BUFFER Type 1. A volume without an
        // object ID contributes a zero BirthVolumeId, not the BPB serial.
        auto volume=logical_attr(3,object_id);
        if(volume){
            if(volume.remote()||volume.size()!=16||r16(volume.p+12))return corrupt;
            memcpy(data+16,volume.value(),16);
        }
        for(u32 attempt=0;attempt<8;attempt++){
            if(cancelled(h))return busy;
            TRY(ifs_fs_host_random_bytes_v2(&h,data,16));
            // GUID Data3 is little-endian. Use the version 4 and RFC
            // variant bits and keep the initial birth identity unchanged.
            data[7]=(data[7]&15)|0x40;data[8]=(data[8]&63)|0x80;
            memcpy(data+32,data,16);
            const int rc=write_object(n,data,sizeof data,false);
            if(rc!=exists)return rc;
        }
        return exists;
    }

    int live_node(u64 ref,Node&n)const{
        const u64 slot=ref&0xffffffffffffULL;
        if(!active(slot)||reference(rec(slot))!=ref||r64(rec(slot)+32)||!r16(rec(slot)+18))return missing;
        return node(slot,"",n);
    }
    // Re-resolve one real directory entry from the current FILE_NAME.
    // Locate by parent sequence as well as child sequence, including
    // after a rename, new hard link or attribute-list repack.
    int reference_name(u64 ref,u32&parent,char*name)const{
        Node n;TRY(live_node(ref,n));
        if(!user_record(n.id))return denied;
        const auto a=logical_attr(n.id,filename);if(!valid_name(a))return corrupt;
        const auto p=a.value();const u64 owner_ref=r64(p),slot=owner_ref&0xffffffffffffULL;
        if(!active(slot)||reference(rec(slot))!=owner_ref||!(r16(rec(slot)+22)&2))return corrupt;
        if(logical_attr(slot,reparse))return unsupported;
        parent=slot;return decode(p+66,p[64],name,768);
    }
    // The handle interface carries a string locator. Absolute paths keep
    // their ordinary interpretation. Only a handle open accepts an ID.
    int by_id(const char*path,Node&n)const{
        const auto size=len(path);
        const bool object=size==41&&same(path,"objectid:",9);
        if(!object&&(size!=23||!same(path,"fileid:",7)))return invalid;
        const auto digits=path+(object?9:7);u8 bytes[16]{};u64 ref=0;
        for(u32 i=0;i<(object?32u:16u);i++){
            const char c=digits[i];
            const u8 value=c>='0'&&c<='9'?c-'0':c>='A'&&c<='F'?c-'A'+10:c>='a'&&c<='f'?c-'a'+10:16;
            if(value>15)return invalid;
            if(object)bytes[i/2]=u8((bytes[i/2]<<4)|value);
            else ref=(ref<<4)|value;
        }
        if(object){
            u32 catalog;Catalog table("$O",0x13,4);TRY(object_table(table,catalog));
            for(u32 j=0;j<table.used;j++){
                auto p=table.data()[j].bytes;
                if(same(bytes,p+16,16)){ref=r64(p+32);break;}
            }
            if(!ref)return missing;
        }
        u32 parent,i;char name[768];TRY(reference_name(ref,parent,name));
        TRY(lookup(parent,name,i));if(reference(rec(i))!=ref)return missing;
        return node(i,name,n);
    }
